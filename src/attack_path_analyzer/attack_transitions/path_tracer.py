"""Path tracer, projection-aware structural validator, aggregates, and serialization.

Implements M12.5 & M12.6:
- resolve_projected_endpoints(): Granularity-aware endpoint resolution (HOST vs SERVICE).
- validate_path_structural_integrity(): Authoritative structural and graph membership validator.
- validate_path_for_pipeline_acceptance(): Layer 3 public pipeline validation boundary.
- PathTracer: Authoritative path factory (create_validated_path) and graph tracer (trace_paths).
- filter_feasible_paths(): Public filter enforcing projection validation fail-closed.
- serialize_attack_path() & deserialize_attack_path(): Public path serialization.
- export_assessment_bundle(): Assessment bundle exporter enriched with validated attack paths.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from ..graph import DirectedGraph
from ..graph_projection import GraphProjection, ProjectionGranularity
from ..security_models import (
    Asset,
    AttackTransition,
    ConfidenceLevel,
    Evidence,
    Finding,
    Host,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from ..security_serialization import (
    LoadedAssessmentBundle,
    serialize_assessment_bundle,
)
from ..traversal import find_simple_paths
from .models import (
    PathHop,
    PathValidationError,
    TraceableAttackPath,
    derive_path_aggregates,
    generate_deterministic_path_uuid,
)


def resolve_projected_endpoints(
    transition: AttackTransition,
    granularity: ProjectionGranularity,
    asset_by_id: Mapping[str, Asset],
    host_by_id: Mapping[str, Host],
    service_by_asset_id: Mapping[str, Service],
) -> tuple[str, str]:
    """Resolve the projected graph (source_node_id, target_node_id) for an AttackTransition.

    Under SERVICE granularity:
      - Host asset -> host node ID (asset.record_id)
      - Service asset -> service node ID (asset.record_id)

    Under HOST granularity:
      - Host asset -> host node ID (asset.record_id)
      - Service asset -> parent host node ID (host.asset_id)
    """
    if transition.source_asset_id not in asset_by_id:
        raise PathValidationError(f"Unknown source_asset_id '{transition.source_asset_id}'")
    if transition.target_asset_id not in asset_by_id:
        raise PathValidationError(f"Unknown target_asset_id '{transition.target_asset_id}'")

    src_asset = asset_by_id[transition.source_asset_id]
    tgt_asset = asset_by_id[transition.target_asset_id]

    if granularity == ProjectionGranularity.HOST:
        if src_asset.asset_type == "service":
            src_svc = service_by_asset_id.get(src_asset.record_id)
            if not src_svc or src_svc.host_id not in host_by_id:
                raise PathValidationError(f"Cannot resolve host for service asset '{src_asset.record_id}'")
            src_host = host_by_id[src_svc.host_id]
            projected_src = src_host.asset_id
        else:
            projected_src = src_asset.record_id

        if tgt_asset.asset_type == "service":
            tgt_svc = service_by_asset_id.get(tgt_asset.record_id)
            if not tgt_svc or tgt_svc.host_id not in host_by_id:
                raise PathValidationError(f"Cannot resolve host for service asset '{tgt_asset.record_id}'")
            tgt_host = host_by_id[tgt_svc.host_id]
            projected_tgt = tgt_host.asset_id
        else:
            projected_tgt = tgt_asset.record_id
    else:
        # SERVICE granularity preserves asset.record_id directly
        projected_src = src_asset.record_id
        projected_tgt = tgt_asset.record_id

    return (projected_src, projected_tgt)


def validate_path_structural_integrity(
    node_ids: tuple[str, ...],
    hops: tuple[PathHop, ...],
    granularity: ProjectionGranularity,
    asset_by_id: Mapping[str, Asset],
    host_by_id: Mapping[str, Host],
    service_by_asset_id: Mapping[str, Service],
    graph: DirectedGraph | None = None,
    projection: GraphProjection | None = None,
) -> None:
    """Authoritative structural and graph membership validator.

    Enforces:
      1. len(hops) > 0.
      2. len(node_ids) == len(hops) + 1.
      3. For all i: hops[i].source_node_id == node_ids[i].
      4. For all i: hops[i].target_node_id == node_ids[i + 1].
      5. For all i > 0: hops[i].source_node_id == hops[i - 1].target_node_id (chaining).
      6. Every representative_transition's projected endpoints match (hops[i].source_node_id, hops[i].target_node_id).
      7. Every alternative_transition's projected endpoints match (hops[i].source_node_id, hops[i].target_node_id).
      8. Actual graph membership: the edge (source_node_id, target_node_id) must exist in graph.
      9. Representative transition exact selection: representative_transition must match the active projected edge.
      10. Alternative transition exact membership: must be in suppressed transitions for collided edge.
      11. MultiDirectedGraph keyed edge existence for representative and alternative transitions.
      12. Rejection and collapsed self-loop exclusion checks.
      13. Stale / modified transition checks.
      14. Assessment ID consistency.

    Raises:
        PathValidationError: If any structural, endpoint, chaining, or graph membership rule is violated.
    """
    if len(hops) == 0:
        raise PathValidationError("Path must contain at least one hop")
    if len(node_ids) != len(hops) + 1:
        raise PathValidationError(
            f"node_ids length ({len(node_ids)}) must equal len(hops) + 1 ({len(hops) + 1})"
        )

    target_graph = graph or (projection.graph if projection is not None else None)
    if target_graph is not None:
        for nid in node_ids:
            if not target_graph.has_node(nid):
                raise PathValidationError(
                    f"Path node '{nid}' does not exist in active projected graph"
                )

    target_multigraph = projection.to_multigraph() if projection is not None else None

    for i, hop in enumerate(hops):
        # Rule 3 & 4: Hop endpoints must exactly match consecutive node_ids
        if hop.source_node_id != node_ids[i]:
            raise PathValidationError(
                f"Hop {i} source_node_id '{hop.source_node_id}' does not match node_ids[{i}] '{node_ids[i]}'"
            )
        if hop.target_node_id != node_ids[i + 1]:
            raise PathValidationError(
                f"Hop {i} target_node_id '{hop.target_node_id}' does not match node_ids[{i + 1}] '{node_ids[i + 1]}'"
            )

        # Rule 5: Chaining continuity
        if i > 0 and hop.source_node_id != hops[i - 1].target_node_id:
            raise PathValidationError(
                f"Broken path chain at hop {i}: source '{hop.source_node_id}' != predecessor target '{hops[i - 1].target_node_id}'"
            )

        # Rule 6: Representative transition projected endpoints
        rep_src, rep_tgt = resolve_projected_endpoints(
            hop.representative_transition, granularity, asset_by_id, host_by_id, service_by_asset_id
        )
        if (rep_src, rep_tgt) != (hop.source_node_id, hop.target_node_id):
            raise PathValidationError(
                f"Hop {i} representative transition '{hop.representative_transition.transition_id}' projected endpoints "
                f"({rep_src}, {rep_tgt}) do not match hop endpoints ({hop.source_node_id}, {hop.target_node_id})"
            )

        # Rule 7: Alternative transitions projected endpoints
        for alt in hop.alternative_transitions:
            alt_src, alt_tgt = resolve_projected_endpoints(
                alt, granularity, asset_by_id, host_by_id, service_by_asset_id
            )
            if (alt_src, alt_tgt) != (hop.source_node_id, hop.target_node_id):
                raise PathValidationError(
                    f"Hop {i} alternative transition '{alt.transition_id}' projected endpoints "
                    f"({alt_src}, {alt_tgt}) do not match hop endpoints ({hop.source_node_id}, {hop.target_node_id})"
                )

        # Rule 8: Actual graph membership check
        if target_graph is not None:
            if not target_graph.has_edge(hop.source_node_id, hop.target_node_id):
                raise PathValidationError(
                    f"Hop {i} edge ({hop.source_node_id} -> {hop.target_node_id}) does not exist in active projected graph"
                )

        # Rule 9-14: Exact transition membership against active GraphProjection
        if projection is not None:
            # Assessment ID check
            if projection.assessment_id is not None:
                if hop.representative_transition.assessment_id != projection.assessment_id:
                    raise PathValidationError(
                        f"Hop {i} representative transition assessment_id '{hop.representative_transition.assessment_id}' "
                        f"does not match projection assessment_id '{projection.assessment_id}'"
                    )
                for alt in hop.alternative_transitions:
                    if alt.assessment_id != projection.assessment_id:
                        raise PathValidationError(
                            f"Hop {i} alternative transition assessment_id '{alt.assessment_id}' "
                            f"does not match projection assessment_id '{projection.assessment_id}'"
                        )

            # Representative transition lookup and staleness check
            try:
                stored_rep = projection.get_transition(hop.representative_transition.transition_id)
            except KeyError:
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"does not exist in active projection"
                )
            if stored_rep != hop.representative_transition:
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"is stale or modified compared to active projection"
                )

            # Rejection check for representative transition
            if (
                hop.representative_transition.verification_status == VerificationStatus.REJECTED
                and not projection.include_rejected
            ):
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"is rejected and excluded from active projection"
                )

            # Intra-host self-loop collapse check for representative transition
            if (
                projection.granularity == ProjectionGranularity.HOST
                and rep_src == rep_tgt
                and not projection.allow_host_self_loops
            ):
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"is a collapsed self-loop excluded from active projection"
                )

            # Exact representative transition selection on DirectedGraph edge
            active_rep = projection.get_representative_transition(hop.source_node_id, hop.target_node_id)
            if active_rep is None:
                raise PathValidationError(
                    f"Hop {i} edge ({hop.source_node_id} -> {hop.target_node_id}) has no representative transition in active projection"
                )
            if active_rep.transition_id != hop.representative_transition.transition_id:
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"was not selected as representative for projected edge ({hop.source_node_id} -> {hop.target_node_id}) "
                    f"(selected representative is '{active_rep.transition_id}')"
                )

            # Keyed edge in MultiDirectedGraph
            if target_multigraph is not None and not target_multigraph.has_edge(
                hop.source_node_id, hop.target_node_id, key=hop.representative_transition.transition_id
            ):
                raise PathValidationError(
                    f"Hop {i} representative transition '{hop.representative_transition.transition_id}' "
                    f"does not exist as a keyed edge in active multigraph projection"
                )

            # Alternative transitions exact validation
            collision = projection.get_collision(hop.source_node_id, hop.target_node_id)
            for alt in hop.alternative_transitions:
                try:
                    stored_alt = projection.get_transition(alt.transition_id)
                except KeyError:
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' does not exist in active projection"
                    )
                if stored_alt != alt:
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' is stale or modified compared to active projection"
                    )
                if (
                    alt.verification_status == VerificationStatus.REJECTED
                    and not projection.include_rejected
                ):
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' is rejected and excluded from active projection"
                    )
                if (
                    projection.granularity == ProjectionGranularity.HOST
                    and rep_src == rep_tgt
                    and not projection.allow_host_self_loops
                ):
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' is a collapsed self-loop excluded from active projection"
                    )
                if collision is None:
                    raise PathValidationError(
                        f"Hop {i} specifies alternative transition '{alt.transition_id}', but edge "
                        f"({hop.source_node_id} -> {hop.target_node_id}) has no parallel collision in active projection"
                    )
                if alt.transition_id not in collision.suppressed_transition_ids:
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' is not in suppressed transitions "
                        f"for edge ({hop.source_node_id} -> {hop.target_node_id}) under active collision policy"
                    )
                if target_multigraph is not None and not target_multigraph.has_edge(
                    hop.source_node_id, hop.target_node_id, key=alt.transition_id
                ):
                    raise PathValidationError(
                        f"Hop {i} alternative transition '{alt.transition_id}' does not exist as a keyed edge in active multigraph projection"
                    )


def validate_path_for_pipeline_acceptance(
    path: TraceableAttackPath,
    projection: GraphProjection,
) -> None:
    """Enforces Layer 3 public pipeline acceptance validation.

    CRITICAL: Does NOT trust path.is_projection_validated Boolean flag!
    Directly invokes validate_path_structural_integrity() using the active projection context.
    Raises PathValidationError if the path has mismatched or forged projected endpoints.
    """
    if not isinstance(path, TraceableAttackPath):
        raise TypeError(f"path must be a TraceableAttackPath instance, got {type(path).__name__}")
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

    # Check assessment consistency
    if projection.assessment_id is not None and path.assessment_id != projection.assessment_id:
        raise PathValidationError(
            f"Path assessment_id '{path.assessment_id}' does not match projection assessment_id '{projection.assessment_id}'"
        )

    for node_id in path.node_ids:
        try:
            asset = projection.get_asset(node_id)
            if projection.assessment_id is not None and asset.assessment_id != projection.assessment_id:
                raise PathValidationError(
                    f"Asset for node '{node_id}' assessment_id '{asset.assessment_id}' does not match projection assessment_id '{projection.assessment_id}'"
                )
        except KeyError:
            raise PathValidationError(f"Path node '{node_id}' does not exist in projected graph")

    validate_path_structural_integrity(
        node_ids=path.node_ids,
        hops=path.hops,
        granularity=projection.granularity,
        asset_by_id=projection.asset_by_id,
        host_by_id=projection.host_by_id,
        service_by_asset_id=projection.service_by_asset_id,
        graph=projection.graph,
        projection=projection,
    )


class PathTracer:
    """Authoritative path construction and projection-aware tracing boundary."""

    @classmethod
    def create_validated_path(
        cls,
        path_id: str,
        assessment_id: str,
        node_ids: tuple[str, ...],
        hops: tuple[PathHop, ...],
        projection: GraphProjection,
    ) -> TraceableAttackPath:
        """Mandatory authoritative construction boundary for accepted attack paths.

        Executes validate_path_structural_integrity() across representative and alternative
        transitions against actual projected graph endpoints and graph membership.
        Sets is_projection_validated = True as diagnostic metadata.
        """
        validate_path_structural_integrity(
            node_ids=node_ids,
            hops=hops,
            granularity=projection.granularity,
            asset_by_id=projection.asset_by_id,
            host_by_id=projection.host_by_id,
            service_by_asset_id=projection.service_by_asset_id,
            graph=projection.graph,
            projection=projection,
        )

        (
            eval_status,
            ver_status,
            overall_conf,
            is_cond_feasible,
            is_struct_only,
            is_fully_sat,
            all_hops_ver,
            is_hypo,
        ) = derive_path_aggregates(hops)

        return TraceableAttackPath(
            path_id=path_id,
            assessment_id=assessment_id,
            node_ids=node_ids,
            hops=hops,
            evaluation_status=eval_status,
            verification_status=ver_status,
            overall_confidence=overall_conf,
            is_structural_only=is_struct_only,
            is_conditionally_feasible=is_cond_feasible,
            is_hypothetical=is_hypo,
            all_hops_verified=all_hops_ver,
            path_verified=False,
            is_projection_validated=True,
        )

    @classmethod
    def trace_paths(
        cls,
        projection: GraphProjection,
        *,
        assessment_id: str | None = None,
        entry_point_ids: Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
        max_paths: int | None = 100,
        max_depth: int | None = None,
        context: frozenset[str] | None = None,
    ) -> tuple[TraceableAttackPath, ...]:
        """Traverse the projected graph and construct fully validated TraceableAttackPath instances."""
        if not isinstance(projection, GraphProjection):
            raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

        graph = projection.graph
        all_nodes = sorted(graph.node_ids())

        # Determine entry points and targets from graph metadata if not specified
        if entry_point_ids is None:
            entries = [nid for nid in all_nodes if graph.get_node(nid).is_entry_point]
        else:
            entries = list(entry_point_ids)

        if target_ids is None:
            targets = [nid for nid in all_nodes if graph.get_node(nid).is_protected_target]
        else:
            targets = list(target_ids)

        # Resolve assessment_id
        resolved_asm_id = assessment_id
        if resolved_asm_id is None and all_nodes:
            first_asset = projection.get_asset(all_nodes[0])
            resolved_asm_id = first_asset.assessment_id

        if not resolved_asm_id:
            return ()

        traced_paths: list[TraceableAttackPath] = []

        for src in entries:
            for tgt in targets:
                if not graph.has_node(src) or not graph.has_node(tgt):
                    continue

                enum_result = find_simple_paths(
                    graph,
                    src,
                    tgt,
                    max_paths=max_paths,
                    max_depth=max_depth,
                    context=context,
                    ignore_conditions=(context is None),
                )

                for node_seq in enum_result.paths:
                    # Skip 0-edge paths (source == target)
                    if len(node_seq) < 2:
                        continue

                    hops: list[PathHop] = []
                    for i in range(len(node_seq) - 1):
                        u = node_seq[i]
                        v = node_seq[i + 1]

                        rep_trans = projection.get_representative_transition(u, v)
                        if rep_trans is None:
                            raise PathValidationError(f"Missing representative transition for projected edge ({u} -> {v})")

                        collision = projection.get_collision(u, v)
                        if collision is not None:
                            alt_trans = tuple(
                                projection.get_transition(tid)
                                for tid in collision.suppressed_transition_ids
                            )
                        else:
                            alt_trans = ()
                        findings = projection.get_findings_for_transition(rep_trans.transition_id)
                        evidence = projection.get_evidence_for_transition(rep_trans.transition_id)

                        hop = PathHop(
                            source_node_id=u,
                            target_node_id=v,
                            representative_transition=rep_trans,
                            alternative_transitions=alt_trans,
                            supporting_findings=findings,
                            supporting_evidence=evidence,
                        )
                        hops.append(hop)

                    hops_tuple = tuple(hops)
                    path_id = generate_deterministic_path_uuid(
                        resolved_asm_id,
                        [h.representative_transition.transition_id for h in hops_tuple],
                        node_seq,
                    )

                    path = cls.create_validated_path(
                        path_id=path_id,
                        assessment_id=resolved_asm_id,
                        node_ids=node_seq,
                        hops=hops_tuple,
                        projection=projection,
                    )
                    traced_paths.append(path)

        return tuple(traced_paths)


def filter_feasible_paths(
    paths: Sequence[TraceableAttackPath],
    projection: GraphProjection,
) -> tuple[TraceableAttackPath, ...]:
    """Filter paths that are conditionally feasible after enforcing projection validation."""
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

    validated: list[TraceableAttackPath] = []
    for path in paths:
        validate_path_for_pipeline_acceptance(path, projection)
        if path.is_conditionally_feasible:
            validated.append(path)
    return tuple(validated)


def serialize_attack_path(
    path: TraceableAttackPath,
    projection: GraphProjection,
) -> dict[str, Any]:
    """Serialize a TraceableAttackPath to dict/JSON after enforcing projection validation."""
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

    validate_path_for_pipeline_acceptance(path, projection)
    return {
        "path_id": path.path_id,
        "assessment_id": path.assessment_id,
        "node_ids": list(path.node_ids),
        "evaluation_status": path.evaluation_status.value,
        "verification_status": path.verification_status.value,
        "overall_confidence": path.overall_confidence.value,
        "is_structural_only": path.is_structural_only,
        "is_conditionally_feasible": path.is_conditionally_feasible,
        "is_hypothetical": path.is_hypothetical,
        "all_hops_verified": path.all_hops_verified,
        "path_verified": path.path_verified,
        "is_projection_validated": True,
        "hops": [
            {
                "source_node_id": h.source_node_id,
                "target_node_id": h.target_node_id,
                "representative_transition_id": h.representative_transition.transition_id,
                "alternative_transition_ids": [a.transition_id for a in h.alternative_transitions],
                "supporting_finding_ids": [f.finding_id for f in h.supporting_findings],
                "supporting_evidence_ids": [e.evidence_id for e in h.supporting_evidence],
            }
            for h in path.hops
        ],
    }


def deserialize_attack_path(
    data: dict[str, Any],
    projection: GraphProjection,
) -> TraceableAttackPath:
    """Deserialize a dictionary mapping into a validated TraceableAttackPath instance."""
    if not isinstance(data, dict):
        raise TypeError("path data must be a dictionary")
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

    path_id = data.get("path_id")
    assessment_id = data.get("assessment_id")
    raw_node_ids = data.get("node_ids")
    raw_hops = data.get("hops")

    if not isinstance(path_id, str):
        raise ValueError("path_id must be a string")
    if not isinstance(assessment_id, str):
        raise ValueError("assessment_id must be a string")
    if not isinstance(raw_node_ids, list):
        raise ValueError("node_ids must be a list of strings")
    if not isinstance(raw_hops, list):
        raise ValueError("hops must be a list of hop dictionaries")

    hops: list[PathHop] = []
    for h_data in raw_hops:
        if not isinstance(h_data, dict):
            raise TypeError("hop must be a dictionary")
        src = h_data.get("source_node_id")
        tgt = h_data.get("target_node_id")
        rep_id = h_data.get("representative_transition_id")

        if not isinstance(src, str) or not isinstance(tgt, str):
            raise ValueError("source_node_id and target_node_id must be strings")
        if not isinstance(rep_id, str):
            raise ValueError("representative_transition_id must be a string")

        rep_trans = projection.get_transition(rep_id)

        alt_ids = h_data.get("alternative_transition_ids", [])
        alts = tuple(projection.get_transition(aid) for aid in alt_ids)

        finding_ids = h_data.get("supporting_finding_ids", [])
        findings = tuple(projection._finding_by_id[fid] for fid in finding_ids if fid in projection._finding_by_id)

        evidence_ids = h_data.get("supporting_evidence_ids", [])
        evidence = tuple(projection._evidence_by_id[eid] for eid in evidence_ids if eid in projection._evidence_by_id)

        hop = PathHop(
            source_node_id=src,
            target_node_id=tgt,
            representative_transition=rep_trans,
            alternative_transitions=alts,
            supporting_findings=findings,
            supporting_evidence=evidence,
        )
        hops.append(hop)

    return PathTracer.create_validated_path(
        path_id=path_id,
        assessment_id=assessment_id,
        node_ids=tuple(raw_node_ids),
        hops=tuple(hops),
        projection=projection,
    )


def export_assessment_bundle(
    bundle: LoadedAssessmentBundle | dict[str, Any],
    paths: Sequence[TraceableAttackPath],
    projection: GraphProjection,
) -> dict[str, Any]:
    """Export an assessment bundle enriched with validated attack paths.

    Supports both LoadedAssessmentBundle instances and dictionary bundle representations.
    Verifies assessment consistency across bundle, projection, and paths, and enforces
    Layer 3 validation on every included path before export.
    """
    if not isinstance(bundle, (LoadedAssessmentBundle, dict)):
        raise TypeError(f"bundle must be a LoadedAssessmentBundle or dict, got {type(bundle).__name__}")
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be a GraphProjection instance, got {type(projection).__name__}")

    # Extract assessment record_id to verify assessment consistency
    if isinstance(bundle, LoadedAssessmentBundle):
        bundle_assessment = bundle.assessment
        bundle_assessment_id = bundle_assessment.record_id
    else:
        assessment_obj = bundle.get("assessment")
        if assessment_obj is None:
            raise ValueError("bundle dictionary must contain 'assessment'")
        if hasattr(assessment_obj, "record_id"):
            bundle_assessment = assessment_obj
            bundle_assessment_id = assessment_obj.record_id
        elif isinstance(assessment_obj, dict):
            bundle_assessment_id = assessment_obj.get("record_id")
            bundle_assessment = assessment_obj
        else:
            raise TypeError(f"Invalid assessment type in bundle: {type(assessment_obj).__name__}")

    if bundle_assessment_id is None:
        raise ValueError("Could not determine assessment_id from bundle")

    if projection.assessment_id is not None and bundle_assessment_id != projection.assessment_id:
        raise PathValidationError(
            f"Bundle assessment_id '{bundle_assessment_id}' does not match projection assessment_id '{projection.assessment_id}'"
        )

    # Enforce Layer 3 validation on every path before export
    for path in paths:
        if path.assessment_id != bundle_assessment_id:
            raise PathValidationError(
                f"Path assessment_id '{path.assessment_id}' does not match bundle assessment_id '{bundle_assessment_id}'"
            )
        validate_path_for_pipeline_acceptance(path, projection)

    if isinstance(bundle, LoadedAssessmentBundle):
        serialized_bundle = serialize_assessment_bundle(
            bundle.assessment,
            assets=bundle.assets,
            hosts=bundle.hosts,
            services=bundle.services,
            observations=bundle.observations,
            evidence=bundle.evidence,
            findings=bundle.findings,
            transitions=bundle.transitions,
        )
    elif hasattr(bundle.get("assessment"), "record_id") and not isinstance(bundle.get("assessment"), dict):
        serialized_bundle = serialize_assessment_bundle(
            bundle["assessment"],
            assets=bundle.get("assets", ()),
            hosts=bundle.get("hosts", ()),
            services=bundle.get("services", ()),
            observations=bundle.get("observations", ()),
            evidence=bundle.get("evidence", ()),
            findings=bundle.get("findings", ()),
            transitions=bundle.get("transitions", ()),
        )
    else:
        # Already-serialized dictionary representation
        serialized_bundle = dict(bundle)

    serialized_bundle["attack_paths"] = [serialize_attack_path(p, projection) for p in paths]
    return serialized_bundle


__all__ = [
    "PathTracer",
    "deserialize_attack_path",
    "export_assessment_bundle",
    "filter_feasible_paths",
    "resolve_projected_endpoints",
    "serialize_attack_path",
    "validate_path_for_pipeline_acceptance",
    "validate_path_structural_integrity",
]
