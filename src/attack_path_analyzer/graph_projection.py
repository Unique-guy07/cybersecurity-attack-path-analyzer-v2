"""Graph projection adapter: bridge Unified Security Data Models to graph engines.

Milestone 8.5.1: GraphProjection and Entity Mapping.
Milestone 8.5.2: Projection Collision Handling and Representative Transition Selection.
Milestone 8.5.3: Transition-preserving directed multigraph projection.
Provides:
  - ProjectionGranularity (HOST, SERVICE)
  - ProjectionSelfLoop (frozen slotted dataclass for collapsed intra-host transitions)
  - ProjectionCollision (frozen slotted dataclass for parallel-edge collisions)
  - RepresentativeTransitionSelector (protocol for custom selection policies)
  - default_neutral_selector (deterministic default selection policy)
  - to_multigraph() for preserving all eligible keyed transitions
  - GraphProjection adapter class mapping domain entities to DirectedGraph
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from .graph import DirectedGraph
from .multigraph import MultiDirectedGraph
from .models import Edge, Node
from .security_models import (
    Assessment,
    Asset,
    AttackTransition,
    Evidence,
    Finding,
    Host,
    Observation,
    Service,
    VerificationStatus,
    validate_security_records,
)


class ProjectionGranularity(str, Enum):
    """Granularity mode for domain-to-graph projection."""

    HOST = "host"
    SERVICE = "service"


@dataclass(frozen=True, slots=True)
class ProjectionSelfLoop:
    """Structured record of an intra-host transition that collapsed to a self-loop."""

    host_node_id: str
    transition_id: str
    source_asset_id: str
    target_asset_id: str
    source_service_id: str | None
    target_service_id: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class ProjectionCollision:
    """Structured record of a parallel-edge collision collapsed in simple DirectedGraph."""

    source_node_id: str
    target_node_id: str
    selected_transition_id: str
    transition_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.source_node_id, str):
            raise TypeError(f"source_node_id must be a string, got {type(self.source_node_id).__name__}")
        if not self.source_node_id:
            raise ValueError("source_node_id cannot be empty.")

        if not isinstance(self.target_node_id, str):
            raise TypeError(f"target_node_id must be a string, got {type(self.target_node_id).__name__}")
        if not self.target_node_id:
            raise ValueError("target_node_id cannot be empty.")

        if not isinstance(self.selected_transition_id, str):
            raise TypeError(f"selected_transition_id must be a string, got {type(self.selected_transition_id).__name__}")
        if not self.selected_transition_id:
            raise ValueError("selected_transition_id cannot be empty.")

        if isinstance(self.transition_ids, (str, bytes)) or not isinstance(self.transition_ids, (tuple, list)):
            raise TypeError(f"transition_ids must be a tuple or list of strings, got {type(self.transition_ids).__name__}")

        if len(self.transition_ids) < 2:
            raise ValueError("A projection collision requires at least two candidate transitions.")

        seen_ids: set[str] = set()
        for item in self.transition_ids:
            if not isinstance(item, str):
                raise TypeError(f"All candidate transition IDs must be strings, got {type(item).__name__}")
            if not item:
                raise ValueError("Candidate transition ID cannot be empty.")
            if item in seen_ids:
                raise ValueError("transition_ids cannot contain duplicate transition IDs.")
            seen_ids.add(item)

        if self.selected_transition_id not in seen_ids:
            raise ValueError("Selected transition ID must be one of the candidate transition IDs.")

        # Normalize candidate IDs to sorted immutable tuple
        object.__setattr__(self, "transition_ids", tuple(sorted(self.transition_ids)))

    @property
    def suppressed_transition_ids(self) -> tuple[str, ...]:
        """Candidate transition IDs that were not selected for simple graph representation."""
        return tuple(tid for tid in self.transition_ids if tid != self.selected_transition_id)


@runtime_checkable
class RepresentativeTransitionSelector(Protocol):
    """Protocol for selecting a representative transition among parallel edge candidates."""

    def __call__(
        self,
        candidates: tuple[AttackTransition, ...],
        context: Mapping[str, Any],
    ) -> AttackTransition:
        """Select one AttackTransition from candidates."""
        ...


def default_neutral_selector(
    candidates: tuple[AttackTransition, ...],
    context: Mapping[str, Any] | None = None,
) -> AttackTransition:
    """Default neutral, deterministic selection policy for parallel transitions.

    Hierarchy:
    1. Unconditional transitions (condition is None) are preferred over
       conditional transitions.
    2. Alphabetical ordering by transition label (ascending).
    3. Alphabetical tie-breaking by transition_id (ascending).
    """
    if not candidates:
        raise ValueError("candidates tuple cannot be empty.")

    def _sort_key(t: AttackTransition) -> tuple[int, str, str]:
        has_condition = 0 if t.condition is None else 1
        return (has_condition, t.label, t.transition_id)

    sorted_candidates = sorted(candidates, key=_sort_key)
    return sorted_candidates[0]


_CRITICALITY_TO_SENSITIVITY: dict[str, str] = {
    "low": "low",
    "medium": "normal",
    "high": "high",
    "critical": "critical",
}


class GraphProjection:
    """Non-destructive projection adapter mapping domain records to graph models.

    Converts validated M8 domain entities (Assessment, Asset, Host, Service,
    Observation, Evidence, Finding, AttackTransition) into an existing M1
    DirectedGraph, preserving domain identity and metadata.
    """

    def __init__(
        self,
        *,
        graph: DirectedGraph,
        granularity: ProjectionGranularity,
        include_rejected: bool,
        allow_host_self_loops: bool,
        warnings: tuple[str, ...],
        self_loops: tuple[ProjectionSelfLoop, ...],
        collisions: tuple[ProjectionCollision, ...] = (),
        representative_transition_by_edge: Mapping[tuple[str, str], AttackTransition] | None = None,
        selection_policy: RepresentativeTransitionSelector | None = None,
        asset_by_id: dict[str, Asset],
        host_by_id: dict[str, Host],
        host_by_asset_id: dict[str, Host],
        service_by_id: dict[str, Service],
        service_by_asset_id: dict[str, Service],
        finding_by_id: dict[str, Finding],
        evidence_by_id: dict[str, Evidence],
        transition_by_id: dict[str, AttackTransition],
        node_to_asset_id: dict[str, str],
        asset_id_to_node_id: dict[str, str],
        transition_id_to_endpoints: dict[str, tuple[str, str]],
        transitions_by_endpoints: dict[tuple[str, str], list[AttackTransition]],
        transition_findings: dict[str, tuple[Finding, ...]],
        transition_evidence: dict[str, tuple[Evidence, ...]],
        assessment: Assessment | None = None,
    ) -> None:
        self._graph = graph
        self._granularity = granularity
        self._include_rejected = include_rejected
        self._allow_host_self_loops = allow_host_self_loops
        self._warnings = warnings
        self._self_loops = self_loops
        self._collisions = collisions
        self._representative_transition_by_edge = dict(representative_transition_by_edge or {})
        self._selection_policy = selection_policy if selection_policy is not None else default_neutral_selector
        self._asset_by_id = asset_by_id
        self._host_by_id = host_by_id
        self._host_by_asset_id = host_by_asset_id
        self._service_by_id = service_by_id
        self._service_by_asset_id = service_by_asset_id
        self._finding_by_id = finding_by_id
        self._evidence_by_id = evidence_by_id
        self._transition_by_id = transition_by_id
        self._node_to_asset_id = node_to_asset_id
        self._asset_id_to_node_id = asset_id_to_node_id
        self._transition_id_to_endpoints = transition_id_to_endpoints
        self._transitions_by_endpoints = transitions_by_endpoints
        self._transition_findings = transition_findings
        self._transition_evidence = transition_evidence
        self._assessment = assessment

    @classmethod
    def project(
        cls,
        assessment: Assessment,
        assets: Iterable[Asset] = (),
        hosts: Iterable[Host] = (),
        services: Iterable[Service] = (),
        observations: Iterable[Observation] = (),
        evidence: Iterable[Evidence] = (),
        findings: Iterable[Finding] = (),
        transitions: Iterable[AttackTransition] = (),
        *,
        granularity: ProjectionGranularity = ProjectionGranularity.HOST,
        selection_policy: Any = None,
        include_rejected: bool = False,
        allow_host_self_loops: bool = False,
    ) -> GraphProjection:
        """Validate domain records and construct a GraphProjection instance."""
        if selection_policy is not None and not callable(selection_policy):
            raise TypeError(
                f"selection_policy must be callable conforming to RepresentativeTransitionSelector Protocol, got {type(selection_policy).__name__}"
            )
        policy: RepresentativeTransitionSelector = (
            selection_policy if selection_policy is not None else default_neutral_selector
        )

        if not isinstance(include_rejected, bool):
            raise TypeError(
                f"include_rejected must be a boolean, got {type(include_rejected).__name__}"
            )

        if not isinstance(allow_host_self_loops, bool):
            raise TypeError(
                f"allow_host_self_loops must be a boolean, got {type(allow_host_self_loops).__name__}"
            )

        if isinstance(granularity, str) and not isinstance(granularity, ProjectionGranularity):
            try:
                granularity = ProjectionGranularity(granularity)
            except ValueError:
                raise ValueError(
                    f"granularity must be a ProjectionGranularity instance or value, got {granularity!r}"
                )
        elif not isinstance(granularity, ProjectionGranularity):
            raise TypeError(
                f"granularity must be a ProjectionGranularity instance, got {type(granularity).__name__}"
            )

        assets_tuple = tuple(assets)
        hosts_tuple = tuple(hosts)
        services_tuple = tuple(services)
        observations_tuple = tuple(observations)
        evidence_tuple = tuple(evidence)
        findings_tuple = tuple(findings)
        transitions_tuple = tuple(transitions)

        # Enforce cross-record referential integrity via existing domain validator
        validate_security_records(
            assessment=assessment,
            assets=assets_tuple,
            hosts=hosts_tuple,
            services=services_tuple,
            observations=observations_tuple,
            evidence=evidence_tuple,
            findings=findings_tuple,
            transitions=transitions_tuple,
        )

        asset_by_id: dict[str, Asset] = {a.record_id: a for a in assets_tuple}
        host_by_id: dict[str, Host] = {h.record_id: h for h in hosts_tuple}
        host_by_asset_id: dict[str, Host] = {h.asset_id: h for h in hosts_tuple}
        service_by_id: dict[str, Service] = {s.record_id: s for s in services_tuple}
        service_by_asset_id: dict[str, Service] = {s.asset_id: s for s in services_tuple}
        finding_by_id: dict[str, Finding] = {f.record_id: f for f in findings_tuple}
        evidence_by_id: dict[str, Evidence] = {e.record_id: e for e in evidence_tuple}

        # Validate that all specialized assets have corresponding backing records
        for a in assets_tuple:
            if a.asset_type == "host" and a.record_id not in host_by_asset_id:
                raise ValueError(
                    f"Host-backed asset '{a.record_id}' has no corresponding Host record"
                )
            if a.asset_type == "service" and a.record_id not in service_by_asset_id:
                raise ValueError(
                    f"Service-backed asset '{a.record_id}' has no corresponding Service record"
                )

        graph = DirectedGraph()
        warnings: list[str] = []
        self_loops: list[ProjectionSelfLoop] = []
        node_to_asset_id: dict[str, str] = {}
        asset_id_to_node_id: dict[str, str] = {}

        # 1. Map Assets to Nodes
        if granularity == ProjectionGranularity.HOST:
            for a in assets_tuple:
                if a.asset_type == "host":
                    host = host_by_asset_id[a.record_id]
                    sensitivity = _CRITICALITY_TO_SENSITIVITY.get(a.criticality, "normal")
                    node = Node(
                        id=a.record_id,
                        label=host.hostname,
                        node_type="host",
                        is_entry_point="entry_point" in a.tags,
                        is_protected_target="protected_target" in a.tags,
                        sensitivity=sensitivity,
                    )
                    graph.add_node(node)
                    node_to_asset_id[a.record_id] = a.record_id
                    asset_id_to_node_id[a.record_id] = a.record_id
                elif a.asset_type != "service":
                    # Standalone / subnetwork assets
                    sensitivity = _CRITICALITY_TO_SENSITIVITY.get(a.criticality, "normal")
                    node = Node(
                        id=a.record_id,
                        label=a.display_name,
                        node_type=a.asset_type,
                        is_entry_point="entry_point" in a.tags,
                        is_protected_target="protected_target" in a.tags,
                        sensitivity=sensitivity,
                    )
                    graph.add_node(node)
                    node_to_asset_id[a.record_id] = a.record_id
                    asset_id_to_node_id[a.record_id] = a.record_id
        else:
            # SERVICE granularity
            for a in assets_tuple:
                sensitivity = _CRITICALITY_TO_SENSITIVITY.get(a.criticality, "normal")
                if a.asset_type == "host":
                    host = host_by_asset_id[a.record_id]
                    label = host.hostname
                    node_type = "host"
                elif a.asset_type == "service":
                    service = service_by_asset_id[a.record_id]
                    label = service.service_name
                    node_type = "service"
                else:
                    label = a.display_name
                    node_type = a.asset_type

                node = Node(
                    id=a.record_id,
                    label=label,
                    node_type=node_type,
                    is_entry_point="entry_point" in a.tags,
                    is_protected_target="protected_target" in a.tags,
                    sensitivity=sensitivity,
                )
                graph.add_node(node)
                node_to_asset_id[a.record_id] = a.record_id
                asset_id_to_node_id[a.record_id] = a.record_id

        # 2. Map Transitions to Endpoints and Eligibility
        transition_by_id: dict[str, AttackTransition] = {}
        transition_findings: dict[str, tuple[Finding, ...]] = {}
        transition_evidence: dict[str, tuple[Evidence, ...]] = {}
        transition_id_to_endpoints: dict[str, tuple[str, str]] = {}
        transitions_by_endpoints: dict[tuple[str, str], list[AttackTransition]] = {}
        eligible_by_endpoints: dict[tuple[str, str], list[AttackTransition]] = {}

        # Sort transitions deterministically by transition_id for stable warning and loop ordering
        sorted_transitions = sorted(transitions_tuple, key=lambda t: t.transition_id)

        for trans in sorted_transitions:
            transition_by_id[trans.transition_id] = trans
            transition_findings[trans.transition_id] = tuple(
                finding_by_id[fid] for fid in trans.finding_ids if fid in finding_by_id
            )
            transition_evidence[trans.transition_id] = tuple(
                evidence_by_id[eid] for eid in trans.evidence_ids if eid in evidence_by_id
            )

            src_asset = asset_by_id[trans.source_asset_id]
            tgt_asset = asset_by_id[trans.target_asset_id]

            if granularity == ProjectionGranularity.HOST:
                if src_asset.asset_type == "service":
                    src_svc = service_by_asset_id[src_asset.record_id]
                    src_host = host_by_id[src_svc.host_id]
                    source_node = src_host.asset_id
                else:
                    src_svc = None
                    source_node = src_asset.record_id

                if tgt_asset.asset_type == "service":
                    tgt_svc = service_by_asset_id[tgt_asset.record_id]
                    tgt_host = host_by_id[tgt_svc.host_id]
                    target_node = tgt_host.asset_id
                else:
                    tgt_svc = None
                    target_node = tgt_asset.record_id
            else:
                source_node = src_asset.record_id
                target_node = tgt_asset.record_id
                src_svc = service_by_asset_id.get(src_asset.record_id)
                tgt_svc = service_by_asset_id.get(tgt_asset.record_id)

            endpoints = (source_node, target_node)
            transition_id_to_endpoints[trans.transition_id] = endpoints
            transitions_by_endpoints.setdefault(endpoints, []).append(trans)

            # Check intra-host self-loop collapse under HOST granularity
            is_self_loop = (granularity == ProjectionGranularity.HOST and source_node == target_node)
            if is_self_loop:
                host_rec = host_by_asset_id.get(source_node)
                host_name = host_rec.hostname if host_rec else source_node
                self_loop_rec = ProjectionSelfLoop(
                    host_node_id=source_node,
                    transition_id=trans.transition_id,
                    source_asset_id=trans.source_asset_id,
                    target_asset_id=trans.target_asset_id,
                    source_service_id=src_svc.record_id if src_svc else None,
                    target_service_id=tgt_svc.record_id if tgt_svc else None,
                    reason="Collapsed intra-host service transition under HOST granularity",
                )
                self_loops.append(self_loop_rec)
                if not allow_host_self_loops:
                    warnings.append(
                        f"Intra-host transition '{trans.transition_id}' ('{trans.label}') between services "
                        f"'{trans.source_asset_id}' and '{trans.target_asset_id}' collapsed to self-loop on host "
                        f"'{host_name}' ({source_node}); excluded from simple DirectedGraph."
                    )
                    continue
                else:
                    warnings.append(
                        f"Intra-host transition '{trans.transition_id}' ('{trans.label}') between services "
                        f"'{trans.source_asset_id}' and '{trans.target_asset_id}' collapsed to self-loop on host "
                        f"'{host_name}' ({source_node}); included in simple DirectedGraph."
                    )

            # Rejected transition filtering
            if trans.verification_status == VerificationStatus.REJECTED and not include_rejected:
                warnings.append(
                    f"Excluded rejected transition '{trans.transition_id}' ('{trans.label}') from graph projection."
                )
                continue

            eligible_by_endpoints.setdefault(endpoints, []).append(trans)

        # 3. Resolve parallel transitions per edge and construct DirectedGraph
        collisions: list[ProjectionCollision] = []
        representative_transition_by_edge: dict[tuple[str, str], AttackTransition] = {}

        # Iterate over endpoints in deterministic sorted order
        for endpoints in sorted(eligible_by_endpoints.keys()):
            u, v = endpoints
            candidates = tuple(sorted(eligible_by_endpoints[endpoints], key=lambda t: t.transition_id))

            if len(candidates) == 1:
                selected = candidates[0]
                representative_transition_by_edge[endpoints] = selected
                graph.add_edge(
                    u,
                    v,
                    condition=selected.condition,
                    weakness=selected.weakness,
                    label=selected.label,
                )
            else:
                context: dict[str, Any] = {
                    "source_node_id": u,
                    "target_node_id": v,
                    "granularity": granularity,
                }
                try:
                    selected = policy(candidates, context)
                except Exception as err:
                    raise RuntimeError(
                        f"Selection policy failed for endpoints '{u}' -> '{v}': {err}"
                    ) from err

                if not any(selected is c for c in candidates):
                    raise ValueError(
                        f"Selection policy selected transition '{getattr(selected, 'transition_id', selected)}' "
                        f"which is not an existing candidate instance from the collision group: "
                        f"{[c.transition_id for c in candidates]}"
                    )

                collision = ProjectionCollision(
                    source_node_id=u,
                    target_node_id=v,
                    selected_transition_id=selected.transition_id,
                    transition_ids=tuple(c.transition_id for c in candidates),
                )
                collisions.append(collision)
                representative_transition_by_edge[endpoints] = selected
                graph.add_edge(
                    u,
                    v,
                    condition=selected.condition,
                    weakness=selected.weakness,
                    label=selected.label,
                )

                suppressed_str = ", ".join(f"'{tid}'" for tid in collision.suppressed_transition_ids)
                warnings.append(
                    f"Parallel transitions collapsed between '{u}' and '{v}': "
                    f"selected '{selected.transition_id}', suppressed {suppressed_str}."
                )

        return cls(
            graph=graph,
            granularity=granularity,
            include_rejected=include_rejected,
            allow_host_self_loops=allow_host_self_loops,
            warnings=tuple(warnings),
            self_loops=tuple(self_loops),
            collisions=tuple(collisions),
            representative_transition_by_edge=representative_transition_by_edge,
            selection_policy=policy,
            asset_by_id=asset_by_id,
            host_by_id=host_by_id,
            host_by_asset_id=host_by_asset_id,
            service_by_id=service_by_id,
            service_by_asset_id=service_by_asset_id,
            finding_by_id=finding_by_id,
            evidence_by_id=evidence_by_id,
            transition_by_id=transition_by_id,
            node_to_asset_id=node_to_asset_id,
            asset_id_to_node_id=asset_id_to_node_id,
            transition_id_to_endpoints=transition_id_to_endpoints,
            transitions_by_endpoints=transitions_by_endpoints,
            transition_findings=transition_findings,
            transition_evidence=transition_evidence,
            assessment=assessment,
        )

    # --- Properties ---

    @property
    def graph(self) -> DirectedGraph:
        """Return the projected simple DirectedGraph."""
        return self._graph

    @property
    def granularity(self) -> ProjectionGranularity:
        """Return the active projection granularity."""
        return self._granularity

    @property
    def include_rejected(self) -> bool:
        """Return whether rejected transitions are included in the graph."""
        return self._include_rejected

    @property
    def allow_host_self_loops(self) -> bool:
        """Return whether intra-host collapsed self-loops are allowed in the graph."""
        return self._allow_host_self_loops

    @property
    def warnings(self) -> tuple[str, ...]:
        """Return all diagnostic warning messages emitted during projection."""
        return self._warnings

    @property
    def self_loops(self) -> tuple[ProjectionSelfLoop, ...]:
        """Return structured records of all intra-host collapsed transitions."""
        return self._self_loops

    @property
    def collisions(self) -> tuple[ProjectionCollision, ...]:
        """Return structured records of all parallel-edge collisions."""
        return self._collisions

    @property
    def selection_policy(self) -> RepresentativeTransitionSelector:
        """Return the selection policy used during projection."""
        return self._selection_policy

    @property
    def asset_by_id(self) -> Mapping[str, Asset]:
        """Return mapping of asset_id to Asset records."""
        return self._asset_by_id

    @property
    def host_by_id(self) -> Mapping[str, Host]:
        """Return mapping of host_id to Host records."""
        return self._host_by_id

    @property
    def service_by_asset_id(self) -> Mapping[str, Service]:
        """Return mapping of service asset_id to Service records."""
        return self._service_by_asset_id

    @property
    def assessment(self) -> Assessment | None:
        """Return the Assessment record associated with this projection, or None."""
        return self._assessment

    @property
    def assessment_id(self) -> str | None:
        """Return the assessment record ID for this projection."""
        if self._assessment is not None:
            return self._assessment.record_id
        if self._asset_by_id:
            first_asset = next(iter(self._asset_by_id.values()))
            return first_asset.assessment_id
        return None

    # --- Public Lookup Methods ---

    def get_collision(self, source_node: str, target_node: str) -> ProjectionCollision | None:
        """Return the ProjectionCollision record for an edge, or None if no collision occurred."""
        for c in self._collisions:
            if c.source_node_id == source_node and c.target_node_id == target_node:
                return c
        return None

    def get_asset(self, node_id: str) -> Asset:
        """Return the Asset record corresponding to a graph node ID.

        Raises:
            KeyError: If node_id is not present in projected graph nodes.
        """
        if node_id not in self._node_to_asset_id:
            raise KeyError(f"unknown graph node: {node_id}")
        return self._asset_by_id[self._node_to_asset_id[node_id]]

    def get_node_id(self, asset_id: str) -> str | None:
        """Return the corresponding graph Node ID, or None if not projected as a node."""
        return self._asset_id_to_node_id.get(asset_id)

    def get_transition(self, transition_id: str) -> AttackTransition:
        """Return an AttackTransition by its unique transition_id.

        Raises:
            KeyError: If transition_id is not found in projection metadata.
        """
        if transition_id not in self._transition_by_id:
            raise KeyError(f"unknown transition: {transition_id}")
        return self._transition_by_id[transition_id]

    def get_service_for_asset(self, asset_id: str) -> Service | None:
        """Return the Service record associated with a service asset, or None."""
        return self._service_by_asset_id.get(asset_id)

    def get_host_for_asset(self, asset_id: str) -> Host | None:
        """Return the Host record associated with a host asset, or None."""
        return self._host_by_asset_id.get(asset_id)

    def get_findings_for_transition(
        self, transition_id: str
    ) -> tuple[Finding, ...]:
        """Return all Finding records supporting the specified transition."""
        if transition_id not in self._transition_by_id:
            raise KeyError(f"unknown transition: {transition_id}")
        return self._transition_findings.get(transition_id, ())

    def get_evidence_for_transition(
        self, transition_id: str
    ) -> tuple[Evidence, ...]:
        """Return all Evidence records supporting the specified transition."""
        if transition_id not in self._transition_by_id:
            raise KeyError(f"unknown transition: {transition_id}")
        return self._transition_evidence.get(transition_id, ())

    def get_transitions_between(
        self, source_node: str, target_node: str
    ) -> tuple[AttackTransition, ...]:
        """Return all transitions mapping to the endpoint pair (source_node, target_node)."""
        return tuple(self._transitions_by_endpoints.get((source_node, target_node), ()))

    def get_representative_transition(
        self, source_node: str, target_node: str
    ) -> AttackTransition | None:
        """Return the representative transition selected for an edge in the simple graph."""
        return self._representative_transition_by_edge.get((source_node, target_node))

    def to_multigraph(self) -> MultiDirectedGraph:
        """Return a transition-preserving multigraph projection.

        Unlike :attr:`graph`, this projection does not apply representative
        selection. Every eligible transition is retained as a keyed edge.
        """
        multigraph = MultiDirectedGraph(
            self._graph.get_node(node_id) for node_id in self._graph.node_ids()
        )
        for transition_id in sorted(self._transition_by_id):
            transition = self._transition_by_id[transition_id]
            if (
                transition.verification_status == VerificationStatus.REJECTED
                and not self._include_rejected
            ):
                continue

            source_node, target_node = self._transition_id_to_endpoints[transition_id]
            if (
                self._granularity == ProjectionGranularity.HOST
                and source_node == target_node
                and not self._allow_host_self_loops
            ):
                continue

            multigraph.add_edge(
                source_node,
                target_node,
                transition_id,
                condition=transition.condition,
                weakness=transition.weakness,
                label=transition.label,
            )
        return multigraph


__all__ = [
    "GraphProjection",
    "ProjectionCollision",
    "ProjectionGranularity",
    "ProjectionSelfLoop",
    "RepresentativeTransitionSelector",
    "default_neutral_selector",
]
