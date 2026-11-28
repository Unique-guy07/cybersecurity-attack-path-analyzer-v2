# M13 — Risk Scoring and Prioritization

**Revision:** Revision 7 (incorporates owner-approved path-view corrections; preserves Revision 6 baseline and history)
**Status:** Approved architecture and implementation specification (Revision 7)
**Date:** November 2026
**Normative Path-View Reference:** `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` is the authoritative normative specification for `score_attack_path()` lifecycle precedence, component-view resolution, diagnostic-only vs. numeric path scoring, rejected-path handling, secondary diagnostic tags, provenance, and `m13-v2` versioning.
**Scope:** Architecture and implementation specification for M13. Revision 6 remains the historical baseline; Revision 7 resolves path-view composition conflicts in §§2.3.5–2.3.6 and §8.3 without modifying unrelated M8–M13 contracts.

## 1. Purpose and non-goals

M13 adds an opt-in, deterministic, immutable, offline risk-analysis layer over
the existing M8–M12 records. It calculates separate severity, asset context,
exposure, feasibility, impact, confidence, verification, freshness, and
uncertainty dimensions. It does not turn a graph path into proof of compromise,
does not infer a successful scan from no findings, and does not modify any
M8–M12 model or lifecycle status.

Only `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` is in scope for this
correction. No M13 source or test implementation may begin until this plan is
independently approved.

## 2. Source-contract audit

### 2.1 Records actually available

The following contracts were inspected in the repository. Names below are
exact source names, not proposed aliases. The source files are
`src/attack_path_analyzer/security_models.py`,
`src/attack_path_analyzer/security_serialization.py`,
`src/attack_path_analyzer/graph_projection.py`,
`src/attack_path_analyzer/attack_transitions/models.py`,
`src/attack_path_analyzer/attack_transitions/evaluator.py`,
`src/attack_path_analyzer/attack_transitions/eligibility.py`,
`src/attack_path_analyzer/attack_transitions/synthesizer.py`,
`src/attack_path_analyzer/attack_transitions/path_tracer.py`,
`src/attack_path_analyzer/discovery/synthesizer.py`, and
`src/attack_path_analyzer/host_assessment/synthesizer.py`.

| Model | Exact fields and types verified | Enums, relationships, validation, and public APIs | M13 usage and limitation |
|---|---|---|---|
| `Assessment` | `record_id: str`, `name: str`, `authorization_scope: tuple[str, ...]`, `operator: str`, `created_at: datetime`, optional `completed_at: datetime`, `domain_schema_version: str`, `status: str`, frozen JSON `config: Mapping[str, Any]`; `assessment_id` property aliases `record_id` | UUIDv4 identity, UTC timestamps, non-empty scope, allowed assessment status; frozen slotted dataclass | Assessment identity, timestamps, config provenance, and scope are summary inputs. Scope is not per-asset completion proof. |
| `Asset` | `record_id`, `assessment_id`, `asset_type`, `display_name`, `criticality`, `domain_schema_version`, `environment`, `tags: tuple[str, ...]` | `asset_type ∈ {host, service, subnetwork}`; criticality ∈ `{low, medium, high, critical}`; UUID/reference checks; frozen slotted dataclass | Criticality supplies `A`. Asset type drives projection. |
| `Host` | `record_id`, `assessment_id`, `asset_id`, `hostname`, `platform_family`, `domain_schema_version`, optional `os_summary` | `Host.asset_id` references a host `Asset`; `Service.host_id` references `Host.record_id`; platform enum is a string allow-list; frozen slotted dataclass | Parent resolution uses `Host.record_id` then `Host.asset_id`; host address is not a Host field. |
| `Service` | `record_id`, `assessment_id`, `asset_id`, `host_id`, `service_name`, `protocol`, `port_number`, `domain_schema_version`, optional `product`, `version` | protocol ∈ `{tcp, udp}`, port 1–65535; service asset and host references validated; frozen slotted dataclass | Exact service attribution can use protocol and port. A `port_state` observation has no service ID, so multiple matching services are ambiguous and fail closed. |
| `Observation` | `observation_id: str` plus `record_id` property, `assessment_id`, `asset_id`, `observation_type: str`, frozen JSON `observed_value: Any`, `provenance_source`, `collected_at`, `authentication_mode`, `confidence`, `evidence_ids: tuple[str, ...]`, `domain_schema_version` | `AuthenticationMode ∈ {unauthenticated, authenticated, unknown}`; `ConfidenceLevel ∈ {low, medium, high, unknown}`; evidence IDs and assessment/asset references validated; no verification/lifecycle field exists | Exposure, freshness, conflict, and provenance input. M13 never assigns `VERIFIED`, `UNVERIFIED`, or `REJECTED` to an observation. |
| `Evidence` | `evidence_id` plus `record_id`, `assessment_id`, `source_type`, `collected_at`, SHA-256 `digest`, `content_ref`, `retention_class`, optional `excerpt`, `domain_schema_version` | retention class allow-list; digest, UTC time, assessment, and non-secret content references validated; no verification/lifecycle field exists | Integrity/provenance only. M13 never assigns a lifecycle status to Evidence. |
| `Finding` | `finding_id` plus `record_id`, `assessment_id`, `subject_asset_ids: tuple[str, ...]`, `title`, `explanation`, `evidence_type`, `confidence`, `verification_status`, `created_at`, `supporting_observation_ids: tuple[str, ...]`, `evidence_ids: tuple[str, ...]`, `severity`, `finding_type`, `domain_schema_version` | `EvidenceType`, `ConfidenceLevel`, `VerificationStatus`; non-empty subject/observation/evidence references; categorical severity and finding-type allow-lists; frozen slotted dataclass | Finding verification and confidence are independent. No numeric CVSS field exists in `Finding`; M13 must not parse explanation/excerpt as authoritative score input. |
| `AttackTransition` | `transition_id`/`record_id`, `assessment_id`, `source_asset_id`, `target_asset_id`, `label`, optional string `condition`, optional `weakness`, `evidence_type`, `evaluation_status`, `verification_status`, `confidence`, `finding_ids: tuple[str, ...]`, `evidence_ids: tuple[str, ...]`, `domain_schema_version` | `EvidenceType`, `TransitionEvaluationStatus`, `VerificationStatus`, `ConfidenceLevel`; endpoint, linked finding/evidence, condition syntax, UUID, and assessment references validated; frozen slotted dataclass | There is **no `observation_ids` field**. Transition observations are derived only through `finding_ids → Finding.supporting_observation_ids`, or absent for a findingless transition. Transition verification, evaluation, confidence, and evidence integrity remain separate. |
| `PathHop` | `source_node_id`, `target_node_id`, `representative_transition: AttackTransition`, `alternative_transitions: tuple[AttackTransition, ...]`, `supporting_findings: tuple[Finding, ...]`, `supporting_evidence: tuple[Evidence, ...]` | Endpoint non-empty/distinct checks and immutable tuple normalization; alternatives are records, not direct transition-observation links | Representative transition drives path aggregation. Alternatives are provenance/diagnostic inputs and never silently replace the representative. |
| `TraceableAttackPath` | `path_id`, `assessment_id`, ordered `node_ids: tuple[str, ...]`, ordered `hops: tuple[PathHop, ...]`, derived `evaluation_status`, `verification_status`, `overall_confidence`, booleans `is_structural_only`, `is_conditionally_feasible`, `is_hypothetical`, `all_hops_verified`, `path_verified=False`, `is_projection_validated=False` | M12 derives aggregates from representative hops, requires non-empty chained path, and rejects `path_verified=True`; `PathTracer.create_validated_path()` and `validate_path_for_pipeline_acceptance()` are public | M13 consumes these exact values and never turns hop verification into path verification. |
| `LoadedAssessmentBundle` | frozen slotted fields: `assessment`, tuples of `assets`, `hosts`, `services`, `observations`, `evidence`, `findings`, `transitions`, and `serialization_schema_version`, `input_schema_version`, `domain_schema_version`, `report_schema_version`; `__getitem__` supports field-name access | Constructed by `load_assessment_bundle()` after `deserialize_assessment_bundle()` and `validate_security_records()`; canonical bundle serialization is public | Summary APIs accept this exact bundle. It contains no collector completion, exclusion, or coverage-attestation record. |

The source validator `validate_security_records()` enforces one assessment,
unique record IDs, asset type/backing-record relationships, service-to-host
references, observation evidence references, finding subject/observation/
evidence references, and transition endpoint/finding/evidence references. It
does **not** enforce that a transition's linked finding subjects match its
target, that a `port_state` identifies one service, or that an observation or
evidence record is verified. M13 performs those additional checks and fails
closed when they cannot be established.

That last check is a support-integrity check, not a missing lifecycle field:
`Observation` and `Evidence` have no verification or rejection state in the
source contract. An observation is valid support only when it exists, belongs
to the assessment, resolves to the required asset, has a valid observation
structure, and has valid evidence references. Evidence is valid support only
when it exists, belongs to the assessment, satisfies its digest/content-ref
contract, and passes the actual `Evidence` validation. Missing references,
duplicate references inside a source structure, cross-assessment references,
malformed, or inconsistent records are invalid or unresolved support; they are
never converted into a lifecycle status or into verified support. Valid
observation/evidence support can affect a
score and its provenance, but cannot independently establish verification of a
`Finding` or `AttackTransition`.

Verified callable signatures used by M13 are: `GraphProjection.project(
assessment, assets=(), hosts=(), services=(), observations=(), evidence=(),
findings=(), transitions=(), *, granularity=ProjectionGranularity.HOST,
selection_policy=None, include_rejected=False, allow_host_self_loops=False)`;
`GraphProjection.get_node_id(asset_id) -> str | None`;
`GraphProjection.get_asset(node_id) -> Asset` (raises `KeyError` for a missing
projected node); `GraphProjection.get_transition(transition_id) ->
AttackTransition`; `GraphProjection.get_findings_for_transition(transition_id)
-> tuple[Finding, ...]`; `GraphProjection.get_evidence_for_transition(
transition_id) -> tuple[Evidence, ...]`; `security_models.evaluate_transition_condition(
transition, context=None, known_variables=None, closed_world=False) ->
AttackTransition` from `security_models.py`;
`security_models.evaluate_transition_status(transition, context=None,
known_variables=None, closed_world=False) -> TransitionEvaluationStatus`;
`attack_transitions.evaluator.evaluate_transition_condition(transition,
context=None, *, closed_world=False, empirical_facts=None) ->
TransitionEvaluationStatus`; and
`attack_transitions.evaluator.evaluate_transition(transition, context=None, *,
closed_world=False, empirical_facts=None) -> AttackTransition`;
`resolve_projected_endpoints(transition, granularity, asset_by_id, host_by_id,
service_by_asset_id) -> tuple[str, str]`; and
`validate_path_structural_integrity(node_ids, hops, granularity, asset_by_id,
host_by_id, service_by_asset_id, graph=None, projection=None) -> None`.
M13 calls only public projection members; it does not use private projection
maps. Existing path deserialization's private-map access is an M12 behavior,
not an M13 contract.

M12 evaluation returns `CONDITIONS_SATISFIED`, `CONDITIONS_NOT_SATISFIED`, or
`EVALUATION_INCOMPLETE` (with `NOT_EVALUATED` retained when no evaluation has
run) and `evaluate_transition()` changes only `evaluation_status`; it does not
change `verification_status`, `confidence`, or `evidence_type`. M12 path
aggregation uses representative hops for evaluation/verification/confidence,
retains alternatives for structural provenance, and enforces
`path_verified=False`.

`Finding.severity` is categorical (`informational`, `low`, `medium`, `high`,
`critical`). M11 may use CVSS while synthesizing that category, but the current
M8 bundle does not retain a numeric CVSS value. M13 therefore must not parse
free-text `Finding.explanation` or `Evidence.excerpt` as an authoritative
numeric CVSS source. A future typed adapter may add a validated numeric source;
that is outside this plan and cannot be assumed by core APIs. The M11
`VulnerabilityRecord`, `VulnerabilityMatch`, and related provider/cache records
are not fields of `LoadedAssessmentBundle`; their effect on M13 is represented
only by the synthesized M8 `Finding` and `Evidence` fields above. M13 does not
claim to detect a mutation in an M11 record that is not supplied to a scoring
API or reflected in those M8 records. M12's `CandidateTransition` may carry
supporting observation IDs during synthesis, but those IDs are not fields of
the synthesized `AttackTransition`; M13 must not recover them as though they
were persisted transition relationships.

### 2.2 Exact `GraphProjection` contract

`GraphProjection.project()` validates the supplied records before construction.
Its public members used by M13 are `graph`, `granularity`, `include_rejected`,
`allow_host_self_loops`, `warnings`, `self_loops`, `collisions`,
`asset_by_id`, `host_by_id`, `service_by_asset_id`, `assessment`,
`assessment_id`, `get_asset(node_id)`, `get_node_id(asset_id)`,
`get_transition(transition_id)`, `get_service_for_asset(asset_id)`,
`get_host_for_asset(asset_id)`, `get_findings_for_transition(transition_id)`,
`get_evidence_for_transition(transition_id)`, `get_transitions_between(source,
target)`, `get_representative_transition(source, target)`, and `to_multigraph()`.

The construction details are material:

1. `asset_by_id` is keyed by `Asset.record_id`.
2. `service_by_asset_id` is keyed by `Service.asset_id`, which is the service
   asset's `record_id`; its value is a `Service` whose `host_id` is a host
   record ID.
3. `host_by_id` is keyed by `Host.record_id`; the parent host asset ID is
   `host_by_id[service.host_id].asset_id`.
4. The private construction map `node_to_asset_id` maps projected graph node
   IDs to resolved asset IDs. It is not a public M13 API. The public
   `get_asset(node_id)` performs the same resolution and raises `KeyError` when
   the ID is not a projected graph node.
5. The private `asset_id_to_node_id` map is exposed only through
   `get_node_id(asset_id)`, which returns `None` when an asset is not a node in
   the active projection. In HOST projection a service asset normally returns
   `None`.
6. The private `transition_id_to_endpoints` map stores each original transition
   ID to its projected `(source_node_id, target_node_id)` pair. M13 does not
   access it. It reproduces the mapping from the public records and validates
   the result against the graph and `get_representative_transition()`.
7. Under SERVICE granularity every asset, including service assets, is a graph
   node with the same ID as its `Asset.record_id`.
8. Under HOST granularity service endpoints are replaced with their parent host
   asset IDs. Intra-host service transitions can be recorded as
   `ProjectionSelfLoop` and omitted from the simple graph when
   `allow_host_self_loops=False`. Parallel eligible transitions are represented
   by one selected transition in the simple graph and all eligible transitions
   in `to_multigraph()`; `ProjectionCollision` retains the candidate and
   selected transition IDs.
9. `include_rejected=False` excludes rejected transitions from graph edges, but
   the transition may still be present in projection metadata. A rejected
   transition is never accepted-risk evidence merely because it is available
   in metadata.

There is no public `host_by_asset_id`, public `node_to_asset_id`, or public
`transition_id_to_endpoints` contract. M13 must not invent or call any of
those names.

Projection inclusion and `include_rejected` apply to lifecycle-bearing graph
records, especially `AttackTransition`; they do not create verification or
rejection fields for `Observation` or `Evidence`. M13 validates those records
only as assessment-scoped support using the source-contract rules in 2.1.

### 2.3 One canonical identifier-resolution procedure

The following procedure is normative and is used by finding, transition, path,
and assessment APIs.

#### 2.3.1 `resolve_asset_for_node(projection, node_id)`

1. Validate that `projection` is a `GraphProjection` and that its
   `assessment_id` is present.
2. Call `projection.get_asset(node_id)`. Never pass an original service asset
   ID to this call merely because a transition targets that service.
3. If `KeyError` is raised, raise `MissingProjectedGraphNodeError` containing
   the node ID, projection assessment ID, and granularity.
4. Validate that the returned asset has the projection assessment ID. A
   mismatch raises `CrossAssessmentMappingError`.
5. Return `(node_id, asset.record_id, asset)`. The second value is the resolved
   projected asset ID and is the only target ID used for path-score lookup.

#### 2.3.2 `resolve_original_asset_to_projected_node(projection, asset_id)`

1. Validate `asset_id` in `projection.asset_by_id` and validate its assessment;
   an absent asset raises `MissingResolvedAssetError` and an assessment mismatch
   raises `CrossAssessmentMappingError`.
2. For `ProjectionGranularity.SERVICE`, every asset is a node with the exact
   node ID `asset_id`. Require `projection.get_node_id(asset_id) == asset_id`,
   then call `projection.get_asset(asset_id)` and require the returned asset's
   `record_id == asset_id` and its assessment equals `projection.assessment_id`.
   `None`, a different node ID, a missing node, or a different asset raises
   `MissingProjectedGraphNodeError` or `InconsistentEndpointMappingError`.
3. For `ProjectionGranularity.HOST` and a non-service asset, apply the same
   exact-node checks. A host or standalone asset must resolve to its own
   `asset_id`; no alternative node ID is accepted.
4. For `ProjectionGranularity.HOST` and a service asset, resolve
   `projection.service_by_asset_id[asset_id]`. A missing, duplicate, or
   cross-assessment service mapping raises `MissingServiceHostMappingError` or
   `CrossAssessmentMappingError`.
5. Resolve `service.host_id` through `projection.host_by_id`. Require the host
   assessment to equal the projection assessment, require `host.asset_id` to
   exist in `projection.asset_by_id`, and require that asset's type to be
   `host`. Any failure raises `MissingServiceHostMappingError` or
   `CrossAssessmentMappingError`.
6. Require `projection.get_node_id(host.asset_id) == host.asset_id` **exactly**.
   `None` or a different node ID raises `MissingProjectedGraphNodeError`; the
   plan has no "usable node ID" fallback.
7. Call `projection.get_asset(host.asset_id)` and require the returned asset to
   be that exact host asset, with matching `record_id`, assessment, and type.
   A different asset raises `InconsistentEndpointMappingError` or
   `AmbiguousEndpointMappingError`.

The returned record is
`(original_asset_id, projected_node_id, resolved_asset_id, resolved_asset)`.
The original service asset ID is retained in provenance even when the resolved
asset is the parent host.

#### 2.3.3 `resolve_transition_endpoint(projection, transition, role)`

Use `transition.source_asset_id` or `transition.target_asset_id` according to
`role`, then apply 2.3.2. Validate the transition, endpoint asset, parent
service/host records, and projection all belong to the same assessment. An
endpoint whose original asset cannot be mapped raises
`UnresolvedEndpointMappingError`; a mapping with more than one possible parent
or a disagreement between independently derived node IDs raises
`AmbiguousEndpointMappingError`.

The endpoint contract is identical for source and target: the original ID is
read from the selected role, SERVICE projection resolves it to the same asset
ID, and HOST projection resolves a service to exactly its parent host asset ID.
The transition score keeps `original_endpoint_asset_id` and
`endpoint_role`, while `context_asset_id` is the resolved projected asset ID.
Path node resolution uses `resolve_asset_for_node()` only; it never reuses the
original service ID for a host node. Finding subject resolution uses the same
procedure, and BusinessImpactInput association uses the resolved context ID as
its canonical key while retaining the original subject in provenance.

#### 2.3.4 Finding subject resolution

`score_finding()` scores one `(finding, context_asset_id)` pair at a time and
returns the per-view score tuple described in Section 3.3. Context behavior is
exact:

1. A finding with exactly one subject asset and omitted `context_asset_id`
   infers that sole subject. This is the only implicit context selection.
2. A finding with multiple subject assets and omitted context raises
   `AmbiguousSubjectContextError`; M13 never selects the first or otherwise
   arbitrary subject.
3. An explicit context is valid only when it corresponds to exactly one
   subject under the active projection. With no projection it must equal the
   original subject asset ID. With SERVICE projection it must be the exact
   projected subject node. With HOST projection a service subject must resolve
   by 2.3.2 to its parent host node; the service ID is never sent to
   `get_asset()`.
4. An explicit service asset ID used as a HOST graph node raises
   `MissingProjectedGraphNodeError` or `UnresolvedSubjectAssetError`, depending
   on whether the failure is node membership or subject association.
5. A host or standalone subject resolves to its own projected node. Missing,
   ambiguous, or cross-assessment service/host/asset mappings raise the
   explicit errors in Section 2.5.

#### 2.3.5 Exact path-score key

For every `PathHop` whose component score is required by `score_attack_path()`
(see 2.3.6 and `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` §§2–3):

```text
(_, resolved_target_asset_id, _) = resolve_asset_for_node(
    projection, hop.target_node_id
)
lookup_key = (hop.representative_transition.transition_id,
              resolved_target_asset_id,
              requested_view)
target_score = transition_scores[lookup_key]
```

The score must have the same transition ID, `score_view == requested_view`,
`endpoint_role == "target"`, `context_asset_id == resolved_target_asset_id`,
projection assessment ID, and granularity. A missing required key raises
`MissingPathComponentViewError` (or `MissingTransitionScoreError` /
`InconsistentEndpointMappingError` on endpoint/granularity mismatch). No API
may use a service asset ID in this lookup when the path node is a host node.
The old two-field key is obsolete; the view is part of the key because Option A
produces distinct scores.

#### 2.3.6 Deterministic path component-view composition (Revision 7)

The three-field key is the only direct lookup. Under Revision 7 (normative
details in `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md`), `score_transition()`
lifecycle contracts remain unchanged and cross-view component scores are never
fabricated or silently substituted:

| Requested path view | Representative state condition | Component resolution and numeric vs. diagnostic-only rule | Path-level consequence |
|---|---|---|---|
| `potential_unverified` | All representatives `CONDITIONS_SATISFIED`, non-rejected, non-modeled | Exact `potential_unverified` for every hop; sole permitted fallback is `accepted` when that transition is `VERIFIED`, non-rejected, non-scenario, with no rejected/invalid support (`actual_view=accepted`, `fallback_reason=verified_component_evidence`). | Numerical bottleneck aggregation. Dimension incompleteness (`UNKNOWN`/`BOUNDED`) sets `technical_score_status=incomplete`/`bounded` on this single record; no duplicate `potential_incomplete` record is emitted. |
| `potential_incomplete` (all-incomplete) | All representatives `EVALUATION_INCOMPLETE` (or mixed `EVALUATION_INCOMPLETE` + `NOT_EVALUATED`), none rejected/modeled/blocked | Exact `potential_incomplete` for every hop. No fallback. | Numerical bottleneck aggregation (`bounded` or `incomplete` interval); `verification_status=UNVERIFIED`; diagnostic bucket only. |
| `potential_incomplete` (mixed satisfied + incomplete) | Mixed `CONDITIONS_SATISFIED` + `EVALUATION_INCOMPLETE`/`NOT_EVALUATED`, none rejected/modeled/blocked | Exact `potential_incomplete` for incomplete/not-evaluated hop(s) only; do not substitute `accepted`/`potential_unverified` scores. | **Diagnostic-only** record (`None..None` bounds, `technical_score_status=unavailable`, `technical_risk_band=unavailable`, `numeric_result_kind="unavailable"`), preserving all representative IDs and per-hop `path_state:...` tags. |
| `blocked` (all-blocked) | All representatives `CONDITIONS_NOT_SATISFIED`, none rejected/modeled | Exact `blocked` for every hop. No fallback. | Numerical bottleneck aggregation (`0.0..0.0`, `complete`); retains `path.verification_status`. |
| `blocked` (mixed) | Mixed `CONDITIONS_NOT_SATISFIED` + satisfied/incomplete/not-evaluated, none rejected/modeled | Exact `blocked` for `CONDITIONS_NOT_SATISFIED` hop(s) only; do not substitute non-blocked hop scores. | **Diagnostic-only** record (`None..None` bounds, `technical_score_status=unavailable`, `technical_risk_band=unavailable`, `numeric_result_kind="unavailable"`), preserving secondary `path_state:...` tags. |
| `structural` | All representatives `NOT_EVALUATED`, none rejected/modeled | Do not substitute `potential_incomplete` scores into numeric `structural` aggregation. | **Diagnostic-only** record (`None..None` bounds, `technical_score_status=unavailable`, `technical_risk_band=unavailable`, `numeric_result_kind="unavailable"`), retaining `path.verification_status` and all representative IDs. |
| `scenario` | At least one representative `MODELED`, none rejected | Always diagnostic-only: do not substitute non-scenario scores and never numerically aggregate `scenario` components even if supplied for every hop. | **Diagnostic-only** record (`None..None` bounds, `technical_score_status=unavailable`, `technical_risk_band=unavailable`, `numeric_result_kind="unavailable"`, `verification_status=UNVERIFIED`), preserving `route_transition_ids` and secondary `path_state:...` tags. |
| `rejected` | At least one representative `verification_status=REJECTED` | Exact `rejected` component scores **only** for representatives whose `verification_status == REJECTED`; never fabricate `rejected` for non-rejected hops. | **Diagnostic-only** record (`None..None` bounds, `technical_score_status=ineligible`, `technical_risk_band=ineligible`, `numeric_result_kind="ineligible"`, `verification_status=REJECTED`, `accepted_eligible=False`). |
| `accepted` | `path_verified=True` (impossible in M12) | `accepted` for every hop if a future verified-path contract permits it. | Current M12 paths (`path_verified=False`) never emit `accepted`. |

Every path score records `route_transition_ids` (all representative IDs),
`component_score_ids` and sorted `component_score_views` (only actually
resolved components), `component_view_fallbacks` (when `potential_unverified`
uses `accepted`), `rejected_route_ids` (rejected alternative IDs),
`uncertainty_flags` (`path_state:...` per-hop diagnostics), and
`path_level_eligibility_reason="path_verified_false"`. Missing required
components or any `invalid_support_record_ids` fail closed with
`MissingPathComponentViewError`. Rejected alternatives are retained in
canonical path provenance (`source_content_digest(path)`) and `rejected_route_ids`
but never select, replace, or promote a representative component.

### 2.4 Canonical behavior of the four public operations

| Operation | Required mapping behavior | Accepted evidence of resolution |
|---|---|---|
| `score_finding()` | Resolve the subject context by 2.3.4. Derive service exposure from its parent host observations in HOST projection, while retaining the original service ID. Emit one `RiskScore` per applicable view. | Every per-view `RiskScore.attributed_asset_ids` and provenance contain the original subject; HOST service scores also contain the parent host. |
| `score_transition()` | Resolve the selected source or target endpoint by 2.3.3. Score the endpoint in the resolved asset context. | `context_asset_id` is the projected resolved asset ID; `original_endpoint_asset_id` is retained. |
| `score_attack_path()` | Resolve every node with `get_asset()`, retrieve the exact per-view key in 2.3.5, and apply only the recorded fallback in 2.3.6. Representative transition identity must match the score. | Every per-view path result has target scores whose resolved target IDs equal the path target nodes' resolved IDs, with requested/actual view provenance. |
| `build_assessment_risk_summary()` | Validate all scores, bundle records, paths, and projection against one assessment ID; use the same endpoint and subject resolver before aggregation. | Any cross-assessment, missing, or ambiguous mapping fails before a summary is returned. |

### 2.5 Explicit mapping errors

M13 defines these exception classes (all subclasses of `ValueError`, except
where noted) with stable error codes in their serialized form:

`MissingServiceHostMappingError`, `MissingProjectedGraphNodeError`,
`MissingResolvedAssetError`, `CrossAssessmentMappingError`,
`AmbiguousEndpointMappingError`, `UnresolvedEndpointMappingError`,
`UnresolvedSubjectAssetError`, `AmbiguousSubjectContextError`,
`InconsistentEndpointMappingError`, `MissingTransitionScoreError`,
`MissingPathComponentViewError`, `ImpactSubjectMappingError`, and
`DuplicateBusinessImpactError`.

The source `GraphProjection.project()` normally rejects a missing `Service` or
parent `Host` before it can be constructed. The M13 tests still exercise the
resolution errors with a deliberately malformed test double or a projection
whose mapping is removed after construction; this verifies M13's fail-closed
boundary instead of treating source-construction validation as a scoring
guarantee.

## 3. Lifecycle eligibility and finding feasibility

### 3.1 Independent concepts

M13 stores two distinct results:

1. **Numerical feasibility** `F_numeric`: what transition evaluation says about
   the modeled condition. It may be `1.00`, `0.00`, a bounded interval, or
   unknown.
2. **Eligibility/provenance** `F_eligibility`: which lifecycle views may use
   that numerical result and which routes support it. It contains route IDs,
   verified/unverified/rejected partitions, `accepted_eligible`, potential
   eligibility, and an explanation. It never changes `F_numeric`.

`CONDITIONS_SATISFIED` means only that the condition evaluator returned
that status. It does not set `verification_status=VERIFIED`.

### 3.2 Route evaluation table

For a non-rejected transition, the numerical route result is:

| Transition evaluation | `F_numeric` | Numerical status | Accepted-view eligibility |
|---|---:|---|---|
| `CONDITIONS_SATISFIED` | `1.00` | complete | yes only when transition is `VERIFIED` and its non-rejected supporting findings are eligible |
| `CONDITIONS_NOT_SATISFIED` | `0.00` | complete | blocked diagnostic only; no accepted positive contribution |
| `EVALUATION_INCOMPLETE` | `[0.00, 1.00]` | bounded | no; potential-incomplete only |
| `NOT_EVALUATED` | unknown with no defensible bound | unknown | no; potential-incomplete/unknown only |

For a rejected transition, the route is excluded from positive risk and from
the valid-route set. Its diagnostic evaluation may be recorded, but it cannot
establish accepted feasibility. A rejected-only route set therefore yields
unknown/ineligible feasibility, not a zero-risk observation.

### 3.3 Disjunctive finding rule and per-view records

For finding `f`, the supplied transition collection must contain exactly one
record for each `transition_id`; a duplicate caller-supplied transition ID
raises `M13-E-DUPLICATE-ID` before scoring. The route set is keyed by that
validated ID; M13 never silently selects one duplicate record. Let `R` be all
linked transitions with `verification_status != REJECTED` and valid
assessment/reference integrity. For each route `r`, let `N(r)` be its numerical
value or interval from 3.2. The numerical disjunction is explicitly:

```text
F_numeric(f) = max { N(r) : r ∈ R }
```

where interval maximum is component-wise and an unknown route does not become
zero. If `R` is empty, `F_numeric` is unknown and `F_eligibility` is ineligible
for accepted reachability. If there are no transitions at all, standalone
finding scoring preserves unknown feasibility.

Invalid support comprises any referenced Observation or Evidence record that is
missing, cross-assessment, malformed, structurally invalid, duplicate within a
source record, or inconsistent with assessment integrity. Invalid support is
isolated strictly according to the scope of its dependency closure:

1. **Invalid support directly required by a Finding**: If finding `f` directly
   references invalid support in its own `supporting_observation_ids` or
   `evidence_ids`, that invalid support is directly required by `f` itself.
   Consequently, `f` cannot produce an `accepted` or `potential_unverified`
   positive score under any route or context. Finding `f` emits
   `potential_incomplete` (`accepted_eligible=False`,
   `accepted_ineligibility_reason="invalid_required_support"`), retaining the
   invalid IDs in `invalid_support_record_ids`. Furthermore, because every
   transition route linking `f` depends on `f`, this invalid support affects
   every transition route that references `f`: any transition depending on `f`
   is rendered incomplete and excluded from positive aggregation.
2. **Invalid support belonging to one transition route**: If invalid support
   belongs to one transition route `r_bad` (e.g. invalid direct evidence on
   transition `t`, or an invalid observation/evidence required by `t` or a
   linked finding unique to `r_bad`), that invalid support is isolated to
   `r_bad`. Route `r_bad` is incomplete and produces a `potential_incomplete`
   result with `accepted_eligible=False`.
   **A route with invalid required Observation/Evidence support must never
   appear in a positive `potential_unverified` record.** `potential_unverified`
   may include only non-rejected, satisfied routes whose required support
   closure is valid. Invalid-support routes must be strictly excluded from that
   view's:
   - `route_transition_ids`
   - `route_finding_ids`, where route-specific
   - support partitions (`verified_support_record_ids`,
     `unverified_support_record_ids`, `valid_supporting_observation_ids`,
     `valid_supporting_evidence_ids`)
   - confidence calculation
   - source record IDs and source content digests used by that view
   - accepted or potential-unverified eligibility
   Invalid-support routes must remain visible in their separate
   `potential_incomplete` record, including invalid support IDs in
   `invalid_support_record_ids` and diagnostic provenance.
   Consequently:
   - An independent valid unverified route must still produce a
     `potential_unverified` record when another independent route is incomplete
     due to invalid support.
   - An independent valid verified route must still produce an `accepted` record
     when another independent route is incomplete due to invalid support.
   - In both cases, the positive record is completely uncontaminated by the
     invalid support, and the incomplete route appears only in its own
     `potential_incomplete` record.
   Valid support in valid routes never cures `r_bad`, and invalid support in
   `r_bad` never contaminates independent valid routes.
3. **Invalid support shared by multiple routes**: If invalid support is required
   by multiple routes (e.g. an invalid observation referenced by multiple
   transitions), every route depending on that shared invalid support is
   rendered incomplete and excluded from positive aggregation. If all available
   routes depend on that invalid support, the finding emits only
   `potential_incomplete`. If an independent valid route exists that does not
   depend on the shared invalid support, that independent valid route produces
   its accepted or potential-unverified score, while the affected routes produce
   `potential_incomplete`.
4. **Invalid support belonging exclusively to a rejected Finding**: A rejected
   Finding (`verification_status == REJECTED`) never supports positive risk. If
   invalid support belongs exclusively to a rejected Finding, that invalid
   support remains strictly quarantined within that rejected Finding's
   diagnostic provenance (`rejected_support_record_ids` and
   `invalid_support_record_ids`). It does not contaminate an independent valid
   Finding or transition route. If that same invalid support record is also
   required by an active non-rejected route, rules 1–3 apply to that active
   route.
5. **Invalid support in a required representative path component**: In path
   scoring (`score_attack_path`), every representative transition component in
   the sequential path is strictly required. If any required representative path
   component has invalid support, path scoring fails closed: it raises
   `MissingPathComponentViewError` with reason `invalid_required_support`. No
   alternative transition may silently replace an invalid representative path
   component.
6. **Independent valid routes that do not depend on the invalid support**: An
   independent valid route whose complete support closure (transition, linked
   findings, observations, evidence) is valid and non-rejected is evaluated
   strictly on its own valid evidence. It is never contaminated, downgraded, or
   blocked by invalid support belonging to other routes, nor by invalid support
   belonging exclusively to rejected findings.

M13 uses Option A: every lifecycle view is a separate immutable `RiskScore`
record. `score_finding()` returns a deterministically ordered tuple of records,
one for each applicable view; it never puts accepted and potential results into
one record. Each record has its own `score_id`, dimensions, confidence,
eligibility, route IDs, source provenance, and singleton
`contribution_views=(score_view,)`.

The emitted-view rules are:

- `accepted`: emitted only when the finding is `VERIFIED` and
  `accepted_routes` contains at least one satisfied, non-rejected,
  `VERIFIED` transition with valid supporting evidence. Its numerical
  feasibility uses only `accepted_routes`; confidence uses the finding,
  transition, and valid Observation confidence fields only.
- `potential_unverified`: emitted when at least one non-rejected route is
  satisfied but unverified, provided its required support closure is valid. Its
  route provenance (`route_transition_ids` and `route_finding_ids`) includes
  only non-rejected, satisfied routes whose required support closure is
  completely valid (including valid verified routes); routes with invalid
  required Observation/Evidence support are strictly excluded from this view's
  `route_transition_ids`, `route_finding_ids`, support partitions, confidence
  calculation, source record IDs, source content digests, and positive
  eligibility. Its confidence is the weakest confidence across the finding,
  included valid transitions, and valid supporting Observations. Evidence
  remains integrity/provenance input and contributes no confidence.
- `potential_incomplete`: emitted when a non-rejected route is incomplete,
  not evaluated, or otherwise has an unknown required dimension or invalid
  required support. Its interval or unknown result and confidence use only the
  valid ConfidenceLevel-bearing records in the routes included in that view,
  while invalid support IDs are recorded in `invalid_support_record_ids`.
- `blocked`: emitted for a non-rejected verified route set whose evaluation
  establishes `F=0.00`; it is diagnostic and contributes no positive accepted
  maximum.
- `structural`, `scenario`, and `rejected` are emitted only under their
  corresponding lifecycle conditions and never become accepted records.

For one verified satisfied route and one unverified satisfied route (both
having valid support closure), `score_finding()` returns two records:

1. An `accepted` record whose route IDs, confidence, dimensions, source
   digests, and eligibility contain only the verified route.
2. A `potential_unverified` record whose route IDs and provenance contain both
   valid routes and whose confidence is independently derived from both.

Similarly, for one verified satisfied route and one incomplete route with
invalid support, `score_finding()` returns two distinct records:

1. An `accepted` record supported exclusively by the verified route, with
   `accepted_eligible=True`, containing only valid support in its support
   partitions, and `invalid_support_record_ids=()`.
2. A `potential_incomplete` record documenting the incomplete route, with
   `accepted_eligible=False`,
   `accepted_ineligibility_reason="invalid_required_support"`, and retaining
   the invalid support in `invalid_support_record_ids`.

The score IDs differ because `score_view`, route IDs, view-specific dimensions,
confidence, support partitions, and eligibility are identity inputs. The
unverified or incomplete route cannot promote itself into the accepted record,
and the incomplete route's invalid support cannot contaminate the accepted
record. If all routes are rejected, only a rejected diagnostic record may be
returned; a rejected evaluator's numerical `0.00` is never converted into
accepted or potential zero-risk evidence.

### 3.3.1 Canonical route-isolation scenarios

The following six canonical scenarios define the exact emitted views, route IDs,
support partitions, confidence inputs, and invalid-support provenance:

#### Scenario 1: One valid unverified satisfied route + one invalid verified satisfied route
- **Inputs**: Finding `f` is `VERIFIED` with valid direct support. Route 1
  (`r1`) has transition `t1` (`UNVERIFIED`, `CONDITIONS_SATISFIED`, all linked
  Finding, Observation, and Evidence support valid). Route 2 (`r2`) has
  transition `t2` (`VERIFIED`, `CONDITIONS_SATISFIED`, but requires invalid
  Observation `obs_bad`).
- **Emitted views**:
  1. `potential_unverified`:
     - `route_transition_ids = (t1.transition_id,)`
     - `route_finding_ids = (f.finding_id,)`
     - `accepted_route_ids = ()`
     - `rejected_route_ids = ()`
     - Support partitions: `unverified_support_record_ids = (t1.transition_id,)`,
       `verified_support_record_ids = (f.finding_id,)`,
       `valid_supporting_observation_ids` and `valid_supporting_evidence_ids`
       from `r1`, `invalid_support_record_ids = ()`.
     - Confidence inputs: weakest across `f`, `t1`, and valid observations of
       `r1`. `t2` and its invalid support contribute no confidence.
     - Eligibility: `accepted_eligible = False`.
     - Route isolation: `r2` is strictly excluded from `potential_unverified`
       because its required support is invalid. The fact that `t2` is verified
       and satisfied cannot promote it into `potential_unverified`.
  2. `potential_incomplete`:
     - `route_transition_ids = (t2.transition_id,)`
     - `route_finding_ids = (f.finding_id,)`
     - Support partitions: `verified_support_record_ids = (f.finding_id, t2.transition_id)`,
       `invalid_support_record_ids = (obs_bad.observation_id,)`.
     - Confidence inputs: valid ConfidenceLevel-bearing records in `r2` (`f`, `t2`).
       Invalid support contributes no confidence.
     - Eligibility: `accepted_eligible = False`,
       `accepted_ineligibility_reason = "invalid_required_support"`.
- **Accepted view**: Not emitted. The only verified route requires invalid
  support and is incomplete; the valid route is unverified.

#### Scenario 2: One valid verified satisfied route + one valid unverified satisfied route + one invalid route
- **Inputs**: Finding `f` is `VERIFIED` with valid direct support. Route 1
  (`r1`) has `t1` (`VERIFIED`, `CONDITIONS_SATISFIED`, valid support closure).
  Route 2 (`r2`) has `t2` (`UNVERIFIED`, `CONDITIONS_SATISFIED`, valid support
  closure). Route 3 (`r3`) has `t3` (non-rejected, `CONDITIONS_SATISFIED`, but
  requires invalid Evidence `ev_bad`).
- **Emitted views**:
  1. `accepted`:
     - `route_transition_ids = (t1.transition_id,)`
     - `accepted_route_ids = (t1.transition_id,)`
     - Support partitions: `verified_support_record_ids = (f.finding_id, t1.transition_id)`,
       `unverified_support_record_ids = ()`, `invalid_support_record_ids = ()`,
       valid observations and evidence from `r1`.
     - Confidence inputs: weakest across `f`, `t1`, and valid observations of `r1`.
     - Eligibility: `accepted_eligible = True`.
     - Isolation: completely uncontaminated by `r2` or `r3`.
  2. `potential_unverified`:
     - `route_transition_ids = (t1.transition_id, t2.transition_id)` (includes
       all non-rejected satisfied routes with valid support closure, including
       verified ones).
     - `accepted_route_ids = (t1.transition_id,)`
     - Support partitions: `verified_support_record_ids = (f.finding_id, t1.transition_id)`,
       `unverified_support_record_ids = (t2.transition_id,)`,
       `has_mixed_verification = True`, `invalid_support_record_ids = ()`,
       valid observations and evidence from `r1` and `r2`.
     - Confidence inputs: weakest across `f`, `t1`, `t2`, and valid observations
       from `r1` and `r2`. `t3` and `ev_bad` contribute no confidence.
     - Eligibility: `accepted_eligible = False`.
     - Isolation: `r3` is strictly excluded from `route_transition_ids`,
       support partitions, confidence, digests, and eligibility.
  3. `potential_incomplete`:
     - `route_transition_ids = (t3.transition_id,)`
     - Support partitions: `invalid_support_record_ids = (ev_bad.evidence_id,)`.
     - Eligibility: `accepted_eligible = False`,
       `accepted_ineligibility_reason = "invalid_required_support"`.

#### Scenario 3: Multiple routes sharing the same invalid support
- **Inputs**: Route 1 (`r1`, `t1`) and Route 2 (`r2`, `t2`) both require invalid
  Observation `obs_shared_bad`. Route 3 (`r3`, `t3`) is an independent route
  with valid support closure.
- **Emitted views**:
  - Both `r1` and `r2` are rendered incomplete by `obs_shared_bad` and are
    strictly excluded from positive scoring (`accepted` and `potential_unverified`).
  - `potential_incomplete`:
    - `route_transition_ids = (t1.transition_id, t2.transition_id)`
    - Support partitions: `invalid_support_record_ids = (obs_shared_bad.observation_id,)`.
    - Eligibility: `accepted_eligible = False`,
      `accepted_ineligibility_reason = "invalid_required_support"`.
  - Independent route `r3`:
    - If `t3` is `VERIFIED` and finding `f` is `VERIFIED`: emits `accepted` with
      `route_transition_ids = (t3.transition_id,)`,
      `verified_support_record_ids = (f.finding_id, t3.transition_id)`, and
      `invalid_support_record_ids = ()`.
    - If `t3` is `UNVERIFIED`: emits `potential_unverified` with
      `route_transition_ids = (t3.transition_id,)`,
      `unverified_support_record_ids = (t3.transition_id,)`, and
      `invalid_support_record_ids = ()`.
    - If no independent valid route exists, only `potential_incomplete` is emitted.

#### Scenario 4: Invalid support directly required by the Finding
- **Inputs**: Finding `f` directly references invalid Observation `obs_direct_bad`
  in its own `supporting_observation_ids` (or invalid Evidence in `evidence_ids`).
  Transitions `t1` and `t2` link to `f`.
- **Emitted views**:
  - Finding `f` emits only `potential_incomplete`:
    - `route_transition_ids = (t1.transition_id, t2.transition_id)` (or `()` if
      no transitions supplied)
    - Support partitions: `invalid_support_record_ids = (obs_direct_bad.observation_id,)`.
    - Eligibility: `accepted_eligible = False`,
      `accepted_ineligibility_reason = "invalid_required_support"`.
    - No `accepted` record is emitted; no `potential_unverified` record is emitted.
  - Transition routes depending on `f`: every transition route linking `f` is
    rendered incomplete because its required Finding support closure is invalid.

#### Scenario 5: Invalid support belonging exclusively to a rejected Finding
- **Inputs**: Finding `f_rej` is `REJECTED`, referencing invalid Observation
  `obs_rej_bad` (exclusive to `f_rej`). Finding `f_val` is `VERIFIED` with valid
  direct support, supported by valid transition `t_val`.
- **Emitted views**:
  - Finding `f_rej`: emits only a `rejected` diagnostic record (`score_view = "rejected"`,
    `verification_status = REJECTED`, `rejected_support_record_ids = (f_rej.finding_id,)`,
    `invalid_support_record_ids = (obs_rej_bad.observation_id,)`,
    `accepted_eligible = False`). Rejection is terminal and cannot support positive risk.
  - Finding `f_val`: emits `accepted` record (`score_view = "accepted"`,
    `accepted_eligible = True`, `route_transition_ids = (t_val.transition_id,)`,
    `verified_support_record_ids = (f_val.finding_id, t_val.transition_id)`,
    `invalid_support_record_ids = ()`).
  - Isolation: `obs_rej_bad` remains quarantined in `f_rej`'s rejected diagnostic
    provenance and never contaminates `f_val` or its routes.

#### Scenario 6: An independent valid route remaining unaffected by an unrelated incomplete route
- **Inputs**: Finding `f` has Route 1 (`r1`, `t1`, `UNVERIFIED`, `CONDITIONS_SATISFIED`,
  valid support closure) and Route 2 (`r2`, `t2`, `EVALUATION_INCOMPLETE` or requires
  invalid support `ev_bad_2`).
- **Emitted views**:
  - `potential_unverified`: emitted from `r1` alone.
    - `route_transition_ids = (t1.transition_id,)`
    - `route_finding_ids = (f.finding_id,)`
    - Support partitions: `unverified_support_record_ids = (t1.transition_id,)`,
      `invalid_support_record_ids = ()`, valid observations from `r1`.
    - Confidence inputs: derived strictly from `f`, `t1`, and `r1`'s valid observations.
    - Eligibility: `accepted_eligible = False`.
    - Isolation: `r2` is completely excluded from this record.
  - `potential_incomplete`: emitted from `r2`.
    - `route_transition_ids = (t2.transition_id,)`
    - Support partitions: `invalid_support_record_ids = (ev_bad_2.evidence_id,)`
      (if invalid support) or incomplete dimension flags.
    - Eligibility: `accepted_eligible = False`.

### 3.4 Finding-feasibility override

`finding_feasibility` is an optional numerical input accepted only as
`float` or `(min, max)` with finite values in `[0, 1]`. It replaces only the
numerical disjunction; it does not create route provenance or lifecycle
eligibility. It cannot bypass a rejected finding, rejected transition, invalid
reference, cross-assessment mapping, or the absence of an accepted route.

If a rejected supporting transition is supplied, the override remains
diagnostic/potential only. If no valid transition exists, the score retains
`accepted_eligible=False` and explains that the override is not reachability
evidence. This prevents a caller from turning an unverified or rejected record
into accepted risk by passing `1.0`.

### 3.5 Complete lifecycle matrix

The implementation and tests must cover every combination of finding
verification, transition verification, evaluation, and confidence. The
following rules are exhaustive; confidence is never compared with verification.

| Finding status | Transition status | Evaluation | Finding confidence | Transition confidence | Numerical result | Accepted contribution |
|---|---|---|---|---|---|---|
| `VERIFIED` | `VERIFIED` | `CONDITIONS_SATISFIED` | any | any | `1.00` | yes, unless a referenced Finding is rejected or a supplied reference is invalid |
| `VERIFIED` | `UNVERIFIED` | `CONDITIONS_SATISFIED` | any | any | `1.00` | no; potential-unverified only |
| `VERIFIED` | `VERIFIED` | `CONDITIONS_NOT_SATISFIED` | any | any | `0.00` | complete blocked result; no accepted reachability |
| `VERIFIED` | any non-rejected | `EVALUATION_INCOMPLETE` | any | any | `[0,1]` | no; potential-incomplete only |
| `VERIFIED` | any non-rejected | `NOT_EVALUATED` | any | any | unknown | no; potential-incomplete/unknown only |
| `UNVERIFIED` | `VERIFIED` | `CONDITIONS_SATISFIED` | any | any | `1.00` | no; finding lifecycle remains potential |
| `REJECTED` | `VERIFIED` | `CONDITIONS_SATISFIED` | any | any | diagnostic only | never; rejected finding is excluded |
| any | `REJECTED` | any | any | any | route excluded | never; rejected transition cannot support accepted feasibility |
| any | any | any | UNKNOWN | any | unchanged numerically | confidence is unknown; it cannot be upgraded by evaluation |
| any | any | any | any | UNKNOWN | unchanged numerically | accepted only if policy permits unknown confidence; default policy does not rank it as complete |

Alternative routes apply 3.3. The tests must instantiate all four confidence
levels (`UNKNOWN`, `LOW`, `MEDIUM`, `HIGH`) independently for both records.

### 3.6 Confidence derivation is independent of verification

The ordinal used for confidence is `UNKNOWN=0`, `LOW=1`, `MEDIUM=2`, and
`HIGH=3`. Confidence calculations may use only records that actually expose a
valid `ConfidenceLevel`. `score_finding()` derives view-specific confidence
from the finding confidence, the confidence of valid supporting Observations,
and the confidence of included transitions. Evidence is deliberately excluded
because `Evidence` has no confidence field; its digest, source type,
retention class, excerpt, and content reference cannot be used as confidence.
`score_transition()` uses the transition confidence and the confidence of valid
linked Findings and their valid supporting Observations, never Evidence.
`score_attack_path()` starts with M12's representative-transition
`overall_confidence` (already the weakest-link reduction) and combines only
valid component confidence derived from Finding, Observation, and
AttackTransition fields. Evidence remains an integrity, provenance, hashing,
and evidence-state input, not a confidence input. Invalid or unresolved
support contributes no confidence and remains in the invalid-support
partition. A rejected Finding or transition contributes no confidence to a
positive view. Empty supporting sets do not manufacture `HIGH`; they preserve
the record's own confidence. No calculation ever compares a `ConfidenceLevel`
with a `VerificationStatus`, and confidence never upgrades verification.

### 3.7 Complete transition lifecycle matrix

`score_transition()` applies this matrix before numerical aggregation. “Valid
support” means the referenced finding, observation, and evidence records exist,
match the assessment, pass their actual source-contract checks, and are
classified by their real lifecycle or support-integrity state. For `Finding`
and `AttackTransition`, `verification_status` determines the verified,
unverified, or rejected partition. `Observation` and `Evidence` have no such
field: valid records enter separate valid-support partitions, while missing,
cross-assessment, malformed, or inconsistent referenced support enters
`invalid_support_record_ids`. Duplicate IDs in caller-supplied collections
raise `M13-E-DUPLICATE-ID` before this matrix; a duplicate reference inside an
otherwise resolved source record is malformed support and follows the invalid-
support result below. Invalid support is not a rejected lifecycle record.
Confidence is still derived independently by 3.6.
The transition record itself is always a separate lifecycle input. If
`finding_ids` or `evidence_ids` are empty; `AttackTransition` has no
`observation_ids` field, so observations can only be reached through
`finding_ids -> Finding.supporting_observation_ids`. The transition's
own valid evidence is the exact support for the applicable view; an empty
linked-finding set is not treated as an unverified finding. When linked records
exist, the table partitions those records exactly as stated. Direct
`transition.evidence_ids` and linked Finding `evidence_ids` are the only
transition evidence relationships. Empty direct evidence is recorded as
`evidence_absent`, not as a rejected Finding and not as invented support.
Missing, cross-assessment, or contract-invalid Evidence/Observation IDs enter
`invalid_support_record_ids`; duplicate caller-supplied collection IDs have
already raised `M13-E-DUPLICATE-ID` and are not silently deduplicated. These
states are not interchangeable with a
rejected Finding or transition. M13 never assigns `VERIFIED`, `UNVERIFIED`, or
`REJECTED` to an Observation or Evidence record.

The exact partitions are disjoint after deduplication. Only verification-
bearing transition/Finding IDs enter `verified_support_record_ids`,
`unverified_support_record_ids`, or `rejected_support_record_ids` according to
their actual `verification_status`. Resolved observations and evidence enter
`valid_supporting_observation_ids` and `valid_supporting_evidence_ids`; they do
not enter any verification partition. Unresolved or contract-invalid source
IDs enter `invalid_support_record_ids`. Valid observation/evidence support may
support a score but can never make its verification status `VERIFIED`.
`has_mixed_verification` is true exactly when both verified and unverified
transition/Finding IDs are present. Repeated references to the same valid
record across independent routes are not duplicate records and are retained
once per disjoint partition with relationship provenance; conflicting records
with one ID are never selected arbitrarily. A findingless verified, satisfied
transition may emit accepted from its own lifecycle record when all supplied
direct evidence is valid; a findingless unverified transition may emit only
potential. No other behavior is inferred.

| Transition verification | Evaluation | Supporting findings/observations/evidence | Emitted views and exact support | Single `verification_status` | Eligibility rule |
|---|---|---|---|---|---|
| `VERIFIED` | `CONDITIONS_SATISFIED` | all linked Findings verified; observations/evidence valid | `accepted` from the transition and verified Finding support | `VERIFIED` | accepted eligible if endpoint mapping and all supplied references pass |
| `VERIFIED` | `CONDITIONS_SATISFIED` | no linked Findings; direct evidence absent or valid | `accepted` from the transition and valid direct evidence; evidence absence is explicit | `VERIFIED` | findingless transition uses only its actual fields |
| `VERIFIED` | `CONDITIONS_SATISFIED` | mixture of verified and unverified Findings; observations/evidence valid | `accepted` from verified Finding support only; `potential_unverified` from all valid non-rejected support | accepted `VERIFIED`; potential `UNVERIFIED` | potential is never merged into accepted; valid observations/evidence remain separate support, not verification |
| `VERIFIED` | `CONDITIONS_SATISFIED` | only unverified linked Findings; observations/evidence valid | `potential_unverified` from all valid non-rejected support | `UNVERIFIED` | no accepted record because no linked Finding support is verified |
| `UNVERIFIED` | `CONDITIONS_SATISFIED` | any valid non-rejected support | `potential_unverified` from all valid non-rejected support | `UNVERIFIED` | transition verification itself blocks accepted contribution |
| any non-rejected | `EVALUATION_INCOMPLETE` | any valid non-rejected support | `potential_incomplete` from all usable support | conservative aggregate of included support | bounded/unknown result is retained; incomplete cannot rank as complete accepted risk |
| any non-rejected | `NOT_EVALUATED` | any valid non-rejected support | `potential_incomplete` with unknown feasibility | conservative aggregate of included support | no accepted contribution |
| `VERIFIED` | `CONDITIONS_NOT_SATISFIED` | valid support | `blocked` from the verified transition evidence | `VERIFIED` | complete zero-feasibility diagnostic only |
| `UNVERIFIED` | `CONDITIONS_NOT_SATISFIED` | valid support | `blocked` diagnostic from the transition; no positive view | `UNVERIFIED` | zero numerical feasibility is not accepted reachability |
| `REJECTED` | any | any, including otherwise valid support | `rejected` diagnostic only; no positive transition view | `REJECTED` | rejection is terminal for this transition and cannot be bypassed |
| any non-rejected | any | one or more invalid Observation/Evidence/support references required by this transition route (plus coexisting valid support) | invalid IDs are excluded from numeric aggregation and retained in `invalid_support_record_ids`; invalid support required by this route makes this route's result `potential_incomplete` (`accepted_eligible=False`, `accepted_ineligibility_reason="invalid_required_support"`); no positive `accepted` or `potential_unverified` view is emitted from this route, and this route is strictly excluded from `potential_unverified` provenance; coexisting valid support within this route cannot cure the invalid support; however, an independent valid route that does not depend on this invalid support is not contaminated and may emit `accepted` (if verified) or `potential_unverified` (if unverified) | valid support partitions remain separate; invalid support is explicit in `invalid_support_record_ids` | invalid support never contributes to positive scoring, is never silently dropped, and is never converted into verification or rejection |
| any | any | one or more rejected Finding/Transition records plus usable support | rejected lifecycle records and support owned exclusively by them are excluded from positive scoring; a rejected transition remains a rejected diagnostic and a rejected Finding cannot support acceptance; invalid support belonging exclusively to a rejected Finding remains quarantined in rejected diagnostic provenance and does not contaminate an independent valid route; valid observations/evidence cannot promote either record or contaminate an independent valid route | rejected IDs and their invalid support remain only in rejected diagnostic provenance | rejection is terminal for that Finding/Transition; valid support cannot bypass it |

The single `RiskScore.verification_status` is derived only from
verification-bearing `Finding` and `AttackTransition` records. Valid
Observation/Evidence records do not make a score `VERIFIED`; they are support
integrity/provenance inputs. `VERIFIED` is permitted on an `accepted` record only
when the applicable verification-bearing support is verified and the score has
no invalid required support. If a Finding directly requires invalid support, it
emits `potential_incomplete` (`accepted_eligible=False`) and cannot produce an
accepted or potential-unverified score from any route, rendering all dependent
transition routes incomplete. If one transition route has invalid required support,
that specific route emits `potential_incomplete` and is strictly excluded from
positive `potential_unverified` and `accepted` records. It cannot appear in any
positive view's `route_transition_ids`, `route_finding_ids`, support partitions,
confidence derivation, source IDs, digests, or eligibility. Meanwhile, an
independent valid verified route supporting the same Finding emits `accepted`
(`VERIFIED`), and an independent valid unverified route emits
`potential_unverified` (`UNVERIFIED`), both completely uncontaminated by the
invalid route's support. Invalid support belonging exclusively to a rejected
Finding remains strictly quarantined in rejected diagnostics and cannot
contaminate independent valid routes.
Otherwise a usable positive route is `UNVERIFIED`, or the score is
`potential_incomplete` when invalid required support prevents a positive view.
It is not allowed to hide mixed provenance. Every score also carries
`verified_support_record_ids`, `unverified_support_record_ids`,
`rejected_support_record_ids`, `invalid_support_record_ids`, and
`has_mixed_verification`. Confidence remains an independent weakest-link
calculation. A rejected transition or Finding is terminally excluded from
positive views; another support record, override, or policy setting cannot
promote it. An invalid Observation/Evidence record is excluded as invalid
support, not rejected, and valid support cannot promote it into a verified
record.

## 4. Mathematical model and status contract

### 4.1 Dimensions

The default policy maps categorical severity to `S` as
`informational=0.00`, `low=0.25`, `medium=0.50`, `high=0.75`, and
`critical=1.00`. It maps asset criticality to `A` with the same values.

Exposure `E` is derived only from recognized observations. A responsive
`host_reachability` or open `port_state` is `1.00`; a known non-responsive or
closed value is `0.00`; conflicting values are incomplete. The states
`filtered`, `unfiltered`, and `open|filtered` are not direct evidence of
either an open or closed service and remain unknown/incomplete. When such a
state came from an actual observation, the dimension may retain
`provenance_category=observed` while carrying `status=unknown` or
`incomplete` and the corresponding uncertainty flag; it is not complete
observed evidence. Unrecognized
observation types do not prove exposure. For a service in HOST projection,
the parent host's relevant observations may supply exposure, but the service
ID remains provenance.

#### 4.1.0 Exact exposure and service attribution contract

The actual M9/M10 payloads are host-scoped. M9 emits host_reachability with
observed_value containing address and state, and port_state with address,
protocol, port, and state. M10 emits service_endpoint with service_name and
port, also attached to the host asset. Observation has no service ID and no
verification/lifecycle field.

The resolver groups observations by canonical asset, type, protocol/port or
service-name key where present, and provenance source. A responsive
host_reachability observation is host-level exposure 1.00; unresponsive is
host-level non-exposure 0.00, while filtered, unreachable, and unknown are
unknown/incomplete. The source port-state allow-list is open, closed, filtered,
unfiltered, and open|filtered. Only open and closed are positive/negative
observed service evidence. Filtered, unfiltered, and open|filtered remain
unknown/incomplete; no M13 policy may relabel them as observed open or closed,
and the current policy contract has no configurable closed-world exception. A
future versioned source contract could define a separately identifiable
inference, but it would have to use `provenance_category=inferred` (or
`modeled`), retain uncertainty/incomplete flags, remain a bounded non-complete
dimension, include its rule and policy inputs in explanation and hashing, and
have separate tests. That future behavior is out of scope for M13. A port_state
is service-level evidence only when its asset_id
is the parent host asset, its protocol equals Service.protocol, and its port
equals Service.port_number. service_endpoint can additionally match
service_name and port but does not provide protocol. Missing/invalid protocol or
port, zero matching services, or more than one matching service leaves the
service exposure unknown/incomplete; M13 never assigns it to an arbitrary
service. This explicitly covers two services on one host.

A responsive host with no open-port evidence has host exposure 1.00, while
unmatched services remain unknown. A non-responsive host with open-port
evidence is a conflict, not a positive result: host and exact service exposure
are conflicted/incomplete unless a uniquely higher-precedence source rule
selects one value. Multiple observations for one exact key are reduced only
when one current value remains after freshness and source precedence. Conflicting
current values or equal-precedence source disagreement are conflicted; stale-
only, missing-value, unknown-state, and unrecognized observations are
unknown/incomplete, never silently zero.

SERVICE projection uses the exact service association. HOST projection first
resolves the service to its parent host under Section 2.3, may use host
reachability as a separate host-level dimension, and retains the original
service ID without copying one port result to every service on the host. The
same resolver is used for transition source and target endpoints; source
exposure never substitutes for target exposure. Current M9 synthesis skips
non-responsive DiscoveredHost records, so the non-responsive/open-port case is
representable only when such valid observations are explicitly present in an
input bundle.

Freshness uses `collected_at` and the policy's hierarchical rule precedence
`<type>:<source>` over `<type>` over `*:<source>` over `*`. A missing rule
leaves a record unconstrained; it does not invent staleness. Conflict groups
are formed by resolved asset, observation type, and endpoint key (protocol,
port, or service name where available); canonical observed values are compared
within that group. Incompatible current values or equal-precedence source
disagreements follow
`conflict_policy` and produce `conflicted`/`incomplete` rather than an
arbitrary selected value.

Feasibility `F` is the result of Section 3. Business impact `I` is an explicit
`BusinessImpactInput` only; criticality is never silently used as impact.

For complete inputs, the default calculation is:

```text
T = round2(100.00 × S × A × E × F)
B = round2(T × I)
```

For intervals, multiplication is monotone over non-negative bounds and is
applied to both bounds, followed by fixed two-decimal rounding outward:
`min=floor(raw_min*100)/100`, `max=ceil(raw_max*100)/100`. NaN and infinity
are rejected. No unknown is silently converted to zero.

### 4.1.1 Exact path technical aggregation

For each requested non-scenario path view `v`, resolve every hop's target
transition score using the three-field key in 2.3.5. Each target score must
provide dimension intervals `[S_i^- , S_i^+]`, `[A_i^- , A_i^+]`,
`[E_i^- , E_i^+]`, and `[F_i^- , F_i^+]`. M13 does not take the minimum of
component technical scores and does not average them. It recalculates one path
score from bottlenecked dimensions:

```text
S_path^- = min_i(S_i^-),  S_path^+ = min_i(S_i^+)
A_path^- = min_i(A_i^-),  A_path^+ = min_i(A_i^+)
E_path^- = min_i(E_i^-),  E_path^+ = min_i(E_i^+)
F_path^- = min_i(F_i^-),  F_path^+ = min_i(F_i^+)
T_raw^- = 100 × S_path^- × A_path^- × E_path^- × F_path^-
T_raw^+ = 100 × S_path^+ × A_path^+ × E_path^+ × F_path^+
T_path = outward_round([L × T_raw^-, L × T_raw^+])
```

`S_path` is the weakest hop severity, `A_path` is the weakest target-asset
criticality, `E_path` is the weakest hop exposure, and `F_path` is the
weakest hop feasibility. The length factor is
`L = 1 / (1 + path_length_penalty_lambda × max(0, hop_count - 1))` and is
applied to both bounds. A missing dimension with no defensible upper bound
makes the technical result `incomplete` with no promotable bound. A bounded
incomplete dimension propagates its interval; a complete path requires all
four dimensions complete. The technical risk band is derived from the final
path interval using Section 4.3.

Business impact is never aggregated from asset impacts. Exactly one valid
path-scoped `BusinessImpactInput` is required for a business result:
`B_path = outward_round(T_path × [I^-, I^+])`. Without it, business status is
`unavailable`. Duplicate or future path impact fails before scoring.

For example, three complete target transition scores have dimensions:

| Hop | `S_i` | `A_i` | `E_i` | `F_i` | Component `T_i` |
|---|---:|---:|---:|---:|---:|
| 1 | 0.75 | 0.50 | 1.00 | 1.00 | 37.50 |
| 2 | 1.00 | 1.00 | 0.50 | 1.00 | 50.00 |
| 3 | 0.50 | 0.75 | 1.00 | 0.50 | 18.75 |

With `path_length_penalty_lambda=0.10`, the path bottlenecks are
`S_path=0.50`, `A_path=0.50`, `E_path=0.50`, and `F_path=0.50`.
`T_raw=100×.5×.5×.5×.5=6.25`, `L=1/(1+.10×2)=0.833333...`, and the
technical interval is `[5.20, 5.21]` after outward rounding. Both endpoints
are in the low band, so the final status is `bounded` and the band is `low`.
With one path impact `I=0.80`, business is `[4.16, 4.17]`, also bounded and
low. The path score is not `min(37.50, 50.00, 18.75)`; the displayed result
comes only from the explicitly aggregated dimensions.

13. If a current M12 path has only accepted component records, its
    `potential_unverified` path may use those records through 2.3.6, records
    each fallback, and remains ineligible for accepted risk. The same fallback
    is forbidden for scenario, blocked, structural, rejected, or a missing
    incomplete component.
14. For bucket intervals `[2,4]`, `[3,3]`, and `[1,4]`, the bounded maximum
    summary is `[3,4]`; the first and third score IDs are retained as ties
    because both have upper bound `4`. A rejected or unavailable score remains
    in excluded/diagnostic IDs and does not alter the accepted bucket.
15. In HOST projection, a service-scoped impact is not silently copied to its
    parent host. The canonical impact must name the resolved host asset; the
    original service ID remains attribution only.

### 4.2 Dimension and score statuses

`RiskDimension.status` is one of `complete`, `bounded`, `unknown`,
`unavailable`, `ineligible`, or `conflicted`; its bounds must agree:

- `complete`: finite `min == max`, both present;
- `bounded`: finite `0 <= min < max <= 1`;
- `unknown`: both bounds absent and no defensible finite bound;
- `unavailable`: the dimension is not applicable or required input was absent;
- `ineligible`: a rejected/lifecycle gate forbids contribution;
- `conflicted`: source records disagree and policy cannot select one.

`RiskScore.technical_score_status` and `business_score_status` are one of
`complete`, `bounded`, `incomplete`, `unavailable`, or `ineligible`.
`complete` and `bounded` require finite numeric bounds. `incomplete` may retain
diagnostic bounds but is not rankable as accepted complete risk. `unavailable`
means no business score exists because impact is absent; `ineligible` means a
numeric diagnostic result exists but the lifecycle gate forbids its view.

### 4.3 Risk bands

For a complete numeric score, default bands are `low` for `[0,25)`, `medium`
for `[25,50)`, `high` for `[50,75)`, and `critical` for `[75,100]`.
Bounded values use `bounded` unless both endpoints map to the same band; an
incomplete, unavailable, or ineligible result uses the matching status band.
The same band table applies to technical and business scores and to all
examples. A score status and band are never contradictory.

## 5. Exact M13 derived models

All models are frozen, slotted dataclasses with defensive immutable
collections. Field names below are normative.

M13 introduces these exact string enums: `RiskDimensionStatus` is
`complete`, `bounded`, `unknown`, `unavailable`, `ineligible`, or `conflicted`;
`RiskScoreStatus` is `complete`, `bounded`, `incomplete`, `unavailable`, or
`ineligible`; `RiskProvenanceCategory` is `observed`, `inferred`, `modeled`, or
`unknown`; `RiskView` is `accepted`, `potential_unverified`,
`potential_incomplete`, `structural`, `blocked`, `scenario`, or `rejected`;
`CoverageStatus` is `unassessed`, `assessment_incomplete`, `assessed_clean`, or
`assessed_with_risk`; and `RiskBand` is `low`, `medium`, `high`, `critical`,
`bounded`, `incomplete`, `unavailable`, or `ineligible`. Enum values serialize
as their stable string values and invalid values fail before calculation.

Every derived model requires the assessment ID and version fields where shown,
normalizes lists/mappings to immutable tuples/frozen mappings, rejects NaN and
infinity, validates cross-record IDs and enum values, and includes every field
in equality/hash/identity unless this plan explicitly marks it as explanatory
text only. Explanation text is never parsed to recover a numeric input.

### 5.1 `RiskScoringPolicy`

Fields and types are `policy_version: str`, `calculation_version: str`,
`severity_mapping: FrozenDict[str, float]`,
`criticality_mapping: FrozenDict[str, float]`,
`exposure_rules: FrozenDict[str, FrozenDict[str, Any]]`,
`risk_bands: FrozenDict[str, tuple[float, float | None]]`,
`unknown_confidence_is_rankable: bool = False`,
`path_length_penalty_lambda: float = 0.0`,
`freshness_windows: FrozenDict[str, int | float]`,
`conflict_policy: str`, and
`required_coverage_observation_types: tuple[str, ...] = ()`. Versions and
policy names are non-empty; mappings are deeply frozen with string keys;
numeric values are finite and in their applicable ranges; lambda is finite and
non-negative; conflict policy is one of `fail_closed`, `freshest_unique`, or
`precedence_unique`; and required types are unique sorted non-empty strings.

Every field affects either calculation, lifecycle gating, ranking, freshness,
or coverage and therefore enters `policy_digest`. The policy digest is
SHA-256 of canonical serialization from Section 6, not of a Python object
address or callable representation. There is deliberately no policy field that
can include an unverified or rejected record in accepted risk; verification
restrictions are hard lifecycle constraints, not configuration. Exposure rules
may define recognized observed-state precedence and conflict handling, but may
not relabel `filtered`, `unfiltered`, or `open|filtered` as observed open or
closed and may not enable a closed-world exposure switch. Any future inferred
exposure requires a new versioned source contract and the inferred/modeled
provenance and uncertainty rules in 4.1.0.

### 5.2 `BusinessImpactInput`

Fields and types are `record_id: str`, `assessment_id: str`,
`subject_kind: str` (`asset` or `path`), `subject_id: str`,
`impact_min: float`, `impact_max: float`, `created_at: datetime`,
`source_record_ids: tuple[str, ...]`, and `rationale_code: str`. IDs are UUIDv4
where they refer to source records; impacts are finite with
`0 <= impact_min <= impact_max <= 1`; the timestamp is aware UTC and must be
`<= as_of`; source IDs are unique sorted immutable tuples; rationale is a
non-empty non-secret code, not free-form evidence. No expiry is invented.

For the same `(assessment_id, subject_kind, subject_id)`, zero records is
missing, one valid record is usable, and two or more records raise
`DuplicateBusinessImpactError` before scoring. This applies independently to
asset and path scope.

The association is exact and projection-aware. For `subject_kind="asset"`,
SERVICE scoring requires `subject_id` to be the service asset ID; HOST scoring
requires the parent host asset ID. A service ID is not silently remapped to a
host impact, and a host ID is not silently applied to each child service. The
original service ID and resolved host ID are both retained in attribution and
provenance, but only the resolved context asset is the canonical impact key.
For a transition, the same rule applies independently to the scored `source`
or `target` endpoint. For `subject_kind="path"`, `subject_id` is the exact
path ID and only path-scoped impact is accepted. A service-scoped record and a
host-scoped record that would resolve to the same HOST context are not merged:
the non-canonical service-scoped record raises `ImpactSubjectMappingError`,
and two records for one canonical key raise `DuplicateBusinessImpactError`.
There is no arbitrary impact selection and no double counting of one impact in
both service and host contexts.

### 5.3 `RiskDimension`

Fields and types are `name: str`, `min_value: float | None`,
`max_value: float | None`, `status: RiskDimensionStatus`,
`provenance_category: RiskProvenanceCategory`,
`source_record_ids: tuple[str, ...]`,
`source_content_digests: tuple[str, ...]`, and `explanation: str`. The exact
`provenance_category` values are `observed`, `inferred`, `modeled`, and
`unknown`; they describe origin only. Freshness, conflict, missingness, and
lifecycle eligibility are independent `status`/uncertainty facts, not hidden
provenance values: `uncertainty_flags` uses the exact values `stale`,
`conflicted`, `missing`, `incomplete`, and `lifecycle_ineligible` as applicable.
Bounds are finite and within [0,1]; `complete` requires equal bounds,
`bounded` requires min < max, and the absent-bound rules are those in 4.2.
Names and explanations are non-empty, collections are sorted immutable tuples,
and every field participates in identity and canonical serialization.

### 5.4 `RiskScore`

Fields:

- identity: `score_id`, `assessment_id`, `subject_type`, `subject_id`,
  `context_asset_id`, `original_endpoint_asset_id`, `endpoint_role`,
  `projection_granularity`;
- calculated values: `technical_score_min`, `technical_score_max`,
  `technical_score_status`, `technical_risk_band`, `business_score_min`,
  `business_score_max`, `business_score_status`, `business_risk_band`;
- lifecycle separation: `score_view`, `accepted_eligible`,
  `accepted_ineligibility_reason`, `contribution_views`, `verification_status`,
  `verified_support_record_ids`, `unverified_support_record_ids`,
  `rejected_support_record_ids`, `invalid_support_record_ids`,
  `valid_supporting_observation_ids`, `valid_supporting_evidence_ids`,
  `supporting_evidence_state`, `has_mixed_verification`,
  `confidence`, `route_transition_ids`, `route_finding_ids`,
  `accepted_route_ids`, `rejected_route_ids`,
  `numeric_result_kind` (`complete`, `bounded`, `incomplete`, `unavailable`,
  `ineligible`);
- dimensions and provenance: `dimensions`, `attributed_asset_ids`,
  `source_record_ids`, `source_content_digests`, `component_score_ids`,
  `component_score_views`, `component_view_fallbacks`,
  `path_level_eligibility_reason`,
  `uncertainty_flags`, `explanation`, `as_of`, `policy_digest`,
  `calculation_version`.

The three verification partitions contain only `Finding` and
`AttackTransition` IDs. `valid_supporting_observation_ids` and
`valid_supporting_evidence_ids` contain source-contract-valid support only;
they do not imply verification. `invalid_support_record_ids` contains
missing, duplicate-reference, cross-assessment, malformed, or inconsistent
support IDs and is never treated as a rejected lifecycle partition. Invalid
support isolation follows the dependency closure:
1. If an invalid support ID is directly required by a Finding in its own direct
   support, that Finding emits `potential_incomplete` (`accepted_eligible=False`,
   `accepted_ineligibility_reason="invalid_required_support"`) and cannot emit
   accepted or potential-unverified for any route; every transition route
   depending on that Finding is also rendered incomplete.
2. If invalid support belongs to one transition route, that specific route
   emits `potential_incomplete` (`accepted_eligible=False`). A route with
   invalid required support must never appear in a positive
   `potential_unverified` record: it is strictly excluded from that view's
   `route_transition_ids`, `route_finding_ids`, support partitions, confidence,
   source IDs/digests, and eligibility. An independent valid verified route
   produces an `accepted` record (`accepted_eligible=True`), and an independent
   valid unverified route produces a `potential_unverified` record
   (`accepted_eligible=False`), both completely uncontaminated by the invalid
   route.
3. Shared invalid support renders all dependent routes incomplete.
4. Invalid support belonging exclusively to a rejected Finding remains
   strictly quarantined in rejected diagnostic provenance and does not
   contaminate an independent valid route.
5. In path scoring, an invalid required representative component causes the
   path to fail closed (`MissingPathComponentViewError` with
   `invalid_required_support`).
6. An independent valid route is evaluated strictly on its own valid support.
The invalid ID remains in provenance (`invalid_support_record_ids`) and is not
silently dropped. `confidence` is derived only from the Finding, Observation,
and AttackTransition `ConfidenceLevel` fields that participate in the score;
Evidence IDs and digests never supply or imply confidence.

The exact types are: `score_id`, `assessment_id`, `subject_type`, and
`subject_id` are required strings; only `context_asset_id` and
`original_endpoint_asset_id` are optional strings; `endpoint_role` and
`projection_granularity` are stable strings/enums;
technical and business bounds are `float | None`; status, view, band, and
numeric-result fields use the enums above; `accepted_ineligibility_reason`
and `path_level_eligibility_reason` are stable strings or `None` and include
`invalid_required_support` when applicable; boolean gates are `bool`; ID and
digest collections are sorted `tuple[str, ...]`; `component_score_views` is a
sorted immutable tuple of `(score_id, requested_view, actual_view)`; and
`component_view_fallbacks` is a sorted immutable tuple of
`(requested_view, actual_view, score_id, reason)`. `dimensions` is a sorted
immutable tuple of `RiskDimension`. `as_of` is aware UTC. A score rejects a
missing required ID, a non-finite bound, a view/contribution mismatch, a
cross-assessment source, duplicate IDs, or a rejected record in a positive
support partition. A referenced invalid support record is represented by the
`potential_incomplete` score contract with `accepted_eligible=False`; it is
not silently dropped and does not make the invalid record a lifecycle
rejection. `score_id` is derived only after these validations.

`technical_score_*` and `business_score_*` always describe the calculated
numeric result for this item's own `score_view`; they never mean “accepted
contribution.” A potential score therefore retains its calculated numeric
value, while `accepted_eligible=False` and
`contribution_views=(score_view,)` prevent it entering accepted maxima.
Rejected scores may retain diagnostic numeric values with
`numeric_result_kind="ineligible"`, but their singleton contribution view is
`("rejected",)` and it has no positive maximum. `confidence`,
`verification_status`, route IDs, and provenance are per-record and therefore
cannot silently combine accepted and potential meanings.

The allowed `score_view`/`contribution_views` values are `accepted`,
`potential_unverified`, `potential_incomplete`, `structural`, `blocked`,
`scenario`, and `rejected`. `scenario` is mutually exclusive with accepted
and potential views. `blocked` carries a complete zero-feasibility result only
when a non-rejected verified evaluation established `0.00`; it is not a
positive accepted maximum. `structural` and `potential_incomplete` cannot be
ranked as complete accepted scores.

For every view, `verification_status` is derived only from actual
verification-bearing records; it is not copied from an Observation/Evidence
lifecycle because those records have none. Accepted is `VERIFIED` only when
all applicable verification-bearing support is verified and no invalid
required support exists. Potential views are `UNVERIFIED` unless verified
support is the only included verification-bearing support; valid
Observation/Evidence records do not alter that status, while invalid required
support forces `potential_incomplete` and `accepted_eligible=False`;
blocked/structural retain the transition/path status that produced the
diagnostic; scenario is `UNVERIFIED` because modeled evidence is not
verification; and rejected is always `REJECTED`. Confidence is calculated
independently for each view.

### 5.5 `ScoredMaxSummary`

Fields: `category`, `view`, `dimension` (`technical` or `business`),
`minimum`, `maximum`, `score_status`, `tied_score_ids`, `excluded_score_ids`,
and `diagnostic_score_ids`.

Types are `category: str`, `view: RiskView`, `dimension: str`,
`minimum: float | None`, `maximum: float | None`, `score_status:
RiskScoreStatus`, and sorted immutable ID tuples for the three ID fields.
Validation requires both bounds absent for an empty/non-rankable bucket, finite
`0 <= minimum <= maximum <= 100` otherwise, and `tied_score_ids` to be exactly
the included IDs whose upper bound equals the bucket maximum. Summary identity
includes the category, view, dimension, bounds, status, and all ID tuples.

`view` accepts every produced view: `accepted`, `potential_unverified`,
`potential_incomplete`, `structural`, `blocked`, `scenario`, and `rejected`.
For a bucket `B` containing eligible numeric intervals
`[l_i,u_i]`, the summary is the interval of the maximum score:

```text
U_B = max_i(u_i)
L_B = max_i(l_i)
ScoredMaxSummary.minimum = L_B
ScoredMaxSummary.maximum = U_B
```

`tied_score_ids` retains every included score with `u_i == U_B`, sorted by
`score_id`; equal upper bounds are never broken by an arbitrary first record.
`excluded_score_ids` retains every candidate excluded from that exact
category/view/dimension bucket, including incomplete, unavailable, wrong-view,
rejected, and non-rankable records. `diagnostic_score_ids` retains rejected or
blocked diagnostics when their numeric values are deliberately kept separate.
Accepted, potential-unverified, potential-incomplete, structural, blocked,
scenario, and rejected buckets are never merged. Incomplete/unavailable
records are excluded from accepted buckets. Empty or rejected-only buckets
have `minimum=None`, `maximum=None`, and a non-rankable status; rejected
diagnostics do not become a positive maximum.

### 5.6 `AssetRiskSummary`

Fields: `assessment_id`, `asset_id`, `asset_content_digest`, `maxima` (a
sorted tuple of `ScoredMaxSummary`), `risk_presence`, `coverage_state`,
`classification`, `source_record_ids`, `source_content_digests`,
`policy_digest`, and `summary_id`.

Types are required string IDs/digests, immutable tuples for maxima and source
collections, `risk_presence: str`, `coverage_state: CoverageStatus`,
`classification: str`, and `policy_digest: str`. `asset_content_digest` is the
canonical Asset digest. Maxima are sorted by `(category, view, dimension)`;
duplicate bucket keys, cross-assessment records, or a classification that does
not follow the precedence below fail closed. `summary_id` includes every field.

`risk_presence` is one of `none`, `accepted`, `potential`, `rejected_only`,
or `accepted_and_potential`; it is independent of coverage. `coverage_state`
is one of `unassessed`, `assessment_incomplete`, `assessed_clean`, or
`assessed_with_risk`. `classification` is derived with this precedence:

1. no relevant records and no risk → `unassessed`;
2. incomplete/unproven coverage → `assessment_incomplete`, regardless of
   accepted or potential risk presence;
3. complete coverage plus no positive risk → `assessed_clean`;
4. complete coverage plus accepted or potential risk → `assessed_with_risk`.

Thus accepted risk with incomplete coverage is represented as
`coverage_state="assessment_incomplete"`, `risk_presence="accepted"`, and
`classification="assessment_incomplete"`; it is not contradictory and is not
silently relabelled clean.

### 5.7 `AssessmentRiskSummary`

Fields: `assessment_id`, `summary_id`, `asset_summaries`, `maxima`,
`accepted_maxima`, `potential_unverified_maxima`,
`potential_incomplete_maxima`, `scenario_maxima`, `structural_maxima`,
`blocked_maxima`, `rejected_maxima`, `rejected_counts`, `coverage_counts`,
`source_record_ids`, `source_content_digests`, `as_of`, `policy_digest`, and
`calculation_version`.

Types are required string IDs/versions, sorted immutable tuples of
`AssetRiskSummary` and `ScoredMaxSummary` for every summary collection,
immutable mappings/tuples for counts, aware UTC `as_of`, and stable enum/status
strings for the view-specific buckets. The seven view fields are always
present, even when empty; empty buckets use the contract in 5.5. The summary
identity includes all asset-summary IDs, all maxima IDs, counts, coverage
results, source digests, policy digest, `as_of`, and calculation version.

Accepted, potential-unverified, potential-incomplete, structural, blocked,
scenario, and rejected summaries are separate fields and separate buckets.
Scenario values never enter accepted or either potential maximum. Rejected
values never enter a positive maximum, though their diagnostic interval and
IDs remain auditable in the rejected summary.

### 5.8 Helper results and error codes

Internal helper results are also frozen, typed, and hashed when returned in a
public result: `ExposureResolution(status: RiskDimensionStatus, value_min:
float | None, value_max: float | None, matched_observation_ids:
tuple[str, ...], conflict_observation_ids: tuple[str, ...],
service_match_asset_id: str | None, explanation: str)`;
`FeasibilityResult(value_min: float | None, value_max: float | None, status:
RiskScoreStatus, evaluation_status: TransitionEvaluationStatus,
explanation: str)`; `SupportPartitions` with immutable ID tuples named
`verified_support_record_ids`, `unverified_support_record_ids`, and
`rejected_support_record_ids` for verification-bearing Finding/AttackTransition
support; `invalid_support_record_ids`; `valid_supporting_observation_ids`;
and `valid_supporting_evidence_ids`; plus `has_mixed_verification: bool` and
`supporting_evidence_state: str`. Invalid support is not a rejection
partition, and valid Observation/Evidence IDs never enter a verification
partition. The helper also records whether invalid required support makes the
score incomplete; duplicate IDs in a caller-supplied helper collection raise
`M13-E-DUPLICATE-ID`, while duplicate references inside a resolved source
record remain malformed invalid support; and
`ComponentViewResolution(requested_view: RiskView, actual_view: RiskView,
score_id: str, fallback_reason: str | None)`. Each rejects duplicate IDs,
cross-assessment IDs, invalid enum values, and non-finite bounds. Helper
results are internal and may not be serialized as M8 records.

Every M13 exception has a stable code and immutable diagnostic fields. The
mapping codes are `M13-E-MISSING-SERVICE-HOST`, `M13-E-MISSING-NODE`,
`M13-E-MISSING-ASSET`, `M13-E-CROSS-ASSESSMENT`, `M13-E-AMBIGUOUS-ENDPOINT`,
`M13-E-UNRESOLVED-ENDPOINT`, `M13-E-UNRESOLVED-SUBJECT`,
`M13-E-AMBIGUOUS-SUBJECT`, `M13-E-INCONSISTENT-ENDPOINT`,
`M13-E-MISSING-TRANSITION-SCORE`, and `M13-E-MISSING-PATH-VIEW`. Impact and
input codes are `M13-E-IMPACT-SUBJECT-MAPPING`,
`M13-E-DUPLICATE-BUSINESS-IMPACT`, `M13-E-INVALID-AS-OF`,
`M13-E-INVALID-CANONICAL-VALUE`, `M13-E-CROSS-ASSESSMENT-SCORE`,
`M13-E-DUPLICATE-ID`, and `M13-E-INVALID-LIFECYCLE`. The serialized error
contract contains `error_code`, `message`, `assessment_id` when known, and
sorted diagnostic IDs; messages are explanatory and never parsed by M13.

## 6. Canonical content hashing and identity

### 6.1 Canonical serialization

The existing M8 `security_serialization.canonical_json()` is source-verified to
serialize enum values as plain values, reject unordered sets, preserve list/
tuple order, use `ensure_ascii=True`, and serialize supported domain dataclasses
by declared fields. M13 must not claim that function already provides M13
identity semantics. The following is the separate M13 canonical serializer for
derived models and digests; M8 bundle serialization remains unchanged.

M13 canonical serialization is UTF-8 JSON with sorted object keys,
`separators=(",", ":")`, `ensure_ascii=False`, and no insignificant
whitespace. Every value is tagged where ambiguity matters:

- `None` is JSON `null`; a missing field uses the distinct object
  `{"$missing":true}`; an empty collection remains `[]` or `{}` and is not
  missing.
- Enum values serialize as `{"$enum":"fully.qualified.Enum","value":"..."}`.
- `datetime` values must be timezone-aware UTC and serialize as ISO-8601 with
  six fractional digits and trailing `Z`.
- Strings are Unicode strings; bytes use a tagged base64 representation.
- Integers are decimal JSON integers. Booleans are JSON booleans and never
  integers.
- Floats must be finite. They serialize using a tagged decimal string from
  `format(value, ".17g")`; `-0.0` normalizes to `0.0`; NaN and infinity raise
  `InvalidCanonicalValueError`.
- Tuples and lists preserve order with a tagged sequence. Sets and frozensets
  sort their individually canonicalized byte strings before serialization.
- Mappings, including `FrozenDict`, sort canonicalized key bytes and serialize
  sorted key/value pairs. They are not serialized using runtime iteration
  order.
- Dataclasses serialize a type-qualified tag and declaration field names in
  lexicographic order. Nested condition content is serialized in full; the
  current `AttackTransition.condition` is a string, so the complete string is
  included rather than only extracted variable names.

### 6.2 Source-field dependency matrix

The matrix is the complete core dependency contract. `Included` means the
field is part of that source record's canonical digest even when it only
affects attribution or an explanation. A field intentionally excluded would be
listed with an exclusion reason; none of the fields below is excluded.

| Source model | Field | Used by which calculation | Included in canonical hash? | Reason |
|---|---|---|---|---|
| `Assessment` | all fields | assessment identity, scope limitation, coverage/provenance | yes | summary contents and interpretation depend on the assessment |
| `Asset` | `record_id`, `assessment_id` | identity, assessment validation | yes | binds content to source and assessment |
| `Asset` | `asset_type` | HOST/SERVICE resolution, attribution | yes | changes projection behavior |
| `Asset` | `display_name` | attribution and explanation | yes | provenance-visible output |
| `Asset` | `criticality` | asset context `A` | yes | changes score |
| `Asset` | `domain_schema_version` | validation | yes | changes interpretation contract |
| `Asset` | `environment` | grouping/attribution policy | yes | policy-visible context |
| `Asset` | `tags` | grouping/attribution policy | yes | tags may affect grouping and explanation |
| `Host` | all fields | service-to-host resolution and attribution | yes | parent mapping and explanation use the record |
| `Service` | all fields | service-to-host resolution and attribution | yes | host, endpoint, product, and version provenance |
| `Observation` | all fields | exposure, confidence, freshness, conflict, provenance | yes | every observation input is scoring-relevant |
| `Evidence` | all fields | source selection, freshness, provenance, explanation | yes | digest and metadata affect eligibility/explanation |
| `Finding` | all fields | severity, confidence, verification, subject mapping, provenance | yes | every finding field can affect a derived result or explanation |
| `AttackTransition` | all fields | endpoint mapping, feasibility, confidence, verification, provenance | yes | condition and all lifecycle fields affect scoring |
| `TraceableAttackPath` | all fields, including ordered `node_ids` and every hop | path composition, status, representative/alternative provenance | yes | exact path composition and all path-derived output are bound |
| `BusinessImpactInput` | all fields, including `impact_min`, `impact_max`, `subject_kind`, `subject_id`, `created_at`, `source_record_ids`, and `rationale_code` | business score, impact mapping, duplicate validation, impact provenance | yes | any mutation can change the business interval, association, explanation, or eligibility |
| `GraphProjection` | assessment ID, granularity, include-rejected flag, self-loop flag, graph node IDs/attributes, graph edge attributes, reconstructed node-to-asset pairs, service-to-host pairs, representative transition IDs, collision/self-loop records, eligible transition IDs | HOST/SERVICE resolution, path lookup, representative selection | yes | projection changes can change attribution, paths, or selected scores |

For `GraphProjection`, M13 serializes a deterministic public snapshot using
`graph.node_ids()`, graph node/edge attributes, `get_asset()`,
`get_node_id()`, `service_by_asset_id`, `host_by_id`,
`get_representative_transition()`, `collisions`, and `self_loops`. It does not
hash function identity or private dictionary iteration order.

### 6.3 Digests and score IDs

`source_content_digest(record)` is `sha256:` plus SHA-256 of the canonical
record bytes. `source_content_digests` is a sorted, deduplicated tuple of
`<type>:<record_id>:<digest>` values. Every derived score ID hashes a canonical
object containing `calculation_version`, `policy_digest`, `as_of`, complete
API context, source record IDs, source content digests, dimensions, lifecycle
view, per-view confidence and verification, route ID partitions, mapping IDs,
component score IDs, and every `BusinessImpactInput` content digest used by
the record. The impact digest is included even when the input is complete and
its numeric bounds happen to be unchanged by another field mutation.
Consequently, accepted and potential records for the same source finding are
intentionally different identities.

Finding scores include the finding, subject/context assets, all observations
and evidence used, all transitions considered by the disjunction, and the
projection snapshot when present. Transition scores include the transition,
both endpoint assets and parent records, linked findings/observations/evidence,
and projection snapshot. Path scores include the exact path, every component
target score ID, the requested/actual component-view mapping and fallback
provenance, all transition/asset/finding/evidence/impact source digests, and
the projection snapshot. Asset and assessment summaries include every source
digest consulted for maxima, coverage, mapping, provenance, and business
impact, plus all contributing and excluded score IDs.

Therefore a same-ID mutation of any scoring-relevant field changes its source
digest, the derived `source_content_digests`, and the affected score or summary
ID. A same-ID mutation of an impact's `impact_min`, `impact_max`,
`subject_kind`, `subject_id`, `created_at`, `source_record_ids`, or
`rationale_code` therefore changes every affected identity. No claim is made
that unreferenced external content mutations are detected.

## 7. Coverage and asset-state evaluation

### 7.1 Actual M9/M10 limitation

M9 `DiscoveryRun` retains `authorized_targets`, `scanned_targets`, adapter name,
and a generated bundle at runtime, but the M8 bundle retains only the resulting
assets, observations, and evidence. M10's `RawSystemArtifact` and config know
which collection categories were requested, but the synthesized bundle retains
observations and one evidence record, not per-collector success/error/skip/
unsupported/interrupted records or a persisted scope-completion record.
`Assessment.authorization_scope` is a tuple of strings and does not encode
per-asset exclusions. Current M8–M12 records therefore cannot prove complete
coverage or an authorized exclusion.

M13 must not invent those records and must not label an asset `assessed_clean`
from absence of findings, one observation, one evidence record, or a complete-
looking inventory payload.

### 7.2 Formal coverage contract

`CoverageEvaluation` is an internal immutable computation result, not a claim
that the current bundle contains a new source record. Its exact output is
`CoverageEvaluation(status, required_observation_types, present_observation_types,
required_activity_ids, collector_completion_proven, stale_observation_ids,
conflicting_observation_keys, missing_required_activity_ids,
explicit_exclusion_asset_ids, unproven_activity_ids, source_record_ids,
explanation)`. Field types are `status: str`, every ID/type collection:
`tuple[str, ...]`, `collector_completion_proven: bool`, and `explanation: str`;
all collections are sorted immutable tuples. `status` is one
of `unassessed`, `assessment_incomplete`, `assessed_clean`, or
`assessed_with_risk`. `collector_completion_proven` is true only when a
versioned input record explicitly proves successful completion for every
required activity; presence of an observation never sets it. The result is
frozen, hash/identity participates in all listed fields, and it serializes as
an M13 result envelope rather than as an M8 record. Current M8-M12 bundles
therefore produce only `unassessed` or `assessment_incomplete`.

The evaluator computes `CoverageEvaluation` from available records and the
policy's explicitly named required observation types:

The currently observed M9/M10 output vocabulary is fixed by source: M9
discovery synthesizes `host_reachability` and `port_state` observations
attached to the host asset; M10 host assessment synthesizes
`system_identity`, `account_privilege`, `network_interface`,
`installed_software`, `system_service`, `service_endpoint`, and
`hardware_metrics` observations attached to the host asset. M10 may also
create service assets, but it does not create a collector-status record for
each category. These types can satisfy only the corresponding observation
presence check, never the missing success/completion check.

1. Required activities must be named by policy; they are not guessed from
   asset type or from an empty finding set.
2. An observation type can satisfy only the observation-presence part of a
   requirement. A type-specific value is checked using the policy rule.
3. Successful completion, failed, skipped, unsupported, and interrupted
   collector states must be explicit source records. Current M8–M12 has none,
   so the corresponding condition is `unproven` and coverage is incomplete.
4. Scope exclusions must be explicit and tied to the asset. Current records do
   not provide that; the condition is incomplete, not successful.
5. Any stale required observation, conflicting required observation, missing
   required observation, or absent evidence required by the rule makes coverage
   incomplete.
6. Blocked transitions and rejected findings describe risk evidence, not scan
   completion. They never make coverage complete.
7. A finding-free asset is clean only with complete, explicit coverage; current
   bundles cannot supply that proof.

With current records, the only defensible outputs are `unassessed` when there
are no relevant observations/evidence and `assessment_incomplete` when any
assessment material exists without explicit completion/scope proof. The
`assessed_clean` and `assessed_with_risk` states remain reserved for a future
versioned source contract that supplies the missing explicit records; M13 must
not emit them from current M8–M12 bundles.

### 7.3 Coverage precedence and required tests

Coverage and risk presence are evaluated independently. A risk-bearing asset
with incomplete coverage has `coverage_state="assessment_incomplete"` and a
non-empty `risk_presence`; it does not become clean and does not create a
contradictory `assessed_with_risk` label. The tests must cover:

- no assessment records → `unassessed`, no risk;
- an asset fixture intended to represent complete successful coverage with no
  findings but no explicit completion record → `assessment_incomplete`, not
  `assessed_clean`;
- one missing required observation/collector → incomplete;
- failed, skipped, unsupported, or interrupted collector state when represented
  by a test fixture → incomplete;
- stale observations → incomplete;
- conflicting observations → incomplete;
- an excluded scope without an explicit persisted exclusion → incomplete;
- blocked transitions only → risk presence may be `none` or `rejected_only`,
  but coverage is not complete;
- rejected findings only → `rejected_only`, no positive maximum, coverage not
  complete;
- potential findings with incomplete coverage → potential risk plus incomplete
  coverage;
- accepted risk with incomplete coverage → accepted risk plus incomplete
  coverage, never clean.

## 8. Public API contracts

All APIs require an aware UTC `as_of`; naive or non-UTC timestamps raise
`InvalidAsOfError`. All input records must belong to the same assessment.

Every public API validates in this order: argument types and required fields;
aware-UTC `as_of`; caller-supplied collection identity and duplicate handling;
one assessment identity; source reference integrity; projection and
endpoint/subject mapping; lifecycle and evidence partitions; business-impact
cardinality and mapping; numerical inputs; then calculation and deterministic
ordering. A mapping is normalized to its declared key and a sequence is
indexed by its source ID. A duplicate ID in any caller-supplied record
collection, including duplicate mapping/sequence entries or a conflicting
record with the same ID, raises `M13-E-DUPLICATE-ID` before scoring; there is
no last-write-wins, arbitrary selection, or silent deduplication.

The support-reference contract is distinct from collection identity. A
missing referenced Observation/Evidence, a cross-assessment reference that
cannot resolve to the scoring assessment, a malformed or structurally invalid
referenced support record, a duplicate reference within a source record, or an
inconsistent support reference is recorded in `invalid_support_record_ids`. If
directly required by a Finding in its own direct support, it produces
`potential_incomplete` (`accepted_eligible=False`,
`accepted_ineligibility_reason="invalid_required_support"`) for that Finding
across all views and renders every dependent transition route incomplete. If
belonging to one transition route, it renders that specific route incomplete,
while an independent valid verified route supporting the same Finding is not
contaminated and produces an accepted score. If required by a representative
path component, path scoring fails closed (`MissingPathComponentViewError` with
reason `invalid_required_support`). Invalid support is not an API exception and
is not converted into a rejected lifecycle record. A cross-assessment or
malformed record supplied as a top-level collection member fails the
collection/source-contract validation before scoring with the named
cross-assessment or invalid-canonical-value error; it is not reinterpreted as
support. Missing required path components or endpoint/mapping failures raise
their named fail-closed errors. Repeated references to one valid record across
independent routes are allowed and represented once per partition with
relationship provenance; duplicate records are not.

Unrelated records may be supplied for a bundle, but every referenced record
must resolve. No API silently crosses assessments, chooses the first
duplicate, parses free text for a numeric score, or changes an M8-M12 record.

### 8.1 `score_finding(...) -> tuple[RiskScore, ...]`

```text
score_finding(
    finding: Finding,
    *, assets: Mapping[str, Asset] | Sequence[Asset],
    hosts: Mapping[str, Host] | Sequence[Host] = (),
    services: Mapping[str, Service] | Sequence[Service] = (),
    observations: Mapping[str, Observation] | Sequence[Observation],
    evidence: Mapping[str, Evidence] | Sequence[Evidence],
    transitions: Mapping[str, AttackTransition] | Sequence[AttackTransition] = (),
    context_asset_id: str | None = None, projection: GraphProjection | None = None,
    finding_feasibility: float | tuple[float, float] | None = None,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy, as_of: datetime
) -> tuple[RiskScore, ...]
```

The argument is one actual `Finding`. If it has one subject and
`context_asset_id=None`, the sole subject is inferred. If it has multiple
subjects and context is omitted, `AmbiguousSubjectContextError` is raised. An
explicit context must pass the exact subject/projection rules in 2.3.4. The
return tuple contains one immutable `RiskScore` per applicable view, ordered
by the fixed view order in Section 3.3; a mixed verified/unverified route set
therefore returns separate accepted and potential records.

`assets`, `hosts`, `services`, `observations`, `evidence`, and `transitions`
are mappings or sequences validated for unique IDs; duplicate IDs raise
`M13-E-DUPLICATE-ID` and are never silently deduplicated. Transitions must
reference the finding only through actual `finding_ids`; unrelated transitions
are ignored only if their IDs are not linked.

Invalid-support isolation follows Section 3.3:
- If `finding` directly requires invalid support in its own
  `supporting_observation_ids` or `evidence_ids`, it emits only
  `potential_incomplete` (`accepted_eligible=False`,
  `accepted_ineligibility_reason="invalid_required_support"`), retaining the
  invalid IDs in `invalid_support_record_ids`. No positive accepted or
  potential-unverified view can be emitted, and every transition route depending
  on this finding is rendered incomplete.
- If `finding`'s direct support is valid, and multiple transition routes are
  supplied: an incomplete route with invalid required support emits a
  `potential_incomplete` record (`accepted_eligible=False`,
  `accepted_ineligibility_reason="invalid_required_support"`) with that invalid
  support in `invalid_support_record_ids`. A route with invalid required support
  must never appear in a positive `potential_unverified` record: it is strictly
  excluded from that view's `route_transition_ids`, `route_finding_ids`, support
  partitions, confidence calculation, source record IDs, source content digests,
  and positive eligibility.
  - An independent valid verified route whose support closure is valid produces
    an `accepted` per-view record (`score_view="accepted"`, `accepted_eligible=True`)
    with `invalid_support_record_ids=()`.
  - An independent valid unverified route whose support closure is valid produces
    a `potential_unverified` per-view record (`score_view="potential_unverified"`,
    `accepted_eligible=False`) with `invalid_support_record_ids=()`, containing
    only valid routes in `route_transition_ids` and support partitions.
  Neither positive view is contaminated by the invalid support of the incomplete route.
- Shared invalid support invalidates all routes that depend on it.
- Invalid support belonging exclusively to a rejected Finding remains
  quarantined in rejected diagnostic provenance and does not contaminate an
  independent valid route.

A service subject requires either a validated projection or explicit
host/service records sufficient for the exact resolver; otherwise M13 raises
`UnresolvedSubjectAssetError` rather than guessing a parent. The finding's
severity, context, exposure, numerical feasibility, confidence, verification,
and eligibility are recorded separately. Multi-asset findings are scored once
per subject/context pair by the caller or summary builder. The builder
explicitly enumerates all subject IDs and calls this API with each resolved
context; it never relies on an arbitrary default.

Business-impact lookup uses the exact resolved asset mapping in 5.2; a service
subject under HOST therefore requires a host-scoped impact and retains both
service and host IDs in provenance. Validation failures include missing subject
asset, invalid or unresolved supporting observation/evidence (which yields the
documented incomplete result), cross-assessment top-level input, invalid
override, duplicate impact, duplicate caller-supplied IDs, impact-subject
mapping errors, mapping errors from Section 2, and rejected-record bypass
attempts.

### 8.2 `score_transition(...) -> tuple[RiskScore, ...]`

```text
score_transition(
    transition: AttackTransition,
    *, endpoint_role: Literal["source", "target"],
    assets: Mapping[str, Asset] | Sequence[Asset],
    hosts: Mapping[str, Host] | Sequence[Host],
    services: Mapping[str, Service] | Sequence[Service],
    findings: Mapping[str, Finding] | Sequence[Finding],
    observations: Mapping[str, Observation] | Sequence[Observation],
    evidence: Mapping[str, Evidence] | Sequence[Evidence],
    projection: GraphProjection,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy, as_of: datetime
) -> tuple[RiskScore, ...]
```

`endpoint_role` is exactly `"source"` or `"target"`. `projection` is required
and must be validated. The original endpoint ID is resolved by 2.3.3; the
resolved projected asset supplies `A`. Rejected transitions retain diagnostic
provenance but have no accepted contribution. The transition's evaluation and
verification status remain distinct. A transition's confidence is not derived
by comparing it to a verification enum; the weakest valid confidence is
derived only from the transition, linked Findings, and linked Observations'
actual `ConfidenceLevel` values. Evidence contributes no confidence. The
return tuple is one record per applicable lifecycle view, with each record's
route IDs, confidence, eligibility, score identity, and singleton contribution
view referring only to that view. No transition record is copied into an
accepted view when its own verification is unverified or rejected.
The lifecycle matrix in 3.7 is exhaustive: mixed verification support emits
separate accepted/potential records with exact support partitions and explicit
mixed verification provenance. Valid observations/evidence are retained as
support but cannot establish verification. Invalid support is isolated to its
dependency closure:
- If this transition directly requires invalid support (in `transition.evidence_ids`
  or through required linked findings/observations), this transition route emits
  `potential_incomplete` (`accepted_eligible=False`,
  `accepted_ineligibility_reason="invalid_required_support"`). No positive view
  (`accepted` or `potential_unverified`) can be emitted from this route, and
  this route is strictly excluded from `potential_unverified` provenance.
  Coexisting valid support within this transition cannot cure the invalid
  support or produce a positive view.
- If a linked Finding directly requires invalid support, that invalid support
  contaminates this transition route, forcing it to be incomplete.
- Invalid support belonging exclusively to a rejected Finding linked to this
  transition remains strictly in rejected diagnostic provenance and does not
  contaminate an independent valid transition route.
- An independent valid transition route is never contaminated by invalid
  support belonging to other routes. Valid support coexisting with invalid
  support does not make the affected route accepted or verified.

Endpoint business impact is the exact source/target context impact from 5.2;
it is never selected by severity, host proximity, or record order.

### 8.3 `score_attack_path(...) -> tuple[RiskScore, ...]`

```text
score_attack_path(
    path: TraceableAttackPath, *, projection: GraphProjection,
    transition_scores: Mapping[tuple[str, str, str], RiskScore],
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy, as_of: datetime
) -> tuple[RiskScore, ...]
```

`path` must be an actual `TraceableAttackPath`, and `projection` must have the
same assessment ID. Every node and representative transition is validated.
Every hop first uses the exact target lookup key from 2.3.5 for each requested
view, then the only permitted fallback is 2.3.6. The function emits separate
immutable path records for each applicable view using the exact aggregation in
4.1.1. Each path record preserves requested and actual component views,
fallbacks, rejected alternatives, and path-level eligibility. Parallel
alternatives are provenance unless a separate structural diagnostic explicitly
records them; they do not inflate representative aggregation. If a required representative component has invalid support, path scoring
fails closed with `MissingPathComponentViewError` carrying the stable reason
`invalid_required_support`; it does not substitute an alternative transition,
emit a positive path view, or convert invalid support into rejection. Unlike
finding scoring where alternative routes are disjunctive and an independent
valid route can produce an accepted score while another route is incomplete, an
attack path is a strictly sequential chain of required hops: every
representative component is mandatory, and no alternative transition may
silently replace an invalid representative path component. Thus finding,
transition, and path scoring apply the same underlying invariant: invalid
support is excluded from positive scoring, retained in provenance, and never
allowed to contaminate an independent valid evaluation.
`transition_scores` must contain one score per declared key; duplicate or
conflicting keys raise `M13-E-DUPLICATE-ID` or
`InconsistentEndpointMappingError` before path aggregation. Path confidence is
therefore derived only from M12 `overall_confidence` and the confidence values
already derived from Finding, Observation, and AttackTransition fields in the
component scores. Evidence in a component remains provenance/integrity input
and cannot contribute confidence. A missing required component still raises
`MissingPathComponentViewError`; it is not converted into invalid support or a
rejected path.

M12 `path_verified=False` remains false. Even if every representative hop is
`VERIFIED`, hop verification does not imply path verification, so the current
M12 path cannot enter the accepted path view. Under Revision 7 (normative rules
in `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md`), `score_attack_path()`
selects a single primary view from representative states using precedence
`REJECTED > SCENARIO > BLOCKED > STRUCTURAL > POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED`:
a conditionally feasible, non-hypothetical, non-rejected path emits
`potential_unverified` only (with `technical_score_status=incomplete`/`bounded`
if dimensions are incomplete/bounded); all-blocked and all-incomplete-evaluation
paths run numerical aggregation; `structural`, `scenario`, mixed `blocked`,
mixed `potential_incomplete`, and `rejected` paths emit diagnostic-only records
with `None..None` bounds (`ineligible` status/band for `rejected`;
`unavailable` for the others) and preserve per-hop `path_state:...` tags in
`uncertainty_flags`. Missing required components fail with
`MissingPathComponentViewError`. `prioritize_risks(view="accepted")` and
accepted assessment maxima therefore contain no M12 path score until a future
source contract permits `path_verified=True`. The Revision 7 path-scoring
behaviour advances the default `calculation_version` to `m13-v2`.

### 8.4 `build_assessment_risk_summary(...) -> AssessmentRiskSummary`

```text
build_assessment_risk_summary(
    bundle: LoadedAssessmentBundle, *, projection: GraphProjection,
    finding_scores: Iterable[RiskScore],
    transition_scores: Iterable[RiskScore],
    path_scores: Iterable[RiskScore],
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy, as_of: datetime
) -> AssessmentRiskSummary
```

`bundle` must be a `LoadedAssessmentBundle`; projection and every score/path
must match `bundle.assessment.record_id`. The builder validates source IDs,
content digests, endpoint keys, score fields, duplicate business impacts,
coverage inputs, and projection mappings before aggregation.

`finding_scores`, `transition_scores`, and `path_scores` are public
`Iterable[RiskScore]` collections of per-view records. Inside
`build_assessment_risk_summary()`, the builder consumes `transition_scores`
and constructs two internal lookup indexes:

1. **Internal four-field endpoint index**:
   `endpoint_index: dict[tuple[str, str, str, RiskView], RiskScore]`, keyed by:
   `(transition_id, endpoint_role, resolved_context_asset_id, score_view)`
   where `transition_id == score.subject_id`, `endpoint_role == score.endpoint_role`,
   `resolved_context_asset_id == score.context_asset_id`, and
   `score_view == score.score_view`. This index covers all scored endpoints
   (both `"source"` and `"target"` roles).
2. **Internal three-field path-facing target index**:
   `target_index: dict[tuple[str, str, RiskView], RiskScore]`, keyed by:
   `(transition_id, resolved_target_asset_id, score_view)`
   from Section 2.3.5, constructed from transition scores where
   `score.endpoint_role == "target"` and
   `resolved_target_asset_id == score.context_asset_id`.

**Duplicate-key and conflicting-index validation**:
- The public API never silently deduplicates, overwrites, or discards
  caller-supplied scores.
- When consuming `transition_scores`:
  - Every score must have `subject_type == "transition"`.
  - For each score, the four-field endpoint key
    `k4 = (score.subject_id, score.endpoint_role, score.context_asset_id, score.score_view)`
    is formed. If `k4` already exists in `endpoint_index`:
    - If the duplicate record has conflicting dimensions, statuses, confidence,
      support partitions, or `score_id`, the builder raises
      `InconsistentEndpointMappingError`.
    - If the duplicate record is an exact duplicate, caller-supplied duplicate
      records raise `M13-E-DUPLICATE-ID`.
    - `endpoint_index[k4] = score`.
  - If `score.endpoint_role == "target"`:
    - The builder verifies that `score.context_asset_id` equals the projection's
      resolved target asset: `resolve_transition_endpoint(projection, transition, "target")`.
      Any mismatch raises `InconsistentEndpointMappingError`.
    - The three-field target key
      `k3 = (score.subject_id, score.context_asset_id, score.score_view)` is formed.
    - If `k3` already exists in `target_index` or conflicts with an existing
      target score, the builder raises `InconsistentEndpointMappingError` (or
      `M13-E-DUPLICATE-ID` if identical).
    - `target_index[k3] = score`.
- **Exact view and resolved-target matching**: The internal target index
  preserves exact view and resolved-target matching from Section 2.3.5 and
  resolves fallback only by Section 2.3.6. It never searches across views,
  drops the view field, or uses a service ID when the path node is a host.
- **Index consistency check**: Every target entry in `endpoint_index` must have
  an identical corresponding entry in `target_index`, and every entry in
  `target_index` must originate from an identical entry in `endpoint_index`. Any
  discrepancy raises `InconsistentEndpointMappingError`.

For `finding_scores` (`Iterable[RiskScore]`), records must have
`subject_type == "finding"` and are indexed internally by
`(subject_id, context_asset_id, score_view)`. Duplicate identical entries raise
`M13-E-DUPLICATE-ID`; conflicting entries raise `AmbiguousSubjectContextError`
or `InconsistentEndpointMappingError`. For multi-subject findings, the builder
ensures each subject context is scored separately via Section 8.1 and retains
separate accepted and potential records.
For `path_scores` (`Iterable[RiskScore]`), records must have
`subject_type == "path"` and are indexed internally by `(subject_id, score_view)`.
Duplicate entries raise `M13-E-DUPLICATE-ID`.

For every exact `(category, view, dimension)` bucket, aggregation uses the
bounded maximum interval from 5.5: `minimum=max(score_min)` and
`maximum=max(score_max)` over included numeric scores. Ties retain every score
whose upper bound equals `maximum`; excluded IDs and diagnostic IDs are stored
on the summary. The builder creates separate summaries for accepted,
potential-unverified, potential-incomplete, structural, blocked, scenario,
and rejected views. Incomplete/unavailable scores (including those resulting
from invalid required support) are excluded from accepted maxima but remain
auditable through `excluded_score_ids`. If a multi-route finding produced an accepted score from an independent valid
route or a potential-unverified score from an independent valid unverified route
alongside a potential-incomplete score from an incomplete route with invalid
support, the valid scores participate in their respective positive maxima
(`accepted_maxima` or `potential_unverified_maxima`) while the
potential-incomplete score participates only in `potential_incomplete_maxima`
and `excluded_score_ids`. The invalid-support route is strictly excluded from
positive route provenance and maxima, remains fully auditable in
`potential_incomplete`, and cannot contaminate positive summaries. Invalid
support belonging exclusively to rejected findings remains quarantined in
rejected diagnostic provenance and never enters positive maxima.

### 8.5 `prioritize_risks(...)`

```text
prioritize_risks(
    scores: Iterable[RiskScore], *, view: RiskView,
    dimension: Literal["technical", "business"] = "technical",
) -> tuple[RiskScore, ...]
```

Only per-view scores whose `score_view == view` and whose singleton
`contribution_views == (view,)` have the requested view. Their status must be
rankable for that view. Accepted excludes unverified,
incomplete, structural, scenario, blocked-zero, and rejected scores. Potential
views may retain bounded numeric scores but never mix scenario or rejected
values. The ascending transformed key is:

```text
(-state_rank, -score_max, -confidence_rank, -verification_rank,
 -bottleneck, hop_count, score_id)
```

`state_rank` is policy-defined and includes scenario at its own rank; shorter
paths use positive `hop_count` so ascending sort prefers shorter paths. Global
reverse sorting is prohibited.

## 9. Worked examples and invariants

1. `S=.75`, `A=1`, `E=1`, `F=1` gives `T=75.00`, high band. Without impact,
   `B` is unavailable, not zero.
2. With `I=.50`, the same score gives `B=37.50`, medium band.
3. A verified finding with only an unverified satisfied transition retains
   `T=75.00` diagnostically, has `accepted_eligible=False`, and contributes
   only to `potential_unverified`.
4. A verified finding with one verified satisfied and one unverified satisfied
   transition returns two distinct records: the accepted record has `F=1.00`,
   accepted confidence, and only the verified route; the potential-unverified
   record has `F=1.00`, potential confidence, and both routes (because both have
   valid support closure). The unverified route does not enter accepted maxima.
   If an additional route with invalid support exists, that invalid route is
   strictly excluded from both accepted and potential-unverified records and
   appears only in a separate potential-incomplete record.
4a. A verified finding with one valid unverified satisfied route and one invalid
    verified satisfied route emits two records: a potential-unverified record
    containing only the valid unverified route (the invalid verified route is
    strictly excluded from its route IDs, support partitions, confidence, and
    eligibility), and a potential-incomplete record documenting the invalid
    verified route; no accepted record is emitted.
5. A verified blocked transition yields `F=0.00`, complete blocked status, and
   no positive reachability evidence. A rejected-only route yields unknown and
   ineligible, never zero-risk evidence.
6. An explicit `finding_feasibility=1.0` with a rejected supporting transition
   remains ineligible for accepted risk.
7. In SERVICE projection, a service target resolves to that service asset. In
   HOST projection, the same target resolves to its parent host; the service
   ID remains in `attributed_asset_ids` and provenance. Two services on one
   host produce the same resolved host context but distinct original IDs.
8. A path hop targeting a HOST node uses
   `(representative_transition_id, host_asset_id, score_view)`, exactly the
   same per-view key used by transition scoring.
9. Under Revision 7, scenario path scores are always diagnostic-only: they never
   receive numeric aggregation, their technical and business bounds remain
   unavailable (`None..None`), and they cannot enter numeric risk
   prioritization or maxima. An incomplete score is never ranked as complete
   accepted risk.
10. A rejected finding retains diagnostics and source digests but contributes
     to no positive maximum. An unverified transition retains its potential
     score but contributes no accepted transition maximum.
11. Valid observations/evidence can support a numerical score and provenance
    but cannot make a Finding or transition verified. Invalid support is
    isolated to its dependency closure: invalid support directly required by a
    Finding makes that Finding emit only `potential_incomplete`
    (`accepted_eligible=False`, `accepted_ineligibility_reason="invalid_required_support"`)
    for all routes and affects all dependent transitions. For a multi-route
    Finding whose direct support is valid, an independent valid verified route
    produces an accepted score, and an independent valid unverified route
    produces a potential-unverified score; invalid-support routes are strictly
    excluded from both positive views (`route_transition_ids`, support
    partitions, confidence, digests, eligibility) and emit a separate
    `potential_incomplete` score; independent valid routes are never
    contaminated. A required representative path component with invalid support
    fails closed (`MissingPathComponentViewError` with
    `invalid_required_support`) rather than silently substituting an
    alternative.
12. `filtered`, `unfiltered`, and `open|filtered` port states are unknown/
    incomplete, never observed open/closed evidence, and have no current
    closed-world policy exception. Any future inference would be separately
    marked `inferred`/`modeled`, uncertain, bounded, hashed, explained, and
    tested under a new source contract.
13. An asset with observations but no explicit collector completion is
    `assessment_incomplete` even when it has no findings. An asset with
    accepted risk and incomplete coverage keeps both facts separately.
14. For three hops with `(S,A,E,F)` equal to `(0.75,.50,1,1)`,
     `(1,1,.50,1)`, and `(.50,.75,1,.50)`, the path bottlenecks are
     `(.50,.50,.50,.50)`. With `lambda=.10`, `T_raw=6.25`, `L=.833333...`,
     and the outward-rounded technical result is `[5.20,5.21]`; with
     `I=.80`, business is `[4.16,4.17]`.
15. A valid Evidence record changes integrity/provenance and source hashing,
    but never changes finding, transition, or path confidence. Those confidence
     values use only Finding, Observation, AttackTransition, and M12
     `overall_confidence` values.
16. Duplicate IDs in any caller-supplied collection (including duplicate keys
    in `transition_scores` passed to `build_assessment_risk_summary()`) raise
    `M13-E-DUPLICATE-ID` (or `InconsistentEndpointMappingError` if conflicting).
    A missing, duplicate-reference, cross-assessment, malformed, or inconsistent
    Observation/Evidence record is invalid support: it makes only the affected
    route incomplete and non-positive. An independent valid route is not
    contaminated and emits accepted (if verified) or potential-unverified (if
    unverified); invalid-support routes are strictly excluded from positive
    provenance and emit `potential_incomplete`. Invalid support attached
    exclusively to a rejected Finding remains quarantined in rejected diagnostic
    provenance and does not contaminate an independent valid route. Shared
    invalid support renders all dependent routes incomplete.

## 10. Implementation milestones (planning only)

### M13.1 — Contract and hashing foundation

Implement the frozen model definitions, error codes, UTC validation, policy
digest, canonical serializer, source-field matrix, and mutation tests. Do not
change M8–M12 files. Test every canonical type, missing/`None`/empty
distinction, finite-float rule, nested condition, policy mutation, same-record-
ID source mutation, and every `BusinessImpactInput` field.

### M13.2 — Projection and lifecycle resolver

Implement the Section 2 resolver using only public `GraphProjection` members.
Add SERVICE/HOST tests, multi-service host tests, missing service-host mapping,
invalid service ID passed to `get_asset` boundary, missing graph node,
cross-assessment mapping, ambiguous endpoint mapping, and exact transition/path
target-key equality tests.

### M13.3 — Dimensions and finding scoring

Implement severity, criticality, exposure, freshness/conflict, numerical
feasibility, separate eligibility, confidence derivation, business-impact
duplicate validation, and `score_finding()`. Add every lifecycle matrix test
from Sections 3.5 and 3.7, including all confidence levels, omitted/explicit
context cases, separate mixed-route records, exact transition support
partitions, Evidence-excluded confidence derivation, caller-collection
duplicate errors, malformed duplicate-reference support, hard override
restrictions, all six canonical route-isolation scenarios from Section 3.3.1
(including strict exclusion of invalid-support routes from positive
`potential_unverified` records across `route_transition_ids`, `route_finding_ids`,
support partitions, confidence, source digests, and eligibility), independent
valid unverified routes producing `potential_unverified` and independent valid
verified routes producing `accepted` without contamination, finding-level direct
invalid support affecting all dependent routes, shared invalid support, and
quarantined rejected-finding invalid support.

### M13.4 — Transition and path scoring

Implement endpoint-specific per-view transition scoring and exact three-field
target-key path scoring plus the 2.3.6 component-view resolver. Implement the
Section 4.1.1 dimension bottleneck, length factor, business-impact, and
path-view eligibility rules. Add blocked, incomplete, not-evaluated, rejected,
mixed-verification, mixed-view fallback, missing-component, parallel-
alternative, structural-only, scenario, path verification, and
interval/length-factor tests, duplicate transition-score key errors,
route-scoped invalid-support isolation, and path fail-closed behavior on
required representative components with invalid support (raising
`MissingPathComponentViewError` with `invalid_required_support`, with no
alternative transition substitution).

### M13.5 — Aggregation and prioritization

Implement bounded `ScoredMaxSummary` intervals, tie retention, excluded and
diagnostic score IDs, `AssetRiskSummary`, internal four-field endpoint index and
three-field path-facing target index construction from
`transition_scores: Iterable[RiskScore]`, duplicate-key and conflicting-index
validation (`InconsistentEndpointMappingError` and `M13-E-DUPLICATE-ID`),
per-view assessment indexes, summary aggregation isolating incomplete scores
(and invalid required support) from accepted and potential-unverified maxima
while accepting valid routes of multi-route findings, coverage evaluation,
risk/coverage separation, scenario isolation, and transformed ranking. Count all
emitted per-view records in aggregation and complexity. Add all coverage tests
in Section 7.3, interval-summary tests, and maxima leakage tests.

### M13.6 — Serialization and compatibility

Implement deterministic derived-result serialization and round trips. Verify
all enum/tuple/mapping/status/bounds/provenance/digest fields, optional M13
envelope behavior, and unchanged loading/reporting of existing M8–M12 bundles.

### M13.7 — Final audit gate

Run the full regression suite, mutation suite, mapping suite, mathematical
boundary suite, serialization suite, and performance suite. Reconcile every
public signature, worked example, milestone test, acceptance criterion, and
traceability row before implementation approval.

## 11. Required test catalog

### 11.1 Projection and mapping tests

P01 SERVICE projection with a service finding and transition.
P02 HOST projection with the same records; service ID is not passed to
`get_asset()`.
P03 HOST projection with two services on the same host; both retain distinct
original IDs and resolve to one host context.
P04 missing service-to-host mapping raises `MissingServiceHostMappingError`.
P05 invalid service ID where a projected graph node is required raises
`MissingProjectedGraphNodeError`.
P06 cross-assessment asset/service/host/projection mapping raises
`CrossAssessmentMappingError`.
P07 missing resolved asset and ambiguous endpoint mapping fail closed.
P08 transition scoring and path lookup use exactly equal resolved target IDs.
P09 collision and self-loop metadata do not change the canonical representative
transition key silently.
P10 one-subject finding with omitted context infers exactly that subject.
P11 multi-subject finding with omitted context raises
`AmbiguousSubjectContextError`.
P12 explicit context that is not a valid SERVICE subject fails closed.
P13 service subject under HOST projection resolves to its parent host; missing,
ambiguous, and cross-assessment mappings fail explicitly.
P14 exact path component-view composition covers all-verified/unverified,
mixed accepted/potential-unverified, mixed accepted/potential-incomplete,
blocked, rejected representative, rejected alternative, scenario, structural,
incomplete, exact-key mismatch, and missing-component cases; only the verified,
non-rejected, non-scenario accepted-to-potential-unverified fallback is allowed,
with complete fallback provenance, and no fallback is allowed for
potential-incomplete.
P15 duplicate IDs in any caller-supplied record collection (including duplicate
keys in `transition_scores`) raise `M13-E-DUPLICATE-ID`; missing,
cross-assessment, malformed, or inconsistent referenced Observation/Evidence
support produces route-scoped `potential_incomplete` provenance, while duplicate
references inside an otherwise valid source record are malformed support and
never silently deduplicated.

### 11.2 Finding lifecycle tests

F01 verified finding plus verified satisfied transition → accepted.
F02 verified finding plus unverified satisfied transition only → potential,
not accepted.
F03 verified finding plus one verified and one unverified satisfied route →
accepted route plus potential provenance, no leak.
F04 verified finding plus blocked verified transition → complete blocked `F=0`.
F05 verified finding plus rejected transition → rejected route excluded.
F06 unverified finding plus verified satisfied transition → potential.
F07 rejected finding plus verified satisfied transition → no positive risk.
F08 explicit override plus rejected support → override cannot promote.
F09 mixed verified, unverified, and rejected alternatives → numerical max and
eligibility partitions remain separate.
F10 no transition → unknown feasibility.
F11 all four finding and transition confidence levels are tested independently.
F12 all evaluation states are tested with each verification state.
F13 mixed verified/unverified routes return distinct accepted and
potential-unverified records with distinct score IDs, confidence, route IDs,
eligibility, and provenance.
F14 assert the unverified route cannot appear in the accepted record or
accepted maxima.
F15 transition `VERIFIED` + `CONDITIONS_SATISFIED` with mixed verified/unverified
Finding support emits accepted from verified support and potential-unverified
from all valid non-rejected support; valid observations/evidence remain in
separate support partitions and do not establish verification. Evidence is
excluded from confidence even when its integrity is valid.
F16 every transition evaluation state combined with `VERIFIED`, `UNVERIFIED`,
and `REJECTED` transition status has the exact view and terminal rejection
behavior in 3.7; missing, duplicate-reference, cross-assessment, malformed, and
inconsistent Observation/Evidence support is invalid support, never a rejected
Observation/Evidence lifecycle state. Caller-collection duplicates raise
`M13-E-DUPLICATE-ID`; duplicate references inside a linked source record are
malformed invalid support.
F17 confidence changes do not upgrade verification; valid Observation/Evidence
support cannot promote a Finding or transition; Evidence never contributes
confidence; and a rejected Finding/transition cannot be promoted by another
finding, override, or policy.
F18 Scenario 1 (valid unverified route + invalid verified route): assert
`potential_unverified` contains only the valid unverified route in
`route_transition_ids` and support partitions; the invalid verified route is
strictly excluded from `potential_unverified` (contributes no confidence,
support, digests, or eligibility) and appears only in `potential_incomplete` with
`invalid_support_record_ids`; assert `accepted` is not emitted.
F19 Scenario 2 (valid verified + valid unverified + invalid route): assert
`accepted` contains only the verified route; `potential_unverified` contains
only verified and unverified routes (`has_mixed_verification = True`) and
strictly excludes the invalid route from route IDs, support partitions, and
confidence; assert `potential_incomplete` contains the invalid route.
F20 Scenario 3 (multiple routes sharing invalid support): assert all routes
requiring the shared invalid support are excluded from positive views and emit
`potential_incomplete`; an independent valid route produces its positive score
uncontaminated.
F21 Scenario 4 (Finding directly requires invalid support): assert Finding emits
only `potential_incomplete` with `invalid_required_support`, no positive view
is emitted, and every dependent transition route is rendered incomplete.
F22 Scenario 5 (exclusive rejected Finding invalid support): assert invalid
support exclusive to a rejected Finding remains quarantined in rejected
diagnostic provenance and does not contaminate independent valid findings or
routes.
F23 Scenario 6 (independent valid route unaffected by unrelated incomplete route):
assert `potential_unverified` is emitted from the valid unverified route without
contamination from an unrelated incomplete route.

### 11.3 Hash mutation tests

H01 mutate one scoring-relevant field in each of `Asset`, `Host`, `Service`,
`Observation`, `Evidence`, `Finding`, `AttackTransition`, and
`TraceableAttackPath` while retaining record ID; assert source digest,
`source_content_digests`, and derived score ID change.
H02 mutate nested/full transition condition content.
H03 mutate service-to-host mapping.
H04 mutate path representative and alternative transition IDs.
H05 mutate confidence and verification.
H06 mutate policy field, freshness/conflict rule, and coverage requirement.
H07 mutate summary membership/coverage input and assert summary identity
changes.
H08 assert fields intentionally not used are not claimed to be detected; the
matrix is the proof boundary.
H09 same-ID `BusinessImpactInput` mutations of `impact_min`, `impact_max`,
`subject_kind`, `subject_id`, `created_at`, `source_record_ids`, and
`rationale_code` change the impact digest and all affected score/summary IDs.

### 11.4 Numeric, status, and aggregation tests

N01 exact complete, bounded, unknown, unavailable, conflicted, and ineligible
dimension/status bounds.
N02 technical/business score semantics when potential numeric values cannot
enter accepted maxima.
N03 verified, unverified, rejected, incomplete, structural, blocked, and
scenario maxima remain isolated.
N04 rejected diagnostics retain provenance but no positive maximum.
N05 incomplete scores cannot rank as complete accepted scores.
N06 duplicate impact records fail for asset and path scopes.
N07 all eight ranking directions and stable ID tie-breaker.
N08 exact path bottleneck and length-factor boundary arithmetic.
N09 three-hop path example matches the Section 4.1.1 intermediate values and
outward-rounded technical/business intervals.
N10 all-verified hops with M12 `path_verified=False` produce only potential,
structural, blocked, scenario, or rejected path views and never accepted path
maxima.
N11 `build_assessment_risk_summary()` ingests `transition_scores: Iterable[RiskScore]`,
builds the internal four-field endpoint index and three-field path-facing target
index, enforces exact view and resolved-target matching, raises
`M13-E-DUPLICATE-ID` on duplicate keys with identical records, raises
`InconsistentEndpointMappingError` on conflicting records, conflicting target
mappings, or target context mismatches with projection, and asserts that no
scores are silently discarded.
N12 complete transition lifecycle matrix covers verification, evaluation,
verified/unverified/mixed/rejected Finding/transition states, valid
Observation/Evidence support, route-scoped invalid support, rejection
terminality, confidence independence with Evidence excluded, exact disjoint
support partitions, caller-collection duplicate errors, duplicate references
as malformed support, coexistence of valid and invalid support, and mixed
provenance; asserts that an independent valid route is not contaminated by
invalid support on another route, invalid-support routes are strictly excluded
from positive `potential_unverified` records (`route_transition_ids`,
`route_finding_ids`, support partitions, confidence, digests, and eligibility),
and direct invalid support on a Finding renders all dependent transition routes
incomplete.
N13 path scoring fails closed with `MissingPathComponentViewError` carrying
reason `invalid_required_support` when any required representative component
has invalid support, asserting that no alternative transition is silently
substituted; path component fallback records requested/actual views and
provenance, never promotes a potential path to accepted, and fails closed for
missing diagnostic/scenario/incomplete components.
N14 `ScoredMaxSummary` computes the bounded maximum interval
`[max(lower_i), max(upper_i)]`, retains all equal-upper-bound ties, separates
all seven views, and retains excluded/diagnostic IDs.
N15 SERVICE/HOST and transition source/target impact mapping accepts only the
exact canonical context, rejects duplicate/conflicting associations, and never
double counts a service and its parent host. It also covers responsive hosts
without open ports, non-responsive hosts with open-port evidence, multiple
open/closed ports, duplicate observations for one port, conflicting values,
different provenance sources, stale observations, missing values, unmatched
and ambiguous service matches, host-level reachability, separate source and
target endpoint attribution, and `filtered`, `unfiltered`, and `open|filtered`
port states. Those three states remain unknown/incomplete, cannot be relabeled
as observed open/closed by policy, and have no closed-world exception; any
future inferred exposure must be separately identifiable in provenance,
hashing, explanations, and tests. An unmatched port never exposes every
service.

### 11.5 Coverage tests

C01 no assessment records.
C02 purported complete/no-finding records without explicit completion proof.
C03 missing required collector/observation.
C04 failed collector.
C05 stale observations.
C06 conflicting observations.
C07 excluded scope without persisted exclusion.
C08 blocked transitions only.
C09 rejected findings only.
C10 potential findings with incomplete coverage.
C11 accepted risk with incomplete coverage.
C12 explicit future coverage source is rejected unless a versioned source
contract actually exists; current bundles cannot fabricate `assessed_clean`.

## 12. Complexity, security, and compatibility

Let `F` be findings, `T` transitions, `P` paths, `H` total path hops, `V` the
bounded number of possible emitted views, `K` the total number of emitted
per-view `RiskScore` records, `A` assets, and `M` canonical serialized bytes.
`V` is a fixed policy-independent maximum of seven views, while `K` counts
accepted, potential-unverified, potential-incomplete, structural, blocked,
scenario, and rejected records separately. Build indexes once: finding
subject/transition links in
`O(F+T)`, projection endpoint/context indexes in `O(T+A)`, and the endpoint
four-field plus path three-field per-view score dictionaries in `O(K)`.
Finding and transition scoring is
`O(V × (records + referenced evidence))`; path scoring is `O(V × H)`; summary
aggregation is `O(A+K)` including excluded/tied IDs; prioritization is
`O(K log K)`; canonical serialization is `O(M)`. Impact validation and digest
lookup are indexed by canonical `(assessment_id, subject_kind, subject_id)`.
The per-view structure therefore increases bounded constant work and total
output/storage, but does not introduce a hidden quadratic scan.

These are not constant-time claims without the stated indexes. No operation
uses sockets, subprocesses, exploit execution, credential collection, or
external APIs. Inputs and outputs remain immutable. Existing M8–M12 models,
serialization fields, graph behavior, and reports remain unchanged unless a
separately approved optional M13 envelope is requested.

## 13. Acceptance criteria

The plan is ready for implementation only when all of the following are
testable and approved:

- HOST/SERVICE resolution follows Section 2 exactly; `get_asset()` receives
  only projected node IDs; service-to-host, missing-node, missing-asset,
  cross-assessment, ambiguity, and endpoint inconsistency errors are explicit.
- Finding, transition, path, and assessment APIs use the same resolved target
  ID and exact per-view lookup key `(transition_id, target_asset_id,
  score_view)`; path composition permits only the explicit 2.3.6 fallback and
  records requested/actual views and path eligibility.
- Numerical feasibility and lifecycle eligibility are separate; all Section
  3 invariants hold; unverified satisfied transitions cannot create accepted
  reachability; overrides cannot bypass rejected records.
- Mixed verified/unverified routes produce separate immutable per-view
  `RiskScore` records with separate IDs, dimensions, confidence, eligibility,
  route IDs, provenance, and singleton contribution views. An unverified route
  cannot appear in or promote the accepted record.
- The complete transition lifecycle matrix covers evaluation, verification,
  valid Observation/Evidence support, invalid/unresolved support, and rejected
  Finding/transition states; Observation/Evidence never receive a lifecycle
  status; invalid support directly required by a Finding forces all dependent
  routes to be incomplete and non-positive; a route with invalid required
  Observation/Evidence support must never appear in a positive
  `potential_unverified` record and is strictly excluded from that view's
  `route_transition_ids`, `route_finding_ids`, support partitions, confidence,
  source digests, and eligibility; invalid support in one route is isolated to
  that route, allowing an independent valid verified route to produce an
  accepted per-view score and an independent valid unverified route to produce
  a potential-unverified score while the incomplete route produces
  `potential_incomplete`; shared invalid support invalidates all dependent
  routes; invalid support belonging exclusively to a rejected Finding remains
  quarantined in rejected diagnostics; a required representative path component
  with invalid support fails closed (`MissingPathComponentViewError` with
  `invalid_required_support`) without silent substitution; valid
  Observation/Evidence cannot establish verification; confidence remains
  independent; partitions are exact; rejection is terminal; and mixed
  verification provenance is explicit.
- Confidence derivation uses only actual `ConfidenceLevel` fields on Finding,
  Observation, AttackTransition, and M12 path aggregates. Evidence has no
  confidence field and contributes only to integrity, provenance, hashing, and
  evidence-state calculations; no digest, source type, retention class, or
  excerpt is used as confidence.
- Duplicate IDs in caller-supplied collections (including duplicate keys in
  `transition_scores` passed to `build_assessment_risk_summary()`) raise
  `M13-E-DUPLICATE-ID` (or `InconsistentEndpointMappingError` if conflicting)
  before scoring and are never silently discarded. Missing, cross-assessment,
  malformed, or inconsistent referenced support produces route-scoped
  invalid-support provenance and `potential_incomplete`/non-positive output;
  duplicate references inside a resolved source record are malformed support and
  are not silently deduplicated. Invalid support owned only by a rejected Finding
  does not contaminate an independent valid route, while rejected Findings never
  support positive risk.
- Exposure attribution matches the actual M9/M10 payloads: host reachability
  may establish host-level exposure independently, but port evidence is
  assigned to a service only by exact host/protocol/port and service-name where
  available; conflicts, stale/missing values, ambiguous matches, and source
  disagreements fail closed for ranking. `filtered`, `unfiltered`, and
  `open|filtered` remain unknown/incomplete and cannot be relabeled as observed
  open/closed; no current closed-world exception exists. Any future policy-
  controlled inference must be separately marked inferred/modeled, uncertain,
  bounded, hashed, explained, and tested under a new source contract.
- `RiskScore` keeps calculated technical/business values separate from
  accepted eligibility and contribution views; scenario, potential,
  incomplete, structural, blocked, and rejected values cannot leak into the
  wrong maxima.
- `RiskScoringPolicy` contains no field that can enable unverified or rejected
  records in accepted risk; verification restrictions are hard lifecycle rules.
- Path technical scoring follows the Section 4.1.1 bottleneck-dimension
  formula, not a minimum or average of component technical scores. Missing
  dimensions, length penalty, path impact, risk band, and status follow the
  exact stated rules.
- With current M12 records, `path_verified=False` prevents every path from
  entering accepted path risk; path outputs are potential, structural, blocked,
  scenario, or rejected as applicable.
- Risk dimension statuses, score statuses, and risk bands agree with their
  bounds and formulas.
- `BusinessImpactInput` is fully canonical-hashed. Its exact SERVICE/HOST and
  source/target endpoint association is validated; same-ID mutations of every
  impact field change affected score and summary identities.
- Every `ScoredMaxSummary` preserves the bounded interval of the maximum,
  retains equal-upper-bound ties, keeps excluded/diagnostic IDs, and isolates
  all seven views; incomplete/unavailable values cannot enter accepted maxima.
- The source-field dependency matrix includes every scoring, mapping,
  confidence, verification, freshness, conflict, path, attribution,
  provenance, and explanation field; mutation tests prove digest and score-ID
  changes.
- Canonical serialization distinguishes missing, `None`, and empty values;
  orders unordered collections deterministically; supports enums, mappings,
  tuples, sets, timestamps, nested conditions, and finite floats only.
- Coverage never infers success from no findings or one observation. Current
  M8–M12 bundles classify unproven coverage as unassessed/incomplete and never
  fabricate `assessed_clean`.
- Duplicate impact fails closed; confidence and verification remain independent;
  path verification remains distinct from hop verification.
- Omitted finding context is inferred only for exactly one subject; multiple
  subjects require explicit context and invalid SERVICE/HOST contexts fail
  explicitly.
- Summary identity includes all source records, impact and component digests,
  included/excluded/diagnostic score IDs, coverage inputs, mapping inputs,
  policy fields, and calculation version.
- `build_assessment_risk_summary()` accepts `transition_scores: Iterable[RiskScore]`,
  internally constructs the four-field endpoint index and three-field path-facing
  target index, preserves exact view and resolved-target matching, enforces
  duplicate-key and conflicting-index validation (`InconsistentEndpointMappingError`
  and `M13-E-DUPLICATE-ID`), and never silently discards duplicate or
  conflicting scores.
- Public API signatures, examples, milestones, tests, acceptance criteria, and
  traceability rows agree, with no obsolete model field or contradictory rule.

## 14. Traceability matrix

| Requirement | Final design section | Planned tests |
|---|---|---|
| Actual M8–M12 contract audit | §§2.1–2.2 | source inspection and compatibility suite |
| Canonical HOST/SERVICE mapping | §§2.3–2.5 | P01–P09 |
| Finding feasibility disjunction | §§3.1–3.6 | F01–F14, F17 |
| Complete transition lifecycle, valid/invalid support, and mixed provenance | §§2.1–2.2, 3.3, 3.3.1, 3.7, 5.4, 5.8, 8.1–8.3 | F15–F23, N12, N13 |
| Separate mixed-route per-view scores | §§3.3, 3.3.1, 5.4–5.5, 6.3, 8.1 | F13–F14, F18–F19, N02–N05 |
| Numerical feasibility vs eligibility | §§3.1–3.7, 5.4 | F01–F23, N02–N05, N12 |
| Complete source hashing, including impact input | §§5.2, 6.2–6.3 | H01–H09 |
| RiskScore lifecycle/value separation | §§4.2, 5.4–5.7 | N02–N05, N11 |
| Exact exposure aggregation, uncertainty, and attribution | §§4.1, 4.1.0, 5.1 | N15, H06 |
| Coverage machine-checkability and limitations | §7 | C01–C12 |
| Exact public API failure semantics | §§2.3.4–2.5, 8.1–8.5 | P04–P15, F08, N06, N11, N13 |
| Exact duplicate-ID errors versus route-scoped invalid support | §§3.3, 3.3.1, 3.7, 5.4, 5.8, 8.1–8.4 | P15, F16–F23, N11–N12 |
| Path composition, formula, and key equality | §§2.3.5–2.3.6, 4.1.1, 8.3 | P08, P14, N08–N13 |
| Confidence/verification independence, Evidence exclusion, valid/invalid support, and exact partitions | §§2.1–2.2, 3.3, 3.3.1, 3.5–3.7, 5.4, 5.8, 8.1–8.3 | F11–F23, N10, N12, P15 |
| Impact validation, exposure attribution, and SERVICE/HOST mapping | §§4.1.0, 5.2, 6.2–6.3, 8.1–8.2 | H09, N06, N15 |
| Deterministic prioritization and view isolation | §§5.5, 8.5 | N03, N07, N10–N14 |
| Bounded summaries, ties, and exclusion auditability | §§5.5–5.7, 8.4 | N02–N05, N11, N14, C10–C11 |
| Immutable serialization/backward compatibility | §§6, 10, 12 | H01–H09 plus serialization suite |
| Reconciled complexity | §12 | performance suite with explicit indexes |

## 15. Final planning decision

M13 will implement separate, explainable dimensions with bounded contextual
prioritization. It will use one canonical projection resolver, separate
immutable per-view score records for mixed lifecycle routes, separate numerical
feasibility from lifecycle eligibility, hash every declared scoring-relevant
source field, apply the exact bottleneck-dimension path formula, and report
coverage conservatively because current M8–M12 bundles lack collector-
completion and scope-attestation records. M13 remains opt-in, derived,
immutable, offline, and backward-compatible. Independent approval of this
corrected plan is required before any M13 source or test implementation begins.

**Revision History:**
- **Revision 6 (Approved Baseline):** Original M13 architecture and
  implementation plan, establishing immutable per-view `RiskScore` records,
  HOST/SERVICE projection resolution, route isolation, canonical hashing,
  coverage precedence, and M8–M12 compatibility.
- **Revision 7 (Owner-Approved Path-View Update):** Incorporates
  `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` as the normative path-view
  specification: diagnostic-only path records for `structural`, `scenario`,
  mixed `blocked`, mixed `potential_incomplete`, and `rejected`; single
  `potential_unverified` emission for all-satisfied paths with incomplete/bounded
  dimensions; `INELIGIBLE` status/band for `rejected` paths with per-rejected-hop
  component resolution; secondary `path_state:...` diagnostic tags and explicit
  `rejected_route_ids`; and `m13-v2` calculation version.

**Final status:** `APPROVED — REVISION 7`
