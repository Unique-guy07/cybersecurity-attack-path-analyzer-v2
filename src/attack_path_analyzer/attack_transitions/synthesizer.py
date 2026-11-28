"""Attack transition synthesis engine for Milestone 12 (Stage A: Synthesis).

Implements M12.4:
- Deterministic candidate discovery connecting M9 discovery, M10 host assessment, and M11 findings.
- Automatic NETWORK_SERVICE_EXPLOIT transition synthesis.
- Natural candidate deduplication key: (assessment_id, category, source, target, finding_id).
- Safe modeled scenario transition ingestion without overwriting empirical transitions.
- Stage A lifecycle initialization: evaluation_status = NOT_EVALUATED, verification_status = UNVERIFIED.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from typing import Any

from ..security_models import (
    Assessment,
    Asset,
    AttackTransition,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    Host,
    Observation,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from .condition_builder import (
    build_network_exploit_condition,
)
from .eligibility import (
    classify_reachability,
    extract_cve_id,
    extract_cvss_attack_vector,
    extract_cvss_score,
    find_target_port_state,
)
from .models import (
    AssessmentEntryPoint,
    CandidateTransition,
    ModeledScenarioTransition,
    TransitionCategory,
    generate_deterministic_transition_uuid,
)


def discover_candidate_transitions(
    assessment: Assessment,
    assets: Sequence[Asset],
    hosts: Sequence[Host],
    services: Sequence[Service],
    observations: Sequence[Observation],
    evidence: Sequence[Evidence],
    findings: Sequence[Finding],
    *,
    entry_points: Sequence[AssessmentEntryPoint] = (),
) -> tuple[tuple[CandidateTransition, ...], tuple[CandidateTransition, ...]]:
    """Discover and evaluate candidate attack transitions against empirical evidence.

    Returns:
        (eligible_candidates, rejected_candidates)
    """
    asset_by_id: dict[str, Asset] = {a.record_id: a for a in assets}
    host_by_id: dict[str, Host] = {h.record_id: h for h in hosts}
    host_by_asset_id: dict[str, Host] = {h.asset_id: h for h in hosts}
    service_by_id: dict[str, Service] = {s.record_id: s for s in services}
    service_by_asset_id: dict[str, Service] = {s.asset_id: s for s in services}
    evidence_by_id: dict[str, Evidence] = {e.record_id: e for e in evidence}
    entry_point_by_asset: dict[str, AssessmentEntryPoint] = {ep.asset_id: ep for ep in entry_points}

    observations_by_asset: dict[str, list[Observation]] = {}
    for obs in observations:
        observations_by_asset.setdefault(obs.asset_id, []).append(obs)

    findings_by_asset: dict[str, list[Finding]] = {}
    for f in findings:
        for aid in f.subject_asset_ids:
            findings_by_asset.setdefault(aid, []).append(f)

    # 1. Identify valid source assets (entry points + internal hosts)
    source_asset_ids: set[str] = set()
    for ep in entry_points:
        if ep.asset_id in asset_by_id:
            source_asset_ids.add(ep.asset_id)
    for h in hosts:
        source_asset_ids.add(h.asset_id)

    eligible: list[CandidateTransition] = []
    rejected: list[CandidateTransition] = []
    seen_keys: set[tuple[str, str, str, str, str]] = set()

    # 2. Iterate candidate source-target pairs
    for src_id in sorted(source_asset_ids):
        src_asset = asset_by_id.get(src_id)
        if not src_asset:
            continue
        src_host = host_by_asset_id.get(src_id)

        # Inspect target services (and target hosts with services)
        for tgt_asset in sorted(assets, key=lambda a: a.record_id):
            tgt_id = tgt_asset.record_id

            # Rule: Prevent self-loops
            if src_id == tgt_id:
                continue

            # Determine target service and host
            tgt_service: Service | None = None
            tgt_host: Host | None = None

            if tgt_asset.asset_type == "service":
                tgt_service = service_by_asset_id.get(tgt_id)
                if tgt_service:
                    tgt_host = host_by_id.get(tgt_service.host_id)
            elif tgt_asset.asset_type == "host":
                tgt_host = host_by_asset_id.get(tgt_id)

            # Collect target findings
            target_findings: list[Finding] = list(findings_by_asset.get(tgt_id, ()))
            if tgt_service and tgt_host:
                # Also check host-level findings if relevant
                target_findings.extend(findings_by_asset.get(tgt_host.asset_id, ()))

            host_obs = observations_by_asset.get(tgt_host.asset_id, ()) if tgt_host else ()

            # Target port inspection
            port_state, protocol, port_obs = find_target_port_state(
                tgt_id, tgt_service, observations_by_asset, host_obs
            )

            # Classify reachability
            reach_class, reach_conf, reach_diag = classify_reachability(
                src_id, tgt_id, src_host, tgt_host, entry_point_by_asset, observations_by_asset
            )

            # If there are no vulnerability findings for target, reject
            vuln_findings = [f for f in target_findings if f.finding_type == "vulnerability"]
            if not vuln_findings:
                # Record diagnostic rejection if port was probed
                if port_obs:
                    rej_candidate = CandidateTransition(
                        category=TransitionCategory.NETWORK_SERVICE_EXPLOIT,
                        source_asset_id=src_id,
                        target_asset_id=tgt_id,
                        target_service_asset_id=tgt_service.asset_id if tgt_service else None,
                        target_port=tgt_service.port_number if tgt_service else None,
                        protocol=protocol,
                        reachability_class=reach_class,
                        rejection_reason="no_applicable_vulnerability_finding",
                    )
                    rejected.append(rej_candidate)
                continue

            # Evaluate each vulnerability finding on target
            for f in vuln_findings:
                cve_id = extract_cve_id(f)
                cvss_vec = extract_cvss_attack_vector(f, evidence_by_id)
                cvss_score = extract_cvss_score(f, evidence_by_id)

                dedup_key = (
                    assessment.record_id,
                    TransitionCategory.NETWORK_SERVICE_EXPLOIT.value,
                    src_id,
                    tgt_id,
                    f.finding_id,
                )
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                # Supporting evidence & observations
                supp_obs: list[str] = list(f.supporting_observation_ids)
                if port_obs and port_obs.observation_id not in supp_obs:
                    supp_obs.append(port_obs.observation_id)
                supp_evi: list[str] = list(f.evidence_ids)

                candidate = CandidateTransition(
                    category=TransitionCategory.NETWORK_SERVICE_EXPLOIT,
                    source_asset_id=src_id,
                    target_asset_id=tgt_id,
                    target_service_asset_id=tgt_service.asset_id if tgt_service else None,
                    target_port=tgt_service.port_number if tgt_service else None,
                    protocol=protocol,
                    finding_id=f.finding_id,
                    cve_id=cve_id,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vec,
                    reachability_class=reach_class,
                    supporting_observation_ids=tuple(supp_obs),
                    supporting_evidence_ids=tuple(supp_evi),
                    confidence=reach_conf,
                )

                # Rejection checks:
                # 0. Finding verification status check: rejected findings cannot support attack transitions
                if f.verification_status == VerificationStatus.REJECTED:
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason="rejected_vulnerability_finding",
                        )
                    )
                    continue

                # 1. Filtered port check (preserves raw observation; logs diagnostic)
                if port_state == "filtered":
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason="traffic_filtered_from_scanner",
                        )
                    )
                    continue

                # 2. Closed port check
                if port_state == "closed":
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason="port_closed",
                        )
                    )
                    continue

                # 3. Missing open port observation
                if port_state != "open":
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason="target_port_not_observed_open",
                        )
                    )
                    continue

                # 4. CVSS Attack Vector check: must be Network (AV:N)
                if cvss_vec != "N":
                    reason = f"non_network_attack_vector_AV_{cvss_vec or 'unknown'}"
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason=reason,
                        )
                    )
                    continue

                # 5. Reachability check: Class 4 or missing entry-point mapping -> reject
                if reach_class == "class_4":
                    rejected.append(
                        CandidateTransition(
                            category=candidate.category,
                            source_asset_id=candidate.source_asset_id,
                            target_asset_id=candidate.target_asset_id,
                            target_service_asset_id=candidate.target_service_asset_id,
                            target_port=candidate.target_port,
                            protocol=candidate.protocol,
                            finding_id=candidate.finding_id,
                            cve_id=candidate.cve_id,
                            cvss_score=candidate.cvss_score,
                            cvss_vector=candidate.cvss_vector,
                            reachability_class=candidate.reachability_class,
                            supporting_observation_ids=candidate.supporting_observation_ids,
                            supporting_evidence_ids=candidate.supporting_evidence_ids,
                            confidence=candidate.confidence,
                            rejection_reason=reach_diag or "unknown_cross_subnet_reachability",
                        )
                    )
                    continue

                # Candidate is eligible!
                eligible.append(candidate)

    return (tuple(eligible), tuple(rejected))


def synthesize_transitions(
    assessment: Assessment,
    candidates: Sequence[CandidateTransition],
    *,
    modeled_scenarios: Sequence[ModeledScenarioTransition] = (),
    services_by_asset_id: Mapping[str, Service] | None = None,
) -> tuple[AttackTransition, ...]:
    """Synthesize validated AttackTransition records from eligible candidates and modeled scenarios.

    Stage A Lifecycle:
    - evaluation_status = NOT_EVALUATED
    - verification_status = UNVERIFIED
    - evidence_type = INFERRED (candidates) or MODELED (scenario transitions)
    """
    services_map = services_by_asset_id or {}
    transitions: list[AttackTransition] = []

    # 1. Synthesize candidate transitions
    for cand in candidates:
        if cand.rejection_reason is not None:
            continue

        trans_id = generate_deterministic_transition_uuid(
            assessment_id=assessment.record_id,
            category=cand.category,
            source_asset_id=cand.source_asset_id,
            target_asset_id=cand.target_asset_id,
            finding_id=cand.finding_id or "generic",
        )

        svc = services_map.get(cand.target_asset_id)
        svc_name = svc.service_name if svc else "service"
        cve_tag = cand.cve_id or "vulnerability"
        port_tag = f":{cand.target_port}" if cand.target_port else ""
        label = f"Exploit {cve_tag} on {svc_name}{port_tag}"

        condition = build_network_exploit_condition()

        trans = AttackTransition(
            transition_id=trans_id,
            assessment_id=assessment.record_id,
            source_asset_id=cand.source_asset_id,
            target_asset_id=cand.target_asset_id,
            label=label,
            condition=condition,
            evidence_type=EvidenceType.INFERRED,
            evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
            verification_status=VerificationStatus.UNVERIFIED,
            confidence=cand.confidence,
            finding_ids=(cand.finding_id,) if cand.finding_id else (),
            evidence_ids=cand.supporting_evidence_ids,
        )
        transitions.append(trans)

    # 2. Ingest modeled scenario transitions
    for i, scen in enumerate(modeled_scenarios):
        scen_id = generate_deterministic_transition_uuid(
            assessment_id=assessment.record_id,
            category=TransitionCategory.MODELED_SCENARIO_TRANSITION,
            source_asset_id=scen.source_asset_id,
            target_asset_id=scen.target_asset_id,
            finding_id=f"scenario_{i}_{scen.label}",
        )
        scen_trans = AttackTransition(
            transition_id=scen_id,
            assessment_id=assessment.record_id,
            source_asset_id=scen.source_asset_id,
            target_asset_id=scen.target_asset_id,
            label=scen.label,
            condition=scen.condition,
            weakness=scen.weakness,
            evidence_type=EvidenceType.MODELED,
            evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
            verification_status=VerificationStatus.UNVERIFIED,
            confidence=scen.confidence,
        )
        transitions.append(scen_trans)

    # Return deterministically sorted by transition_id
    return tuple(sorted(transitions, key=lambda t: t.transition_id))
