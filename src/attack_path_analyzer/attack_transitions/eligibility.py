"""Reachability classification and candidate transition eligibility evaluation.

Implements M12.2:
- Reachability classification:
    * Class 1: Explicit operator-provided AssessmentEntryPoint mapping supported by an M9 open-port observation;
      inferred, pair-specific relationship; not independently verified by M9 scanner-origin information.
    * Class 2: Explicit Routing Configuration (deferred)
    * Class 3: Same-subnet inference; strictly assigned ConfidenceLevel.LOW; must not independently establish
      network_reachable = true; must not be described as verified reachability.
    * Class 4: Unknown cross-subnet reachability; rejected.
- Eligibility filtering for NETWORK_SERVICE_EXPLOIT:
    * Port state check: open required; filtered/closed rejected without mutating observations.
    * Vulnerability check: confirmed applicability, CVSS attack vector AV:N required.
    * Self-loop prevention: source != target.
    * Rejection diagnostics recorded for all non-eligible candidates.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import ipaddress
import json
import re
from typing import Any

from ..security_models import (
    Asset,
    ConfidenceLevel,
    Evidence,
    Finding,
    Host,
    Observation,
    Service,
)
from .models import (
    AssessmentEntryPoint,
    CandidateTransition,
    TransitionCategory,
)

_CVSS_VECTOR_REGEX = re.compile(r"AV:([NALP])")


def extract_cvss_attack_vector(
    finding: Finding,
    evidence_by_id: Mapping[str, Evidence],
) -> str | None:
    """Extract CVSS attack vector token ('N', 'A', 'L', 'P') from finding or supporting evidence.

    Checks:
    1. Supporting advisory Evidence JSON excerpt ('cvss_v3_vector').
    2. Finding explanation narrative regex match.
    """
    for eid in finding.evidence_ids:
        evi = evidence_by_id.get(eid)
        if evi and evi.excerpt:
            try:
                data = json.loads(evi.excerpt)
                if isinstance(data, dict):
                    vec = data.get("cvss_v3_vector")
                    if isinstance(vec, str):
                        m = _CVSS_VECTOR_REGEX.search(vec)
                        if m:
                            return m.group(1)
            except (json.JSONDecodeError, TypeError):
                pass

    m = _CVSS_VECTOR_REGEX.search(finding.explanation)
    if m:
        return m.group(1)
    return None


def extract_cve_id(finding: Finding) -> str | None:
    """Extract CVE identifier (e.g. CVE-2026-1234) from finding title or explanation."""
    m = re.search(r"CVE-\d{4}-\d{4,7}", finding.title, re.IGNORECASE)
    if m:
        return m.group(0).upper()
    m = re.search(r"CVE-\d{4}-\d{4,7}", finding.explanation, re.IGNORECASE)
    if m:
        return m.group(0).upper()
    return None


def extract_cvss_score(
    finding: Finding,
    evidence_by_id: Mapping[str, Evidence],
) -> float | None:
    """Extract CVSS base score from supporting evidence or explanation."""
    for eid in finding.evidence_ids:
        evi = evidence_by_id.get(eid)
        if evi and evi.excerpt:
            try:
                data = json.loads(evi.excerpt)
                if isinstance(data, dict):
                    score = data.get("cvss_v3_score")
                    if isinstance(score, (int, float)):
                        return float(score)
            except (json.JSONDecodeError, TypeError):
                pass

    m = re.search(r"CVSS(?: v3\.1)? Base Score: (\d+(?:\.\d+)?)", finding.explanation)
    if m:
        try:
            return float(m.group(1))
        except ValueError:
            pass
    return None


def _get_host_ip_addresses(
    host: Host,
    observations_by_asset: Mapping[str, Sequence[Observation]],
) -> set[str]:
    """Collect all observed IPv4 addresses for a host."""
    ips: set[str] = set()
    for obs in observations_by_asset.get(host.asset_id, ()):
        if isinstance(obs.observed_value, dict):
            val = obs.observed_value
            if obs.observation_type == "network_interface":
                for addr in val.get("ipv4_addresses", ()):
                    if isinstance(addr, str) and addr.strip():
                        ips.add(addr.strip())
            elif obs.observation_type in ("host_reachability", "port_state"):
                addr = val.get("address")
                if isinstance(addr, str) and addr.strip():
                    ips.add(addr.strip())
    return ips


def are_ips_in_same_subnet(ip1_str: str, ip2_str: str) -> bool:
    """Check if two IP addresses/interfaces reside within the same subnet."""
    try:
        iface1 = ipaddress.ip_interface(ip1_str if "/" in ip1_str else f"{ip1_str}/24")
        iface2 = ipaddress.ip_interface(ip2_str if "/" in ip2_str else f"{ip2_str}/24")
        return iface1.network == iface2.network
    except ValueError:
        return False


def classify_reachability(
    source_asset_id: str,
    target_asset_id: str,
    source_host: Host | None,
    target_host: Host | None,
    entry_point_by_asset: Mapping[str, AssessmentEntryPoint],
    observations_by_asset: Mapping[str, Sequence[Observation]],
) -> tuple[str, ConfidenceLevel, str | None]:
    """Classify reachability relationship between source and target assets.

    Returns:
        (reachability_class, confidence, diagnostic_reason)
    """
    # Class 1: Explicit operator-provided AssessmentEntryPoint mapping supported by M9 open-port observation.
    # Inferred, pair-specific relationship; not independently verified by M9 scanner-origin information.
    if source_asset_id in entry_point_by_asset:
        return ("class_1", ConfidenceLevel.MEDIUM, None)

    # If hosts are absent, cannot infer subnet relationship -> Class 4: Unknown cross-subnet reachability; rejected.
    if source_host is None or target_host is None:
        return ("class_4", ConfidenceLevel.UNKNOWN, "missing_host_records_for_reachability")

    # Class 3: Same-subnet inference; strictly assigned ConfidenceLevel.LOW.
    # Must not independently establish network_reachable = true; must not be described as verified reachability.
    source_ips = _get_host_ip_addresses(source_host, observations_by_asset)
    target_ips = _get_host_ip_addresses(target_host, observations_by_asset)

    if not source_ips or not target_ips:
        return ("class_4", ConfidenceLevel.UNKNOWN, "missing_network_interface_observations")

    for s_ip in source_ips:
        for t_ip in target_ips:
            if are_ips_in_same_subnet(s_ip, t_ip):
                return ("class_3", ConfidenceLevel.LOW, None)

    # Class 4: Unknown cross-subnet reachability (different subnets without routing configuration); rejected.
    return ("class_4", ConfidenceLevel.UNKNOWN, "unknown_cross_subnet_reachability")


def find_target_port_state(
    target_asset_id: str,
    service: Service | None,
    observations_by_asset: Mapping[str, Sequence[Observation]],
    host_observations: Sequence[Observation],
) -> tuple[str | None, str | None, Observation | None]:
    """Inspect observations to determine target port state ('open', 'filtered', 'closed').

    Returns:
        (port_state, protocol, supporting_observation)
    """
    candidates = list(observations_by_asset.get(target_asset_id, ()))
    candidates.extend(host_observations)

    target_port = service.port_number if service else None
    target_proto = service.protocol.lower() if service else "tcp"

    for obs in candidates:
        if obs.observation_type == "port_state" and isinstance(obs.observed_value, dict):
            val = obs.observed_value
            obs_port = val.get("port")
            obs_proto = str(val.get("protocol", "tcp")).lower()
            obs_state = str(val.get("state", "")).lower()

            if target_port is None or obs_port == target_port:
                if target_proto is None or obs_proto == target_proto:
                    return (obs_state, obs_proto, obs)

    return (None, None, None)
