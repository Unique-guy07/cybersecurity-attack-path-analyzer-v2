"""Convert normalized discovery results into validated M8 domain records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Callable, Iterable
from uuid import UUID, uuid4

from ..security_models import (
    Assessment,
    Asset,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Host,
    Observation,
    Service,
    validate_security_records,
)
from .models import DiscoveredHost, DiscoveredPort, RawScanArtifact


def generate_deterministic_uuid4(value: str) -> str:
    """Return a stable UUID-shaped identifier for deterministic test fixtures."""
    digest = bytearray(hashlib.sha256(value.encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


@dataclass(frozen=True, slots=True)
class DiscoveryBundle:
    """Validated M8 records generated from one discovery run."""

    assessment: Assessment
    assets: tuple[Asset, ...]
    hosts: tuple[Host, ...]
    services: tuple[Service, ...]
    observations: tuple[Observation, ...]
    evidence: tuple[Evidence, ...]
    findings: tuple = ()
    transitions: tuple = ()


def _new_id(factory: Callable[[str], str], key: str) -> str:
    value = factory(key)
    UUID(value, version=4)
    return value


def synthesize_discovery_bundle(
    assessment: Assessment,
    hosts: Iterable[DiscoveredHost],
    *,
    artifacts: Iterable[RawScanArtifact] = (),
    id_factory: Callable[[str], str] | None = None,
    collected_at: datetime | None = None,
    provenance_source: str = "network_discovery",
) -> DiscoveryBundle:
    """Build and validate Assets, Hosts, Services, Observations, and Evidence."""
    factory = id_factory or (lambda _key: str(uuid4()))
    timestamp = collected_at or datetime.now(timezone.utc)
    host_records: list[Host] = []
    service_records: list[Service] = []
    assets: list[Asset] = []
    observations: list[Observation] = []
    evidence: list[Evidence] = []
    host_by_ip: dict[str, tuple[Asset, Host]] = {}
    service_by_key: dict[tuple[str, str, int], tuple[Asset, Service]] = {}
    obs_counts: dict[str, int] = {}

    artifact_list = tuple(artifacts)
    for index, artifact in enumerate(artifact_list):
        digest = artifact.sha256 or hashlib.sha256(artifact.raw_xml).hexdigest()
        excerpt: str | None = None
        if artifact.scan_completed or artifact.exit_status is not None:
            excerpt = json.dumps(
                {
                    "collector": artifact.source,
                    "collector_completion_proven": bool(artifact.scan_completed),
                    "exit_status": artifact.exit_status,
                },
                sort_keys=True,
            )
        evidence.append(
            Evidence(
                evidence_id=_new_id(factory, f"evidence:{index}:{digest}"),
                assessment_id=assessment.record_id,
                source_type=artifact.source,
                collected_at=timestamp,
                digest=digest,
                content_ref=f"sha256:{digest}",
                excerpt=excerpt,
            )
        )

    evidence_ids = tuple(item.evidence_id for item in evidence)
    for discovered_host in sorted(hosts, key=lambda item: item.addresses):
        if discovered_host.status != "responsive":
            continue
        for address in discovered_host.addresses:
            if address not in host_by_ip:
                asset = Asset(
                    record_id=_new_id(factory, f"host-asset:{address}"),
                    assessment_id=assessment.record_id,
                    asset_type="host",
                    display_name=address,
                )
                host = Host(
                    record_id=_new_id(factory, f"host:{address}"),
                    assessment_id=assessment.record_id,
                    asset_id=asset.record_id,
                    hostname=discovered_host.hostnames[0] if discovered_host.hostnames else address,
                )
                assets.append(asset)
                host_records.append(host)
                host_by_ip[address] = (asset, host)
            host_asset, host_record = host_by_ip[address]
            state = discovered_host.status
            host_obs_key = f"host-observation:{address}:{state}"
            host_obs_idx = obs_counts.get(host_obs_key, 0)
            obs_counts[host_obs_key] = host_obs_idx + 1
            observations.append(
                Observation(
                    observation_id=_new_id(
                        factory, f"{host_obs_key}:{host_obs_idx}"
                    ),
                    assessment_id=assessment.record_id,
                    asset_id=host_asset.record_id,
                    observation_type="host_reachability",
                    observed_value={"address": address, "state": state},
                    provenance_source=provenance_source,
                    collected_at=timestamp,
                    authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_ids=evidence_ids,
                )
            )
            for port in sorted(discovered_host.ports, key=lambda item: (item.protocol, item.port)):
                key = (address, port.protocol, port.port)
                if port.state == "open" and key not in service_by_key:
                    asset = Asset(
                        record_id=_new_id(factory, f"service-asset:{key}"),
                        assessment_id=assessment.record_id,
                        asset_type="service",
                        display_name=f"{address}:{port.port}/{port.protocol}",
                    )
                    service = Service(
                        record_id=_new_id(factory, f"service:{key}"),
                        assessment_id=assessment.record_id,
                        asset_id=asset.record_id,
                        host_id=host_record.record_id,
                        service_name=port.service_name or "unknown",
                        protocol=port.protocol,
                        port_number=port.port,
                        product=port.product,
                        version=port.version,
                    )
                    assets.append(asset)
                    service_records.append(service)
                    service_by_key[key] = (asset, service)
                port_obs_key = f"port-observation:{address}:{port.protocol}:{port.port}:{port.state}"
                port_obs_idx = obs_counts.get(port_obs_key, 0)
                obs_counts[port_obs_key] = port_obs_idx + 1
                observations.append(
                    Observation(
                        observation_id=_new_id(
                            factory, f"{port_obs_key}:{port_obs_idx}"
                        ),
                        assessment_id=assessment.record_id,
                        asset_id=host_asset.record_id,
                        observation_type="port_state",
                        observed_value={
                            "address": address,
                            "protocol": port.protocol,
                            "port": port.port,
                            "state": port.state,
                        },
                        provenance_source=provenance_source,
                        collected_at=timestamp,
                        authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                        confidence=ConfidenceLevel.HIGH
                        if port.state in {"open", "closed"}
                        else ConfidenceLevel.LOW,
                        evidence_ids=evidence_ids,
                    )
                )
    validate_security_records(
        assessment,
        assets=assets,
        hosts=host_records,
        services=service_records,
        observations=observations,
        evidence=evidence,
    )
    return DiscoveryBundle(
        assessment=assessment,
        assets=tuple(assets),
        hosts=tuple(host_records),
        services=tuple(service_records),
        observations=tuple(observations),
        evidence=tuple(evidence),
    )


__all__ = ["DiscoveryBundle", "generate_deterministic_uuid4", "synthesize_discovery_bundle"]
