"""Translate host inventory into validated M8 records."""
from __future__ import annotations
from datetime import timezone
from typing import Callable
from uuid import UUID, uuid4
import hashlib
from ..security_models import *
from ..security_serialization import LoadedAssessmentBundle, SERIALIZATION_SCHEMA_VERSION, REPORT_SCHEMA_VERSION
from .models import RawSystemArtifact


def _id(factory: Callable[[str], str], key: str) -> str:
    value = factory(key)
    UUID(value, version=4)
    return value


def generate_deterministic_uuid4(value: str) -> str:
    digest = bytearray(hashlib.sha256(value.encode()).digest()[:16])
    digest[6] = (digest[6] & 15) | 64
    digest[8] = (digest[8] & 63) | 128
    return str(UUID(bytes=bytes(digest)))


def synthesize_host_assessment_bundle(assessment: Assessment, artifact: RawSystemArtifact, *,
                                      id_factory: Callable[[str], str] | None = None,
                                      provenance_source: str = "host_assessment") -> LoadedAssessmentBundle:
    """Build and referentially validate only Level 1/2 records."""
    factory = id_factory or (lambda _: str(uuid4()))
    ts = artifact.collected_at.astimezone(timezone.utc)
    asset_id = _id(factory, "host-asset:" + artifact.identity.hostname)
    host_id = _id(factory, "host:" + artifact.identity.hostname)
    asset = Asset(asset_id, assessment.record_id, "host", artifact.identity.hostname)
    host = Host(host_id, assessment.record_id, asset_id, artifact.identity.hostname,
                artifact.identity.platform_family, os_summary=artifact.identity.os_summary)
    evidence_id = _id(factory, "evidence:" + artifact.sha256)
    evidence = Evidence(evidence_id, assessment.record_id, "system_inventory_json", ts,
                        artifact.sha256, "sha256:" + artifact.sha256)
    auth = AuthenticationMode(artifact.collection_mode.value)
    observations = []
    def add(kind: str, value: object, key: str) -> None:
        observations.append(Observation(_id(factory, "observation:" + key), assessment.record_id,
                                        asset_id, kind, value, provenance_source, ts, auth,
                                        ConfidenceLevel.HIGH, (evidence_id,)))
    ident = artifact.identity
    add("system_identity", {"hostname": ident.hostname, "platform_family": ident.platform_family,
                            "os_name": ident.os_name, "os_version": ident.os_version,
                            "os_build": ident.os_build, "architecture": ident.architecture}, "identity")
    add("account_privilege", {
        "account_name": artifact.account_privilege.account_name,
        "is_elevated": artifact.account_privilege.is_elevated,
        "privilege_level": artifact.account_privilege.privilege_level,
        "collection_mode": artifact.collection_mode.value,
    }, "account-privilege")
    for index, interface in enumerate(artifact.interfaces):
        add("network_interface", {"name": interface.name, "ipv4_addresses": interface.ipv4_addresses,
                                  "ipv6_addresses": interface.ipv6_addresses, "mac_address": interface.mac_address,
                                  "is_up": interface.is_up}, f"interface:{index}")
    for index, package in enumerate(artifact.software):
        add("installed_software", {"name": package.name, "version": package.version,
                                   "vendor": package.vendor, "install_date": package.install_date,
                                   "install_location": package.install_location}, f"software:{index}")
    services = []
    service_assets = []
    for index, item in enumerate(artifact.services):
        add("system_service", {"service_name": item.service_name, "display_name": item.display_name,
                               "status": item.status, "start_type": item.start_type}, f"service:{index}")
        for port in item.listening_ports:
            service_asset_id = _id(factory, f"service-asset:{item.service_name}:{port}")
            service_id = _id(factory, f"service:{item.service_name}:{port}")
            services.append(Service(service_id, assessment.record_id, service_asset_id, host_id,
                                    item.service_name, "tcp", port, product=item.display_name))
            service_assets.append(Asset(service_asset_id, assessment.record_id, "service",
                                       f"{item.service_name}:{port}/tcp"))
            add("service_endpoint", {"service_name": item.service_name, "port": port}, f"endpoint:{index}:{port}")
    if artifact.hardware is not None:
        add("hardware_metrics", {"cpu_cores": artifact.hardware.cpu_cores,
                                 "total_memory_bytes": artifact.hardware.total_memory_bytes,
                                 "uptime_seconds": artifact.hardware.uptime_seconds}, "hardware")
    assets = (asset,) + tuple(service_assets)
    validate_security_records(assessment, assets=assets, hosts=(host,), services=services,
                              observations=observations, evidence=(evidence,), findings=(), transitions=())
    return LoadedAssessmentBundle(assessment, assets, (host,), tuple(services), tuple(observations),
                                  (evidence,), (), (), SERIALIZATION_SCHEMA_VERSION, "1.0",
                                  assessment.domain_schema_version, REPORT_SCHEMA_VERSION)


__all__ = ["generate_deterministic_uuid4", "synthesize_host_assessment_bundle"]
