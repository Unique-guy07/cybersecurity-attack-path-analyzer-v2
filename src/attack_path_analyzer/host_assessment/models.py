"""Immutable, validated intermediate records for local host assessment."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import ipaddress
from typing import Any


class CollectionMode(str, Enum):
    """Privilege context used for collection."""
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"


@dataclass(frozen=True, slots=True)
class AccountPrivilegeInfo:
    """Non-secret identity and privilege metadata for the collector process."""

    account_name: str | None = None
    is_elevated: bool = False
    privilege_level: str = "standard"

    def __post_init__(self) -> None:
        if self.account_name is not None:
            _text(self.account_name, "account_name")
        if not isinstance(self.is_elevated, bool):
            raise TypeError("is_elevated must be boolean")
        _text(self.privilege_level, "privilege_level")
        if self.privilege_level not in {"standard", "administrator", "system", "unknown"}:
            raise ValueError("unsupported privilege_level")


def _text(value: Any, name: str, *, empty: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not empty and not value.strip():
        raise ValueError(f"{name} must not be empty")
    if value != value.strip():
        raise ValueError(f"{name} must not contain leading or trailing whitespace")
    return value


@dataclass(frozen=True, slots=True)
class HostAssessmentConfig:
    """Validated collection limits and category switches."""
    collection_mode: CollectionMode = CollectionMode.UNAUTHENTICATED
    collect_software: bool = True
    collect_services: bool = True
    collect_network_interfaces: bool = True
    collect_hardware: bool = True
    max_software_items: int = 1000
    timeout_seconds: float = 10.0
    source: str = "host_assessment"

    def __post_init__(self) -> None:
        if not isinstance(self.collection_mode, CollectionMode):
            object.__setattr__(self, "collection_mode", CollectionMode(self.collection_mode))
        for name in ("collect_software", "collect_services", "collect_network_interfaces", "collect_hardware"):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be boolean")
        if isinstance(self.max_software_items, bool) or not isinstance(self.max_software_items, int) or self.max_software_items < 0:
            raise ValueError("max_software_items must be a non-negative integer")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        _text(self.source, "source")


@dataclass(frozen=True, slots=True)
class SystemIdentity:
    """Operating-system identity, with no user or credential data."""
    hostname: str
    platform_family: str
    os_name: str
    os_version: str
    os_build: str
    architecture: str
    os_summary: str

    def __post_init__(self) -> None:
        for name in ("hostname", "platform_family", "os_name", "os_version", "os_build", "architecture", "os_summary"):
            _text(getattr(self, name), name)
        if self.platform_family not in {"windows", "linux", "macos", "embedded", "unknown"}:
            raise ValueError("unsupported platform_family")


@dataclass(frozen=True, slots=True)
class NetworkInterfaceInfo:
    """A network adapter and its addresses."""
    name: str
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    mac_address: str | None = None
    is_up: bool = True

    def __post_init__(self) -> None:
        _text(self.name, "name")
        for field_name in ("ipv4_addresses", "ipv6_addresses"):
            values = tuple(getattr(self, field_name))
            for value in values:
                address = ipaddress.ip_address(_text(value, "address"))
                if field_name == "ipv4_addresses" and address.version != 4 or field_name == "ipv6_addresses" and address.version != 6:
                    raise ValueError(f"{value!r} is not an address for {field_name}")
            object.__setattr__(self, field_name, values)
        if self.mac_address is not None:
            _text(self.mac_address, "mac_address")
        if not isinstance(self.is_up, bool):
            raise TypeError("is_up must be boolean")


@dataclass(frozen=True, slots=True)
class SoftwarePackage:
    """A sanitized installed-software entry."""
    name: str
    version: str | None = None
    vendor: str | None = None
    install_date: str | None = None
    install_location: str | None = None

    def __post_init__(self) -> None:
        _text(self.name, "name")
        for name in ("version", "vendor", "install_date", "install_location"):
            value = getattr(self, name)
            if value is not None:
                _text(value, name)


@dataclass(frozen=True, slots=True)
class SystemServiceInfo:
    """A registered service; ports are accepted only when explicitly observed."""
    service_name: str
    display_name: str | None = None
    status: str = "unknown"
    start_type: str = "unknown"
    binary_path: str | None = None
    listening_ports: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        _text(self.service_name, "service_name")
        for name in ("display_name", "binary_path"):
            if getattr(self, name) is not None:
                _text(getattr(self, name), name)
        if self.status not in {"running", "stopped", "paused", "unknown"} or self.start_type not in {"auto", "manual", "disabled", "unknown"}:
            raise ValueError("unsupported service state")
        ports = tuple(self.listening_ports)
        if any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports):
            raise ValueError("listening_ports must contain valid port numbers")
        object.__setattr__(self, "listening_ports", tuple(sorted(set(ports))))


@dataclass(frozen=True, slots=True)
class HardwareMetrics:
    """Non-personal capacity and uptime metrics."""
    cpu_cores: int
    total_memory_bytes: int | None = None
    uptime_seconds: float | None = None

    def __post_init__(self) -> None:
        if isinstance(self.cpu_cores, bool) or not isinstance(self.cpu_cores, int) or self.cpu_cores < 1:
            raise ValueError("cpu_cores must be positive")
        if self.total_memory_bytes is not None and (not isinstance(self.total_memory_bytes, int) or self.total_memory_bytes < 0):
            raise ValueError("total_memory_bytes must be non-negative")
        if self.uptime_seconds is not None and self.uptime_seconds < 0:
            raise ValueError("uptime_seconds must be non-negative")


@dataclass(frozen=True, slots=True)
class RawSystemArtifact:
    """Normalized capture with deterministic cryptographic provenance."""
    raw_payload: bytes
    identity: SystemIdentity
    interfaces: tuple[NetworkInterfaceInfo, ...] = ()
    software: tuple[SoftwarePackage, ...] = ()
    services: tuple[SystemServiceInfo, ...] = ()
    hardware: HardwareMetrics | None = None
    collection_mode: CollectionMode = CollectionMode.UNAUTHENTICATED
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sha256: str = ""
    account_privilege: AccountPrivilegeInfo = field(default_factory=AccountPrivilegeInfo)

    def __post_init__(self) -> None:
        if not isinstance(self.raw_payload, bytes):
            raise TypeError("raw_payload must be bytes")
        lowered = self.raw_payload.lower()
        if any(marker in lowered for marker in (b"password=", b'"password"', b"private key", b"api_key", b"bearer ")):
            raise ValueError("raw_payload contains prohibited credential material")
        if not isinstance(self.collection_mode, CollectionMode):
            object.__setattr__(self, "collection_mode", CollectionMode(self.collection_mode))
        timestamp = self.collected_at
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("collected_at must be timezone-aware")
        digest = hashlib.sha256(self.raw_payload).hexdigest()
        if self.sha256 and self.sha256.lower() != digest:
            raise ValueError("sha256 does not match raw_payload")
        object.__setattr__(self, "sha256", digest)
        for name, cls in (("interfaces", NetworkInterfaceInfo), ("software", SoftwarePackage), ("services", SystemServiceInfo)):
            values = tuple(getattr(self, name))
            if any(not isinstance(value, cls) for value in values):
                raise TypeError(f"{name} contains invalid records")
            object.__setattr__(self, name, values)


__all__ = ["CollectionMode", "AccountPrivilegeInfo", "HostAssessmentConfig", "SystemIdentity", "NetworkInterfaceInfo", "SoftwarePackage", "SystemServiceInfo", "HardwareMetrics", "RawSystemArtifact"]
