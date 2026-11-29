"""Immutable, normalized intermediate models used by discovery parsers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
from collections.abc import Iterable, Iterator


_PROTOCOLS = frozenset({"tcp", "udp"})
_PORT_STATES = frozenset({"open", "closed", "filtered", "unfiltered", "open|filtered"})
_HOST_STATES = frozenset({"responsive", "unresponsive", "filtered", "unreachable", "unknown"})


def _text(value: object, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise ValueError(f"{name} must not be empty")
    if value != value.strip():
        raise ValueError(f"{name} must not contain leading or trailing whitespace")
    return value


@dataclass(frozen=True, slots=True)
class DiscoveryConfig:
    """Validated options shared by discovery adapters and the XML parser."""

    scope: object | None = None
    ports: tuple[int, ...] = (80, 443)
    protocol: str = "tcp"
    protocols: tuple[str, ...] = ("tcp",)
    timeout_seconds: float = 5.0
    max_xml_size_bytes: int = 50 * 1024 * 1024
    source: str = "nmap"
    rate_limit_per_second: float = 0.0
    nmap_binary: str = "nmap"

    def __post_init__(self) -> None:
        if isinstance(self.ports, (str, bytes)):
            raise TypeError("ports must be an iterable of integers")
        try:
            ports = tuple(self.ports)
        except TypeError as exc:
            raise TypeError("ports must be an iterable of integers") from exc
        if any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports):
            raise ValueError("ports must contain integers between 1 and 65535")
        object.__setattr__(self, "ports", tuple(sorted(set(ports))))
        protocol = _text(self.protocol, "protocol").lower()
        if protocol not in _PROTOCOLS:
            raise ValueError("protocol must be 'tcp' or 'udp'")
        protocols = tuple(str(p).lower() for p in self.protocols)
        if not protocols or any(p not in _PROTOCOLS for p in protocols):
            raise ValueError("protocols must contain only 'tcp' or 'udp'")
        object.__setattr__(self, "protocols", tuple(dict.fromkeys(protocols)))
        object.__setattr__(self, "protocol", protocol)
        if self.protocol != "tcp" and self.protocols == ("tcp",):
            object.__setattr__(self, "protocols", (self.protocol,))
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)):
            raise TypeError("timeout_seconds must be a positive number")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if isinstance(self.max_xml_size_bytes, bool) or not isinstance(self.max_xml_size_bytes, int):
            raise TypeError("max_xml_size_bytes must be an integer")
        if self.max_xml_size_bytes <= 0:
            raise ValueError("max_xml_size_bytes must be positive")
        object.__setattr__(self, "source", _text(self.source, "source"))
        if isinstance(self.rate_limit_per_second, bool) or not isinstance(self.rate_limit_per_second, (int, float)) or self.rate_limit_per_second < 0:
            raise ValueError("rate_limit_per_second must be non-negative")
        object.__setattr__(self, "nmap_binary", _text(self.nmap_binary, "nmap_binary"))

    @property
    def output_limit_bytes(self) -> int:
        """Legacy adapter alias for the XML size limit."""
        return self.max_xml_size_bytes


@dataclass(frozen=True, slots=True)
class DiscoveredPort:
    """One normalized transport port observation."""

    port_number: int
    protocol: str
    state: str
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.port_number, bool) or not isinstance(self.port_number, int) or not 1 <= self.port_number <= 65535:
            raise ValueError("port_number must be between 1 and 65535")
        protocol = _text(self.protocol, "protocol").lower()
        if protocol not in _PROTOCOLS:
            raise ValueError("protocol must be 'tcp' or 'udp'")
        state = _text(self.state, "state").lower()
        if state not in _PORT_STATES:
            raise ValueError(f"unsupported port state: {state!r}")
        object.__setattr__(self, "protocol", protocol)
        object.__setattr__(self, "state", state)
        for name in ("service_name", "product", "version", "banner", "reason"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _text(value, name, allow_empty=True))

    @property
    def port(self) -> int:
        """Compatibility alias for port_number."""
        return self.port_number


@dataclass(frozen=True, slots=True)
class DiscoveredHost:
    """A host and its deterministic, sorted addresses and port observations."""

    addresses: tuple[str, ...]
    status: str
    ports: tuple[DiscoveredPort, ...] = ()
    hostnames: tuple[str, ...] = ()
    os_matches: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.addresses, (str, bytes)):
            raise TypeError("addresses must be an iterable of IP addresses")
        normalized: set[str] = set()
        for address in self.addresses:
            try:
                normalized.add(str(ipaddress.ip_address(_text(address, "address"))))
            except ValueError as exc:
                raise ValueError(f"invalid IP address: {address!r}") from exc
        if not normalized:
            raise ValueError("addresses must not be empty")
        object.__setattr__(self, "addresses", tuple(sorted(normalized, key=lambda a: (ipaddress.ip_address(a).version, int(ipaddress.ip_address(a))))))
        status = _text(self.status, "status").lower()
        if status == "up":
            status = "responsive"
        elif status == "down":
            status = "unresponsive"
        if status not in _HOST_STATES:
            raise ValueError(f"unsupported host status: {status!r}")
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "ports", tuple(sorted(set(self.ports), key=lambda p: (p.protocol, p.port_number, p.state))))
        object.__setattr__(self, "hostnames", tuple(sorted({_text(v, "hostname") for v in self.hostnames})))
        object.__setattr__(self, "os_matches", tuple(sorted({_text(v, "os_match") for v in self.os_matches})))

    @property
    def address(self) -> str:
        return self.addresses[0]


@dataclass(frozen=True, slots=True)
class RawScanArtifact:
    """Raw scan bytes and parsed hosts, retaining cryptographic provenance."""

    raw_xml: bytes
    hosts: tuple[DiscoveredHost, ...] = ()
    source: str = "nmap"
    sha256: str = ""
    scan_completed: bool = False
    exit_status: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.raw_xml, bytes):
            raise TypeError("raw_xml must be bytes")
        if not isinstance(self.scan_completed, bool):
            raise TypeError("scan_completed must be a boolean")
        if self.exit_status is not None:
            object.__setattr__(self, "exit_status", _text(self.exit_status, "exit_status"))
        source = _text(self.source, "source")
        digest = hashlib.sha256(self.raw_xml).hexdigest()
        if self.sha256 and self.sha256 != digest:
            raise ValueError("sha256 does not match raw_xml")
        object.__setattr__(self, "sha256", digest)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "hosts", tuple(sorted(self.hosts, key=lambda h: h.addresses)))

    @property
    def discovered_hosts(self) -> tuple[DiscoveredHost, ...]:
        return self.hosts

    def __iter__(self) -> Iterator[DiscoveredHost]:
        return iter(self.hosts)

    def __len__(self) -> int:
        return len(self.hosts)


__all__ = ["DiscoveryConfig", "DiscoveredPort", "DiscoveredHost", "RawScanArtifact"]
