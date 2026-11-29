"""Safe, size-limited parser for Nmap XML output."""

from __future__ import annotations

from pathlib import Path
import ipaddress
import re
from typing import IO
import xml.etree.ElementTree as ET

from .models import DiscoveryConfig, DiscoveredHost, DiscoveredPort, RawScanArtifact


_ALLOWED_NMAP_DOCTYPE_RE = re.compile(rb"<!DOCTYPE[ \t\r\n]+nmaprun[ \t\r\n]*>")


class DiscoveryParseError(ValueError):
    """Raised when scanner XML is malformed or violates parser limits."""


def _attr(element: ET.Element, name: str) -> str | None:
    value = element.attrib.get(name)
    return value.strip() if value is not None and value.strip() else None


def _read_xml(source: str | bytes | bytearray | Path | IO[bytes] | IO[str], limit: int) -> bytes:
    if isinstance(source, Path):
        data = source.read_bytes()
    elif isinstance(source, (bytes, bytearray)):
        data = bytes(source)
    elif isinstance(source, str):
        # Strings containing XML are input documents; existing paths are accepted too.
        try:
            path = Path(source)
            data = path.read_bytes() if path.is_file() else source.encode("utf-8")
        except (OSError, ValueError):
            data = source.encode("utf-8")
    else:
        data = source.read()
        if isinstance(data, str):
            data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise TypeError("source must contain XML text or bytes")
    if len(data) > limit:
        raise DiscoveryParseError(f"XML input exceeds {limit} bytes")
    return data


def parse_nmap_xml(
    source: str | bytes | bytearray | Path | IO[bytes] | IO[str],
    config: DiscoveryConfig | None = None,
) -> RawScanArtifact:
    """Parse Nmap XML without resolving external entities or reading oversized input."""
    config = config or DiscoveryConfig()
    if not isinstance(config, DiscoveryConfig):
        raise TypeError("config must be a DiscoveryConfig")
    raw = _read_xml(source, config.max_xml_size_bytes)
    # ElementTree does not fetch external entities, but rejecting declarations
    # also prevents expansion of attacker-controlled internal entities while
    # allowing Nmap's standard empty `<!DOCTYPE nmaprun>` declaration.
    lowered = raw.upper()
    if b"<!ENTITY" in lowered:
        raise DiscoveryParseError("XML declarations and entities are not permitted")
    for match in re.finditer(rb"<!DOCTYPE", raw, re.IGNORECASE):
        if not _ALLOWED_NMAP_DOCTYPE_RE.match(raw, match.start()):
            raise DiscoveryParseError("XML declarations and entities are not permitted")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise DiscoveryParseError("malformed Nmap XML") from exc
    if root.tag.rsplit("}", 1)[-1] != "nmaprun":
        raise DiscoveryParseError("root element must be nmaprun")

    hosts: list[DiscoveredHost] = []
    for host in root:
        if host.tag.rsplit("}", 1)[-1] != "host":
            continue
        status_element = next((e for e in host if e.tag.rsplit("}", 1)[-1] == "status"), None)
        raw_status = _attr(status_element, "state") if status_element is not None else "unknown"
        status = {"up": "responsive", "down": "unresponsive"}.get(raw_status or "unknown", raw_status or "unknown")
        addresses: list[str] = []
        for element in host:
            if element.tag.rsplit("}", 1)[-1] == "address" and _attr(element, "addr"):
                try:
                    addresses.append(str(ipaddress.ip_address(_attr(element, "addr") or "")))
                except ValueError:
                    continue
        if not addresses:
            continue
        names: list[str] = []
        ports: list[DiscoveredPort] = []
        os_matches: list[str] = []
        for element in host.iter():
            tag = element.tag.rsplit("}", 1)[-1]
            if tag == "hostname" and _attr(element, "name"):
                names.append(_attr(element, "name") or "")
            elif tag == "port":
                protocol, number = _attr(element, "protocol"), _attr(element, "portid")
                state_element = next((e for e in element if e.tag.rsplit("}", 1)[-1] == "state"), None)
                state = _attr(state_element, "state") if state_element is not None else None
                if protocol and number and state:
                    try:
                        service = next((e for e in element if e.tag.rsplit("}", 1)[-1] == "service"), None)
                        ports.append(DiscoveredPort(int(number), protocol, state,
                            _attr(service, "name") if service is not None else None,
                            _attr(service, "product") if service is not None else None,
                            _attr(service, "version") if service is not None else None,
                            _attr(service, "banner") if service is not None else None,
                            _attr(state_element, "reason") if state_element is not None else None))
                    except (TypeError, ValueError):
                        continue
            elif tag == "osmatch" and _attr(element, "name"):
                os_matches.append(_attr(element, "name") or "")
        hosts.append(DiscoveredHost(tuple(addresses), status, tuple(ports), tuple(names), tuple(os_matches)))
    runstats = next((e for e in root if e.tag.rsplit("}", 1)[-1] == "runstats"), None)
    finished = next((e for e in runstats if e.tag.rsplit("}", 1)[-1] == "finished"), None) if runstats is not None else None
    exit_status = _attr(finished, "exit") if finished is not None else None
    scan_completed = exit_status == "success"
    return RawScanArtifact(
        raw,
        tuple(hosts),
        config.source,
        scan_completed=scan_completed,
        exit_status=exit_status,
    )


__all__ = ["DiscoveryParseError", "parse_nmap_xml"]
