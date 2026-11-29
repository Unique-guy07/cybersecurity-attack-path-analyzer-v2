"""Controlled discovery adapters for offline fixtures, TCP sockets, and Nmap."""

from __future__ import annotations

from collections.abc import Iterable
import shutil
import socket
import subprocess
import time
from typing import Protocol, runtime_checkable

from .models import DiscoveryConfig, DiscoveredHost, DiscoveredPort, RawScanArtifact
from .parser import parse_nmap_xml
from .scope import CollectionScope


class DiscoveryError(RuntimeError):
    """Base error for discovery adapter failures."""


class DiscoveryTimeoutError(DiscoveryError):
    """Raised when an adapter exceeds its configured execution timeout."""


class NmapUnavailableError(DiscoveryError):
    """Raised when Nmap cannot be located or executed."""


class UnsupportedDiscoveryProtocolError(ValueError):
    """Raised when an adapter does not support a requested protocol."""


@runtime_checkable
class DiscoveryAdapter(Protocol):
    """Common adapter contract returning normalized scan artifacts."""

    def discover(
        self,
        scope: CollectionScope,
        targets: Iterable[str],
        config: DiscoveryConfig | None = None,
    ) -> RawScanArtifact:
        ...


def _validated_targets(scope: CollectionScope, targets: Iterable[str]) -> tuple[str, ...]:
    return scope.validate_targets(targets)


class SimulatedDiscoveryAdapter:
    """Replay a local Nmap XML fixture without network or subprocess access."""

    def __init__(self, source: object) -> None:
        self._source = source

    def discover(
        self,
        scope: CollectionScope,
        targets: Iterable[str],
        config: DiscoveryConfig | None = None,
    ) -> RawScanArtifact:
        config = config or DiscoveryConfig(scope=scope)
        if not isinstance(scope, CollectionScope):
            raise TypeError("scope must be a CollectionScope")
        allowed = set(_validated_targets(scope, targets))
        artifact = parse_nmap_xml(self._source, config)
        hosts = tuple(
            host for host in artifact.hosts if any(address in allowed for address in host.addresses)
        )
        return RawScanArtifact(
            artifact.raw_xml,
            hosts,
            source="simulated",
            scan_completed=artifact.scan_completed,
            exit_status=artifact.exit_status,
        )


class SocketDiscoveryAdapter:
    """Perform conservative TCP connect checks using the standard library."""

    def discover(
        self,
        scope: CollectionScope,
        targets: Iterable[str],
        config: DiscoveryConfig | None = None,
    ) -> RawScanArtifact:
        config = config or DiscoveryConfig(scope=scope)
        if "udp" in config.protocols:
            raise UnsupportedDiscoveryProtocolError(
                "SocketDiscoveryAdapter supports TCP only; use Nmap or simulation for UDP"
            )
        normalized = _validated_targets(scope, targets)
        started = time.monotonic()
        hosts: list[DiscoveredHost] = []
        for target in normalized:
            ports: list[DiscoveredPort] = []
            host_responsive = False
            for port in config.ports:
                if time.monotonic() - started > config.timeout_seconds:
                    raise DiscoveryTimeoutError("socket discovery exceeded execution timeout")
                sock = socket.socket(
                    socket.AF_INET6 if ":" in target else socket.AF_INET,
                    socket.SOCK_STREAM,
                )
                sock.settimeout(config.timeout_seconds)
                try:
                    result = sock.connect_ex((target, port))
                    if result == 0:
                        host_responsive = True
                        state = "open"
                    elif result in {111, 61, 10061}:
                        host_responsive = True
                        state = "closed"
                    else:
                        state = "filtered"
                    ports.append(DiscoveredPort(port, "tcp", state))
                except (TimeoutError, socket.timeout):
                    ports.append(DiscoveredPort(port, "tcp", "filtered"))
                except (OSError, PermissionError):
                    ports.append(DiscoveredPort(port, "tcp", "filtered"))
                finally:
                    sock.close()
                if config.rate_limit_per_second:
                    time.sleep(1.0 / config.rate_limit_per_second)
            hosts.append(
                DiscoveredHost((target,), "responsive" if host_responsive else "unknown", tuple(ports))
            )
        return RawScanArtifact(
            ("\n".join(f"{host.address}:{len(host.ports)}" for host in hosts)).encode(),
            tuple(hosts),
            source="socket",
        )


class NmapDiscoveryAdapter:
    """Run a constrained Nmap XML scan with no shell or arbitrary arguments."""

    _ALLOWED_FLAGS = frozenset({"-sT", "-sU", "-Pn", "-n"})

    def __init__(self, executable: str | None = None) -> None:
        self.executable = executable

    def discover(
        self,
        scope: CollectionScope,
        targets: Iterable[str],
        config: DiscoveryConfig | None = None,
    ) -> RawScanArtifact:
        config = config or DiscoveryConfig(scope=scope)
        normalized = _validated_targets(scope, targets)
        executable = self.executable or shutil.which(config.nmap_binary)
        if not executable:
            raise NmapUnavailableError("Nmap executable was not found")
        ports = ",".join(str(port) for port in config.ports)
        arguments = [executable, "-n", "-oX", "-", "--host-timeout", f"{int(config.timeout_seconds * 1000)}ms"]
        if "udp" in config.protocols:
            arguments.append("-sU")
        else:
            arguments.append("-sT")
        arguments.extend(["-p", ports, *normalized])
        try:
            completed = subprocess.run(
                arguments,
                shell=False,
                capture_output=True,
                timeout=config.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DiscoveryTimeoutError("Nmap execution timed out") from exc
        except (OSError, PermissionError) as exc:
            raise NmapUnavailableError("Nmap could not be executed") from exc
        if len(completed.stdout) > config.max_xml_size_bytes:
            raise DiscoveryError("Nmap output exceeds configured size limit")
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace")[:256]
            raise DiscoveryError(f"Nmap exited with status {completed.returncode}: {detail}")
        return parse_nmap_xml(completed.stdout, config)


__all__ = [
    "DiscoveryAdapter",
    "DiscoveryError",
    "DiscoveryTimeoutError",
    "NmapDiscoveryAdapter",
    "NmapUnavailableError",
    "SimulatedDiscoveryAdapter",
    "SocketDiscoveryAdapter",
    "UnsupportedDiscoveryProtocolError",
]
