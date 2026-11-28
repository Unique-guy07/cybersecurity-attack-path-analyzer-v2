"""Pluggable host collectors, including an offline JSON adapter."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Protocol, runtime_checkable
from .models import *


class HostAssessmentError(RuntimeError):
    """Base host assessment error."""


class PlatformNotSupportedError(HostAssessmentError):
    """Raised when live collection is unavailable on this platform."""


@runtime_checkable
class HostAssessmentAdapter(Protocol):
    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact: ...


def _artifact(data: dict, config: HostAssessmentConfig) -> RawSystemArtifact:
    if not isinstance(data, dict) or not isinstance(data.get("identity"), dict):
        raise ValueError("fixture must contain an identity object")
    identity = SystemIdentity(**data["identity"])
    interfaces = tuple(NetworkInterfaceInfo(**item) for item in data.get("interfaces", ()))
    software = tuple(SoftwarePackage(**item) for item in data.get("software", ()))[: config.max_software_items]
    services = tuple(SystemServiceInfo(**item) for item in data.get("services", ()))
    hardware = HardwareMetrics(**data["hardware"]) if data.get("hardware") is not None else None
    mode = CollectionMode(data.get("collection_mode", config.collection_mode.value))
    privilege_data = data.get("account_privilege", {})
    if not isinstance(privilege_data, dict):
        raise TypeError("account_privilege must be an object")
    privilege = AccountPrivilegeInfo(**privilege_data)
    payload = data.get("_raw_payload")
    if payload is None:
        clean = {key: value for key, value in data.items() if key != "_raw_payload"}
        payload = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode()
    elif isinstance(payload, str):
        payload = payload.encode()
    if not isinstance(payload, bytes):
        raise TypeError("_raw_payload must be bytes or string")
    timestamp = data.get("collected_at")
    from datetime import datetime, timezone
    collected = datetime.fromisoformat(timestamp.replace("Z", "+00:00")) if timestamp else datetime(1970, 1, 1, tzinfo=timezone.utc)
    return RawSystemArtifact(payload, identity, interfaces, software, services, hardware, mode, collected, account_privilege=privilege)


class SimulatedSystemAdapter:
    """Replay a JSON mapping, path, bytes, or text without OS or network access."""
    def __init__(self, fixture_source: object) -> None:
        self._source = fixture_source

    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact:
        config = config or HostAssessmentConfig()
        source = self._source
        try:
            if isinstance(source, dict):
                data = source
            elif isinstance(source, Path):
                data = json.loads(source.read_text(encoding="utf-8"))
            elif isinstance(source, bytes):
                data = json.loads(source.decode("utf-8"))
            elif isinstance(source, str):
                path = Path(source)
                data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else json.loads(source)
            else:
                raise TypeError("fixture_source must be a mapping, path, string, or bytes")
            return _artifact(data, config)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HostAssessmentError("invalid system fixture") from exc


from .windows import WindowsSystemAdapter

__all__ = ["HostAssessmentAdapter", "HostAssessmentError", "PlatformNotSupportedError", "SimulatedSystemAdapter", "WindowsSystemAdapter"]
