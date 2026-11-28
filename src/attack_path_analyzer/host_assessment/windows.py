"""Windows-only, read-only host inspection with safe non-Windows imports."""
from __future__ import annotations
import ctypes
import hashlib
import json
import os
import platform
import socket
import sys
from datetime import datetime, timezone
from .models import *

ERROR_BUFFER_OVERFLOW = 111
NO_ERROR = 0
MAX_ADAPTER_NODES = 4096
MAX_UNICAST_NODES = 4096


class SOCKET_ADDRESS(ctypes.Structure):
    """Windows IP Helper SOCKET_ADDRESS layout."""

    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    """Windows IP Helper IP_ADAPTER_UNICAST_ADDRESS layout."""

    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", ctypes.c_ulong),
    ("PreferredLifetime", ctypes.c_ulong),
    ("LeaseLifetime", ctypes.c_ulong),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    """Prefix of the Windows IP_ADAPTER_ADDRESSES structure used here."""

    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", ctypes.c_ulong),
    ("IfIndex", ctypes.c_ulong),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Mtu", ctypes.c_ulong),
    ("IfType", ctypes.c_ulong),
    ("OperStatus", ctypes.c_ulong),
    ("Ipv6IfIndex", ctypes.c_ulong),
    ("ZoneIndices", ctypes.c_ulong * 16),
]


def _clean_registry_text(value: object, field_name: str, *, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{field_name} is missing")
        return None
    if not isinstance(value, str):
        if required:
            raise TypeError(f"{field_name} must be a string")
        return None
    cleaned = value.strip()
    if not cleaned:
        if required:
            raise ValueError(f"{field_name} is empty")
        return None
    return cleaned


def _sockaddr_to_ip(address: SOCKET_ADDRESS) -> str | None:
    if not address.lpSockaddr or address.iSockaddrLength <= 0:
        return None
    family_length = ctypes.sizeof(ctypes.c_ushort)
    if address.iSockaddrLength < family_length:
        return None
    try:
        raw = ctypes.string_at(address.lpSockaddr, address.iSockaddrLength)
    except (ValueError, OSError):
        return None
    if len(raw) != address.iSockaddrLength:
        return None
    family = int.from_bytes(raw[:2], "little")
    if family == socket.AF_INET:
        if len(raw) < 8:
            return None
        try:
            return socket.inet_ntop(socket.AF_INET, raw[4:8])
        except OSError:
            return None
    if family == socket.AF_INET6:
        if len(raw) < 24:
            return None
        try:
            return socket.inet_ntop(socket.AF_INET6, raw[8:24])
        except OSError:
            return None
    return None


def is_process_elevated() -> bool:
    """Return whether the process has an administrator token."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def collect_windows_identity() -> SystemIdentity:
    name = socket.gethostname()
    version = platform.release() or "unknown"
    build = platform.version() or "unknown"
    arch = platform.machine() or "unknown"
    return SystemIdentity(name, "windows", platform.system() or "Windows", version, build, arch, f"Windows {version} Build {build}")


def collect_windows_interfaces() -> tuple[NetworkInterfaceInfo, ...]:
    """Enumerate adapters and unicast addresses through Windows IP Helper."""
    if sys.platform != "win32":
        raise PlatformNotSupportedError("Windows interfaces require Windows")

    api = ctypes.windll.iphlpapi.GetAdaptersAddresses
    api.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                    ctypes.POINTER(IP_ADAPTER_ADDRESSES), ctypes.POINTER(ctypes.c_ulong)]
    api.restype = ctypes.c_ulong
    size = ctypes.c_ulong(15000)
    buffer = ctypes.create_string_buffer(size.value)
    result = api(0, 0, None, ctypes.cast(buffer, ctypes.POINTER(IP_ADAPTER_ADDRESSES)), ctypes.byref(size))
    if result == ERROR_BUFFER_OVERFLOW:
        if size.value <= len(buffer):
            raise OSError(result, "GetAdaptersAddresses returned an invalid buffer size")
        buffer = ctypes.create_string_buffer(size.value)
        result = api(0, 0, None, ctypes.cast(buffer, ctypes.POINTER(IP_ADAPTER_ADDRESSES)), ctypes.byref(size))
    if result != NO_ERROR:
        raise OSError(result, "GetAdaptersAddresses failed")
    output = []
    current = ctypes.cast(buffer, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    seen_adapters: set[int] = set()
    adapter_count = 0
    while current and adapter_count < MAX_ADAPTER_NODES:
        adapter_address = ctypes.addressof(current.contents)
        if adapter_address in seen_adapters:
            break
        seen_adapters.add(adapter_address)
        adapter_count += 1
        item = current.contents
        ipv4, ipv6 = [], []
        unicast = item.FirstUnicastAddress
        seen_unicast: set[int] = set()
        unicast_count = 0
        while unicast and unicast_count < MAX_UNICAST_NODES:
            unicast_address = ctypes.addressof(unicast.contents)
            if unicast_address in seen_unicast:
                break
            seen_unicast.add(unicast_address)
            unicast_count += 1
            ip_address = _sockaddr_to_ip(unicast.contents.Address)
            if ip_address is not None:
                (ipv4 if ":" not in ip_address else ipv6).append(ip_address)
            unicast = unicast.contents.Next
        mac_length = min(max(int(item.PhysicalAddressLength), 0), len(item.PhysicalAddress))
        mac = bytes(item.PhysicalAddress[:mac_length]).hex(":") or None
        output.append(NetworkInterfaceInfo(item.FriendlyName or item.Description or "unknown",
                                           tuple(sorted(set(ipv4))), tuple(sorted(set(ipv6))),
                                           mac, item.OperStatus == 1))
        current = item.Next
    if adapter_count == MAX_ADAPTER_NODES:
        raise OSError("GetAdaptersAddresses returned an unbounded adapter list")
    return tuple(output)


def collect_windows_software(max_items: int = 1000, *, include_machine: bool = True) -> tuple[SoftwarePackage, ...]:
    try:
        import winreg
    except ImportError:
        return ()
    result = []
    roots = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")]
    if include_machine:
        roots += [(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                  (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall")]
    for root, path in roots:
        try:
            with winreg.OpenKey(root, path, access=winreg.KEY_READ) as key:
                for index in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        with winreg.OpenKey(key, winreg.EnumKey(key, index), access=winreg.KEY_READ) as item:
                            def read_optional(name: str) -> object | None:
                                try:
                                    return winreg.QueryValueEx(item, name)[0]
                                except (OSError, TypeError, ValueError):
                                    return None

                            display_name = _clean_registry_text(
                                read_optional("DisplayName"), "DisplayName", required=False
                            )
                            if display_name is None:
                                continue
                            optional = [
                                _clean_registry_text(read_optional(name), name)
                                for name in (
                                    "DisplayVersion",
                                    "Publisher",
                                    "InstallDate",
                                    "InstallLocation",
                                )
                            ]
                            result.append(SoftwarePackage(display_name, *optional))
                    except (OSError, PermissionError, TypeError, ValueError):
                        continue
        except (OSError, PermissionError):
            continue
        if len(result) >= max_items:
            break
    return tuple(result[:max_items])


def collect_windows_services() -> tuple[SystemServiceInfo, ...]:
    """Read registry configuration and SCM runtime state without changing services."""
    try:
        import winreg
        root = winreg.HKEY_LOCAL_MACHINE
        path = r"SYSTEM\CurrentControlSet\Services"
        result = []
        with winreg.OpenKey(root, path, access=winreg.KEY_READ) as key:
            for index in range(winreg.QueryInfoKey(key)[0]):
                try:
                    name = _clean_registry_text(winreg.EnumKey(key, index), "service name", required=True)
                    with winreg.OpenKey(key, name, access=winreg.KEY_READ) as item:
                        display = _clean_registry_text(_read_registry_value(winreg, item, "DisplayName"), "DisplayName")
                        image = _clean_registry_text(_read_registry_value(winreg, item, "ImagePath"), "ImagePath")
                        start = _read_registry_value(winreg, item, "Start")
                        start = start if isinstance(start, int) and not isinstance(start, bool) else 3
                        result.append(SystemServiceInfo(name, display, _service_runtime_state(name),
                                                        {2: "auto", 3: "manual", 4: "disabled"}.get(start, "unknown"), image))
                except (OSError, PermissionError, TypeError, ValueError):
                    continue
        return tuple(result)
    except (ImportError, OSError, PermissionError):
        return ()


def _service_runtime_state(name: str) -> str:
    """Query SCM state; registry configuration is never treated as runtime state."""
    try:
        advapi = ctypes.windll.advapi32
        manager = advapi.OpenSCManagerW(None, None, 0x0001)
        if not manager:
            return "unknown"
        try:
            service = advapi.OpenServiceW(manager, name, 0x0004)
            if not service:
                return "unknown"
            try:
                class SERVICE_STATUS_PROCESS(ctypes.Structure):
                    _fields_ = [("service_type", ctypes.c_ulong), ("current_state", ctypes.c_ulong),
                                ("controls_accepted", ctypes.c_ulong), ("win32_exit_code", ctypes.c_ulong),
                                ("service_specific_exit_code", ctypes.c_ulong), ("check_point", ctypes.c_ulong),
                                ("wait_hint", ctypes.c_ulong), ("process_id", ctypes.c_ulong),
                                ("service_flags", ctypes.c_ulong)]
                status = SERVICE_STATUS_PROCESS()
                needed = ctypes.c_ulong()
                if not advapi.QueryServiceStatusEx(service, 0, ctypes.byref(status),
                                                   ctypes.sizeof(status), ctypes.byref(needed)):
                    return "unknown"
                return {1: "stopped", 4: "running", 7: "paused"}.get(status.current_state, "unknown")
            finally:
                advapi.CloseServiceHandle(service)
        finally:
            advapi.CloseServiceHandle(manager)
    except (AttributeError, OSError):
        return "unknown"


def _read_registry_value(winreg, key, name):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except (OSError, TypeError, ValueError):
        return None


def _current_account_name() -> str | None:
    try:
        advapi = ctypes.windll.advapi32
        size = ctypes.c_ulong(256)
        buffer = ctypes.create_unicode_buffer(size.value)
        if advapi.GetUserNameW(buffer, ctypes.byref(size)):
            return buffer.value
    except (AttributeError, OSError):
        pass
    return None


class WindowsSystemAdapter:
    """Collect Windows identity, interfaces, registry inventory and metrics."""
    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact:
        config = config or HostAssessmentConfig()
        if sys.platform != "win32":
            raise PlatformNotSupportedError("WindowsSystemAdapter requires Windows")
        identity = collect_windows_identity()
        interfaces = collect_windows_interfaces() if config.collect_network_interfaces else ()
        elevated = is_process_elevated()
        authenticated = elevated or config.collection_mode is CollectionMode.AUTHENTICATED
        software = (
            collect_windows_software(
                config.max_software_items,
                include_machine=authenticated,
            )
            if config.collect_software
            else ()
        )
        services = collect_windows_services() if config.collect_services and authenticated else ()
        hardware = HardwareMetrics(os.cpu_count() or 1) if config.collect_hardware else None
        privilege = AccountPrivilegeInfo(_current_account_name(), elevated,
                                         "administrator" if elevated else "standard")
        data = {"identity": {name: getattr(identity, name) for name in identity.__slots__},
                "account_privilege": {"account_name": privilege.account_name,
                                      "is_elevated": privilege.is_elevated,
                                      "privilege_level": privilege.privilege_level}}
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        return RawSystemArtifact(payload, identity, interfaces, software, services, hardware,
                                 CollectionMode.AUTHENTICATED if elevated else config.collection_mode,
                                 datetime.now(timezone.utc), hashlib.sha256(payload).hexdigest(),
                                 privilege)


__all__ = ["WindowsSystemAdapter", "is_process_elevated", "collect_windows_identity",
           "collect_windows_interfaces", "collect_windows_software", "collect_windows_services"]
