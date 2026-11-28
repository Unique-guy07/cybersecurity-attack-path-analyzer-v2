import json
import ctypes
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from src.attack_path_analyzer import (
    Assessment,
    CollectionMode,
    HostAssessmentConfig,
    SimulatedSystemAdapter,
    run_host_assessment,
)
from src.attack_path_analyzer.host_assessment.models import (
    HardwareMetrics,
    NetworkInterfaceInfo,
    RawSystemArtifact,
    SystemIdentity,
)
from src.attack_path_analyzer.host_assessment import windows
from src.attack_path_analyzer.host_assessment.windows import (
    IP_ADAPTER_ADDRESSES,
    IP_ADAPTER_UNICAST_ADDRESS,
    SOCKET_ADDRESS,
    collect_windows_interfaces,
    collect_windows_services,
    collect_windows_software,
)


FIXTURES = Path(__file__).parent / "fixtures"


class HostAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.assessment = Assessment(
            "00000000-0000-4000-8000-000000000001",
            "host assessment",
            ("local",),
            "operator",
            datetime(2026, 1, 1, tzinfo=timezone.utc),
        )

    def test_models_are_validated_and_immutable(self):
        with self.assertRaises((TypeError, ValueError)):
            HardwareMetrics(0)
        interface = NetworkInterfaceInfo("Ethernet", ("192.0.2.1",))
        with self.assertRaises((AttributeError, TypeError)):
            interface.name = "changed"

    def test_simulation_is_offline_and_sanitized(self):
        adapter = SimulatedSystemAdapter(FIXTURES / "host_windows_workstation.json")
        with patch("socket.socket", side_effect=AssertionError("network access")):
            artifact = adapter.collect()
        self.assertEqual(artifact.identity.hostname, "ws-001")
        self.assertNotIn(b"password", artifact.raw_payload.lower())

    def test_missing_optional_sections_are_supported(self):
        artifact = SimulatedSystemAdapter(FIXTURES / "host_windows_minimal.json").collect()
        self.assertEqual(artifact.software, ())
        self.assertEqual(artifact.services, ())

    def test_end_to_end_pipeline_and_serialization(self):
        result = run_host_assessment(
            self.assessment,
            fixture=FIXTURES / "host_windows_server.json",
            config=HostAssessmentConfig(collection_mode=CollectionMode.AUTHENTICATED),
        )
        self.assertIsNotNone(result.pipeline_result)
        self.assertEqual(len(result.bundle.findings), 0)
        self.assertEqual(len(result.bundle.transitions), 0)
        self.assertEqual(len(result.bundle.services), 1)

    def test_windows_interface_collector_does_not_use_dns_resolution(self):
        with patch("src.attack_path_analyzer.host_assessment.windows.sys.platform", "win32"), \
             patch("src.attack_path_analyzer.host_assessment.windows.ctypes.windll", create=True) as windll, \
             patch("src.attack_path_analyzer.host_assessment.windows.socket.getaddrinfo", side_effect=AssertionError):
            windll.iphlpapi.GetAdaptersAddresses.side_effect = OSError("unavailable")
            with self.assertRaises(OSError):
                collect_windows_interfaces()

    def test_malformed_fixture_rejected(self):
        with self.assertRaises(Exception):
            SimulatedSystemAdapter(json.dumps({"identity": {"hostname": "bad"}})).collect()

    def test_raw_evidence_rejects_credential_markers(self):
        identity = SystemIdentity("host", "windows", "Windows", "11", "1", "x86_64", "Windows")
        with self.assertRaises(ValueError):
            RawSystemArtifact(b'{"password":"not stored"}', identity)

    def test_socket_address_layout_and_ip_decoding(self):
        self.assertEqual(
            [field[0] for field in SOCKET_ADDRESS._fields_],
            ["lpSockaddr", "iSockaddrLength"],
        )
        ipv4_buffer = ctypes.create_string_buffer(
            b"\x02\x00\x00\x00\xc0\x00\x02\x2a"
        )
        self.assertEqual(
            windows._sockaddr_to_ip(
                SOCKET_ADDRESS(
                    ctypes.addressof(ipv4_buffer),
                    len(ipv4_buffer.raw),
                )
            ),
            "192.0.2.42",
        )
        ipv6_buffer = ctypes.create_string_buffer(
            b"\x17\x00\x00\x00" + (b"\x00" * 4) + bytes.fromhex("20010db8000000000000000000000001")
        )
        self.assertEqual(
            windows._sockaddr_to_ip(
                SOCKET_ADDRESS(
                    ctypes.addressof(ipv6_buffer),
                    len(ipv6_buffer.raw),
                )
            ),
            "2001:db8::1",
        )
        self.assertIsNone(windows._sockaddr_to_ip(SOCKET_ADDRESS()))

    def test_interface_collector_extracts_multiple_addresses_and_resizes(self):
        ipv4 = ctypes.create_string_buffer(b"\x02\x00\x00\x00\xc0\x00\x02\x10")
        ipv6 = ctypes.create_string_buffer(
            b"\x17\x00\x00\x00" + (b"\x00" * 4) + bytes.fromhex("20010db8000000000000000000000010")
        )
        second = IP_ADAPTER_UNICAST_ADDRESS(
            Address=SOCKET_ADDRESS(ctypes.addressof(ipv6), len(ipv6.raw))
        )
        first = IP_ADAPTER_UNICAST_ADDRESS(
            Address=SOCKET_ADDRESS(ctypes.addressof(ipv4), len(ipv4.raw)),
            Next=ctypes.pointer(second),
        )
        adapter = IP_ADAPTER_ADDRESSES(
            FriendlyName="Ethernet",
            FirstUnicastAddress=ctypes.pointer(first),
            PhysicalAddress=(ctypes.c_ubyte * 8)(0, 17, 34, 51, 68, 85, 0, 0),
            PhysicalAddressLength=6,
            OperStatus=1,
        )
        adapter_bytes = ctypes.string_at(ctypes.addressof(adapter), ctypes.sizeof(adapter))

        class FakeApi:
            def __init__(self):
                self.calls = 0

            def __call__(self, _family, _flags, _reserved, target, size):
                self.calls += 1
                if self.calls == 1:
                    size._obj.value = 32768
                    return 111
                ctypes.memmove(target, adapter_bytes, len(adapter_bytes))
                return 0

        api = FakeApi()
        with patch("src.attack_path_analyzer.host_assessment.windows.sys.platform", "win32"), \
             patch("src.attack_path_analyzer.host_assessment.windows.ctypes.windll", create=True) as windll:
            windll.iphlpapi.GetAdaptersAddresses = api
            result = collect_windows_interfaces()
        self.assertEqual(api.calls, 2)
        self.assertEqual(result[0].ipv4_addresses, ("192.0.2.16",))
        self.assertEqual(result[0].ipv6_addresses, ("2001:db8::10",))
        self.assertEqual(result[0].mac_address, "00:11:22:33:44:55")
        self.assertTrue(result[0].is_up)

    def test_software_optional_values_are_independent_and_normalized(self):
        class Key:
            def __init__(self, values, names=()):
                self.values, self.names = values, names
            def __enter__(self): return self
            def __exit__(self, *_): return False

        entries = {
            "valid": {"DisplayName": "  Product A  ", "Publisher": " Vendor "},
            "missing-name": {"Publisher": "ignored"},
            "bad-optional": {"DisplayName": " Product B ", "DisplayVersion": object()},
        }
        registry = types.SimpleNamespace(
            HKEY_CURRENT_USER=1, HKEY_LOCAL_MACHINE=2, KEY_READ=4,
            OpenKey=lambda root, path, access=0: Key({}, tuple(entries)),
            EnumKey=lambda key, index: key.names[index],
            QueryInfoKey=lambda key: (len(key.names), 0, 0),
        )
        def open_entry(key, name, access=0):
            return Key(entries[name])
        registry.OpenKey = lambda root, path, access=0: (
            open_entry(root, path, access) if path in entries else Key({}, tuple(entries))
        )
        def query(key, name):
            if name not in key.values:
                raise OSError("missing")
            return key.values[name], 1
        registry.QueryValueEx = query
        with patch.dict(sys.modules, {"winreg": registry}):
            result = collect_windows_software(include_machine=False)
        self.assertEqual([item.name for item in result], ["Product A", "Product B"])
        self.assertIsNone(result[0].version)
        self.assertEqual(result[0].vendor, "Vendor")

    def test_service_optional_values_and_runtime_state_are_separate(self):
        class Key:
            def __init__(self, values, names=()):
                self.values, self.names = values, names
            def __enter__(self): return self
            def __exit__(self, *_): return False
        service_values = {
            "svc": {"DisplayName": "  Display  ", "ImagePath": "  C:\\svc.exe  ", "Start": 2},
            "bad": {"DisplayName": object(), "Start": 3},
        }
        registry = types.SimpleNamespace(
            HKEY_LOCAL_MACHINE=2, KEY_READ=4,
            QueryInfoKey=lambda key: (len(key.names), 0, 0),
            EnumKey=lambda key, index: key.names[index],
            QueryValueEx=lambda key, name: (key.values[name], 1)
            if name in key.values else (_ for _ in ()).throw(OSError("missing")),
        )
        registry.OpenKey = lambda root, path, access=0: (
            Key({}, ("svc", "bad")) if "Services" in path else Key(service_values[path])
        )
        with patch.dict(sys.modules, {"winreg": registry}), \
             patch("src.attack_path_analyzer.host_assessment.windows._service_runtime_state", return_value="running"):
            result = collect_windows_services()
        self.assertEqual(len(result), 2)
        valid = next(item for item in result if item.service_name == "svc")
        self.assertEqual(valid.display_name, "Display")
        self.assertEqual(valid.binary_path, r"C:\svc.exe")
        self.assertEqual(valid.status, "running")
        self.assertEqual(valid.start_type, "auto")


if __name__ == "__main__":
    unittest.main()
