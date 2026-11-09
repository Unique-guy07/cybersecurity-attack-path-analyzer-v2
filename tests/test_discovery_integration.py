import socket
import subprocess
import unittest
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from src.attack_path_analyzer.security_models import Assessment
from src.attack_path_analyzer.discovery import (
    CollectionScope,
    DiscoveryConfig,
    DiscoveredHost,
    DiscoveredPort,
    DiscoveryTimeoutError,
    NmapDiscoveryAdapter,
    SimulatedDiscoveryAdapter,
    SocketDiscoveryAdapter,
    UnsupportedDiscoveryProtocolError,
    OutOfScopeTargetError,
    generate_deterministic_uuid4,
    run_network_discovery,
    synthesize_discovery_bundle,
)


FIXTURE = Path(__file__).parent / "fixtures" / "nmap_sample_dmz.xml"


class DiscoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.scope = CollectionScope(("192.0.2.10", "2001:db8::10"))
        self.assessment = Assessment(
            "00000000-0000-4000-8000-000000000001",
            "discovery",
            ("192.0.2.10",),
            "operator",
            datetime.now(timezone.utc),
        )

    def test_simulation_synthesizes_valid_bundle(self):
        result = run_network_discovery(
            self.assessment,
            self.scope,
            ("192.0.2.10",),
            fixture=FIXTURE,
        )
        self.assertEqual(result.adapter, "SimulatedDiscoveryAdapter")
        self.assertEqual(len(result.bundle.hosts), 2)
        self.assertGreater(len(result.bundle.services), 0)
        self.assertEqual(len(result.bundle.evidence), 1)

    def test_scope_is_checked_before_socket_adapter(self):
        with self.assertRaises(OutOfScopeTargetError):
            SocketDiscoveryAdapter().discover(
                self.scope,
                ("192.0.2.11",),
                DiscoveryConfig(scope=self.scope, ports=(1,)),
            )

    def test_socket_adapter_rejects_udp(self):
        with self.assertRaises(UnsupportedDiscoveryProtocolError):
            SocketDiscoveryAdapter().discover(
                self.scope,
                ("192.0.2.10",),
                DiscoveryConfig(scope=self.scope, protocol="udp"),
            )

    def test_socket_loopback_open(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            can_connect = (probe.connect_ex(("127.0.0.1", port)) == 0)
            probe.close()
        except (OSError, PermissionError):
            can_connect = False
        finally:
            listener.close()

        scope = CollectionScope(("127.0.0.1",))
        if can_connect:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            try:
                port = listener.getsockname()[1]
                artifact = SocketDiscoveryAdapter().discover(
                    scope,
                    ("127.0.0.1",),
                    DiscoveryConfig(scope=scope, ports=(port,), timeout_seconds=1),
                )
                self.assertEqual(artifact.hosts[0].ports[0].state, "open")
            finally:
                listener.close()
        else:
            with mock.patch("socket.socket") as mock_socket_cls:
                mock_sock = mock.MagicMock()
                mock_sock.connect_ex.return_value = 0
                mock_socket_cls.return_value = mock_sock
                artifact = SocketDiscoveryAdapter().discover(
                    scope,
                    ("127.0.0.1",),
                    DiscoveryConfig(scope=scope, ports=(80,), timeout_seconds=1),
                )
                self.assertEqual(artifact.hosts[0].ports[0].state, "open")
                self.assertEqual(artifact.hosts[0].status, "responsive")

    def test_socket_closed_port_and_timeout(self):
        scope = CollectionScope(("127.0.0.1",))
        with mock.patch("socket.socket") as mock_socket_cls:
            mock_sock = mock.MagicMock()
            mock_sock.connect_ex.return_value = 10061  # WSAECONNREFUSED
            mock_socket_cls.return_value = mock_sock
            artifact = SocketDiscoveryAdapter().discover(
                scope,
                ("127.0.0.1",),
                DiscoveryConfig(scope=scope, ports=(9999,), timeout_seconds=1),
            )
            self.assertEqual(artifact.hosts[0].ports[0].state, "closed")
            self.assertEqual(artifact.hosts[0].status, "responsive")

        with mock.patch("socket.socket") as mock_socket_cls:
            mock_sock = mock.MagicMock()
            mock_sock.connect_ex.side_effect = socket.timeout("timed out")
            mock_socket_cls.return_value = mock_sock
            artifact = SocketDiscoveryAdapter().discover(
                scope,
                ("127.0.0.1",),
                DiscoveryConfig(scope=scope, ports=(9999,), timeout_seconds=1),
            )
            self.assertEqual(artifact.hosts[0].ports[0].state, "filtered")

    def test_nmap_adapter_mock_execution_and_timeout(self):
        fixture_bytes = FIXTURE.read_bytes()
        scope = CollectionScope(("192.0.2.10",))
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                args=["nmap"], returncode=0, stdout=fixture_bytes, stderr=b""
            )
            adapter = NmapDiscoveryAdapter(executable="nmap")
            artifact = adapter.discover(scope, ("192.0.2.10",), DiscoveryConfig(scope=scope, ports=(80,)))
            self.assertEqual(len(artifact.hosts), 2)
            self.assertEqual(artifact.hosts[0].address, "192.0.2.10")

        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["nmap"], timeout=1.0)):
            with self.assertRaises(DiscoveryTimeoutError):
                NmapDiscoveryAdapter(executable="nmap").discover(
                    scope, ("192.0.2.10",), DiscoveryConfig(scope=scope, ports=(80,), timeout_seconds=1.0)
                )

    def test_deterministic_uuid4_generation(self):
        id1 = generate_deterministic_uuid4("seed-1")
        id2 = generate_deterministic_uuid4("seed-1")
        id3 = generate_deterministic_uuid4("seed-2")
        self.assertEqual(id1, id2)
        self.assertNotEqual(id1, id3)
        parsed = UUID(id1)
        self.assertEqual(parsed.version, 4)

    def test_synthesizer_deduplicates_hosts_and_services(self):
        host1 = DiscoveredHost(
            ("192.0.2.10",),
            "responsive",
            (DiscoveredPort(80, "tcp", "open", "http"),),
        )
        host2 = DiscoveredHost(
            ("192.0.2.10",),
            "responsive",
            (DiscoveredPort(80, "tcp", "open", "http"), DiscoveredPort(443, "tcp", "open", "https")),
        )
        bundle = synthesize_discovery_bundle(
            self.assessment,
            (host1, host2),
            id_factory=generate_deterministic_uuid4,
        )
        self.assertEqual(len(bundle.hosts), 1)
        self.assertEqual(len(bundle.services), 2)
        self.assertGreater(len(bundle.observations), 2)
