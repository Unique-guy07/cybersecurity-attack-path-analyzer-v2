"""Focused M9.2 model and Nmap XML parser tests."""

from pathlib import Path
import unittest

from src.attack_path_analyzer.discovery.models import DiscoveryConfig, DiscoveredPort
from src.attack_path_analyzer.discovery.parser import DiscoveryParseError, parse_nmap_xml


FIXTURES = Path(__file__).parent / "fixtures"


class DiscoveryParserTests(unittest.TestCase):
    def test_normalizes_multi_host_ipv4_ipv6_and_transport_data(self) -> None:
        result = parse_nmap_xml(FIXTURES / "nmap_sample_dmz.xml")
        self.assertEqual(len(result), 2)
        host = result.hosts[0]
        self.assertEqual(host.addresses, ("192.0.2.10", "2001:db8::10"))
        self.assertEqual(host.status, "responsive")
        self.assertEqual([p.protocol for p in host.ports], ["tcp", "tcp", "udp"])
        self.assertEqual(next(p for p in host.ports if p.port_number == 80).service_name, "http")
        self.assertEqual(host.os_matches, ("Linux 5.x",))
        self.assertEqual(len(result.sha256), 64)

    def test_empty_and_filtered_results(self) -> None:
        self.assertEqual(len(parse_nmap_xml(FIXTURES / "nmap_empty.xml")), 0)
        result = parse_nmap_xml(FIXTURES / "nmap_filtered.xml")
        self.assertEqual(result.hosts[0].ports[0].state, "filtered")

    def test_malformed_and_entity_input_rejected(self) -> None:
        with self.assertRaises(DiscoveryParseError):
            parse_nmap_xml("<nmaprun>")
        with self.assertRaises(DiscoveryParseError):
            parse_nmap_xml("<!DOCTYPE nmaprun [<!ENTITY x 'boom'>]><nmaprun/>")

    def test_size_limit_and_incomplete_fields(self) -> None:
        with self.assertRaises(DiscoveryParseError):
            parse_nmap_xml("<nmaprun/>", DiscoveryConfig(max_xml_size_bytes=5))
        result = parse_nmap_xml("<nmaprun><host><status state=\"up\"/><address addr=\"::1\"/></host></nmaprun>")
        self.assertEqual(result.hosts[0].address, "::1")
        with self.assertRaises(ValueError):
            DiscoveredPort(0, "tcp", "open")


if __name__ == "__main__":
    unittest.main()
