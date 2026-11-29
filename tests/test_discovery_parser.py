"""Focused M9.2 model and Nmap XML parser tests."""

import hashlib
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
        rejected_inputs = (
            "<nmaprun>",
            "<!DOCTYPE nmaprun [<!ENTITY x 'boom'>]><nmaprun/>",
            "<!DOCTYPE nmaprun [<!ELEMENT nmaprun ANY>]><nmaprun/>",
            '<!DOCTYPE nmaprun SYSTEM "http://example.com/nmap.dtd"><nmaprun/>',
            '<!DOCTYPE nmaprun PUBLIC "-//Nmap//DTD//" "http://example.com/nmap.dtd"><nmaprun/>',
            "<!DOCTYPE html><nmaprun/>",
            "<!ENTITY x 'boom'><nmaprun/>",
            '<!DOCTYPE nmaprun><!DOCTYPE evil SYSTEM "http://example.com/x.dtd"><nmaprun/>',
        )
        for sample in rejected_inputs:
            with self.subTest(sample=sample):
                with self.assertRaises(DiscoveryParseError):
                    parse_nmap_xml(sample)

    def test_allows_empty_nmap_doctype_and_preserves_raw_bytes(self) -> None:
        raw = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b"<!DOCTYPE nmaprun>\n"
            b'<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>\n'
            b'<nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">\n'
            b'  <host><status state="up" reason="localhost-response"/>'
            b'<address addr="127.0.0.1" addrtype="ipv4"/>'
            b'<hostnames><hostname name="localhost" type="PTR"/></hostnames>'
            b"<ports>"
            b'<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/>'
            b'<service name="mysql" product="MySQL" version="8.0.46"/></port>'
            b"</ports></host>\n"
            b"</nmaprun>\n"
        )
        result = parse_nmap_xml(raw)
        self.assertEqual(result.raw_xml, raw)
        self.assertEqual(result.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(len(result.hosts), 1)
        self.assertEqual(result.hosts[0].address, "127.0.0.1")
        self.assertEqual(result.hosts[0].ports[0].port_number, 3306)
        self.assertEqual(result.hosts[0].ports[0].service_name, "mysql")

    def test_size_limit_and_incomplete_fields(self) -> None:
        with self.assertRaises(DiscoveryParseError):
            parse_nmap_xml("<nmaprun/>", DiscoveryConfig(max_xml_size_bytes=5))
        result = parse_nmap_xml("<nmaprun><host><status state=\"up\"/><address addr=\"::1\"/></host></nmaprun>")
        self.assertEqual(result.hosts[0].address, "::1")
        with self.assertRaises(ValueError):
            DiscoveredPort(0, "tcp", "open")

    def test_scan_completion_metadata_requires_runstats_finished_success(self) -> None:
        incomplete = parse_nmap_xml(FIXTURES / "nmap_filtered.xml")
        self.assertFalse(incomplete.scan_completed)
        self.assertIsNone(incomplete.exit_status)

        errored = parse_nmap_xml(
            '<nmaprun><runstats><finished time="1" exit="error"/></runstats></nmaprun>'
        )
        self.assertFalse(errored.scan_completed)
        self.assertEqual(errored.exit_status, "error")

        localhost_xml = Path(__file__).resolve().parent.parent / "localhost_scan.xml"
        complete = parse_nmap_xml(localhost_xml)
        self.assertTrue(complete.scan_completed)
        self.assertEqual(complete.exit_status, "success")
        self.assertEqual(len(complete.hosts), 1)
        self.assertEqual(len(complete.hosts[0].ports), 4)


if __name__ == "__main__":
    unittest.main()
