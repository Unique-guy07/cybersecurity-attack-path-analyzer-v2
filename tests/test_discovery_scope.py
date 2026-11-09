"""Tests for the M9.1 immutable collection authorization boundary."""

from __future__ import annotations

import ipaddress
import unittest

from src.attack_path_analyzer import CollectionScope, OutOfScopeTargetError


class CollectionScopeTests(unittest.TestCase):
    def test_ipv4_and_ipv6_entries_are_normalized(self) -> None:
        scope = CollectionScope.from_entries(
            ["192.0.2.10", "2001:db8::10", "192.0.2.8/30", "2001:db8::/126"]
        )
        self.assertIn(ipaddress.ip_network("192.0.2.8/30"), scope.included_networks)
        self.assertIn(ipaddress.ip_network("2001:db8::/126"), scope.included_networks)
        self.assertIn(ipaddress.ip_network("192.0.2.10/32"), scope.included_networks)
        self.assertIn(ipaddress.ip_network("2001:db8::10/128"), scope.included_networks)

    def test_network_host_bits_are_normalized_without_expansion(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.7/24"])
        self.assertEqual(scope.included_networks, (ipaddress.ip_network("192.0.2.0/24"),))
        self.assertEqual(len(scope.included_networks), 1)

    def test_authorization_and_boundaries(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.0/30", "2001:db8::/126"])
        self.assertTrue(scope.is_authorized("192.0.2.0"))
        self.assertTrue(scope.is_authorized("192.0.2.3"))
        self.assertTrue(scope.is_authorized("2001:db8::3"))
        self.assertFalse(scope.is_authorized("192.0.2.4"))
        self.assertFalse(scope.is_authorized("2001:db8::4"))
        self.assertEqual(scope.normalize_target("2001:0db8:0:0:0:0:0:1"), "2001:db8::1")

    def test_exclusions_override_overlapping_inclusions(self) -> None:
        scope = CollectionScope.from_entries(
            ["192.0.2.0/24", "2001:db8::/32"],
            ["192.0.2.10", "192.0.2.20/30", "2001:db8:1::/48"],
        )
        self.assertFalse(scope.is_authorized("192.0.2.10"))
        self.assertFalse(scope.is_authorized("192.0.2.22"))
        self.assertFalse(scope.is_authorized("2001:db8:1::1"))
        self.assertTrue(scope.is_authorized("192.0.2.11"))
        self.assertTrue(scope.is_excluded("192.0.2.10"))

    def test_validate_target_and_multiple_targets(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.0/30"])
        self.assertEqual(
            scope.validate_targets(["192.0.2.1", "192.0.2.3"]),
            ("192.0.2.1", "192.0.2.3"),
        )
        with self.assertRaisesRegex(OutOfScopeTargetError, "192.0.2.4"):
            scope.validate_target("192.0.2.4")
        with self.assertRaisesRegex(OutOfScopeTargetError, "excluded"):
            CollectionScope.from_entries(["192.0.2.0/24"], ["192.0.2.10"]).validate_target(
                "192.0.2.10"
            )

    def test_scope_and_targets_are_immutable(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.0/24"])
        with self.assertRaises((AttributeError, TypeError)):
            scope.included_networks += (ipaddress.ip_network("198.51.100.0/24"),)
        with self.assertRaises(TypeError):
            scope.included_networks[0] = ipaddress.ip_network("198.51.100.0/24")  # type: ignore[index]

    def test_empty_and_invalid_scope_entries_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            CollectionScope.from_entries([])
        for value in ["", "not-an-ip", "192.0.2.1/99", "192.0.2.1/255.255.0.0"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                CollectionScope.from_entries([value])
        with self.assertRaises(TypeError):
            CollectionScope.from_entries(None)  # type: ignore[arg-type]

    def test_invalid_targets_and_hostnames_are_rejected(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.0/24"])
        for target in ["web.example.test", "192.0.2.1/32", "", "999.1.1.1"]:
            with self.subTest(target=target):
                self.assertFalse(scope.is_authorized(target))
                with self.assertRaises((ValueError, TypeError)):
                    scope.validate_target(target)
        with self.assertRaises(TypeError):
            scope.validate_targets("192.0.2.1")  # type: ignore[arg-type]

    def test_mixed_ip_versions_do_not_cross_match(self) -> None:
        scope = CollectionScope.from_entries(["192.0.2.0/24"], ["2001:db8::/32"])
        self.assertFalse(scope.is_excluded("192.0.2.1"))
        self.assertFalse(scope.is_authorized("2001:db8::1"))
        self.assertTrue(scope.is_authorized("192.0.2.1"))

    def test_duplicate_entries_are_deduplicated(self) -> None:
        scope = CollectionScope.from_entries(
            ["192.0.2.0/24", "192.0.2.7/24", "192.0.2.1"],
            ["2001:db8::/32", "2001:db8::/32"],
        )
        self.assertEqual(len(scope.included_networks), 2)
        self.assertEqual(len(scope.excluded_networks), 1)

    def test_ipaddress_objects_are_supported(self) -> None:
        scope = CollectionScope(
            (ipaddress.ip_address("192.0.2.1"), ipaddress.ip_network("2001:db8::/32")),
            (ipaddress.ip_address("192.0.2.2"),),
        )
        self.assertTrue(scope.is_authorized(ipaddress.ip_address("192.0.2.1")))
        self.assertFalse(scope.is_authorized(ipaddress.ip_address("192.0.2.2")))


if __name__ == "__main__":
    unittest.main()
