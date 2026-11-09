"""Immutable IP-based authorization scope for network collection.

This module deliberately performs no DNS resolution, socket allocation, or
subprocess invocation. A target is authorized only when its literal IP address
matches an included network and does not match an excluded network.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from collections.abc import Iterable
from typing import Final


IPAddress: Final = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork: Final = ipaddress.IPv4Network | ipaddress.IPv6Network
ScopeEntry: Final = str | IPAddress | IPNetwork


class OutOfScopeTargetError(ValueError):
    """Raised when a literal target is invalid, excluded, or unauthorized."""

    def __init__(self, target: object, reason: str) -> None:
        self.target = target
        self.reason = reason
        super().__init__(f"Target {target!r} is not authorized: {reason}")


def _parse_scope_entry(value: ScopeEntry, field_name: str) -> IPNetwork:
    """Parse one address or CIDR entry into a normalized single network."""
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return value
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        prefix = 32 if value.version == 4 else 128
        return ipaddress.ip_network(f"{value}/{prefix}")
    if not isinstance(value, str):
        raise TypeError(f"{field_name} entries must be IP strings or ipaddress objects")
    if not value:
        raise ValueError(f"{field_name} entries must not be empty")
    try:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            if "/" in value and not value.rsplit("/", 1)[1].isdigit():
                raise ValueError("CIDR prefix length must be numeric")
            network = ipaddress.ip_network(value, strict=False)
        else:
            prefix = 32 if address.version == 4 else 128
            network = ipaddress.ip_network(f"{address}/{prefix}")
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name} entry {value!r}") from exc
    return network


def _normalize_entries(
    values: Iterable[ScopeEntry], field_name: str
) -> tuple[IPNetwork, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be an iterable of IP addresses or CIDR networks")
    parsed = {_parse_scope_entry(value, field_name) for value in values}
    return tuple(
        sorted(
            parsed,
            key=lambda network: (network.version, int(network.network_address), network.prefixlen),
        )
    )


def _parse_target(target: str | IPAddress) -> IPAddress:
    if isinstance(target, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return target
    if not isinstance(target, str):
        raise TypeError("target must be a literal IP address string")
    if not target:
        raise ValueError("target must not be empty")
    try:
        return ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(f"Target {target!r} must be a literal IP address") from exc


@dataclass(frozen=True, slots=True)
class CollectionScope:
    """Immutable allow-list and deny-list of IPv4/IPv6 networks.

    Bare addresses are normalized to host networks. Network ranges are never
    expanded. Exclusions are evaluated before inclusions, so an excluded
    address remains unauthorized even when it belongs to an included range.
    """

    included_networks: tuple[IPNetwork, ...]
    excluded_networks: tuple[IPNetwork, ...] = ()

    def __post_init__(self) -> None:
        included = _normalize_entries(self.included_networks, "included_networks")
        excluded = _normalize_entries(self.excluded_networks, "excluded_networks")
        if not included:
            raise ValueError("authorization_scope must not be empty")
        object.__setattr__(self, "included_networks", included)
        object.__setattr__(self, "excluded_networks", excluded)

    @classmethod
    def from_entries(
        cls,
        included: Iterable[ScopeEntry],
        excluded: Iterable[ScopeEntry] = (),
    ) -> CollectionScope:
        """Construct a scope from literal IP and CIDR entries."""
        return cls(tuple(included), tuple(excluded))

    def normalize_target(self, target: str | IPAddress) -> str:
        """Return the canonical textual form of a literal target IP."""
        return str(_parse_target(target))

    def is_excluded(self, target: str | IPAddress) -> bool:
        """Return whether a literal target matches an excluded network."""
        address = _parse_target(target)
        return any(address in network for network in self.excluded_networks)

    def is_authorized(self, target: str | IPAddress) -> bool:
        """Return whether a literal target is included and not excluded.

        Invalid target strings return ``False`` here; use :meth:`validate_target`
        when callers need a deliberate exception explaining the rejection.
        """
        try:
            address = _parse_target(target)
        except (TypeError, ValueError):
            return False
        if any(address in network for network in self.excluded_networks):
            return False
        return any(address in network for network in self.included_networks)

    def validate_target(self, target: str | IPAddress) -> str:
        """Validate one target and return its canonical textual IP address."""
        normalized = self.normalize_target(target)
        if self.is_excluded(normalized):
            raise OutOfScopeTargetError(target, "target matches an excluded scope")
        address = _parse_target(normalized)
        if not any(address in network for network in self.included_networks):
            raise OutOfScopeTargetError(target, "target is outside the authorized scope")
        return normalized

    def validate_targets(self, targets: Iterable[str | IPAddress]) -> tuple[str, ...]:
        """Validate multiple targets in input order and return normalized IPs."""
        if isinstance(targets, (str, bytes)) or not isinstance(targets, Iterable):
            raise TypeError("targets must be an iterable of literal IP addresses")
        return tuple(self.validate_target(target) for target in targets)


__all__ = ["CollectionScope", "OutOfScopeTargetError"]
