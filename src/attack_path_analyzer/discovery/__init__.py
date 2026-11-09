"""Network discovery support primitives.

M9.1 exposes only the authorization boundary. Discovery adapters are added in
later milestones and must validate every target through :mod:`.scope` first.
"""

from .scope import CollectionScope, OutOfScopeTargetError
from .models import DiscoveryConfig, DiscoveredHost, DiscoveredPort, RawScanArtifact
from .parser import DiscoveryParseError, parse_nmap_xml
from .adapters import (
    DiscoveryAdapter,
    DiscoveryError,
    DiscoveryTimeoutError,
    NmapDiscoveryAdapter,
    NmapUnavailableError,
    SimulatedDiscoveryAdapter,
    SocketDiscoveryAdapter,
    UnsupportedDiscoveryProtocolError,
)
from .synthesizer import (
    DiscoveryBundle,
    generate_deterministic_uuid4,
    synthesize_discovery_bundle,
)
from .engine import DiscoveryRun, run_network_discovery

__all__ = [
    "CollectionScope",
    "OutOfScopeTargetError",
    "DiscoveryConfig",
    "DiscoveredHost",
    "DiscoveredPort",
    "RawScanArtifact",
    "DiscoveryAdapter",
    "DiscoveryError",
    "DiscoveryTimeoutError",
    "NmapDiscoveryAdapter",
    "NmapUnavailableError",
    "SimulatedDiscoveryAdapter",
    "SocketDiscoveryAdapter",
    "UnsupportedDiscoveryProtocolError",
    "DiscoveryParseError",
    "parse_nmap_xml",
    "DiscoveryBundle",
    "generate_deterministic_uuid4",
    "synthesize_discovery_bundle",
    "DiscoveryRun",
    "run_network_discovery",
]
