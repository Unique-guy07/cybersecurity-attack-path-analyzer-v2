# Milestone 10: Host/System Assessment
## Architectural Analysis, Formal Engineering Specification, and Implementation Roadmap

**Author:** Senior Python Software Architect, System Assessment Engineer & Independent Technical Reviewer\
**Document Version:** 1.0.0\
**Date:** November 2026\
**Status:** Approved Architectural Blueprint & Implementation Specification\
**Target Repository:** `Cybersecurity Attack-Path and Network Weakness Analyzer (V2)`\
**Baseline Milestone:** Milestone 8 (Unified Security Data Model) & Milestone 9 (Network Discovery Adapters) — Verified 642/642 Tests Passing\
**Target Milestones:** Milestone 10 (Individual System Assessment) $\rightarrow$ Milestone 11 (Vulnerability Identification) $\rightarrow$ Milestone 12 (Attack-Path Integration)

---

## 1. Executive Summary & Specification Review

### 1.1 Context and Background
The **Cybersecurity Attack-Path and Network Weakness Analyzer (V2)** is a modular, evidence-based security assessment framework bridging low-level operational data collection with discrete mathematical attack-path analysis.

- **Milestone 8 (Unified Security Data Model):** Formally established the core in-memory security domain entities (`Assessment`, `Asset`, `Host`, `Service`, `Observation`, `Evidence`, `Finding`, `AttackTransition`), orthogonal status enumerations, referential integrity validation (`validate_security_records`), canonical JSON serialization, and graph projection adapters.
- **Milestone 9 (Network Discovery Adapters):** Implemented unauthenticated, perimeter-level network discovery (M9.1–M9.5), generating Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records for responsive hosts and open network ports via controlled active probing (`NmapDiscoveryAdapter`, `SocketDiscoveryAdapter`) and offline fixture playback (`SimulatedDiscoveryAdapter`).
- **Baseline Integrity:** The repository currently has 642 unit and integration tests passing deterministically with 100% success on Python 3.14.3 (`.venv\Scripts\python.exe`) with zero regressions across M1–M9.

### 1.2 Purpose of Milestone 10 (Individual System Assessment)
Milestone 10 (M10) is the second collection milestone in the platform architecture. While M9 is confined to external, unauthenticated network probing, M10 performs **internal, deep host and system assessment**.

According to the master architecture specification (`docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`):
> **Individual System Assessment (M10):** Collects deep host configuration, OS build information, installed packages, user accounts, and local network interfaces using local or authenticated mechanisms (`psutil`, WMI, SSH).\
> **Input Contract:** Local or SSH scope.\
> **Output Contract:** Normalized host/service `Observation`s, backing `Evidence` artifacts, and enriched Level 2 entities (`Host`, `Service`, `Asset`).\
> **Target Scope:** Windows, Linux, macOS host collectors (initially one platform).\
> **Parallelizable Opportunity:** Can be developed completely in parallel with or following M9, as it depends strictly on M8 core models.

### 1.3 Epistemological Separation Principle
M10 strictly maintains the 4-level knowledge hierarchy established in M8:

```text
[ Level 1: Observed Data ]   -> Concrete local facts (e.g. "Installed: Python 3.14.3", "Service: wuauserv running").
                                Entities: Observation, Evidence.
[ Level 2: Resolved Assets ] -> Inventory entities (e.g. Host "WORKSTATION-01", Service "MSSQLSERVER on 1433/tcp").
                                Entities: Asset, Host, Service.
[ Level 3: Findings ]        -> Security deductions (e.g. "Python 3.14.3 matches CVE-XXXX-XXXX").
                                Entities: Finding (DEFERRED TO M11).
[ Level 4: Transitions ]     -> Modeled graph movement (e.g. "Host A -> Host B via Local Privilege Escalation").
                                Entities: AttackTransition (DEFERRED TO M12).
```

**Critical M10 Invariant:**\
Milestone 10 is strictly confined to **Level 1** and **Level 2**. M10 collectors:
1. Emit `Evidence` records containing raw system inventory captures with cryptographic SHA-256 digests.
2. Emit fine-grained `Observation` records capturing factual statements regarding system identity, OS build, network adapters, installed software packages, and system services.
3. Instantiate and enrich `Asset`, `Host`, and `Service` entities.
4. **Must NOT** emit `Finding` records (Vulnerability correlation belongs to M11).
5. **Must NOT** synthesize `AttackTransition` records (Attack-path modeling belongs to M12).

---

## 2. Requirement Classification Framework

To ensure complete clarity and traceability, all requirements and architectural decisions in this document are labeled under one of four normative tiers:

- **`[SPECIFICATION REQUIREMENT]`**: Explicitly mandated by the master architecture specification (`docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`).
- **`[EXISTING M8/M9 CONSTRAINT]`**: Enforced by existing, verified code in `security_models.py`, `security_serialization.py`, `discovery/`, `pipeline.py`, or `graph_projection.py`.
- **`[PROPOSED DESIGN DECISION]`**: Recommended architectural design introduced for M10 to fulfill the requirements cleanly, safely, and portably.
- **`[UNRESOLVED DECISION]`**: An area where the specification is incomplete, ambiguous, or deferred to future milestones.

---

## 3. Verified M10 Requirements from Architecture Specification

The following requirements are extracted directly from `docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`:

1. **Local System Inspection (`[SPECIFICATION REQUIREMENT]`, §6.2(3), §11.2):**\
   Collects deep host configuration, OS build details, installed software packages, running services, and local network interfaces.
2. **Decoupling Collection from Graph Edges (`[SPECIFICATION REQUIREMENT]`, §11.1(2), §12.2):**\
   System assessment must produce normalized `Observation` records and backing `Evidence` artifacts, **not raw graph edges**. M10 feeds M11 (Vulnerability Intelligence / NVD API).
3. **Pluggable Host Collector Scope (`[SPECIFICATION REQUIREMENT]`, §11.2 Table 3.3):**\
   Initial focus is on one platform with offline simulation; multi-platform abstractions must accommodate Windows, Linux, and macOS.
4. **Authentication Modes (`[SPECIFICATION REQUIREMENT]`, §7.4 Table 7.4):**\
   System collectors must explicitly distinguish unauthenticated (`AuthenticationMode.UNAUTHENTICATED`) and authenticated (`AuthenticationMode.AUTHENTICATED`) observation contexts.
5. **Secret Hygiene and Credential Safety (`[SPECIFICATION REQUIREMENT]`, §7.2(13), §13.1(4), §15(5)):**\
   The platform strictly prohibits storing cleartext passwords, private keys, hashes, or API tokens. Assessment scopes reference authentication contexts by label/ID (e.g. `auth_ctx_local_admin`), without storing raw credentials.
6. **Deterministic Offline Simulation (`[SPECIFICATION REQUIREMENT]`, §7.5(2), §14.1, §14.2):**\
   Assessment must maintain offline operation (NFR-2). Must support 100% deterministic testing and demonstration against offline, simulated system fixtures without requiring privileged system access or specific host hardware.
7. **No Hard External Dependencies for Core Models (`[SPECIFICATION REQUIREMENT]`, §1032):**\
   Pure domain contracts and core execution must run cleanly on standard library Python 3.14.3.

---

## 4. Platform Selection & Justification

### 4.1 Evaluation of Candidate Platforms

| Platform | Viability as Initial Target | Native Standard-Library Inspection APIs | Permission & Tooling Prerequisites | Recommendation |
|---|---|---|---|---|
| **Windows** | **Highest (Primary)** | `platform`, `sys`, `winreg`, `os`, `socket`, `ctypes`, `subprocess` (PowerShell / CIM / `wmic`) | Standard user token for basic info; UAC/Administrator token for system-wide Registry / Services. Matches current dev environment. | **Adopt as Initial Implementation Target.** |
| **Linux** | High (Secondary) | `platform`, `/proc/*`, `/sys/*`, `/etc/os-release`, standard library `os` | Standard user for `/proc` & `/etc`; `sudo` / root for protected package databases (RPM/DPKG) and systemd services. | Defer live collection to subsequent milestone; support via simulated fixtures in M10. |
| **macOS** | Medium (Tertiary) | `platform`, `sysctl`, `system_profiler` subprocess | Standard user for basic info; root for full `launchd` and system daemon inspection. | Defer live collection; support via simulated fixtures in M10. |

### 4.2 Architectural Decision: Windows-First Local Collector (`[PROPOSED DESIGN DECISION]`)
- **Primary Implementation:** **Windows x64** is the primary live platform target for M10.
- **Technical Justification:**
  1. The active development and CI test runner environment is Windows (`tags/v3.14.3:323c59a [MSC v.1944 64 bit (AMD64)]`).
  2. Windows provides rich, standard-library-accessible configuration databases via the `winreg` module (built directly into Python on Windows), enabling fast, zero-dependency, and non-destructive querying of installed software, OS version/build numbers, and system service registrations.
  3. Non-Windows systems and CI/CD pipelines are fully supported via the `SimulatedSystemAdapter`, which replays normalized system inventory fixtures offline.

### 4.3 Third-Party Dependency Assessment: Standard Library First vs `psutil` (`[PROPOSED DESIGN DECISION]`)
- **Evaluation:**
  - While Section 6.3 of the master architecture specification recommended evaluating `psutil` for M10, inspecting the repository's `.venv` reveals that **only `pip 25.3` is installed**. There are zero third-party compiled C-extensions.
  - Mandating `psutil` as a hard prerequisite would break zero-dependency installation, require external C-compiler toolchains, and fail in locked-down environments.
- **Adopted Strategy:**
  - **Core Collector:** Pure Python standard library (`platform`, `sys`, `winreg`, `os`, `socket`, `ctypes`, `subprocess`). Requires zero third-party packages.
  - **Optional Extension:** An optional `PsutilSystemAdapter` that dynamically activates if `psutil` is present in the environment, falling back cleanly to standard library inspection if absent.
  - **Simulation Engine:** `SimulatedSystemAdapter` consuming structured JSON fixtures, ensuring 100% test coverage without live hardware dependencies.

---

## 5. System Assessment Scope & Data Categories

System collection must be purposeful and disciplined. It must collect information required for security analysis while strictly omitting personal, credential, or sensitive operational data.

### 5.1 In-Scope Data Collection Categories

```mermaid
mindmap
  root((M10 Host Data))
    System Identity
      OS Name & Vendor
      OS Version & Build Number
      Architecture x86_64 / ARM64
      Hostname & Domain / Workgroup
      Platform Family windows
    Network Configuration
      Network Adapters / Interfaces
      IPv4 & IPv6 Addresses
      Subnet Masks
      MAC Addresses
      Interface Operational Status
    Services & Daemons
      Service Name & Display Name
      Service State running / stopped
      Service Startup Type auto / manual / disabled
      Binary Executable Path sanitized
      Associated Network Port if bound
    Installed Software Inventory
      Product Name
      Software Vendor / Publisher
      Installed Version String
      Install Date
      Install Location sanitized
    Hardware & Environment Metrics
      Physical / Logical Core Counts
      Total Physical Memory RAM
      System Uptime Seconds
      Collection Timestamp UTC
```

1. **System Identity (`[SPECIFICATION REQUIREMENT]`):**
   - OS name, product version, build number, release ID (e.g. `Windows 11 Pro 23H2 Build 22631.3007`).
   - System architecture (`x86_64`, `ARM64`).
   - NetBIOS / DNS hostname.
   - Normalizes directly to M8 `Host` fields (`platform_family="windows"`, `hostname`, `os_summary`).
2. **Network Configuration (`[SPECIFICATION REQUIREMENT]`):**
   - Network adapter list (e.g. `Ethernet0`, `Wi-Fi`).
   - Bound IPv4 and IPv6 addresses.
   - Physical MAC addresses (hardware identifier for entity resolution).
   - Link status (`up`, `down`).
3. **Services and Daemons (`[SPECIFICATION REQUIREMENT]`):**
   - Windows Service control database (`winreg` query on `SYSTEM\CurrentControlSet\Services` or PowerShell `Get-Service` / `Get-CimInstance Win32_Service`).
   - Service name (e.g. `wuauserv`, `LanmanServer`, `MSSQLSERVER`).
   - Service display name, state (`running`, `stopped`), startup mode (`auto`, `manual`, `disabled`), and binary path.
   - Maps directly to M8 `Service` records when listening on network ports or identified as network daemons.
4. **Installed Software Inventory (`[SPECIFICATION REQUIREMENT]`):**
   - Ingested from Windows Registry `Uninstall` keys:
     - 64-bit: `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`
     - 32-bit: `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
     - User-level: `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall`
   - Attributes: `DisplayName`, `DisplayVersion`, `Publisher`, `InstallDate`, `InstallLocation`.
   - Critical prerequisite for Milestone 11 (Vulnerability Identification / NVD matching).
5. **Hardware & Uptime Metrics (`[PROPOSED DESIGN DECISION]`):**
   - Logical CPU cores (`os.cpu_count()`).
   - Total physical RAM (via Windows `GlobalMemoryStatusEx` via `ctypes` or `Get-CimInstance Win32_OperatingSystem`).
   - System boot time / uptime in seconds (via `GetTickCount64` via `ctypes.windll.kernel32`).

### 5.2 Explicit Exclusions & Privacy Boundaries (`[SPECIFICATION REQUIREMENT]`)

The following data categories are **STRICTLY PROHIBITED** from collection:

1. **NO Environment Variables:** Environment variable blocks (`os.environ`) frequently hold API keys, database credentials, AWS secrets, and session tokens. M10 must **never** collect, serialize, or log environment variables.
2. **NO Process Command-Line Arguments:** Command-line strings frequently leak plain-text passwords (e.g. `--password=secret`, `--token=...`). If running processes are inventoried, only `(pid, process_name, executable_path)` may be recorded.
3. **NO User Documents or Personal Files:** M10 must not scan user home directories (`C:\Users\*`), browser histories, cookies, email stores, or personal documents.
4. **NO Private Keys or Certificates:** M10 must not inspect private key stores (`.ssh/id_rsa`, Windows Certificate Store private keys).
5. **NO Cleartext Credential Storage:** Collection metadata must indicate the authorization context (e.g. `auth_mode="authenticated"`, `privilege_level="administrator"`) without storing passwords or tokens.

---

## 6. Authentication and Collection Modes

M10 defines two explicit collection modes:

```mermaid
flowchart TD
    subgraph Execution Context
        TokenCheck{Current Process\nToken Privileges?}
    end

    subgraph Unauthenticated / Unprivileged Mode
        Unauth[CollectionMode.UNAUTHENTICATED\nStandard User Token]
        UnauthScope[Accessible Data:\n- Basic OS & Architecture\n- User-installed Software HKCU\n- Own User Processes\n- Local IP / Interfaces\n- High-level Hardware Cores/RAM]
    end

    subgraph Authenticated / Privileged Mode
        Auth[CollectionMode.AUTHENTICATED\nElevated Administrator Token]
        AuthScope[Accessible Data:\n- Full System-wide Software HKLM\n- Windows Services Control Manager\n- All System Processes\n- Full Adapter MACs & DNS\n- Kernel / Hotfix Patch Inventory]
    end

    TokenCheck -- Standard User --> Unauth
    Unauth --> UnauthScope
    TokenCheck -- Elevated / Admin --> Auth
    Auth --> AuthScope
```

### 6.1 Collection Mode Specification (`[PROPOSED DESIGN DECISION]`)

| Mode | Enumeration | Token Privilege | Accessible Scope | Handling of Inaccessible Data |
|---|---|---|---|---|
| **Unauthenticated / Unprivileged** | `CollectionMode.UNAUTHENTICATED` | Standard Windows User (Medium Mandatory Integrity) | OS version, architecture, CPU count, RAM, network IP bindings, user-installed software (`HKCU`). | System-level services and machine-wide software that raise `PermissionError` are omitted cleanly without crashing. An observation notes `privilege_limitation=True`. |
| **Authenticated / Privileged** | `CollectionMode.AUTHENTICATED` | Elevated Administrator / SYSTEM (High Mandatory Integrity) | Full machine-wide software (`HKLM`), complete Windows Services control database, full network interface MACs, OS hotfixes. | Complete deep system assessment. |

### 6.2 Token Detection Logic (`[PROPOSED DESIGN DECISION]`)
On Windows, elevated privilege is determined safely via standard library `ctypes`:
```python
def is_process_elevated() -> bool:
    """Return whether the current process possesses administrative privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False
```

---

## 7. M8 and M9 Integration

### 7.1 Integration Architecture

```mermaid
flowchart LR
    subgraph M9 Network Discovery
        M9Host[Host Asset\nIP, guessed OS, open ports]
    end

    subgraph M10 System Assessment
        SysCollector[WindowsSystemAdapter\nor SimulatedSystemAdapter]
        RawCapture[(Raw Inventory JSON)]
        Synthesizer[SystemAssessmentSynthesizer]
    end

    subgraph M8 Domain Model
        M8Asset[Asset\nasset_type=host]
        M8Host[Host\nos_summary, platform_family]
        M8Svc[Service\nlistening services]
        M8Obs[Observation\nsoftware, services, NICs]
        M8Evi[Evidence\nSHA-256 digest]
    end

    M9Host -.->|Entity Resolution by IP/MAC| Synthesizer
    SysCollector --> RawCapture
    RawCapture --> Synthesizer
    Synthesizer --> M8Asset
    Synthesizer --> M8Host
    Synthesizer --> M8Svc
    Synthesizer --> M8Obs
    Synthesizer --> M8Evi
```

### 7.2 Entity Mapping Rules (`[EXISTING M8/M9 CONSTRAINT]`)

1. **`Asset` & `Host` Record:**
   - M10 instantiates or enriches the Host asset:
     - `Asset(record_id=host_asset_id, assessment_id=asm_id, asset_type="host", display_name=hostname)`.
     - `Host(record_id=host_record_id, assessment_id=asm_id, asset_id=host_asset_id, hostname=hostname, platform_family="windows", os_summary=os_summary)`.
   - `platform_family` is normalized to `ALLOWED_PLATFORM_FAMILIES = {"windows", "linux", "macos", "embedded", "unknown"}`.
2. **`Service` Records:**
   - Active system services listening on network ports (e.g. `MSSQLSERVER` on port 1433) map to:
     `Service(record_id=svc_id, assessment_id=asm_id, asset_id=svc_asset_id, host_id=host_record.record_id, service_name=svc_name, protocol="tcp", port_number=port, product=display_name, version=version)`.
3. **`Observation` Records:**
   - Fine-grained, atomic observations capture deep host facts:
     - `system_identity`: OS vendor, build number, release ID, architecture.
     - `network_interface`: Adapter name, MAC address, IPv4/IPv6 addresses, link status.
     - `installed_software`: Product name, version, publisher, install location.
     - `system_service`: Service name, display name, status (`running`, `stopped`), startup type (`auto`, `manual`).
     - `hardware_metrics`: CPU cores, total physical memory, system uptime.
   - `authentication_mode`: Set to `AuthenticationMode.AUTHENTICATED` if elevated, otherwise `AuthenticationMode.UNAUTHENTICATED`.
   - `confidence`: `ConfidenceLevel.HIGH` (queried directly from local OS APIs).
   - `provenance_source`: `"windows_system_collector.v1.0"` or `"simulated_system_fixture"`.
4. **`Evidence` Records:**
   - Raw inventory capture (JSON document) is cryptographically hashed with SHA-256:
     `Evidence(evidence_id=evi_id, assessment_id=asm_id, source_type="system_inventory_json", digest=sha256, content_ref=f"sha256:{sha256}")`.
   - All `Observation` records reference the backing `Evidence.evidence_id`.
5. **No Findings or AttackTransitions (`[SPECIFICATION REQUIREMENT]`):**
   - M10 bundles strictly set `findings = ()` and `transitions = ()`.

### 7.3 Inter-Milestone Merging with M9 Discovery Bundles (`[PROPOSED DESIGN DECISION]`)
M10 can run either as a standalone assessment or in conjunction with M9:
- **Standalone Mode:** M10 creates a complete `LoadedAssessmentBundle` containing the local host, its local services, observations, and evidence.
- **Combined Assessment Mode:** M10 correlates with an existing M9 bundle using **natural keys**:
  - Primary correlation key: Local network adapter IP address matching M9's `Host.hostname` or address list.
  - Secondary correlation key: MAC address.
  - When a match is found, M10 enriches the existing Host's `os_summary` and attaches deep software/service observations to the existing `Asset.record_id`, avoiding duplicate host assets.

---

## 8. Proposed Module Structure and Public APIs

The M10 implementation will reside in a dedicated sub-package: `src/attack_path_analyzer/host_assessment/`:

```text
src/attack_path_analyzer/host_assessment/
├── __init__.py           # Public exports: HostAssessmentConfig, CollectionMode, run_host_assessment
├── models.py             # Intermediate dataclasses: SystemIdentity, NetworkInterfaceInfo, SoftwarePackage, etc.
├── adapters.py           # HostAssessmentAdapter protocol, SimulatedSystemAdapter, WindowsSystemAdapter
├── windows.py            # Low-level Windows inspection routines (winreg, platform, ctypes)
├── synthesizer.py        # M8 domain synthesizer & entity resolution
└── engine.py             # Orchestrator: run_host_assessment()
```

### 8.1 API Type Signatures

#### Module 1: `src/attack_path_analyzer/host_assessment/models.py`

```python
"""Intermediate data models for host/system assessment."""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Mapping, Any

class CollectionMode(str, Enum):
    """Execution privilege context for host collection."""
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"

@dataclass(frozen=True, slots=True)
class HostAssessmentConfig:
    """Operational parameters for host/system assessment."""
    collection_mode: CollectionMode = CollectionMode.UNAUTHENTICATED
    collect_software: bool = True
    collect_services: bool = True
    collect_network_interfaces: bool = True
    collect_hardware: bool = True
    max_software_items: int = 1000
    timeout_seconds: float = 10.0
    source: str = "host_assessment"

@dataclass(frozen=True, slots=True)
class SystemIdentity:
    """Core operating system and machine identity."""
    hostname: str
    platform_family: str  # "windows", "linux", "macos", "embedded", "unknown"
    os_name: str
    os_version: str
    os_build: str
    architecture: str
    os_summary: str

@dataclass(frozen=True, slots=True)
class NetworkInterfaceInfo:
    """Network adapter configuration."""
    name: str
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    mac_address: str | None = None
    is_up: bool = True

@dataclass(frozen=True, slots=True)
class SoftwarePackage:
    """Installed software application or package."""
    name: str
    version: str | None = None
    vendor: str | None = None
    install_date: str | None = None
    install_location: str | None = None

@dataclass(frozen=True, slots=True)
class SystemServiceInfo:
    """Registered operating system service or daemon."""
    service_name: str
    display_name: str | None = None
    status: str = "unknown"  # "running", "stopped", "paused", "unknown"
    start_type: str = "unknown"  # "auto", "manual", "disabled", "unknown"
    binary_path: str | None = None
    listening_ports: tuple[int, ...] = ()

@dataclass(frozen=True, slots=True)
class HardwareMetrics:
    """Hardware capacity and uptime statistics."""
    cpu_cores: int
    total_memory_bytes: int | None = None
    uptime_seconds: float | None = None

@dataclass(frozen=True, slots=True)
class RawSystemArtifact:
    """Raw system assessment payload with cryptographic provenance."""
    raw_payload: bytes
    identity: SystemIdentity
    interfaces: tuple[NetworkInterfaceInfo, ...] = ()
    software: tuple[SoftwarePackage, ...] = ()
    services: tuple[SystemServiceInfo, ...] = ()
    hardware: HardwareMetrics | None = None
    collection_mode: CollectionMode = CollectionMode.UNAUTHENTICATED
    collected_at: datetime = field(default_factory=datetime.utcnow)
    sha256: str = ""
```

#### Module 2: `src/attack_path_analyzer/host_assessment/adapters.py`

```python
"""Pluggable system assessment adapters for live collection and offline simulation."""

from __future__ import annotations
from typing import Protocol, runtime_checkable
from .models import HostAssessmentConfig, RawSystemArtifact

class HostAssessmentError(RuntimeError):
    """Base error for host assessment failures."""

class PlatformNotSupportedError(HostAssessmentError):
    """Raised when an adapter is invoked on an unsupported operating system."""

@runtime_checkable
class HostAssessmentAdapter(Protocol):
    """Common protocol for system assessment collectors."""
    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact: ...

class SimulatedSystemAdapter:
    """Loads pre-recorded system inventory fixtures offline without OS calls."""
    def __init__(self, fixture_source: object) -> None: ...
    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact: ...

class WindowsSystemAdapter:
    """Local Windows system inspection using standard library APIs."""
    def collect(self, config: HostAssessmentConfig | None = None) -> RawSystemArtifact: ...
```

#### Module 3: `src/attack_path_analyzer/host_assessment/synthesizer.py`

```python
"""Translates intermediate host inventory models into canonical M8 domain entities."""

from __future__ import annotations
from typing import Callable, Iterable
from ..security_models import Assessment
from ..security_serialization import LoadedAssessmentBundle
from .models import RawSystemArtifact

def synthesize_host_assessment_bundle(
    assessment: Assessment,
    artifact: RawSystemArtifact,
    *,
    id_factory: Callable[[str], str] | None = None,
    provenance_source: str = "host_assessment",
) -> LoadedAssessmentBundle:
    """Build and validate M8 Asset, Host, Service, Observation, and Evidence records."""
    ...
```

#### Module 4: `src/attack_path_analyzer/host_assessment/engine.py`

```python
"""Orchestrator for host/system assessment workflow."""

from __future__ import annotations
from ..security_models import Assessment
from ..pipeline import SecurityPipelineResult
from .models import HostAssessmentConfig
from .adapters import HostAssessmentAdapter
from .synthesizer import LoadedAssessmentBundle

@dataclass(frozen=True, slots=True)
class HostAssessmentRun:
    bundle: LoadedAssessmentBundle
    adapter: str
    pipeline_result: SecurityPipelineResult | None = None

def run_host_assessment(
    assessment: Assessment,
    *,
    adapter: HostAssessmentAdapter | None = None,
    fixture: object | None = None,
    config: HostAssessmentConfig | None = None,
) -> HostAssessmentRun:
    """Execute host assessment, validate domain records, and project into pipeline."""
    ...
```

---

## 9. Comprehensive Testing Strategy

### 9.1 Offline & Deterministic Testing Principles (`[SPECIFICATION REQUIREMENT]`)
- **Zero Real Hardware Dependencies:** Automated tests must **never** fail due to variations in the developer's installed software, processor model, or Windows build.
- **Fixture-Driven:** Primary test coverage runs against versioned static JSON fixtures representing realistic enterprise systems:
  - `tests/fixtures/host_windows_workstation.json`: Standard corporate Windows 11 workstation (authenticated capture with full software and services).
  - `tests/fixtures/host_windows_server.json`: Windows Server 2022 domain controller fixture.
  - `tests/fixtures/host_unprivileged.json`: Unprivileged user capture demonstrating permission boundaries.
  - `tests/fixtures/host_minimal.json`: Minimal valid system information.
- **Mocking Strategy:** Live Windows adapter routines (`winreg`, `ctypes`, `subprocess`) are tested using `unittest.mock.patch`, ensuring tests pass reliably across all platforms (Windows, Linux, macOS).

### 9.2 Test Suite Architecture

```text
tests/
├── test_host_assessment_models.py      # Unit tests: Models, validations, immutability
├── test_host_assessment_parser.py      # Unit tests: JSON fixture parsing, schema normalization
├── test_host_assessment_adapters.py    # Unit tests: Simulated & Windows adapter mocking
├── test_host_assessment_synthesizer.py # Unit tests: M8 record synthesis, deduplication, UUIDs
└── test_host_assessment_integration.py # Integration: Assessment -> Collector -> Synthesizer -> Pipeline
```

---

## 10. Sub-Milestone Breakdown (Master Implementation Plan)

M10 is partitioned into five sequential, test-driven sub-milestones designed to be executed as **one coordinated master implementation task**:

```mermaid
flowchart LR
    M101[M10.1: Models & Config\nmodels.py] --> M102[M10.2: Adapters & Fixtures\nadapters.py]
    M102 --> M103[M10.3: Windows Collector\nwindows.py]
    M103 --> M104[M10.4: Domain Synthesizer\nsynthesizer.py]
    M104 --> M105[M10.5: Pipeline Integration\nengine.py, __init__.py]
```

### Sub-Milestone M10.1: Host Assessment Data Models & Configuration
- **Objective:** Implement immutable intermediate models, enums, and configuration containers for system assessment.
- **Files to Create:** `src/attack_path_analyzer/host_assessment/models.py`, `tests/test_host_assessment_models.py`.
- **Files to Modify:** None.
- **Dependencies:** Standard library `dataclasses`, `datetime`, `enum`.
- **Public APIs:** `CollectionMode`, `HostAssessmentConfig`, `SystemIdentity`, `NetworkInterfaceInfo`, `SoftwarePackage`, `SystemServiceInfo`, `HardwareMetrics`, `RawSystemArtifact`.
- **Unit Tests:**
  - Immutability and slotted dataclass validation.
  - Range validation for ports and numeric metrics.
  - Normalization of strings (rejection of whitespace and empty strings).
  - SHA-256 digest validation on `RawSystemArtifact`.
- **Acceptance Criteria:** 100% tests pass on `tests/test_host_assessment_models.py`.

### Sub-Milestone M10.2: System Assessment Adapters & Offline Simulation Engine
- **Objective:** Implement adapter protocol, exception hierarchy, and `SimulatedSystemAdapter` with offline fixtures.
- **Files to Create:**
  - `src/attack_path_analyzer/host_assessment/adapters.py`
  - `tests/test_host_assessment_adapters.py`
  - `tests/fixtures/host_windows_workstation.json`
  - `tests/fixtures/host_windows_server.json`
  - `tests/fixtures/host_unprivileged.json`
  - `tests/fixtures/host_minimal.json`
- **Files to Modify:** None.
- **Dependencies:** M10.1, standard library `json`, `pathlib`.
- **Public APIs:** `HostAssessmentAdapter`, `SimulatedSystemAdapter`, `HostAssessmentError`, `PlatformNotSupportedError`.
- **Unit & Security Tests:**
  - Parsing multi-category system JSON fixtures.
  - Handling missing optional sections (e.g. absent hardware or services).
  - Error handling on malformed JSON or corrupted fixtures.
  - Offline isolation (verifying zero socket creation and zero subprocess invocation).
- **Acceptance Criteria:** 100% tests pass on `tests/test_host_assessment_adapters.py`.

### Sub-Milestone M10.3: Native Windows Assessment Collector
- **Objective:** Implement standard-library Windows inspection collector with strict privilege and privacy boundaries.
- **Files to Create:** `src/attack_path_analyzer/host_assessment/windows.py`, `tests/test_windows_assessment.py`.
- **Files to Modify:** `src/attack_path_analyzer/host_assessment/adapters.py` (wire `WindowsSystemAdapter`).
- **Dependencies:** M10.1, M10.2, standard library `platform`, `sys`, `winreg` (on Windows), `ctypes`, `os`.
- **Public APIs:** `WindowsSystemAdapter`, `is_process_elevated()`, `collect_windows_identity()`, `collect_windows_software()`, `collect_windows_services()`.
- **Unit & Security Tests:**
  - Mocked Windows Registry inspection (`HKLM` and `HKCU` Uninstall keys).
  - Graceful handling of `PermissionError` when reading protected keys.
  - Detection of elevation state via mocked `IsUserAnAdmin()`.
  - Strict omission of environment variables and process command-line arguments.
  - Platform check: raises `PlatformNotSupportedError` on non-Windows platforms unless mocked.
- **Acceptance Criteria:** 100% tests pass on `tests/test_windows_assessment.py`.

### Sub-Milestone M10.4: Domain Record Synthesizer & Identity Resolution
- **Objective:** Transform intermediate system models into canonical, validated M8 domain entities.
- **Files to Create:** `src/attack_path_analyzer/host_assessment/synthesizer.py`, `tests/test_host_assessment_synthesizer.py`.
- **Files to Modify:** None.
- **Dependencies:** M10.1–M10.3, `security_models.py`, `security_serialization.py`.
- **Public APIs:** `synthesize_host_assessment_bundle()`.
- **Unit & Integration Tests:**
  - Creation of `Asset(asset_type="host")`, `Host`, `Service`, `Observation`, and `Evidence` entities.
  - Referential integrity: all records share `assessment_id`; `service.host_id` points to `host.record_id`.
  - Fine-grained observation emission with valid `evidence_ids` linking.
  - Strict compliance with `_require_uuid4()` and deterministic seeding for tests.
  - Bundle passes `validate_security_records()` with zero errors.
  - Serialization round-trip verification using `serialize_assessment_bundle()`.
- **Acceptance Criteria:** 100% tests pass on `tests/test_host_assessment_synthesizer.py`.

### Sub-Milestone M10.5: Pipeline Integration, Reporting & Orchestration
- **Objective:** Implement top-level orchestrator, package exports, and end-to-end pipeline execution.
- **Files to Create:** `src/attack_path_analyzer/host_assessment/engine.py`, `tests/test_host_assessment_integration.py`.
- **Files to Modify:** `src/attack_path_analyzer/host_assessment/__init__.py`, `src/attack_path_analyzer/__init__.py`.
- **Dependencies:** M10.1–M10.4, `pipeline.py`, `graph_projection.py`, `reporting.py`.
- **Public APIs:** `run_host_assessment()`, `HostAssessmentRun`.
- **Unit, Integration & Regression Tests:**
  - End-to-end execution of `run_host_assessment()` with `SimulatedSystemAdapter`.
  - Execution through `run_security_assessment_bundle_pipeline()`.
  - Verification that `GraphProjection` produces 1 host vertex, active service vertices, and 0 edges.
  - Full regression execution: all 642 existing M1–M9 tests continue to pass with zero regressions.
- **Acceptance Criteria:** 100% tests pass across the entire repository.

---

## 11. Architectural Decision Records (ADRs)

| ADR ID | Title | Status | Classification | Core Decision |
|---|---|---|---|---|
| **ADR-M10-1** | Windows-First Live Target | Approved | `[PROPOSED DESIGN DECISION]` | Implement Windows x64 as the initial live platform collector using standard-library APIs (`winreg`, `platform`, `ctypes`). Linux and macOS supported via simulation. |
| **ADR-M10-2** | Standard-Library Core over `psutil` | Approved | `[PROPOSED DESIGN DECISION]` | Rely on Python standard library for core collectors to maintain zero external dependencies and ensure portability. `psutil` supported as an optional accelerator if present. |
| **ADR-M10-3** | Epistemological Finding Deferral | Approved | `[SPECIFICATION REQUIREMENT]` | M10 strictly produces Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records. Vulnerability `Finding` derivation is deferred to M11. |
| **ADR-M10-4** | Strict Privacy Guardrails | Approved | `[SPECIFICATION REQUIREMENT]` | Strictly forbid collecting environment variables, user process arguments, private keys, or personal files. |
| **ADR-M10-5** | Dual-Mode Authentication Context | Approved | `[SPECIFICATION REQUIREMENT]` | Support unauthenticated (standard user) and authenticated (administrator) modes, recording elevation state in observation metadata without storing passwords or tokens. |
| **ADR-M10-6** | Deduplication & Natural Key Alignment | Approved | `[PROPOSED DESIGN DECISION]` | Align host identity using IP address and MAC address natural keys to enable seamless enrichment of existing M9 network assets. |

---

## 12. Risks and Limitations

| Risk ID | Description | Severity | Likelihood | Mitigation Strategy | Status |
|---|---|---|---|---|---|
| **R-M10-1** | Registry access denied for standard user | Medium | High | Handle `PermissionError` cleanly; omit protected keys and record unprivileged collection context. | Mitigated |
| **R-M10-2** | Subprocess hang on WMI / CIM queries | High | Medium | Rely primarily on direct `winreg` reading; if PowerShell is used, enforce strict timeouts. | Mitigated |
| **R-M10-3** | Accidental credential leakage in process table | Critical | Low | Prohibit process command-line arguments and environment variable capture; record only PID and binary name. | Mitigated |
| **R-M10-4** | Non-Windows developer / CI environment | High | High | `SimulatedSystemAdapter` ensures 100% of tests execute offline on any OS without native Windows APIs. | Mitigated |
| **R-M10-5** | Oversized software inventory payload | Low | Medium | Enforce `max_software_items` limit in `HostAssessmentConfig`. | Mitigated |

---

## 13. Complete Acceptance Checklist

- [ ] **AC-M10.1 (Data Models):** Intermediate models strictly validate attributes, enforce immutability, and calculate SHA-256 digests.
- [ ] **AC-M10.2 (Simulation Engine):** `SimulatedSystemAdapter` reliably replays multi-category Windows workstation and server fixtures offline with zero network or OS dependencies.
- [ ] **AC-M10.3 (Windows Collector):** `WindowsSystemAdapter` inspects OS identity, network interfaces, Windows services, and installed software via standard library `winreg` and `platform`.
- [ ] **AC-M10.4 (Permission Handling):** Collector detects elevated vs unprivileged token states and handles `PermissionError` without crashing.
- [ ] **AC-M10.5 (Privacy Guardrails):** Zero environment variables, user document paths, private keys, or process arguments are collected or logged.
- [ ] **AC-M10.6 (Epistemological Separation):** M10 emits Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records. Zero `Finding` or `AttackTransition` records are emitted.
- [ ] **AC-M10.7 (Referential Integrity):** All synthesized bundles pass `validate_security_records()` with zero errors or warnings.
- [ ] **AC-M10.8 (Serialization Round-Trip):** Host assessment bundles serialize deterministically to canonical JSON and deserialize cleanly.
- [ ] **AC-M10.9 (Pipeline Compatibility):** Host assessment bundles project into `GraphProjection` with matching host/service vertices and 0 edges.
- [ ] **AC-M10.10 (Full Regression):** All 642 existing unit and integration tests continue to pass with 100% success.
- [ ] **AC-M10.11 (Code Quality):** Code passes `compileall`, `git diff --check`, enforces strict type annotations, and contains complete docstrings.

---

## 14. Handoff to Subsequent Milestones

1. **Milestone 11 (Vulnerability Identification):**
   - Consumes the `SoftwarePackage` and `Service` observations collected by M10.
   - Correlates software product and version strings against the NIST NVD API (with local SQLite caching) to derive the first Level 3 `Finding` entities.
2. **Milestone 12 (Attack-Path Integration):**
   - Combines M9 network reachability, M10 local privileges and listening daemons, and M11 vulnerability findings to synthesize Level 4 `AttackTransition` records.
   - Populates directed edges in `MultiDirectedGraph`, activating reachability, shortest paths, cut-vertex analysis, and defensive mitigation simulation.

---
*End of Milestone 10 Architecture Analysis and Implementation Plan.*
