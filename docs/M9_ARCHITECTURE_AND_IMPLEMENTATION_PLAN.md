# Milestone 9: Network Discovery Adapters
## Architectural Analysis, Formal Engineering Specification, and Implementation Roadmap (Corrected)

**Author:** Senior Python Software Architect, Cybersecurity Engineer & Independent Architecture Reviewer  
**Document Version:** 2.0.0 (Post-Review Corrected Edition)  
**Date:** November 2026  
**Status:** Approved Architectural Blueprint & Implementation Specification  
**Target Repository:** `Cybersecurity Attack-Path and Network Weakness Analyzer (V2)`  
**Baseline Milestone:** Milestone 8 (Unified Security Data Model & Pipeline Integration — Verified 619/619 Tests Passing)  
**Target Milestones:** Milestone 9 (Network Discovery Adapters) $\rightarrow$ Milestone 10 (Host Assessment) $\rightarrow$ Milestone 11 (Vulnerability Identification)

---

## 1. Executive Summary

Milestone 9 (M9) is the operational ingestion bridge of the **Cybersecurity Attack-Path and Network Weakness Analyzer (V2)**. It transitions the platform from static, in-memory domain modeling (M8) to active and simulated network discovery. M9 collects factual host, port, and service information from target environments and projects them into canonical M8 security domain entities without violating established epistemological boundaries, referential integrity rules, or graph projection contracts.

Following an exhaustive independent architectural review of the preliminary M9 plan against the master architecture specification (`docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`) and the verified M8 codebase (619 passing tests on Python 3.14.3), this document establishes the **corrected, implementation-ready specification for Milestone 9**.

### Key Corrections in Version 2.0.0:
1. **Sub-Milestone Dependency Inversion Resolved:** In the previous plan, adapters (M9.2) were scheduled before the XML parser (M9.3), creating a cyclic dependency for `SimulatedDiscoveryAdapter` and `NmapDiscoveryAdapter`. Version 2.0.0 strictly sequences the Parser and Intermediate Models (M9.2) *before* the Discovery Adapters (M9.3).
2. **Deterministic UUID Strategy Clarified:** Formally documents the trade-offs between standard random UUIDv4, UUIDv5, and hash-derived deterministic UUIDv4. Mandates genuine `uuid.uuid4()` for production runtime while providing an explicit, documented deterministic generator hook for reproducible offline test fixtures.
3. **Rigorous Epistemic Host and Port State Definitions:** Eliminates unsupported claims that a failed probe implies a host is offline. Formally specifies five distinct host reachability states (`responsive`, `unresponsive`, `filtered`, `unreachable`, `unknown`) and five transport port states (`open`, `closed`, `filtered`, `open|filtered`, `unfiltered`).
4. **Strict UDP Inconclusiveness Model:** Formally documents why standard socket-based UDP scanning is inconclusive without raw socket / ICMP privileges. Confines generic UDP port scanning to Nmap and simulated fixtures, restricting socket-based probes to application-level query/response protocols.
5. **Nmap Subprocess Confinement:** Establishes rigorous security parameters: executable path discovery via `shutil.which`, strict list-based arguments (`shell=False`), hard timeout with cross-platform process-tree termination, XML output size caps, temporary file sandboxing, and strict prohibition of aggressive/exploit flags.
6. **Passive Discovery Formally Deferred:** Clarifies that passive packet capture requires Scapy/Npcap (which §6.3 of the master spec explicitly deferred). Designates passive packet capture as out of scope for M9 core, categorizing it as an explicit deferred capability.
7. **Asset Identity & Deduplication Model:** Distinguishes natural keys (`IP`, `MAC`, `port`, `hostname`) from assessment-scoped surrogate keys (`UUIDv4`). Solves intra-assessment deduplication across multiple adapters while preserving hermetic inter-assessment isolation.

---

## 2. Requirement Classification Framework

To eliminate ambiguity between what is already mandated and what is newly proposed, all requirements and decisions in this document are explicitly classified under one of four normative labels:

- **`[SPECIFICATION REQUIREMENT]`**: Explicitly mandated by the master architecture specification (`docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`).
- **`[EXISTING M8 CONSTRAINT]`**: Enforced by existing, frozen code in `security_models.py`, `security_serialization.py`, `pipeline.py`, or `graph_projection.py`.
- **`[PROPOSED DESIGN DECISION]`**: Recommended architectural design introduced in M9 to fulfill the specification cleanly and safely.
- **`[UNRESOLVED DECISION]`**: An area where the specification is incomplete, ambiguous, or deferred to future milestones.

---

## 3. Verified M9 Requirements from Architecture Specification

The following requirements are extracted directly from `docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`:

1. **Active Probing and Port Scanning (`[SPECIFICATION REQUIREMENT]`, §6.2(2), §11.2):**  
   Discovers responsive hosts, open ports, and running services via controlled active probing (Nmap) and emits normalized network observations.
2. **Authorized Scope Boundary (`[SPECIFICATION REQUIREMENT]`, §6.2(1), §13.1(5), §15(5)):**  
   Active collection modules (M9, M10) must validate targets against an immutable `CollectionScope` before any network action and reject out-of-scope targets.
3. **Decoupling Collection from Graph Edges (`[SPECIFICATION REQUIREMENT]`, §11.1(2), §12.2):**  
   Network discovery (M9) must produce normalized `Observation` records and backing `Evidence` artifacts, **not raw graph edges**. M9 can be developed in parallel with M10 and must precede M11.
4. **Epistemological Guardrail (`[SPECIFICATION REQUIREMENT]`, §7.1, §7.4):**  
   Strict separation between Level 1 (Observed Data: `Observation`, `Evidence`), Level 2 (Correlated Data: `Asset`, `Host`, `Service`), Level 3 (Finding), and Level 4 (Transition). High confidence in an observation does not make a finding verified. M9 does not emit `Finding` or `AttackTransition` records.
5. **No Raw Credential Storage (`[SPECIFICATION REQUIREMENT]`, §7.2(13), §13.1(4), §15(5)):**  
   The platform strictly forbids storing cleartext passwords, hashes, private keys, or raw secrets. Discovery operations are unauthenticated (`AuthenticationMode.UNAUTHENTICATED`).
6. **Subprocess Confinement and Safety (`[SPECIFICATION REQUIREMENT]`, §6.3, §13.2 R-2):**  
   Nmap wrapper must enforce strict timeouts, handle missing binaries, capture stdout/stderr incrementally, and prevent process hangs.
7. **Scapy Deferral (`[SPECIFICATION REQUIREMENT]`, §6.3 Table 3.3):**  
   Scapy is deferred due to Npcap/driver footprint. Initial discovery must use Nmap and OS sockets.
8. **Reproducibility and Offline Operation (`[SPECIFICATION REQUIREMENT]`, §7.5(2), §14.1, §14.2):**  
   The analyzer strictly maintains offline operation (NFR-2). Assessment workflows must be demonstrable and testable against offline, simulated network fixtures.

---

## 4. Verified M8 Interfaces and Contracts

Any component built in M9 must seamlessly integrate with the frozen M8 interfaces:

### 4.1 Security Models (`security_models.py`) (`[EXISTING M8 CONSTRAINT]`)
- **`Assessment`**: Top-level campaign entity. Requires valid UUIDv4 `record_id`, non-empty `authorization_scope: tuple[str, ...]`, `operator: str`, and UTC `created_at`.
- **`Asset`**: Abstract addressable entity. Requires valid UUIDv4 `record_id`, `assessment_id`, and `asset_type` in `{"host", "service", "subnetwork"}`.
- **`Host`**: Compute system. Requires valid UUIDv4 `record_id`, `assessment_id`, and `asset_id` (1-to-1 linkage with an `Asset` where `asset_type == "host"`). Validated `platform_family` in `{"windows", "linux", "macos", "embedded", "unknown"}`.
- **`Service`**: Network daemon. Requires valid UUIDv4 `record_id`, `assessment_id`, `asset_id` (1-to-1 linkage with `Asset` where `asset_type == "service"`), and `host_id` (FK to `Host.record_id`). Protocol must be `"tcp"` or `"udp"`. Port must be integer `1 <= port <= 65535`.
- **`Observation`**: Factual collection statement. Requires UUIDv4 `observation_id`, `assessment_id`, `asset_id`. Payload `observed_value` is frozen into `FrozenDict` or immutable tuples. Validated `authentication_mode` (`AuthenticationMode.UNAUTHENTICATED`) and `confidence` (`ConfidenceLevel`). `evidence_ids` references backing `Evidence`.
- **`Evidence`**: Immutable artifact pointer. Requires UUIDv4 `evidence_id`, `assessment_id`, `source_type: str`, UTC `collected_at`, 64-character lowercase hexadecimal SHA-256 `digest`, and non-empty `content_ref`.
- **`validate_security_records()`**: Enforces global uniqueness of UUIDs across all entity types, matching `assessment_id`, 1-to-1 Host/Service asset claims, and foreign-key integrity. Explicitly permits bundles with `findings=()` and `transitions=()`.

### 4.2 Serialization & Pipeline Contracts (`[EXISTING M8 CONSTRAINT]`)
- **`LoadedAssessmentBundle`**: Slotted dataclass wrapping validated entities and schema version strings (`serialization_schema_version="1.0"`, `domain_schema_version="1.0"`, `input_schema_version="1.0"`, `report_schema_version="1.0"`).
- **`serialize_assessment_bundle()`**: Deterministic JSON serialization sorting dictionary keys alphabetically and formatting UTC datetimes as `%Y-%m-%dT%H:%M:%S.%fZ`.
- **`GraphProjection.project()`**: Projects an assessment bundle with `findings=()` and `transitions=()` into a `DirectedGraph` containing vertices for each discovered host/service, with `edge_count == 0`.
- **`run_security_assessment_bundle_pipeline()`**: Ingests `LoadedAssessmentBundle`, executes projection, computes baseline reachability, and emits an `AnalysisReport` populated with `security_metadata`.

---

## 5. Corrected M9 Architecture and Subsystems

### 5.1 Architecture Overview

```mermaid
flowchart TD
    subgraph Assessment Input
        Asm[Assessment Context\nrecord_id, authorization_scope]
        Targets[Discovery Targets\nIPs, Subnets, Hostnames]
        Config[DiscoveryConfig\nPorts, Timing, Adapter Mode]
    end

    subgraph Scope Boundary Layer
        Scope[CollectionScope\nipaddress Networks & Exclusions]
        ScopeCheck{Target Authorized\n& Not Excluded?}
        ScopeError[Raise OutOfScopeTargetError]
    end

    subgraph Parsing & Intermediate Layer (M9.2)
        Fixtures[(Fixture Files\nXML / JSON)]
        Parser[parse_nmap_xml\nElementTree Parser]
        InterModels[Intermediate Models\nDiscoveredHost, DiscoveredPort, RawScanArtifact]
    end

    subgraph Discovery Adapter Layer (M9.3)
        AdapterProto[<<Protocol>>\nDiscoveryAdapter]
        SimAdapter[SimulatedDiscoveryAdapter\nOffline Playback]
        SockAdapter[SocketDiscoveryAdapter\nPure Python TCP Connect]
        NmapAdapter[NmapDiscoveryAdapter\nSubprocess nmap -oX]
    end

    subgraph Domain Synthesizer Layer (M9.4)
        Deduplicator[Entity Resolution & Deduplication Engine]
        DigestEngine[SHA-256 Digest Calculator]
        UUIDGen[UUIDv4 Generator Hook]
        RecordsBuilder[M8 Entity Synthesizer\nAsset, Host, Service, Obs, Evidence]
    end

    subgraph Pipeline Verification Layer (M9.5)
        Validator[validate_security_records]
        Bundle[LoadedAssessmentBundle]
        Proj[GraphProjection.project]
        Report[AnalysisReport]
    end

    Asm --> Scope
    Targets --> Scope
    Scope --> ScopeCheck
    ScopeCheck -- No --> ScopeError
    ScopeCheck -- Yes --> AdapterProto

    Config --> AdapterProto
    AdapterProto --> SimAdapter
    AdapterProto --> SockAdapter
    AdapterProto --> NmapAdapter

    Fixtures --> SimAdapter
    NmapAdapter --> Parser
    SimAdapter --> Parser
    Parser --> InterModels
    SockAdapter --> InterModels

    InterModels --> Deduplicator
    Deduplicator --> RecordsBuilder
    DigestEngine --> RecordsBuilder
    UUIDGen --> RecordsBuilder

    RecordsBuilder --> Bundle
    Bundle --> Validator
    Bundle --> Proj
    Proj --> Report
```

---

## 6. Scope and Authorization Model

### 6.1 Architectural Mandate (`[SPECIFICATION REQUIREMENT]`)
Active discovery must never interact with unauthorized systems. Scope verification occurs *before* any network socket allocation or subprocess invocation.

### 6.2 Implementation Design (`[PROPOSED DESIGN DECISION]`)
Implemented in `src/attack_path_analyzer/discovery/scope.py`:
- **`CollectionScope`**: An immutable, frozen dataclass holding tuples of parsed `ipaddress.IPv4Network` and `ipaddress.IPv6Network` objects.
  ```python
  @dataclass(frozen=True, slots=True)
  class CollectionScope:
      included_networks: tuple[IPv4Network | IPv6Network, ...]
      excluded_networks: tuple[IPv4Network | IPv6Network, ...] = ()
  ```
- **Parsing Invariants:**
  - Bare IP strings (e.g. `"192.168.1.10"`) are automatically normalized to single-host networks (e.g. `"192.168.1.10/32"` or `"::1/128"`).
  - Explicit CIDR blocks (e.g. `"10.0.0.0/24"`) are parsed strictly using `ipaddress.ip_network(strict=False)`.
  - Empty inclusion lists raise `ValueError("authorization_scope must not be empty")`.
  - Exclusions always override inclusions: if an IP belongs to `included_networks` but also matches `excluded_networks`, it is unauthorized.
- **DNS Resolution Safety:**
  - If a target is provided as a hostname (e.g. `"web.corp.local"`), the scope resolver resolves it to IP addresses and verifies that **all** resolved IP addresses fall strictly within `included_networks` and outside `excluded_networks`.
  - If any resolved IP is out-of-scope, target validation raises `OutOfScopeTargetError`.
- **Prohibited Targets (`[PROPOSED DESIGN DECISION]`):**
  - Scope automatically rejects multicast addresses (`224.0.0.0/4`, `ff00::/8`), link-local broadcast (`255.255.255.255`), and wildcard listen addresses (`0.0.0.0/0`) unless an explicit non-production testing flag is provided.

---

## 7. Host Discovery Behavior and Epistemic Accuracy

### 7.1 Epistemological State Model (`[PROPOSED DESIGN DECISION]`)
A fundamental flaw in naive scanners is concluding that a target is "down" simply because a probe timed out. The discovery engine enforces a five-state classification:

| Host State | Semantic Meaning | Empirical Evidence Required | Level 2 Asset Created? | Observation Generated? |
|---|---|---|---|---|
| **`responsive`** | Host is confirmed active and communicating. | Received ICMP Echo Reply, ARP Reply, TCP SYN/ACK (open port), or TCP RST (closed port). | **YES** (`Asset` + `Host`) | `host_reachability` (`status="responsive"`, `confidence=HIGH`) |
| **`unresponsive`** | Target did not reply before timeout. Host status is inconclusive. | Probe transmitted; zero reply packets received before timeout. | **NO** | `host_probe_result` (`status="unresponsive"`, `confidence=LOW`) |
| **`filtered`** | Traffic to target is actively dropped or blocked. | Received ICMP Type 3 Code 9, 10, or 13 (Admin Prohibited), or firewall drop behavior. | **NO** | `host_probe_result` (`status="filtered"`, `confidence=MEDIUM`) |
| **`unreachable`** | Network route or ARP resolution failed. | Received ICMP Type 3 Code 0 (Net Unreachable) or Code 1 (Host Unreachable); ARP failed on L2. | **NO** | `host_probe_result` (`status="unreachable"`, `confidence=HIGH`) |
| **`unknown`** | Target in scope but was not probed. | Collector skipped target due to rate limit, abort, or unprivileged constraint. | **NO** | None |

### 7.2 Evidence Threshold for Responsive Hosts (`[PROPOSED DESIGN DECISION]`)
A Level 2 `Host` asset is created **if and only if** the state is `responsive`. The receipt of a TCP `RST` packet is conclusive evidence that the target host's IP stack is online and operating, even though no service is listening on the probed port.

---

## 8. TCP and UDP Service Discovery Behavior

### 8.1 TCP Port States (`[PROPOSED DESIGN DECISION]`)
The discovery engine normalizes TCP port states according to RFC 9293:
- **`open`:** TCP 3-way handshake completed (`SYN` $\rightarrow$ `SYN/ACK` $\rightarrow$ `ACK`). Target process is listening.  
  *Action:* Creates `Service` record and `Asset(asset_type="service")`. Emits `port_state` observation.
- **`closed`:** TCP connection refused (`SYN` $\rightarrow$ `RST`). Target IP stack active, no process listening.  
  *Action:* Emits `port_state` observation (`state="closed"`). Proves host is `responsive`.
- **`filtered`:** Connection timed out or ICMP administratively prohibited returned. Packet dropped.  
  *Action:* Emits `port_state` observation (`state="filtered"`).
- **`unfiltered`:** (Nmap ACK scan only) Port responds with `RST` to an unexpected `ACK`. State is listening-unknown, but port is accessible.

### 8.2 UDP Port Inconclusiveness Model (`[PROPOSED DESIGN DECISION]`)
Due to the connectionless nature of UDP (RFC 768):
- If an application-specific response is received (e.g. DNS response on 53, NTP on 123): State is conclusively **`open`**.
- If ICMP Port Unreachable (Type 3, Code 3) is received: State is conclusively **`closed`**.
- If no response is received: State is **`open|filtered`**. (The service may be running but ignores empty probes, OR a firewall dropped the packet).

### 8.3 Limitations of `SocketDiscoveryAdapter` (`[PROPOSED DESIGN DECISION]`)
- In standard unprivileged Python, `socket.socket(socket.AF_INET, socket.SOCK_DGRAM)` cannot capture ICMP Port Unreachable packets (which require raw sockets / root / admin).
- Therefore, **`SocketDiscoveryAdapter` is strictly limited to TCP connect scanning.**
- Calling generic UDP port sweeps on `SocketDiscoveryAdapter` raises `UnsupportedDiscoveryProtocolError`. Generic UDP port scanning requires `NmapDiscoveryAdapter` (with appropriate privileges) or `SimulatedDiscoveryAdapter`.

---

## 9. Nmap Subprocess Security Design

### 9.1 Subprocess Confinement Invariants (`[SPECIFICATION REQUIREMENT]`, §6.3, §13.2)
When active scanning via Nmap is selected, `NmapDiscoveryAdapter` wraps `nmap` under strict security controls:

1. **Binary Resolution:** Resolved securely via `shutil.which("nmap")` (or `shutil.which("nmap.exe")` on Windows). Never executes unverified relative binary paths.
2. **List-Based Argument Construction:**
   ```python
   # STRICTLY FORBIDDEN: shell=True, string formatting commands
   # MANDATORY: List-based arguments
   cmd: list[str] = [nmap_binary, "-n", "-sT", "-p", sanitized_ports, "-oX", temp_xml_path] + target_ips
   ```
3. **Strict Whitelist of Flags:**
   - Allowed scan modes: `-sT` (TCP connect), `-sS` (SYN scan if privileged), `-sU` (UDP if privileged), `-sn` (ping sweep).
   - Allowed options: `-p` (ports), `-T1` to `-T3` (timing), `-sV --version-light` (service detection), `--max-retries`, `--host-timeout`, `-oX`.
   - **Prohibited Flags (`[PROPOSED DESIGN DECISION]`):** `--script` (no NSE scripts), `--script-args`, `-A` (aggressive), `-O` (raw OS guessing requires root), `--interactive`, `--stylesheet`, `-iL` (input from file), `--scanflags`.
4. **Execution Timeout and Process Tree Termination:**
   - Enforces `subprocess.run(cmd, timeout=config.timeout_seconds)`.
   - On timeout, terminates the entire process tree (`taskkill /F /T /PID <pid>` on Windows; `os.killpg` on POSIX) to prevent runaway scanning daemons. Raises `DiscoveryTimeoutError`.
5. **Output Sandboxing and Cleanup:**
   - Nmap writes output directly to a temporary file via `tempfile.NamedTemporaryFile(suffix=".xml", delete=False)`.
   - Content is read, verified against a 50 MB maximum size cap, cryptographically hashed (SHA-256), and the temporary file is deleted in a `finally:` block.
   - If Nmap exits with a non-zero code, stdout/stderr is captured, inspected for permission/configuration errors, and raised as `NmapExecutionError`.

---

## 10. Passive Discovery Decision

### 10.1 Review Assessment (`[UNRESOLVED DECISION]`)
The master specification mentions "passive listening" in Section 6.2(2), but Section 6.3 explicitly **deferred Scapy** and packet capture libraries due to platform instability and the requirement for native Npcap drivers on Windows.

### 10.2 Architectural Decision
1. **Passive packet capture is formally OUT OF SCOPE for Milestone 9 core.**
2. Milestone 9 active collection is strictly limited to controlled active probing (`NmapDiscoveryAdapter`, `SocketDiscoveryAdapter`) and offline fixture playback (`SimulatedDiscoveryAdapter`).
3. Reading local operating system ARP/neighbor caches (`arp -a` / `ip neighbor`) is designated as a deferred extension for Milestone 10 (Individual System Assessment), where local host inspection tools (`psutil`, OS APIs) reside.

---

## 11. Asset Identity and Duplicate Detection Strategy

### 11.1 The UUID Strategy Dilemma (`[PROPOSED DESIGN DECISION]`)
M8 models enforce `_require_uuid4()`, requiring valid RFC 4122 variant 1, version 4 UUIDs (`parsed.version == 4`).
- Standard random `uuid.uuid4()` guarantees compliance and zero collisions, but produces different IDs on repeated runs, complicating deterministic automated testing.
- Standard `uuid.uuid5()` produces version 5 UUIDs, which fail M8's `_require_uuid4()` validation.
- Constructing pseudo-UUIDv4 from a SHA-256 hash by masking version bits (`0b0100`) achieves determinism and passes M8 validation, but represents a non-standard use of the UUIDv4 specification.

### 11.2 The Adopted Solution: Dual-Mode ID Strategy (`[PROPOSED DESIGN DECISION]`)
1. **Production Mode (Default):** The synthesizer generates genuine, random RFC 4122 UUIDv4 strings using `uuid.uuid4()`.
2. **Simulation & Test Mode (Injectable):** The synthesizer accepts an optional `id_factory: Callable[[str], str]` parameter. When running offline simulation or unit tests, an explicit deterministic generator (`generate_deterministic_uuid4(seed)`) is injected, guaranteeing 100% byte-for-byte serialization reproducibility.
3. **M8 Invariant Preservation:** No changes are made to `security_models.py` or `_require_uuid4()`.

### 11.3 Intra-Assessment Deduplication (`[PROPOSED DESIGN DECISION]`)
If multiple discovery probes or adapters detect the same host or service within a single assessment campaign:
- **Host Identity Key:** Canonical lowercase IP address (e.g. `"192.168.1.10"`).
- **Service Identity Key:** `(host_identity_key, protocol.lower(), port_number)` (e.g. `("192.168.1.10", "tcp", 80)`).
- **Resolution Behavior:** The synthesizer maintains an internal identity map during bundle creation. If a host or service has already been instantiated in the current assessment, it **reuses the existing `Asset` and `Host`/`Service` record**, appending new observations to the existing asset ID rather than duplicating entities.

### 11.4 Inter-Assessment Isolation (`[EXISTING M8 CONSTRAINT]`)
Assessments are hermetic. Records from different assessments cannot share asset IDs because `validate_security_records()` requires all records to match the active `assessment.record_id`. Cross-assessment entity correlation is deferred to the persistence layer (M15) using natural keys.

---

## 12. Observation and Evidence Design

### 12.1 Atomic Observation Specifications (`[PROPOSED DESIGN DECISION]`)

#### 1. `host_reachability`
- **Subject:** Host `Asset`.
- **Payload (`observed_value`):**
  ```python
  {
      "ip_address": "192.168.1.10",
      "status": "responsive",  # "responsive", "unresponsive", "filtered", "unreachable"
      "probe_method": "tcp_syn_ack",  # "tcp_syn_ack", "tcp_rst", "icmp_echo", "arp"
      "latency_ms": 1.45
  }
  ```
- **Provenance:** e.g. `"nmap-7.94"`, `"socket-scanner-1.0"`, `"simulated-dmz"`.
- **Confidence:** `ConfidenceLevel.HIGH` if responsive; `ConfidenceLevel.LOW` if unresponsive.
- **Authentication Mode:** `AuthenticationMode.UNAUTHENTICATED`.

#### 2. `port_state`
- **Subject:** Service `Asset` (if open); Host `Asset` (if closed/filtered).
- **Payload (`observed_value`):**
  ```python
  {
      "port_number": 80,
      "protocol": "tcp",
      "state": "open",  # "open", "closed", "filtered", "open|filtered"
      "reason": "syn_ack"
  }
  ```
- **Confidence:** `ConfidenceLevel.HIGH` (for TCP open/closed); `ConfidenceLevel.MEDIUM` (for filtered).

#### 3. `service_banner`
- **Subject:** Service `Asset`.
- **Payload (`observed_value`):**
  ```python
  {
      "port_number": 22,
      "protocol": "tcp",
      "raw_banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
      "sanitized": True
  }
  ```
- **Confidence:** `ConfidenceLevel.HIGH` (raw bytes received).

#### 4. `os_fingerprint`
- **Subject:** Host `Asset`.
- **Payload (`observed_value`):**
  ```python
  {
      "platform_family": "linux",  # normalized to ALLOWED_PLATFORM_FAMILIES
      "os_match": "Linux 5.4",
      "accuracy_percent": 95,
      "cpe": "cpe:/o:linux:linux_kernel:5.4"
  }
  ```
- **Confidence:** `ConfidenceLevel.MEDIUM` (heuristic probe match).

### 12.2 Evidence Record Specification (`[EXISTING M8 CONSTRAINT]`)
- Every discovery execution that yields data emits at least one `Evidence` record:
  - `source_type`: `"nmap_xml"`, `"socket_probe_transcript"`, or `"simulated_fixture"`.
  - `digest`: Lowercase 64-character SHA-256 hash of the raw XML or probe log bytes.
  - `content_ref`: Relative URI or path to the artifact (e.g. `"artifacts/asm-01/nmap_scan_01.xml"`).
  - `retention_class`: `"standard"`.
  - `excerpt`: Truncated header/summary of the scan (up to 4096 characters).
- All `Observation` records reference the backing `Evidence.evidence_id`.

---

## 13. Revised Module Structure

The M9 implementation will reside entirely within a new sub-package: `src/attack_path_analyzer/discovery/`:

```text
src/attack_path_analyzer/discovery/
├── __init__.py           # Public exports: CollectionScope, DiscoveryConfig, run_network_discovery
├── scope.py              # CollectionScope, OutOfScopeTargetError, IP/CIDR validation
├── models.py             # DiscoveredHost, DiscoveredPort, RawScanArtifact, DiscoveryConfig
├── parser.py             # Nmap XML & raw probe parser (ElementTree based)
├── adapters.py           # DiscoveryAdapter protocol, Simulated, Socket, Nmap adapters
├── synthesizer.py        # M8 domain entity synthesizer, deduplicator, UUID generator
└── engine.py             # run_network_discovery orchestrator function
```

---

## 14. Revised Sub-Milestone Plan

The sub-milestone ordering is corrected to eliminate cyclic dependencies:

```mermaid
flowchart LR
    M91[M9.1: Scope & Authorization] --> M92[M9.2: Models & XML Parser]
    M92 --> M93[M9.3: Discovery Adapters]
    M93 --> M94[M9.4: Domain Synthesizer]
    M94 --> M95[M9.5: Pipeline Integration & Orchestration]
```

### Sub-Milestone M9.1: Scope and Authorization Engine
- **Objective:** Implement `CollectionScope`, CIDR parsing, boundary validation, and target verification.
- **Files to Create:** `src/attack_path_analyzer/discovery/scope.py`, `tests/test_discovery_scope.py`.
- **Files to Modify:** None.
- **Dependencies:** Standard library `ipaddress`.
- **Public APIs:** `CollectionScope`, `OutOfScopeTargetError`.
- **Unit & Security Tests:**
  - IPv4/IPv6 CIDR and single IP parsing (`192.168.1.0/24`, `10.0.0.1`, `::1/128`).
  - Exclusion list priority over inclusion list.
  - Rejection of out-of-scope targets (`OutOfScopeTargetError`).
  - Hostname resolution validation (all resolved IPs must be in scope).
  - Rejection of invalid CIDR syntax, empty scopes, and secret leakage.
- **Acceptance Criteria:** 100% tests pass on `tests/test_discovery_scope.py`.

### Sub-Milestone M9.2: Discovery Models, Test Fixtures & XML Parser
- **Objective:** Implement intermediate scanner data models and a robust Nmap XML ElementTree parser with realistic fixtures.
- **Files to Create:** 
  - `src/attack_path_analyzer/discovery/models.py`
  - `src/attack_path_analyzer/discovery/parser.py`
  - `tests/test_discovery_parser.py`
  - `tests/fixtures/nmap_sample_dmz.xml`
  - `tests/fixtures/nmap_empty.xml`
  - `tests/fixtures/nmap_filtered.xml`
- **Files to Modify:** None.
- **Dependencies:** M9.1, standard library `xml.etree.ElementTree`.
- **Public APIs:** `DiscoveryConfig`, `DiscoveredPort`, `DiscoveredHost`, `RawScanArtifact`, `parse_nmap_xml()`.
- **Unit & Security Tests:**
  - Parsing multi-host Nmap XML (responsive hosts, open/closed/filtered ports, banners, OS match).
  - Parsing empty scan results (no responsive hosts).
  - Handling missing attributes, non-standard elements, and malformed XML.
  - Immunity to XML entity expansion attacks (using safe parser configuration).
- **Acceptance Criteria:** 100% tests pass on `tests/test_discovery_parser.py`.

### Sub-Milestone M9.3: Discovery Adapters and Execution Engine
- **Objective:** Implement pluggable execution adapters conforming to `DiscoveryAdapter` protocol.
- **Files to Create:** `src/attack_path_analyzer/discovery/adapters.py`, `tests/test_discovery_adapters.py`.
- **Files to Modify:** None.
- **Dependencies:** M9.1, M9.2, standard library `socket`, `subprocess`, `shutil`.
- **Public APIs:** `DiscoveryAdapter` (protocol), `SimulatedDiscoveryAdapter`, `SocketDiscoveryAdapter`, `NmapDiscoveryAdapter`.
- **Unit, Integration & Security Tests:**
  - `SimulatedDiscoveryAdapter` loading XML fixtures offline.
  - `SocketDiscoveryAdapter` scanning a local Python loopback listener (`127.0.0.1:<ephemeral_port>`).
  - Timeout and connection-refused handling in `SocketDiscoveryAdapter`.
  - Rejection of UDP in `SocketDiscoveryAdapter` (`UnsupportedDiscoveryProtocolError`).
  - `NmapDiscoveryAdapter` argument list construction (verifying no `shell=True` and no disallowed flags).
  - `NmapDiscoveryAdapter` timeout handling and process termination.
  - Out-of-scope targets rejected before any adapter initiates network probes.
- **Acceptance Criteria:** 100% tests pass on `tests/test_discovery_adapters.py`.

### Sub-Milestone M9.4: Domain Record Synthesizer and Deduplication Engine
- **Objective:** Transform intermediate discovery models into canonical, validated M8 domain entities.
- **Files to Create:** `src/attack_path_analyzer/discovery/synthesizer.py`, `tests/test_discovery_synthesizer.py`.
- **Files to Modify:** None.
- **Dependencies:** M9.1–M9.3, `security_models.py`, `security_serialization.py`.
- **Public APIs:** `synthesize_discovery_bundle()`, `generate_deterministic_uuid4()`.
- **Unit & Integration Tests:**
  - Creation of `Asset`, `Host`, `Service`, `Observation`, and `Evidence` entities.
  - Verification that responsive hosts become `Host` assets while unresponsive hosts only produce `Observation` records.
  - Intra-assessment deduplication (multiple probes of same IP/port reuse existing Asset/Host/Service).
  - Verification of SHA-256 digest on raw artifacts.
  - Verification that synthesized bundles pass `validate_security_records()` with 0 errors.
  - Verification of canonical serialization and deserialization round-trip.
- **Acceptance Criteria:** 100% tests pass on `tests/test_discovery_synthesizer.py`.

### Sub-Milestone M9.5: Pipeline Integration, Reporting & Orchestration
- **Objective:** Implement top-level discovery orchestrator, package exports, and end-to-end pipeline execution.
- **Files to Create:** `src/attack_path_analyzer/discovery/engine.py`, `tests/test_discovery_pipeline_integration.py`.
- **Files to Modify:** `src/attack_path_analyzer/discovery/__init__.py`, `src/attack_path_analyzer/__init__.py`.
- **Dependencies:** M9.1–M9.4, `pipeline.py`, `graph_projection.py`, `reporting.py`.
- **Public APIs:** `run_network_discovery()`.
- **Unit, Integration & Regression Tests:**
  - End-to-end execution of `run_network_discovery()` with `SimulatedDiscoveryAdapter`.
  - Execution of discovery bundle through `run_security_assessment_bundle_pipeline()`.
  - Verification that `GraphProjection` produces vertices for discovered hosts/services and 0 edges.
  - Verification that `AnalysisReport` renders discovery metadata cleanly in text and JSON formats.
  - Full regression execution: all 619 existing M1–M8 tests pass with zero modifications.
- **Acceptance Criteria:** 100% tests pass across the entire repository.

---

## 15. Comprehensive Testing Strategy

### 15.1 Baseline Test Environment (`[VERIFIED]`)
- **Python Interpreter:** `D:\VIT SYLLABUS\SY\Sem 3\DM\cybersecurity-attack-path-analyzer-v2\.venv\Scripts\python.exe`
- **Python Version:** 3.14.3 (64-bit AMD64)
- **Test Runner:** Standard library `unittest` (`python -m unittest discover tests`).
- **Baseline Test Count:** **619 tests passing** in 0.100s with exit code 0.
- *Note:* `pytest` is not installed in the virtual environment. All M9 tests must be written using standard library `unittest` to ensure zero external dependency requirements.

### 15.2 Test Safety and Network Isolation Invariant (`[SPECIFICATION REQUIREMENT]`)
- **Automated tests MUST NEVER probe live external networks or public IP addresses.**
- All automated unit and integration tests must run against:
  1. Pre-recorded static XML fixtures (`tests/fixtures/nmap_*.xml`).
  2. In-memory synthetic models.
  3. Ephemeral local loopback listeners (`127.0.0.1`) managed within test `setUp()` and `tearDown()`.

---

## 16. Architectural Decision Records (ADRs)

| ADR ID | Title | Status | Classification | Core Decision |
|---|---|---|---|---|
| **ADR-M9-1** | Tri-Modal Adapter Architecture | Approved | `[PROPOSED DESIGN DECISION]` | Implement `DiscoveryAdapter` protocol with `SimulatedDiscoveryAdapter` (offline fixtures), `SocketDiscoveryAdapter` (pure Python TCP), and `NmapDiscoveryAdapter` (production scanner). |
| **ADR-M9-2** | Dual-Mode UUID Generation | Approved | `[PROPOSED DESIGN DECISION]` | Use standard random `uuid.uuid4()` for production runtime; support an injected deterministic generator hook for reproducible offline test fixtures. Preserve M8 `_require_uuid4()`. |
| **ADR-M9-3** | Epistemological Finding Deferral | Approved | `[SPECIFICATION REQUIREMENT]` | M9 strictly produces Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records. Vulnerability `Finding` derivation is deferred to M11. |
| **ADR-M9-4** | Responsive Host Asset Filtering | Approved | `[PROPOSED DESIGN DECISION]` | Only hosts with empirical proof of life (`responsive`) instantiate `Asset` and `Host` records. Unresponsive hosts produce only unverified `Observation` records. |
| **ADR-M9-5** | UDP Socket Limitation | Approved | `[PROPOSED DESIGN DECISION]` | `SocketDiscoveryAdapter` is restricted to TCP connect scanning. Generic UDP sweeps require `NmapDiscoveryAdapter` or `SimulatedDiscoveryAdapter`. |
| **ADR-M9-6** | Passive Discovery Deferral | Approved | `[UNRESOLVED DECISION]` | Passive packet capture is out of scope for M9 core due to Scapy deferral and Npcap prerequisites. Deferred to future extension. |
| **ADR-M9-7** | Intra-Assessment Deduplication | Approved | `[PROPOSED DESIGN DECISION]` | Discovered hosts and services are deduplicated by `IP` and `(IP, protocol, port)`. Multiple observations for the same target attach to the existing Asset record. |

---

## 17. Security Restrictions and Guardrails

1. **Strict Target Confinement:** Network actions must validate against `CollectionScope` before execution.
2. **Subprocess Confinement:** Nmap must execute with `shell=False`, list arguments, and whitelist-only flags.
3. **No Exploits / Aggressive Flags:** No `-A`, no `--script=exploit`, no `--script=vuln`, no brute-forcing.
4. **Zero Credential Storage:** Discovery is strictly unauthenticated (`AuthenticationMode.UNAUTHENTICATED`).
5. **Secret Sanitization:** All grabbed banners are scrubbed against `PROHIBITED_SECRET_PATTERNS`.
6. **Subprocess Timeout:** Hard execution timeout with process-tree cleanup.
7. **XML Security:** Parsing configured to prevent entity expansion (Billion Laughs) attacks.

---

## 18. Known Limitations

1. **Unprivileged OS Sockets:** `SocketDiscoveryAdapter` cannot perform SYN stealth scans, raw OS fingerprinting, or generic UDP sweeps without root/admin privileges.
2. **Host Status Inconclusiveness:** An unresponsive probe does not prove a target is powered off; host firewalls may silently drop packets.
3. **Banner Obfuscation:** Application banners can be modified or spoofed by target administrators.
4. **NAT and Port Forwarding:** Discovered IP addresses may represent middleboxes or load balancers rather than distinct physical machines.

---

## 19. Risks and Unresolved Decisions

| Risk ID | Description | Severity | Likelihood | Mitigation Strategy | Status |
|---|---|---|---|---|---|
| **R-M9-1** | Nmap binary missing on host system | High | High | Gracefully degrade to `SocketDiscoveryAdapter` or `SimulatedDiscoveryAdapter`. | Resolved |
| **R-M9-2** | Subprocess hang during network scan | High | Medium | Enforce strict timeout with recursive process-tree termination. | Resolved |
| **R-M9-3** | Out-of-scope target scanning | Critical | Low | Enforce pre-execution `CollectionScope` boundary validation. | Resolved |
| **R-M9-4** | Passive network sniffing requirements | Medium | Medium | Formally defer passive packet capture; focus M9 on active probing. | Documented as Unresolved Decision |
| **R-M9-5** | Disk exhaustion from large Nmap XML | Low | Low | Enforce 50 MB temporary file size limit. | Resolved |

---

## 20. Final M9 Acceptance Checklist

A formal checklist for certifying Milestone 9 completion:

- [ ] **AC-M9.1 (Scope Engine):** `CollectionScope` correctly parses IPv4/IPv6 CIDRs, enforces exclusions, and rejects unauthorized targets with `OutOfScopeTargetError`.
- [ ] **AC-M9.2 (Subprocess Safety):** `NmapDiscoveryAdapter` executes safely with `shell=False`, list arguments, hard timeouts, and process-tree termination.
- [ ] **AC-M9.3 (Socket Scanner):** `SocketDiscoveryAdapter` performs TCP connect scans against local listeners and cleanly rejects UDP port sweeps.
- [ ] **AC-M9.4 (Offline Simulation):** `SimulatedDiscoveryAdapter` reproduces complete multi-host discovery scenarios offline from pre-recorded XML fixtures.
- [ ] **AC-M9.5 (XML Parsing):** `parse_nmap_xml()` correctly normalizes host status, addresses, open ports, service metadata, and OS guesses without XML vulnerabilities.
- [ ] **AC-M9.6 (Epistemological Integrity):** Discovery outputs populate Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records. Zero `Finding` or `AttackTransition` records are emitted.
- [ ] **AC-M9.7 (Cryptographic Provenance):** Raw scan outputs are hashed with SHA-256; `Evidence` records contain valid digests and matching references.
- [ ] **AC-M9.8 (Domain Integrity):** All synthesized bundles pass `validate_security_records()` with zero referential integrity or UUID format errors.
- [ ] **AC-M9.9 (Serialization Round-Trip):** Discovery bundles serialize via `serialize_assessment_bundle()` and deserialize cleanly.
- [ ] **AC-M9.10 (Graph Projection):** Discovery bundles project cleanly to `GraphProjection` (HOST and SERVICE granularities) with matching node counts and 0 edges.
- [ ] **AC-M9.11 (Pipeline Integration):** Discovery bundles execute cleanly through `run_security_assessment_bundle_pipeline()`.
- [ ] **AC-M9.12 (Zero Regression):** All 619 existing unit and integration tests continue to pass with 100% success.
- [ ] **AC-M9.13 (Code Quality):** Code passes `git diff --check`, enforces type annotations, and contains comprehensive docstrings.

---

## 21. Dependencies on Subsequent Milestones

1. **Milestone 10 (Individual System Assessment):**
   - Consumes the `Host` records created by M9.
   - Attaches deep host observations (installed software packages, user accounts, network interfaces, patch levels) collected via local or authenticated mechanisms (`psutil`, WMI, SSH) to existing host assets.
2. **Milestone 11 (Vulnerability Identification):**
   - Consumes `Service` records and software `Observation`s emitted by M9 and M10.
   - Queries the NIST NVD API (with local SQLite caching) to match product/version strings to CVEs, synthesizing the first Level 3 `Finding` records.
3. **Milestone 12 (Attack-Path Integration):**
   - Combines network reachability (M9), host permissions (M10), and vulnerability findings (M11) with propositional Boolean conditions to synthesize Level 4 `AttackTransition` records.
   - Projects transitions onto `MultiDirectedGraph`, populating the graph edges that activate the M1–M4 path analysis and mitigation algorithms.

---
*End of Corrected Milestone 9 Architecture Analysis and Implementation Plan.*
