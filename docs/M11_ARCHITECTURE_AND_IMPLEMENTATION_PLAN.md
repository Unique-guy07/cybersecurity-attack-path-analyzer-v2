# Milestone 11: Vulnerability Intelligence and Finding Correlation
## Architectural Analysis, Formal Engineering Specification, and Implementation Roadmap

**Author:** Senior Python Software Architect, Vulnerability Intelligence Engineer & Independent Technical Reviewer\
**Document Version:** 2.1.0 (Final Architecture Corrections)\
**Date:** November 2026\
**Status:** Approved Architectural Blueprint & Implementation Specification (Planning Phase)\
**Target Repository:** `Cybersecurity Attack-Path and Network Weakness Analyzer (V2)`\
**Baseline Checkpoint:** `b257fdc` + M10 Host Assessment (Verified 653/653 Tests Passing)\
**Preceding Milestones:** Milestone 8 (Domain Models), Milestone 9 (Network Discovery), Milestone 10 (Host Assessment)\
**Succeeding Milestones:** Milestone 12 (Attack-Path Integration) $\rightarrow$ Milestone 13 (Risk Scoring) $\rightarrow$ Milestone 14 (Mitigations)

---

## 1. Executive Summary & Repository State

### 1.1 Context and Scope
The **Cybersecurity Attack-Path and Network Weakness Analyzer (V2)** is a deterministic, evidence-based security assessment platform bridging operational observation collection with discrete mathematical graph analysis.
- **Milestone 8 (Unified Security Data Model):** Formally established in-memory security domain entities (`Assessment`, `Asset`, `Host`, `Service`, `Observation`, `Evidence`, `Finding`, `AttackTransition`), orthogonal statuses, referential integrity validation (`validate_security_records()`), and canonical JSON serialization.
- **Milestone 9 (Network Discovery Adapters):** Implemented unauthenticated, perimeter-level network discovery (M9.1–M9.5), generating Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records for responsive hosts and open ports via `NmapDiscoveryAdapter`, `SocketDiscoveryAdapter`, and `SimulatedDiscoveryAdapter`.
- **Milestone 10 (Individual System Assessment):** Implemented local, authenticated/unauthenticated host inspection (M10.1–M10.5) for Windows x64 via standard-library IP Helper, Registry, and SCM APIs alongside `SimulatedSystemAdapter` consuming offline JSON fixtures.
- **Milestone 11 (Vulnerability Intelligence and Finding Correlation):** The critical analytical bridge transitioning the assessment from Level 1/2 raw observations into **Level 3 security deductions (`Finding`s)**. M11 correlates observed software packages, services, and OS versions against standardized vulnerability advisories (NVD CVEs, CPE 2.3 criteria, CISA KEV catalog) using a local persistent SQLite cache and offline fixtures.

### 1.2 Current Repository State
- **Git Commit Baseline:** `b257fdc` (`feat: implement security architecture and network discovery`).
- **Working Tree State:**
  - Modified tracked files: `README.md`, `docs/algorithms.md`, `src/attack_path_analyzer/__init__.py`.
  - Untracked M10 implementation and test files: `src/attack_path_analyzer/host_assessment/` (6 modules), `tests/test_host_assessment.py`, 4 JSON fixtures under `tests/fixtures/`, `docs/M10_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md`, and `docs/M10_FINAL_VERIFICATION_REPORT.md`.
  - Verification status: **653 / 653 tests passing** (100% success in 0.105s on Python 3.14.3 on Windows 11 AMD64).
  - Clean compilation (`compileall`) and zero whitespace violations (`git diff --check`).

---

## 2. Normative Requirements & Classification Framework

Every requirement and technical decision in this document is explicitly labeled under one of four normative tiers:
- **`[SPECIFICATION REQUIREMENT]`**: Mandated by the master architecture specification (`docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md`).
- **`[EXISTING M8/M9/M10 CONSTRAINT]`**: Enforced by existing code and contracts in `security_models.py`, `security_serialization.py`, `discovery/`, `host_assessment/`, or `pipeline.py`.
- **`[PROPOSED DESIGN DECISION]`**: Recommended architectural design introduced for M11 to fulfill the requirements cleanly, safely, and portably.
- **`[UNRESOLVED DECISION]`**: An area where the specification is incomplete, ambiguous, or deferred to future milestones.

### 2.1 Core Invariants from Master Architecture Specification
1. **Advisory Matching and Finding Derivation (`[SPECIFICATION REQUIREMENT]`, §6.2(5), §11.2):**\
   Correlate observed software products, versions, and service endpoints against vulnerability databases to synthesize candidate security weaknesses and formal `Finding` entities.
2. **Epistemic Layering Invariant (`[SPECIFICATION REQUIREMENT]`, §6.1, §7.3):**\
   M11 is strictly responsible for **Level 3 (Findings)**.
   ```text
   [ Level 1: Observed Data ]   -> Concrete facts (M9 ports, M10 packages). Observation, Evidence.
   [ Level 2: Resolved Assets ] -> Inventory entities (Host, Service). Asset, Host, Service.
   [ Level 3: Findings ]        -> Security deductions (CVEs, weaknesses). Finding.  <-- M11 FOCUS
   [ Level 4: Transitions ]     -> Modeled graph movement. AttackTransition.        <-- DEFERRED TO M12
   ```
   - **Critical Invariant:** A vulnerability finding is **never** an attack transition. M11 must strictly emit `Finding` records and supporting `Evidence` records. M11 **must NOT** synthesize `AttackTransition` records (deferred to M12).
3. **Decoupling Vulnerability from Confirmed Exploitability (`[SPECIFICATION REQUIREMENT]`, §1.2(5), §7.1(4)):**\
   A passive match against a CVE advisory indicates a potential weakness, not verified exploitability. Findings generated by M11 must default to `VerificationStatus.UNVERIFIED`.
4. **NVD API 2.0 Integration & Local SQLite Caching (`[SPECIFICATION REQUIREMENT]`, §6.3 Table 1.1, §11.2 Table 3.3, §13.2 Risk R-1):**\
   NIST NVD API 2.0 enforces strict rate limits (5 req/30s unauthenticated, 50 req/30s with API key). M11 must implement a local persistent SQLite cache with automatic TTL and support offline JSON advisory feeds to guarantee uninterrupted execution.
5. **Deterministic Offline Operation (`[SPECIFICATION REQUIREMENT]`, §7.5(2), §14.1, §14.2):**\
   To fulfill NFR-2 (Offline Capability), M11 core matching and all automated unit/integration tests must run 100% offline using bundled static JSON fixtures without external network calls.
6. **Zero External Dependencies for Core Logic (`[SPECIFICATION REQUIREMENT]`, §1032):**\
   Core models, SQLite caching, version parsing, and correlation logic must run purely on standard-library Python 3.14.3 (`sqlite3`, `json`, `hashlib`, `urllib.request`).

---

## 3. Existing M8–M10 Interfaces Relevant to M11

### 3.1 Inputs Consumed by M11 (`[EXISTING M8/M9/M10 CONSTRAINT]`)
M11 consumes a `LoadedAssessmentBundle` (or security record sequences) populated by M9 and M10:
1. **`Observation` Records:**
   - `kind == "installed_software"`: Payload contains `name` (str), `version` (str | None), `vendor` (str | None), `install_date` (str | None), `install_location` (str | None).
   - `kind == "system_service"`: Payload contains `service_name` (str), `display_name` (str | None), `status` (str), `start_type` (str).
   - `kind == "service_endpoint"`: Payload contains `service_name` (str), `port` (int).
   - `kind == "port_discovery"`: Payload contains `port` (int), `protocol` (str), `state` (str), `service_name` (str).
   - `kind == "system_identity"`: Payload contains `hostname`, `platform_family`, `os_name`, `os_version`, `os_build`, `architecture`.
2. **`Service` Entities:**
   - Fields: `service_id`, `assessment_id`, `asset_id`, `host_id`, `service_name`, `protocol`, `port_number`, `product`, `version`, `cpe`.
3. **`Host` Entities:**
   - Fields: `host_id`, `assessment_id`, `asset_id`, `hostname`, `platform_family`, `os_summary`, `cpe`.
4. **`Asset` Entities:**
   - Fields: `asset_id`, `assessment_id`, `asset_type` (`"host"`, `"service"`), `display_name`, `criticality`.
5. **`Evidence` Entities:**
   - Provenance tracking via `evidence_id`, `digest` (SHA-256), `source_type`.

### 3.2 Output Produced by M11 (`[EXISTING M8/M9/M10 CONSTRAINT]`)
M11 produces an enriched `LoadedAssessmentBundle` containing:
1. **`Finding` Entities (Level 3):**
   - `finding_id`: Deterministic UUIDv4 string.
   - `assessment_id`: Matching parent assessment UUID.
   - `subject_asset_ids`: Tuple of UUIDs identifying the target `Asset` (host or service) harboring the weakness.
   - `title`: Standardized summary (e.g. `"CVE-2023-48795: OpenSSH Prefix Truncation Weakness (Terrapin Attack)"`).
   - `explanation`: Detailed technical narrative including CVE ID, summary, affected version range, CVSS score/vector, and CISA KEV exploitation status.
   - `evidence_type`: `EvidenceType.INFERRED` (analytical conclusion derived from evidence).
   - `confidence`: `ConfidenceLevel.HIGH`, `MEDIUM`, or `LOW` based on multi-dimensional evaluation.
   - `verification_status`: `VerificationStatus.UNVERIFIED` (strictly unverified for passive correlation).
   - `created_at`: UTC timestamp.
   - `supporting_observation_ids`: Tuple of UUIDs referencing the observations that revealed the software/service.
   - `evidence_ids`: Tuple of UUIDs referencing the advisory `Evidence` record and source scan artifacts.
   - `severity`: `"critical"`, `"high"`, `"medium"`, `"low"`, `"informational"` (derived from CVSS v3.1 base score).
   - `finding_type`: `"vulnerability"` (for CVEs) or `"weakness"` (for CWEs / misconfigurations).
   - `domain_schema_version`: `"1.0"`.
2. **Advisory `Evidence` Entities (Level 1):**
   - Stores raw vulnerability advisory JSON / CVE records with SHA-256 digests and source provenance.
3. **Preserved Invariants:**
   - `transitions`: Must remain unmodified (empty or as received from input bundle).

---

## 4. M11 System Architecture & Epistemological Boundaries

```mermaid
flowchart TD
    subgraph Input Assessment Bundle
        Obs[Observations:\ninstalled_software\nsystem_service\nport_discovery\nsystem_identity]
        Assets[Assets:\nHost & Service Assets]
        EviIn[Raw Scan Evidence]
    end

    subgraph M11 Vulnerability Pipeline
        Ext[1. Full Inventory Extractor\nSoftware, Services, OS, Hardware]
        CpeEngine[2. Strict CPE 2.3 Identifier\nPreserves Raw Values\nMultiple Candidates & Ambiguity Rejection]

        subgraph Intelligence Layer
            Cache[(SQLite Local Cache:\nPRAGMA user_version\nWAL mode & Atomic Tx\nSafe Quarantine Recovery)]
            Fixture[Offline JSON Fixtures]
            API[NVD API 2.0 / CISA KEV Feed\nOptional Online Client]
        end

        ConfigEval[3. Full Contextual Configuration Evaluator\nEvaluated against Complete Assessment Inventory\nNested AND/OR Nodes & Negation\n3-Valued Logic: Applicable / Not / Indeterminate]
        VerEngine[4. Explicit Version Comparator\nSemVer, Distro, Patch-Level, WinBuild\nIndeterminate on unparseable]
        KEV[5. CISA KEV Enricher]
        ConfidenceEval[6. Multi-Dimensional Confidence Scorer\nProduct, Version, Config, Evidence]
        Synth[7. M8 Finding & Evidence Synthesizer]
    end

    subgraph Output Enriched Bundle
        Fnd[New M8 Finding Records]
        EviOut[New Advisory Evidence Records]
        Bundle[Enriched LoadedAssessmentBundle\nValidated with validate_security_records]
    end

    Obs --> Ext
    Assets --> Ext
    Ext --> CpeEngine
    CpeEngine --> ConfigEval

    Fixture -.->|Seed / Replay| Cache
    API -.->|Fetch & Cache| Cache
    Cache --> ConfigEval

    ConfigEval <--> VerEngine
    ConfigEval --> KEV
    KEV --> ConfidenceEval
    ConfidenceEval --> Synth
    EviIn --> Synth
    Assets --> Synth
    Obs --> Synth

    Synth --> Fnd
    Synth --> EviOut
    Synth --> Bundle
```

---

## 5. CPE 2.3 Identification & Ambiguity Management

### 5.1 Preservation of Observed Target Values (`[PROPOSED DESIGN DECISION]`)
To ensure full auditability, the original observed values must never be lost or overwritten by normalization:
- `raw_vendor`: String as collected (e.g. `"The Git Development Community"`).
- `raw_product`: String as collected (e.g. `"Git"`).
- `raw_version`: String as collected (e.g. `"2.54.0"`).
- `raw_install_location`: Local path (e.g. `"C:\\Program Files\\Git\\"`).

### 5.2 Strict CPE 2.3 Parsing and Formatting (`[SPECIFICATION REQUIREMENT]`)
In accordance with NIST Interagency Report 7695 (Common Platform Enumeration: Naming Specification 2.3):
- **Format:** `cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other`
- **Component Rules:** Exactly 11 components following `cpe:2.3:`.
- **Character Quoting & Escaping:**
  - Characters `\:`, `\-`, `\.`, `\_`, `\~`, `\?`, `\*` must be escaped with a preceding backslash when used as literal values.
  - Special unquoted values: `*` (ANY) and `-` (NA).
  - Empty strings in URI form map to `*` in CPE 2.3 formatted string form.

### 5.3 Exact vs. Alias-Based Identification & Candidate Sets (`[PROPOSED DESIGN DECISION]`)
A product-name alias is **never treated as conclusive proof of product identity**. M11 formalizes CPE matching into two tiers:
1. **Tier 1: Authoritative / Exact Identification:**
   - Derived directly from software manifests with explicit CPE or official publisher naming (e.g., Windows MSI package with verified ProductCode or canonical vendor string).
   - Generates a single authoritative `Cpe23Uri` with `CpeIdentificationType.EXACT`.
2. **Tier 2: Alias-Based Candidate Generation:**
   - Mapped through a curated software dictionary (e.g. `"Apache"` $\rightarrow$ `cpe:2.3:a:apache:http_server`).
   - Supports **multiple candidate CPEs** when software may correspond to different upstream projects (e.g., `"Git"` on Windows could match upstream Git `cpe:2.3:a:git:git` or Git for Windows `cpe:2.3:a:git_for_windows:git`).
   - Each candidate records its mapping rationale: `reasoning="Matched dictionary alias 'Git' -> ['git:git', 'git_for_windows:git']"`.

### 5.4 Rejection of Ambiguous Mappings (`[PROPOSED DESIGN DECISION]`)
- If an observed product string matches multiple unrelated products without disambiguating evidence (e.g., `"Java"` without Oracle, OpenJDK, or IBM qualifiers, or `"Server"` without product context):
  - M11 **strictly rejects** the mapping.
  - No CPE is selected arbitrarily.
  - An informational observation or warning is recorded noting ambiguity; **zero confirmed CVE matches are generated from ambiguous targets**.

---

## 6. Supported Version Formats, Comparison Semantics, and Indeterminate Handling

The generic numeric tokenizer is replaced by a formal, multi-family version engine. M11 does not claim universal semantic version support; it explicitly specifies supported formats and safely treats unparseable formats as indeterminate.

### 6.1 Explicitly Supported Version Families (`[PROPOSED DESIGN DECISION]`)

| Family ID | Version Family | Syntax / Specification | Concrete Examples | Comparison Algorithm |
|---|---|---|---|---|
| **VF-1** | **SemVer 2.0** | `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` | `2.4.49`, `1.2.3-rc.1`, `3.0.0-beta.2` | Numeric comparison on `(major, minor, patch)`. Pre-release compares lower than normal release; identifiers compare numerically or lexicographically per SemVer 2.0 §11. Build metadata is ignored during precedence. |
| **VF-2** | **Patch-Level / OpenSSL / OpenSSH** | `MAJOR.MINOR[.PATCH][LETTER]` or `MAJOR.MINORp[NUM]` | `OpenSSL 1.1.1k`, `OpenSSL 1.1.1u`, `OpenSSH 8.2p1`, `Brotli 1.0.9a` | Numeric on major/minor/patch. Alphabetic suffix compares as patch release: `1.1.1k < 1.1.1u`. OpenSSH `p[NUM]` compares numerically: `8.2p1 < 8.2p2`. |
| **VF-3** | **Windows 4-Part Build / NT Version** | `MAJOR.MINOR.BUILD.REVISION` | `10.0.22631.3007`, `16.0.14326.20454`, `4.4.38.63497` | Strict 4-tuple numeric comparison: `(10, 0, 22631, 3007)`. Mismatched segment count pads with zeroes. |
| **VF-4** | **Linux Distro Packages (Debian / RPM)** | `[EPOCH:]UPSTREAM[-REVISION]` | `1:2.4.41-4ubuntu3.17`, `2.4.37-43.module_el8.5.0` | Upstream segment is extracted for upstream CVE matching. **Distro revision flags the version comparison as `INDETERMINATE_BACKPORT`** to prevent false positives due to backported security patches. |
| **VF-5** | **Calendar Versioning (CalVer)** | `YYYY.MM[.DD]` or `YY.MINOR` | `2024.1.2`, `2026.04.06`, `23H2` | Date/numeric tuple comparison. Segment lengths normalized. |

### 6.2 Indeterminate Comparison Semantics (`[PROPOSED DESIGN DECISION]`)
When evaluating an observed version $V$ against an affected boundary $B$:
- **Supported Formats:** Evaluates to `True`, `False`, or `Indeterminate`.
- **Unsupported / Unparseable Formats:**
  - Date-stamps without scheme (e.g. `"20240101"`), git commit hashes (`"git-5a3b2c1"`), or arbitrary strings (e.g. `"vLatest"`, `"current"`).
  - Evaluator returns `VersionEvaluationResult.INDETERMINATE`.
- **Safety Invariant:**
  - An `INDETERMINATE` version comparison **must NEVER generate a confirmed vulnerability match**.
  - Prevents spurious false positives when software versioning does not match upstream advisory semantics.

---

## 7. Full NVD Configuration Tree Evaluator & Contextual Evaluation

Real-world CVEs depend on complex logical trees combining vulnerable software with operating systems, runtime dependencies, hardware platforms, or optional components.

### 7.1 NVD Configuration Node Structure (`[SPECIFICATION REQUIREMENT]`)
In NVD CVE JSON 2.0, each CVE includes a list of configuration `nodes`:
```python
@dataclass(frozen=True, slots=True)
class NvdCpeMatch:
    vulnerable: bool              # True: target vulnerable component; False: contextual prerequisite
    criteria: str                 # Exact or wildcard CPE 2.3 string
    match_criteria_id: str        # NIST UUID identifier
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

@dataclass(frozen=True, slots=True)
class NvdConfigurationNode:
    operator: str                 # "AND" or "OR"
    negate: bool = False          # True: node evaluates to NOT(expression)
    cpe_matches: tuple[NvdCpeMatch, ...] = ()
    children: tuple[NvdConfigurationNode, ...] = ()
```

### 7.2 Full Assessment Inventory Contextual Evaluation (`[PROPOSED DESIGN DECISION]`)
The previous design erroneously assumed non-vulnerable criteria (`vulnerable=False`) represented only host operating systems. In the corrected architecture:
- **Scope of Evaluation:** All CPE criteria are evaluated against the **complete available assessment inventory**:
  - Installed software packages (`Observation(kind="installed_software")`).
  - Active network services and listening ports (`Service`, `Observation(kind="port_discovery")`).
  - Host operating system details (`Host.os_summary`, `Host.platform_family`).
  - Host hardware metrics and architecture (`Observation(kind="system_identity")`, `Observation(kind="hardware_metrics")`).
- **Contextual Criteria Diversity:** Contextual prerequisites (`vulnerable=False`) may represent:
  1. **Software Dependencies / Runtimes:** e.g. A web application requiring Java JRE 8 (`cpe:2.3:a:oracle:jre:1.8.0:...`), or an application requiring OpenSSL 1.1.1.
  2. **Operating Systems:** e.g. An application vulnerable only when executed on Windows 10 (`cpe:2.3:o:microsoft:windows_10:...`).
  3. **Hardware Architectures:** e.g. A kernel exploit requiring Intel x86_64 CPU (`cpe:2.3:h:intel:x86_64:...`).
- **Distinct Meanings of Vulnerable vs. Contextual Criteria:**
  - **`vulnerable == True` (Primary Weakness Target):** Represents the component that harbors the flaw. If the configuration evaluates to `APPLICABLE`, the generated M8 `Finding` designates this component's asset ID as its primary `subject_asset_ids`.
  - **`vulnerable == False` (Contextual Prerequisite):** Represents a prerequisite running condition. It does **not** become the subject asset of the finding, but its positive verification is strictly mandatory for the finding to be generated.
- **Handling Missing Context:**
  - If a contextual prerequisite cannot be verified because the required software, OS, or hardware component was not inventoried or is absent from assessment observations, the criterion evaluates to **`INDETERMINATE`**.
  - **Strict Safety Invariant:** **Missing context must NEVER be treated as a satisfied prerequisite!** If a CVE requires Windows and running on an uncharacterized host, the evaluator returns `INDETERMINATE`, suppressing confirmed finding generation.

### 7.3 Deterministic Boolean Evaluation Algorithm (`[PROPOSED DESIGN DECISION]`)
The evaluator executes a deterministic tree traversal using **3-valued logic** (`APPLICABLE`, `NOT_APPLICABLE`, `INDETERMINATE`):

```mermaid
flowchart TD
    EvalNode[Evaluate Configuration Node against Complete Inventory]
    OpCheck{Operator?}

    OpCheck -- OR --> EvalOR[Evaluate Criteria & Children with OR:\n- APPLICABLE if ANY is APPLICABLE\n- NOT_APPLICABLE if ALL are NOT_APPLICABLE\n- Otherwise INDETERMINATE]
    OpCheck -- AND --> EvalAND[Evaluate Criteria & Children with AND:\n- APPLICABLE if ALL are APPLICABLE\n- NOT_APPLICABLE if ANY is NOT_APPLICABLE\n- Otherwise INDETERMINATE]

    EvalOR --> NegCheck{negate == True?}
    EvalAND --> NegCheck

    NegCheck -- Yes --> Invert[Invert Result:\n- APPLICABLE -> NOT_APPLICABLE\n- NOT_APPLICABLE -> APPLICABLE\n- INDETERMINATE -> INDETERMINATE]
    NegCheck -- No --> FinalResult[Return Final Evaluation Result]
    Invert --> FinalResult
```

### 7.4 Representative Contextual Evaluation Test Cases (`[SPECIFICATION REQUIREMENT]`)
1. **Contextual Software Prerequisite (Spring Framework RCE / JDK):**
   - Configuration: `operator="AND"`, Children:
     - Child 1: `operator="OR"`, Criterion: `vulnerable=True`, Spring Framework version `< 5.3.18`.
     - Child 2: `operator="OR"`, Criterion: `vulnerable=False`, Oracle JDK version `>= 9.0`.
   - *Test Case A:* Host has Spring 5.3.17 AND JDK 11 installed $\rightarrow$ Evaluates to **`APPLICABLE`** (Finding generated on Spring asset).
   - *Test Case B:* Host has Spring 5.3.17 AND JDK 8 installed $\rightarrow$ Evaluates to **`NOT_APPLICABLE`** (No finding generated).
   - *Test Case C:* Host has Spring 5.3.17 installed, but JDK version is uninventoried $\rightarrow$ Evaluates to **`INDETERMINATE`** (No confirmed finding generated).
2. **Contextual Operating System Prerequisite:**
   - Configuration: `operator="AND"`, Children:
     - Child 1: `vulnerable=True`, Apache HTTP Server `2.4.49`.
     - Child 2: `vulnerable=False`, Microsoft Windows OS.
   - *Test Case A:* Apache 2.4.49 observed on `Host(platform_family="windows")` $\rightarrow$ **`APPLICABLE`**.
   - *Test Case B:* Apache 2.4.49 observed on `Host(platform_family="linux")` $\rightarrow$ **`NOT_APPLICABLE`**.
3. **Negated Node Evaluation:**
   - Configuration: `operator="AND"`, Children:
     - Child 1: `vulnerable=True`, Package `X` version `1.0`.
     - Child 2: `operator="OR"`, `negate=True`, Criterion: `vulnerable=False`, `cpe:2.3:o:microsoft:windows`.
   - *Test Case A:* Package `X` on Linux $\rightarrow$ Child 2 evaluates to `NOT(False) == True` $\rightarrow$ **`APPLICABLE`**.
   - *Test Case B:* Package `X` on Windows $\rightarrow$ Child 2 evaluates to `NOT(True) == False` $\rightarrow$ **`NOT_APPLICABLE`**.

---

## 8. Multi-Dimensional Finding Confidence Evaluation

M11 decomposes confidence into four independent evaluation dimensions before mapping to M8:

```mermaid
flowchart LR
    subgraph Dimensions
        D1[1. Product Identity\nCertain / Probable / Plausible / Ambiguous]
        D2[2. Version Evaluation\nIn-Range / Exact / Out-of-Range / Indeterminate]
        D3[3. Configuration Evaluation\nApplicable / Not Applicable / Indeterminate]
        D4[4. Evidence Quality\nAuthenticated / Unauthenticated / Probe / Heuristic]
    end

    subgraph Confidence Scoring Engine
        Scorer[Multi-Dimensional Scoring Function]
    end

    subgraph M8 Domain Model Mapping
        Conf[ConfidenceLevel:\nHIGH / MEDIUM / LOW / UNKNOWN]
        Ver[VerificationStatus:\nStrictly UNVERIFIED]
    end

    D1 --> Scorer
    D2 --> Scorer
    D3 --> Scorer
    D4 --> Scorer

    Scorer --> Conf
    Scorer --> Ver
```

### 8.1 Confidence Dimensions Specification (`[PROPOSED DESIGN DECISION]`)

1. **Product Identity Confidence:**
   - `CERTAIN`: Exact official vendor and product ID from authenticated inventory.
   - `PROBABLE`: Standardized alias match from trusted registry key.
   - `PLAUSIBLE`: Banner heuristic from network port probe.
   - `AMBIGUOUS`: Multiple candidates or generic product name (fails closed).
2. **Version Evaluation:**
   - `EXACT_MATCH`: Observed version matches exact single vulnerable release.
   - `IN_RANGE`: Observed version cleanly satisfies affected boundary conditions.
   - `OUT_OF_RANGE`: Observed version definitively outside bounds (disqualifying).
   - `INDETERMINATE`: Version unparseable, distribution-backported, or unknown.
3. **Configuration Evaluation:**
   - `APPLICABLE`: Complete boolean tree evaluated to True.
   - `NOT_APPLICABLE`: Boolean tree evaluated to False (disqualifying).
   - `INDETERMINATE`: Prerequisite environment unobserved.
4. **Evidence Quality:**
   - `AUTHENTICATED_LOCAL`: Deep host inspection (M10 elevated registry/SCM).
   - `UNAUTHENTICATED_LOCAL`: Standard user host inspection (M10).
   - `ACTIVE_PROBE`: Network service detection banner (M9).
   - `HEURISTIC`: Guessed OS or banner token.

### 8.2 Formal Mapping to M8 Domain Models (`[EXISTING M8/M9/M10 CONSTRAINT]`)

| Composite Criteria | Resulting M8 `ConfidenceLevel` | Resulting M8 `VerificationStatus` |
|---|---|---|
| Product: `CERTAIN`/`PROBABLE` + Version: `EXACT`/`IN_RANGE` + Config: `APPLICABLE` + Evidence: `AUTHENTICATED_LOCAL`/`ACTIVE_PROBE` | `ConfidenceLevel.HIGH` | `VerificationStatus.UNVERIFIED` |
| Product: `PROBABLE`/`PLAUSIBLE` + Version: `IN_RANGE` + Config: `APPLICABLE` + Evidence: `UNAUTHENTICATED_LOCAL` | `ConfidenceLevel.MEDIUM` | `VerificationStatus.UNVERIFIED` |
| Product: `PLAUSIBLE` OR Config: `INDETERMINATE` OR Evidence: `HEURISTIC` | `ConfidenceLevel.LOW` | `VerificationStatus.UNVERIFIED` |
| Version: `OUT_OF_RANGE` OR Config: `NOT_APPLICABLE` OR Product: `AMBIGUOUS` | *No Finding Generated* | *N/A* |

**Core Rule:** An exact product match is **never** equated with verified exploitability. `VerificationStatus` remains strictly `UNVERIFIED` for all passive advisory matches.

---

## 9. Advisory Evidence, Provenance, and Advisory Lifecycle

### 9.1 Exact Mapping to Existing M8 `Evidence` Model (`[EXISTING M8/M9/M10 CONSTRAINT]`)
M11 does not alter or duplicate the M8 `Evidence` entity. It populates existing fields with precision:
- `evidence_id`: Deterministic UUIDv4 generated from advisory digest: `generate_deterministic_uuid4(f"evidence:advisory:{sha256}")`.
- `assessment_id`: Foreign key matching parent assessment.
- `source_type`: Formally set to `"vulnerability_advisory_json"`.
- `collected_at`: UTC timestamp when the advisory was fetched or loaded from cache.
- `digest`: SHA-256 hex digest (64 characters) calculated across the canonical raw advisory JSON payload.
- `content_ref`: Canonical reference URI:
  - Live NVD: `"nvd:cve:CVE-2023-48795"`
  - CISA KEV: `"cisa:kev:CVE-2023-48795"`
  - Offline Fixture: `"fixture:vulnerability_nvd_sample.json#CVE-2023-48795"`
- `retention_class`: `"standard"` (or `"permanent"`).
- `excerpt`: Compact JSON string (bounded by `MAX_EXCERPT_LENGTH = 4096`) containing:
  ```json
  {
    "cve_id": "CVE-2023-48795",
    "source_id": "nvd_cve_api_2.0",
    "advisory_status": "PUBLISHED",
    "published_at": "2023-12-18T19:15:08Z",
    "modified_at": "2024-01-16T15:15:12Z",
    "retrieved_at": "2026-11-09T18:00:00Z",
    "provenance_channel": "local_sqlite_cache",
    "cvss_v3_score": 5.9,
    "cvss_v3_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
    "cisa_kev": false
  }
  ```

### 9.2 The Four Layers of Advisory Assurance (`[PROPOSED DESIGN DECISION]`)
M11 explicitly defines and separates four distinct security dimensions:
1. **Content Integrity:** Cryptographic guarantee via SHA-256 `digest` on `Evidence` ensuring that the stored or in-memory advisory payload has not suffered bit rot, accidental corruption, or local tampering.
2. **HTTPS Transport Security:** Cryptographic channel encryption (HTTPS with strict certificate verification using system CA trust store and hostname verification, negotiating supported secure TLS protocols—supporting TLS 1.2 and TLS 1.3 via standard-library `ssl.create_default_context()`). TLS 1.3 is not guaranteed unless explicitly enforced by client context configuration.
3. **Source Identity:** Formal attribution of the entity claiming publication (e.g. NIST NVD, CISA, MITRE) and the specific endpoint or feed URI from which the record was requested.
4. **Source Authenticity:** Verification that the advisory payload was genuinely authored and authorized by the claimed source entity (e.g. via detached PGP/GPG digital signatures or PKI-signed catalog envelopes).
- **Critical Rule:** **A SHA-256 digest alone must NEVER be described as proof of source authenticity.** A SHA-256 digest proves *content integrity only* (an attacker could craft a fraudulent advisory with a valid SHA-256 hash). Source authenticity requires authoritative origin verification.

### 9.3 Advisory Lifecycle & Feed Dynamics (`[PROPOSED DESIGN DECISION]`)

| Advisory Condition | Definition / Trigger | Impact on Local Cache | Impact on Assessment Findings |
|---|---|---|---|
| **CVE Marked `REJECTED` by NVD** | Upstream CVE Numbering Authority (CNA) revokes or withdraws the CVE (e.g. duplicate or invalid). | `cve_metadata.is_withdrawn` set to 1. Criteria excluded from active correlation queries. | Zero new findings generated. For existing findings evaluated against updated feeds, upstream revocation is tracked separately from finding verification status: the finding is retracted / superseded from active findings (or annotated in `explanation` with `"[ADVISORY REVOKED] Upstream CVE marked REJECTED by NVD"` and confidence set to `ConfidenceLevel.UNKNOWN`/`LOW`). **`Finding.verification_status` is NOT mutated to `REJECTED` by automated feed updates**, preserving the strict M8 boundary that `VerificationStatus` is reserved exclusively for operator/active verification. |
| **Stale Cached Record** | Cached record age exceeds `cache_ttl_days`, but upstream fetch is disabled or offline. | Record is retained and flagged `is_stale = 1`. In offline mode, correlation continues. | Findings carry staleness metadata (`is_stale_advisory=True`, `cache_age_days`); overall confidence may be degraded to `MEDIUM` or `LOW`. |
| **Temporarily Unavailable Advisory** | Live upstream API returns HTTP 503, 429, or network timeout. | Fallback to existing cached record if present. If not cached, candidate is noted as unretrievable. | Evaluation for that specific candidate becomes `INDETERMINATE`. It is **never treated as a false negative**. |
| **Record Missing from Refreshed Feed** | CVE was present in historical cache, but absent from an incremental delta feed. | **Record is strictly retained in cache.** Missing from a delta feed does not mean withdrawn. | Previously generated findings remain active and valid unless an explicit upstream `REJECTED` status or tombstone is received. |

---

## 10. Persistent SQLite Cache Architecture & Non-Destructive Recovery

M11 manages a standard-library-only SQLite database (`vulnerability/cache.py`) engineered for performance, concurrency, and safe data preservation.

### 10.1 Schema Definition & Versioning (`[PROPOSED DESIGN DECISION]`)
```sql
-- Schema version tracking
PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cve_metadata (
    cve_id TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    cvss_score REAL,
    cvss_severity TEXT NOT NULL,
    cvss_vector TEXT,
    cwe_ids TEXT,                   -- JSON list or comma-separated CWEs
    is_cisa_kev INTEGER DEFAULT 0,
    cisa_kev_due_date TEXT,
    is_withdrawn INTEGER DEFAULT 0, -- 1 if CVE status is REJECTED in NVD
    published_date TEXT,
    last_modified_date TEXT,
    raw_json TEXT NOT NULL,
    cached_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cpe_criteria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL REFERENCES cve_metadata(cve_id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL,
    vulnerable INTEGER NOT NULL,    -- 1: target component; 0: contextual prerequisite
    criteria_cpe TEXT NOT NULL,
    part TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    version_start_inc TEXT,
    version_start_exc TEXT,
    version_end_inc TEXT,
    version_end_exc TEXT
);

CREATE TABLE IF NOT EXISTS configuration_nodes (
    cve_id TEXT NOT NULL REFERENCES cve_metadata(cve_id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL,
    parent_node_id INTEGER,
    operator TEXT NOT NULL,         -- "AND" or "OR"
    negate INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cve_id, node_id)
);

CREATE TABLE IF NOT EXISTS cisa_kev (
    cve_id TEXT PRIMARY KEY,
    vendor_project TEXT,
    product TEXT,
    vulnerability_name TEXT,
    date_added TEXT,
    required_action TEXT
);

CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product ON cpe_criteria(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_cve ON cpe_criteria(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_expires ON cve_metadata(expires_at);
```

### 10.2 Non-Destructive Corruption Recovery Process (`[PROPOSED DESIGN DECISION]`)
Automatic destructive recreation is strictly prohibited. M11 implements a deterministic, safe quarantine process:

```mermaid
flowchart TD
    Connect[Open SQLite Cache Connection]
    Check[Execute PRAGMA quick_check]
    CheckPass{Quick Check Passed?}

    CheckPass -- Yes --> NormalOps[Normal WAL Read/Write Operations]

    CheckPass -- No / Malformed --> HaltWrites[1. Halt All Writes Immediately\nFreeze active database]
    HaltWrites --> Quarantine[2. Non-Destructive Quarantine\nCopy db, wal, shm to timestamped archive:\ncache.db.quarantine.TIMESTAMP.SHA256.db]
    Quarantine --> DiagEvent[3. Record Structured Diagnostic Event\nLog timestamp, error message, file size, SHA256\nNever silently discard original]
    DiagEvent --> Fallback[4. Safe Degraded Mode\nFail over to in-memory cache or offline fixtures\nRequires explicit recovery operation before replacement]

    Fallback --> ManualRecover{Explicit Recovery Invoked?\ne.g. recover_cache}
    ManualRecover -- Yes --> Rebuild[Rebuild cache from authoritative offline fixtures\nor upstream feed; Quarantine preserved]
    ManualRecover -- No --> DegradedReadOnly[Continue in Degraded Read-Only Mode]
```

1. **Corruption Detection:**
   - On connection open, runs `PRAGMA quick_check;`.
   - Catches `sqlite3.DatabaseError: database disk image is malformed`.
2. **Immediate Write Halt:**
   - Normal write operations to the database are instantly halted (`is_frozen = True`). Write attempts raise `CacheQuarantinedError`.
3. **Safe Quarantine & Preservation:**
   - The original database file (along with `.wal` and `.shm` sidecars) is quarantined by copying to:
     `<cache_path>.quarantine.<timestamp_utc>.<sha256[:8]>.db`.
   - The corrupted database is **never silently deleted or overwritten**.
4. **Structured Diagnostic Event Logging:**
   - Writes a structured JSON diagnostic event to `vulnerability_cache_diagnostics.json`:
     `{"timestamp_utc": "...", "event": "cache_corruption_detected", "error": "database disk image is malformed", "quarantined_file": "...", "quarantined_sha256": "...", "quarantined_size_bytes": 1048576, "action": "quarantined_and_frozen"}`.
5. **Explicit Recovery Prerequisite:**
   - Normal automated execution fails over to **safe degraded read-only mode** (using offline JSON fixtures or an in-memory cache).
   - Rebuilding the on-disk database requires an explicit operational command (`recover_cache(force=True)` or CLI `--recover-cache`).
6. **Interrupted Transactions & Failed Recovery:**
   - *Interrupted Transactions:* Handled automatically via SQLite's WAL crash-recovery on standard startup.
   - *Failed Recovery:* If explicit recovery fails (e.g. disk full), the quarantine archive remains intact, and the engine continues operating in degraded read-only mode with a clear diagnostic error.

---

## 11. End-to-End Data Flow & Assessment Pipeline Integration

### 11.1 Integration with `pipeline.py` (`[EXISTING M8/M9/M10 CONSTRAINT]`)
M11 integrates seamlessly into the existing assessment execution flow:
```mermaid
flowchart LR
    M10Bundle[M9/M10 Assessment Bundle:\nAssets, Hosts, Services,\nObservations, Evidence] --> M11Engine[run_vulnerability_correlation]
    M11Engine --> M11Bundle[Enriched Assessment Bundle:\nExisting Records +\nLevel 3 Findings +\nAdvisory Evidence]
    M11Bundle --> Pipeline[run_security_assessment_bundle_pipeline]
    Pipeline --> Projection[GraphProjection:\nHost/Service Vertices,\nZero Attack Edges]
    Pipeline --> Serializer[serialize_assessment_bundle:\nCanonical JSON]
```

- **Invariant Verification:**
  - `bundle.findings`: Populated with validated `Finding` entities.
  - `bundle.transitions`: Remains empty (`()`).
  - `GraphProjection`: Continues to produce vertices for hosts and services with **0 attack edges** (attack transitions remain deferred to M12).

---

## 12. Technology Evaluation & Dependency Decisions

| Component | Evaluated Options | Decision | Justification | Classification |
|---|---|---|---|---|
| **Local Cache Engine** | SQLite 3 vs TinyDB vs JSON files | **Standard Library `sqlite3`** | Built into Python; zero external dependencies; atomic transactions; B-Tree indexes for fast range queries. | `[PROPOSED DESIGN DECISION]` |
| **HTTP Client** | `urllib.request` vs `requests` vs `httpx` | **Standard Library `urllib.request`** | Core engine must run with zero third-party dependencies. Handles HTTPS GET, custom headers, timeouts, and SSL verification natively. | `[PROPOSED DESIGN DECISION]` |
| **Data Validation** | Standard Library `dataclasses` vs `Pydantic` | **Frozen Slotted `dataclasses`** | Consistent with existing M8–M10 architecture. Pydantic is not installed and would introduce heavy external dependencies. | `[EXISTING M8/M9/M10 CONSTRAINT]` |
| **Version Parser** | Pure Python Tokenizer vs `packaging.version` | **Pure Python Standard-Library Comparator** | `packaging` is not in standard library Python 3.14. A deterministic tokenizer ensures zero dependency installation. | `[PROPOSED DESIGN DECISION]` |

---

## 13. Testing & Offline Validation Strategy

Testing for M11 must be 100% deterministic, offline, and independent of external API availability.

### 13.1 Offline Test Fixtures (`tests/fixtures/`)
1. `tests/fixtures/vulnerability_nvd_sample.json`: Representative NVD CVE 2.0 response containing:
   - `CVE-2021-41773` (Apache HTTP Server 2.4.49 path traversal, CVSS 7.5 High, exact version).
   - `CVE-2023-48795` (OpenSSH Terrapin attack, CVSS 5.9 Medium, range-based match).
   - `CVE-2020-0601` (Windows CryptoAPI spoofing, CVSS 8.1 High, CISA KEV entry).
   - `CVE-2022-22965` (Spring Framework RCE, CVSS 9.8 Critical, complex nested configuration: Spring AND JDK >= 9).
   - `CVE-REJECTED-SAMPLE` (Withdrawn advisory).
2. `tests/fixtures/vulnerability_cisa_kev_sample.json`: Representative CISA KEV feed excerpt.
3. `tests/fixtures/vulnerability_test_cache.db`: Pre-seeded SQLite database for offline cache verification.

### 13.2 Test Suite Architecture

```text
tests/
├── test_vulnerability_models.py      # Unit tests: Cpe23Uri, NvdConfigurationNode, validation, immutability
├── test_vulnerability_version.py     # Unit tests: SemVer, patch-levels, Windows builds, distro backports, indeterminate
├── test_vulnerability_cpe.py         # Unit tests: CPE 2.3 parsing, formatting, escaping, alias mapping, ambiguity rejection
├── test_vulnerability_config_eval.py # Unit tests: Contextual inventory evaluation, nested AND/OR, negation, vulnerable vs non-vulnerable
├── test_vulnerability_cache.py       # Unit tests: SQLite schema versioning, WAL mode, atomic tx, quarantine recovery, TTL
├── test_vulnerability_correlator.py  # Unit tests: Multi-dimensional confidence, false-positive prevention, KEV enrichment
├── test_vulnerability_synthesizer.py # Unit tests: M8 Finding/Evidence generation, UUIDv4 determinism, referential integrity
└── test_vulnerability_integration.py # Integration: M9/M10 Bundle -> M11 Correlator -> Pipeline Projection
```

---

## 14. File-Level Implementation Plan (Sub-Milestones M11.1 through M11.5)

```mermaid
flowchart LR
    M111[M11.1: Models & Versioning\nmodels.py, version.py] --> M112[M11.2: CPE & Alias Mapping\ncpe.py]
    M112 --> M113[M11.3: Providers & Safe Cache\nproviders.py, cache.py]
    M113 --> M114[M11.4: Contextual Evaluator & Correlator\nconfig_eval.py, correlator.py]
    M114 --> M115[M11.5: Synthesis & Pipeline Integration\nsynthesizer.py, engine.py]
```

### Sub-Milestone M11.1: Vulnerability Data Models & Explicit Version Comparator
- **Files to Create:**
  - `src/attack_path_analyzer/vulnerability/models.py`
  - `src/attack_path_analyzer/vulnerability/version.py`
  - `tests/test_vulnerability_models.py`
  - `tests/test_vulnerability_version.py`
- **Deliverables:** `Cpe23Uri`, `NvdCpeMatch`, `NvdConfigurationNode`, `VulnerabilityRecord`, `compare_versions()`, `evaluate_version_boundary()`.
- **Exit Condition:** 100% tests passing on models, SemVer, patch-levels, Windows builds, and indeterminate handling.

### Sub-Milestone M11.2: CPE 2.3 Normalizer & Ambiguity-Aware Alias Matcher
- **Files to Create:**
  - `src/attack_path_analyzer/vulnerability/cpe.py`
  - `tests/test_vulnerability_cpe.py`
- **Deliverables:** `parse_cpe23()`, `normalize_product_to_cpe()`, `CpeDictionary`, candidate generation, and ambiguous mapping rejection.
- **Exit Condition:** 100% tests passing on CPE parsing, escaping, and ambiguity rejection.

### Sub-Milestone M11.3: Reliable SQLite Cache & Non-Destructive Recovery
- **Files to Create:**
  - `src/attack_path_analyzer/vulnerability/cache.py`
  - `src/attack_path_analyzer/vulnerability/providers.py`
  - `tests/test_vulnerability_cache.py`
  - `tests/test_vulnerability_providers.py`
  - `tests/fixtures/vulnerability_nvd_sample.json`
  - `tests/fixtures/vulnerability_cisa_kev_sample.json`
- **Deliverables:** `VulnerabilityProvider`, `OfflineFixtureProvider`, `SqliteVulnerabilityCache`, WAL mode, schema versioning, non-destructive quarantine recovery, `NvdApiProvider`.
- **Exit Condition:** 100% tests passing on cache transactions, TTL, corruption quarantine, and offline fixtures.

### Sub-Milestone M11.4: Full Contextual Configuration Evaluator & Correlation Engine
- **Files to Create:**
  - `src/attack_path_analyzer/vulnerability/config_eval.py`
  - `src/attack_path_analyzer/vulnerability/correlator.py`
  - `tests/test_vulnerability_config_eval.py`
  - `tests/test_vulnerability_correlator.py`
- **Deliverables:** `evaluate_nvd_configuration()`, `VulnerabilityCorrelator`, contextual inventory evaluation, multi-dimensional confidence scoring, CISA KEV enrichment.
- **Exit Condition:** 100% tests passing on contextual evaluation across software and OS prerequisites, nested AND/OR evaluation, negation, and false-positive prevention.

### Sub-Milestone M11.5: Finding Synthesis, Assessment Pipeline Integration & Orchestration
- **Files to Create:**
  - `src/attack_path_analyzer/vulnerability/synthesizer.py`
  - `src/attack_path_analyzer/vulnerability/engine.py`
  - `tests/test_vulnerability_integration.py`
- **Files to Modify:**
  - `src/attack_path_analyzer/vulnerability/__init__.py`
  - `src/attack_path_analyzer/__init__.py`
- **Deliverables:** `run_vulnerability_correlation()`, `synthesize_findings_bundle()`.
- **Exit Condition:** 100% tests passing across full repository (all 653 existing tests + new M11 tests).

---

## 15. Architectural Decision Records (ADRs)

| ADR ID | Decision Title | Status | Classification | Core Decision |
|---|---|---|---|---|
| **ADR-M11-1** | Standard-Library Core & SQLite | Approved | `[PROPOSED DESIGN DECISION]` | Implement M11 core, cache, and HTTP requests using Python standard library (`sqlite3`, `urllib.request`). Require zero external third-party dependencies. |
| **ADR-M11-2** | Strict Finding-to-Transition Separation | Approved | `[SPECIFICATION REQUIREMENT]` | M11 generates Level 3 `Finding` entities only. Synthesis of Level 4 `AttackTransition` entities is strictly prohibited and deferred to M12. |
| **ADR-M11-3** | Mandatory Version Requirement for CVEs | Approved | `[SPECIFICATION REQUIREMENT]` | Software observations lacking version data will not generate version-specific CVE findings, preventing spurious false positives. |
| **ADR-M11-4** | Offline-First Architecture | Approved | `[SPECIFICATION REQUIREMENT]` | Automated tests and default CLI workflows execute against local SQLite cache and offline JSON fixtures without live internet access. |
| **ADR-M11-5** | Deterministic UUIDv4 Generation | Approved | `[EXISTING M8/M9/M10 CONSTRAINT]` | Findings and advisory evidence IDs are generated via deterministic SHA-256 namespace hashing with forced RFC UUIDv4 variant bits. |
| **ADR-M11-6** | Full Contextual Configuration Tree Evaluation | Approved | `[PROPOSED DESIGN DECISION]` | Evaluate contextual criteria (`vulnerable=False`) across the entire inventory (software, OS, hardware). Missing context yields `INDETERMINATE`. Never flatten configurations. |
| **ADR-M11-7** | Ambiguity Rejection | Approved | `[PROPOSED DESIGN DECISION]` | Ambiguous software product mappings fail closed; multiple candidates are evaluated without arbitrary selection. |
| **ADR-M11-8** | Indeterminate Version Safety | Approved | `[PROPOSED DESIGN DECISION]` | Unparseable or backported version formats evaluate to `INDETERMINATE` and are prohibited from generating confirmed findings. |
| **ADR-M11-9** | Non-Destructive Corruption Quarantine | Approved | `[PROPOSED DESIGN DECISION]` | Database corruption halts writes, preserves the original file via timestamped quarantine, logs a diagnostic event, and requires explicit operational recovery. |
| **ADR-M11-10**| Four-Layer Assurance & Advisory Lifecycle | Approved | `[PROPOSED DESIGN DECISION]` | Distinguish integrity, transport security, source identity, and authenticity. Propagate REJECTED, stale, and unavailable advisory states explicitly without conflating upstream advisory revocation with operator/assessment verification status. |

---

## 16. Technical Risk Matrix & Revised Acceptance Criteria

### 16.1 Technical Risk Matrix
| Risk ID | Description | Severity | Likelihood | Mitigation Strategy |
|---|---|---|---|---|
| **R-M11-1** | NVD API rate limits (5 req/30s) stall assessment | High | High | Primary data access via local SQLite cache; live fetch is opt-in and rate-limited. |
| **R-M11-2** | Non-standard version formats cause comparison errors | Medium | Medium | Explicit version family parsers with graceful `INDETERMINATE` fallback preventing false matches. |
| **R-M11-3** | Incomplete software names create spurious matches | High | Medium | Strict alias dictionary; reject matching generic names lacking vendor qualification. |
| **R-M11-4** | Database corruption causes unrecoverable data loss | High | Low | Non-destructive quarantine archive, diagnostic event logging, and degraded read-only fallback. |
| **R-M11-5** | Distro-backported security patches cause false positives | High | High | Classify distro revisions as `INDETERMINATE_BACKPORT`, suppressing unverified CVE matches. |
| **R-M11-6** | Missing contextual prerequisites cause false positives | High | High | Full assessment inventory evaluation; missing context produces `INDETERMINATE` rather than satisfied. |

### 16.2 Revised Acceptance Criteria for M11
- [ ] **AC-M11.1 (Data Models):** Intermediate models are immutable, slotted, and strictly validated.
- [ ] **AC-M11.2 (Version Comparator):** Version comparison handles SemVer, patch levels, Windows builds, and CalVer correctly; returns `INDETERMINATE` for unparseable or distro-backported strings.
- [ ] **AC-M11.3 (CPE 2.3 & Ambiguity):** CPE 2.3 parsing supports character escaping (`\:`); rejects ambiguous mappings rather than arbitrarily selecting one.
- [ ] **AC-M11.4 (Contextual Configuration Evaluator):** Correctly evaluates nested configuration nodes with AND/OR operators, negation, and contextual criteria across the full assessment inventory (software, OS, hardware). Missing context strictly yields `INDETERMINATE`.
- [ ] **AC-M11.5 (Multi-Dimensional Confidence):** Evaluates product, version, configuration, and evidence quality independently before mapping to `ConfidenceLevel`; sets `VerificationStatus.UNVERIFIED`.
- [ ] **AC-M11.6 (Advisory Provenance & Integrity):** Advisory `Evidence` records store source provenance, publication/retrieval timestamps, SHA-256 digest, and raw payload without schema duplication. Acknowledges SHA-256 establishes integrity, not authenticity.
- [ ] **AC-M11.7 (Non-Destructive Cache Recovery):** Detects corruption, halts writes, preserves original file via timestamped quarantine, logs diagnostic event, and requires explicit operational recovery before rebuilding.
- [ ] **AC-M11.8 (Advisory Lifecycle Management):** Updates REJECTED CVEs to withdrawn status in cache; handles stale records with confidence degradation; preserves delta sync records; strictly decouples upstream advisory revocation from finding verification status.
- [ ] **AC-M11.9 (Offline Execution):** Complete correlation workflow executes 100% offline using bundled JSON fixtures.
- [ ] **AC-M11.10 (Epistemological Separation):** M11 synthesizes valid Level 3 `Finding` records. Zero `AttackTransition` records are generated.
- [ ] **AC-M11.11 (Referential Integrity):** All enriched bundles pass `validate_security_records()` with zero errors.
- [ ] **AC-M11.12 (Full Regression):** All 653 existing tests continue to pass with 100% success.
- [ ] **AC-M11.13 (Code Quality):** Code passes `compileall`, `git diff --check`, and contains comprehensive docstrings and type hints.

---
*End of Milestone 11 Architecture Analysis and Implementation Plan.*
