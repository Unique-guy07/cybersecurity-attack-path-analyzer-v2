# M10 Final Verification Report

## Status

M10.1 through M10.5 are implemented against the existing M8/M9 contracts.
Live collection is Windows-first and automated simulation is fully offline.

## Public APIs

`attack_path_analyzer.host_assessment` exports immutable validated models:
`CollectionMode`, `HostAssessmentConfig`, `SystemIdentity`,
`NetworkInterfaceInfo`, `SoftwarePackage`, `SystemServiceInfo`,
`HardwareMetrics`, `AccountPrivilegeInfo`, and `RawSystemArtifact`.
It also exports `HostAssessmentAdapter`, `SimulatedSystemAdapter`,
`WindowsSystemAdapter`, `synthesize_host_assessment_bundle()`,
`HostAssessmentRun`, and `run_host_assessment()`.

## Integration and safety

Collected records are checked with `validate_security_records()`, serialized
through the canonical M8 envelope, deserialized, and processed by the existing
pipeline. M10 emits no Findings or AttackTransitions.

The Windows collector uses IP Helper for interface enumeration and SCM queries
for runtime service state. Registry service data is configuration only.
Service-to-port records require explicit listening-port evidence in the
normalized artifact.

Only sanitized metadata is collected: no passwords, password hashes, tokens,
private keys, environment variables, process command lines, user documents, or
remote/network scanning. Account identity and elevation are non-secret
metadata; elevation is not substituted for M8 authentication semantics.

## Verification

- Baseline before M10: 642 tests passed.
- M10-focused tests: 11 passed.
- Full suite after M10 corrections: **653 tests passed**.
- `python -m compileall -q main.py src tests`: passed.
- `git diff --check`: passed.
- Public package import and CLI checks: passed.

## Limitations

Live Windows collection requires Windows APIs and suitable read permissions.
Unavailable registry, IP Helper, or SCM data is omitted or marked unknown
rather than inferred. Linux and macOS live collectors are not implemented;
they remain supported through offline normalized fixtures. Vulnerability
identification and attack-transition generation remain deferred.
