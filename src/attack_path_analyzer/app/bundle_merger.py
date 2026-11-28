"""Safe composition of M9/M10 output bundles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from ..security_models import validate_security_records
from ..security_serialization import (
    LoadedAssessmentBundle,
    load_assessment_bundle,
)


class BundleMergeError(ValueError):
    """Raised when assessment outputs cannot be safely combined."""


def _record_id(record: object) -> str:
    for name in ("record_id", "observation_id", "evidence_id", "finding_id", "transition_id"):
        value = getattr(record, name, None)
        if isinstance(value, str):
            return value
    raise BundleMergeError(f"record {type(record).__name__} has no stable identifier")


def _as_loaded_bundle(value: object) -> LoadedAssessmentBundle:
    if isinstance(value, LoadedAssessmentBundle):
        return value
    if isinstance(value, Mapping):
        if "serialization_schema_version" in value:
            return load_assessment_bundle(dict(value))
        required = {"assessment", "assets", "hosts", "services", "observations", "evidence", "findings", "transitions"}
        if required.issubset(value):
            assessment = value["assessment"]
            records = {name: tuple(value[name]) for name in required if name != "assessment"}
            validate_security_records(assessment=assessment, **records)
            return LoadedAssessmentBundle(
                assessment=assessment,
                serialization_schema_version="1.0",
                input_schema_version=str(value.get("input_schema_version", "1.0")),
                domain_schema_version=assessment.domain_schema_version,
                report_schema_version=str(value.get("report_schema_version", "1.0")),
                **records,
            )
    # DiscoveryBundle intentionally has the same domain record surface but a
    # different wrapper.  Using its public attributes preserves the M9 output
    # without converting or inventing records.
    names = ("assessment", "assets", "hosts", "services", "observations", "evidence", "findings", "transitions")
    if all(hasattr(value, name) for name in names):
        assessment = value.assessment
        records = {name: tuple(getattr(value, name)) for name in names if name != "assessment"}
        validate_security_records(assessment=assessment, **records)
        return LoadedAssessmentBundle(
            assessment=assessment,
            assets=records["assets"],
            hosts=records["hosts"],
            services=records["services"],
            observations=records["observations"],
            evidence=records["evidence"],
            findings=records["findings"],
            transitions=records["transitions"],
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version=assessment.domain_schema_version,
            report_schema_version="1.0",
        )
    raise TypeError(
        "bundle must be a LoadedAssessmentBundle, DiscoveryBundle, or compatible mapping"
    )


def _merge_records(bundles: Iterable[LoadedAssessmentBundle], field_name: str) -> tuple[Any, ...]:
    by_id: dict[str, Any] = {}
    for bundle in bundles:
        for record in getattr(bundle, field_name):
            identifier = _record_id(record)
            existing = by_id.get(identifier)
            if existing is not None:
                if existing != record:
                    raise BundleMergeError(
                        f"conflicting {field_name} record '{identifier}'"
                    )
                # An identical record from two compatible collectors is safe
                # to retain once; this avoids duplicate IDs in the canonical bundle.
                continue
            by_id[identifier] = record
    return tuple(by_id[key] for key in sorted(by_id))


@dataclass(frozen=True, slots=True)
class BundleMergeResult:
    """Optional diagnostics for callers that need provenance summaries."""

    bundle: LoadedAssessmentBundle
    source_count: int
    source_names: tuple[str, ...] = ()


class BundleMerger:
    """Merge validated M9/M10 records without weakening domain validation."""

    _RECORD_FIELDS = (
        "assets", "hosts", "services", "observations", "evidence", "findings", "transitions"
    )

    def merge(
        self,
        *bundles: object,
        discovery_bundle: object | None = None,
        host_bundle: object | None = None,
    ) -> LoadedAssessmentBundle:
        if discovery_bundle is not None:
            bundles = bundles + (discovery_bundle,)
        if host_bundle is not None:
            bundles = bundles + (host_bundle,)
        if not bundles:
            raise BundleMergeError("at least one assessment output is required")
        loaded = tuple(_as_loaded_bundle(item) for item in bundles)
        assessment = loaded[0].assessment
        for item in loaded[1:]:
            if item.assessment.record_id != assessment.record_id:
                raise BundleMergeError(
                    "assessment outputs are incompatible: assessment IDs differ "
                    f"('{assessment.record_id}' != '{item.assessment.record_id}')"
                )
            if item.assessment != assessment:
                raise BundleMergeError(
                    f"assessment metadata conflicts for '{assessment.record_id}'"
                )
        records = {field: _merge_records(loaded, field) for field in self._RECORD_FIELDS}
        validate_security_records(assessment=assessment, **records)
        versions = {
            field: tuple(getattr(item, field) for item in loaded)
            for field in ("input_schema_version", "report_schema_version", "domain_schema_version")
        }
        input_version = versions["input_schema_version"][0]
        report_version = versions["report_schema_version"][0]
        domain_version = versions["domain_schema_version"][0]
        if any(version != input_version for version in versions["input_schema_version"]):
            raise BundleMergeError("assessment outputs use different input schema versions")
        if any(version != report_version for version in versions["report_schema_version"]):
            raise BundleMergeError("assessment outputs use different report schema versions")
        if any(version != domain_version for version in versions["domain_schema_version"]):
            raise BundleMergeError("assessment outputs use different domain schema versions")
        serialization_versions = tuple(item.serialization_schema_version for item in loaded)
        if any(version != serialization_versions[0] for version in serialization_versions):
            raise BundleMergeError("assessment outputs use different serialization schema versions")
        return LoadedAssessmentBundle(
            assessment=assessment,
            serialization_schema_version=loaded[0].serialization_schema_version,
            input_schema_version=input_version,
            domain_schema_version=domain_version,
            report_schema_version=report_version,
            **records,
        )

    def merge_with_metadata(self, *bundles: object) -> BundleMergeResult:
        result = self.merge(*bundles)
        names: list[str] = []
        for item in bundles:
            source = getattr(item, "source", None) or getattr(item, "adapter", None)
            if isinstance(source, str):
                names.append(source)
        return BundleMergeResult(result, len(bundles), tuple(sorted(set(names))))

    def merge_discovery_and_host(self, discovery_bundle: object, host_bundle: object) -> LoadedAssessmentBundle:
        return self.merge(discovery_bundle=discovery_bundle, host_bundle=host_bundle)

    __call__ = merge


__all__ = ["BundleMergeError", "BundleMergeResult", "BundleMerger"]
