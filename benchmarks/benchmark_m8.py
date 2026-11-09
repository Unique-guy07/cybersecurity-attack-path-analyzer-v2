"""Reproducible M8 construction, validation, and projection benchmark.

Run from the repository root with ``python benchmarks/benchmark_m8.py``.
NFR-4 is measured at construction plus validation for 1,000 Asset records.
Supporting Host and AttackTransition records are also included in the timed
workload and reported separately; projection timings are independent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from time import perf_counter
from uuid import uuid4

# Allow direct execution from the repository root or from any working directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.attack_path_analyzer import (
    Asset,
    Assessment,
    AttackTransition,
    GraphProjection,
    Host,
    ProjectionGranularity,
    validate_security_records,
)
def main() -> None:
    count = 1000
    started = perf_counter()
    now = datetime.now(timezone.utc)
    assessment_id = str(uuid4())
    assessment = Assessment(
        record_id=assessment_id,
        name="NFR-4 benchmark",
        authorization_scope=("benchmark",),
        operator="benchmark",
        created_at=now,
    )
    assets = tuple(
        Asset(
            record_id=str(uuid4()),
            assessment_id=assessment_id,
            asset_type="host",
            display_name=f"host-{index}",
        )
        for index in range(count)
    )
    hosts = tuple(
        Host(
            record_id=str(uuid4()),
            assessment_id=assessment_id,
            asset_id=asset.record_id,
            hostname=asset.display_name,
        )
        for asset in assets
    )
    transitions = tuple(
        AttackTransition(
            transition_id=str(uuid4()),
            assessment_id=assessment_id,
            source_asset_id=assets[index].record_id,
            target_asset_id=assets[index + 1].record_id,
            label="benchmark-link",
        )
        for index in range(count - 1)
    )
    construction_ms = (perf_counter() - started) * 1000

    started = perf_counter()
    validate_security_records(
        assessment,
        assets=assets,
        hosts=hosts,
        services=(),
        observations=(),
        evidence=(),
        findings=(),
        transitions=transitions,
    )
    validation_ms = (perf_counter() - started) * 1000

    started = perf_counter()
    simple = GraphProjection.project(
        assessment,
        assets=assets,
        hosts=hosts,
        transitions=transitions,
        granularity=ProjectionGranularity.HOST,
    )
    simple_ms = (perf_counter() - started) * 1000

    started = perf_counter()
    multi = simple.to_multigraph()
    multigraph_ms = (perf_counter() - started) * 1000

    print(f"records: assets={len(assets)} transitions={len(transitions)}")
    print(f"records: assessments=1 hosts={len(hosts)}")
    print(f"nfr_core_asset_records={len(assets)} total_timed_records={1 + len(assets) + len(hosts) + len(transitions)}")
    print(f"simple: nodes={simple.graph.vertex_count} edges={simple.graph.edge_count}")
    print(f"multigraph: nodes={multi.vertex_count} edges={multi.edge_count}")
    print(f"construction_ms={construction_ms:.3f}")
    print(f"validation_ms={validation_ms:.3f}")
    print(f"construction_plus_validation_ms={construction_ms + validation_ms:.3f}")
    print(f"simple_projection_ms={simple_ms:.3f}")
    print(f"multigraph_projection_ms={multigraph_ms:.3f}")


if __name__ == "__main__":
    main()
