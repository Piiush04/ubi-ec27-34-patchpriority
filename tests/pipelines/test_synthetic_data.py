
import random
from datetime import UTC, datetime

import pytest

from pipelines.synthetic_data import (
    generate_assets,
    generate_findings,
    generate_synthetic_cves,
    validate_generated_data,
)

REFERENCE_TIME = datetime(2026, 12, 16, tzinfo=UTC)


def generate_dataset(seed=42):
    rng = random.Random(seed)

    cves = generate_synthetic_cves(100, rng, REFERENCE_TIME)
    assets = generate_assets(50, rng)
    findings = generate_findings(
        assets,
        cves,
        500,
        rng,
        REFERENCE_TIME,
    )

    return cves, assets, findings


def test_generates_expected_number_of_records():
    cves, assets, findings = generate_dataset()

    assert len(cves) == 100
    assert len(assets) == 50
    assert len(findings) == 500


def test_same_seed_generates_identical_data():
    first = generate_dataset(seed=42)
    second = generate_dataset(seed=42)

    assert first == second


def test_different_seeds_generate_different_data():
    first = generate_dataset(seed=42)
    second = generate_dataset(seed=99)

    assert first != second


def test_generated_data_passes_validation():
    cves, assets, findings = generate_dataset()

    result = validate_generated_data(assets, cves, findings)

    assert result["passed"] is True
    assert result["invalid_asset_references"] == 0
    assert result["invalid_cve_references"] == 0
    assert result["duplicate_finding_ids"] == 0
    assert result["duplicate_cve_asset_pairs"] == 0


def test_findings_have_unique_cve_asset_pairs():
    _,_, findings = generate_dataset()

    pairs = [
        (finding["cve_id"], finding["asset_id"])
        for finding in findings
    ]

    assert len(pairs) == len(set(pairs))


def test_empty_assets_are_rejected():
    rng = random.Random(42)
    cves = generate_synthetic_cves(10, rng, REFERENCE_TIME)

    with pytest.raises(ValueError):
        generate_findings([], cves, 5, rng, REFERENCE_TIME)


def test_empty_cves_are_rejected():
    rng = random.Random(42)
    assets = generate_assets(10, rng)

    with pytest.raises(ValueError):
        generate_findings(assets, [], 5, rng, REFERENCE_TIME)


def test_too_many_findings_are_rejected():
    rng = random.Random(42)
    cves = generate_synthetic_cves(2, rng, REFERENCE_TIME)
    assets = generate_assets(2, rng)

    with pytest.raises(ValueError):
        generate_findings(
            assets,
            cves,
            5,
            rng,
            REFERENCE_TIME,
        )


def test_validator_detects_invalid_asset_reference():
    cves, assets, findings = generate_dataset()

    findings[0]["asset_id"] = "NONEXISTENT-ASSET"

    result = validate_generated_data(assets, cves, findings)

    assert result["passed"] is False
    assert result["invalid_asset_references"] == 1
