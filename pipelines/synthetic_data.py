import random
from datetime import datetime, timedelta, timezone

import itertools
from datetime import timedelta

import argparse
import json
from pathlib import Path


def generate_synthetic_cves(
    count: int,
    rng: random.Random,
    reference_time: datetime,
) -> list[dict]:

    if count <= 0:
        raise ValueError("CVEs count must be greater than zero")

    cves = []

    for i in range(1, count + 1):
        published_at = reference_time - timedelta(
            days=rng.randint(0, 730)
        )

        cve = {
            "cve_id": f"CVE-2026-{10000 + i}",
            "published_at": published_at,
            "description": (
                f"Synthetic security vulnerability number {i}"
            ),
            "cvss_v31_score": round(
                rng.uniform(1.0, 10.0), 1
            ),
            "cpe_products": [],
        }

        cves.append(cve)

    return cves


def generate_assets(
    count: int,
    rng: random.Random,
) -> list[dict]:

    if count <= 0:
        raise ValueError("Assets count must be greater than zero")

    environments = ["production", "staging", "development"]
    criticalities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    assets = []

    for i in range(1, count + 1):
        asset = {
            "asset_id": f"ASSET-{i:04d}",
            "hostname": f"server-{i:04d}.example.com",
            "environment": rng.choice(environments),
            "criticality": rng.choice(criticalities),
            "internet_facing": rng.choice([True, False]),
            "maintenance_windows": [],
        }

        assets.append(asset)

    return assets


def generate_findings(
    assets: list[dict],
    cves: list[dict],
    count: int,
    rng: random.Random,
    reference_time: datetime,
) -> list[dict]:

    if not assets:
        raise ValueError("Assets list cannot be empty")

    if not cves:
        raise ValueError("CVEs list cannot be empty")

    if count <= 0:
        raise ValueError("Findings count must be greater than zero")

    possible_pairs = list(
        itertools.product(
            [cve["cve_id"] for cve in cves],
            [asset["asset_id"] for asset in assets],
        )
    )

    if count > len(possible_pairs):
        raise ValueError(
            f"Cannot generate {count} unique findings. "
            f"Maximum possible: {len(possible_pairs)}"
        )

    selected_pairs = rng.sample(possible_pairs, count)

    statuses = ["OPEN", "IN_PROGRESS", "PATCHED", "WAIVED"]

    findings = []

    for i, (cve_id, asset_id) in enumerate(selected_pairs, start=1):
        detected_at = reference_time - timedelta(
            days=rng.randint(0, 365)
        )

        finding = {
            "finding_id": f"FINDING-{i:06d}",
            "cve_id": cve_id,
            "asset_id": asset_id,
            "status": rng.choice(statuses),
            "detected_at": detected_at,
            "sla_due_at": None,
        }

        findings.append(finding)

    return findings


def validate_generated_data(
    assets: list[dict],
    cves: list[dict],
    findings: list[dict],
) -> dict:

    asset_ids = {asset["asset_id"] for asset in assets}
    cve_ids = {cve["cve_id"] for cve in cves}

    invalid_asset_references = 0
    invalid_cve_references = 0

    finding_ids = []
    finding_pairs = []

    for finding in findings:
        asset_id = finding.get("asset_id")
        cve_id = finding.get("cve_id")

        if asset_id not in asset_ids:
            invalid_asset_references += 1

        if cve_id not in cve_ids:
            invalid_cve_references += 1

        finding_ids.append(finding.get("finding_id"))
        finding_pairs.append((cve_id, asset_id))

    duplicate_finding_ids = (
        len(finding_ids) - len(set(finding_ids))
    )

    duplicate_cve_asset_pairs = (
        len(finding_pairs) - len(set(finding_pairs))
    )

    passed = all(
        count == 0
        for count in [
            invalid_asset_references,
            invalid_cve_references,
            duplicate_finding_ids,
            duplicate_cve_asset_pairs,
        ]
    )

    return {
        "passed": passed,
        "invalid_asset_references": invalid_asset_references,
        "invalid_cve_references": invalid_cve_references,
        "duplicate_finding_ids": duplicate_finding_ids,
        "duplicate_cve_asset_pairs": duplicate_cve_asset_pairs,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic vulnerability data"
    )

    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cves-count", type=int, default=1000)
    parser.add_argument("--assets-count", type=int, default=500)
    parser.add_argument("--findings-count", type=int, default=10000)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/synthetic"),
    )

    args = parser.parse_args()

    rng = random.Random(args.seed)
    reference_time = datetime(2026, 12, 16, tzinfo=timezone.utc)

    cves = generate_synthetic_cves(
        args.cves_count, rng, reference_time
    )
    assets = generate_assets(args.assets_count, rng)
    findings = generate_findings(
        assets,
        cves,
        args.findings_count,
        rng,
        reference_time,
    )

    validation = validate_generated_data(
        assets, cves, findings
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)

    datasets = {
        "cves": cves,
        "assets": assets,
        "findings": findings,
    }

    for name, records in datasets.items():
        output_file = args.output_dir / f"{name}.json"

        with output_file.open("w", encoding="utf-8") as file:
            json.dump(
                records,
                file,
                indent=2,
                default=lambda value: (
                    value.isoformat()
                    if isinstance(value, datetime)
                    else str(value)
                ),
            )

    print("Synthetic data generation completed")
    print("Seed:", args.seed)
    print("CVEs:", len(cves))
    print("Assets:", len(assets))
    print("Findings:", len(findings))
    print("Validation:", validation["passed"])
    print("Output directory:", args.output_dir)

    if not validation["passed"]:
        raise RuntimeError("Generated data validation failed")


if __name__ == "__main__":
    main()