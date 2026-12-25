

import argparse
import json
import random
import os
from datetime import datetime, timezone
from pathlib import Path

from datetime import date, timedelta

from pipelines.ingest_nvd_kev import (
    fetch_nvd_cves,
    fetch_cisa_kev,
    save_raw_json,
)

from pipelines.bronze_silver_gold import (
    normalize_nvd_cve,
    normalize_kev_record,
    parse_timestamp,
    load_prepared_data,
)

from pipelines.synthetic_data import (
    generate_synthetic_cves,
    generate_assets,
    generate_findings,
    validate_generated_data,
)

def get_nvd_api_key():
    api_key = os.getenv("NVD_API_KEY")

    if api_key:
        return api_key

    env_file = Path(".env")

    if not env_file.exists():
        return None

    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("NVD_API_KEY="):
            value = line.split("=", 1)[1].strip()
            return value.strip('"').strip("'") or None

    return None

def parse_args():
    parser = argparse.ArgumentParser(
        description="Run the PatchPriority data pipeline"
    )

    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cves-count", type=int, default=1000)
    parser.add_argument("--assets-count", type=int, default=500)
    parser.add_argument("--findings-count", type=int, default=10000)
    parser.add_argument("--years", type=int, default=2)
    parser.add_argument("--skip-nvd", action="store_true")
    parser.add_argument("--use-saved-raw", action="store_true")

    parser.add_argument(
        "--replace-findings",
        action="store_true",
        help="Replace existing findings before loading new findings",
    )

    parser.add_argument(
    "--nvd-raw-file",
    type=Path,
    default=Path("data/bronze/raw/nvd_test_7days.json"),
    )

    parser.add_argument(
        "--kev-raw-file",
        type=Path,
        default=Path("data/bronze/raw/kev_test.json"),
    )

    parser.add_argument("--nvd-delay", type=float, default=6.0)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/synthetic"),
    )

    return parser.parse_args()


def run_live_ingestion(args):
    from uuid import uuid4

    reference_time = datetime.now(timezone.utc)

    if args.use_saved_raw:
        print("Loading saved NVD and KEV data...")

        raw_cves = json.loads(
            args.nvd_raw_file.read_text(
                encoding="utf-8"
            )
        )

        raw_kev = json.loads(
            args.kev_raw_file.read_text(
                encoding="utf-8"
            )
        )

    else:
        start_date = reference_time - timedelta(days=args.years * 365)
        api_key = get_nvd_api_key()

        if not api_key and args.nvd_delay < 6:
            raise ValueError(
                "Without NVD API key, delay must be at least 6 seconds"
            )

        print("Fetching NVD CVEs...")

        raw_cves = fetch_nvd_cves(
            start_date=start_date,
            end_date=reference_time,
            api_key=api_key,
            delay=args.nvd_delay,
        )

        print("Fetching CISA KEV catalog...")
        raw_kev = fetch_cisa_kev()

        save_raw_json(raw_cves, "nvd_cves.json")
        save_raw_json(raw_kev, "cisa_kev.json")

    cves = []

    for record in raw_cves:
        cve = normalize_nvd_cve(record)
        cve["published_at"] = parse_timestamp(
            cve["published_at"]
        )
        cves.append(cve)

    if not cves:
        raise RuntimeError("NVD returned no CVE records")

    if args.assets_count <= 0:
        raise ValueError("assets-count must be positive")

    if args.findings_count <= 0:
        raise ValueError("findings-count must be positive")

    max_findings = len(cves) * args.assets_count

    if args.findings_count > max_findings:
        raise ValueError(
            f"Requested {args.findings_count} findings, "
            f"but maximum possible is {max_findings}"
        )

    cve_ids = {cve["cve_id"] for cve in cves}

    kev_records = []

    for record in raw_kev.get("vulnerabilities", []):
        kev = normalize_kev_record(record)

        if kev["cve_id"] not in cve_ids:
            continue

        kev["date_added"] = date.fromisoformat(kev["date_added"])
        kev["due_date"] = date.fromisoformat(kev["due_date"])

        kev_records.append(kev)

    rng = random.Random(args.seed)
    assets = generate_assets(args.assets_count, rng)

    findings = generate_findings(
        assets, cves, args.findings_count, rng, reference_time
    )

    run_id = str(uuid4())

    result = load_prepared_data(
        cves,
        kev_records,
        assets,
        findings,
        run_id,
        replace_findings=args.replace_findings,
    )

    print("Live NVD + KEV pipeline completed")
    print(result)

    return result

def generate_and_save_data(args):
    rng = random.Random(args.seed)

    reference_time = datetime(
        2026, 12, 16, tzinfo=timezone.utc
    )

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

    if not validation["passed"]:
        raise RuntimeError(
            f"Synthetic data validation failed: {validation}"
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

    return {
        "cves": len(cves),
        "assets": len(assets),
        "findings": len(findings),
        "validation": validation["passed"],
        "output_dir": str(args.output_dir),
    }


def main():
    args = parse_args()

    if args.years <= 0:
        raise ValueError("--years must be positive")

    if args.nvd_delay < 0:
        raise ValueError("--nvd-delay cannot be negative")

    if args.skip_nvd:
        print("Running synthetic data pipeline...")

        result = generate_and_save_data(args)

        print("Synthetic data generation completed")
        print(result)

        from pipelines.bronze_silver_gold import run_silver_gold

        database_result = run_silver_gold(args.output_dir)

        print("Silver-to-Gold pipeline completed")
        print(database_result)

    else:
        run_live_ingestion(args)


if __name__ == "__main__":
    main()
