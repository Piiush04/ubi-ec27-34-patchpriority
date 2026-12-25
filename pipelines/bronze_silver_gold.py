import os
import math
import psycopg
import json
from psycopg import Connection
from collections import Counter
from uuid import uuid5, NAMESPACE_URL
from psycopg.types.json import Jsonb
from pipelines.risk_score import calculate_risk_score
from pathlib import Path
from datetime import datetime
from datetime import datetime, timezone

def load_json_file(file_path: Path) -> list[dict]:
    if not file_path.exists():
        raise FileNotFoundError(
            f"Data file not found: {file_path}"
        )
    with file_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError(
            f"Expected a list in {file_path}"
        )

    if not all(isinstance(record, dict) for record in data):
        raise ValueError(
            f"Every record must be a dictionary in {file_path}"
        )

    return data

def prepare_synthetic_data(cves, assets, findings):
    prepared_cves = []
    for cve in cves:
        record = cve.copy()
        record["published_at"] = parse_timestamp(
            record.get("published_at")
        )
        prepared_cves.append(record)

    prepared_findings = []
    for finding in findings:
        record = finding.copy()
        record["detected_at"] = parse_timestamp(
            record.get("detected_at")
        )
        prepared_findings.append(record)

    return prepared_cves, assets, prepared_findings

def parse_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise TypeError("Timestamp must be a string")

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed

def get_database_url() -> str:
    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError(
            "DATABASE_URL environment variable is not configured"
        )

    return database_url


def get_connection() -> Connection:
    database_url = get_database_url()

    return psycopg.connect(database_url)


def extract_cpe_from_node(node: dict) -> list[str]:
    cpe_products = []

    for match in node.get("cpeMatch",[]):
        criteria = match.get("criteria")

        if criteria:
            cpe_products.append(criteria)

    for child in node.get("children",[]):
        cpe_products.extend(
            extract_cpe_from_node(child)
        )

    return cpe_products

def extract_cpe_products(cve: dict) -> list[str]:
    cpe_products = []

    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            cpe_products.extend(
                extract_cpe_from_node(node)
            )

    return list(dict.fromkeys(cpe_products))


def normalize_nvd_cve(record: dict) -> dict:
    cve = record.get("cve", {})

    cve_id = cve.get("id")

    if not cve_id:
        raise ValueError("NVD record is missing CVE ID")

    descriptions = cve.get("descriptions", [])

    description = next(
        (
            item.get("value", "")
            for item in descriptions
            if item.get("lang") == "en"
        ),
        "",
    )

    metrics = cve.get("metrics", {})
    cvss_score = None

    cvss_metrics = metrics.get("cvssMetricV31", [])

    if cvss_metrics:
        cvss_score = cvss_metrics[0].get(
            "cvssData",{}
        ).get("baseScore")

    return {
        "cve_id": cve_id,
        "published_at": cve.get("published"),
        "description": description or "No description available",
        "cvss_v31_score": cvss_score,
        "cpe_products": extract_cpe_products(cve),
    }


def normalize_kev_record(record: dict) -> dict:
    cve_id = record.get("cveID")

    if not cve_id:
        raise ValueError("KEV record is missing CVE ID")

    ransomware_status = record.get(
        "knownRansomwareCampaignUse", "Unknown"
    )

    return {
        "cve_id": cve_id,
        "date_added": record.get("dateAdded"),
        "due_date": record.get("dueDate"),
        "required_action": record.get("requiredAction", ""),
        "known_ransomware_use": ransomware_status == "Known",
    }


def check_cve_id_uniqueness(cves: list[dict]) -> dict:
    cve_ids = [
        cve["cve_id"]
        for cve in cves
        if cve.get("cve_id")
    ]

    counts = Counter(cve_ids)

    duplicates = {
        cve_id: count
        for cve_id, count in counts.items()
        if count > 1
    }

    failed_count = len(duplicates)

    return {
        "check_name": "cve_id_uniqueness",
        "passed": failed_count == 0,
        "failed_count": failed_count,
        "details": str(duplicates),
    }


def check_cvss_validity(cves: list[dict]) -> dict:
    failed_count =0

    for cve in cves:
        score = cve.get("cvss_v31_score")

        if score is None:
            continue

        if(
            isinstance(score,bool)
            or not isinstance(score, (int,float))
            or not math.isfinite(score)
            or not 0.0 <= score <= 10.0
        ): 
            failed_count += 1

    return {
        "check_name" : "cvss_validity",
        "passed": failed_count == 0,
        "failed_count": failed_count,
        "details": f"{failed_count} CVE records have invalid CVSS scores"
    }

def check_cve_description_completeness(cves: list[dict]) -> dict:
    failed_count = 0

    for cve in cves: 
        description = cve.get("description")

        if (
            not isinstance(description, str)
            or not description.strip()
            or description.strip().lower() == "no description available"
        ):
            failed_count += 1

    return {
        "check_name": "cve_description_completeness",
        "passed": failed_count == 0,
        "failed_count": failed_count,
        "details": (
            f"{failed_count} CVE records have missing or placeholder descriptions"
        ),
    }


def check_kev_references(kev_records: list[dict], cves: list[dict]) -> dict:
    cve_ids = {
        cve["cve_id"]
        for cve in cves
        if cve.get("cve_id")
    }

    failed_count = sum(
        1
        for kev in kev_records
        if kev.get("cve_id") not in cve_ids
    )

    return {
        "check_name": "kev_references",
        "passed": failed_count ==0,
        "failed_count": failed_count,
        "details": (
            f"{failed_count} KEV records reference unkown CVE IDs"
        ),
    }


def check_asset_criticality(assets: list[dict]) -> dict:
    valid_levels = {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    }

    failed_count = sum(
        1
        for asset in assets
        if asset.get("criticality") not in valid_levels
    )


    return {
        "check_name": "asset_criticality_validity",
        "passed": failed_count ==0,
        "failed_count": failed_count,
        "details": (
            f"{failed_count} assets have invalid criticality values"
        ),
    }



def check_finding_references(
        findings: list[dict],
        cves: list[dict],
        assets: list[dict]
) -> dict:
    cve_ids = {
        cve["cve_id"]
        for cve in cves
        if cve.get("cve_id")
    }

    asset_ids = {
        asset["asset_id"]
        for asset in assets
        if asset.get("asset_id")
    }

    failed_count = sum(
        1
        for finding in findings
        if(
            finding.get("cve_id") not in cve_ids
            or finding.get("asset_id") not in asset_ids
        )
    )

    return {
        "check_name": "finding_references",
        "passed": failed_count == 0,
        "failed_count": failed_count,
        "details": (
            f"{failed_count} findings reference unknown CVEs or assets"
        ),
    }


def check_finding_status(findings: list[dict]) -> dict:
    valid_statuses = {
        "OPEN",
        "IN_PROGRESS",
        "PATCHED",
        "WAIVED",
    }

    failed_count = sum(
        1
        for finding in findings
        if finding.get("status") not in valid_statuses
    )

    return {
            "check_name": "finding_status_validity",
            "passed": failed_count == 0,
            "failed_count": failed_count,
            "details": (
                f"{failed_count} findings have invalid status values"
            ),
        }

def run_quality_checks(
    cves: list[dict],
    kev_records: list[dict],
    assets: list[dict],
    findings: list[dict],
) -> list[dict]:
    
    results = [
        check_cve_id_uniqueness(cves),
        check_cvss_validity(cves),
        check_cve_description_completeness(cves),
        check_kev_references(kev_records, cves),
        check_asset_criticality(assets),
        check_finding_references(findings, cves, assets),
        check_finding_status(findings),
    ]

    return results


def save_quality_checks(
    connection: Connection,
    results: list[dict],
    run_id: str,
) -> int:

    target_tables = {
        "cve_id_uniqueness": "cves",
        "cvss_validity": "cves",
        "cve_description_completeness": "cves",
        "kev_references": "kev",
        "asset_criticality_validity": "assets",
        "finding_references": "findings",
        "finding_status_validity": "findings",
    }

    query = """
        INSERT INTO quality_checks (
            check_id,
            run_id,
            check_name,
            target_table,
            passed,
            failed_count,
            details
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (check_id)
        DO UPDATE SET
            passed = EXCLUDED.passed,
            failed_count = EXCLUDED.failed_count,
            details = EXCLUDED.details,
            checked_at = NOW();
    """

    for result in results:
        check_name = result["check_name"]

        if check_name not in target_tables:
            raise ValueError(
                f"Unknown quality check: {check_name}"
            )

        check_id = str(
            uuid5(NAMESPACE_URL, f"{run_id}:{check_name}")
        )

        connection.execute(
            query,
            (
                check_id,
                run_id,
                check_name,
                target_tables[check_name],
                result["passed"],
                result["failed_count"],
                result["details"],
            ),
        )

    return len(results)


def load_cves(connection, cves):
    query = """
        INSERT INTO cves (
            cve_id,
            published_at,
            description,
            cvss_v31_score,
            cpe_products
        )
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (cve_id)
        DO UPDATE SET
            published_at = EXCLUDED.published_at,
            description = EXCLUDED.description,
            cvss_v31_score = EXCLUDED.cvss_v31_score,
            cpe_products = EXCLUDED.cpe_products;
    """

    with connection.cursor() as cursor:
        for cve in cves:
            cursor.execute(
                query,
                (
                    cve["cve_id"],
                    cve.get("published_at"),
                    cve["description"],
                    cve.get("cvss_v31_score"),
                    Jsonb(cve.get("cpe_products", [])),
                ),
            )
    return len(cves)


def load_kev(connection, kev_records):
    query = """
        INSERT INTO kev (
            cve_id,
            date_added,
            due_date,
            required_action,
            known_ransomware_use
        )
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (cve_id)
        DO UPDATE SET
            date_added = EXCLUDED.date_added,
            due_date = EXCLUDED.due_date,
            required_action = EXCLUDED.required_action,
            known_ransomware_use = EXCLUDED.known_ransomware_use;
    """

    with connection.cursor() as cursor:
        for record in kev_records:
            cursor.execute(
                query,
                (
                    record["cve_id"],
                    record["date_added"],
                    record["due_date"],
                    record["required_action"],
                    record.get("known_ransomware_use", False),
                ),
            )

    return len(kev_records)



def load_assets(connection, assets):
    query = """
        INSERT INTO assets (
            asset_id,
            hostname,
            environment,
            criticality,
            internet_facing,
            maintenance_windows
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (asset_id)
        DO UPDATE SET
            hostname = EXCLUDED.hostname,
            environment = EXCLUDED.environment,
            criticality = EXCLUDED.criticality,
            internet_facing = EXCLUDED.internet_facing,
            maintenance_windows = EXCLUDED.maintenance_windows;
    """

    with connection.cursor() as cursor:
        for asset in assets:
            cursor.execute(
                query,
                (
                    asset["asset_id"],
                    asset["hostname"],
                    asset["environment"],
                    asset["criticality"],
                    asset["internet_facing"],
                    Jsonb(asset.get("maintenance_windows", [])),
                ),
            )

    return len(assets)


def load_findings(connection, findings):
    query = """
        INSERT INTO findings (
            finding_id,
            cve_id,
            asset_id,
            status,
            detected_at,
            sla_due_at
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (finding_id)
        DO UPDATE SET
            cve_id = EXCLUDED.cve_id,
            asset_id = EXCLUDED.asset_id,
            status = EXCLUDED.status,
            detected_at = EXCLUDED.detected_at,
            sla_due_at = EXCLUDED.sla_due_at;
    """

    with connection.cursor() as cursor:
        for finding in findings:
            cursor.execute(
                query,
                (
                    finding["finding_id"],
                    finding["cve_id"],
                    finding["asset_id"],
                    finding["status"],
                    finding["detected_at"],
                    finding.get("sla_due_at"),
                ),
            )

    return len(findings)


def load_risk_scores(connection):
    query = """
        SELECT
            f.finding_id,
            c.cvss_v31_score,
            (k.cve_id IS NOT NULL) AS is_kev,
            a.internet_facing,
            a.criticality
        FROM findings f
        JOIN cves c ON f.cve_id = c.cve_id
        JOIN assets a ON f.asset_id = a.asset_id
        LEFT JOIN kev k ON f.cve_id = k.cve_id;
    """

    upsert_query = """
        INSERT INTO risk_scores (
            finding_id,
            risk_score,
            priority_tier,
            is_kev,
            sla_days
        )
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (finding_id)
        DO UPDATE SET
            risk_score = EXCLUDED.risk_score,
            priority_tier = EXCLUDED.priority_tier,
            is_kev = EXCLUDED.is_kev,
            sla_days = EXCLUDED.sla_days,
            calculated_at = NOW();
    """

    with connection.cursor() as cursor:
        cursor.execute(query)
        rows = cursor.fetchall()

        for row in rows:
            finding_id, cvss, is_kev, internet_facing, criticality = row

            result = calculate_risk_score(
                cvss_score=cvss,
                is_kev=is_kev,
                internet_facing=internet_facing,
                criticality=criticality,
            )

            cursor.execute(
                upsert_query,
                (
                    finding_id,
                    result["risk_score"],
                    result["priority_tier"],
                    is_kev,
                    result["sla_days"],
                ),
            )

    return len(rows)


def load_prepared_data(
    cves,
    kev_records,
    assets,
    findings,
    run_id,
    replace_findings=False,
):
    quality_results = run_quality_checks(
        cves, kev_records, assets, findings
    )

    failed_checks = [
        result for result in quality_results
        if not result["passed"]
    ]

    if failed_checks:
        raise ValueError(
            f"Data quality checks failed: {failed_checks}"
        )

    with get_connection() as connection:
        with connection.cursor() as cursor:
            if replace_findings:
                cursor.execute(
                    "SELECT COUNT(*) FROM patch_plan_items"
                )
                patch_items_count = cursor.fetchone()[0]

                if patch_items_count > 0:
                    raise ValueError(
                        "Cannot replace findings: "
                        "patch plan items already exist."
                    )

                cursor.execute("DELETE FROM findings")

        cve_count = load_cves(connection, cves)
        asset_count = load_assets(connection, assets)
        finding_count = load_findings(connection, findings)
        kev_count = load_kev(connection, kev_records)
        risk_count = load_risk_scores(connection)

        check_count = save_quality_checks(
            connection, quality_results, run_id
        )

    return {
        "cves_loaded": cve_count,
        "kev_loaded": kev_count,
        "assets_loaded": asset_count,
        "findings_loaded": finding_count,
        "risk_scores_loaded": risk_count,
        "quality_checks_saved": check_count,
        "run_id": run_id,
    }




def run_silver_gold(data_dir: Path = Path("data/synthetic")):
    cves = load_json_file(data_dir / "cves.json")
    assets = load_json_file(data_dir / "assets.json")
    findings = load_json_file(data_dir / "findings.json")

    cves, assets, findings = prepare_synthetic_data(
        cves, assets, findings
    )

    run_id = str(uuid5(
        NAMESPACE_URL,
        f"patchpriority:{data_dir.resolve()}"
    ))

    return load_prepared_data(
        cves=cves,
        kev_records=[],
        assets=assets,
        findings=findings,
        run_id=run_id,
    )