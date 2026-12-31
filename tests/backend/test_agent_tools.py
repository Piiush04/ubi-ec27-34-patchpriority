from datetime import UTC, date, datetime

from ai.agent import _execute_tool
from ai.tools import get_asset_windows, get_cve, get_top_findings, search_policy
from app.services.patch_plan_service import compute_sla_patch_date


def test_get_top_findings_clamps_limit_and_serializes(mocker):
    conn = mocker.Mock()
    conn.execute.return_value.fetchall.return_value = [
        {
            "finding_id": "FINDING-1",
            "cve_id": "CVE-2025-0282",
            "asset_id": "ASSET-1",
            "hostname": "server-1.example.com",
            "criticality": "CRITICAL",
            "internet_facing": True,
            "risk_score": 99.0,
            "priority_tier": "CRITICAL",
            "is_kev": True,
            "sla_days": 3,
            "sla_due_at": datetime(2026, 12, 31, tzinfo=UTC),
        }
    ]

    rows_low = get_top_findings(conn, n=0)
    assert conn.execute.call_args.args[1] == (1,)
    assert rows_low[0]["sla_due_at"] == "2026-12-31T00:00:00+00:00"

    get_top_findings(conn, n=500)
    assert conn.execute.call_args.args[1] == (50,)


def test_get_cve_found_and_not_found(mocker):
    conn = mocker.Mock()
    conn.execute.return_value.fetchone.return_value = {
        "cve_id": "CVE-2025-0282",
        "description": "Buffer overflow",
        "cvss_v31_score": 9.0,
        "published_at": datetime(2025, 1, 8, tzinfo=UTC),
        "date_added": date(2025, 1, 8),
        "due_date": date(2025, 1, 15),
        "required_action": "Apply mitigations",
        "known_ransomware_use": True,
    }

    found = get_cve(conn, "  cve-2025-0282 ")
    assert found["cve_id"] == "CVE-2025-0282"
    assert found["is_kev"] is True
    assert found["due_date"] == "2025-01-15"

    conn.execute.return_value.fetchone.return_value = None
    missing = get_cve(conn, "CVE-9999-9999")
    assert "error" in missing

    blank = get_cve(conn, "   ")
    assert "error" in blank


def test_get_asset_windows_found_and_missing(mocker):
    conn = mocker.Mock()
    conn.execute.return_value.fetchone.return_value = {
        "asset_id": "ASSET-0001",
        "hostname": "server-0001.example.com",
        "environment": "production",
        "criticality": "CRITICAL",
        "internet_facing": True,
        "maintenance_windows": [{"day": "Sunday", "start": "02:00", "end": "04:00"}],
    }

    asset = get_asset_windows(conn, "ASSET-0001")
    assert asset["hostname"] == "server-0001.example.com"
    assert len(asset["maintenance_windows"]) == 1

    conn.execute.return_value.fetchone.return_value = None
    assert "error" in get_asset_windows(conn, "UNKNOWN")
    assert "error" in get_asset_windows(conn, "")


def test_search_policy_filters_short_heading_chunks(mocker):
    mock_retrieve = mocker.patch(
        "ai.tools.retrieve_knowledge",
        return_value=[
            {
                "section_ref": "PatchPriority Internal Patch Policies:0",
                "chunk_text": "# PatchPriority Internal Patch Policies",
                "similarity": 0.65,
            },
            {
                "section_ref": "Remediation SLA:0",
                "chunk_text": "## Remediation SLA Critical: 3 days. High: 7 days. Medium: 30 days. Low: 90 days.",
                "similarity": 0.60,
            },
        ],
    )

    assert search_policy(mocker.Mock(), "   ") == []

    results = search_policy(mocker.Mock(), "SLA", top_k=1)
    assert mock_retrieve.call_args.kwargs["top_k"] == 3
    assert len(results) == 1
    assert results[0]["section_ref"] == "Remediation SLA:0"


def test_compute_sla_patch_date():
    base = date(2026, 12, 28)
    assert compute_sla_patch_date(3, base_date=base) == date(2026, 12, 31)
    assert compute_sla_patch_date(7, base_date=base) == date(2027, 1, 4)
    assert compute_sla_patch_date(30, base_date=base) == date(2027, 1, 27)
    assert compute_sla_patch_date(0, base_date=base) == date(2026, 12, 29)


def test_execute_tool_blocks_unknown_tool(mocker):
    output, error = _execute_tool(mocker.Mock(), "drop_all_tables", {})
    assert "Unknown tool" in error
    assert output == {"error": "Unknown tool: drop_all_tables"}
