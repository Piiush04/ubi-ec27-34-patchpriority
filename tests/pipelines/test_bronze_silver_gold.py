from unittest.mock import MagicMock

import pytest

from pipelines.bronze_silver_gold import (
    check_asset_criticality,
    check_cve_description_completeness,
    check_cve_id_uniqueness,
    check_cvss_validity,
    check_finding_references,
    check_finding_status,
    check_kev_references,
    extract_cpe_from_node,
    extract_cpe_products,
    get_connection,
    get_database_url,
    load_assets,
    load_cves,
    load_findings,
    load_kev,
    load_risk_scores,
    normalize_kev_record,
    normalize_nvd_cve,
    run_quality_checks,
    save_quality_checks,
)


def test_missing_database_url(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        get_database_url()


def test_get_database_url(monkeypatch):
    expected_url = "postgresql://user:password@localhost:5432/testdb"

    monkeypatch.setenv("DATABASE_URL", expected_url)

    assert get_database_url() == expected_url


def test_get_connection(monkeypatch):
    expected_url = "postgresql://user:password@localhost:5432/testdb"

    monkeypatch.setenv("DATABASE_URL", expected_url)

    class FakeConnection:
        pass

    def fake_connect(database_url):
        assert database_url==expected_url
        return FakeConnection()

    monkeypatch.setattr(
        "pipelines.bronze_silver_gold.psycopg.connect",
        fake_connect,
    )

    connection = get_connection()

    assert isinstance(connection, FakeConnection)



def test_normalize_nvd_cve():
    record = {
        "cve": {
            "id": "CVE-2025-12345",
            "published": "2025-01-10T10:00:00.000",
            "descriptions": [
                {
                    "lang": "en",
                    "value": "Example vulnerability",
                }
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 9.8,
                        }
                    }
                ]
            },
        }
    }

    result = normalize_nvd_cve(record)

    assert result["cve_id"] == "CVE-2025-12345"
    assert result["description"] == "Example vulnerability"
    assert result["cvss_v31_score"] == 9.8
    assert result["cpe_products"] == []


def test_normalize_nvd_cve_without_cvss():
    record = {
        "cve": {
            "id": "CVE-2025-12345",
            "descriptions": [],
            "metrics": {},
        }
    }

    result = normalize_nvd_cve(record)

    assert result["cvss_v31_score"] is None


def test_normalize_nvd_cve_missing_id():
    with pytest.raises(ValueError, match="CVE ID"):
        normalize_nvd_cve({"cve": {}})


def test_extract_cpe_from_parent_node():
    node = {
        "cpeMatch": [
            {
                "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
            }
        ]
    }

    result = extract_cpe_from_node(node)

    assert result == [
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    ]


def test_extract_cpe_from_nested_child():
    node = {
        "cpeMatch": [
            {
                "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
            }
        ],
        "children": [
            {
                "cpeMatch": [
                    {
                        "criteria": "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*"
                    }
                ]
            }
        ]
    }

    result = extract_cpe_from_node(node)

    assert len(result) == 2
    assert "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" in result

    assert "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*" in result


def test_extract_cpe_products_removes_duplicates():
    cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"

    cve = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"criteria": cpe},
                            {"criteria": cpe},
                        ]
                    }
                ]
            }
        ]
    }

    result = extract_cpe_products(cve)

    assert result == [cpe]


def test_extract_cpe_products_without_configurations():
    cve ={
        "configurations" : []
    }

    result = extract_cpe_products(cve)

    assert result == []


def test_normalize_nvd_cve_extracts_cpe_products():
    cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"

    record = {
        "cve": {
            "id": "CVE-2026-12345",
            "descriptions": [
                {
                    "lang": "en",
                    "value": "Apache HTTP Server vulnerability"
                }
            ],
            "metrics": {},
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": cpe}
                            ]
                        }
                    ]
                }
            ]
        }
    }

    result = normalize_nvd_cve(record)

    assert result["cpe_products"] == [cpe]


def test_normalize_kev_record():
    record = {
        "cveID": "CVE-2026-12345",
        "dateAdded": "2026-12-01",
        "dueDate": "2026-12-15",
        "requiredAction": "Apply vendor updates.",
        "knownRansomwareCampaignUse": "Known",
    }

    result = normalize_kev_record(record)

    assert result == {
        "cve_id": "CVE-2026-12345",
        "date_added": "2026-12-01",
        "due_date": "2026-12-15",
        "required_action": "Apply vendor updates.",
        "known_ransomware_use": True,
    }



def test_normalize_kev_record_missing_cve_id():
    record = {
        "dateAdded": "2026-12-01",
        "dueDate": "2026-12-15",
        "requiredAction": "Apply vendor updates.",
    }

    with pytest.raises(ValueError, match = "KEV record is missing CVE ID"):
        normalize_kev_record(record)


def test_normalize_kev_record_without_ransomware_field():
    record = {
        "cveID": "CVE-2026-12345",
        "dateAdded": "2026-12-01",
        "dueDate": "2026-12-15",
        "requiredAction": "Apply vendor updates.",
    }

    result = normalize_kev_record(record)

    assert result["known_ransomware_use"] is False


def test_check_cve_id_uniqueness():
    cves = [
        {"cve_id": "CVE-2026-1001"},
        {"cve_id": "CVE-2026-1002"},
        {"cve_id": "CVE-2026-1001"},
    ]

    result = check_cve_id_uniqueness(cves)

    assert result["passed"] is False
    assert result["failed_count"] == 1


def test_check_cvss_validity():
    cves = [
        {"cve_id": "CVE-1001", "cvss_v31_score": 9.8},
        {"cve_id": "CVE-1002", "cvss_v31_score": 7.5},
        {"cve_id": "CVE-1003", "cvss_v31_score": 11.0},
        {"cve_id": "CVE-1004", "cvss_v31_score": None},
    ]

    result = check_cvss_validity(cves)

    assert result["passed"] is False
    assert result["failed_count"] == 1


def test_check_cve_description_completeness():
    cves = [
        {
            "cve_id": "CVE-1001",
            "description": "Remote code execution vulnerability",
        },
        {
            "cve_id": "CVE-1002",
            "description": "",
        },
        {
            "cve_id": "CVE-1003",
            "description": None,
        },
        {
            "cve_id": "CVE-1004",
            "description": "   ",
        },
    ]

    result = check_cve_description_completeness(cves)

    assert result["passed"] is False
    assert result["failed_count"] == 3

def test_check_cve_description_rejects_placeholder():
    cves = [
        {
            "cve_id": "CVE-1005",
            "description": "No description available",
        },
        {
            "cve_id": "CVE-1006",
            "description": "  NO DESCRIPTION AVAILABLE  ",
        },
        {
            "cve_id": "CVE-1007",
            "description": "Valid vulnerability description",
        },
    ]

    result = check_cve_description_completeness(cves)

    assert result["passed"] is False
    assert result["failed_count"] == 2

def test_check_kev_references():
    cves = [
        {"cve_id": "CVE-2026-1001"},
        {"cve_id": "CVE-2026-1002"},
    ]

    kev_records = [
        {"cve_id": "CVE-2026-1001"},
        {"cve_id": "CVE-2026-9999"},
    ]

    result = check_kev_references(kev_records,cves)

    assert result["passed"] is False
    assert result["failed_count"] == 1

def test_check_asset_criticality():
    assets = [
        {"asset_id": "ASSET-001", "criticality": "CRITICAL"},
        {"asset_id": "ASSET-002", "criticality": "HIGH"},
        {"asset_id": "ASSET-003", "criticality": "URGENT"},
        {"asset_id": "ASSET-004", "criticality": ""},
    ]

    result = check_asset_criticality(assets)

    assert result["passed"] is False
    assert result["failed_count"] == 2


def test_check_finding_references():
    cves = [
        {"cve_id": "CVE-2026-1001"},
    ]

    assets = [
        {"asset_id": "ASSET-001"},
    ]

    findings = [
        {
            "finding_id": "F-001",
            "cve_id": "CVE-2026-1001",
            "asset_id": "ASSET-001",
        },
        {
            "finding_id": "F-002",
            "cve_id": "CVE-2026-9999",
            "asset_id": "ASSET-999",
        },
    ]

    result = check_finding_references(
        findings,
        cves,
        assets
    )

    assert result["passed"] is False
    assert result["failed_count"] == 1


def test_check_finding_status():
    findings = [
        {"finding_id": "F-001", "status": "OPEN"},
        {"finding_id": "F-002", "status": "IN_PROGRESS"},
        {"finding_id": "F-003", "status": "PATCHED"},
        {"finding_id": "F-004", "status": "INVALID"},
        {"finding_id": "F-005", "status": ""},
    ]

    result = check_finding_status(findings)

    assert result["passed"] is False
    assert result["failed_count"] == 2

def test_run_quality_checks():
    cves = [
        {
            "cve_id": "CVE-2026-1001",
            "description": "Test vulnerability",
            "cvss_v31_score": 8.5,
        }
    ]

    kev_records = [
        {"cve_id": "CVE-2026-1001"}
    ]

    assets = [
        {
            "asset_id": "ASSET-001",
            "criticality": "CRITICAL",
        }
    ]

    findings = [
        {
            "finding_id": "F-001",
            "cve_id": "CVE-2026-1001",
            "asset_id": "ASSET-001",
            "status": "OPEN",
        }
    ]

    results = run_quality_checks(
        cves,
        kev_records,
        assets,
        findings,
    )

    assert len(results) == 7
    assert all(result["passed"] for result in results)

def test_save_quality_checks():
    connection = MagicMock()

    results = [
        {
            "check_name": "cve_id_uniqueness",
            "passed": True,
            "failed_count": 0,
            "details": "No duplicate CVE IDs",
        },
        {
            "check_name": "asset_criticality_validity",
            "passed": False,
            "failed_count": 2,
            "details": "2 assets have invalid criticality values",
        },
    ]

    save_quality_checks(
        connection,
        results,
        "test-run-001",
    )

    assert connection.execute.call_count == 2
    connection.commit.assert_not_called()



def test_load_cves():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value

    cves = [
        {
            "cve_id": "CVE-2026-1001",
            "published_at": None,
            "description": "Test vulnerability",
            "cvss_v31_score": 8.5,
            "cpe_products": ["cpe:2.3:a:test:product:1.0"],
        }
    ]

    result = load_cves(connection, cves)

    assert result == 1
    cursor.execute.assert_called_once()

    sql, values = cursor.execute.call_args[0]

    assert "ON CONFLICT (cve_id)" in sql
    assert values[0] == "CVE-2026-1001"
    assert values[3] == 8.5
    assert values[4].obj == ["cpe:2.3:a:test:product:1.0"]


def test_load_kev():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value

    records = [
        {
            "cve_id": "CVE-2026-1001",
            "date_added": "2026-12-01",
            "due_date": "2026-12-15",
            "required_action": "Apply vendor patch",
            "known_ransomware_use": True,
        }
    ]

    result = load_kev(connection, records)

    assert result == 1
    cursor.execute.assert_called_once()

    sql, values = cursor.execute.call_args[0]

    assert "ON CONFLICT (cve_id)" in sql
    assert values[0] == "CVE-2026-1001"
    assert values[4] is True


def test_load_assets():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value

    assets = [
        {
            "asset_id": "ASSET-001",
            "hostname": "server-001",
            "environment": "production",
            "criticality": "CRITICAL",
            "internet_facing": True,
            "maintenance_windows": ["Sunday 02:00-04:00"],
        }
    ]

    result = load_assets(connection, assets)

    assert result == 1
    cursor.execute.assert_called_once()

    sql, values = cursor.execute.call_args[0]

    assert "ON CONFLICT (asset_id)" in sql
    assert values[0] == "ASSET-001"
    assert values[3] == "CRITICAL"
    assert values[4] is True
    assert values[5].obj == ["Sunday 02:00-04:00"]


def test_load_findings():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value

    findings = [
        {
            "finding_id": "F-001",
            "cve_id": "CVE-2026-1001",
            "asset_id": "ASSET-001",
            "status": "OPEN",
            "detected_at": "2026-12-20T10:00:00+00:00",
            "sla_due_at": None,
        }
    ]

    result = load_findings(connection, findings)

    assert result == 1
    cursor.execute.assert_called_once()

    sql, values = cursor.execute.call_args[0]

    assert "ON CONFLICT (finding_id)" in sql
    assert values[0] == "F-001"
    assert values[1] == "CVE-2026-1001"
    assert values[2] == "ASSET-001"
    assert values[3] == "OPEN"
    assert values[5] is None


def test_load_risk_scores():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value

    cursor.fetchall.return_value = [
        ("F-001", 9.0, True, True, "CRITICAL"),
        ("F-002", 5.0, False, False, "MEDIUM"),
    ]

    result = load_risk_scores(connection)

    assert result == 2
    assert cursor.execute.call_count == 3

    calls = cursor.execute.call_args_list

    assert "LEFT JOIN kev" in calls[0][0][0]

    first_values = calls[1][0][1]
    second_values = calls[2][0][1]

    assert first_values[0] == "F-001"
    assert first_values[3] is True

    assert second_values[0] == "F-002"
    assert second_values[3] is False