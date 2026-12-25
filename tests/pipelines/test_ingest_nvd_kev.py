
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

import pytest
import requests

from pipelines.ingest_nvd_kev import (
    fetch_cisa_kev,
    fetch_nvd_cves,
    save_raw_json,
)


def test_fetch_nvd_cves_returns_records():
    mock_response = Mock()
    mock_response.json.return_value = {
        "totalResults": 2,
        "vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001"}},
            {"cve": {"id": "CVE-2026-0002"}},
        ],
    }
    mock_response.raise_for_status.return_value = None

    mock_session = Mock()
    mock_session.get.return_value = mock_response

    start_date = datetime(2026, 1, 1, tzinfo=UTC)
    end_date = start_date + timedelta(days=1)

    with patch(
        "pipelines.ingest_nvd_kev.requests.Session",
        return_value=mock_session,
    ):
        result = fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key="test-key",
            delay=0,
        )

    assert len(result) == 2
    assert result[0]["cve"]["id"] == "CVE-2026-0001"
    mock_session.close.assert_called_once()


def test_fetch_nvd_cves_rejects_invalid_date_range():
    start_date = datetime(2026, 1, 2, tzinfo=UTC)
    end_date = datetime(2026, 1, 1, tzinfo=UTC)

    with pytest.raises(ValueError):
        fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key="test-key",
            delay=0,
        )


def test_fetch_nvd_cves_enforces_public_api_delay():
    start_date = datetime(2026, 1, 1, tzinfo=UTC)
    end_date = start_date + timedelta(days=1)

    with pytest.raises(ValueError, match="at least 6 seconds"):
        fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key=None,
            delay=5,
        )



def test_fetch_nvd_cves_handles_pagination():
    first_response = Mock()
    first_response.json.return_value = {
        "totalResults": 3,
        "vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001"}},
            {"cve": {"id": "CVE-2026-0002"}},
        ],
    }
    first_response.raise_for_status.return_value = None

    second_response = Mock()
    second_response.json.return_value = {
        "totalResults": 3,
        "vulnerabilities": [
            {"cve": {"id": "CVE-2026-0003"}},
        ],
    }
    second_response.raise_for_status.return_value = None

    mock_session = Mock()
    mock_session.get.side_effect = [
        first_response,
        second_response,
    ]

    start_date = datetime(2026, 1, 1, tzinfo=UTC)
    end_date = start_date + timedelta(days=1)

    with patch(
        "pipelines.ingest_nvd_kev.requests.Session",
        return_value=mock_session,
    ):
        result = fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key="test-key",
            delay=0,
        )

    assert len(result) == 3

    assert [
        item["cve"]["id"] for item in result
    ] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
    ]

    assert mock_session.get.call_count == 2

    first_params = mock_session.get.call_args_list[0].kwargs["params"]
    second_params = mock_session.get.call_args_list[1].kwargs["params"]

    assert first_params["startIndex"] == 0
    assert second_params["startIndex"] == 2




def test_fetch_nvd_cves_handles_api_failure():
    mock_response = Mock()
    mock_response.raise_for_status.side_effect = requests.HTTPError(
        "NVD API unavailable"
    )

    mock_session = Mock()
    mock_session.get.return_value = mock_response

    start_date = datetime(2026, 1, 1, tzinfo=UTC)
    end_date = start_date + timedelta(days=1)

    with patch(
        "pipelines.ingest_nvd_kev.requests.Session",
        return_value=mock_session,
    ), pytest.raises(requests.HTTPError):
        fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key="test-key",
            delay=0,
        )

    mock_session.close.assert_called_once()




def test_fetch_cisa_kev_returns_vulnerabilities():
    mock_response = Mock()
    mock_response.json.return_value = {
        "title": "Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-0001",
                "dateAdded": "2026-01-01",
            },
            {
                "cveID": "CVE-2026-0002",
                "dateAdded": "2026-01-02",
            },
        ],
    }
    mock_response.raise_for_status.return_value = None

    with patch(
        "pipelines.ingest_nvd_kev.requests.get",
        return_value=mock_response,
    ):
        result = fetch_cisa_kev()

    assert len(result["vulnerabilities"]) == 2
    assert result["vulnerabilities"][0]["cveID"] == "CVE-2026-0001"


def test_fetch_cisa_kev_rejects_invalid_structure():
    mock_response = Mock()
    mock_response.json.return_value = {
        "vulnerabilities": "invalid-data"
    }
    mock_response.raise_for_status.return_value = None

    with patch(
        "pipelines.ingest_nvd_kev.requests.get",
        return_value=mock_response,
    ), pytest.raises(ValueError, match="Invalid CISA KEV"):
        fetch_cisa_kev()




import json


def test_save_raw_json_creates_file(tmp_path):
    data = {
        "vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001"}}
        ]
    }

    output_path = save_raw_json(
        data,
        "test_data.json",
        tmp_path,
    )

    assert output_path.exists()
    assert output_path.name == "test_data.json"

    with output_path.open("r", encoding="utf-8") as file:
        saved_data = json.load(file)

    assert saved_data == data


def test_save_raw_json_creates_nested_directories(tmp_path):
    data = {"test": "value"}
    output_dir = tmp_path / "bronze" / "raw"

    output_path = save_raw_json(
        data,
        "test.json",
        output_dir,
    )

    assert output_path.exists()
    assert json.loads(output_path.read_text(encoding="utf-8")) == data




def test_fetch_nvd_cves_splits_large_date_ranges():
    mock_response = Mock()
    mock_response.json.return_value = {
        "totalResults": 0,
        "vulnerabilities": [],
    }
    mock_response.raise_for_status.return_value = None

    mock_session = Mock()
    mock_session.get.return_value = mock_response

    start_date = datetime(2026, 1, 1, tzinfo=UTC)
    end_date = start_date + timedelta(days=240)

    with patch(
        "pipelines.ingest_nvd_kev.requests.Session",
        return_value=mock_session,
    ):
        result = fetch_nvd_cves(
            start_date=start_date,
            end_date=end_date,
            api_key="test-key",
            delay=0,
        )

    assert result == []
    assert mock_session.get.call_count == 35

    date_ranges = [
        call.kwargs["params"]
        for call in mock_session.get.call_args_list
    ]

    assert date_ranges[0]["pubStartDate"] < date_ranges[0]["pubEndDate"]
    assert date_ranges[1]["pubStartDate"] < date_ranges[1]["pubEndDate"]
    assert date_ranges[2]["pubStartDate"] < date_ranges[2]["pubEndDate"]
