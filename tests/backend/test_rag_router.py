import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.database import get_db
from app.routers import rag
from app.security import get_current_user


@pytest.fixture
def client():
    test_app = FastAPI()
    test_app.include_router(rag.router, prefix="/api")

    test_app.dependency_overrides[get_db] = lambda: object()
    test_app.dependency_overrides[get_current_user] = lambda: {
        "user_id": "test-user",
        "email": "test@example.com",
        "role": "user",
        "is_active": True,
    }

    with TestClient(test_app) as test_client:
        yield test_client

    test_app.dependency_overrides.clear()


def test_rag_returns_insufficient_evidence(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        rag,
        "retrieve_knowledge",
        lambda **kwargs: [],
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "Explain an unknown vulnerability"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["insufficient_evidence"] is True
    assert data["sources"] == []
    assert "insufficient evidence" in data["answer"].lower()


def test_rag_returns_answer_with_valid_citation(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        rag,
        "retrieve_knowledge",
        lambda **kwargs: [
            {
                "source_type": "cve",
                "record_id": "CVE-2025-12345",
                "section_ref": "description:0",
                "chunk_text": "This is test vulnerability evidence.",
                "similarity": 0.85,
            }
        ],
    )

    monkeypatch.setattr(
        rag,
        "generate_answer",
        lambda **kwargs: (
    "INSUFFICIENT_EVIDENCE: false\n"
    "The evidence describes the vulnerability [S1]."
),
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "Explain this vulnerability"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["insufficient_evidence"] is False
    assert "[S1]" in data["answer"]
    assert len(data["sources"]) == 1
    assert data["sources"][0]["record_id"] == "CVE-2025-12345"


def test_rag_rejects_unknown_citation(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        rag,
        "retrieve_knowledge",
        lambda **kwargs: [
            {
                "source_type": "policy",
                "record_id": "patchpriority-policy",
                "section_ref": "SLA:0",
                "chunk_text": "Critical vulnerabilities have a 3-day SLA.",
                "similarity": 0.90,
            }
        ],
    )

    monkeypatch.setattr(
        rag,
        "generate_answer",
        lambda **kwargs: (
    "INSUFFICIENT_EVIDENCE: false\n"
    "The SLA is 10 days [S99]."
),
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the critical SLA?"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["insufficient_evidence"] is True
    assert data["sources"] == []


def test_exact_cve_kev_question_fetches_only_kev_and_maps_dict_values(
    client,
    monkeypatch,
):
    cve_called = False

    def fake_cve(conn, cve_id):
        nonlocal cve_called
        cve_called = True

    monkeypatch.setattr(rag, "retrieve_cve_record", fake_cve)
    monkeypatch.setattr(
        rag,
        "retrieve_kev_record",
        lambda conn, cve_id: {
            "cve_id": cve_id,
            "date_added": "2025-01-08",
            "due_date": "2025-01-15",
            "required_action": "Apply mitigations.",
            "known_ransomware_use": False,
        },
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the due date for CVE-2025-0282 in KEV?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert cve_called is False
    assert data["insufficient_evidence"] is False
    assert "2025-01-15" in data["answer"]
    assert "due_date" not in data["answer"]
    assert data["sources"][0]["source_type"] == "kev"
    assert data["sources"][0]["record_id"] == "CVE-2025-0282"


def test_exact_cve_nvd_question_fetches_only_cves(client, monkeypatch):
    kev_called = False

    def fake_kev(conn, cve_id):
        nonlocal kev_called
        kev_called = True

    monkeypatch.setattr(rag, "retrieve_kev_record", fake_kev)
    monkeypatch.setattr(
        rag,
        "retrieve_cve_record",
        lambda conn, cve_id: {
            "cve_id": cve_id,
            "published_at": "2025-01-08T00:00:00+00:00",
            "cvss_v31_score": 9.8,
            "description": "Stack-based buffer overflow.",
        },
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What does the NVD description say about CVE-2025-0282?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert kev_called is False
    assert data["insufficient_evidence"] is False
    assert "Stack-based buffer overflow." in data["answer"]
    assert data["sources"][0]["source_type"] == "cve"


def test_exact_cve_both_tables(client, monkeypatch):
    monkeypatch.setattr(
        rag,
        "retrieve_cve_record",
        lambda conn, cve_id: {
            "cve_id": cve_id,
            "published_at": "2025-01-08T00:00:00+00:00",
            "cvss_v31_score": 9.8,
            "description": "Stack-based buffer overflow.",
        },
    )
    monkeypatch.setattr(
        rag,
        "retrieve_kev_record",
        lambda conn, cve_id: {
            "cve_id": cve_id,
            "date_added": "2025-01-08",
            "due_date": "2025-01-15",
            "required_action": "Apply mitigations.",
            "known_ransomware_use": True,
        },
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the CVSS score and KEV due date for CVE-2025-0282?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["insufficient_evidence"] is False
    assert "9.8" in data["answer"]
    assert "2025-01-15" in data["answer"]
    assert {s["source_type"] for s in data["sources"]} == {"cve", "kev"}


def test_exact_cve_unsupported_question_returns_insufficient_evidence(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        rag,
        "retrieve_cve_record",
        lambda conn, cve_id: (_ for _ in ()).throw(AssertionError("should not query cves")),
    )
    monkeypatch.setattr(
        rag,
        "retrieve_kev_record",
        lambda conn, cve_id: (_ for _ in ()).throw(AssertionError("should not query kev")),
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "Who discovered CVE-2025-0282 and what exploit script works?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["insufficient_evidence"] is True
    assert data["sources"] == []


def test_exact_cve_missing_record_returns_insufficient_evidence(
    client,
    monkeypatch,
):
    monkeypatch.setattr(rag, "retrieve_cve_record", lambda conn, cve_id: None)
    monkeypatch.setattr(rag, "retrieve_kev_record", lambda conn, cve_id: None)

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the KEV due date for CVE-9999-99999?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["insufficient_evidence"] is True
    assert data["sources"] == []


def test_exact_cve_null_requested_field_returns_insufficient_evidence(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        rag,
        "retrieve_cve_record",
        lambda conn, cve_id: {
            "cve_id": cve_id,
            "published_at": "2025-01-08T00:00:00+00:00",
            "cvss_v31_score": None,
            "description": "Some description.",
        },
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the CVSS score for CVE-2025-0282?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["insufficient_evidence"] is True
    assert "CVSS v3.1 Score" in data["answer"]


def test_rag_parses_answer_first_format(client, monkeypatch):
    monkeypatch.setattr(
        rag,
        "retrieve_knowledge",
        lambda **kwargs: [
            {
                "source_type": "policy",
                "record_id": "patchpriority-policy",
                "section_ref": "Remediation SLA:0",
                "chunk_text": "Critical: 3 days.",
                "similarity": 0.85,
            }
        ],
    )
    monkeypatch.setattr(
        rag,
        "generate_answer",
        lambda **kwargs: (
            "ANSWER: Critical vulnerabilities have a 3-day SLA [S1].\n"
            "INSUFFICIENT_EVIDENCE: false"
        ),
    )

    response = client.post(
        "/api/rag/query",
        json={"question": "What is the remediation SLA for critical vulnerabilities?"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["insufficient_evidence"] is False
    assert data["answer"] == "Critical vulnerabilities have a 3-day SLA [S1]."
    assert len(data["sources"]) == 1
    assert data["sources"][0]["citation_id"] == "S1"