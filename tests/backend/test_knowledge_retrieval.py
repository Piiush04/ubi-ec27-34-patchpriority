from app.routers.rag import classify_query_sources
from app.services.knowledge_retrieval import retrieve_knowledge


def test_retrieval_filters_by_source_type(mocker):
    mock_conn = mocker.Mock()
    mock_conn.execute.return_value.fetchall.return_value = []
    mocker.patch(
        "app.services.knowledge_retrieval.generate_query_embedding",
        return_value=[0.1] * 384,
    )

    retrieve_knowledge(
        conn=mock_conn,
        query="What is the remediation SLA?",
        source_types=["policy"],
    )

    params = mock_conn.execute.call_args.args[1]

    assert params[1] == ["policy"]
    assert params[2] == ["policy"]


def test_retrieval_rejects_invalid_source_types(mocker):
    mock_conn = mocker.Mock()

    result = retrieve_knowledge(
        conn=mock_conn,
        query="test query",
        source_types=["invalid"],
    )

    assert result == []
    mock_conn.execute.assert_not_called()


def test_retrieval_preserves_general_search(mocker):
    mock_conn = mocker.Mock()
    mock_conn.execute.return_value.fetchall.return_value = []
    mocker.patch(
        "app.services.knowledge_retrieval.generate_query_embedding",
        return_value=[0.1] * 384,
    )

    retrieve_knowledge(
        conn=mock_conn,
        query="Explain this security issue",
    )

    params = mock_conn.execute.call_args.args[1]

    assert params[1] is None
    assert params[2] is None


def test_kev_question_uses_kev_and_policy_sources():
    result = classify_query_sources(
        "What does CISA KEV mean, and what remediation action is required?"
    )

    assert result == ["kev", "policy"]


def test_specific_cve_question_uses_cve_and_kev_sources():
    result = classify_query_sources(
        "Explain CVE-2021-44228 and its severity."
    )

    assert result == ["cve", "kev"]


def test_general_question_keeps_all_sources_available():
    result = classify_query_sources(
        "Explain vulnerability prioritisation."
    )

    assert result is None


def test_sla_question_uses_only_policy_sources():
    result = classify_query_sources(
        "What is the remediation SLA for critical and high vulnerabilities?"
    )

    assert result == ["policy"]


def test_exact_record_lookup_uses_record_id_filter(mocker):
    conn = mocker.Mock()
    conn.execute.return_value.fetchall.return_value = [
        {
            "source_type": "kev",
            "record_id": "CVE-2025-0282",
            "section_ref": "CVE-2025-0282:0",
            "chunk_text": "Date added: 2025-01-08",
            "similarity": 1.0,
        }
    ]
    embed_mock = mocker.patch(
        "app.services.knowledge_retrieval.generate_query_embedding",
    )

    results = retrieve_knowledge(
        conn=conn,
        query="When was CVE-2025-0282 added to KEV?",
        source_types=["cve", "kev"],
        record_ids=["CVE-2025-0282"],
    )

    assert len(results) == 1
    assert results[0]["record_id"] == "CVE-2025-0282"
    embed_mock.assert_not_called()

    sql = conn.execute.call_args.args[0]
    params = conn.execute.call_args.args[1]

    assert "record_id = ANY" in sql
    assert "hnsw.ef_search" not in sql
    assert "CVE-2025-0282" in params[1]


def test_exact_record_lookup_does_not_apply_similarity_threshold(mocker):
    conn = mocker.Mock()
    conn.execute.return_value.fetchall.return_value = []
    embed_mock = mocker.patch(
        "app.services.knowledge_retrieval.generate_query_embedding",
    )

    retrieve_knowledge(
        conn=conn,
        query="What is the due date for CVE-2025-0282?",
        source_types=["cve", "kev"],
        record_ids=["CVE-2025-0282"],
        min_similarity=0.99,
    )

    embed_mock.assert_not_called()
    sql = conn.execute.call_args.args[0]

    assert "record_id = ANY" in sql
    assert ">= %s" not in sql

