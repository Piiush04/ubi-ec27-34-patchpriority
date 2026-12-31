from app.services.knowledge_chunker import (
    chunk_text,
    make_chunk_id,
)


def test_empty_text_returns_empty_list():
    assert chunk_text("") == []


def test_text_is_split_into_chunks():
    text = " ".join(
        ["This is a test sentence."] * 100
    )

    chunks = chunk_text(
        text,
        max_chars=200,
        overlap=30,
    )

    assert len(chunks) > 1
    assert all(len(chunk) <= 200 for chunk in chunks)


def test_chunk_ids_are_deterministic():
    first = make_chunk_id("cve", "CVE-123", "description", 0)
    second = make_chunk_id("cve", "CVE-123", "description", 0)

    assert first == second


def test_different_chunks_have_different_ids():
    first = make_chunk_id("cve", "CVE-123", "description", 0)
    second = make_chunk_id("cve", "CVE-123", "description", 1)

    assert first != second