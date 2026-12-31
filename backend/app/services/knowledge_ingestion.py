import re
from pathlib import Path

from app.database import pool
from app.services.embedding_service import generate_embeddings
from app.services.knowledge_chunker import (
    chunk_text,
    make_chunk_id,
)

BATCH_SIZE = 64

POLICY_FILE = (
    Path(__file__).resolve().parents[1]
    / "knowledge"
    / "patch_policies.md"
)


def build_documents(
    source_type: str,
    record_id: str,
    section_ref: str,
    text: str,
) -> list[dict]:
    chunks = chunk_text(text)

    return [
        {
            "chunk_id": make_chunk_id(
                source_type,
                record_id,
                section_ref,
                index,
            ),
            "source_type": source_type,
            "record_id": record_id,
            "section_ref": f"{section_ref}:{index}",
            "chunk_text": chunk,
        }
        for index, chunk in enumerate(chunks)
    ]


def vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(
        f"{value:.8f}" for value in vector
    ) + "]"


def store_documents(conn, documents: list[dict]) -> int:
    if not documents:
        return 0

    vectors = generate_embeddings(
        [document["chunk_text"] for document in documents]
    )

    grouped_ids = {}

    for document in documents:
        key = document["source_type"]
        grouped_ids.setdefault(key, set()).add(
            document["record_id"]
        )

    for source_type, record_ids in grouped_ids.items():
        conn.execute(
            """
            DELETE FROM embeddings
            WHERE source_type = %s
              AND record_id = ANY(%s)
            """,
            (source_type, list(record_ids)),
        )

    rows = [
        (
            document["chunk_id"],
            document["source_type"],
            document["record_id"],
            document["section_ref"],
            document["chunk_text"],
            vector_literal(vector),
        )
        for document, vector in zip(documents, vectors)
    ]

    # Psycopg 3 executemany belongs to Cursor, not Connection.
    with conn.cursor() as cursor:
        cursor.executemany(
            """
            INSERT INTO embeddings (
                chunk_id,
                source_type,
                record_id,
                section_ref,
                chunk_text,
                embedding
            )
            VALUES (%s, %s, %s, %s, %s, %s::vector)
            ON CONFLICT (chunk_id)
            DO UPDATE SET
                chunk_text = EXCLUDED.chunk_text,
                embedding = EXCLUDED.embedding,
                section_ref = EXCLUDED.section_ref
            """,
            rows,
        )

    return len(rows)


def ingest_cves(conn) -> int:
    total = 0
    last_id = ""

    while True:
        records = conn.execute(
            """
            SELECT
                cve_id,
                description,
                cvss_v31_score,
                published_at
            FROM cves
            WHERE description IS NOT NULL
              AND description <> ''
              AND cve_id > %s
            ORDER BY cve_id
            LIMIT %s
            """,
            (last_id, BATCH_SIZE),
        ).fetchall()

        if not records:
            break

        documents = []

        for record in records:
            text = (
                f"CVE ID: {record['cve_id']}\n"
                f"Published: {record['published_at']}\n"
                f"CVSS v3.1 score: {record['cvss_v31_score']}\n"
                f"Description: {record['description']}"
            )

            documents.extend(
                build_documents(
                    "cve",
                    record["cve_id"],
                    "description",
                    text,
                )
            )

        total += store_documents(conn, documents)
        last_id = records[-1]["cve_id"]
        conn.commit()

        print(f"CVE chunks indexed: {total}")

    return total


def ingest_kev(conn) -> int:
    total = 0
    last_id = ""

    while True:
        records = conn.execute(
            """
            SELECT
                cve_id,
                date_added,
                due_date,
                required_action,
                known_ransomware_use
            FROM kev
            WHERE cve_id > %s
            ORDER BY cve_id
            LIMIT %s
            """,
            (last_id, BATCH_SIZE),
        ).fetchall()

        if not records:
            break

        documents = []

        for record in records:
            text = (
                f"CVE ID: {record['cve_id']}\n"
                f"Date added to KEV: {record['date_added']}\n"
                f"Due date: {record['due_date']}\n"
                f"Required action: {record['required_action']}\n"
                f"Known ransomware use: "
                f"{record['known_ransomware_use']}"
            )

            documents.extend(
                build_documents(
                    "kev",
                    record["cve_id"],
                    "required_action",
                    text,
                )
            )

        total += store_documents(conn, documents)
        last_id = records[-1]["cve_id"]
        conn.commit()

        print(f"KEV chunks indexed: {total}")

    return total


def ingest_policies(conn) -> int:
    content = POLICY_FILE.read_text(encoding="utf-8")

    sections = re.split(
        r"(?=^## )",
        content,
        flags=re.MULTILINE,
    )

    documents = []

    for section in sections:
        section = section.strip()

        if not section:
            continue

        heading = section.splitlines()[0].lstrip("# ").strip()

        documents.extend(
            build_documents(
                "policy",
                "patchpriority-policy",
                heading,
                section,
            )
        )

    total = store_documents(conn, documents)
    conn.commit()

    return total


def run_ingestion():
    pool.open(wait=True)

    try:
        with pool.connection() as conn:
            cve_count = ingest_cves(conn)
            kev_count = ingest_kev(conn)
            policy_count = ingest_policies(conn)

        print("\nKnowledge ingestion completed")
        print(f"CVE chunks: {cve_count}")
        print(f"KEV chunks: {kev_count}")
        print(f"Policy chunks: {policy_count}")
        print(
            f"Total chunks: "
            f"{cve_count + kev_count + policy_count}"
        )

    finally:
        pool.close()


if __name__ == "__main__":
    run_ingestion()