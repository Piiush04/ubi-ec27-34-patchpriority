from app.services.embedding_service import generate_query_embedding
from app.services.knowledge_ingestion import vector_literal


def retrieve_knowledge(
    conn,
    query: str,
    top_k: int = 5,
    min_similarity: float = 0.30,
    source_types: list[str] | None = None,
    record_ids: list[str] | None = None,
) -> list[dict]:
    if not query or not query.strip():
        return []

    top_k = max(1, min(top_k, 10))
    min_similarity = max(0.0, min(1.0, min_similarity))

    allowed_types = {"cve", "kev", "policy"}

    if source_types is not None:
        source_types = list(
            dict.fromkeys(
                source for source in source_types if source in allowed_types
            )
        )
        if not source_types:
            return []

    if record_ids is not None:
        record_ids = list(
            dict.fromkeys(
                record_id.strip().upper()
                for record_id in record_ids
                if isinstance(record_id, str) and record_id.strip()
            )
        )
        if not record_ids:
            return []


    if record_ids is not None:
        exact_source_types = source_types or ["cve", "kev"]

        return conn.execute(
            """
            SELECT
                source_type,
                record_id,
                section_ref,
                chunk_text,
                1.0 AS similarity
            FROM embeddings
            WHERE
                source_type = ANY(%s::text[])
                AND record_id = ANY(%s::text[])
            ORDER BY
                record_id,
                source_type,
                section_ref
            LIMIT %s
            """,
            (
                exact_source_types,
                record_ids,
                top_k,
            ),
        ).fetchall()


    query_vector = vector_literal(generate_query_embedding(query))

    conn.execute("SET LOCAL hnsw.ef_search = 80")

    return conn.execute(
        """
        SELECT
            source_type,
            record_id,
            section_ref,
            chunk_text,
            1 - (embedding <=> %s::vector) AS similarity
        FROM embeddings
        WHERE
            (%s::text[] IS NULL OR source_type = ANY(%s::text[]))
            AND 1 - (embedding <=> %s::vector) >= %s
        ORDER BY
            embedding <=> %s::vector,
            source_type,
            record_id
        LIMIT %s
        """,
        (
            query_vector,
            source_types,
            source_types,
            query_vector,
            min_similarity,
            query_vector,
            top_k,
        ),
    ).fetchall()