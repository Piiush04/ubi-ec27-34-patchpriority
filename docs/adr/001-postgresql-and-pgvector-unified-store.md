# ADR-001: Use One PostgreSQL Database with pgvector

- **Status:** Accepted
- **Date:** 2026-12-15 (updated 2026-12-30)

## Context
PatchPriority stores both normal structured tables (`cves`, `kev`, `assets`, `findings`, `risk_scores`, `patch_plans`, `users`, `agent_runs`, `audit_log`, `quality_checks`) and vector embeddings (`embeddings`) for RAG search. It also needs to run smoothly on an 8 GB RAM laptop with Docker Compose.

## Options Considered
1. **One PostgreSQL 16 + `pgvector` database:** Keep structured tables and vector embeddings inside the same `pgvector/pgvector:pg16` container.
2. **PostgreSQL + a separate vector database (Chroma/Qdrant/Weaviate):** Run two separate database services.

## Decision
Use **PostgreSQL 16 with `pgvector`** as our single database for both structured records and vector embeddings.

## Why This Worked Well (Real Results)
- Only one database container to start, back up, and configure.
- Easy to combine metadata filters (`source_type`, `record_id`) with cosine similarity (`<=>`) in one SQL query.
- Handled **`176,465` CVEs**, **`10,000` findings**, and **`191,388` embeddings** cleanly on local Docker Compose.

## Trade-offs
- **Pros:** Fewer moving parts, lower RAM usage, ACID consistency, simpler code.
- **Cons:** At very large company scale (tens of millions of vectors), a dedicated vector database might tune better, but `pgvector` is more than enough here.
