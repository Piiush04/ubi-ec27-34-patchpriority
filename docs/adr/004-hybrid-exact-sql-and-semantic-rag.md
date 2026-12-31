# ADR-004: Hybrid Exact-SQL and Semantic Retrieval for RAG

- **Status:** Accepted
- **Date:** 2026-12-27

## Context
Early RAG evaluation showed a serious bug: when a question asked about an exact CVE ID (for example `CVE-2025-0282`), vector similarity search returned unrelated CVEs (`CVE-2021-42718`, `CVE-2025-32803`) because alphanumeric IDs look similar in embedding space. Also, small local model `qwen2.5:3b` falsely refused 8/8 policy questions when asked to output `INSUFFICIENT_EVIDENCE: true/false` on the **first** line.

## Options Considered
1. **Pure vector search for every question:** Simple, but breaks on exact CVE IDs and wastes embedding calls.
2. **Hybrid 2-Path retrieval + `ANSWER:`-first prompt:**
   - **Path 1 (Exact CVE ID found):** Query PostgreSQL `cves` and/or `kev` directly using `dict_row` key lookups, check whether requested fields are non-null, and decline unsupported questions immediately.
   - **Path 2 (General/Policy question):** Filter `embeddings` by `source_type` (`policy`, `kev`), run `pgvector` HNSW cosine search (`ef_search=80`, `min_similarity=0.30`), send to Ollama with `ANSWER:` first and `INSUFFICIENT_EVIDENCE:` on the last line, and validate citations server-side.

## Decision
Use the **Hybrid 2-Path RAG** design with **fail-closed citation checks** (strip hallucinated IDs like `[S99]`; if zero valid citations remain, override to `insufficient_evidence=true`).

## Real Results (15-question eval set, `tests/evaluation/rag_eval_report.json`)
- Retrieval hit rate: **`66.7%` → `100.0%`** (MRR `0.9583`)
- Answer correctness: **`8.3%` → `100.0%`**
- Unanswerable decline rate (AC-12): **`100.0%`** (3/3 declined)
- Citation validity: **`66.7%` → `100.0%`**

## Trade-offs
- **Pros:** Exact ID precision, zero embedding overhead on CVE lookups, strong protection against invented facts, reliable performance even on a small 3B local model.
- **Cons:** Keyword-based intent routing in `rag.py` can be sensitive to unusual phrasing; product-to-finding queries (*"Which findings affect product Y?"*) are currently handled via `GET /api/cves/?search=<product>`. Both are noted as future enhancements.
