# PatchPriority (UBI-EC27-34) — Implementation & Acceptance Plan

- **Candidate:** Piyush Agrahari (HBTU Kanpur)
- **Deadline:** 2 January 2027
- **Current Phase:** Phase 1 — Foundation (15–16 Dec 2026)

## Phase Tracker
- [x] **Phase 1 — Foundation (15–16 Dec):** Skeleton verified, Docker Compose + pgvector up, ER diagram (`docs/er-diagram.md`), 3 ADRs (`docs/adr/`), schema (`infra/init.sql`), `docs/PLAN.md`, `README.md` baseline.
- [x] **Phase 2 — Data Engineering (17–20 Dec):** NVD CVE API 2.0 (>=6s rate limit without key), CISA KEV ingestion, seeded generator (500 assets, 10,000 findings), Bronze/Silver/Gold idempotent pipeline, >=5 data quality checks, risk score function (`Core 5`).
- [ ] **Phase 3 — Backend (21–23 Dec):** FastAPI routers + service layer + pagination + `/docs`, OAuth2 JWT + `user`/`approver` RBAC (`401`/`403`), global error schema + structured JSON logs with request ID, approval gate + `audit_log` (`Core 5`).
- [ ] **Phase 4 — RAG (24–25 Dec):** Corpus (`cves`, `kev`, patch management policy), justified chunking, local `sentence-transformers` + `pgvector`, metadata filters, cited context-only answers, `"not found in available sources"` refusal, >=15-question eval (>=3 unanswerable) (`Core 5`).
- [ ] **Phase 5 — Agent (26–27 Dec):** LangGraph Patch Planning Agent with `get_top_findings(n)`, `get_cve(id)`, `get_asset_windows(asset)`, `search_policy(query)`, step limit, timeout, tool error handling, SLA compliance, draft-only output, stored trace (`Core 5`).
- [ ] **Phase 6 — Frontend (28–30 Dec):** Login + role-aware nav, Risk dashboard (charts, search, filters), Finding detail, Patch plan workspace + trace, CAB approval, Chat panel + citations/trace, Data quality view, loading/empty/error states, 375px & 1280px responsive, env-based API URL.
- [ ] **Phase 7 — Hardening & Submission (31 Dec–2 Jan):** >=60% backend coverage, unit/integration tests, clean Ruff & ESLint, green GitHub Actions CI, no secrets in Git history, `README.md`, Runbook (`.docx`, 18 sections), Presentation (`.pptx`, 8–12 slides), screenshots, 15-minute demo rehearsal.

## Acceptance Criteria Tracker
- [ ] **AC-01:** KEV findings rank above non-KEV at equal CVSS (>=2 tests: positive + negative).
- [ ] **AC-02:** Risk score formula documented and tested (>=2 tests per function: positive + negative).
- [ ] **AC-03:** 100% of planned patch dates fall within policy SLA for priority (tested).
- [ ] **AC-04:** Non-approver gets HTTP 403; 100% of approved actions create `audit_log` row.
- [ ] **AC-05:** Ingestion timestamps show >=6s gaps between NVD requests without API key.
- [ ] **AC-06:** Dashboard loads in <2s with timing logged.
- [ ] **AC-07:** `docker compose up` starts full stack from clean clone in <30 min on 8 GB RAM (model download excluded).
- [ ] **AC-08:** GitHub Actions CI runs lint and tests on push/PR and passes on final commit.
- [ ] **AC-09:** Backend automated tests report >=60% line coverage.
- [ ] **AC-10:** `/docs` lists every implemented endpoint with request/response schemas.
- [ ] **AC-11:** Unauthenticated requests return 401; wrong-role requests return 403.
- [ ] **AC-12:** RAG evaluation set (>=15 questions, >=3 unanswerable) documented; all unanswerable declined.
- [ ] **AC-13:** Each agent run stores a viewable tool-call trace.
- [ ] **AC-14:** No secrets/credentials anywhere in Git history.