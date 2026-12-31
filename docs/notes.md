# PatchPriority (`UBI-EC27-34`) — Master Project Notes

- **Candidate:** Piyush Agrahari (HBTU Kanpur / Lucknow)
- **Deadline:** 2 January 2027
- **Last Updated:** 2026-12-31
- **Repository:** https://github.com/Piiush04/ubi-ec27-34-patchpriority
- **Status:** Full stack built and verified locally (commit/push + screenshots + final `.pptx` pending)

---

## 1. Architecture Overview

PatchPriority follows a clean **three-tier architecture** running locally in Docker Compose (zero paid APIs):

| Tier | Stack | Responsibility |
|---|---|---|
| **Tier 1 — Presentation** | React 18 + Vite 5, `react-router-dom` 7, `recharts` 3, responsive CSS | Login, Risk Dashboard, Finding Detail, Patch Plans + Agent Trace, CAB Approvals + Audit Log, AI Assistant (RAG) |
| **Tier 2 — Application** | FastAPI (Python 3.12), Pydantic v2, `psycopg` 3 (`dict_row` pool), `PyJWT`, Argon2 (`pwdlib`) | REST API (24 endpoints), JWT/OAuth2 auth, server-side RBAC, error schema with `request_id`, structured JSON logs |
| **Tier 3 — Data & AI** | PostgreSQL 16 + `pgvector`, Python pipelines, `all-MiniLM-L6-v2` (384-d), local Ollama (`qwen2.5:3b`) | Bronze/Silver/Gold pipeline, Hybrid 2-Path RAG, pure Python bounded Patch Planning Agent |
| **DevOps (Cross-cutting)** | Docker Compose, `.env` / `.env.example`, GitHub Actions CI, Ruff, pytest-cov | Single-command local stack, lint/test/coverage/Docker build checks |

---

## 2. Data Engineering Pipeline (`FR-M01`–`M04`, `AC-01`, `AC-02`, `AC-05`)

- **Sources:**
  - **NVD CVE API 2.0:** `176,465` CVEs loaded (public domain).
  - **CISA KEV Catalog:** `490` actively exploited CVEs loaded (public domain).
  - **Synthetic Inventory (`pipelines/synthetic_data.py`):** Seeded, reproducible generator creating **`500` assets** and **`10,000` unique scanner findings** (no real/confidential data).
- **Windowed NVD Ingestion (`pipelines/ingest_nvd_kev.py`, `ADR-006`):**
  - Splits the 2-year date range into **7-day windows** (`NVD_WINDOW_DAYS = 7`).
  - Paginates inside each window with `RESULTS_PER_PAGE = 2000` and `startIndex`.
  - Enforces **`MIN_PUBLIC_API_DELAY = 6.0` seconds** via `time.monotonic()` when `NVD_API_KEY` is unset (**AC-05**).
  - Retries transient failures (`429`, `500`, `502`, `503`, `504`, timeouts, network/chunked errors) up to **3 attempts** with `Retry-After` or exponential backoff (`5s`, `10s`, ...).
  - Supports `max_windows` for fast partial demo runs.
- **Medallion Layers (`pipelines/bronze_silver_gold.py`, `pipelines/run.py`):**
  - **Bronze:** Raw unchanged JSON saved in `data/bronze/raw/` (gitignored).
  - **Silver:** Normalized CVEs (`cvss_v31_score` 0–10, recursive CPE extraction) and KEV entries with due dates, loaded via idempotent `UPSERT`s.
  - **Gold:** Joined `risk_scores` (0–100) across all `10,000` findings.
- **Risk Score Formula (`pipelines/risk_score.py`):**
  ```text
  risk_score = clamp(0, 100,
      (cvss_v31_score / 10.0) * 50.0     # max 50 pts (None -> 0.0)
    + (25.0 if is_kev else 0.0)          # KEV boost: 25 pts
    + criticality_points                 # CRITICAL=15, HIGH=10, MEDIUM=5, LOW=2
    + (10.0 if internet_facing else 0.0) # exposure boost: 10 pts
  )
  ```
  - Tiers & SLAs: `>=80 CRITICAL (3d)`, `>=60 HIGH (7d)`, `>=35 MEDIUM (30d)`, `<35 LOW (90d)`.
  - Verified distribution: `CRITICAL=18`, `HIGH=1,137`, `MEDIUM=6,165`, `LOW=2,680`.
- **Data Quality Checks (`quality_checks` table):**
  - **7 checks** per run (`35` historical rows across 5 runs), all **`7/7 PASS`** in latest run:
    `asset_criticality_validity`, `cve_description_completeness`, `cve_id_uniqueness`, `cvss_validity`, `finding_references`, `finding_status_validity`, `kev_references`.
  - Surfaced live via `GET /api/quality-checks/?latest_only=true` and on the Risk Dashboard.

---

## 3. Database Schema (`infra/init.sql`)

Single **PostgreSQL 16 + `pgvector`** container (`ADR-001`) with **12 tables**, PK/FK/UNIQUE/CHECK constraints, and **8 performance indexes**:

| Layer | Tables | Loaded Volume |
|---|---|---|
| Vulnerability & Asset | `cves`, `kev` (PK/FK `cve_id`), `assets`, `findings` (`UNIQUE(cve_id, asset_id)`) | `176,465` / `490` / `500` / `10,000` |
| Scoring & Planning | `risk_scores` (1:1 `findings`), `patch_plans`, `patch_plan_items` | `10,000` / `15+` / `35+` |
| Auth, Agent & Audit | `users`, `agent_runs` (`tool_calls_trace JSONB`), `audit_log` (`details JSONB`) | `4` / `5+` / `8+` |
| Vector & Quality | `embeddings` (`vector(384)` + HNSW), `quality_checks` | `191,388` / `35` |

- **Key design choices:** `dict_row` row factory for named column access; `ON DELETE CASCADE` / `SET NULL` rules; `SELECT ... FOR UPDATE` inside approval transactions; idempotent `CREATE TABLE IF NOT EXISTS`.
- **Visual diagram:** `docs/diagrams/er-diagram.png` (and Mermaid source in `docs/er-diagram.md`).

---

## 4. Backend API & Security (`backend/app/`)

- **Endpoints (24 live at `/docs`):**
  - Health: `GET /health`, `GET /health/db`
  - Auth: `POST /api/auth/register`, `/login`, `/token` (OAuth2 password flow), `GET /api/auth/me`
  - Read APIs (paginated + filtered): `GET /api/cves/`, `/api/cves/{id}`, `/api/assets/`, `/api/assets/{id}`, `/api/findings/`, `/api/findings/{id}`, `/api/quality-checks/`
  - RAG *(maps to PDF `POST /chat`)*: `POST /api/rag/query`
  - Patch Plans & Agent: `GET/POST /api/patch-plans/`, `POST /draft`, `GET /agent-runs/{run_id}`, `GET/PUT /{plan_id}`, `POST /{plan_id}/submit`
  - CAB Governance (**`approver` only**): `POST /api/patch-plans/{plan_id}/approve`, `/reject`, `GET /api/audit-logs/`
- **Auth & RBAC:**
  - Passwords hashed with **Argon2** (`pwdlib`).
  - **JWT** bearer tokens signed with `JWT_SECRET` (`PyJWT`).
  - Server-side `get_current_user` (`401`) and `require_approver` (`403`).
  - Cross-user access to another user's plan or agent run returns **`404`** (avoids ID enumeration).
- **Observability & Errors:**
  - `RequestIDMiddleware` attaches `X-Request-ID` to every response and log record.
  - Structured JSON logs go to stdout.
  - Global handlers return consistent `{ "detail": "...", "request_id": "..." }` errors.
- **Clean-clone user seeding:** `backend/app/seed_users.py` creates `user` and `approver` idempotently from env vars or `getpass` (zero hardcoded passwords).

---

## 5. Hybrid RAG Assistant (`FR-M06`, `AC-12`, `ADR-004`)

- **Corpus:** `cves` (`190,893` chunks), `kev` (`490` chunks), and `backend/app/knowledge/patch_policies.md` (`5` chunks) = **`191,388` vectors**.
- **Chunking (`knowledge_chunker.py`):** `max_chars=1200`, `overlap=150`, sentence-boundary split (word-split fallback), deterministic SHA-256 `chunk_id` for idempotent upserts.
- **Embeddings (`embedding_service.py`):** `sentence-transformers/all-MiniLM-L6-v2` (384-d, normalized, CPU, lazy-loaded with `@lru_cache`).
- **Hybrid 2-Path Retrieval (`rag.py`, `knowledge_retrieval.py`):**
  1. **Path 1 — Exact CVE ID lookup:** Regex `\bCVE-\d{4}-\d+\b` bypasses vector search and runs direct SQL on `cves` / `kev` (`dict_row` key lookups, per-field null checks, unsupported-intent refusal). Zero embedding overhead (~16–47 ms).
  2. **Path 2 — Semantic RAG + Ollama:** Metadata `source_type` filter → `pgvector` HNSW cosine search (`ef_search=80`, `min_similarity=0.30`, `top_k` 1..10) → local Ollama `qwen2.5:3b` (`temperature=0.0`, `num_predict=300`, `num_ctx=4096`).
- **Prompt & Fail-Closed Guardrails:**
  - Prompt asks for **`ANSWER:` first** and **`INSUFFICIENT_EVIDENCE: false|true` last** with 2 short examples.
  - Server strips hallucinated citation IDs (e.g., `[S99]`). If zero valid citations remain while `insufficient_evidence=false`, backend overrides to `insufficient_evidence=True` and `sources=[]`.
- **Evaluation (`tests/evaluation/rag_eval.json` + `run_rag_eval.py`):**

  | Metric | Before Fix | Final Result |
  |---|---|---|
  | Retrieval Hit Rate | 66.7% | **100.0%** (12/12) |
  | Mean Reciprocal Rank (MRR) | — | **0.9583** |
  | Answer Correctness | 8.3% | **100.0%** (12/12) |
  | Unanswerable Decline (AC-12) | 100.0% | **100.0%** (3/3) |
  | Citation Validity | 66.7% | **100.0%** (15/15) |

- **Known Limitation:** *"Which findings affect product Y?"* is handled deterministically via `GET /api/cves/?search=<product>` and Dashboard filters rather than natural-language RAG SQL generation.

---

## 6. Patch Planning Agent (`FR-M07`, `AC-03`, `AC-04`, `AC-13`, `ADR-005`)

- **Why pure Python instead of LangGraph:** Simple bounded 4-tool loop over Ollama's native `/api/chat` tools API — zero extra framework bloat, small fast Docker image, full visibility into errors/timeouts/traces.
- **4 Tools (`ai/tools.py`, all accept injected `conn` for easy unit testing):**
  - `get_top_findings(conn, n)` — OPEN findings ordered by `risk_score DESC` (`n` clamped `1..50`).
  - `get_cve(conn, cve_id)` — `cves LEFT JOIN kev` so non-KEV CVEs still return `is_kev=False`.
  - `get_asset_windows(conn, asset_id)` — matches `asset_id` or `hostname`.
  - `search_policy(conn, query, top_k)` — reuses `retrieve_knowledge(..., source_types=["policy"])`, enforces `top_k >= 3`, filters heading-only chunks (`len > 60`).
- **Safety & Guardrails (`ai/agent.py`, `patch_plan_service.py`):**
  - Allowlisted `TOOL_DISPATCH` blocks hallucinated tool names (e.g., `drop_all_tables`).
  - `max_steps=6`, `timeout_seconds=180` (`time.monotonic()`), per-call remaining timeout, `num_predict=900`.
  - Every tool runs inside `try/except`; errors are isolated and logged in `tool_calls_trace`.
  - Real `started_at` captured before execution; **every run** (even `FAILED`/`TIMEOUT`) saved in `agent_runs`.
  - **Deterministic backend enforcement:** Agent cannot approve or pick arbitrary IDs/dates. On `COMPLETED`, Python fetches real OPEN findings, computes SLA dates (`compute_sla_patch_date()`), and inserts `status='DRAFT'` only.
- **FastAPI Route Order:** `GET /agent-runs/{run_id}` and `POST /draft` are placed **above** `GET /{plan_id}` to avoid path-matching conflicts.

---

## 7. React Frontend (`frontend/src/`)

- **Core:** `api.js` (reads `VITE_API_BASE_URL`, attaches JWT, extracts FastAPI `detail`, clears token on `401`) and `AuthContext.jsx` (`/api/auth/me` with `let active = true` cleanup).
- **Routes (`App.jsx`, role-aware navbar):**
  1. `/login` (`LoginPage.jsx`) — Login + Register toggle (`type="text"` on login for local accounts; `type="email"` on register).
  2. `/` (`DashboardPage.jsx`) — Parallel `Promise.all` KPI cards + Recharts bar chart (`minWidth={0}`, `isAnimationActive={false}`), **Pipeline Data Quality Checks** card, filters, pagination, loading/empty/error states (`515 ms` sequential).
  3. `/findings/:id` (`FindingDetailPage.jsx`) — Full metadata + NVD description + **"Ask AI about CVE-..."** shortcut (`/chat?q=...`).
  4. `/patch-plans` (`PatchPlansPage.jsx`) — Agent draft form, formatted `RecommendationText`, expandable `<details>` tool-call trace, Submit & View Trace actions.
  5. `/approvals` (`ApprovalsPage.jsx`, **approver-only**) — Pending queue, per-plan `remarksMap`, Approve/Reject, live Audit Log table.
  6. `/chat` (`ChatPage.jsx`) — `?q=` pre-fill, sample prompts, refusal badge, source citation cards.
- **Responsive:** Verified at `1280×800` desktop and `375×812` mobile.

---

## 8. Key Bugs Hit & Lessons Learned

| Bug | Root Cause | Fix |
|---|---|---|
| Exact CVE RAG returned unrelated CVEs | Vector similarity confuses similar IDs | Route exact `CVE-YYYY-NNNN` to direct SQL (`ADR-004`) |
| RAG printed `date_added` / `cve_id` literally | Tuple unpacking on `psycopg` `dict_row` | Access columns by dict key (`record["due_date"]`) |
| `qwen2.5:3b` refused 8/8 policy questions | Positional bias when verdict was on line 1 | `ANSWER:` first, `INSUFFICIENT_EVIDENCE:` last + 2 examples |
| First live agent run hit `TIMEOUT` | Cold loads of LLM + embedding model ate 90s | `timeout_seconds=180` + pass full remaining time per call |
| Agent `duration_sec` showed `0.0` | DB `NOW()` ran after agent finished | Capture `started_at = datetime.now(UTC)` before agent call |
| Agent `search_policy` got title only | `top_k=1` matched heading-only policy chunk | Enforce `top_k >= 3` and filter `len(chunk_text) > 60` |
| Agent text cut off mid-sentence | `num_predict=500` too short | Increased `num_predict` to `900` |
| `ModuleNotFoundError: No module named 'ai'` | Docker context `./backend` couldn't see `ai/` | Repo-root build context (`-f backend/Dockerfile .`) + `.dockerignore` |
| Stale code at `http://localhost:8000` | No bind mount on `backend` container | Always run `docker compose up -d --build backend` after edits |
| GitHub Actions import error | CI didn't have `backend` on Python path | Configured `pythonpath = . backend` in `pytest.ini` |

---

## 9. Architecture Decision Records (`docs/adr/`)

- `ADR-001` — Unified PostgreSQL 16 + `pgvector` store
- `ADR-002` — Local Ollama (`qwen2.5:3b`) + `sentence-transformers` (384-d) default
- `ADR-003` — Draft-only agent + backend CAB approval + `audit_log`
- `ADR-004` — Hybrid exact-SQL + semantic RAG with `ANSWER:`-first prompt
- `ADR-005` — Pure Python bounded tool-calling loop instead of LangGraph
- `ADR-006` — 7-day chunked NVD API 2.0 ingestion (`>= 6s` delay, 3× retry)

---

## 10. Verification & Acceptance Criteria Snapshot (2026-12-30)

- `ruff check backend tests ai` → **`All checks passed!`**
- `pytest --cov=app --cov-fail-under=60` → **`149/149 passed`, `78.82%` coverage** (**AC-09**)
- `npm --prefix frontend run build` → **passed in `6.69s`**
- `GET /api/quality-checks/?latest_only=true` → **`7/7 PASSED`**
- Dashboard sequential latency → **`515 ms`** (`< 2,000 ms`, **AC-06**)
- RAG 15-question eval → **`100%` hit / `100%` accuracy / `100%` decline / `100%` citations** (**AC-12**)
- Auth & RBAC → `401` unauthenticated, `403` non-approver, `audit_log` persisted (**AC-04**, **AC-11**)
- Secrets check → zero secrets in Git history (**AC-14**)
- Pending before final sign-off → commit & push to turn GitHub Actions **CI green** (**AC-08**), add screenshots in `docs/screenshots/`, finalize `.pptx` presentation.

---

