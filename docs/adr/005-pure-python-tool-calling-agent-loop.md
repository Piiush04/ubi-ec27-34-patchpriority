# ADR-005: Pure Python Tool-Calling Loop Instead of LangGraph

- **Status:** Accepted
- **Date:** 2026-12-28

## Context
The Patch Planning Agent needs to choose among 4 tools (`get_top_findings`, `get_cve`, `get_asset_windows`, `search_policy`), respect a step limit and timeout, handle tool errors safely, and save every tool-call trace in `agent_runs`. We also had a tight deadline and wanted code that stays simple and easy to explain.

## Options Considered
1. **Pure Python loop + Ollama native `/api/chat` tool calling:** Minimal code (~240 lines in `ai/agent.py`), zero extra framework dependencies, full control over timeouts, error isolation, and trace format.
2. **LangGraph / LangChain:** Popular workflow framework, but adds heavy packages, extra abstraction layers, and slower Docker builds for a small 4-tool loop.

## Decision
Use a **pure Python bounded tool-calling loop** over Ollama's native `/api/chat` tools API, with:
- Allowlisted `TOOL_DISPATCH` dict (blocks hallucinated tool names like `drop_all_tables`).
- `max_steps=6` and `time.monotonic()` deadline (`timeout_seconds=180`).
- Per-tool `try/except` error isolation so one failed tool never crashes the whole run.
- Always-saved `agent_runs` trace (even on `FAILED` or `TIMEOUT`) with real `started_at` and `finished_at` timestamps.
- Deterministic Python DB write in `patch_plan_service.py` (`DRAFT` only + SLA-compliant dates via `compute_sla_patch_date()`).

## Trade-offs
- **Pros:** Zero extra dependencies, tiny fast Docker image, crystal-clear debugging, easy to unit-test (`tests/backend/test_agent_tools.py`), and easy to explain line-by-line in a review.
- **Cons:** If the workflow later grows into complex branching/parallel sub-agents, migrating to LangGraph would become worthwhile.
