# ADR-003: Draft-Only AI Agent with Backend CAB Approval and Audit Log

- **Status:** Accepted
- **Date:** 2026-12-15 (updated 2026-12-30)

## Context
Patching production servers affects uptime and security SLAs. An AI agent should help analysts group high-risk findings and suggest a plan, but it must never approve production changes on its own.

## Options Considered
1. **Draft-only agent + backend RBAC + `audit_log`:** The agent can only create `DRAFT` plans linked to an `agent_runs` trace. A human with the `approver` role must approve or reject through backend endpoints, and every decision is written to `audit_log`.
2. **Auto-approval by the agent, or hiding buttons only in the UI:** Unsafe because hiding UI buttons does not protect the API.

## Decision
Enforce the approval boundary on the **backend**:
- The agent has **no approve/reject tool**.
- `POST /api/patch-plans/draft` only inserts `status='DRAFT'`, and Python deterministically calculates SLA-compliant dates (`compute_sla_patch_date()`).
- `POST /api/patch-plans/{id}/approve` and `/reject` require `approver` role (`403 Forbidden` for normal users) and record every decision inside one DB transaction in `audit_log`.

## Trade-offs
- **Pros:** Strong security, human accountability, guaranteed SLA dates (**AC-03**), and a complete audit trail (**AC-04**).
- **Cons:** Adds a review step before a plan becomes `APPROVED`, which is the exact behavior real Change Advisory Boards require.
