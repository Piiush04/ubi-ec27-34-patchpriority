## Overview
ER diagram **PatchPriority** and Relationships:
- **Vulnerability & Asset Layer (`cves`, `kev`, `assets`, `findings`)**: NVD CVEs, CISA KEV catalog, 500 synthetic assets, and 10,000 scanner findings.
- **Prioritization & Patch Planning Layer (`risk_scores`, `patch_plans`, `patch_plan_items`)**: Stores each finding's risk score and priority tier (`CRITICAL` 3d, `HIGH` 7d, `MEDIUM` 30d, `LOW` 90d), which the Patch Planning Agent uses to draft patch plans.
- **Auth, Approval & Audit Layer (`users`, `audit_log`, `agent_runs`)**: JWT/RBAC users (`user`, `approver`), agent execution traces, and an audit trail for every approval, rejection, and status change.
- **RAG & Data Quality Layer (`embeddings`, `quality_checks`)**: Local embeddings (`pgvector`) and pipeline data quality check results.


## Mermaid ER Diagram

```mermaid
erDiagram
    cves {
        varchar cve_id PK
        timestamptz published_at
        text description
        numeric cvss_v31_score
        jsonb cpe_products
        timestamptz created_at
    }

    kev {
        varchar cve_id PK,FK
        date date_added
        date due_date
        text required_action
        boolean known_ransomware_use
        timestamptz created_at
    }

    assets {
        varchar asset_id PK
        varchar hostname
        varchar environment
        varchar criticality
        boolean internet_facing
        jsonb maintenance_windows
        timestamptz created_at
    }

    findings {
        varchar finding_id PK
        varchar cve_id FK
        varchar asset_id FK
        varchar status
        timestamptz detected_at
        timestamptz sla_due_at
    }

    risk_scores {
        varchar finding_id PK,FK
        numeric risk_score
        varchar priority_tier
        boolean is_kev
        integer sla_days
        timestamptz calculated_at
    }

    users {
        varchar user_id PK
        varchar email UK
        varchar password_hash
        varchar role
        boolean is_active
        timestamptz created_at
    }

    agent_runs {
        varchar run_id PK
        varchar requested_by_user_id FK
        varchar status
        integer step_count
        jsonb tool_calls_trace
        text final_recommendation
        timestamptz started_at
        timestamptz finished_at
    }

    patch_plans {
        varchar plan_id PK
        varchar title
        varchar status
        varchar agent_run_id FK
        varchar created_by_user_id FK
        varchar approved_by_user_id FK
        timestamptz scheduled_window_start
        timestamptz scheduled_window_end
        timestamptz created_at
        timestamptz updated_at
    }

    patch_plan_items {
        varchar plan_id PK,FK
        varchar finding_id PK,FK
        date planned_patch_date
        varchar item_status
    }

    audit_log {
        varchar audit_id PK
        varchar actor_user_id FK
        varchar entity_type
        varchar entity_id
        varchar action
        jsonb details
        timestamptz created_at
    }

    embeddings {
        varchar chunk_id PK
        varchar source_type
        varchar record_id
        varchar section_ref
        text chunk_text
        vector embedding
        timestamptz created_at
    }

    quality_checks {
        varchar check_id PK
        varchar run_id
        varchar check_name
        varchar target_table
        boolean passed
        bigint failed_count
        text details
        timestamptz checked_at
    }

    cves ||--o| kev : "exploited_in"
    cves ||--o{ findings : "matched_by"
    assets ||--o{ findings : "affected_in"
    findings ||--|| risk_scores : "scored_as"
    findings ||--o{ patch_plan_items : "scheduled_in"
    patch_plans ||--o{ patch_plan_items : "contains"
    users ||--o{ agent_runs : "triggers"
    agent_runs ||--o{ patch_plans : "proposes"
    users ||--o{ patch_plans : "authors_or_approves"
    users ||--o{ audit_log : "performs"