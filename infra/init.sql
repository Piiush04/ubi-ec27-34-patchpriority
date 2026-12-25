CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS cves (
    cve_id VARCHAR(32) PRIMARY KEY,
    published_at TIMESTAMPTZ,
    description TEXT NOT NULL,
    cvss_v31_score NUMERIC(3, 1) CHECK (cvss_v31_score IS NULL OR (cvss_v31_score >= 0.0 AND cvss_v31_score <= 10.0)),
    cpe_products JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id VARCHAR(32) PRIMARY KEY REFERENCES cves(cve_id) ON DELETE CASCADE,
    date_added DATE NOT NULL,
    due_date DATE NOT NULL,
    required_action TEXT NOT NULL,
    known_ransomware_use BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id VARCHAR(64) PRIMARY KEY,
    hostname VARCHAR(128) NOT NULL UNIQUE,
    environment VARCHAR(32) NOT NULL DEFAULT 'production',
    criticality VARCHAR(16) NOT NULL CHECK (criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    internet_facing BOOLEAN NOT NULL DEFAULT FALSE,
    maintenance_windows JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id VARCHAR(64) PRIMARY KEY,
    cve_id VARCHAR(32) NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    asset_id VARCHAR(64) NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'IN_PROGRESS', 'PATCHED', 'WAIVED')),
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sla_due_at TIMESTAMPTZ,
    UNIQUE (cve_id, asset_id)
);

CREATE TABLE IF NOT EXISTS risk_scores (
    finding_id VARCHAR(64) PRIMARY KEY REFERENCES findings(finding_id) ON DELETE CASCADE,
    risk_score NUMERIC(5, 2) NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 100.0),
    priority_tier VARCHAR(16) NOT NULL CHECK (priority_tier IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    is_kev BOOLEAN NOT NULL DEFAULT FALSE,
    sla_days INTEGER NOT NULL CHECK (sla_days IN (3, 7, 30, 90)),
    calculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    user_id VARCHAR(64) PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'approver')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_runs (
    run_id VARCHAR(64) PRIMARY KEY,
    requested_by_user_id VARCHAR(64) REFERENCES users(user_id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'RUNNING' CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED', 'TIMEOUT')),
    step_count INTEGER NOT NULL DEFAULT 0 CHECK (step_count >= 0),
    tool_calls_trace JSONB NOT NULL DEFAULT '[]'::jsonb,
    final_recommendation TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS patch_plans (
    plan_id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(200) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED')),
    agent_run_id VARCHAR(64) REFERENCES agent_runs(run_id) ON DELETE SET NULL,
    created_by_user_id VARCHAR(64) REFERENCES users(user_id) ON DELETE SET NULL,
    approved_by_user_id VARCHAR(64) REFERENCES users(user_id) ON DELETE SET NULL,
    scheduled_window_start TIMESTAMPTZ,
    scheduled_window_end TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS patch_plan_items (
    plan_id VARCHAR(64) NOT NULL REFERENCES patch_plans(plan_id) ON DELETE CASCADE,
    finding_id VARCHAR(64) NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
    planned_patch_date DATE NOT NULL,
    item_status VARCHAR(32) NOT NULL DEFAULT 'PLANNED' CHECK (item_status IN ('PLANNED', 'COMPLETED', 'SKIPPED')),
    PRIMARY KEY (plan_id, finding_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id VARCHAR(64) PRIMARY KEY,
    actor_user_id VARCHAR(64) REFERENCES users(user_id) ON DELETE SET NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS embeddings (
    chunk_id VARCHAR(64) PRIMARY KEY,
    source_type VARCHAR(32) NOT NULL CHECK (source_type IN ('cve', 'kev', 'policy')),
    record_id VARCHAR(128) NOT NULL,
    section_ref VARCHAR(128) NOT NULL,
    chunk_text TEXT NOT NULL,
    embedding vector(384),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS quality_checks (
    check_id VARCHAR(64) PRIMARY KEY,
    run_id VARCHAR(64) NOT NULL,
    check_name VARCHAR(128) NOT NULL,
    target_table VARCHAR(64) NOT NULL,
    passed BOOLEAN NOT NULL,
    failed_count BIGINT NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    details TEXT,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves(cvss_v31_score);
CREATE INDEX IF NOT EXISTS idx_assets_criticality_exposure ON assets(criticality, internet_facing);
CREATE INDEX IF NOT EXISTS idx_findings_status_cve_asset ON findings(status, cve_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_risk_scores_priority_score ON risk_scores(priority_tier, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_patch_plans_status ON patch_plans(status);
CREATE INDEX IF NOT EXISTS idx_audit_log_entity_created ON audit_log(entity_type, entity_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_embeddings_source_record ON embeddings(source_type, record_id);
CREATE INDEX IF NOT EXISTS idx_quality_checks_run_id ON quality_checks(run_id);