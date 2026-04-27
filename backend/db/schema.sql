CREATE DATABASE IF NOT EXISTS hawkeye;

CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY,
    native_id TEXT UNIQUE,
    cloud TEXT,
    account_id TEXT,
    region TEXT,
    name TEXT,
    type TEXT,
    sub_type TEXT,
    is_public BOOLEAN,
    is_running BOOLEAN,
    image TEXT,
    attached_role_arn TEXT,
    risk_score INT DEFAULT 0,
    raw_data JSONB,
    collected_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY,
    asset_id UUID REFERENCES assets(id) ON DELETE CASCADE,
    type TEXT,
    severity TEXT,
    title TEXT,
    description TEXT,
    fix TEXT,
    cve_id TEXT,
    package TEXT,
    installed_version TEXT,
    fixed_version TEXT,
    cvss FLOAT,
    has_exploit BOOLEAN DEFAULT FALSE,
    secret_type TEXT,
    env_var_name TEXT,
    is_valid BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS runtime_alerts (
    id UUID PRIMARY KEY,
    asset_id UUID REFERENCES assets(id) ON DELETE SET NULL,
    rule_name TEXT,
    priority TEXT,
    container_id TEXT,
    container_image TEXT,
    raw_alert JSONB,
    is_correlated BOOLEAN DEFAULT FALSE,
    correlation_reason TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
