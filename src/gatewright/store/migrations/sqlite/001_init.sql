-- Gatewright Phase 1 dual-graph SQLite parity schema.

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'init',
    budget_json TEXT NOT NULL DEFAULT '{}',
    usage_json TEXT NOT NULL DEFAULT '{}',
    threat_model_md TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_scope (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
    mode TEXT NOT NULL,
    allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
    excluded_paths_json TEXT NOT NULL DEFAULT '[]',
    banned_classes_json TEXT NOT NULL DEFAULT '[]',
    rate_limit_rps REAL NOT NULL DEFAULT 2.0,
    window_start TEXT,
    window_end TEXT,
    ownership_proof_json TEXT NOT NULL DEFAULT '{}',
    signature TEXT,
    verified INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS goals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS constraints (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    rule TEXT NOT NULL,
    enforced_in TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    parent_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    dedup_key TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (task_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    direction_key TEXT,
    intent_type TEXT,
    claimed_by TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    step_index INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exploration_edges (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    from_node_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    to_node_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    edge_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (task_id, from_node_id, to_node_id, edge_type)
);

CREATE TABLE IF NOT EXISTS anchors (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (task_id, node_id, asset_id, relation)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    tool TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    file TEXT,
    line INTEGER,
    end_line INTEGER,
    snippet TEXT,
    secret_fingerprint TEXT,
    cwe_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'unconfirmed',
    reachability TEXT NOT NULL DEFAULT 'unverified',
    triage_note TEXT,
    fix_patch TEXT,
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    node_id TEXT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (task_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS finding_evidence (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    location TEXT,
    quote TEXT,
    replay_command TEXT,
    expected TEXT,
    actual TEXT,
    http_request TEXT,
    http_response TEXT,
    validator_verdict TEXT NOT NULL DEFAULT 'pending',
    validator_notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    direction_key TEXT NOT NULL,
    direction_type TEXT NOT NULL,
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    status TEXT NOT NULL,
    intent_node_id TEXT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (task_id, direction_key)
);

CREATE INDEX IF NOT EXISTS idx_assets_task ON assets(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_nodes_task_status ON exploration_nodes(task_id, kind, status);
CREATE INDEX IF NOT EXISTS idx_findings_task_status ON findings(task_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON finding_evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_activity_task ON activity(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_coverage_task ON coverage(task_id, status);
