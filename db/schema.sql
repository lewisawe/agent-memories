-- Fraud/AML triage agent: append-only memory ledger on CockroachDB.
-- Design principles:
--   * agent_memory and decisions are APPEND-ONLY (never UPDATE/DELETE in app code).
--   * every memory row carries a timestamp, so we can reconstruct the agent's exact
--     knowledge at any past instant (durable replay), independent of MVCC GC.
--   * AS OF SYSTEM TIME gives the same replay natively within the GC window (demo beat).
--   * case_claims uses SERIALIZABLE isolation so two agents never double-process a case.

-- Institutional memory: known suspicious-activity typologies the agent recalls against.
CREATE TABLE IF NOT EXISTS known_patterns (
    pattern_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    label        STRING NOT NULL,
    description  STRING NOT NULL,
    severity     STRING NOT NULL DEFAULT 'medium',   -- low | medium | high
    embedding    VECTOR(256) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Incoming alerts/transactions to triage.
CREATE TABLE IF NOT EXISTS cases (
    case_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_ref  STRING,
    customer_ref  STRING,
    amount        DECIMAL,
    currency      STRING DEFAULT 'USD',
    description   STRING NOT NULL,
    status        STRING NOT NULL DEFAULT 'open',     -- open | claimed | decided
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Serializable coordination: a case can be claimed by exactly one agent.
-- The UNIQUE(case_id) + SERIALIZABLE isolation guarantees no double-processing.
CREATE TABLE IF NOT EXISTS case_claims (
    case_id     UUID NOT NULL REFERENCES cases(case_id),
    agent_id    STRING NOT NULL,
    claimed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_case_claims PRIMARY KEY (case_id)
);

-- APPEND-ONLY memory ledger. Every observation, recall, and decision the agent
-- makes is written here as an immutable, timestamped, embedded row.
CREATE TABLE IF NOT EXISTS agent_memory (
    memory_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id     UUID REFERENCES cases(case_id),
    agent_id    STRING NOT NULL,
    kind        STRING NOT NULL,                      -- observation | recall | rationale | decision
    content     STRING NOT NULL,
    embedding   VECTOR(256) NOT NULL,
    meta        JSONB NOT NULL DEFAULT '{}'::JSONB,
    prev_hash   STRING,                               -- tamper-evident chain: hash of the prior row
    row_hash    STRING,                               -- v1: sha256(prev_hash|memory_id|kind|content); v2: + case_id|agent_id|embedding|meta
    hash_version INT2,                                -- 1 = legacy 3-field chain, 2 = full-field chain; NULL = pre-chain legacy row
    ts          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Backfill columns for clusters created before the hash chain existed.
ALTER TABLE agent_memory ADD COLUMN IF NOT EXISTS prev_hash STRING;
ALTER TABLE agent_memory ADD COLUMN IF NOT EXISTS row_hash STRING;
-- Migration-safe: existing rows keep hash_version NULL and are verified under v1 (or as
-- legacy when row_hash is NULL). New rows are written as v2. No backfill/rewrite of history.
ALTER TABLE agent_memory ADD COLUMN IF NOT EXISTS hash_version INT2;

-- APPEND-ONLY decision records. snapshot_hlc is the cluster logical timestamp captured
-- at decision time; replaying AS OF SYSTEM TIME snapshot_hlc reconstructs exactly what
-- memory the agent could see when it decided.
CREATE TABLE IF NOT EXISTS decisions (
    decision_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id           UUID NOT NULL REFERENCES cases(case_id),
    agent_id          STRING NOT NULL,
    action            STRING NOT NULL,                -- flag | clear | escalate
    rationale         STRING NOT NULL,
    confidence        FLOAT8,
    snapshot_hlc      DECIMAL NOT NULL,               -- cluster_logical_timestamp() at decision
    recalled_ids      JSONB NOT NULL DEFAULT '[]'::JSONB,
    model_id          STRING,
    decided_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Vector indexes for semantic recall.
CREATE VECTOR INDEX IF NOT EXISTS idx_known_patterns_embedding ON known_patterns (embedding);
CREATE VECTOR INDEX IF NOT EXISTS idx_agent_memory_embedding ON agent_memory (embedding);

-- Supporting indexes.
CREATE INDEX IF NOT EXISTS idx_agent_memory_case ON agent_memory (case_id, ts);
CREATE INDEX IF NOT EXISTS idx_decisions_case ON decisions (case_id, decided_at);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases (status, created_at);
