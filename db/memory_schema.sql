-- ARTEX long-term cognitive memory: production PostgreSQL schema.
-- Mirrors the Markdown plane in package memory; apply alongside db/schema.sql.
-- Requires pgvector (CREATE EXTENSION IF NOT EXISTS vector).

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS memory_banks (
    id TEXT PRIMARY KEY,
    disposition JSONB NOT NULL DEFAULT '{"skepticism":0.5,"literalism":0.4,"empathy":0.5}'::jsonb,
    strategy_weights JSONB NOT NULL DEFAULT '{"semantic":1,"keyword":1,"graph":1,"temporal":1,"rounds":0}'::jsonb,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS memory_items (
    id TEXT PRIMARY KEY,
    bank_id TEXT NOT NULL REFERENCES memory_banks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('world_fact','experience','observation','strategy','mental_model')),
    durability TEXT NOT NULL CHECK (durability IN ('permanent','temporary')),
    content TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    source_id TEXT NOT NULL DEFAULT '',
    entities TEXT[] NOT NULL DEFAULT '{}',
    tags TEXT[] NOT NULL DEFAULT '{}',
    evidence TEXT[] NOT NULL DEFAULT '{}',
    proof_count INTEGER NOT NULL DEFAULT 0,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.75,
    importance DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    access_count INTEGER NOT NULL DEFAULT 0,
    strength DOUBLE PRECISION NOT NULL DEFAULT 30,
    recall_count INTEGER NOT NULL DEFAULT 0,
    last_recalled TIMESTAMPTZ NOT NULL DEFAULT now(),
    compression_level INTEGER NOT NULL DEFAULT 0,
    embedding vector(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_access TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    archived BOOLEAN NOT NULL DEFAULT false,
    archive_reason TEXT NOT NULL DEFAULT '',
    merged_into TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    invalid_from TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_memory_items_bank_live ON memory_items(bank_id, archived, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_memory_items_kind ON memory_items(bank_id, kind);
CREATE INDEX IF NOT EXISTS idx_memory_items_entities ON memory_items USING gin(entities);
CREATE INDEX IF NOT EXISTS idx_memory_items_tags ON memory_items USING gin(tags);
CREATE INDEX IF NOT EXISTS idx_memory_items_embedding ON memory_items USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_memory_items_expires ON memory_items(bank_id, expires_at) WHERE archived = false;

-- Hindsight mental-model pages: living Markdown documents refreshed in background.
CREATE TABLE IF NOT EXISTS memory_pages (
    bank_id TEXT NOT NULL REFERENCES memory_banks(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    question TEXT NOT NULL,
    content TEXT NOT NULL,
    source_ids TEXT[] NOT NULL DEFAULT '{}',
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (bank_id, name)
);

-- ALMA memory sleep / consolidation audit + token accounting.
CREATE TABLE IF NOT EXISTS memory_sleep_runs (
    id TEXT PRIMARY KEY,
    bank_id TEXT NOT NULL REFERENCES memory_banks(id) ON DELETE CASCADE,
    dry_run BOOLEAN NOT NULL DEFAULT false,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    examined INTEGER NOT NULL DEFAULT 0,
    exact_duplicates INTEGER NOT NULL DEFAULT 0,
    expired INTEGER NOT NULL DEFAULT 0,
    near_duplicates INTEGER NOT NULL DEFAULT 0,
    borderline INTEGER NOT NULL DEFAULT 0,
    observations INTEGER NOT NULL DEFAULT 0,
    pages_refreshed INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_memory_sleep_runs_bank ON memory_sleep_runs(bank_id, started_at DESC);

-- Meta-learning feedback log: which strategy surfaced useful memories.
CREATE TABLE IF NOT EXISTS memory_feedback (
    id BIGSERIAL PRIMARY KEY,
    bank_id TEXT NOT NULL REFERENCES memory_banks(id) ON DELETE CASCADE,
    query TEXT NOT NULL,
    useful_ids TEXT[] NOT NULL DEFAULT '{}',
    weights_before JSONB NOT NULL,
    weights_after JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_memory_feedback_bank ON memory_feedback(bank_id, created_at DESC);

-- Memory Defense audit (Hindsight-style secret/PII redaction log).
CREATE TABLE IF NOT EXISTS memory_defense_events (
    id BIGSERIAL PRIMARY KEY,
    bank_id TEXT NOT NULL REFERENCES memory_banks(id) ON DELETE CASCADE,
    patterns TEXT[] NOT NULL DEFAULT '{}',
    action TEXT NOT NULL DEFAULT 'redact',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
