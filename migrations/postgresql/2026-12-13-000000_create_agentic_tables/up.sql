CREATE TABLE IF NOT EXISTS agent (
    id                 TEXT   PRIMARY KEY NOT NULL,
    user_uuid          TEXT   NOT NULL,
    name               TEXT   NOT NULL,
    token_sha256       TEXT   NOT NULL UNIQUE,
    created_at_unix_ms BIGINT NOT NULL,
    revoked_at_unix_ms BIGINT
);

CREATE TABLE IF NOT EXISTS agent_grant (
    id                 TEXT    PRIMARY KEY NOT NULL,
    agent_id           TEXT    NOT NULL REFERENCES agent(id) ON DELETE CASCADE,
    user_uuid          TEXT    NOT NULL,
    item_id            TEXT    NOT NULL,
    field              TEXT    NOT NULL,
    scope              TEXT    NOT NULL,
    expires_at_unix_ms BIGINT  NOT NULL,
    revoked            INTEGER NOT NULL DEFAULT 0,
    created_at_unix_ms BIGINT  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_grant_lookup
    ON agent_grant (agent_id, item_id, field, scope, revoked);

CREATE TABLE IF NOT EXISTS agentic_event (
    id                 TEXT   PRIMARY KEY NOT NULL,
    agent_id           TEXT   NOT NULL,
    grant_id           TEXT,
    item_id            TEXT   NOT NULL,
    field              TEXT   NOT NULL,
    scope              TEXT   NOT NULL,
    decision           TEXT   NOT NULL,
    created_at_unix_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agentic_event_agent_time
    ON agentic_event (agent_id, created_at_unix_ms);
