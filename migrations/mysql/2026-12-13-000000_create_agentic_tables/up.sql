CREATE TABLE IF NOT EXISTS agent (
    id                 CHAR(36)     NOT NULL PRIMARY KEY,
    user_uuid          CHAR(36)     NOT NULL,
    name               VARCHAR(255) NOT NULL,
    token_sha256       CHAR(64)     NOT NULL UNIQUE,
    created_at_unix_ms BIGINT       NOT NULL,
    revoked_at_unix_ms BIGINT
);

CREATE TABLE IF NOT EXISTS agent_grant (
    id                 CHAR(36)     NOT NULL PRIMARY KEY,
    agent_id           CHAR(36)     NOT NULL,
    user_uuid          CHAR(36)     NOT NULL,
    item_id            CHAR(36)     NOT NULL,
    field              VARCHAR(128) NOT NULL,
    scope              VARCHAR(128) NOT NULL,
    expires_at_unix_ms BIGINT       NOT NULL,
    revoked            INTEGER      NOT NULL DEFAULT 0,
    created_at_unix_ms BIGINT       NOT NULL,
    FOREIGN KEY (agent_id) REFERENCES agent(id) ON DELETE CASCADE
);

CREATE INDEX idx_agent_grant_lookup
    ON agent_grant (agent_id, item_id, field, scope, revoked);

CREATE TABLE IF NOT EXISTS agentic_event (
    id                 CHAR(36)     NOT NULL PRIMARY KEY,
    agent_id           CHAR(36)     NOT NULL,
    grant_id           CHAR(36),
    item_id            CHAR(36)     NOT NULL,
    field              VARCHAR(128) NOT NULL,
    scope              VARCHAR(128) NOT NULL,
    decision           VARCHAR(32)  NOT NULL,
    created_at_unix_ms BIGINT       NOT NULL
);

CREATE INDEX idx_agentic_event_agent_time
    ON agentic_event (agent_id, created_at_unix_ms);
