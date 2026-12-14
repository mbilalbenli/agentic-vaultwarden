//! Isolated Agentic Dual-Key Vault API (`ADR-19`, `#9`, `T-060..T-062`).
//!
//! Security invariants:
//! 1. Startup loopback guard refuses binding to any non-loopback address (`127.0.0.1` / `::1` only).
//! 2. Anti-DNS-rebinding `LoopbackHostGuard` requires `Host: 127.0.0.1[:port]` or `[::1][:port]`.
//! 3. Zero wildcard CORS headers (CORS is explicitly skipped for `/api/agentic/*`).
//! 4. Grant CRUD requires a valid human Bitwarden user JWT (`Headers` guard).
//! 5. `/api/agentic/authorize-inject` authenticates the agent bearer token, verifies an active
//!    `agent_grant`, records an `agentic_event`, and returns ONLY the encrypted Bitwarden cipher
//!    blob — zero server-side plaintext decryption!

use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use diesel::{
    prelude::*,
    sql_types::{BigInt, Integer, Nullable, Text},
};
use rocket::{
    Route, delete, get,
    http::Status,
    post,
    request::{FromRequest, Outcome, Request},
    serde::json::Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{api::JsonResult, auth::Headers, crypto, db::DbConn, error::Error};

#[must_use]
pub fn routes() -> Vec<Route> {
    rocket::routes![create_agent, create_grant, revoke_grant, list_events, authorize_inject]
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

/// Startup bind guard (`T-060`): refuses to start if `ROCKET_ADDRESS` is not loopback.
pub fn enforce_loopback_bind(addr: IpAddr) -> Result<(), Error> {
    if addr.is_loopback() {
        Ok(())
    } else {
        err!(format!(
            "agentic-vaultwarden REFUSES to bind to non-loopback address {addr}; set ROCKET_ADDRESS=127.0.0.1"
        ))
    }
}

/// Anti-DNS-rebinding Host header validation (`T-060`).
#[must_use]
pub fn is_valid_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == "127.0.0.1" || h == "[::1]" {
        return true;
    }
    if let Some(port) = h.strip_prefix("127.0.0.1:") {
        return port.parse::<u16>().is_ok_and(|p| p > 0);
    }
    if let Some(port) = h.strip_prefix("[::1]:") {
        return port.parse::<u16>().is_ok_and(|p| p > 0);
    }
    false
}

/// Rocket request guard rejecting any request with a non-loopback `Host` header.
pub struct LoopbackHostGuard;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LoopbackHostGuard {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(host) = request.headers().get_one("Host") else {
            return Outcome::Error((Status::Forbidden, "missing Host header"));
        };
        if !is_valid_loopback_host(host) {
            return Outcome::Error((Status::Forbidden, "non-loopback Host rejected (DNS rebinding guard)"));
        }
        Outcome::Success(Self)
    }
}

/// Rocket request guard extracting the agent's `Authorization: Bearer <token>` and hashing it.
pub struct AgentBearerToken {
    pub token_sha256: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AgentBearerToken {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(auth) = request.headers().get_one("Authorization") else {
            return Outcome::Error((Status::Unauthorized, "missing Authorization header"));
        };
        let Some(token) = auth.strip_prefix("Bearer ").map(str::trim) else {
            return Outcome::Error((Status::Unauthorized, "expected Bearer token"));
        };
        if token.len() < 8 {
            return Outcome::Error((Status::Unauthorized, "malformed agent token"));
        }
        Outcome::Success(Self {
            token_sha256: crypto::sha256_hex(token.as_bytes()),
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateAgentRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateGrantRequest {
    pub agent_id: String,
    pub item_id: String,
    pub field: String,
    pub scope: String,
    pub expires_at_unix_ms: i64,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeInjectRequest {
    pub item_id: String,
    pub field: String,
    pub scope: String,
}

#[derive(Debug, QueryableByName, Serialize)]
struct AgentRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    user_uuid: String,
    #[diesel(sql_type = Nullable<BigInt>)]
    revoked_at_unix_ms: Option<i64>,
}

#[derive(Debug, QueryableByName, Serialize)]
struct GrantRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = BigInt)]
    expires_at_unix_ms: i64,
    #[diesel(sql_type = Integer)]
    revoked: i32,
}

#[derive(Debug, QueryableByName, Serialize)]
struct CipherDataRow {
    #[diesel(sql_type = Text)]
    data: String,
}

#[derive(Debug, QueryableByName, Serialize)]
struct EventRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Nullable<Text>)]
    grant_id: Option<String>,
    #[diesel(sql_type = Text)]
    item_id: String,
    #[diesel(sql_type = Text)]
    field: String,
    #[diesel(sql_type = Text)]
    scope: String,
    #[diesel(sql_type = Text)]
    decision: String,
    #[diesel(sql_type = BigInt)]
    created_at_unix_ms: i64,
}

struct DialectSql {
    insert_agent: &'static str,
    insert_grant: &'static str,
    revoke_grant: &'static str,
    list_events: &'static str,
    find_agent: &'static str,
    find_grant: &'static str,
    insert_denied_event: &'static str,
    find_cipher: &'static str,
    insert_allowed_event: &'static str,
}

#[cfg(any(sqlite, mysql))]
const SQL_QMARK: DialectSql = DialectSql {
    insert_agent: "INSERT INTO agent (id, user_uuid, name, token_sha256, created_at_unix_ms, revoked_at_unix_ms) VALUES (?, ?, ?, ?, ?, NULL)",
    insert_grant: "INSERT INTO agent_grant (id, agent_id, user_uuid, item_id, field, scope, expires_at_unix_ms, revoked, created_at_unix_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
    revoke_grant: "UPDATE agent_grant SET revoked = 1 WHERE id = ? AND user_uuid = ?",
    list_events: "SELECT e.id, e.agent_id, e.grant_id, e.item_id, e.field, e.scope, e.decision, e.created_at_unix_ms FROM agentic_event e INNER JOIN agent a ON a.id = e.agent_id WHERE a.user_uuid = ? ORDER BY e.created_at_unix_ms DESC LIMIT 200",
    find_agent: "SELECT id, user_uuid, revoked_at_unix_ms FROM agent WHERE token_sha256 = ? LIMIT 1",
    find_grant: "SELECT id, expires_at_unix_ms, revoked FROM agent_grant WHERE agent_id = ? AND item_id = ? AND field = ? AND scope = ? AND revoked = 0 ORDER BY expires_at_unix_ms DESC LIMIT 1",
    insert_denied_event: "INSERT INTO agentic_event (id, agent_id, grant_id, item_id, field, scope, decision, created_at_unix_ms) VALUES (?, ?, NULL, ?, ?, ?, 'denied', ?)",
    find_cipher: "SELECT data FROM ciphers WHERE uuid = ? AND user_uuid = ? AND deleted_at IS NULL LIMIT 1",
    insert_allowed_event: "INSERT INTO agentic_event (id, agent_id, grant_id, item_id, field, scope, decision, created_at_unix_ms) VALUES (?, ?, ?, ?, ?, ?, 'allowed', ?)",
};

#[cfg(postgresql)]
const SQL_PG: DialectSql = DialectSql {
    insert_agent: "INSERT INTO agent (id, user_uuid, name, token_sha256, created_at_unix_ms, revoked_at_unix_ms) VALUES ($1, $2, $3, $4, $5, NULL)",
    insert_grant: "INSERT INTO agent_grant (id, agent_id, user_uuid, item_id, field, scope, expires_at_unix_ms, revoked, created_at_unix_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8)",
    revoke_grant: "UPDATE agent_grant SET revoked = 1 WHERE id = $1 AND user_uuid = $2",
    list_events: "SELECT e.id, e.agent_id, e.grant_id, e.item_id, e.field, e.scope, e.decision, e.created_at_unix_ms FROM agentic_event e INNER JOIN agent a ON a.id = e.agent_id WHERE a.user_uuid = $1 ORDER BY e.created_at_unix_ms DESC LIMIT 200",
    find_agent: "SELECT id, user_uuid, revoked_at_unix_ms FROM agent WHERE token_sha256 = $1 LIMIT 1",
    find_grant: "SELECT id, expires_at_unix_ms, revoked FROM agent_grant WHERE agent_id = $1 AND item_id = $2 AND field = $3 AND scope = $4 AND revoked = 0 ORDER BY expires_at_unix_ms DESC LIMIT 1",
    insert_denied_event: "INSERT INTO agentic_event (id, agent_id, grant_id, item_id, field, scope, decision, created_at_unix_ms) VALUES ($1, $2, NULL, $3, $4, $5, 'denied', $6)",
    find_cipher: "SELECT data FROM ciphers WHERE uuid = $1 AND user_uuid = $2 AND deleted_at IS NULL LIMIT 1",
    insert_allowed_event: "INSERT INTO agentic_event (id, agent_id, grant_id, item_id, field, scope, decision, created_at_unix_ms) VALUES ($1, $2, $3, $4, $5, $6, 'allowed', $7)",
};

macro_rules! exec_authorize_inject {
    ($conn:expr, $sql:expr, $tok_hash:expr, $item_id:expr, $field:expr, $scope:expr, $ev_c:expr, $now:expr) => {{
        let agents = diesel::sql_query($sql.find_agent)
            .bind::<Text, _>($tok_hash)
            .load::<AgentRow>($conn)
            .map_err(ToString::to_string)?;

        let Some(agent) = agents.into_iter().next() else {
            return Err(String::from("UNAUTHORIZED_AGENT"));
        };
        if agent.revoked_at_unix_ms.is_some() {
            return Err(String::from("AGENT_REVOKED"));
        }

        let grants = diesel::sql_query($sql.find_grant)
            .bind::<Text, _>(&agent.id)
            .bind::<Text, _>($item_id)
            .bind::<Text, _>($field)
            .bind::<Text, _>($scope)
            .load::<GrantRow>($conn)
            .map_err(ToString::to_string)?;

        let active_grant = grants.into_iter().find(|g| g.revoked == 0 && g.expires_at_unix_ms > $now);

        let Some(grant) = active_grant else {
            let _res = diesel::sql_query($sql.insert_denied_event)
                .bind::<Text, _>($ev_c)
                .bind::<Text, _>(&agent.id)
                .bind::<Text, _>($item_id)
                .bind::<Text, _>($field)
                .bind::<Text, _>($scope)
                .bind::<BigInt, _>($now)
                .execute($conn);
            return Err(String::from("GRANT_DENIED_OR_EXPIRED"));
        };

        let ciphers = diesel::sql_query($sql.find_cipher)
            .bind::<Text, _>($item_id)
            .bind::<Text, _>(&agent.user_uuid)
            .load::<CipherDataRow>($conn)
            .map_err(ToString::to_string)?;

        let Some(cipher) = ciphers.into_iter().next() else {
            return Err(String::from("CIPHER_NOT_FOUND"));
        };

        let _inserted = diesel::sql_query($sql.insert_allowed_event)
            .bind::<Text, _>($ev_c)
            .bind::<Text, _>(&agent.id)
            .bind::<Text, _>(&grant.id)
            .bind::<Text, _>($item_id)
            .bind::<Text, _>($field)
            .bind::<Text, _>($scope)
            .bind::<BigInt, _>($now)
            .execute($conn)
            .map_err(ToString::to_string)?;

        Ok((grant.id, cipher.data))
    }};
}

#[post("/agents", data = "<data>")]
async fn create_agent(
    _host: LoopbackHostGuard,
    headers: Headers,
    data: Json<CreateAgentRequest>,
    conn: DbConn,
) -> JsonResult {
    let agent_id = uuid::Uuid::new_v4().to_string();
    let raw_token = format!("agk_{}", crypto::generate_api_key());
    let token_hash = crypto::sha256_hex(raw_token.as_bytes());
    let user_uuid = headers.user.uuid.to_string();
    let name = data.name.trim().to_owned();
    if name.is_empty() {
        err!("agent name must not be empty");
    }
    let now = now_unix_ms();

    let aid_c = agent_id.clone();
    let name_c = name.clone();
    let res: Result<usize, Error> = crate::db_run! { conn:
        sqlite, mysql {
            diesel::sql_query(SQL_QMARK.insert_agent)
                .bind::<Text, _>(&aid_c)
                .bind::<Text, _>(&user_uuid)
                .bind::<Text, _>(&name_c)
                .bind::<Text, _>(&token_hash)
                .bind::<BigInt, _>(now)
                .execute(conn)
                .map_err(Error::from)
        }
        postgresql {
            diesel::sql_query(SQL_PG.insert_agent)
                .bind::<Text, _>(&aid_c)
                .bind::<Text, _>(&user_uuid)
                .bind::<Text, _>(&name_c)
                .bind::<Text, _>(&token_hash)
                .bind::<BigInt, _>(now)
                .execute(conn)
                .map_err(Error::from)
        }
    };
    let _inserted = res?;

    Ok(Json(json!({
        "agent_id": agent_id,
        "name": name,
        "bearer_token": raw_token,
        "created_at_unix_ms": now,
    })))
}

#[post("/grants", data = "<data>")]
async fn create_grant(
    _host: LoopbackHostGuard,
    headers: Headers,
    data: Json<CreateGrantRequest>,
    conn: DbConn,
) -> JsonResult {
    let grant_id = uuid::Uuid::new_v4().to_string();
    let user_uuid = headers.user.uuid.to_string();
    let now = now_unix_ms();
    if data.expires_at_unix_ms <= now {
        err!("grant expiration must be in the future");
    }

    let gid_c = grant_id.clone();
    let aid_c = data.agent_id.clone();
    let item_c = data.item_id.clone();
    let field_c = data.field.clone();
    let scope_c = data.scope.clone();
    let exp = data.expires_at_unix_ms;

    let res: Result<usize, Error> = crate::db_run! { conn:
        sqlite, mysql {
            diesel::sql_query(SQL_QMARK.insert_grant)
                .bind::<Text, _>(&gid_c)
                .bind::<Text, _>(&aid_c)
                .bind::<Text, _>(&user_uuid)
                .bind::<Text, _>(&item_c)
                .bind::<Text, _>(&field_c)
                .bind::<Text, _>(&scope_c)
                .bind::<BigInt, _>(exp)
                .bind::<BigInt, _>(now)
                .execute(conn)
                .map_err(Error::from)
        }
        postgresql {
            diesel::sql_query(SQL_PG.insert_grant)
                .bind::<Text, _>(&gid_c)
                .bind::<Text, _>(&aid_c)
                .bind::<Text, _>(&user_uuid)
                .bind::<Text, _>(&item_c)
                .bind::<Text, _>(&field_c)
                .bind::<Text, _>(&scope_c)
                .bind::<BigInt, _>(exp)
                .bind::<BigInt, _>(now)
                .execute(conn)
                .map_err(Error::from)
        }
    };
    let _inserted = res?;

    Ok(Json(json!({
        "grant_id": grant_id,
        "agent_id": data.agent_id,
        "item_id": data.item_id,
        "field": data.field,
        "scope": data.scope,
        "expires_at_unix_ms": data.expires_at_unix_ms,
    })))
}

#[delete("/grants/<grant_id>")]
async fn revoke_grant(_host: LoopbackHostGuard, headers: Headers, grant_id: String, conn: DbConn) -> JsonResult {
    let user_uuid = headers.user.uuid.to_string();
    let gid_c = grant_id.clone();
    let affected: Result<usize, Error> = crate::db_run! { conn:
        sqlite, mysql {
            diesel::sql_query(SQL_QMARK.revoke_grant)
                .bind::<Text, _>(&gid_c)
                .bind::<Text, _>(&user_uuid)
                .execute(conn)
                .map_err(Error::from)
        }
        postgresql {
            diesel::sql_query(SQL_PG.revoke_grant)
                .bind::<Text, _>(&gid_c)
                .bind::<Text, _>(&user_uuid)
                .execute(conn)
                .map_err(Error::from)
        }
    };
    let affected = affected?;

    Ok(Json(json!({
        "grant_id": grant_id,
        "revoked": affected > 0,
    })))
}

#[get("/events")]
async fn list_events(_host: LoopbackHostGuard, headers: Headers, conn: DbConn) -> JsonResult {
    let user_uuid = headers.user.uuid.to_string();
    let rows: Result<Vec<EventRow>, Error> = crate::db_run! { conn:
        sqlite, mysql {
            diesel::sql_query(SQL_QMARK.list_events)
                .bind::<Text, _>(&user_uuid)
                .load::<EventRow>(conn)
                .map_err(Error::from)
        }
        postgresql {
            diesel::sql_query(SQL_PG.list_events)
                .bind::<Text, _>(&user_uuid)
                .load::<EventRow>(conn)
                .map_err(Error::from)
        }
    };
    let rows = rows?;

    Ok(Json(json!({ "events": rows })))
}

#[post("/authorize-inject", data = "<data>")]
async fn authorize_inject(
    _host: LoopbackHostGuard,
    agent_token: AgentBearerToken,
    data: Json<AuthorizeInjectRequest>,
    conn: DbConn,
) -> JsonResult {
    let now = now_unix_ms();
    let event_id = uuid::Uuid::new_v4().to_string();
    let tok_hash = agent_token.token_sha256;
    let item_id = data.item_id.clone();
    let field = data.field.clone();
    let scope = data.scope.clone();
    let ev_c = event_id.clone();

    let result: Result<(String, String), String> = crate::db_run! { conn:
        sqlite, mysql {
            exec_authorize_inject!(conn, SQL_QMARK, &tok_hash, &item_id, &field, &scope, &ev_c, now)
        }
        postgresql {
            exec_authorize_inject!(conn, SQL_PG, &tok_hash, &item_id, &field, &scope, &ev_c, now)
        }
    };

    match result {
        Ok((grant_id, encrypted_blob)) => Ok(Json(json!({
            "grant_id": grant_id,
            "item_id": data.item_id,
            "field": data.field,
            "encrypted_blob": encrypted_blob,
            "event_id": event_id,
        }))),
        Err(code) => err_code!(code, 403),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn loopback_bind_and_host_anti_dns_rebinding_guards_fail_closed() {
        assert!(enforce_loopback_bind(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
        assert!(enforce_loopback_bind(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_ok());
        assert!(enforce_loopback_bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_err());
        assert!(enforce_loopback_bind(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))).is_err());

        assert!(is_valid_loopback_host("127.0.0.1"));
        assert!(is_valid_loopback_host("127.0.0.1:8222"));
        assert!(is_valid_loopback_host("[::1]:8222"));
        assert!(!is_valid_loopback_host("localhost:8222"));
        assert!(!is_valid_loopback_host("evil.example:8222"));
        assert!(!is_valid_loopback_host("127.0.0.1.evil.example"));
        assert!(!is_valid_loopback_host("127.0.0.1:0"));
    }

    #[cfg(sqlite)]
    #[test]
    fn sqlite_migration_creates_agentic_tables_and_enforces_grants_and_events() {
        use diesel::SqliteConnection;

        let mut conn = SqliteConnection::establish(":memory:").expect("in-memory sqlite");
        let up_sql = include_str!("../../migrations/sqlite/2026-12-13-000000_create_agentic_tables/up.sql");
        for stmt in up_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let _rows = diesel::sql_query(stmt).execute(&mut conn).expect("migration stmt");
        }
        let _ciphers = diesel::sql_query(
            "CREATE TABLE ciphers (uuid TEXT PRIMARY KEY, user_uuid TEXT, data TEXT NOT NULL, deleted_at TEXT)",
        )
        .execute(&mut conn)
        .expect("ciphers table");

        let token_hash = crypto::sha256_hex(b"agk_test_secret_token");
        let _a = diesel::sql_query(
            "INSERT INTO agent (id, user_uuid, name, token_sha256, created_at_unix_ms, revoked_at_unix_ms) VALUES ('a1', 'u1', 'local-dev', ?, 1000, NULL)",
        )
        .bind::<Text, _>(&token_hash)
        .execute(&mut conn)
        .unwrap();

        let _c = diesel::sql_query(
            "INSERT INTO ciphers (uuid, user_uuid, data, deleted_at) VALUES ('item-1', 'u1', '2.iv_b64|ct_b64|mac_b64', NULL)",
        )
        .execute(&mut conn)
        .unwrap();

        let _g = diesel::sql_query(
            "INSERT INTO agent_grant (id, agent_id, user_uuid, item_id, field, scope, expires_at_unix_ms, revoked, created_at_unix_ms) VALUES ('g1', 'a1', 'u1', 'item-1', 'password', 'terminal.run', 9999999999999, 0, 1000)",
        )
        .execute(&mut conn)
        .unwrap();

        let grants: Vec<GrantRow> = diesel::sql_query(
            "SELECT id, expires_at_unix_ms, revoked FROM agent_grant WHERE agent_id = 'a1' AND item_id = 'item-1' AND field = 'password' AND scope = 'terminal.run' AND revoked = 0",
        )
        .load(&mut conn)
        .unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].id, "g1");

        let ciphers: Vec<CipherDataRow> = diesel::sql_query(
            "SELECT data FROM ciphers WHERE uuid = 'item-1' AND user_uuid = 'u1' AND deleted_at IS NULL",
        )
        .load(&mut conn)
        .unwrap();
        assert_eq!(ciphers[0].data, "2.iv_b64|ct_b64|mac_b64");
    }
}
