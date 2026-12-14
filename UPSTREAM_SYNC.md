# agentic-vaultwarden — Upstream Sync & License Boundary (AGPL-3.0-only)

This repository is a minimal, isolated fork of [`dani-garcia/vaultwarden`](https://github.com/dani-garcia/vaultwarden)
licensed strictly under **AGPL-3.0-only** per `ADR-19`.

## Architectural Isolation
- `agentic-client` (`vault-bridge`) communicates with this binary **strictly over `http://127.0.0.1:<port>`**.
- Zero code from this repository is linked into the Apache-2.0/MIT `agent-farm` Rust workspace.
- Mounted as an isolated git submodule (`external/agentic-vaultwarden`) outside `src/Cargo.toml`.
- **Zero-Knowledge Dual-Key Model:** `/api/agentic/authorize-inject` verifies the agent bearer token and
  active human-approved `agent_grant`, logs an `agentic_event`, and returns **only the encrypted Bitwarden
  cipher blob**. The server never decrypts vault secrets.

## Upstream Patch Footprint (3 minimal hooks + 2 additive items)
1. `migrations/{sqlite,mysql,postgresql}/2026-12-13-000000_create_agentic_tables/` — additive `agent`, `agent_grant`, `agentic_event` tables across all upstream DB backends.
2. `src/api/agentic.rs` — self-contained Rocket module (loopback bind guard, anti-DNS-rebinding `Host` guard, grant CRUD, `authorize-inject`).
3. `src/api/mod.rs` — exports `pub mod agentic;` and `agentic_routes`.
4. `src/main.rs` — enforces `enforce_loopback_bind(config.address)?` at startup and mounts `/api/agentic`.
5. `src/util.rs` — skips CORS headers on `/api/agentic/*` (zero wildcard CORS).

## Rebasing on Upstream Releases
```bash
git fetch upstream
git rebase upstream/main
cargo test --features sqlite agentic
```
