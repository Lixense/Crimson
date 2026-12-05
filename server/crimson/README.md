# Crimson VPS License & Gated Binary Server (`crimson-server`)

Self-hosted, single-binary Rust server for CrimsonBrowser Ed25519 license
leases, atomic SQLite seat enforcement, Polar billing webhooks, gated binary
downloads (Cloudflare R2 SigV4 presigned URLs or local streaming), and an
embedded dark admin dashboard.

Byte-for-byte compatible with:
- C++ runtime (`browser/patches/0058-network-license-runtime.patch` / `crimson_license.cc`)
- Python SDK (`python/src/crimson/licensing.py`)
- TypeScript SDK (`typescript/src/licensing.ts`)
- Cloudflare Worker keygen (`server/license-worker/scripts/keygen.mjs`)

## Quick Start (VPS with Docker Compose + Auto-HTTPS)

```bash
cd server/crimson
cp .env.example .env

# 1. Generate an Ed25519 keypair (export CRIMSON_LICENSE_PUBKEY when building Chromium)
cargo run --release -- keygen
# Or with Docker after building:
# docker compose -f deploy/docker-compose.yml run --rm crimson-server keygen

# 2. Edit .env: set CRIMSON_DOMAIN, ED25519_PRIVATE_KEY, and ADMIN_TOKEN
# 3. Launch crimson-server + Caddy automatic TLS
docker compose -f deploy/docker-compose.yml up -d --build
```

Verify health:

```bash
curl -s https://license.example.com/health
```

Open the embedded admin dashboard at `https://license.example.com/admin`.

## CLI Subcommands

```bash
crimson-server [serve]            # Start HTTP server (default)
crimson-server keygen [--json]    # Generate PKCS#8 base64 private key + 64-hex CRIMSON_LICENSE_PUBKEY
crimson-server sign-dev-lease     # Sign a local Patch 0058 dev lease (--private-key, --sub, --tier, --ttl, --json)
```

## HTTP API

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | `{ ok, service, version, keys, active_seats, time }` |
| `POST` | `/v1/lease` | Bearer / JSON `license_key` | Atomically acquires/renews a seat (`BEGIN IMMEDIATE`) and returns `{ lease, payload, session_id, refresh_after_sec }` |
| `POST` | `/v1/heartbeat` | Bearer / JSON `license_key` | Refreshes active `session_id` seat TTL and re-signs a fresh Ed25519 lease |
| `GET` | `/v1/download` | Bearer `CRIMSON_LICENSE_KEY` | Gated binary download (`?os=linux\|windows\|macos&arch=x86_64\|arm64&version=...&format=redirect\|json`). Issues 5-min R2 SigV4 presigned URL when `R2_*` is set, else streams from `CRIMSON_BINARIES_DIR` |
| `POST` | `/v1/webhooks/polar` | Polar HMAC-SHA256 | Idempotently issues keys on `subscription.active` / `order.paid` and revokes on `subscription.revoked` / `subscription.canceled` |
| `GET` | `/v1/admin/keys` | Bearer `ADMIN_TOKEN` | List all license keys with live `active_seats` counts (never exposes plaintext keys) |
| `POST` | `/v1/admin/keys` | Bearer `ADMIN_TOKEN` | Issue a new license key (`{ sub, tier?, max_seats?, expires_at?, license_key? }`) |
| `DELETE` | `/v1/admin/keys/:id` | Bearer `ADMIN_TOKEN` | Revoke by key `id`, raw key, or `sha256:<hash>` and clear active seats |
| `GET` | `/v1/admin/seats` | Bearer `ADMIN_TOKEN` | List active non-expired seats |
| `GET` | `/admin` | Embedded UI | Single-page dark Crimson admin dashboard |

## Wire Format (Patch 0058)

- Lease token: `<b64url_nopad(payload_json_utf8)>.<b64url_nopad(64B_ed25519_sig)>`
- Ed25519 signs the raw UTF-8 `payload_json_utf8` bytes.
- Payload JSON: `{"v":1,"sub":str,"tier":str,"iat":i64,"exp":i64,"grace":i64,"nonce":64_lower_hex,"machine":str,"seats":u32,"sealed_key":64_lower_hex}`
- `ED25519_PRIVATE_KEY` accepts either PKCS#8 base64 (exact output of `keygen` / `keygen.mjs`) or a 64-char hex raw 32-byte seed.

## Local Development & Tests

```bash
cargo test --manifest-path server/crimson/Cargo.toml
```
