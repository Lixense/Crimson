# CrimsonBrowser License Worker

Edge Ed25519 lease & seat-enforcement server built on Cloudflare Workers + KV.
Pairs with C++ patch `0058-network-license-runtime.patch` and the Python/TypeScript
`LicenseClient` / `LeaseRefresher`.

## 1. Generate an Ed25519 Keypair

```bash
node scripts/keygen.mjs generate
```

- Save `ED25519_PRIVATE_KEY` (base64 PKCS#8) as a Cloudflare Worker secret.
- Pass `CRIMSON_LICENSE_PUBKEY` (64-char hex raw public key) into Chromium builds
  via `browser/scripts/gn-args.sh` to enable compiled-in license verification.

## 2. Create KV Namespaces & Deploy

```bash
wrangler kv namespace create LICENSES
wrangler kv namespace create SEATS
# Paste returned IDs into wrangler.toml

wrangler secret put ED25519_PRIVATE_KEY
wrangler secret put ADMIN_TOKEN
wrangler deploy
```

## 3. Issue & Revoke Customer Keys

```bash
# Issue key
curl -X POST https://license.example.com/v1/admin/keys \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"sub":"acme-corp","tier":"enterprise","max_seats":20}'

# Revoke key
curl -X DELETE https://license.example.com/v1/admin/keys/<license_key_or_sha256:hash> \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

## 4. Offline Local Dev Lease

```bash
node scripts/keygen.mjs sign-dev-lease --sub dev-01 --tier pro --ttl 3600 --json
```

## API Endpoints

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /health` | None | Liveness probe (`{ ok, service, time }`) |
| `POST /v1/lease` | `Bearer <CRIMSON_LICENSE_KEY>` | Acquire signed Ed25519 lease + seat reservation (`429` if seat limit reached, `401` with key length diagnostic) |
| `POST /v1/heartbeat` | `Bearer <CRIMSON_LICENSE_KEY>` | Refresh an active lease and extend seat TTL |
| `POST /v1/admin/keys` | `Bearer <ADMIN_TOKEN>` | Issue a new license key (stored as SHA-256 hash in KV) |
| `DELETE /v1/admin/keys/:key` | `Bearer <ADMIN_TOKEN>` | Revoke a license key |
