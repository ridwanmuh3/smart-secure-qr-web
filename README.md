# Smart Secure QR Code

Cryptographically signed QR codes with time-lock encryption for document verification. Built with Nuxt 4, Neon Postgres, and Drand-based time-lock.

## Quickstart

**Requirements:** Node.js ≥ 26 LTS, npm ≥ 11, Neon account/project.

```bash
git clone https://github.com/<your-org>/smart-secure-qr-code.git
cd smart-secure-qr-code
npm install

# Link Neon project and pull DATABASE_URL / DATABASE_URL_UNPOOLED into .env
neon init -y
neon deploy

# Create tables, indexes, and database functions
npm run db:migrate

npm run dev             # http://localhost:3000
```

## Configuration

Environment variables (read from `.env`):

| Variable | Required | Purpose |
|----------|----------|---------|
| `DATABASE_URL` | Yes | Pooled Neon Postgres connection string used by the app (`@neondatabase/serverless`) |
| `DATABASE_URL_UNPOOLED` | Yes for migrations | Direct Neon connection string used by `npm run db:migrate` |
| `NUXT_PUBLIC_BASE_URL` | Recommended | Base URL for QR codes (`{base}/r/:id`). Without it, request origin is used. |
| `NUXT_TRUSTED_PROXY` | No | Set `true` behind reverse proxy (Caddy/nginx) that sets `X-Forwarded-For` |
| `NUXT_VERIFY_TOKEN_TTL_SEC` | No | One-time token lifetime in seconds (default: `90`) |
| `NUXT_SCAN_FINGERPRINT_SECRET` | Recommended | HMAC key for scan source fingerprinting. Use a long random secret in production. |
| `NUXT_APP_BASE_URL` | No | Nuxt app base path (default: `/`) |

`neon deploy` writes `DATABASE_URL` and `DATABASE_URL_UNPOOLED` for the linked branch. Upload limit: **4 MB** (enforced in `shared/constants/upload.ts`, both client and server).

## Database Setup

The schema lives in `db/schema.sql` and is applied with:

```bash
npm run db:migrate
```

It creates all tables, indexes, and the `record_qr_scan` / `cleanup_expired_verification_tokens` functions. The database is only accessed from server routes using `DATABASE_URL`, so no Row Level Security policies are needed.

Clean up expired tokens periodically:

```sql
select public.cleanup_expired_verification_tokens();
```

## Architecture

The app has two layers:

- **`server/api/`** and **`server/routes/`** — thin HTTP adapters that parse requests and call service functions
- **`server/services/`** — business logic as pure functions that take a `Database` instance

| Service | File | Responsibility |
|---------|------|----------------|
| Issuer | `server/services/issuer.ts` | Sign, time-lock, QR-embed, and store documents |
| Verification | `server/services/verification.ts` | Replay, clone-risk, time, signature, and hash checks |
| Keys | `server/services/keys.ts` | Create/import/rotate/revoke/export signing keys |
| Scan Token | `server/services/scan-token.ts` | Issue one-time tokens for `/r/:id` redirects |

Database access is in `server/utils/db.ts`, backed by `@neondatabase/serverless` over HTTP so it works in the Nuxt Node server and Netlify/serverless runtimes without TCP connection pooling issues. Schema migrations use the direct `DATABASE_URL_UNPOOLED` connection.

### How It Works

**Issuing a document:**
1. Upload file → SHA3-256 hash → ECDSA P-256 inner signature
2. Time-lock encrypt the payload (unlocks at `valid_from` via Drand)
3. Outer signature over timestamp + encrypted payload
4. Generate QR code pointing to `/r/:id`; for PDFs, embed QR directly into the document
5. Store payload in Neon Postgres

**Verifying a document:**
1. Scan QR → `/r/:id` issues one-time token → redirects to `/verify/:id?token=...`
2. Server atomically consumes token (replay protection)
3. Clone risk scoring via HMAC source fingerprinting + sliding window
4. Time window check → outer signature verify → tlock decrypt → inner signature verify → hash compare
5. Returns: `authentic` / `tampered` / `expired` / `replay_blocked` / `cloned`

### Key Management

- One shared workspace with one active ECDSA P-256 key pair
- Keys can be generated or imported; private keys stored server-side
- Revoked keys can be permanently removed; existing verifications use stored public key snapshots

### Security

| Attack | Protection |
|--------|-----------|
| QR Cloning | HMAC source fingerprinting + sliding window risk scoring |
| Replay | One-time token per scan, atomically consumed on first use |
| Tampering | Dual ECDSA P-256 signatures + SHA3-256 hash |
| Early Access | Temporal check + Drand time-lock prevents decryption before `valid_from` |
| Expired | Temporal check returns `expired` status |

### Database Tables

| Table | Purpose |
|-------|---------|
| `key_pairs` | ECDSA P-256 key pairs with revocation |
| `qr_payloads` | Signed payloads with public key snapshots |
| `scan_logs` | Physical QR scan audit events |
| `qr_scan_sources` | Per-QR source fingerprint tracking |
| `qr_scan_stats` | Aggregate scan count and clone risk score |
| `verification_tokens` | Short-lived one-time tokens |

## API Reference

All responses: `{ success: boolean, data: T }`. Errors: standard HTTP with `statusCode` + `statusMessage`.

| Method | Path | Notes |
|--------|------|-------|
| `POST` | `/api/issuer/generate` | Multipart: `file`, `key_pair_id`, `valid_from`, `valid_until`, signer metadata, QR position |
| `GET` | `/api/keys` | List shared workspace keys (no private bytes) |
| `POST` | `/api/keys` | `{ name }` — generate new P-256 key, rotates previous active key |
| `POST` | `/api/keys/import` | Multipart: `name`, `type`, `file` (PEM) — import key |
| `DELETE` | `/api/keys/:id` | `?permanent=true` for permanent removal of revoked key |
| `PUT` | `/api/keys/:id/default` | Mark as default for issuing |
| `GET` | `/api/keys/:id/export/public` | Download public key PEM |
| `GET` | `/api/keys/:id/export/private` | Download private key PEM |
| `POST` | `/api/verifier/verify` | `{ secure_id, token }` — URL/camera scan verification |
| `POST` | `/api/verifier/verify-document` | Multipart: `file` (PDF) — extract secure_id from metadata, verify hash |
| `POST` | `/api/verifier/verify-image` | Multipart: `file` (PNG/JPEG) — decode QR, verify |
| `GET` | `/api/verifier/scan-logs/:id` | List scan logs for a document |
| `GET` | `/r/:id` | Issues one-time token, redirects to `/verify/:id?token=...` |

## Testing

```bash
npm test                    # run all tests
npm run test:watch          # watch mode
npm run test:coverage       # with coverage (80% lines, 70% branches)

# Enable network-gated Drand test (~35s)
TLOCK_ONLINE=1 npm test -- tests/unit/tlock.spec.ts
```

Test structure:
- **`tests/unit/`** — pure functions (crypto, QR, PDF, security validators)
- **`tests/integration/`** — business logic against an in-memory `FakeDatabase`
- **`tests/http/`** — real Nitro server with `$fetch` for input validation

## Deployment

### Docker

```bash
task up:fresh    # rebuild image, start all services, wait for healthy
task logs:app    # tail app logs
task down        # stop
```

Requires `DOMAIN` and `DATABASE_URL` in your shell/`.env`. Run `npm run db:migrate` against the target branch before first start.

### Netlify

`netlify.toml` deploys with the Nitro Netlify preset:
- Build: `npm run build`
- Publish: `dist`
- Add `DATABASE_URL`, `NUXT_PUBLIC_BASE_URL`, and `NUXT_SCAN_FINGERPRINT_SECRET` in Netlify env vars

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `503` "Database schema is outdated" | Run `npm run db:migrate` |
| `503` "Neon database credentials are invalid" | Check `DATABASE_URL` from `neon deploy` |
| `503` "Missing DATABASE_URL" | Run `neon deploy` or set `DATABASE_URL` |
| `503` "Time-lock service is unavailable" | Check outbound network to `api.drand.sh` |
| `422` "Failed to embed QR into PDF" | Re-export the PDF as valid format |
| `not_yet_valid` after issuing | Wait until `valid_from` time passes |
| `replay_blocked` on valid link | Rescan QR to get fresh one-time token |

## License

MIT License — Copyright (c) 2026 FAST Research Group
