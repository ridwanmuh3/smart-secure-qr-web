# Smart Secure QR Code

Cryptographically signed QR codes with time-lock encryption for document verification. Built with Nuxt 4, Neon Postgres, and Drand-based time-lock.

## Quickstart

**Requirements:** Node.js >= 26 LTS, npm >= 11, Neon account/project.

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

Open `/login` and either create an account or click **Continue with Demo Account** to test immediately without registration. Public QR verification (`/verifier`, `/r/:id`, `/verify/:id`) works without signing in.

## Configuration

Environment variables (read from `.env`):

| Variable | Required | Purpose |
|----------|----------|---------|
| `DATABASE_URL` | Yes | Pooled Neon Postgres connection string used by the app (`@neondatabase/serverless`) |
| `DATABASE_URL_UNPOOLED` | Yes for migrations | Direct Neon connection string used by `npm run db:migrate` |
| `NUXT_PUBLIC_BASE_URL` | Recommended | Base URL for QR codes (`{base}/r/:id`). Without it, request origin is used. |
| `NUXT_TRUSTED_PROXY` | No | Set `true` behind a trusted reverse proxy (Caddy/nginx) that sets `X-Forwarded-For` |
| `NUXT_VERIFY_TOKEN_TTL_SEC` | No | One-time verification token lifetime in seconds (default: `90`, clamped `10..3600`) |
| `NUXT_SCAN_FINGERPRINT_SECRET` | Recommended | HMAC key for scan source fingerprinting. Use a long random secret in production. |
| `NUXT_SESSION_TTL_SEC` | No | Authenticated session lifetime in seconds (default: `604800` / 7 days, clamped `300..2592000`) |
| `NUXT_DEMO_USER_EMAIL` | No | Built-in demo account email (default: `demo@smartqr.local`) |
| `NUXT_DEMO_USER_PASSWORD` | No | Built-in demo account password (default: `DemoUser!2026`) |
| `NUXT_DRAND_URLS` | No | Comma-separated Drand quicknet endpoints for failover (default: `api.drand.sh`, `api2.drand.sh`, `api3.drand.sh`, `drand.cloudflare.com`) |
| `NUXT_DRAND_MAX_CONCURRENCY` | No | Max concurrent upstream Drand requests per server instance (default: `4`, clamped `1..16`) |
| `NUXT_APP_BASE_URL` | No | Nuxt app base path (default: `/`) |

`neon deploy` writes `DATABASE_URL` and `DATABASE_URL_UNPOOLED` for the linked branch. Upload limit: **4 MB** (enforced in `shared/constants/upload.ts`, both client and server).

## Database Setup

The schema lives in `db/schema.sql` and is applied with:

```bash
npm run db:migrate
```

It creates all tables (`users`, `user_sessions`, `key_pairs`, `qr_payloads`, `scan_logs`, `qr_scan_sources`, `qr_scan_stats`, `verification_tokens`), indexes, and PL/pgSQL functions (`record_qr_scan`, `cleanup_expired_verification_tokens`, `cleanup_expired_user_sessions`). The database is only accessed from server routes using `DATABASE_URL`, so no Row Level Security policies are needed.

Clean up expired tokens and sessions periodically:

```sql
select public.cleanup_expired_verification_tokens();
select public.cleanup_expired_user_sessions();
```

## Architecture

The app has two server layers:

- **`server/api/`** and **`server/routes/`**: thin HTTP adapters that enforce auth, validate requests, and call service functions
- **`server/services/`**: business logic as pure functions that accept a `Database` instance

| Service | File | Responsibility |
|---------|------|----------------|
| Auth | `server/services/auth.ts` | Register, login, one-click demo account provisioning, session resolution, logout |
| Issuer | `server/services/issuer.ts` | Sign, time-lock, QR-embed, and store documents per authenticated owner |
| Verification | `server/services/verification.ts` | Replay, clone-risk, time window, outer/inner signature, UUID/filename, and hash checks |
| Keys | `server/services/keys.ts` | Create, import (ECDSA P-256 only), rotate, revoke, delete, and export per-owner keys |
| Scan Token | `server/services/scan-token.ts` | Issue one-time tokens for `/r/:id` redirects |

Database access lives in `server/utils/db.ts`, backed by `@neondatabase/serverless` over HTTP so it works in the Nuxt Node server and Netlify/serverless runtimes without TCP pooling issues. Schema migrations use `DATABASE_URL_UNPOOLED`.

Drand time-lock access lives in `server/utils/tlock.ts` and protects against public-relay rate limits via:
- Single-flight deduplication for concurrent `chain.info()` and `tlockDecrypt()` calls on the same ciphertext
- Cached immutable chain info (1 hour) and short-lived decrypted beacon caching (60 seconds, bounded to 256 entries)
- Bounded concurrency semaphore (`NUXT_DRAND_MAX_CONCURRENCY`)
- Multi-endpoint failover across official Drand quicknet nodes with 429 backoff (without retrying `too early` locked rounds)

### Authentication & Demo Account

- **Protected routes (require HttpOnly `sqrc_session` cookie):** `/issuer`, `/keys`, `/api/issuer/generate`, `/api/keys/**`, `/api/verifier/scan-logs/:id`
- **Public routes (no login required):** `/verifier`, `/verify/:id`, `/r/:id`, `/api/verifier/verify`, `/api/verifier/verify-document`, `/api/verifier/verify-image`
- Passwords use per-user random salts with Node `crypto.scrypt` (`N=16384, r=8, p=1`) verified in constant time; only SHA-256 session token digests are stored in `user_sessions`.
- **Built-in Demo Account:** `demo@smartqr.local` / `DemoUser!2026` (one-click sign-in on `/login`). It uses its own isolated tenant UUID (`11111111-1111-4111-8111-111111111111`), separate from legacy/E2E workspace keys, and auto-provisions a dedicated `Demo Signing Key (P-256)` on first login.

### How It Works

**Issuing a document:**
1. Authenticate (user account or Demo Account) and upload document
2. Compute SHA3-256 hash -> ECDSA P-256 inner signature over hash
3. Pack inner payload (`UUID(16) || Hash(32) || SigLen(2 BE) || InnerSig || FileName`) and time-lock encrypt via Drand (`valid_from`)
4. Compute ECDSA P-256 outer signature over `Int64LE(timestamp) || encrypted_payload`
5. Generate QR code pointing to `/r/:id`; for PDFs, embed QR + `secure_id` metadata before hashing
6. Store payload + public key snapshot in Neon Postgres under `owner_id`

**Verifying a document:**
1. Scan QR -> `/r/:id` issues one-time token -> redirects to `/verify/:id?token=...` (or `?not_found=1` if missing)
2. Server atomically consumes token (replay protection) before clone scoring
3. Clone risk scoring via HMAC source fingerprinting (IPv4 `/24`, canonical RFC 4291/5952 IPv6 `/48`) + 24-hour half-life sliding window in `record_qr_scan`
4. Uploaded hash check -> time window check -> outer timestamp & outer signature verify (before calling Drand) -> tlock decrypt -> inner UUID, framing (`sigLen`), inner signature, hash, and filename checks
5. Returns: `authentic` / `tampered` / `not_yet_valid` / `expired` / `replay_blocked` / `cloned` / `error`

### Key Management

- Strict per-user tenant isolation (`owner_id`): one active ECDSA P-256 key pair per user (`uq_key_pairs_one_active_per_owner`)
- PEM imports strictly enforce ECDSA P-256 (`prime256v1`); RSA, Ed25519, P-384, P-521, and secp256k1 keys are rejected with `422`
- Private keys remain server-side; revoking or permanently removing a revoked key preserves verification of existing signed documents via stored public key snapshots

### Security

| Attack | Protection |
|--------|-----------|
| Unauthorized Issuing / Key Access | `scrypt` password auth, HttpOnly session cookies, sliding-window login rate limit (`429`), strict per-owner isolation |
| QR Cloning | HMAC source fingerprinting (`/24` IPv4, `/48` IPv6) + 24h half-life sliding window risk scoring |
| Replay | One-time token per scan, atomically consumed on first use |
| Tampering & Substitution | Dual ECDSA P-256 signatures + SHA3-256 hash + inner UUID/framing/filename binding + outer timestamp binding |
| Early Access | Temporal check + Drand time-lock prevents decryption before `valid_from` |
| Expired | Temporal check returns `expired` status |
| Open Redirect / Header Injection | Same-origin `/r/:id` & `/verify/:id` enforcement in QR scanner; sanitized `Content-Disposition` filenames on PEM export |

### Database Tables

| Table | Purpose |
|-------|---------|
| `users` | Registered user accounts and built-in demo researcher account |
| `user_sessions` | SHA-256 hashed session tokens with expiration and revocation |
| `key_pairs` | Per-owner ECDSA P-256 key pairs with revocation |
| `qr_payloads` | Signed payloads with public key snapshots |
| `scan_logs` | Physical QR scan audit events |
| `qr_scan_sources` | Per-QR source fingerprint tracking |
| `qr_scan_stats` | Aggregate scan count and clone risk score |
| `verification_tokens` | Short-lived one-time verification tokens |

## API Reference

All JSON responses: `{ success: boolean, data: T }`. Errors: standard HTTP with `statusCode` + `statusMessage`.

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| `GET` | `/api/auth/me` | Public | Current session user (`null` if signed out) + demo credentials |
| `POST` | `/api/auth/register` | Public | `{ name, email, password }` create account + set session cookie |
| `POST` | `/api/auth/login` | Public | `{ email, password }` sign in + set session cookie |
| `POST` | `/api/auth/demo` | Public | One-click sign-in as isolated demo account |
| `POST` | `/api/auth/logout` | Public | Revoke current session and clear cookie |
| `POST` | `/api/issuer/generate` | Session | Multipart: `file`, `key_pair_id`, `valid_from`, `valid_until`, signer metadata, QR position |
| `GET` | `/api/keys` | Session | List authenticated user's keys (no private bytes) |
| `POST` | `/api/keys` | Session | `{ name }` generate new P-256 key, rotates user's previous active key |
| `POST` | `/api/keys/import` | Session | Multipart: `name`, `type`, `file` (ECDSA P-256 PEM) |
| `DELETE` | `/api/keys/:id` | Session | Revoke active key, or `?permanent=true` to delete revoked key |
| `PUT` | `/api/keys/:id/default` | Session | Mark active owned key as default (`404` if missing/revoked) |
| `GET` | `/api/keys/:id/export/public` | Session | Download owned public key PEM |
| `GET` | `/api/keys/:id/export/private` | Session | Download owned private key PEM |
| `GET` | `/api/verifier/scan-logs/:id` | Session | List scan logs for a document owned by the current user |
| `POST` | `/api/verifier/verify` | Public | `{ secure_id, token }` URL/camera scan verification |
| `POST` | `/api/verifier/verify-document` | Public | Multipart: `file` (PDF) extract `secure_id` from metadata, verify hash |
| `POST` | `/api/verifier/verify-image` | Public | Multipart: `file` (PNG/JPEG) decode QR, verify |
| `GET` | `/r/:id` | Public | Issues one-time token, redirects to `/verify/:id?token=...` |

## Testing & Verification

```bash
npm test                    # run full test suite (unit, integration, HTTP, formal, conformance, fuzz)
npm run test:watch          # watch mode
npm run test:coverage       # coverage gate (80% lines/stmts/funcs, 70% branches)
npm run verify:lean         # build Lean 4 proofs (--wfail) + axiom audit
npm run verify:formal       # Lean 4 machine-checked proofs + service refinement tests
npm run test:conformance    # NIST FIPS 202 / FIPS 186-5 / wire format / SQL / auth / Drand conformance
npm run test:fuzz           # deterministic structure-aware fuzzing (override FUZZ_SEED / FUZZ_ITERATIONS)
npm run verify:all          # run Lean 4 + formal + conformance + fuzz suites together
npm run typecheck           # vue-tsc --noEmit

# Deeper CI fuzz budget example
FUZZ_ITERATIONS=50000 npm run test:fuzz

# Enable network-gated Drand test (~35s)
TLOCK_ONLINE=1 npm test -- tests/unit/tlock.spec.ts
```

Verification & test structure:
- **`formal/` (`SmartSecureQR/*.lean`)**: Machine-checked Lean 4 specification and unbounded inductive safety proofs (`OneActiveKeyPerOwner`, `DefaultKeyIsActive`, `AtMostOneDefaultKeyPerOwner`, `SingleUseToken`, `NoConsumeAfterExpiry`, `ScoreBounds`, `ScoreLevelBijection`, `UniqueSourcesBoundedByScans`, `TamperedNeverAccepted`, `StrictTenantIsolation`, `RevokedOrExpiredSessionRejected`) plus binary inner-payload framing injectivity (`Framing.lean`) and zero-`sorry` axiom audit (`Check.lean`)
- **`tests/formal/`**: Lean 4 build/axiom verification + refinement tests against real services (key lifecycle, adversary tampering, concurrent token replay, clone-risk bounds, tenant isolation, and session revocation)
- **`tests/conformance/`**: NIST FIPS 202 SHA3-256 vectors, FIPS 186-5 ECDSA P-256 curve rules, inner/outer wire format, SQL `record_qr_scan` math & schema checks, RFC 4291/5952 IPv6 `/48` normalization, Neon adapter parameterization, auth & Drand anti-spam behavior
- **`tests/fuzz/`**: Seeded PRNG & structure-aware fuzzers for inner payload parser, ECDSA/PEM, IPv6 metamorphic equivalence, ReDoS bounds, PDF/QR decoders, SQL splitter, auth verifiers, and 10,000+ randomized clone-risk transitions
- **`tests/unit/`**: Pure functions (crypto, QR, PDF, security, response, tlock)
- **`tests/integration/`**: Service-layer flows against in-memory `FakeDatabase`
- **`tests/http/`**: Real Nitro HTTP server verifying `401` auth boundaries and pre-database validation

## Deployment

### Docker

```bash
npm run docker:build    # rebuild image (node:26-alpine)
npm run docker:up       # start Nuxt app + Caddy
npm run docker:logs     # tail logs
npm run docker:down     # stop
```

Requires `DOMAIN` and `DATABASE_URL` in your shell/`.env`. Run `npm run db:migrate` against the target branch before first start.

### Netlify

`netlify.toml` deploys with the Nitro Netlify preset on Node 26:
- Build: `npm run build`
- Publish: `dist`
- Configure `DATABASE_URL`, `NUXT_PUBLIC_BASE_URL`, and `NUXT_SCAN_FINGERPRINT_SECRET` in Netlify env vars

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `401` "Authentication required" | Sign in at `/login` or click **Continue with Demo Account** |
| `429` "Too many authentication attempts" | Wait a few minutes before retrying sign-in or registration |
| `503` "Database schema is outdated" | Run `npm run db:migrate` |
| `503` "Neon database credentials are invalid" | Check `DATABASE_URL` from `neon deploy` |
| `503` "Missing DATABASE_URL" | Run `neon deploy` or set `DATABASE_URL` |
| `503` "Time-lock service is unavailable" | Check outbound network to `api.drand.sh` / configure `NUXT_DRAND_URLS` |
| `422` "Failed to embed QR into PDF" | Re-export the PDF as a valid non-empty multi/single-page PDF |
| `not_yet_valid` after issuing | Wait until `valid_from` time passes |
| `replay_blocked` on valid link | Rescan QR to get a fresh one-time token |

## License

MIT License, Copyright (c) 2026 FAST Research Group
