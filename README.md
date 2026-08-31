# Smart Secure QR Code

Cryptographically signed QR codes with time-lock encryption for document verification. Built with Nuxt 4, Supabase, and Drand-based time-lock.

## Quickstart

**Requirements:** Node.js ≥ 20.19, Supabase project (free tier works).

```bash
git clone https://github.com/<your-org>/smart-secure-qr-code.git
cd smart-secure-qr-code
npm install
cp .env.example .env   # fill in SUPABASE_URL / SUPABASE_SECRET_KEY
npm run dev             # http://localhost:3000
```

Apply database migrations before first use — see [Database Setup](#database-setup).

## Configuration

Environment variables (read from `.env`):

| Variable | Required | Purpose |
|----------|----------|---------|
| `SUPABASE_URL` | Yes | Supabase project URL. Also: `NUXT_SUPABASE_URL`, `NUXT_PUBLIC_SUPABASE_URL` |
| `SUPABASE_SECRET_KEY` | Yes | Server-only service-role key. Also: `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_SERVICE_KEY` |
| `NUXT_PUBLIC_BASE_URL` | Recommended | Base URL for QR codes (`{base}/r/:id`). Without it, request origin is used. |
| `NUXT_TRUSTED_PROXY` | No | Set `true` behind reverse proxy (Caddy/nginx) that sets `X-Forwarded-For` |
| `NUXT_VERIFY_TOKEN_TTL_SEC` | No | One-time token lifetime in seconds (default: `90`) |
| `NUXT_SCAN_FINGERPRINT_SECRET` | Recommended | HMAC key for scan source fingerprinting. Falls back to Supabase key. |
| `NUXT_APP_BASE_URL` | No | Nuxt app base path (default: `/`) |

Upload limit: **4 MB** (enforced in `shared/constants/upload.ts`, both client and server).

## Database Setup

Run migration SQL files in order in Supabase Dashboard → SQL Editor:

1. `supabase/migrations/001_init.sql` — creates `key_pairs`, `qr_payloads`, `scan_logs`
2. `supabase/migrations/002_verification_tokens.sql` — one-time token replay protection
3. `supabase/migrations/003_user_owned_keys.sql` — adds `owner_id`, `revoked_at`
4. `supabase/migrations/004_harden_verification_rls.sql` — tightens RLS on scan logs
5. `supabase/migrations/005_scan_risk_optimization.sql` — public key snapshots, clone risk scoring
6. `supabase/migrations/006_remove_login_shared_workspace.sql` — shared workspace consolidation
7. `supabase/migrations/007_repair_qr_payload_key_snapshot.sql` — repairs key snapshot columns
8. `supabase/migrations/008_add_signer_profile_metadata.sql` — signer name, role, institution, email
9. `supabase/migrations/009_remove_revoked_managed_keys.sql` — permanent removal of revoked keys

Clean up expired tokens periodically:
```sql
select public.cleanup_expired_verification_tokens();
```

## Architecture

The app has two layers:

- **`server/api/`** and **`server/routes/`** — thin HTTP adapters that parse requests and call service functions
- **`server/services/`** — business logic as pure functions that take a Supabase client

| Service | File | Responsibility |
|---------|------|----------------|
| Issuer | `server/services/issuer.ts` | Sign, time-lock, QR-embed, and store documents |
| Verification | `server/services/verification.ts` | Replay, clone-risk, time, signature, and hash checks |
| Keys | `server/services/keys.ts` | Create/import/rotate/revoke/export signing keys |
| Scan Token | `server/services/scan-token.ts` | Issue one-time tokens for `/r/:id` redirects |

### How It Works

**Issuing a document:**
1. Upload file → SHA3-256 hash → ECDSA P-256 inner signature
2. Time-lock encrypt the payload (unlocks at `valid_from` via Drand)
3. Outer signature over timestamp + encrypted payload
4. Generate QR code pointing to `/r/:id`; for PDFs, embed QR directly into the document
5. Store payload in Supabase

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
- **`tests/integration/`** — business logic against fake Supabase client
- **`tests/http/`** — real Nitro server with `$fetch` for input validation

## Deployment

### Docker

```bash
task up:fresh    # rebuild image, start all services, wait for healthy
task logs:app    # tail app logs
task down        # stop
```

Requires `DOMAIN`, `SUPABASE_URL`, and a Supabase secret key in your shell/`.env`.

### Netlify

`netlify.toml` deploys with Nitro's Netlify preset:
- Build: `npm run build`
- Publish: `dist`
- Add `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `NUXT_PUBLIC_BASE_URL` in Netlify env vars

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `503` "Database schema is outdated" | Run missing migrations from [Database Setup](#database-setup) |
| `503` "Supabase server credential is invalid" | Set `SUPABASE_SECRET_KEY` to service-role key |
| `503` "Time-lock service is unavailable" | Check outbound network to `api.drand.sh` |
| `422` "Failed to embed QR into PDF" | Re-export the PDF as valid format |
| `not_yet_valid` after issuing | Wait until `valid_from` time passes |
| `replay_blocked` on valid link | Rescan QR to get fresh one-time token |

## Research

Research roadmap and evaluation methodology: [`RESEARCH.md`](RESEARCH.md)

Clone detection details: [`README_CONTEXT_AWARE_SLIDING_WINDOW.md`](README_CONTEXT_AWARE_SLIDING_WINDOW.md)

## License

MIT License — Copyright (c) 2026 FAST Research Group
