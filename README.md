# Web-based Smart Secure QR Code

A research-driven web application for generating cryptographically secure, tamper-proof QR codes with multi-layer digital signatures and time-lock encryption. This project is developed collaboratively by a research team investigating advanced document authentication mechanisms that go beyond conventional static QR code systems.

The system employs a dual-signature architecture (inner + outer ECDSA P-256 signatures), SHA3-256 document hashing, and Drand-based time-lock encryption to ensure document integrity, temporal validity enforcement, and anti-cloning protection. Unlike traditional QR implementations that embed raw data directly, this system generates dynamic QR codes containing only a secure reference identifier, while the full cryptographic payload is stored server-side, mitigating data exfiltration and QR duplication attacks.

## Research Team (FAST RG)

- Ir. Randi Rizal, Ph.D
- Fauzan Alvin Mubarok
- Ridwan Muhammad Raihan

## Tech Stack

- **[Nuxt 4](https://nuxt.com/)**, Full-stack Vue framework (SSR + API routes)
- **[Tailwind CSS v4](https://tailwindcss.com/)**, Utility-first CSS framework
- **[Supabase](https://supabase.com/)**, PostgreSQL database with Row Level Security
- **[tlock-js](https://github.com/drand/tlock-js)**, Drand-based time-lock encryption
- **[drand-client](https://github.com/drand/drand-client)**, Drand network client (used by tlock-js)
- **[html5-qrcode](https://github.com/mebjas/html5-qrcode)**, In-browser camera-based QR scanning
- **[jsqr](https://github.com/cozmo/jsQR)**, Server-side QR decoding from uploaded images
- **[sharp](https://sharp.pixelplumbing.com/)**, High-performance image processing for QR reading
- **[pdf-lib](https://pdf-lib.js.org/)**, PDF manipulation for QR embedding
- **[Vitest](https://vitest.dev/)**, Test runner and coverage (`@vitest/coverage-v8`), via `@nuxt/test-utils`

## Quickstart

Prerequisites: **Node.js >= 20.19** and a **Supabase** project (free tier works).

```bash
git clone https://github.com/<your-org>/smart-secure-qr-code.git
cd smart-secure-qr-code
npm install
cp .env.example .env   # then fill in SUPABASE_URL / SUPABASE_SECRET_KEY, see below
npm run dev            # http://localhost:3000
```

Before first use, apply the database migrations, see [Database Setup](#database-setup).

## Configuration

Environment variables, read from `.env` in development (see `.env.example`):

| Variable                       | Required    | Default                                                           | Purpose                                                                                                                                                                                                                                                                |
| ------------------------------ | ----------- | ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SUPABASE_URL`                 | Yes         | ,                                                                 | Supabase project URL. Also accepted: `NUXT_SUPABASE_URL`, `NUXT_PUBLIC_SUPABASE_URL`.                                                                                                                                                                                  |
| `SUPABASE_SECRET_KEY`          | Yes\*       | ,                                                                 | Server-only Supabase key with RLS bypass (service-role). Precedence when multiple are set: `SUPABASE_SECRET_KEY` → `SUPABASE_SERVICE_ROLE_KEY` → `SUPABASE_SERVICE_KEY` → `NUXT_SUPABASE_SECRET_KEY` → `NUXT_SUPABASE_SERVICE_KEY` → `NUXT_SUPABASE_SERVICE_ROLE_KEY`. |
| `NUXT_PUBLIC_BASE_URL`         | Recommended | request origin                                                    | Base URL embedded in issued QR codes (`{base}/r/:id`). Without it, the origin of the incoming request is used, which is unreliable behind some proxies/CDNs.                                                                                                           |
| `NUXT_TRUSTED_PROXY`           | No          | `false`                                                           | Set `true` only behind a trusted reverse proxy (Caddy/nginx) that sets `X-Forwarded-For`/`X-Real-IP`. Controls how client IPs are read before scan-source fingerprinting, see `server/utils/response.ts`.                                                              |
| `NUXT_VERIFY_TOKEN_TTL_SEC`    | No          | `90`                                                              | Lifetime (seconds, floor 10) of the one-time verification token issued by `/r/:id`.                                                                                                                                                                                    |
| `NUXT_SCAN_FINGERPRINT_SECRET` | Recommended | falls back to the Supabase secret key, then a hardcoded dev value | HMAC key used to fingerprint scan sources without storing raw IPs. Set your own in production, the fallback chain exists so the app still runs without it, not because the fallback is a good idea.                                                                    |
| `NUXT_APP_BASE_URL`            | No          | `/`                                                               | Nuxt app base path, for deployments under a subpath.                                                                                                                                                                                                                   |

\* One of the service-key variables in the precedence chain above must be set.

`SUPABASE_SERVICE_ROLE_KEY` and `SUPABASE_SERVICE_KEY` remain supported for legacy deployments. Keep all server key variables server-only, never expose them to the client.

### Upload size limit

`shared/constants/upload.ts` caps issuer/verifier uploads at **4 MB**, enforced both client-side (`app/composables/useIssuer.ts`, `useVerifier.ts`) and server-side (each multipart route). This exists because of the Netlify deployment ceiling, see [Netlify](#netlify), not a Supabase or Nitro limit.

## Database Setup

Run all migration SQL files **in order** in your Supabase Dashboard **SQL Editor**:

1. Go to [Supabase Dashboard](https://supabase.com/dashboard) → your project → **SQL Editor**
2. Run each migration in sequence:
   - [`supabase/migrations/001_init.sql`](supabase/migrations/001_init.sql), creates `key_pairs`, `qr_payloads`, `scan_logs` tables
   - [`supabase/migrations/002_verification_tokens.sql`](supabase/migrations/002_verification_tokens.sql), adds `verification_tokens` table for one-time token replay protection
   - [`supabase/migrations/003_user_owned_keys.sql`](supabase/migrations/003_user_owned_keys.sql), adds `owner_id` and `revoked_at` to keys and payloads; enforces per-user ownership RLS
   - [`supabase/migrations/004_harden_verification_rls.sql`](supabase/migrations/004_harden_verification_rls.sql), tightens RLS on `scan_logs` and `verification_tokens` to owner-only access
   - [`supabase/migrations/005_scan_risk_optimization.sql`](supabase/migrations/005_scan_risk_optimization.sql), adds public key snapshots, source fingerprints, aggregate scan stats, and time-decay clone risk scoring
   - [`supabase/migrations/006_remove_login_shared_workspace.sql`](supabase/migrations/006_remove_login_shared_workspace.sql), consolidates records into shared workspace and enables service-role scan scoring without login
   - [`supabase/migrations/007_repair_qr_payload_key_snapshot.sql`](supabase/migrations/007_repair_qr_payload_key_snapshot.sql), repairs missing QR payload key snapshot columns and reloads PostgREST schema cache
   - [`supabase/migrations/008_add_signer_profile_metadata.sql`](supabase/migrations/008_add_signer_profile_metadata.sql), adds structured signer name, role, institution/company, and email metadata
   - [`supabase/migrations/009_remove_revoked_managed_keys.sql`](supabase/migrations/009_remove_revoked_managed_keys.sql), allows permanent removal of revoked managed keys while retaining QR payload key snapshots

Expired verification tokens are not deleted during scan requests. Run `select public.cleanup_expired_verification_tokens();` from a scheduled Supabase maintenance job to compact old token rows.

## Architecture

Recent implementation scope is focused on practical clone-risk detection built into the existing verifier path. Detailed feature documentation: [`README_CONTEXT_AWARE_SLIDING_WINDOW.md`](README_CONTEXT_AWARE_SLIDING_WINDOW.md).

| Area                 | Change                                                                                                                              | System impact                                                                         |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Replay protection    | `/r/:id` now issues a short-lived one-time token and `/api/verifier/verify` atomically consumes it.                                 | Reused QR verification links return `replay_blocked`.                                 |
| Context area         | Scan source IP is reduced to a coarse network context before fingerprinting: IPv4 `/24`, IPv6 `/48`, or fallback normalized string. | New scans avoid storing raw IP while preserving clone-detection signal.               |
| Sliding window risk  | `record_qr_scan` uses new/known context, inter-scan delta, burst count, and 24-hour time decay.                                     | Clone detection becomes a tunable score (`0..100`) instead of a binary IP-count rule. |
| Aggregate scan state | `qr_scan_sources` and `qr_scan_stats` store per-QR source context and rolling risk state.                                           | Verification avoids reading all historical scan rows on each scan.                    |
| Key snapshot         | Issued payloads store public key snapshots and fingerprints.                                                                        | Existing documents remain verifiable after key rotation or revocation.                |
| Upload isolation     | PDF/image upload verification can skip scan logging.                                                                                | Document re-verification does not inflate physical QR scan metrics.                   |

Server code is split into two layers: **`server/api/**`/`server/routes/**`** are thin HTTP adapters, they parse the request, validate input shape, call one function in `server/services/`, and map the result to a response. **`server/services/`** holds the actual business logic (issuing, verifying, key management, scan tokens) as plain functions that take a Supabase client as their first argument, so they can be unit-tested against a fake client instead of a real database, see [Testing & Coverage](#testing--coverage).

| Service      | File                              | Responsibility                                               |
| ------------ | --------------------------------- | ------------------------------------------------------------ |
| Issuer       | `server/services/issuer.ts`       | Sign, time-lock, QR-embed, and store an issuer document.     |
| Verification | `server/services/verification.ts` | Replay, clone-risk, time-window, signature, and hash checks. |
| Keys         | `server/services/keys.ts`         | Create/import/rotate/revoke/export the shared signing key.   |
| Scan token   | `server/services/scan-token.ts`   | Issue the one-time token behind `/r/:id`.                    |

### System Overview

```mermaid
flowchart TD
    I[Issuer UI] -->|upload + validity window| IG[Issuer API]
    IG -->|hash + sign + tlock + QR| QP[(qr_payloads)]
    IG -->|QR / signed PDF| I

    VC[Verifier Client] -->|scan /r/:secure_id| RR[Redirect Route]
    RR -->|token hash + source fingerprint| VT[(verification_tokens)]
    RR -->|redirect with raw token| VP[Verify Page]
    VP -->|secure_id + token| VA[Verifier API]

    VA -->|atomic consume| VT
    VA -->|payload lookup| QP
    VA --> CV[Crypto Verifier]
    VA --> CN[Context Area Normalizer]
    CN -->|HMAC source fingerprint| SW[Sliding Window Risk Scorer]
    SW --> SL[(scan_logs)]
    SW --> QS[(qr_scan_sources)]
    SW --> QA[(qr_scan_stats)]

    CV --> DC[Decision Combiner]
    SW --> DC
    DC -->|authentic / tampered / expired / replay_blocked / cloned| VP
```

### Cryptographic Pipeline

1. **Document Hashing**, SHA3-256 hash of the uploaded document (after QR embedding for PDFs, so the hash covers the final deliverable bytes)
2. **Inner Signature**, ECDSA P-256 signature over the document hash
3. **Time-Lock Encryption**, Drand tlock encrypts the inner payload (UUID + hash + signature + filename), unlockable only after `valid_from` time
4. **Outer Signature**, ECDSA P-256 signature over (timestamp + encrypted payload)
5. **QR Generation**, Dynamic QR code pointing to `/r/:id` redirect endpoint; for PDFs the QR is embedded directly into the document with the `secure_id` stored in PDF metadata

`server/utils/crypto.ts`'s `sign`/`verify` are deliberately synchronous (not `Promise`-returning), a `Promise` object is always truthy, so an unawaited `if (!verify(...))` would always evaluate to `false` and silently accept every signature, forged or not. See the regression test in `tests/unit/crypto.spec.ts`.

### Verification Flow

#### URL / Camera Scan

1. QR code scanned → hits `/r/:id`
2. Server generates a **short-lived one-time token** (default 90 s TTL), stores its SHA-256 hash in the `verification_tokens` table, then redirects to `/verify/:id?token=<raw_token>`
3. `/verify/:id` page POSTs `{ secure_id, token }` to `/api/verifier/verify`
4. Server atomically consumes the token with expiry and unused-token checks, only the first request claiming the token proceeds
5. Scan is logged with timestamp and HMAC source fingerprint in `scan_logs`
6. Server retrieves the cryptographic payload from Supabase through service-role access
7. **QR cloning detection**, `record_qr_scan` updates `qr_scan_sources` + `qr_scan_stats` and returns a time-decayed clone risk score
8. Checks temporal validity (not-yet-valid / expired)
9. Verifies outer ECDSA P-256 signature
10. Decrypts time-locked inner payload via Drand
11. Verifies inner ECDSA P-256 signature
12. Compares document hash, returns `authentic` / `tampered` / `expired` / `cloned` status

#### Clone Risk Scoring Flow

Clone scoring is a behavioral signal. It does not replace cryptographic verification.

**Context area.** The verifier does not persist the raw source IP for new scans. It maps the source into a coarse context first, then stores a keyed fingerprint:

| Source type    | Context area                                 | Stored value                        |
| -------------- | -------------------------------------------- | ----------------------------------- |
| IPv4           | `/24` network, for example `192.168.10.0/24` | `HMAC(secret, secure_id + context)` |
| IPv6           | `/48` prefix                                 | `HMAC(secret, secure_id + context)` |
| Unknown/non-IP | `unknown` or lowercase fallback              | `HMAC(secret, secure_id + context)` |

**Sliding window.** The scorer keeps rolling state per QR. Old risk fades with a 24-hour half-life, while each new scan adds risk from context changes, short inter-scan deltas, and burst behavior.

1. Client scans QR and reaches `/r/:secure_id`.
2. Server issues one-time token, then client posts `{ secure_id, token }` to `/api/verifier/verify`.
3. Server atomically consumes token; invalid, expired, or reused tokens return `replay_blocked`.
4. Server normalizes source IP into context area:
   - IPv4 → `/24`
   - IPv6 → `/48`
5. Server creates HMAC source fingerprint: `HMAC(secret, secure_id + normalized_source)`.
6. Server calls `record_qr_scan(secure_id, source_fingerprint)`.
7. SQL function takes an advisory transaction lock per QR to avoid concurrent aggregate overwrite.
8. Scan audit row is inserted into `scan_logs` with `source_fingerprint`.
9. `qr_scan_sources` is updated:
   - existing source → increment source scan count and update `last_seen_at`
   - new source → insert source row
10. Previous aggregate is loaded from `qr_scan_stats`: scan count, unique source count, previous risk score, and last scan time.
11. Time delta is computed from `now - last_scanned_at`.
12. Sliding window decay is applied with 24-hour half-life, so old suspicious scans lose weight.
13. Event score is added:
    - new source: `+45`
    - known source: `+5`
    - delta `<30s`: `+25`
    - delta `<5m`: `+15`
    - delta `<1h`: `+5`
    - `scan_count >= 5` and delta `<5m`: `+10`
14. New score is capped to `0..100`.
15. Risk level is derived:
    - `0-34`: `low`
    - `35-69`: `medium`
    - `70-100`: `high`
16. Verification response includes `clone_risk_score`, `clone_risk_level`, `scan_count`, and `unique_source_count`.
17. If cryptographic verification passes and risk level is `high`, final status becomes `cloned`; otherwise crypto result remains primary.

#### Document Upload (PDF)

1. Verifier uploads a PDF via `/api/verifier/verify-document`
2. Server extracts the `secure_id` from the PDF's custom metadata field
3. Server computes SHA3-256 hash of the uploaded file and compares it against the stored signed hash
4. Hash mismatch → `tampered`; hash match → proceeds with full signature/tlock verification
5. Upload does **not** write a `scan_logs` row, document re-verification does not count as a physical QR scan

#### QR Image Upload

1. Verifier uploads a PNG/JPEG image via `/api/verifier/verify-image`
2. Server decodes the QR code from the image using `jsqr` via `sharp`
3. Extracts `secure_id` from the decoded QR URL and runs full verification
4. Upload does **not** write a `scan_logs` row

> **Note:** The QR image upload tab is currently hidden in the UI (commented out in `app/pages/verifier.vue`) but the backend endpoint (`/api/verifier/verify-image`) is fully functional.

### Key Management

- App uses one shared workspace with one active (non-revoked) ECDSA P-256 key pair
- Keys can be generated in-browser or imported; private keys are stored encrypted server-side
- A key can be revoked, then permanently removed; existing verifications continue to use stored public-key snapshots in `qr_payloads`

### Security, Attack Resistance

| Attack             | Result            | Mechanism                                                                                                                                               |
| ------------------ | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **QR Cloning**     | Detection Success | HMAC source fingerprinting, aggregate scan stats, and time-decayed clone risk scoring                                                                   |
| **Replay Attack**  | Blocked           | One-time cryptographic token issued per `/r/:id` visit; token is atomically consumed on first use, subsequent requests with the same token are rejected |
| **Tampering**      | Invalid Signature | Dual ECDSA P-256 signature verification (outer + inner) + SHA3-256 hash comparison                                                                      |
| **Early Access**   | Denied            | Temporal check (`now < valid_from`) + Drand time-lock encryption prevents decryption before `valid_from`                                                |
| **Expired Access** | Rejected          | Temporal check (`now > valid_until`) → `expired` status returned                                                                                        |

### Database Schema

| Table                 | Purpose                                                                |
| --------------------- | ---------------------------------------------------------------------- |
| `key_pairs`           | Shared-workspace ECDSA P-256 key pairs with revocation                 |
| `qr_payloads`         | Shared-workspace signed payloads with public key snapshot              |
| `scan_logs`           | Physical QR scan audit events using source fingerprints for new scans  |
| `qr_scan_sources`     | One row per QR/source fingerprint for scalable unique-source counting  |
| `qr_scan_stats`       | Aggregate scan count, unique source count, and time-decayed clone risk |
| `verification_tokens` | Short-lived one-time tokens for replay attack prevention               |

## API Reference

All `/api/*` responses share the shape `{ success: boolean, data: T }` (see `shared/types/index.ts`'s `ApiResponse<T>`); errors are standard HTTP error responses with `statusCode` and `statusMessage`.

| Method   | Path                            | Body / Params                                                                                                                                                                     | Notes                                                                                                                                          |
| -------- | ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST`   | `/api/issuer/generate`          | multipart: `file`, `key_pair_id`, `valid_from`, `valid_until`, `metadata`, `signer_name`, `signer_role`, `organization_name`, `signer_email`, `qr_position`, `qr_page`, `qr_size` | Signs, time-locks, QR-embeds, and stores the document. Returns `secure_id`, `qr_code_base64`, `signed_pdf_base64` (PDF only), `document_hash`. |
| `GET`    | `/api/keys`                     | ,                                                                                                                                                                                 | Lists shared-workspace keys (metadata only, no private key bytes).                                                                             |
| `POST`   | `/api/keys`                     | `{ name }`                                                                                                                                                                        | Generates a new P-256 key pair; rotates out (revokes) the previous active key.                                                                 |
| `POST`   | `/api/keys/import`              | multipart: `name`, `type` (`public`\|`private`), `file` (PEM)                                                                                                                     | Imports a PEM key; rotates out the previous active key.                                                                                        |
| `DELETE` | `/api/keys/:id`                 | query `?permanent=true` optional                                                                                                                                                  | No query: revoke an active key. `?permanent=true`: permanently delete an already-revoked key.                                                  |
| `PUT`    | `/api/keys/:id/default`         | ,                                                                                                                                                                                 | Marks one active key as the default for issuing.                                                                                               |
| `GET`    | `/api/keys/:id/export/public`   | ,                                                                                                                                                                                 | Downloads the public key as PEM.                                                                                                               |
| `GET`    | `/api/keys/:id/export/private`  | ,                                                                                                                                                                                 | Downloads the private key as PEM (404 if none stored).                                                                                         |
| `POST`   | `/api/verifier/verify`          | `{ secure_id, token }` (accepts a bare UUID, `/r/:id`, `/verify/:id`, or a full URL)                                                                                              | One-time-token URL/camera-scan verification path.                                                                                              |
| `POST`   | `/api/verifier/verify-document` | multipart: `file` (PDF)                                                                                                                                                           | Extracts `secure_id` from PDF metadata, verifies uploaded-hash vs. signed hash. No token, no scan-log write.                                   |
| `POST`   | `/api/verifier/verify-image`    | multipart: `file` (PNG/JPEG)                                                                                                                                                      | Decodes the QR from the image, verifies. No token, no scan-log write.                                                                          |
| `GET`    | `/api/verifier/scan-logs/:id`   | ,                                                                                                                                                                                 | Lists scan log rows for a document (workspace-scoped).                                                                                         |
| `GET`    | `/r/:id`                        | ,                                                                                                                                                                                 | Not a JSON API, issues a one-time token and redirects to `/verify/:id?token=...`.                                                              |

All verification paths return one `VerificationResult.status`: `authentic`, `tampered`, `not_yet_valid`, `expired`, `replay_blocked`, `cloned`, or `error`.

## Testing & Coverage

Tests run under [Vitest](https://vitest.dev/) via `@nuxt/test-utils`, split by what they exercise and what they fake:

- **`tests/unit/*.spec.ts`**, pure functions: crypto primitives, QR generate/decode, PDF embed/extract, security validators, database error classification, the `tlock.ts` wrapper (with `tlock-js` itself mocked, so no network). No Supabase, no HTTP.
- **`tests/integration/*.spec.ts`**, the real business logic in `server/services/*.ts`, called directly against **`tests/fakes/supabase.ts`** (an in-memory Supabase-shaped client covering the `.from().select().eq()...` chain the codebase actually uses) and **`tests/fakes/tlock.ts`** (a deterministic local time-lock: encrypt wraps `{unlockAtMs, data}`, decrypt throws until the clock passes it). This is where the issuer → verifier pipeline is proven end-to-end: authentic roundtrip, tamper detection (including a direct regression test for the async-verify bug described above), replay/clone guards, key rotation, and error paths, all offline and fast.
- **`tests/http/*.spec.ts`**, a real Nitro server via `@nuxt/test-utils`'s `setup({ server: true })`, hit with real `$fetch` calls. Scoped to request validation that runs _before_ any Supabase call (malformed UUIDs, oversized uploads, bad date ranges), since that server runs in a separate process that the fakes above can't reach, deeper, DB-dependent behavior is covered by the integration suite instead.

```bash
npm test                          # run everything once
npm run test:watch                # watch mode
npm run test:coverage             # with coverage report + thresholds

# Enable the network-gated Drand roundtrip test (~35s, hits the real chain)
TLOCK_ONLINE=1 npm test -- tests/unit/tlock.spec.ts
```

Coverage (`vitest.config.ts`) is scoped to `server/**` and `shared/**`, the business logic, with a floor of 80% lines/statements/functions and 70% branches. `server/api/**` and `server/routes/**` are excluded from the _count_ (not from testing): they're thin adapters now that logic lives in `server/services/`, and the `tests/http/*.spec.ts` suite that exercises them runs in a separate process that this repo's coverage instrumentation can't observe.

## Performance Benchmark

Benchmarks live in `benchmarks/` (not `tests/`) since they measure timing, not correctness, and shouldn't run as part of `npm test`.

```bash
npm run bench           # cross-file pipeline benchmark, needs benchmarks/dataset/ (gitignored, see below)
npm run bench:crypto    # RSA-2048 vs ECDSA-P256 vs Ed25519 comparison, no dataset needed
```

`benchmarks/dataset/` (10–100 MB PDFs) is gitignored. Regenerate it with the Go generator in `benchmarks/scripts/main.go`:

```bash
cd benchmarks/scripts
go run main.go
```

### Cross-File Benchmark

Median metrics across the PDF dataset in `benchmarks/dataset/`. Measurement protocol: 5 full-pipeline warmup passes per size, then 10 clean measured iterations (no discard), file order shuffled per iteration, median reported.

| Filename       | QR Generation | Signature Time | Verification Time | Encryption Overhead | Peak Memory |
| -------------- | ------------: | -------------: | ----------------: | ------------------: | ----------: |
| dummy-1MB.pdf  |     201.55 ms |       0.508 ms |          0.524 ms |           64.117 ms |    51.89 MB |
| dummy-5MB.pdf  |     399.09 ms |       0.496 ms |          0.562 ms |           63.996 ms |    54.79 MB |
| dummy-10MB.pdf |     651.30 ms |       0.500 ms |          0.644 ms |           63.351 ms |    63.21 MB |

### Evaluation Summary

| Metric              | Value                        |
| ------------------- | ---------------------------- |
| QR generation time  | 417.31 ms (avg across files) |
| Signature time      | 0.501 ms (avg across files)  |
| Verification time   | 0.577 ms (avg across files)  |
| Encryption overhead | 63.82 ms (avg across files)  |
| Peak memory usage   | 56.63 MB (avg across files)  |

> **Key observations:**
>
> - ECDSA P-256 sign and verify stay sub-millisecond and are essentially flat across file sizes, they operate on the fixed 32-byte SHA3-256 digest, so cost is O(1) in document size by design. Sub-millisecond run-to-run jitter (~±0.05 ms) is V8 JIT scheduling and OS thread noise, not a size effect.
> - QR generation scales roughly linearly with PDF size (~202 ms at 1 MB → ~651 ms at 10 MB). Dominant cost is `pdf-lib` parse + QR re-embed + SHA3-256 hash of the final document bytes, all O(N) in file size.
> - Encryption overhead is ~64 ms and flat across sizes because `tlock` operates on the fixed-size inner payload (UUID + hash + signature + filename), not the document. The constant ≈64 ms floor is dominated by the Drand HTTP round-trip (chain info + group public key); subsequent encrypts reuse the cached chain state but still pay network RTT.
> - Peak heap grows with file size (51.89 → 63.21 MB for 1 → 10 MB PDFs) because `pdf-lib` loads the full document into memory to re-embed the QR before hashing. Absolute floor is higher than a minimal harness because the node test runner and the drand HTTP client retain their own buffers.
>
> **Why timings look "inconsistent" across runs:**
>
> - Only QR Generation and Peak Memory should scale with file size, they are O(N). Signature, Verification, and Encryption are O(1) by design (fixed-size inputs), so their absolute times look near-identical across 1/5/10 MB and any ordering (e.g. 5 MB faster than 1 MB on Sig) is measurement noise, not an architectural regression.
> - Verification time shows a mild upward trend (0.52 → 0.64 ms) that is _not_ crypto cost, it's the QR re-read pass on the uploaded PDF bytes (jsQR decode scales with raster size), plus a larger hash input for the tamper check. The ECDSA verify itself remains flat.
> - Encryption overhead can swing ±10–20 ms between runs depending on Drand network latency; the reported median smooths this but does not eliminate it.

## Deployment

### Docker / Caddy / Task

`docker-compose.yml` runs the Nuxt/Nitro app behind Caddy (automatic HTTPS, security headers, HTTP/3). `Taskfile.yml` wraps common operations, run `task --list` for the full set, or see a few:

```bash
task dev              # npm run dev
task up:fresh         # rebuild image, start all services, wait for healthy
task logs:app         # tail nuxt-app logs
task env:check        # verify required env vars are set before deploying
task down             # stop and remove containers
```

Set `DOMAIN`, `SUPABASE_URL`, and a Supabase secret key in your shell/`.env` before `task up`; `Caddyfile` reads `DOMAIN` and forwards `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto` to the app, which is why `NUXT_TRUSTED_PROXY=true` is set in `docker-compose.yml`'s app environment, the app only trusts those headers when it knows it's sitting behind this proxy.

### Netlify

`netlify.toml` deploys Nuxt with Nitro's Netlify server preset. Keep these settings when importing the repository:

- Build command: `npm run build`
- Publish directory: `dist`
- Do not use `npm run generate`; static output does not deploy `server/api`

Add these variables in **Netlify > Project configuration > Environment variables**. Local `.env` files are ignored by Git and are not uploaded:

```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_SECRET_KEY=sb_secret_your-secret-key
NUXT_PUBLIC_BASE_URL=https://your-site.netlify.app
NUXT_SCAN_FINGERPRINT_SECRET=change-this-long-random-secret
NUXT_TRUSTED_PROXY=true
```

After changing variables, trigger a new deploy. Netlify buffered Functions have a 6 MB request/response limit and binary requests are base64 encoded, reducing the effective upload limit to about 4.5 MB. This app uses a 4 MB limit (see [Upload size limit](#upload-size-limit)) so issuer and verifier uploads fail in the browser before Netlify drops them.

## Troubleshooting

| Symptom                                                                                   | Cause                                                                                                              | Fix                                                                                                         |
| ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `503` "Database schema is outdated for ... Apply Supabase migrations 001-009 in order."   | A migration hasn't been applied, or was applied out of order.                                                      | Run the missing migration(s) from [Database Setup](#database-setup) in order, then retry.                   |
| `503` "Supabase server credential is invalid ... Configure a secret or service-role key." | The wrong kind of Supabase key is set (e.g. the anon/public key) or it's malformed/expired.                        | Set `SUPABASE_SECRET_KEY` to a service-role key from Supabase Dashboard → Settings → API.                   |
| `503` "Supabase server credential lacks service-role access ..."                          | The key doesn't have RLS-bypass privileges.                                                                        | Confirm you're using the service-role key, not the anon key.                                                |
| `503` "Missing SUPABASE_URL or SUPABASE_SECRET_KEY/SUPABASE_SERVICE_ROLE_KEY"             | Neither env var is set at all.                                                                                     | Set both `SUPABASE_URL` and one service-key variable, see [Configuration](#configuration).                  |
| `503` "Time-lock service is unavailable. Try again shortly."                              | The Drand network (`api.drand.sh`) is unreachable from the server.                                                 | Check outbound network access from the deployment; retry, this is a live network dependency, not app state. |
| `422` "Failed to embed QR into PDF"                                                       | The uploaded ".pdf" file isn't a well-formed PDF `pdf-lib` can parse.                                              | Re-export/repair the PDF and re-upload.                                                                     |
| Verifier returns `not_yet_valid` right after issuing                                      | The signed `valid_from` time hasn't passed yet, or (rarer) the Drand round for that time hasn't propagated.        | Wait until `valid_from`, plus a few seconds of network buffer.                                              |
| Verifier returns `replay_blocked` on a link that "should" work                            | The one-time token was already consumed, expired (`NUXT_VERIFY_TOKEN_TTL_SEC`, default 90s), or missing/malformed. | Rescan the QR / revisit `/r/:id` to get a fresh token, tokens are single-use by design.                     |

## Research Roadmap

Research roadmap dan ide riset dipisahkan ke [`RESEARCH.md`](RESEARCH.md) agar README utama tetap fokus pada setup, arsitektur, testing, dan benchmark.

## License

This project is licensed under the MIT License:

```
MIT License

Copyright (c) 2026 FAST Research Group

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
