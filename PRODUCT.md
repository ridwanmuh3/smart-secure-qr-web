# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary users are the research team at FAST RG (Ir. Randi Rizal, Ph.D; Fauzan Alvin Mubarok; Ridwan Muhammad Raihan). They issue and verify documents as part of their research on advanced document authentication. Secondary users are anyone who scans a QR code to verify a document's authenticity (public verifiers).

## Product Purpose

Smart Secure QR Code generates cryptographically signed QR codes with time-lock encryption for document verification. It solves the problem of QR code forgery and cloning by combining ECDSA P-256 dual signatures, SHA3-256 hashing, and Drand-based time-lock encryption. The system proves document authenticity and detects clone attempts.

## Positioning

Unlike static QR systems that embed raw data, this system generates dynamic QR codes containing only a secure reference identifier. The full cryptographic payload is stored server-side, preventing data exfiltration and QR duplication. Clone detection uses context-aware sliding window scoring rather than simple IP counting.

## Operating Context

1. **Issuer workflow:** Upload document → set validity window → select signing key → optionally configure QR position on PDF → add signer metadata → generate signed QR code or signed PDF
2. **Verifier workflow:** Scan QR code with camera → automatic redirect through one-time token → display verification result; OR upload PDF document → extract secure_id from metadata → verify hash
3. **Key management:** Create, import, revoke, and export ECDSA P-256 key pairs
4. **Deployment:** Netlify (primary) or Docker behind Caddy reverse proxy

## Capabilities and Constraints

- ECDSA P-256 dual-signature architecture (inner + outer)
- SHA3-256 document hashing
- Drand time-lock encryption (unlocks at `valid_from`)
- Clone detection via HMAC source fingerprinting + sliding window risk scoring
- Replay protection via one-time tokens
- PDF QR embedding with configurable position
- 4 MB upload limit (Netlify constraint)
- Shared workspace model (single active key pair, no user authentication)
- Supabase PostgreSQL database with Row Level Security
- TypeScript, Nuxt 4, Tailwind CSS v4

## Brand Commitments

- Name: Smart Secure QR Code / Smart Secure QR System
- Research team: FAST RG
- Copyright: 2026 FAST RG. All Rights Reserved
- Inter font family (Google Fonts)
- Emerald/teal color palette (Tailwind defaults)
- MIT License

## Evidence on Hand

- Full working application with issuer, verifier, and key management interfaces
- 9 database migrations in `supabase/migrations/`
- 23 test files (unit, integration, HTTP)
- Performance benchmarks in `benchmarks/`
- Docker/Caddy deployment configuration
- Netlify deployment configuration
- Research documentation in `RESEARCH.md` and `README_CONTEXT_AWARE_SLIDING_WINDOW.md`

## Product Principles

1. Cryptographic verification is the source of truth; behavioral risk signals (clone detection) are supplementary
2. Anti-cloning and anti-replay are first-class concerns, not afterthoughts
3. Time-lock encryption enforces temporal validity at the protocol level
4. Shared workspace model keeps the system simple for institutional use
5. Upload isolation ensures document re-verification doesn't inflate scan metrics

## Accessibility & Inclusion

No specific accessibility standard was established during development. The UI uses semantic HTML, ARIA labels on interactive elements, and keyboard-navigable forms. Visual hierarchy relies on Tailwind utility classes with sufficient contrast ratios (emerald on white).
