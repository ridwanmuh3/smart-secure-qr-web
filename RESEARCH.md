# Smart Secure QR Research Roadmap

Tujuan dokumen: memastikan ide riset punya problem state jelas, solusi jelas, metrik terukur, scope implementasi realistis, dan referensi yang dapat dilacak.

## Research Readiness Gate

Ide masuk roadmap hanya jika memenuhi semua gate berikut:

| Gate          | Syarat                                                                                                      |
| ------------- | ----------------------------------------------------------------------------------------------------------- |
| Problem state | Ada gap langsung di kode, skema database, endpoint, atau benchmark.                                         |
| Baseline      | Ada baseline yang bisa dijalankan ulang dari sistem saat ini.                                               |
| Method        | Ada metode yang bisa diprototipe tanpa mengganti seluruh arsitektur.                                        |
| Metrics       | Ada metrik kuantitatif: FPR/FNR, AUC, latency, memory, proof size, signature size, atau pass/fail accuracy. |
| Dataset       | Ada rencana dataset sintetis, dataset lab, atau workload benchmark.                                         |
| References    | Ada standar, dokumentasi resmi, atau paper primer yang mendukung metode.                                    |
| Scope guard   | Ada batasan agar riset tidak melebar ke topik yang tidak bisa selesai.                                      |

## Scorecard

Skor: code fit + measurability + feasibility + reference strength + paper potential = /50.

| Rank | Idea                                 | Score | Status            | Reason                                                                                              |
| ---: | ------------------------------------ | ----: | ----------------- | --------------------------------------------------------------------------------------------------- |
|    1 | Context-aware clone detection        |    47 | Main track        | Gap langsung di `verify.post.ts`, baseline jelas, data `scan_logs` dan agregat scan sudah ada.      |
|    2 | Merkle transparency log              |    41 | Strong secondary  | Mudah diprototipe, audit value kuat, metrik proof jelas.                                   |
|    3 | Post-quantum hybrid signatures       |    39 | Strong secondary  | Standar ML-DSA jelas, implementasi terukur, novelty perlu fokus migration architecture.    |
|    4 | Deterministic metadata policy engine |    38 | Strong secondary  | Problem metadata jelas, solusi deterministik, ABAC reference kuat.                         |
|    5 | Selective disclosure credential QR   |    37 | Medium secondary  | Privacy value kuat, tetapi perlu perubahan model metadata dan proof format.                |
|    6 | Offline verification package         |    35 | Medium secondary  | Berguna, tetapi desain revocation/stale-key menentukan novelty.                            |
|    7 | Drand round audit                    |    34 | Medium secondary  | Relevan dengan tlock, kontribusi lebih sempit.                                             |
|    8 | Physical QR forgery detection        |    33 | Dataset-heavy     | Menarik, tetapi butuh dataset lab dan evaluasi vision.                                     |
|    9 | Streaming document verification      |    31 | Engineering track | Terukur dan berguna, tetapi paper potential lebih rendah.                                  |
|   10 | LLM semantic integrity verification  |    27 | Not main track    | Ground truth eksternal tidak ada, risiko hallucination tinggi, privacy berat.              |

## Main Track - Context-Aware Sliding Window Clone Detection

**Candidate title:** Context-Aware Sliding Window Clone Detection for Cryptographically Signed Dynamic QR Codes.

Detail desain sistem dan implementasi: [`README_CONTEXT_AWARE_SLIDING_WINDOW.md`](README_CONTEXT_AWARE_SLIDING_WINDOW.md).

### Problem State

Sistem sudah kuat untuk byte integrity, replay blocking, dan time-window enforcement. Perubahan terbaru juga sudah menambah HMAC source fingerprint, agregat sumber scan, dan skor risiko clone. Celah riset berikutnya: membuktikan bahwa context area dan sliding window scoring menurunkan false positive/false negative dibanding rule IP sederhana.

| Current state                                   | Code/data                                             | Risk                                                                 | Measurement                                      |
| ----------------------------------------------- | ----------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------ |
| Rule lama bergantung pada unique IP             | `scan_logs.source_ip`                                 | False positive pada NAT, VPN, kampus, kantor, mobile carrier.        | FPR baseline pada skenario normal multi-network. |
| Implementasi baru memakai source fingerprint    | `server/utils/security.ts`, `qr_scan_sources`         | Perlu bukti bahwa konteks jaringan kasar cukup untuk deteksi clone.  | F1, precision, recall per scenario.              |
| Skor risiko memakai delta waktu dan decay       | `public.record_qr_scan`                               | Threshold bisa terlalu agresif atau terlalu longgar.                 | ROC/AUC, threshold curve, ablation.              |
| Scan upload dokumen tidak dihitung sebagai scan | `verifySecureId(..., { skipScanLog: true })`          | Perlu pastikan metrik hanya merekam scan QR fisik/URL.               | Pass/fail test dan audit event count.            |
| Output sudah punya score dan level              | `shared/types/index.ts`, `verify.post.ts`             | Perlu evaluasi confidence, bukan hanya status `cloned` final.        | Calibration, confusion matrix.                   |

### Research Questions

| RQ  | Question                                                                                                 | Metric                                                |
| --- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| RQ1 | Seberapa besar false positive rule `uniqueIPCount >= 2` pada NAT/VPN/shared network?                     | FPR, confusion matrix.                                |
| RQ2 | Apakah context area berbasis prefiks jaringan kasar lebih stabil daripada IP plaintext?                  | F1, FNR, precision, recall per scenario.              |
| RQ3 | Apakah sliding window + time-decay scoring lebih baik daripada threshold scan count statis?              | AUC, F1, threshold curve, bot-burst detection rate.   |
| RQ4 | Data sensitif apa yang berkurang setelah `source_ip` tidak disimpan plaintext untuk scan baru?           | Plaintext attribute count, leakage table.             |
| RQ5 | Berapa overhead agregasi risiko dibanding verifikasi kriptografi murni?                                  | p50/p95 latency, write amplification, memory.         |

### Proposed Solution

1. Buat dataset sintetis scan events dengan label: `normal`, `shared_network`, `vpn`, `mobile_rotation`, `clone`, `bot_burst`, `delayed_replay`.
2. Reproduce baseline lama: `uniqueIPCount >= 2` dan count-only threshold.
3. Gunakan context area dari `normalizeScanSource`: IPv4 `/24`, IPv6 `/48`, fallback string lowercase.
4. Simpan konteks sebagai `HMAC(secret, secure_id || normalized_context)` agar scan baru tidak menyimpan IP plaintext.
5. Terapkan sliding window scoring dari `record_qr_scan`: new context, known context, inter-scan delta, burst count, dan 24-hour half-life decay.
6. Bandingkan baseline rule vs context-only vs context + sliding window.

### System Architecture

Target arsitektur: pipeline kriptografi tetap menjadi sumber keputusan autentikasi dokumen, sedangkan clone detection menjadi risk layer berbasis telemetry scan.

```mermaid
flowchart TD
    I[Issuer] -->|signed dynamic QR| QPS[QR Payload Store]
    VC[Verifier Client] -->|scan /r/:secure_id| RR[Redirect Route]
    RR -->|one-time token| VC
    VC -->|secure_id + token| VS[Verification API]

    QPS -->|payload lookup| VS
    VS --> CV[Crypto Verifier]
    VS --> CN[Context Normalizer]
    CN -->|HMAC source fingerprint| SW[Sliding Window Risk Scorer]
    SW -->|scan_count + unique_source_count + risk score| DC[Decision Combiner]
    CV -->|authentic / tampered / expired| DC
    DC -->|verification result| VC

    SW --> SL[(scan_logs)]
    SW --> QS[(qr_scan_sources)]
    SW --> QA[(qr_scan_stats)]
```

Komponen sistem:

| Component               | Input                                           | Output                                             | Responsibility                                                              |
| ----------------------- | ----------------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------- |
| Redirect route          | `/r/:secure_id`, source IP                      | Raw one-time token, token hash row                 | Membuat token pendek dan fingerprint sumber scan.                           |
| Verification API        | `secure_id`, token, request source              | Verification result                                | Konsumsi token atomik, jalankan crypto verifier, panggil risk scorer.       |
| Crypto verifier         | Signed payload, public key snapshot, tlock data | `authentic`, `tampered`, `expired`, `not_yet_valid` | Verifikasi SHA3-256, ECDSA outer/inner signature, dan tlock validity.        |
| Context normalizer      | `secure_id`, source IP                          | HMAC source fingerprint                            | Mengubah IP menjadi context area kasar lalu membuat fingerprint keyed.       |
| Sliding window scorer   | `secure_id`, source fingerprint, last scan      | `clone_risk_score`, `clone_risk_level`             | Menambah event score, menerapkan decay, dan memperbarui agregat scan.       |
| Decision combiner       | Crypto status, clone risk level                 | Final status                                       | Crypto tetap prioritas; risk `high` mengubah `authentic` menjadi `cloned`.  |
| Research evaluator      | Dataset label, prediction, latency log          | FPR, FNR, AUC, F1, p95 latency, leakage table      | Membandingkan baseline dan metode proposed.                                 |

### Context Area Model

Context area adalah representasi sumber scan yang sengaja dibuat kasar. Tujuannya membedakan area jaringan tanpa menyimpan IP mentah.

```text
normalized_context = normalizeScanSource(source_ip)
fingerprint = HMAC(k, secure_id || normalized_context)
```

Aturan normalisasi saat ini:

| Source type | Context area       | Reason                                         |
| ----------- | ------------------ | ---------------------------------------------- |
| IPv4        | `/24` network      | Mengurangi presisi IP sekaligus menjaga sinyal jaringan. |
| IPv6        | `/48` prefix       | Mengikuti batas prefiks umum untuk area jaringan IPv6.   |
| Unknown     | `unknown`          | Mencegah nilai kosong merusak fungsi risk scoring.       |
| Non-IP      | Lowercase string   | Fallback untuk proxy/header yang tidak parse sebagai IP.  |

Kebijakan penyimpanan:

- `verification_tokens.source_ip` diisi string kosong untuk token baru.
- `scan_logs.source_ip` diisi string kosong untuk scan baru.
- `source_fingerprint` disimpan di `verification_tokens`, `scan_logs`, dan `qr_scan_sources`.
- `secure_id` masuk input HMAC agar fingerprint tidak bisa dipakai melacak sumber lintas dokumen.

### Sliding Window Scoring

Sliding window memakai riwayat scan terakhir dan decay 24 jam. Skor lama memudar, sedangkan event baru menambah risiko sesuai konteks dan jarak waktu.

```text
next_score = clamp((previous_score * decay_24h) + event_score, 0, 100)
```

Event score saat ini:

| Signal                    | Score impact | Meaning                                      |
| ------------------------- | -----------: | -------------------------------------------- |
| New context after history | `+45`        | QR yang sama muncul dari area baru.          |
| Known context after history | `+5`       | Scan ulang dari area sama.                   |
| Delta `<30s`              | `+25`        | Scan terlalu cepat dari event sebelumnya.    |
| Delta `<5m`               | `+15`        | Scan masih dekat dalam rolling time window.  |
| Delta `<1h`               | `+5`         | Scan masih relevan secara temporal.          |
| `scan_count >= 5` dan delta `<5m` | `+10` | Burst traffic pada QR yang sama.             |

Risk level:

| Score   | Level    | Decision impact                                      |
| ------- | -------- | ---------------------------------------------------- |
| `0-34`  | `low`    | Crypto result dipakai langsung.                      |
| `35-69` | `medium` | Crypto result tetap dipakai, warning tersedia.       |
| `70-100` | `high` | Jika crypto `authentic`, final status menjadi `cloned`. |

### End-to-End Flow

Input:

```text
QR scan event = {
  secure_id,
  token,
  scanned_at,
  source_ip
}
```

Pipeline:

1. Scanner membuka `/r/:secure_id`.
2. Server validasi user dan payload, lalu membuat one-time verification token.
3. Server membuat fingerprint sumber redirect dan menyimpan token hash.
4. Verifier client memanggil `/api/verifier/verify`.
5. Server mengonsumsi token secara atomik.
6. Server membuat `source_fingerprint` dari context area request verify.
7. Server memanggil `record_qr_scan(secure_id, source_fingerprint)`.
8. SQL function mengunci agregat per QR dengan advisory transaction lock.
9. Sistem menulis `scan_logs`, memperbarui `qr_scan_sources`, lalu memperbarui `qr_scan_stats`.
10. Crypto verifier menjalankan time-window check, outer signature, tlock decrypt, inner signature, dan hash comparison.
11. Decision combiner menggabungkan crypto status dan clone risk level.
12. Sistem mengembalikan output.

Output:

```json
{
  "status": "cloned",
  "message": "QR code accepted but clone risk is high - score 82/100 from 4 unique sources.",
  "scan_count": 7,
  "unique_source_count": 4,
  "clone_risk_score": 82,
  "clone_risk_level": "high",
  "privacy_mode": "source_fingerprint"
}
```

Decision policy:

| Crypto status               | Risk level | Final decision                                                         |
| --------------------------- | ---------- | ---------------------------------------------------------------------- |
| `tampered`                  | Any        | Reject as tampered.                                                    |
| `expired` / `not_yet_valid` | Any        | Reject by validity window.                                             |
| `replay_blocked`            | Any        | Reject as replay.                                                      |
| `authentic`                 | `low`      | Accept.                                                                |
| `authentic`                 | `medium`   | Accept with clone warning.                                             |
| `authentic`                 | `high`     | Return `cloned` or require manual review, depending deployment policy. |

### Sequence Diagram

```mermaid
sequenceDiagram
    participant VC as Verifier Client
    participant RR as Redirect Route
    participant VS as Verification API
    participant DB as DB

    VC->>RR: scan QR /r/:id
    RR->>DB: insert token hash + source fingerprint
    RR-->>VC: redirect /verify/:id?token=raw
    VC->>VS: POST verify(id, token)
    VS->>DB: atomically consume token
    VS->>VS: normalize context area
    VS->>DB: record_qr_scan(id, source_fingerprint)
    DB-->>VS: scan_count + risk score
    VS->>VS: crypto verify
    VS->>VS: combine crypto status + risk
    VS-->>VC: verification result
```

### Research Prototype Modes

| Mode                 | Storage                 | Scoring                                      | Purpose                                         |
| -------------------- | ----------------------- | -------------------------------------------- | ----------------------------------------------- |
| `legacy_ip_rule`     | `source_ip` plaintext   | `uniqueIPCount >= 2`                         | Reproduce baseline lama.                        |
| `context_only`       | HMAC source fingerprint | New context count                            | Isolate utility context area.                   |
| `sliding_window`     | HMAC source fingerprint | Context + delta + burst + 24h decay          | Measure current production scoring model.       |
| `offline_anomaly`    | Synthetic features      | Isolation Forest atau logistic baseline      | Compare learned model without changing product. |

### Dataset Plan

| Scenario           | Label                     | Pattern                                                     | Purpose                       |
| ------------------ | ------------------------- | ----------------------------------------------------------- | ----------------------------- |
| Single owner scan  | `normal`                  | 1-3 scan, context stabil, delta wajar.                      | Baseline legitimate traffic.  |
| Office/campus NAT  | `shared_network`          | Banyak scan dari context area sama.                         | Test false positive baseline. |
| VPN/mobile carrier | `vpn` / `mobile_rotation` | Context berubah tetapi temporal pattern wajar.              | Test robustness.              |
| Copied QR          | `clone`                   | Scan dari context area berbeda dalam interval tidak wajar.  | Test clone detection.         |
| Bot burst          | `bot_burst`               | Banyak scan cepat, context entropy tinggi.                  | Test abuse detection.         |
| Delayed replay     | `delayed_replay`          | Scan valid berulang mendekati expiry.                       | Test temporal behavior.       |

Minimum dataset: 10k events. Target paper dataset: 100k events dengan seed tetap agar eksperimen reproducible.

### Baselines

| Baseline                    | Description                                           |
| --------------------------- | ----------------------------------------------------- |
| B0 legacy IP rule           | `uniqueIPCount >= 2`.                                 |
| B1 count-only threshold     | Scan count melewati threshold tertentu.               |
| B2 context-only heuristic   | Unique context count dari HMAC source fingerprint.    |
| B3 sliding window heuristic | Context + inter-scan delta + burst + 24-hour decay.   |
| B4 offline anomaly model    | Isolation Forest/logistic model untuk fitur numerik.  |

### Metrics

| Category    | Metrics                                                                        |
| ----------- | ------------------------------------------------------------------------------ |
| Detection   | FPR, FNR, precision, recall, F1, ROC/AUC, threshold curve.                     |
| Privacy     | Plaintext fields removed, HMAC fields added, leakage table.                   |
| Performance | p50/p95 verification latency, DB write count, memory, throughput scan/second. |
| Robustness  | NAT/VPN false positives, context-rotation false negatives, bot-burst rate.    |
| Integration | DB migration count, endpoint changes, unit/integration test count.            |

### Implementation Scope

| Phase   | Output                                              | Done criteria                                                                    |
| ------- | --------------------------------------------------- | -------------------------------------------------------------------------------- |
| Phase 1 | `research/generate-scan-dataset.*`                  | Generates labeled deterministic JSON/CSV events.                                 |
| Phase 2 | `research/clone-risk-baseline.*`                    | Produces baseline confusion matrix from legacy IP rule.                          |
| Phase 3 | Context-only evaluator                              | Measures utility of HMAC source fingerprint and context area.                    |
| Phase 4 | Sliding window evaluator                            | Reports F1/AUC and threshold sensitivity for current scoring model.              |
| Phase 5 | Optional threshold tuning                           | Updates `record_qr_scan` constants only after evaluator proves improvement.      |

### Scope Guard

- Jangan mulai dari deep learning. Gunakan weighted score dan Isolation Forest sebagai pembanding offline.
- Jangan klaim privacy full-zero leakage. Server masih melihat metadata jaringan HTTP sebelum normalisasi.
- Jangan simpan geolocation detail pada prototype awal. Context area jaringan kasar cukup untuk baseline.
- Jangan ubah production threshold sebelum dataset dan benchmark stabil.

### References

- ISO/IEC 18004:2024, QR Code symbology specification: https://www.iso.org/standard/83389.html
- QR Code Security, Kieseberg et al.: https://publications.sba-research.org/publications/llncs.pdf
- Isolation-Based Anomaly Detection, Liu/Ting/Zhou, ACM TKDD 2012: https://doi.org/10.1145/2133360.2133363

## Secondary Track Specs

### 1. Post-Quantum Hybrid Signatures

| Field         | Detail                                                                                                                                             |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | Current signature path uses ECDSA P-256 in `server/utils/crypto.ts`; long-term quantum resistance is not addressed.                                |
| Solution      | Add algorithm agility and hybrid verification: ECDSA + ML-DSA. Store `signature_alg`, `pq_public_key`, `pq_outer_signature`, `pq_inner_signature`. |
| Baseline      | ECDSA-only sign/verify path.                                                                                                                       |
| Metrics       | Signature size, row size, sign latency, verify latency, full pipeline latency, compatibility failure rate.                                         |
| Feasibility   | High. Best as implementation/migration paper section, not standalone novelty unless migration policy is rigorous.                                  |
| Scope guard   | Do not remove ECDSA path. Hybrid mode must support migration policy and fallback tests.                                                            |
| References    | NIST FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final                                                                                    |

### 2. Selective Disclosure Credential QR

| Field         | Detail                                                                                                                                   |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | `metadata` is a plain string. Verifier gets all metadata even when only one claim is needed.                                             |
| Solution      | Represent metadata as verifiable credential claims and use BBS selective disclosure proofs.                                              |
| Baseline      | Current metadata string returned from verification.                                                                                      |
| Metrics       | Disclosed claim count, proof size, verify latency, QR/PDF size impact, compatibility with `authentic`, `tampered`, `expired`.            |
| Feasibility   | Medium. Needs metadata schema and credential/proof format.                                                                               |
| Scope guard   | Start with 5-8 fixed claims; avoid general VC ecosystem integration in first prototype.                                                  |
| References    | W3C VC Data Model 2.0: https://www.w3.org/TR/vc-data-model/ ; W3C Data Integrity BBS Cryptosuites v1.0: https://www.w3.org/TR/vc-di-bbs/ |

### 3. Deterministic Metadata Policy Engine

| Field         | Detail                                                                                                                                                          |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | Validity enforcement only checks time. `metadata` cannot enforce department, role, max scan, or contextual constraints.                                         |
| Solution      | Replace free-text metadata policy with signed JSON policy and deterministic ABAC evaluator. LLM is allowed only as policy authoring helper, not decision maker. |
| Baseline      | Current time-only verification.                                                                                                                                 |
| Metrics       | False accept, false reject, policy conflict detection, evaluator latency, test matrix coverage.                                                                 |
| Feasibility   | High. Strong product fit and clear tests.                                                                                                                       |
| Scope guard   | No direct LLM runtime decision for security result. Policy evaluation must be deterministic and reproducible.                                                   |
| References    | NIST SP 800-162 ABAC: https://csrc.nist.gov/pubs/sp/800/162/upd2/final                                                                                          |

### 4. Drand Round Audit For Temporal Validity

| Field         | Detail                                                                                                                                  |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | `valid_from` uses tlock, but expiry still depends on server clock at verification time.                                                 |
| Solution      | Store drand round from encryption, verify beacon proof where possible, and issue signed temporal audit receipt.                         |
| Baseline      | Current `valid_from`/`valid_until` server-clock verification.                                                                           |
| Metrics       | Clock drift tolerance, proof verification time, receipt size, audit reproducibility, delayed beacon failure rate.                       |
| Feasibility   | Medium. Clear but narrower than clone detection.                                                                                        |
| Scope guard   | Do not claim data becomes unrecoverable after expiry. Focus on reproducible audit, not deletion.                                        |
| References    | drand Timelock Encryption docs: https://docs.drand.love/docs/timelock-encryption ; tlock implementation: https://github.com/drand/tlock |

### 5. Physical QR Forgery Detection

| Field         | Detail                                                                                                                                                                    |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | `server/api/verifier/verify-image.post.ts` decodes QR then runs crypto. It does not classify printed QR, screen recapture, screenshot, or fabricated image.               |
| Solution      | Pre-decode classifier using print/screen artifacts: moire, halftone, edge profile, noise residual, JPEG recompression.                                                    |
| Baseline      | Crypto-only image verification.                                                                                                                                           |
| Metrics       | Confusion matrix, EER, precision/recall per class, p95 inference time, robustness under blur/low light/compression.                                                       |
| Feasibility   | Medium. Main blocker is collecting labeled image dataset.                                                                                                                 |
| Scope guard   | Treat classifier output as risk signal, not final authenticity decision. Crypto result remains source of byte authenticity.                                               |
| References    | ISO/IEC 18004:2024: https://www.iso.org/standard/83389.html ; Printing and scanning investigation for image counter-forensics: https://doi.org/10.1186/s13640-022-00579-5 |

### 6. Merkle Transparency Log

| Field         | Detail                                                                                                         |
| ------------- | -------------------------------------------------------------------------------------------------------------- | --- | ------------- | --- | ---------- | --- | ---------- | --- | ------------------------------------------------------------ |
| Problem state | Supabase row is source of truth. Malicious server/admin deletion or replacement before audit is hard to prove. |
| Solution      | Append issued payload commitments to Merkle log: `hash(secure_id                                               |     | document_hash |     | public_key |     | valid_from |     | valid_until)`. Return inclusion proof and consistency proof. |
| Baseline      | Database-only payload lookup.                                                                                  |
| Metrics       | Inclusion proof size, consistency proof time, append latency, verify latency, tamper detection rate.           |
| Feasibility   | High. Can start as local append-only log in `research/`.                                                       |
| Scope guard   | No blockchain required for first paper. Signed log root and reproducible Merkle proofs are enough.             |
| References    | RFC 9162 Certificate Transparency v2: https://www.rfc-editor.org/rfc/rfc9162.html                              |

### 7. Offline Verification Package

| Field         | Detail                                                                                                                                    |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | Dynamic QR reduces data leakage, but full verification depends on backend availability.                                                   |
| Solution      | Signed portable verification bundle containing public key, document hash, signatures, validity metadata, and optional transparency proof. |
| Baseline      | Online verification only.                                                                                                                 |
| Metrics       | Offline success rate, bundle size, QR/PDF size impact, stale-key behavior, revocation failure mode.                                       |
| Feasibility   | Medium. Revocation and key rotation design determine research strength.                                                                   |
| Scope guard   | Offline verification must clearly report stale/revocation-unknown state.                                                                  |
| References    | RFC 9052 COSE: https://www.rfc-editor.org/rfc/rfc9052 ; RFC 7515 JWS: https://www.rfc-editor.org/rfc/rfc7515                              |

### 8. Streaming Document Verification

| Field         | Detail                                                                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | PDF embed/hash path loads document bytes; benchmark shows memory grows with file size.                                                            |
| Solution      | Streaming SHA3-256 for non-PDF and bounded-memory benchmark path that separates PDF embedding cost from hashing cost.                             |
| Baseline      | Current full-buffer hashing and PDF processing.                                                                                                   |
| Metrics       | Peak heap vs file size, p95 verification time, failure rate, tamper detection regression, max supported file size.                                |
| Feasibility   | High as engineering improvement, lower as research paper.                                                                                         |
| Scope guard   | Do not promise fully streaming PDF mutation unless library support exists. Separate hashing from QR embedding.                                    |
| References    | Node.js `crypto.createHash`: https://nodejs.org/api/crypto.html ; pdf-lib `PDFDocument.load`: https://pdf-lib.js.org/docs/api/classes/pdfdocument |

## AI Ideas: Use With Care

### ML Behavioral Anomaly Detection

This is compatible with the main clone-detection track. It should be framed as one model choice inside the measurable clone-risk pipeline, not a separate vague AI feature.

| Field              | Detail                                                                                        |
| ------------------ | --------------------------------------------------------------------------------------------- |
| Problem state      | Same as clone detection: binary IP rule is weak.                                              |
| Recommended method | Start with weighted score and Isolation Forest. Compare against current rule.                 |
| Metrics            | FPR, FNR, F1, AUC, latency.                                                                   |
| Go/no-go           | Go if synthetic dataset exists and model beats baseline on NAT/VPN and IP-rotation scenarios. |

### LLM Semantic Integrity Verification

Not recommended as main research now.

| Field         | Detail                                                                                                                                                                      |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Problem state | SHA3-256 proves bytes unchanged, not truthfulness of issuer claims.                                                                                                         |
| Weakness      | System has no trusted external ground truth for diploma facts, grades, identities, or issuer honesty.                                                                       |
| Safer scope   | Use LLM/OCR only to compare document text against signed structured metadata, with human-review fallback.                                                                   |
| Metrics       | Claim extraction F1, contradiction detection precision/recall, hallucination rate, OCR failure rate, latency.                                                               |
| Go/no-go      | No-go as main track until metadata schema and labeled document-claim dataset exist.                                                                                         |
| References    | LayoutLM: https://www.microsoft.com/en-us/research/publication/layoutlm-pre-training-of-text-and-layout-for-document-image-understanding/ ; DocVQA: https://www.docvqa.org/ |

### NLP Policy Authoring Helper

LLM can help users write policy, but final decision must be deterministic.

| Field         | Detail                                                                                    |
| ------------- | ----------------------------------------------------------------------------------------- |
| Problem state | Metadata policy is not executable.                                                        |
| Safe design   | LLM converts natural language to JSON policy; deterministic ABAC evaluator executes JSON. |
| Metrics       | Policy translation accuracy, invalid policy rate, evaluator pass/fail accuracy, latency.  |
| Go/no-go      | Go only if generated policy is validated against schema and test matrix before use.       |
| References    | NIST SP 800-162 ABAC: https://csrc.nist.gov/pubs/sp/800/162/upd2/final                    |

## Recommended Execution Plan

1. Start with **Context-Aware Sliding Window Clone Detection**.
2. Build dataset generator and baseline evaluator first.
3. Publish initial result: legacy IP rule vs context-only vs sliding window scoring.
4. Tune context area and time-window threshold only after dataset metrics improve.
5. Keep Merkle Transparency Log as second paper or chapter because implementation is clean and measurable.

## Minimum Paper Evidence Checklist

| Evidence                 | Required output                                                      |
| ------------------------ | -------------------------------------------------------------------- |
| Baseline reproducibility | Script, seed, dataset config, confusion matrix.                      |
| Improvement claim        | Baseline vs proposed metrics table.                                  |
| Privacy claim            | Threat model, plaintext fields removed, leakage table.               |
| Performance claim        | p50/p95 latency, memory, throughput, machine spec.                   |
| Integration claim        | Code diff summary, migration count, endpoint changes, test coverage. |
| Reference claim          | Standards/papers listed near each method.                            |
