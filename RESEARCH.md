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

| Rank | Idea                                 | Score | Status            | Reason                                                                                     |
| ---: | ------------------------------------ | ----: | ----------------- | ------------------------------------------------------------------------------------------ |
|    1 | Privacy-preserving clone detection   |    47 | Main track        | Gap langsung di `verify.post.ts`, baseline jelas, data `scan_logs` sudah ada, metrik kuat. |
|    2 | Merkle transparency log              |    41 | Strong secondary  | Mudah diprototipe, audit value kuat, metrik proof jelas.                                   |
|    3 | Post-quantum hybrid signatures       |    39 | Strong secondary  | Standar ML-DSA jelas, implementasi terukur, novelty perlu fokus migration architecture.    |
|    4 | Deterministic metadata policy engine |    38 | Strong secondary  | Problem metadata jelas, solusi deterministik, ABAC reference kuat.                         |
|    5 | Selective disclosure credential QR   |    37 | Medium secondary  | Privacy value kuat, tetapi perlu perubahan model metadata dan proof format.                |
|    6 | Offline verification package         |    35 | Medium secondary  | Berguna, tetapi desain revocation/stale-key menentukan novelty.                            |
|    7 | Drand round audit                    |    34 | Medium secondary  | Relevan dengan tlock, kontribusi lebih sempit.                                             |
|    8 | Physical QR forgery detection        |    33 | Dataset-heavy     | Menarik, tetapi butuh dataset lab dan evaluasi vision.                                     |
|    9 | Streaming document verification      |    31 | Engineering track | Terukur dan berguna, tetapi paper potential lebih rendah.                                  |
|   10 | LLM semantic integrity verification  |    27 | Not main track    | Ground truth eksternal tidak ada, risiko hallucination tinggi, privacy berat.              |

## Main Track - Privacy-Preserving Clone Detection

**Candidate title:** Privacy-Preserving Clone Detection for Cryptographically Signed Dynamic QR Codes Using Homomorphic Risk Scoring and Private Set Intersection.

### Problem State

Sistem sudah kuat untuk byte integrity, replay blocking, dan time-window enforcement, tetapi clone detection masih rule sederhana.

| Current state                       | Code/data                                     | Risk                                                                 | Measurement                                       |
| ----------------------------------- | --------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------- |
| Clone flag = `uniqueIPCount >= 2`   | `server/api/verifier/verify.post.ts`          | False positive pada NAT, VPN, kampus, kantor, mobile carrier.        | FPR baseline pada skenario normal multi-network.  |
| Tidak ada velocity/time-delta model | `scan_logs.scanned_at`, `scan_logs.source_ip` | False negative pada attacker dengan IP rotation atau delayed replay. | FNR baseline pada simulasi cloned QR.             |
| `source_ip` disimpan plaintext      | `supabase/migrations/001_init.sql`            | Privacy exposure pada verifier dan scanner.                          | Jumlah atribut sensitif yang tersimpan plaintext. |
| Output hanya boolean                | `shared/types/index.ts`                       | Threshold tidak bisa dituning dan tidak ada confidence.              | ROC/AUC, precision, recall, F1, threshold curve.  |

### Research Questions

| RQ  | Question                                                                                      | Metric                                                  |
| --- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| RQ1 | Seberapa besar false positive dari baseline `uniqueIPCount >= 2` pada NAT/VPN/shared network? | FPR, confusion matrix.                                  |
| RQ2 | Apakah risk score berbasis telemetry scan lebih baik dari rule baseline?                      | F1, AUC, FNR, precision, recall.                        |
| RQ3 | Berapa overhead privacy-preserving scoring dibanding plaintext scoring?                       | p50/p95 latency, memory, ciphertext size, throughput.   |
| RQ4 | Data sensitif apa yang bisa dihilangkan dari plaintext server state?                          | Plaintext attribute count, leakage table, threat model. |

### Proposed Solution

1. Buat dataset sintetis scan events dengan label: `normal`, `shared_network`, `vpn`, `mobile_rotation`, `clone`, `bot_burst`, `delayed_replay`.
2. Reproduce baseline current code: `uniqueIPCount >= 2`.
3. Tambah feature extractor dari `scan_logs`: scan count, inter-scan delta, subnet entropy, IP change rate, token replay count, scan burst score.
4. Buat plaintext risk model sebagai pembanding awal: weighted score atau Isolation Forest.
5. Buat privacy-preserving prototype:
    - HE risk scoring untuk fitur numerik sederhana.
    - PSI untuk mencocokkan verifier fingerprint terhadap histori tanpa membuka seluruh set fingerprint.
6. Bandingkan baseline rule vs plaintext model vs HE/PSI prototype.

### System Architecture

Target arsitektur: sistem verifikasi QR tetap memakai pipeline kriptografi saat ini, sedangkan clone detection dipindah ke research risk layer yang bisa berjalan dalam mode plaintext dan privacy-preserving.

```mermaid
flowchart TD
    I[Issuer] -->|generate signed dynamic QR| QPS[QR Payload Store]
    QPS -->|secure_id lookup| VS[Verification Server]

    VS --> CV[Crypto Verifier]
    CV -->|authentic / tampered / expired| DC[Decision Combiner]

    VS -->|scan event| TP[Telemetry Preprocessor]
    TP -->|features / fingerprints| PPRL

    subgraph PPRL[Privacy-Preserving Risk Layer]
        PSI[PSI Fingerprint Match]
        HE[HE Risk Scoring]
    end

    PSI --> DC
    HE --> DC
    TP --> DC
```

Komponen sistem:

| Component                    | Input                                                          | Output                                                  | Responsibility                                                                             |
| ---------------------------- | -------------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| QR scanner / verifier client | QR URL, optional client context                                | `secure_id`, one-time token, optional local fingerprint | Mulai verifikasi dan membentuk fingerprint bila client-side privacy mode aktif.            |
| Verification server          | `secure_id`, token, request timestamp                          | Crypto status, scan event                               | Validasi token, ambil payload, jalankan ECDSA/tlock/hash verification.                     |
| Telemetry preprocessor       | `secure_id`, `scanned_at`, `source_ip` atau client fingerprint | Feature vector, fingerprint token                       | Normalisasi telemetry menjadi fitur deteksi clone.                                         |
| PSI server                   | Prior fingerprint set per `secure_id`                          | Encrypted PSI response                                  | Mengecek apakah fingerprint scan sekarang sudah ada di histori tanpa membuka query client. |
| HE risk scorer               | Encrypted feature vector                                       | Encrypted risk score                                    | Menghitung weighted risk score tanpa melihat nilai fitur plaintext.                        |
| Decision combiner            | Crypto status, PSI result, HE/plain risk score                 | `clone_risk_score`, `clone_risk_level`, final status    | Menggabungkan hasil kriptografi dan risiko clone.                                          |
| Research evaluator           | Labeled dataset, predictions, latency logs                     | FPR, FNR, AUC, F1, p95 latency, leakage table           | Membandingkan baseline dan metode proposed.                                                |

### System Model

Entities:

| Entity              | Role                                                                    | Trust assumption                                                                                                      |
| ------------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Issuer              | Membuat QR bertanda tangan dan payload terenkripsi tlock.               | Trusted untuk membuat dokumen, tetapi tidak jadi fokus clone detection.                                               |
| Verifier client     | Memindai QR dan meminta hasil verifikasi.                               | Honest-but-curious atau potentially curious terhadap histori scan.                                                    |
| Verification server | Menjalankan endpoint `/api/verifier/verify`.                            | Semi-honest: mengikuti protokol, tetapi tidak boleh melihat telemetry sensitif lebih dari leakage yang didefinisikan. |
| Risk service        | Menjalankan PSI dan HE scoring.                                         | Semi-honest: memproses ciphertext/fingerprint, tidak dipercaya melihat IP/fingerprint plaintext.                      |
| Database            | Menyimpan payload, scan metadata, fingerprint set, encrypted aggregate. | Honest-but-curious storage.                                                                                           |
| Research evaluator  | Mengukur akurasi dan overhead.                                          | Trusted offline evaluator untuk eksperimen.                                                                           |

Data model research:

| Data             | Plaintext baseline | Privacy-preserving mode                                                            |
| ---------------- | ------------------ | ---------------------------------------------------------------------------------- |
| `secure_id`      | Plaintext          | Plaintext, diperlukan untuk lookup payload dan partisi histori.                    |
| `scanned_at`     | Plaintext          | Plaintext atau bucket waktu kasar.                                                 |
| `source_ip`      | Plaintext          | Tidak disimpan; dipakai transient untuk membuat fingerprint atau dibuat di client. |
| IP prefix/subnet | Plaintext feature  | HMAC/blinded fingerprint.                                                          |
| Scan count       | Plaintext integer  | Encrypted counter atau plaintext set size bila leakage diterima.                   |
| Inter-scan delta | Plaintext integer  | Bucket terenkripsi untuk HE scoring.                                               |
| Risk score       | Plaintext number   | Ciphertext sampai didekripsi oleh pihak yang diberi hak.                           |

Threat model:

- Server boleh tahu `secure_id`, waktu scan, ukuran set histori, dan final risk level bila aplikasi perlu menampilkan keputusan.
- Server tidak boleh menyimpan `source_ip` plaintext pada privacy-preserving mode.
- PSI menyembunyikan query fingerprint client dari server.
- PSI menyembunyikan seluruh set histori server dari client, kecuali hasil match yang diminta.
- HE menyembunyikan nilai fitur numerik dari risk service.
- Prototype tidak mengklaim zero leakage karena metadata jaringan HTTP masih bisa terlihat oleh server tanpa proxy/anonymization layer.

### Fingerprint Model

Fingerprint dipakai untuk mendeteksi apakah scan berasal dari konteks yang sama atau konteks baru tanpa menyimpan IP plaintext.

```text
normalized_context = canonicalize(ip_prefix, user_agent_family?, time_bucket?)
fingerprint = HMAC(k_epoch, secure_id || normalized_context)
```

Field minimum:

| Field         | Purpose                                                                       |
| ------------- | ----------------------------------------------------------------------------- |
| `ip_prefix`   | Bedakan jaringan kasar, contoh IPv4 `/24` atau IPv6 `/48`.                    |
| `time_bucket` | Kurangi linkability lintas waktu, contoh bucket harian atau per valid window. |
| `secure_id`   | Cegah fingerprint sama dipakai melacak user lintas dokumen.                   |
| `k_epoch`     | Rotasi key agar histori lama tidak mudah ditautkan selamanya.                 |

Kebijakan penyimpanan:

- Simpan `fingerprint`, `scanned_at_bucket`, dan optional encrypted feature.
- Jangan simpan `source_ip` plaintext pada privacy-preserving experiment.
- Pisahkan mode baseline dan privacy mode agar metrik akurasi dan leakage bisa dibandingkan.

### PSI Workflow

PSI menjawab pertanyaan: "Apakah fingerprint scan saat ini ada dalam histori fingerprint untuk `secure_id` ini?" tanpa client membuka query plaintext ke server dan tanpa server membuka seluruh histori ke client.

Model sederhana:

```text
Client query: q = fingerprint current scan
Server set:  S = {fingerprint_1, fingerprint_2, ..., fingerprint_n}
Output:      match = q in S
```

Alur PSI berbasis HE/BFV seperti APSI:

1. Server membangun set histori `S` untuk satu `secure_id`.
2. Server memasukkan fingerprint ke hash bins agar lookup efisien.
3. Client menghitung fingerprint query `q`.
4. Client mengenkripsi query/hash-bin index memakai public key PSI.
5. Client mengirim encrypted query ke PSI server.
6. PSI server mengevaluasi equality/membership secara homomorfik terhadap set `S`.
7. PSI server mengembalikan encrypted response.
8. Client mendekripsi response dan mendapat `match` atau label terbatas.
9. Client/server menurunkan fitur:
    - `same_context_seen = 1` bila match.
    - `new_context_seen = 1` bila tidak match dan histori scan sudah ada.
10. Sistem menambahkan fingerprint scan baru ke histori setelah verifikasi selesai.

Interpretasi clone detection:

| PSI result                   | Scan history         | Meaning                                 | Risk impact                             |
| ---------------------------- | -------------------- | --------------------------------------- | --------------------------------------- |
| `match = true`               | Ada histori          | Scan dari konteks yang pernah terlihat. | Risiko rendah bila delta waktu wajar.   |
| `match = false`              | Histori kosong       | Scan pertama.                           | Risiko rendah.                          |
| `match = false`              | Histori tidak kosong | Konteks baru untuk QR sama.             | Risiko naik, terutama bila delta kecil. |
| Banyak `match = false` cepat | Banyak konteks baru  | Kemungkinan clone/bot burst.            | Risiko tinggi.                          |

### HE Risk Scoring Workflow

HE risk scoring menghitung skor linear dari fitur clone tanpa membuka nilai fitur ke risk service.

Fitur awal:

| Feature                           | Symbol | Example                       |
| --------------------------------- | ------ | ----------------------------- |
| Scan count bucket                 | `x1`   | 1, 2, 3, 4+                   |
| Minimum inter-scan delta bucket   | `x2`   | `<10s`, `<1m`, `<10m`, normal |
| New context flag dari PSI         | `x3`   | 0/1                           |
| IP/fingerprint change rate bucket | `x4`   | low/medium/high               |
| Burst count bucket                | `x5`   | scans per minute              |

Weighted score:

```text
risk_score = b + w1*x1 + w2*x2 + w3*x3 + w4*x4 + w5*x5
```

Alur HE:

1. Telemetry preprocessor membuat feature vector integer `x`.
2. Client atau trusted evaluator mengenkripsi setiap fitur: `Enc(x1)...Enc(x5)`.
3. Risk service menghitung:
    ```text
    Enc(score) = Enc(b) + w1*Enc(x1) + ... + w5*Enc(x5)
    ```
4. Decryptor menghitung plaintext `score`.
5. Decision combiner memetakan score ke level:
    - `0-30`: `low`
    - `31-70`: `medium`
    - `71-100`: `high`
6. Sistem mengembalikan hasil verifikasi:
    ```json
    {
        "status": "authentic",
        "clone_risk_score": 78,
        "clone_risk_level": "high",
        "privacy_mode": "he_psi"
    }
    ```

Scheme recommendation:

| Scheme   | Use                          | Reason                                                       |
| -------- | ---------------------------- | ------------------------------------------------------------ |
| Paillier | Prototype weighted sum       | Additive HE cukup untuk skor linear dan mudah dijelaskan.    |
| BFV      | FHE integer comparator       | Cocok untuk fitur bucket integer exact dan PSI berbasis BFV. |
| CKKS     | Optional real-valued scoring | Cocok bila fitur/model float, tetapi hasil approximate.      |

### End-to-End Flow

Input:

```text
QR scan event = {
  secure_id,
  token,
  scanned_at,
  source_ip or client_context,
  user_agent optional
}
```

Pipeline:

1. Scanner membuka `/r/:secure_id`.
2. Server membuat one-time verification token.
3. Verifier client memanggil `/api/verifier/verify`.
4. Server memvalidasi token dan menjalankan crypto verification.
5. Telemetry preprocessor membuat fingerprint dan feature vector.
6. PSI mengecek fingerprint scan sekarang terhadap histori fingerprint QR yang sama.
7. Feature extractor membuat `same_context_seen`, `new_context_seen`, `scan_count_bucket`, `delta_bucket`, dan `burst_bucket`.
8. HE scorer menghitung encrypted weighted risk score.
9. Decryptor membuka skor hanya untuk decision path yang diizinkan.
10. Decision combiner menggabungkan:
    - crypto status: `authentic`, `tampered`, `expired`, `not_yet_valid`, `replay_blocked`
    - clone risk score
    - PSI context result
11. Sistem menyimpan scan record privacy-preserving:
    - `secure_id`
    - `scanned_at_bucket`
    - `fingerprint`
    - encrypted features atau aggregate
12. Sistem mengembalikan output.

Output:

```json
{
    "status": "authentic",
    "message": "Document cryptographically authentic; clone risk high.",
    "scan_count": 5,
    "clone_risk_score": 82,
    "clone_risk_level": "high",
    "privacy_mode": "he_psi",
    "risk_evidence": {
        "new_context_seen": true,
        "short_delta": true,
        "burst_detected": false
    }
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
    participant VS as Verification Server
    participant PSI as PSI Server
    participant HE as HE Risk Service
    participant DB as DB

    VC->>VS: scan QR /r/:id
    VS-->>VC: receive token
    VC->>VS: POST verify(id, token)

    VS->>VS: validate token
    VS->>VS: crypto verify
    VS->>DB: load scan history
    DB-->>VS: scan history

    VC->>PSI: encrypted PSI query
    PSI->>PSI: membership eval
    PSI-->>VC: encrypted PSI response
    VC->>VS: PSI match result

    VS->>HE: encrypted features
    HE-->>VS: Enc(score)

    VS->>VS: combine decision
    VS->>DB: store fingerprint
    DB-->>VS: write accepted
    VS-->>VC: verification result
```

### Research Prototype Modes

| Mode                 | Storage                              | Scoring                             | Purpose                                                 |
| -------------------- | ------------------------------------ | ----------------------------------- | ------------------------------------------------------- |
| `plain_baseline`     | `source_ip` plaintext                | Current rule                        | Reproduce existing clone detection.                     |
| `plain_risk`         | `source_ip` plaintext                | Weighted/logistic/Isolation Forest  | Measure detection improvement without privacy overhead. |
| `hashed_fingerprint` | HMAC fingerprint                     | Plain risk over derived features    | Measure privacy gain before HE/PSI complexity.          |
| `psi_only`           | Fingerprint set                      | PSI context match + plaintext score | Isolate PSI overhead and utility.                       |
| `he_psi`             | Fingerprint set + encrypted features | PSI + HE weighted score             | Full privacy-preserving prototype.                      |

### Dataset Plan

| Scenario           | Label                     | Pattern                                                     | Purpose                       |
| ------------------ | ------------------------- | ----------------------------------------------------------- | ----------------------------- |
| Single owner scan  | `normal`                  | 1-3 scan, IP stabil, delta wajar.                           | Baseline legitimate traffic.  |
| Office/campus NAT  | `shared_network`          | Banyak scan dari subnet/IP gateway yang sama.               | Test false positive baseline. |
| VPN/mobile carrier | `vpn` / `mobile_rotation` | IP berubah tetapi temporal pattern wajar.                   | Test robustness.              |
| Copied QR          | `clone`                   | Scan dari lokasi/subnet berbeda dalam interval tidak wajar. | Test clone detection.         |
| Bot burst          | `bot_burst`               | Banyak scan cepat, entropy tinggi.                          | Test abuse detection.         |
| Delayed replay     | `delayed_replay`          | Scan valid berulang mendekati expiry.                       | Test temporal behavior.       |

Minimum dataset: 10k events. Target paper dataset: 100k events dengan seed tetap agar eksperimen reproducible.

### Baselines

| Baseline                 | Description                                                |
| ------------------------ | ---------------------------------------------------------- |
| B0 current rule          | `uniqueIPCount >= 2`.                                      |
| B1 time-window heuristic | Count + inter-scan delta threshold.                        |
| B2 plaintext risk score  | Weighted score dari fitur scan telemetry.                  |
| B3 anomaly model         | Isolation Forest untuk fitur numerik scan.                 |
| B4 HE risk score         | Weighted score di ciphertext untuk fitur numerik terbatas. |
| B5 PSI fingerprint match | Query private fingerprint terhadap histori scan.           |

### Metrics

| Category    | Metrics                                                                             |
| ----------- | ----------------------------------------------------------------------------------- |
| Detection   | FPR, FNR, precision, recall, F1, ROC/AUC, threshold curve.                          |
| Privacy     | Plaintext fields removed, encrypted fields added, semi-honest leakage table.        |
| Performance | p50/p95 verification latency, ciphertext size, memory, throughput scan/second.      |
| Robustness  | NAT/VPN false positives, IP-rotation false negatives, bot-burst detection rate.     |
| Integration | DB migration count, endpoint changes, unit/integration test count, benchmark delta. |

### Implementation Scope

| Phase   | Output                                              | Done criteria                                                                    |
| ------- | --------------------------------------------------- | -------------------------------------------------------------------------------- |
| Phase 1 | `research/generate-scan-dataset.*`                  | Generates labeled deterministic JSON/CSV events.                                 |
| Phase 2 | `research/clone-risk-baseline.*`                    | Produces baseline confusion matrix from current rule.                            |
| Phase 3 | Plaintext risk scoring in research module           | Improves F1 over baseline on synthetic dataset.                                  |
| Phase 4 | HE/PSI prototype in `research/` or isolated service | Reports latency, ciphertext size, leakage table.                                 |
| Phase 5 | Optional API integration                            | `verifySecureId` returns `clone_risk_score`, `clone_risk_level`, `privacy_mode`. |

### Scope Guard

- Jangan mulai dari deep learning. Gunakan weighted score dan Isolation Forest dulu.
- Jangan klaim privacy full-zero leakage. Tuliskan threat model semi-honest dan leakage tersisa.
- Jangan simpan geolocation detail pada prototype awal. IP/subnet features cukup untuk baseline.
- Jangan ubah production verification flow sebelum benchmark research path stabil.

### References

- ISO/IEC 18004:2024, QR Code symbology specification: https://www.iso.org/standard/83389.html
- QR Code Security, Kieseberg et al.: https://publications.sba-research.org/publications/llncs.pdf
- Isolation-Based Anomaly Detection, Liu/Ting/Zhou, ACM TKDD 2012: https://doi.org/10.1145/2133360.2133363
- OpenFHE project and supported FHE schemes: https://openfhe.org/
- Microsoft APSI, asymmetric PSI library using BFV/SEAL: https://github.com/microsoft/APSI
- Fast Private Set Intersection from Homomorphic Encryption, Chen/Laine/Rindal: https://doi.org/10.1145/3133956.3134061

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

1. Start with **Privacy-Preserving Clone Detection**.
2. Build dataset generator and baseline evaluator first.
3. Publish initial result: current rule vs plaintext risk model.
4. Add HE/PSI only after plaintext model improves detection quality.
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
