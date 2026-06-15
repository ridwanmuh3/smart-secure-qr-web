# Context-Aware Sliding Window Clone Detection

Dokumen ini menjelaskan fitur clone detection berbasis context area dan sliding window pada Smart Secure QR. Fokus fitur: mendeteksi indikasi QR cloning tanpa menyimpan IP mentah untuk scan baru.

## Ringkasan

| Aspek | Deskripsi |
| ----- | --------- |
| Tujuan | Mengubah clone detection dari rule IP sederhana menjadi skor risiko berbasis konteks scan dan waktu. |
| Metode utama | Context area, HMAC source fingerprint, rolling aggregate, sliding window score, 24-hour decay. |
| Output | `clone_risk_score`, `clone_risk_level`, `scan_count`, `unique_source_count`, status final `cloned` bila risiko tinggi. |
| Scope | Behavioral risk signal. Crypto verification tetap sumber utama autentikasi dokumen. |
| Non-scope | Protokol privasi kriptografis tambahan, geolocation detail, deep learning runtime, dan penyimpanan IP plaintext untuk scan baru. |

## Perubahan Sistem

| Area | Sebelum | Sekarang |
| ---- | ------- | -------- |
| Clone rule | Berdasarkan jumlah IP unik. | Berdasarkan context area, delta waktu, burst, dan decay. |
| Source data | `source_ip` bisa tersimpan plaintext. | Scan baru menyimpan `source_fingerprint`; `source_ip` dikosongkan. |
| Scan history | Perlu membaca riwayat scan untuk menghitung pola. | `qr_scan_sources` dan `qr_scan_stats` menyimpan agregat per QR. |
| Replay guard | Link verifikasi bisa dipakai ulang bila tidak ada token sekali pakai. | `/r/:id` menerbitkan token pendek; `/api/verifier/verify` mengonsumsi token atomik. |
| Decision | Boolean clone flag. | Skor `0..100`, level `low/medium/high`, status `cloned` saat crypto valid dan risk tinggi. |

## Arsitektur Sistem

```mermaid
flowchart TD
    I[Issuer UI] -->|upload document + validity window| IA[Issuer API]
    IA -->|SHA3-256 hash| H[Document Hash]
    H -->|ECDSA P-256 inner signature| IS[Inner Signature]
    IS -->|Drand tlock| TL[Time-Locked Payload]
    TL -->|ECDSA P-256 outer signature| QP[(qr_payloads)]
    IA -->|dynamic QR / signed PDF| I

    VC[Verifier Client] -->|scan /r/:secure_id| RR[Redirect Route]
    RR -->|token hash + redirect fingerprint| VT[(verification_tokens)]
    RR -->|/verify/:id?token=raw| VP[Verify Page]
    VP -->|secure_id + token| VA[Verifier API]

    VA -->|atomic token consume| VT
    VA -->|payload lookup| QP
    VA --> CV[Crypto Verifier]
    VA --> CN[Context Area Normalizer]
    CN -->|HMAC source fingerprint| SW[Sliding Window Risk Scorer]

    SW --> SL[(scan_logs)]
    SW --> QS[(qr_scan_sources)]
    SW --> QA[(qr_scan_stats)]

    CV --> DC[Decision Combiner]
    SW --> DC
    DC -->|verification result| VP
```

## Komponen

| Komponen | File utama | Tanggung jawab |
| -------- | ---------- | -------------- |
| Redirect route | `server/routes/r/[id].get.ts` | Validasi scan awal, buat token sekali pakai, simpan hash token dan fingerprint redirect. |
| Verification API | `server/api/verifier/verify.post.ts` | Konsumsi token, jalankan risk scorer, jalankan verifikasi kriptografi, gabungkan keputusan. |
| Security utilities | `server/utils/security.ts` | Validasi token/UUID, normalisasi context area, buat HMAC source fingerprint. |
| SQL risk function | `supabase/migrations/005_scan_risk_optimization.sql` | Catat scan, update agregat sumber, hitung skor sliding window secara atomik. |
| Shared response type | `shared/types/index.ts` | Definisi `clone_risk_score`, `clone_risk_level`, `privacy_mode`, dan status `cloned`. |

## Context Area

Context area mengurangi presisi sumber scan sebelum fingerprint dibuat. Tujuannya menjaga sinyal jaringan kasar tanpa menyimpan IP mentah.

```text
normalized_context = normalizeScanSource(source_ip)
source_fingerprint = HMAC(secret, secure_id + ":" + normalized_context)
```

Aturan normalisasi:

| Input | Context area | Contoh |
| ----- | ------------ | ------ |
| IPv4 | `/24` network | `192.168.10.15` menjadi `192.168.10.0/24` |
| IPv6 | `/48` prefix | Empat hextet awal menjadi prefiks `/48` |
| Kosong | `unknown` | Header IP tidak tersedia |
| Non-IP | Lowercase string | Fallback untuk nilai proxy/header yang tidak parse sebagai IP |

Properti penting:

- `secure_id` masuk input HMAC agar fingerprint tidak bisa dipakai melacak sumber lintas dokumen.
- Secret diambil dari `NUXT_SCAN_FINGERPRINT_SECRET`, fallback ke Supabase key, lalu fallback development.
- Scan baru mengisi `source_ip` dengan string kosong dan menyimpan `source_fingerprint`.

## Sliding Window Scoring

Sliding window menghitung risiko dari event scan terbaru dan agregat scan sebelumnya. Skor lama memudar memakai half-life 24 jam.

```text
decay = 0.5 ^ (delta_seconds / 86400)
next_score = clamp((previous_score * decay) + event_score, 0, 100)
```

Event score:

| Signal | Impact | Makna |
| ------ | -----: | ----- |
| New context setelah sudah ada histori | `+45` | QR sama muncul dari area baru. |
| Known context setelah sudah ada histori | `+5` | Scan ulang dari area sama. |
| Delta `<30s` | `+25` | Scan sangat cepat dari event sebelumnya. |
| Delta `<5m` | `+15` | Scan dekat dalam rolling time window. |
| Delta `<1h` | `+5` | Scan masih relevan secara temporal. |
| `scan_count >= 5` dan delta `<5m` | `+10` | Burst traffic pada QR sama. |

Risk level:

| Score | Level | Dampak |
| ----- | ----- | ------ |
| `0-34` | `low` | Crypto result dipakai langsung. |
| `35-69` | `medium` | Crypto result tetap dipakai, warning risk tersedia. |
| `70-100` | `high` | Jika crypto `authentic`, status final menjadi `cloned`. |

## Alur Verifikasi

1. Scanner membuka `/r/:secure_id`.
2. Redirect route membuat token verifikasi tanpa login.
3. Redirect route membuat raw token, menyimpan SHA-256 token hash, dan menyimpan fingerprint sumber redirect.
4. Browser diarahkan ke `/verify/:secure_id?token=<raw_token>`.
5. Verify page POST ke `/api/verifier/verify`.
6. Verification API mengonsumsi token dengan update atomik: token harus cocok, belum dikonsumsi, dan belum expired.
7. Verification API membuat context area dari request verify dan menghasilkan `source_fingerprint`.
8. Verification API memanggil `record_qr_scan`.
9. SQL function mengunci agregat per QR memakai `pg_advisory_xact_lock`.
10. SQL function insert `scan_logs`, upsert `qr_scan_sources`, update `qr_scan_stats`.
11. Crypto verifier mengecek time window, outer signature, tlock decrypt, inner signature, dan document hash.
12. Decision combiner mengembalikan status final.

## Database State

| Tabel | Peran |
| ----- | ----- |
| `verification_tokens` | Token sekali pakai, token hash, expiry, `consumed_at`, dan fingerprint sumber redirect. |
| `scan_logs` | Audit event scan baru dengan `source_fingerprint`; `source_ip` dikosongkan untuk scan baru. |
| `qr_scan_sources` | Satu row per `secure_id` dan `source_fingerprint`; menyimpan `first_seen_at`, `last_seen_at`, `scan_count`. |
| `qr_scan_stats` | Agregat rolling per QR: scan count, unique source count, risk score, risk level, last scan. |
| `qr_payloads` | Payload dokumen bertanda tangan, encrypted payload, validity window, dan public key snapshot. |

## Response API

Contoh response risk tinggi:

```json
{
  "status": "cloned",
  "message": "QR code accepted but clone risk is high - score 82/100 from 4 unique sources.",
  "scan_count": 7,
  "unique_source_count": 4,
  "clone_risk_score": 82,
  "clone_risk_level": "high",
  "privacy_mode": "source_fingerprint",
  "cloning_suspected": true
}
```

Status final tetap memprioritaskan crypto:

| Crypto status | Risk level | Final status |
| ------------- | ---------- | ------------ |
| `tampered` | Any | `tampered` |
| `expired` | Any | `expired` |
| `not_yet_valid` | Any | `not_yet_valid` |
| `replay_blocked` | Any | `replay_blocked` |
| `authentic` | `low` / `medium` | `authentic` |
| `authentic` | `high` | `cloned` |

## Evaluasi Riset

Baseline:

| Mode | Deskripsi |
| ---- | --------- |
| `legacy_ip_rule` | `uniqueIPCount >= 2`. |
| `count_only` | Threshold jumlah scan tanpa konteks. |
| `context_only` | Unique HMAC source fingerprint. |
| `sliding_window` | Context + inter-scan delta + burst + 24-hour decay. |

Dataset sintetik:

| Scenario | Label | Pola |
| -------- | ----- | ---- |
| Single owner scan | `normal` | 1-3 scan, context stabil, delta wajar. |
| Office/campus NAT | `shared_network` | Banyak scan dari context area sama. |
| VPN/mobile carrier | `mobile_rotation` | Context berubah, tetapi temporal pattern wajar. |
| Copied QR | `clone` | Context berbeda muncul dalam interval tidak wajar. |
| Bot burst | `bot_burst` | Banyak scan cepat dengan context entropy tinggi. |
| Delayed replay | `delayed_replay` | Scan berulang mendekati expiry. |

Metrik:

| Kategori | Metrik |
| -------- | ------ |
| Detection | FPR, FNR, precision, recall, F1, ROC/AUC. |
| Privacy | Jumlah plaintext field sensitif yang dihapus, leakage table. |
| Performance | p50/p95 latency, DB write count, throughput scan/second. |
| Robustness | NAT/VPN false positive, context-rotation false negative, burst detection rate. |

## Batasan

- Server masih melihat metadata jaringan HTTP sebelum normalisasi; fitur ini bukan anonymous network layer.
- Context area bisa berubah pada mobile network, VPN, atau proxy; threshold perlu dievaluasi dengan dataset.
- Risk `high` tidak membuktikan dokumen palsu; status `cloned` berarti dokumen crypto valid tetapi pola scan mencurigakan.
- Upload PDF/image tidak dihitung sebagai scan fisik karena endpoint memakai `skipScanLog`.

## File Referensi

| File | Isi |
| ---- | --- |
| `server/utils/security.ts` | `normalizeScanSource`, `fingerprintScanSource`, token validator. |
| `server/routes/r/[id].get.ts` | Token issuance dan redirect verification. |
| `server/api/verifier/verify.post.ts` | Token consume, risk call, crypto verification, decision combiner. |
| `supabase/migrations/005_scan_risk_optimization.sql` | Schema agregat dan `record_qr_scan`. |
| `shared/types/index.ts` | Response types untuk clone risk. |
| `RESEARCH.md` | Roadmap evaluasi context-aware sliding window. |
