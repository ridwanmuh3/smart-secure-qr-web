# AI × Smart Secure QR — Research Integration Ideas

> Context: system uses dual-ECDSA P-256 + SHA3-256 + Drand tlock + IP-based clone detection.
> AI targets the gaps that cryptography alone cannot close.

---

## Idea 1 — ML Behavioral Anomaly Detection for Clone/Fraud Scoring

**Gap in current code:** `server/api/verifier/verify.post.ts:156–163` — clone detection is `uniqueIPCount >= 2`. One VPN = false positive. IP rotation = false negative.

**What:** Replace binary IP threshold with ML model consuming `scan_logs` features — inter-scan time deltas, IP geolocation velocity (two scans from Jakarta and London within 30 min = physically impossible), scan burst frequency, user-agent entropy, time-of-day deviation from issuer baseline. Output: **fraud confidence score 0–1** instead of boolean `cloningSuspected`.

**Fits research trend:** Behavioral anomaly detection in authentication is active (behavioral biometrics, zero-trust UBA). Applying it to QR clone detection is untouched — no published work combines scan telemetry ML with cryptographic QR verification.

| | |
|---|---|
| **Pros** | Reduces false positives (NAT/shared office IP counts correctly); catches IP-rotating attackers; produces publishable confusion matrix + ROC metrics; implementable with Isolation Forest or LSTM on existing `scan_logs` schema |
| **Cons** | Cold-start problem — needs scan volume to train; IP geolocation inference adds latency (~20–50 ms); GDPR implications on IP processing |

**Research gap filled:** Current literature treats QR cloning detection as purely cryptographic. No work models the *behavioral signal layer* of scan telemetry as an independent detection channel alongside cryptographic verification.

---

## Idea 2 — LLM Semantic Integrity Verification

**Gap in current code:** SHA3-256 proves *bytes unchanged*. It cannot prove *content is truthful*. A malicious issuer can sign a falsified diploma — crypto passes, content is fraud.

**What:** After cryptographic verification succeeds, run OCR + LLM over extracted document text. LLM cross-checks semantic claims in the document body against the structured `metadata` field. Example: diploma says "GPA 3.9, CS degree" → metadata JSON `{"name": "...", "degree": "CS", "gpa": 3.9}` → LLM flags inconsistency. Makes `metadata` a **semantic policy anchor**, not just a label string.

**Fits research trend:** Multi-modal document understanding (LayoutLM, DocVQA, GPT-4o vision) is a top-active NLP area. Bridging it with cryptographic document authentication is novel — no paper does this combination.

| | |
|---|---|
| **Pros** | Detects issuer-level fraud (valid signature, fraudulent content); upgrades freeform `metadata` field into a verifiable claim set; publishable as "semantic layer atop cryptographic layer" architecture |
| **Cons** | LLM hallucination risk → requires confidence thresholding + human fallback; document content sent to external model → privacy concern; OCR accuracy degrades on scanned/image-heavy PDFs; adds 1–3 s latency |

**Research gap filled:** Integrity ≠ validity. Current QR/document authentication literature conflates byte-level integrity with semantic correctness. No work layers LLM semantic validation atop ECDSA-verified document hashes.

---

## Idea 3 — Vision AI Physical QR Forgery Detection

**Gap in current code:** `server/api/verifier/verify-image.post.ts` decodes QR URL then runs crypto. Cannot distinguish: (a) photo of genuine printed QR vs. (b) screenshot displayed on screen vs. (c) digitally re-synthesized QR image.

**What:** Before QR decoding, pass uploaded image through a CNN classifier trained on physical artifacts — moiré patterns (screen recapture indicator), print dot uniformity, JPEG double-compression artifacts, specular reflection gradients, camera sensor noise fingerprint. Annotate result with `source: screen_capture | printed_authentic | unknown` alongside the existing cryptographic verdict.

**Fits research trend:** Image forensics (screen recapture detection, print-scan analysis) is active in deepfake and document forgery research. GAN fingerprinting techniques transfer directly to this domain. No existing work applies them to physically printed cryptographically signed QR codes.

| | |
|---|---|
| **Pros** | Adds physical-layer security on top of digital-layer crypto — closes a new attack surface; plugs directly into existing `/api/verifier/verify-image` endpoint with minimal architecture change; highly publishable as a new problem framing + dataset contribution |
| **Cons** | Requires labeled training dataset (physical QR prints vs. screenshots — must be collected); accuracy drops at low camera resolution; may falsely flag legitimate digital document screenshots |

**Research gap filled:** QR security research lives entirely in the digital domain. Physical-layer forgery (is this QR printed on paper or displayed on a screen?) is an open problem. No paper addresses it in the context of cryptographically signed dynamic QR codes.

---

## Idea 4 — NLP Context-Aware Metadata Policy Engine

**Gap in current code:** `metadata` field in `shared/types/index.ts:25` is a plain `string`. Verification checks only the time window (`valid_from`/`valid_until`). No context-aware or role-based access control exists.

**What:** LLM-powered policy evaluator that parses natural language or structured policies from `metadata` and evaluates them at verification time against verifier context. Example metadata value: `"valid only for HR department, weekdays 09:00–17:00, max 3 verifications"` → engine evaluates verifier role, current time, scan count → returns rich decision beyond `authentic | expired`. Converts free-text metadata into executable access policy.

**Fits research trend:** ABAC + LLM for policy evaluation is emerging in identity and access management. Zero-trust architecture mandates context-aware decisions. Converting free-text policies to executable logic via LLM reasoning (policy-as-natural-language) is active research.

| | |
|---|---|
| **Pros** | Transforms `metadata` from a label into an executable policy — significant enterprise value; publishable as "natural language ABAC for cryptographic QR systems"; no database schema migration needed; extends existing verification status enum |
| **Cons** | LLM policy evaluation is non-deterministic → needs formal policy DSL as fallback for high-stakes decisions; adds API round-trip latency; verifier context (role, department) must be supplied by frontend — requires UI changes |

**Research gap filled:** QR document authentication uses only static time-window validity. Context-aware, role-sensitive, condition-driven validity for signed QR codes is unexplored. Combining LLM natural language understanding with cryptographic enforcement is a clean, novel contribution.

---

## Summary

| Idea | Targets | Complexity | Novelty | Best For |
|---|---|---|---|---|
| ML Behavioral Anomaly | `scan_logs` clone detection | Medium | High | Main paper contribution |
| LLM Semantic Integrity | `metadata` + document content | High | Very High | Extended / journal version |
| Vision AI Physical Forgery | `verify-image` endpoint | High | Very High | Standalone paper |
| NLP Policy Engine | `metadata` access control | Medium | High | System contribution chapter |

**Strongest combo for a single paper:** Ideas 1 + 4 — both are feasible against the existing schema with no new infrastructure, and together form a coherent "AI-augmented cryptographic QR authentication" narrative covering behavioral intelligence + semantic access control.
