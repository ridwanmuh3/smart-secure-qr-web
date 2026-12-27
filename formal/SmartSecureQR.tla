---------------------------- MODULE SmartSecureQR ----------------------------
(*
  Formal specification of the Smart Secure QR Code authentication protocol.
  Covers:
    1. Shared-workspace ECDSA P-256 key lifecycle (single active key invariant)
    2. Dual-signature + time-lock document issuance and binding
    3. Atomic one-time verification token anti-replay semantics
    4. Context-aware sliding-window clone risk scoring & level bijection
    5. Verification verdict soundness under adversarial DB/payload tampering
*)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
  KeyIds,         \* Finite set of key identifiers, e.g. {"k1", "k2"}
  DocIds,         \* Finite set of document secure_ids, e.g. {"d1", "d2"}
  TokenIds,       \* Finite set of one-time token ids, e.g. {"t1", "t2"}
  Sources,        \* Finite set of normalized source fingerprints, e.g. {"s1", "s2"}
  MaxTime,        \* Logical clock bound for bounded model checking
  TokenTTL        \* Verification token lifetime in logical ticks (>= 1)

VARIABLES
  now,            \* Logical wall clock (0..MaxTime)
  keys,           \* [KeyIds -> [state: {"none","active","revoked","deleted"}, isDefault: BOOLEAN, hasPriv: BOOLEAN]]
  docs,           \* [DocIds -> DocRecord \cup {NULL}]
  tokens,         \* [TokenIds -> TokenRecord \cup {NULL}]
  scans,          \* [DocIds -> ScanStatsRecord]
  verdicts        \* Set of recorded verification events for soundness invariants

vars == <<now, keys, docs, tokens, scans, verdicts>>

NULL == "NULL"

RiskLevels == {"low", "medium", "high"}
VerdictStatuses == {
  "authentic", "cloned", "tampered", "not_yet_valid",
  "expired", "replay_blocked", "error"
}

(* Level classification MUST be a bijection with the rounded integer score *)
ScoreToLevel(s) ==
  IF s >= 70 THEN "high"
  ELSE IF s >= 35 THEN "medium"
  ELSE "low"

ClampScore(s) ==
  IF s < 0 THEN 0
  ELSE IF s > 100 THEN 100
  ELSE s

(*
  Discrete half-life approximation for TLC integer arithmetic (exact continuous
  decay 0.5^(delta/86400) is verified in the numeric conformance/fuzz suites).
  Any rational decay factor d \in [0, 1] preserves 0 <= prev * d <= prev <= 100.
*)
DecayScore(prevScore, delta) ==
  IF delta = 0 THEN prevScore
  ELSE IF delta = 1 THEN (prevScore * 3) \div 4
  ELSE IF delta = 2 THEN prevScore \div 2
  ELSE prevScore \div 4

EventScore(prevScanCount, isNewSource, delta) ==
  IF prevScanCount = 0 THEN 0
  ELSE
    (IF isNewSource THEN 45 ELSE 5)
    + (IF delta = 0 THEN 25 ELSE IF delta = 1 THEN 15 ELSE IF delta = 2 THEN 5 ELSE 0)
    + (IF prevScanCount >= 5 /\ delta <= 1 THEN 10 ELSE 0)

Init ==
  /\ now = 0
  /\ keys = [k \in KeyIds |-> [state |-> "none", isDefault |-> FALSE, hasPriv |-> FALSE]]
  /\ docs = [d \in DocIds |-> NULL]
  /\ tokens = [t \in TokenIds |-> NULL]
  /\ scans = [d \in DocIds |-> [
       scanCount |-> 0,
       uniqueSources |-> {},
       score |-> 0,
       level |-> "low",
       lastScanTime |-> -1
     ]]
  /\ verdicts = {}

(* --- Key Lifecycle Actions (mirrors server/services/keys.ts + db/schema.sql) --- *)

RotateKey(k, withPriv) ==
  /\ keys[k].state = "none"
  /\ keys' = [x \in KeyIds |->
       IF x = k THEN [state |-> "active", isDefault |-> TRUE, hasPriv |-> withPriv]
       ELSE IF keys[x].state = "active" THEN [keys[x] EXCEPT !.state = "revoked", !.isDefault = FALSE]
       ELSE keys[x]]
  /\ UNCHANGED <<now, docs, tokens, scans, verdicts>>

RevokeKey(k) ==
  /\ keys[k].state = "active"
  /\ keys' = [keys EXCEPT ![k].state = "revoked", ![k].isDefault = FALSE]
  /\ UNCHANGED <<now, docs, tokens, scans, verdicts>>

DeleteRevokedKey(k) ==
  /\ keys[k].state = "revoked"
  /\ keys' = [keys EXCEPT ![k].state = "deleted", !.isDefault = FALSE]
  /\ UNCHANGED <<now, docs, tokens, scans, verdicts>>

SetDefaultKey(k) ==
  /\ keys[k].state = "active"
  /\ keys' = [x \in KeyIds |->
       IF x = k THEN [keys[x] EXCEPT !.isDefault = TRUE]
       ELSE IF keys[x].state = "active" THEN [keys[x] EXCEPT !.isDefault = FALSE]
       ELSE keys[x]]
  /\ UNCHANGED <<now, docs, tokens, scans, verdicts>>

(* --- Document Issuance (mirrors server/services/issuer.ts) --- *)

IssueDoc(d, k, vf, vu) ==
  /\ docs[d] = NULL
  /\ keys[k].state = "active"
  /\ keys[k].hasPriv = TRUE
  /\ vf < vu
  /\ docs' = [docs EXCEPT ![d] = [
       keyId |-> k,
       validFrom |-> vf,
       validUntil |-> vu,
       outerTimestamp |-> vf,
       innerUuid |-> d,
       innerHash |-> "H_ORIG",
       dbHash |-> "H_ORIG",
       innerFileName |-> "doc.pdf",
       dbFileName |-> "doc.pdf",
       outerSigValid |-> TRUE,
       innerSigValid |-> TRUE,
       framingValid |-> TRUE,
       tampered |-> FALSE
     ]]
  /\ UNCHANGED <<now, keys, tokens, scans, verdicts>>

(* --- One-Time Token Issuance (mirrors server/services/scan-token.ts) --- *)

IssueToken(t, d) ==
  /\ tokens[t] = NULL
  /\ docs[d] # NULL
  /\ tokens' = [tokens EXCEPT ![t] = [
       docId |-> d,
       expiresAt |-> now + TokenTTL,
       consumed |-> FALSE,
       consumeCount |-> 0,
       consumedAt |-> -1
     ]]
  /\ UNCHANGED <<now, keys, docs, scans, verdicts>>

(* --- Adversarial Tampering (DB/payload manipulation threat model) --- *)

AdversaryTamper(d, mode) ==
  /\ docs[d] # NULL
  /\ mode \in {"outer_sig", "inner_sig", "db_hash", "inner_uuid", "db_filename", "valid_from", "framing"}
  /\ docs' = [docs EXCEPT ![d] =
       CASE mode = "outer_sig"   -> [@ EXCEPT !.outerSigValid = FALSE, !.tampered = TRUE]
         [] mode = "inner_sig"   -> [@ EXCEPT !.innerSigValid = FALSE, !.tampered = TRUE]
         [] mode = "db_hash"     -> [@ EXCEPT !.dbHash = "H_FORGED", !.tampered = TRUE]
         [] mode = "inner_uuid"  -> [@ EXCEPT !.innerUuid = "OTHER_UUID", !.tampered = TRUE]
         [] mode = "db_filename" -> [@ EXCEPT !.dbFileName = "evil.pdf", !.tampered = TRUE]
         [] mode = "valid_from"  -> [@ EXCEPT !.validFrom = @.validFrom - 1, !.tampered = TRUE]
         [] mode = "framing"     -> [@ EXCEPT !.framingValid = FALSE, !.tampered = TRUE]]
  /\ UNCHANGED <<now, keys, tokens, scans, verdicts>>

(* --- Atomic Token Consumption + Clone Risk + Verification (mirrors verification.ts) --- *)

VerifyWithToken(d, t, src) ==
  /\ docs[d] # NULL
  /\ tokens[t] # NULL
  /\ LET
       tok == tokens[t]
       doc == docs[d]
       canConsume == tok.docId = d /\ ~tok.consumed /\ now < tok.expiresAt
     IN
       IF ~canConsume THEN
         /\ verdicts' = verdicts \cup {[docId |-> d, status |-> "replay_blocked", tampered |-> doc.tampered]}
         /\ UNCHANGED <<now, keys, docs, tokens, scans>>
       ELSE
         LET
           prev == scans[d]
           isNew == src \notin prev.uniqueSources
           delta == IF prev.lastScanTime = -1 THEN 0 ELSE now - prev.lastScanTime
           decayed == IF prev.lastScanTime = -1 THEN 0 ELSE DecayScore(prev.score, delta)
           evScore == EventScore(prev.scanCount, isNew, delta)
           nextScore == ClampScore(decayed + evScore)
           nextLevel == ScoreToLevel(nextScore)
           nextScan == [
             scanCount |-> prev.scanCount + 1,
             uniqueSources |-> prev.uniqueSources \cup {src},
             score |-> nextScore,
             level |-> nextLevel,
             lastScanTime |-> now
           ]
           status ==
             IF now < doc.validFrom THEN "not_yet_valid"
             ELSE IF now > doc.validUntil THEN "expired"
             ELSE IF doc.outerTimestamp # doc.validFrom THEN "tampered"
             ELSE IF ~doc.outerSigValid THEN "tampered"
             ELSE IF ~doc.framingValid THEN "tampered"
             ELSE IF doc.innerUuid # d THEN "tampered"
             ELSE IF ~doc.innerSigValid THEN "tampered"
             ELSE IF doc.innerHash # doc.dbHash THEN "tampered"
             ELSE IF doc.innerFileName # doc.dbFileName THEN "tampered"
             ELSE IF nextLevel = "high" THEN "cloned"
             ELSE "authentic"
         IN
           /\ tokens' = [tokens EXCEPT ![t].consumed = TRUE,
                                       ![t].consumeCount = @ + 1,
                                       ![t].consumedAt = now]
           /\ scans' = [scans EXCEPT ![d] = nextScan]
           /\ verdicts' = verdicts \cup {[
                docId |-> d,
                status |-> status,
                tampered |-> doc.tampered
              ]}
           /\ UNCHANGED <<now, keys, docs>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<keys, docs, tokens, scans, verdicts>>

Next ==
  \/ \E k \in KeyIds, p \in BOOLEAN : RotateKey(k, p)
  \/ \E k \in KeyIds : RevokeKey(k)
  \/ \E k \in KeyIds : DeleteRevokedKey(k)
  \/ \E k \in KeyIds : SetDefaultKey(k)
  \/ \E d \in DocIds, k \in KeyIds, vf \in 0..MaxTime, vu \in 1..MaxTime : IssueDoc(d, k, vf, vu)
  \/ \E t \in TokenIds, d \in DocIds : IssueToken(t, d)
  \/ \E d \in DocIds, m \in {"outer_sig","inner_sig","db_hash","inner_uuid","db_filename","valid_from","framing"} :
       AdversaryTamper(d, m)
  \/ \E d \in DocIds, t \in TokenIds, s \in Sources : VerifyWithToken(d, t, s)
  \/ Tick

Spec == Init /\ [][Next]_vars

(* ======================= FORMAL SAFETY INVARIANTS ======================= *)

OneActiveKeyPerOwner ==
  Cardinality({k \in KeyIds : keys[k].state = "active"}) <= 1

DefaultKeyIsActive ==
  \A k \in KeyIds : keys[k].isDefault => keys[k].state = "active"

AtMostOneDefaultKey ==
  Cardinality({k \in KeyIds : keys[k].isDefault}) <= 1

SingleUseToken ==
  \A t \in TokenIds :
    tokens[t] # NULL => tokens[t].consumeCount <= 1

NoConsumeAfterExpiry ==
  \A t \in TokenIds :
    (tokens[t] # NULL /\ tokens[t].consumed) => tokens[t].consumedAt < tokens[t].expiresAt

ScoreBounds ==
  \A d \in DocIds :
    scans[d].score >= 0 /\ scans[d].score <= 100

ScoreLevelBijection ==
  \A d \in DocIds :
    /\ (scans[d].score >= 70 <=> scans[d].level = "high")
    /\ ((scans[d].score >= 35 /\ scans[d].score < 70) <=> scans[d].level = "medium")
    /\ (scans[d].score < 35 <=> scans[d].level = "low")

UniqueSourcesBoundedByScans ==
  \A d \in DocIds :
    Cardinality(scans[d].uniqueSources) <= scans[d].scanCount

TamperedNeverAccepted ==
  \A v \in verdicts :
    v.tampered => v.status \notin {"authentic", "cloned"}

AllSafetyInvariants ==
  /\ OneActiveKeyPerOwner
  /\ DefaultKeyIsActive
  /\ AtMostOneDefaultKey
  /\ SingleUseToken
  /\ NoConsumeAfterExpiry
  /\ ScoreBounds
  /\ ScoreLevelBijection
  /\ UniqueSourcesBoundedByScans
  /\ TamperedNeverAccepted

=============================================================================
