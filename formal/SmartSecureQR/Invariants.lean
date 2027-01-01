import SmartSecureQR.Model

namespace SmartSecureQR

/-!
# Formal Safety Invariants

Unbounded universally-quantified safety invariants for the Smart Secure QR protocol,
migrated from `formal/SmartSecureQR.tla` and extended with multi-owner tenant isolation
and authenticated session security.
-/

/-- Invariant 1: Each owner has at most one active signing key at any time. -/
def OneActiveKeyPerOwner (s : State) : Prop :=
  ∀ o k1 k2,
    (s.keys k1).state = .active → (s.keys k1).owner = o →
    (s.keys k2).state = .active → (s.keys k2).owner = o →
    k1 = k2

/-- Invariant 2: Every default key MUST be in the active state. -/
def DefaultKeyIsActive (s : State) : Prop :=
  ∀ k, (s.keys k).isDefault = true → (s.keys k).state = .active

/-- Invariant 3: Each owner has at most one default key at any time. -/
def AtMostOneDefaultKeyPerOwner (s : State) : Prop :=
  ∀ o k1 k2,
    (s.keys k1).isDefault = true → (s.keys k1).owner = o →
    (s.keys k2).isDefault = true → (s.keys k2).owner = o →
    k1 = k2

/-- Invariant 4: Every verification token can be consumed at most once. -/
def SingleUseToken (s : State) : Prop :=
  ∀ t tok, s.tokens t = some tok → tok.consumeCount ≤ 1

/-- Invariant 5: No verification token is ever consumed at or after its expiration time. -/
def NoConsumeAfterExpiry (s : State) : Prop :=
  ∀ t tok, s.tokens t = some tok → tok.consumed = true →
    ∃ ct, tok.consumedAt = some ct ∧ ct < tok.expiresAt

/-- Invariant 6: Clone risk score always stays in `[0, 100]` (`Nat` guarantees `≥ 0`). -/
def ScoreBounds (s : State) : Prop :=
  ∀ d, (s.scans d).score ≤ 100

/-- Invariant 7: Risk level is a strict bijection with the rounded integer score thresholds. -/
def ScoreLevelBijection (s : State) : Prop :=
  ∀ d,
    ((s.scans d).score ≥ 70 ↔ (s.scans d).level = .high) ∧
    ((35 ≤ (s.scans d).score ∧ (s.scans d).score < 70) ↔ (s.scans d).level = .medium) ∧
    ((s.scans d).score < 35 ↔ (s.scans d).level = .low)

/-- Invariant 8: Unique source count never exceeds total scan count (with duplicate-free sources). -/
def UniqueSourcesBoundedByScans (s : State) : Prop :=
  ∀ d, (s.scans d).uniqueSources.Nodup ∧ (s.scans d).uniqueSources.length ≤ (s.scans d).scanCount

/-- Invariant 9: No tampered document is ever accepted as `authentic` or `cloned`. -/
def TamperedNeverAccepted (s : State) : Prop :=
  ∀ v ∈ s.verdicts, v.tampered = true → v.status ≠ .authentic ∧ v.status ≠ .cloned

/-- Invariant 10: Every issued document is bound strictly to a key owned by the same tenant. -/
def StrictTenantIsolation (s : State) : Prop :=
  ∀ d doc, s.docs d = some doc →
    (s.keys doc.keyId).state ≠ .none ∧ (s.keys doc.keyId).owner = doc.owner

/-- Invariant 11: Every accepted session access used a non-revoked, non-expired session. -/
def RevokedOrExpiredSessionRejected (s : State) : Prop :=
  ∀ u ∈ s.sessionUses,
    u.wasRevoked = false ∧
    u.usedAt < u.expiresAt ∧
    ∃ sess, s.sessions u.sessionId = some sess ∧ sess.owner = u.owner

/-- Inductive helper invariant linking `doc.tampered` to failure of at least one cryptographic check. -/
def DocTamperIntegrity (s : State) : Prop :=
  ∀ d doc, s.docs d = some doc →
    doc.tampered = true →
      doc.outerTimestamp ≠ doc.validFrom ∨
      doc.outerSigValid = false ∨
      doc.framingValid = false ∨
      doc.innerUuid ≠ d ∨
      doc.innerSigValid = false ∨
      doc.innerHash ≠ doc.dbHash ∨
      doc.innerFileName ≠ doc.dbFileName

/-- Inductive helper invariant capturing exact token consumption consistency. -/
def TokenConsistency (s : State) : Prop :=
  ∀ t tok, s.tokens t = some tok →
    (tok.consumed = false → tok.consumeCount = 0 ∧ tok.consumedAt = none) ∧
    (tok.consumed = true → tok.consumeCount = 1 ∧ ∃ ct, tok.consumedAt = some ct ∧ ct < tok.expiresAt)

/-- Bundled safety invariants proven over all reachable states. -/
structure AllSafetyInvariants (s : State) : Prop where
  oneActiveKeyPerOwner : OneActiveKeyPerOwner s
  defaultKeyIsActive : DefaultKeyIsActive s
  atMostOneDefaultKeyPerOwner : AtMostOneDefaultKeyPerOwner s
  singleUseToken : SingleUseToken s
  noConsumeAfterExpiry : NoConsumeAfterExpiry s
  scoreBounds : ScoreBounds s
  scoreLevelBijection : ScoreLevelBijection s
  uniqueSourcesBoundedByScans : UniqueSourcesBoundedByScans s
  tamperedNeverAccepted : TamperedNeverAccepted s
  strictTenantIsolation : StrictTenantIsolation s
  revokedOrExpiredSessionRejected : RevokedOrExpiredSessionRejected s

/-- Strengthened inductive invariant preserved by every protocol transition. -/
structure InductiveInvariant (s : State) : Prop where
  oneActiveKeyPerOwner : OneActiveKeyPerOwner s
  defaultKeyIsActive : DefaultKeyIsActive s
  tokenConsistency : TokenConsistency s
  scoreBounds : ScoreBounds s
  scoreLevelBijection : ScoreLevelBijection s
  uniqueSourcesBoundedByScans : UniqueSourcesBoundedByScans s
  docTamperIntegrity : DocTamperIntegrity s
  tamperedNeverAccepted : TamperedNeverAccepted s
  strictTenantIsolation : StrictTenantIsolation s
  revokedOrExpiredSessionRejected : RevokedOrExpiredSessionRejected s

end SmartSecureQR
