namespace SmartSecureQR

/-!
# Smart Secure QR Protocol State Machine

Formal Lean 4 model of the Smart Secure QR Code authentication protocol.
Covers:
  1. Multi-owner ECDSA P-256 key lifecycle (single active key per owner, default key rules)
  2. Dual-signature + time-lock document issuance and strict tenant isolation
  3. Atomic one-time verification token anti-replay semantics
  4. Context-aware sliding-window clone risk scoring & level bijection
  5. Verification verdict soundness under arbitrary compound DB/payload tampering
  6. Authenticated session revocation and expiry enforcement
-/

abbrev OwnerId := Nat
abbrev KeyId := Nat
abbrev DocId := Nat
abbrev TokenId := Nat
abbrev SessionId := Nat
abbrev SourceId := Nat
abbrev HashVal := Nat

inductive KeyState where
  | none
  | active
  | revoked
  | deleted
  deriving DecidableEq, Repr

inductive RiskLevel where
  | low
  | medium
  | high
  deriving DecidableEq, Repr

inductive VerdictStatus where
  | authentic
  | cloned
  | tampered
  | not_yet_valid
  | expired
  | replay_blocked
  | error
  deriving DecidableEq, Repr

/-- Adversarial tampering modes matching the DB/payload threat model. -/
inductive TamperMode where
  | outerSig
  | innerSig
  | dbHash (forgedHash : HashVal)
  | innerUuid (forgedUuid : DocId)
  | dbFileName (forgedName : String)
  | validFrom (forgedValidFrom : Nat)
  | framing
  deriving DecidableEq, Repr

structure KeyRecord where
  state : KeyState
  owner : OwnerId
  isDefault : Bool
  hasPriv : Bool
  deriving DecidableEq, Repr

structure DocRecord where
  owner : OwnerId
  keyId : KeyId
  validFrom : Nat
  validUntil : Nat
  outerTimestamp : Nat
  innerUuid : DocId
  innerHash : HashVal
  dbHash : HashVal
  innerFileName : String
  dbFileName : String
  outerSigValid : Bool
  innerSigValid : Bool
  framingValid : Bool
  tampered : Bool
  deriving DecidableEq, Repr

structure TokenRecord where
  docId : DocId
  expiresAt : Nat
  consumed : Bool
  consumeCount : Nat
  consumedAt : Option Nat
  deriving DecidableEq, Repr

structure ScanStats where
  scanCount : Nat
  uniqueSources : List SourceId
  score : Nat
  level : RiskLevel
  lastScanTime : Option Nat
  deriving DecidableEq, Repr

structure VerdictEvent where
  docId : DocId
  status : VerdictStatus
  tampered : Bool
  deriving DecidableEq, Repr

structure SessionRecord where
  owner : OwnerId
  expiresAt : Nat
  revoked : Bool
  deriving DecidableEq, Repr

structure SessionUseEvent where
  sessionId : SessionId
  owner : OwnerId
  usedAt : Nat
  expiresAt : Nat
  wasRevoked : Bool
  deriving DecidableEq, Repr

structure State where
  now : Nat
  keys : KeyId → KeyRecord
  docs : DocId → Option DocRecord
  tokens : TokenId → Option TokenRecord
  scans : DocId → ScanStats
  verdicts : List VerdictEvent
  sessions : SessionId → Option SessionRecord
  sessionUses : List SessionUseEvent

def updateFn {α β : Type} [DecidableEq α] (f : α → β) (a : α) (b : β) : α → β :=
  fun x => if x = a then b else f x

/-- Level classification MUST be a bijection with the integer score in 0..100. -/
def scoreToLevel (s : Nat) : RiskLevel :=
  if s ≥ 70 then .high
  else if s ≥ 35 then .medium
  else .low

def clampScore (s : Nat) : Nat :=
  min 100 s

/-- Discrete half-life approximation; general rational decay bounds are also proven in `Proofs.lean`. -/
def decayScore (prevScore delta : Nat) : Nat :=
  if delta = 0 then prevScore
  else if delta = 1 then (prevScore * 3) / 4
  else if delta = 2 then prevScore / 2
  else prevScore / 4

def eventScore (prevScanCount : Nat) (isNewSource : Bool) (delta : Nat) : Nat :=
  if prevScanCount = 0 then 0
  else
    (if isNewSource then 45 else 5)
    + (if delta = 0 then 25 else if delta = 1 then 15 else if delta = 2 then 5 else 0)
    + (if prevScanCount ≥ 5 ∧ delta ≤ 1 then 10 else 0)

def nextScanStats (prev : ScanStats) (src : SourceId) (now : Nat) : ScanStats :=
  let isNew := !(prev.uniqueSources.contains src)
  let delta := match prev.lastScanTime with
    | none => 0
    | some t => now - t
  let decayed := match prev.lastScanTime with
    | none => 0
    | some _ => decayScore prev.score delta
  let evScore := eventScore prev.scanCount isNew delta
  let nextScore := clampScore (decayed + evScore)
  let nextLevel := scoreToLevel nextScore
  { scanCount := prev.scanCount + 1
    uniqueSources := if isNew then src :: prev.uniqueSources else prev.uniqueSources
    score := nextScore
    level := nextLevel
    lastScanTime := some now }

/-- Verification decision tree mirroring `server/services/verification.ts`. -/
def computeVerdictStatus (doc : DocRecord) (d : DocId) (now : Nat) (nextLevel : RiskLevel) :
    VerdictStatus :=
  if now < doc.validFrom then .not_yet_valid
  else if now > doc.validUntil then .expired
  else if doc.outerTimestamp ≠ doc.validFrom then .tampered
  else if !doc.outerSigValid then .tampered
  else if !doc.framingValid then .tampered
  else if doc.innerUuid ≠ d then .tampered
  else if !doc.innerSigValid then .tampered
  else if doc.innerHash ≠ doc.dbHash then .tampered
  else if doc.innerFileName ≠ doc.dbFileName then .tampered
  else if nextLevel = .high then .cloned
  else .authentic

def rotateKeys (keys : KeyId → KeyRecord) (k : KeyId) (o : OwnerId) (withPriv : Bool) :
    KeyId → KeyRecord :=
  fun x =>
    if x = k then
      { state := .active, owner := o, isDefault := true, hasPriv := withPriv }
    else if (keys x).state = .active ∧ (keys x).owner = o then
      { keys x with state := .revoked, isDefault := false }
    else
      keys x

def setDefaultKeys (keys : KeyId → KeyRecord) (k : KeyId) (o : OwnerId) : KeyId → KeyRecord :=
  fun x =>
    if x = k then
      { keys x with isDefault := true }
    else if (keys x).state = .active ∧ (keys x).owner = o then
      { keys x with isDefault := false }
    else
      keys x

def applyTamper (doc : DocRecord) : TamperMode → DocRecord
  | .outerSig => { doc with outerSigValid := false, tampered := true }
  | .innerSig => { doc with innerSigValid := false, tampered := true }
  | .dbHash h => { doc with dbHash := h, tampered := true }
  | .innerUuid u => { doc with innerUuid := u, tampered := true }
  | .dbFileName f => { doc with dbFileName := f, tampered := true }
  | .validFrom vf => { doc with validFrom := vf, tampered := true }
  | .framing => { doc with framingValid := false, tampered := true }

/-- Precondition ensuring a tamper mode genuinely alters the targeted field. -/
def ValidTamper (d : DocId) (doc : DocRecord) : TamperMode → Prop
  | .outerSig => True
  | .innerSig => True
  | .dbHash h => h ≠ doc.innerHash
  | .innerUuid u => u ≠ d
  | .dbFileName f => f ≠ doc.innerFileName
  | .validFrom vf => vf ≠ doc.outerTimestamp
  | .framing => True

def TokenCanConsume (tok : TokenRecord) (d : DocId) (now : Nat) : Prop :=
  tok.docId = d ∧ tok.consumed = false ∧ now < tok.expiresAt

def State.init : State where
  now := 0
  keys := fun _ => { state := .none, owner := 0, isDefault := false, hasPriv := false }
  docs := fun _ => none
  tokens := fun _ => none
  scans := fun _ =>
    { scanCount := 0
      uniqueSources := []
      score := 0
      level := .low
      lastScanTime := none }
  verdicts := []
  sessions := fun _ => none
  sessionUses := []

/-- Small-step transition relation of the Smart Secure QR protocol. -/
inductive Step : State → State → Prop where
  | rotateKey {s : State} (k : KeyId) (o : OwnerId) (withPriv : Bool) :
      (s.keys k).state = .none →
      Step s { s with keys := rotateKeys s.keys k o withPriv }

  | revokeKey {s : State} (k : KeyId) (o : OwnerId) :
      (s.keys k).state = .active →
      (s.keys k).owner = o →
      Step s { s with
        keys := updateFn s.keys k { s.keys k with state := .revoked, isDefault := false } }

  | deleteRevokedKey {s : State} (k : KeyId) (o : OwnerId) :
      (s.keys k).state = .revoked →
      (s.keys k).owner = o →
      Step s { s with
        keys := updateFn s.keys k { s.keys k with state := .deleted, isDefault := false } }

  | setDefaultKey {s : State} (k : KeyId) (o : OwnerId) :
      (s.keys k).state = .active →
      (s.keys k).owner = o →
      Step s { s with keys := setDefaultKeys s.keys k o }

  | issueDoc {s : State} (d : DocId) (o : OwnerId) (k : KeyId)
      (vf vu : Nat) (h : HashVal) (fname : String) :
      s.docs d = none →
      (s.keys k).state = .active →
      (s.keys k).owner = o →
      (s.keys k).hasPriv = true →
      vf < vu →
      Step s { s with
        docs := updateFn s.docs d (some {
          owner := o
          keyId := k
          validFrom := vf
          validUntil := vu
          outerTimestamp := vf
          innerUuid := d
          innerHash := h
          dbHash := h
          innerFileName := fname
          dbFileName := fname
          outerSigValid := true
          innerSigValid := true
          framingValid := true
          tampered := false
        }) }

  | issueToken {s : State} (t : TokenId) (d : DocId) (ttl : Nat) (doc : DocRecord) :
      s.tokens t = none →
      s.docs d = some doc →
      ttl ≥ 1 →
      Step s { s with
        tokens := updateFn s.tokens t (some {
          docId := d
          expiresAt := s.now + ttl
          consumed := false
          consumeCount := 0
          consumedAt := none
        }) }

  | adversaryTamper {s : State} (d : DocId) (doc : DocRecord) (mode : TamperMode) :
      s.docs d = some doc →
      ValidTamper d doc mode →
      Step s { s with
        docs := updateFn s.docs d (some (applyTamper doc mode)) }

  | verifyReplayBlocked {s : State} (d : DocId) (t : TokenId) (doc : DocRecord) :
      s.docs d = some doc →
      (∀ tok, s.tokens t = some tok → ¬ TokenCanConsume tok d s.now) →
      Step s { s with
        verdicts := { docId := d, status := .replay_blocked, tampered := doc.tampered } :: s.verdicts }

  | verifyWithToken {s : State} (d : DocId) (t : TokenId) (src : SourceId)
      (doc : DocRecord) (tok : TokenRecord) :
      s.docs d = some doc →
      s.tokens t = some tok →
      TokenCanConsume tok d s.now →
      Step s { s with
        tokens := updateFn s.tokens t (some {
          tok with
            consumed := true
            consumeCount := tok.consumeCount + 1
            consumedAt := some s.now
        })
        scans := updateFn s.scans d (nextScanStats (s.scans d) src s.now)
        verdicts := {
          docId := d
          status := computeVerdictStatus doc d s.now (nextScanStats (s.scans d) src s.now).level
          tampered := doc.tampered
        } :: s.verdicts }

  | issueSession {s : State} (sid : SessionId) (o : OwnerId) (ttl : Nat) :
      s.sessions sid = none →
      ttl ≥ 1 →
      Step s { s with
        sessions := updateFn s.sessions sid (some {
          owner := o
          expiresAt := s.now + ttl
          revoked := false
        }) }

  | revokeSession {s : State} (sid : SessionId) (sess : SessionRecord) :
      s.sessions sid = some sess →
      sess.revoked = false →
      Step s { s with
        sessions := updateFn s.sessions sid (some { sess with revoked := true }) }

  | useSession {s : State} (sid : SessionId) (sess : SessionRecord) :
      s.sessions sid = some sess →
      sess.revoked = false →
      s.now < sess.expiresAt →
      Step s { s with
        sessionUses := {
          sessionId := sid
          owner := sess.owner
          usedAt := s.now
          expiresAt := sess.expiresAt
          wasRevoked := sess.revoked
        } :: s.sessionUses }

  | tick {s : State} (dt : Nat) :
      dt ≥ 1 →
      Step s { s with now := s.now + dt }

/-- Reflexive-transitive closure of `Step` from `State.init`. -/
inductive Reachable : State → Prop where
  | init : Reachable State.init
  | step {s s' : State} : Reachable s → Step s s' → Reachable s'

end SmartSecureQR
