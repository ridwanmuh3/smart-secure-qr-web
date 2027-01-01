namespace SmartSecureQR

/-!
# Inner Payload Binary Wire Framing

Formal model and injectivity/soundness proofs for the binary inner payload wire format
implemented in `server/services/issuer.ts` and `server/services/verification.ts`:

  `UUID (16 B) || Hash (32 B) || SigLen (2 B, big-endian) || InnerSig (sigLen B) || FileName (UTF-8)`
-/

structure InnerPayload where
  uuid : List UInt8
  docHash : List UInt8
  sig : List UInt8
  fileName : List UInt8
  deriving DecidableEq, Repr

def InnerPayload.WellFormed (p : InnerPayload) : Prop :=
  p.uuid.length = 16 ∧ p.docHash.length = 32 ∧ 1 ≤ p.sig.length ∧ p.sig.length ≤ 65535

def encodeUInt16BE (n : Nat) : List UInt8 :=
  [UInt8.ofNat (n / 256), UInt8.ofNat (n % 256)]

def decodeUInt16BE (hi lo : UInt8) : Nat :=
  hi.toNat * 256 + lo.toNat

def encodeInnerPayload (p : InnerPayload) : List UInt8 :=
  p.uuid ++ p.docHash ++ encodeUInt16BE p.sig.length ++ p.sig ++ p.fileName

def decodeInnerPayload (bytes : List UInt8) : Option InnerPayload :=
  if bytes.length < 50 then
    none
  else
    match bytes.drop 48 with
    | hi :: lo :: rest =>
      let sigLen := decodeUInt16BE hi lo
      if sigLen = 0 || sigLen > rest.length then
        none
      else
        some {
          uuid := bytes.take 16
          docHash := (bytes.drop 16).take 32
          sig := rest.take sigLen
          fileName := rest.drop sigLen
        }
    | _ => none

theorem decodeUInt16BE_encodeUInt16BE (n : Nat) (hn : n ≤ 65535) :
    decodeUInt16BE (UInt8.ofNat (n / 256)) (UInt8.ofNat (n % 256)) = n := by
  simp [decodeUInt16BE]
  omega

theorem decode_rejects_short (bytes : List UInt8) (h : bytes.length < 50) :
    decodeInnerPayload bytes = none := by
  unfold decodeInnerPayload
  simp [h]

theorem decode_rejects_zero_sigLen (bytes : List UInt8) (hi lo : UInt8) (rest : List UInt8)
    (hdrop : bytes.drop 48 = hi :: lo :: rest) (hzero : decodeUInt16BE hi lo = 0) :
    decodeInnerPayload bytes = none := by
  unfold decodeInnerPayload
  split
  · rfl
  · simp [hdrop, hzero]

theorem decode_rejects_overflow_sigLen (bytes : List UInt8) (hi lo : UInt8) (rest : List UInt8)
    (hdrop : bytes.drop 48 = hi :: lo :: rest) (hover : decodeUInt16BE hi lo > rest.length) :
    decodeInnerPayload bytes = none := by
  unfold decodeInnerPayload
  split
  · rfl
  · simp [hdrop, hover]

theorem decode_encode_roundtrip (p : InnerPayload) (hwf : p.WellFormed) :
    decodeInnerPayload (encodeInnerPayload p) = some p := by
  rcases hwf with ⟨huuid, hhash, hsigMin, hsigMax⟩
  unfold encodeInnerPayload decodeInnerPayload encodeUInt16BE
  have hnotshort :
      ¬ (p.uuid ++ p.docHash ++ [UInt8.ofNat (p.sig.length / 256), UInt8.ofNat (p.sig.length % 256)]
        ++ p.sig ++ p.fileName).length < 50 := by
    simp [huuid, hhash]
    omega
  simp only [hnotshort, ↓reduceIte]
  have hreassoc :
      p.uuid ++ p.docHash ++ [UInt8.ofNat (p.sig.length / 256), UInt8.ofNat (p.sig.length % 256)]
        ++ p.sig ++ p.fileName =
      p.uuid ++ (p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName))) := by
    simp [List.append_assoc]
  rw [hreassoc]
  have hdrop16 :
      (p.uuid ++ (p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName)))).drop 16 =
      p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName)) := by
    simp [huuid]
  have hdrop48 :
      (p.uuid ++ (p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName)))).drop 48 =
      UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName) := by
    have h48 : (48 : Nat) = 16 + 32 := rfl
    rw [h48, ← List.drop_drop, hdrop16]
    simp [hhash]
  rw [hdrop48]
  dsimp only
  rw [decodeUInt16BE_encodeUInt16BE p.sig.length hsigMax]
  have hcond : (decide (p.sig.length = 0) || decide (p.sig.length > (p.sig ++ p.fileName).length)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, List.length_append]
    omega
  rw [hcond]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have htake16 :
      (p.uuid ++ (p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName)))).take 16 =
      p.uuid := by
    simp [huuid]
  have htake32 :
      (p.docHash ++ (UInt8.ofNat (p.sig.length / 256) :: UInt8.ofNat (p.sig.length % 256) :: (p.sig ++ p.fileName))).take 32 =
      p.docHash := by
    simp [hhash]
  have htakeSig : (p.sig ++ p.fileName).take p.sig.length = p.sig := by
    simp
  have hdropSig : (p.sig ++ p.fileName).drop p.sig.length = p.fileName := by
    simp
  rw [htake16, hdrop16, htake32, htakeSig, hdropSig]

/-- Injectivity: no two distinct well-formed inner payloads can serialize to the same byte sequence. -/
theorem encode_injective {p1 p2 : InnerPayload}
    (h1 : p1.WellFormed) (h2 : p2.WellFormed)
    (heq : encodeInnerPayload p1 = encodeInnerPayload p2) :
    p1 = p2 := by
  have hdec := congrArg decodeInnerPayload heq
  rw [decode_encode_roundtrip p1 h1, decode_encode_roundtrip p2 h2] at hdec
  exact Option.some.inj hdec

end SmartSecureQR
