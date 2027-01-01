import SmartSecureQR.Invariants

namespace SmartSecureQR

/-!
# Machine-Checked Inductive Proofs

Unbounded proofs (valid for all owners, keys, documents, tokens, sessions, sources,
and arbitrary time horizons) showing that every reachable state of `SmartSecureQR`
satisfies `AllSafetyInvariants`, plus algebraic scoring, replay-blocking, and verdict
characterization theorems.
-/

/-! ## Helper Lemmas: Scoring & Decay -/

theorem scoreToLevel_bijection (s : Nat) :
    (s ≥ 70 ↔ scoreToLevel s = .high) ∧
    (35 ≤ s ∧ s < 70 ↔ scoreToLevel s = .medium) ∧
    (s < 35 ↔ scoreToLevel s = .low) := by
  unfold scoreToLevel
  split
  · refine ⟨⟨fun _ => rfl, fun _ => by omega⟩, ⟨fun h => by omega, fun h => by cases h⟩,
      ⟨fun h => by omega, fun h => by cases h⟩⟩
  · split
    · refine ⟨⟨fun h => by omega, fun h => by cases h⟩,
        ⟨fun _ => rfl, fun _ => by omega⟩,
        ⟨fun h => by omega, fun h => by cases h⟩⟩
    · refine ⟨⟨fun h => by omega, fun h => by cases h⟩,
        ⟨fun h => by omega, fun h => by cases h⟩,
        ⟨fun _ => rfl, fun _ => by omega⟩⟩

theorem clampScore_le_100 (s : Nat) : clampScore s ≤ 100 := by
  unfold clampScore
  exact Nat.min_le_left 100 s

/-- Discrete half-life decay never increases the score and preserves the `[0, 100]` bound. -/
theorem decayScore_le_prev (prevScore delta : Nat) : decayScore prevScore delta ≤ prevScore := by
  unfold decayScore
  split
  · exact Nat.le_refl _
  · split
    · omega
    · split
      · omega
      · omega

/-- General rational decay soundness: for ANY factor `0 ≤ num ≤ den` (`den > 0`),
    decaying a score in `[0, 100]` yields a score `≤ prevScore ≤ 100`.
    Covers arbitrary approximations of continuous `0.5^(delta / 86400)`. -/
theorem rationalDecay_bounds (prevScore num den : Nat)
    (hprev : prevScore ≤ 100) (hnum : num ≤ den) (hden : 0 < den) :
    (prevScore * num) / den ≤ prevScore ∧ (prevScore * num) / den ≤ 100 := by
  have hmul : prevScore * num ≤ prevScore * den := Nat.mul_le_mul_left prevScore hnum
  have hdiv : (prevScore * num) / den ≤ prevScore := by
    calc
      (prevScore * num) / den ≤ (prevScore * den) / den := Nat.div_le_div_right hmul
      _ = prevScore := Nat.mul_div_cancel prevScore hden
  exact ⟨hdiv, Nat.le_trans hdiv hprev⟩

theorem nextScanStats_preserves_invariants (prev : ScanStats) (src : SourceId) (now : Nat)
    (hnodup : prev.uniqueSources.Nodup) (hlen : prev.uniqueSources.length ≤ prev.scanCount) :
    (nextScanStats prev src now).score ≤ 100 ∧
    (((nextScanStats prev src now).score ≥ 70 ↔ (nextScanStats prev src now).level = .high) ∧
     ((35 ≤ (nextScanStats prev src now).score ∧ (nextScanStats prev src now).score < 70) ↔
       (nextScanStats prev src now).level = .medium) ∧
     ((nextScanStats prev src now).score < 35 ↔ (nextScanStats prev src now).level = .low)) ∧
    (nextScanStats prev src now).uniqueSources.Nodup ∧
    (nextScanStats prev src now).uniqueSources.length ≤ (nextScanStats prev src now).scanCount := by
  unfold nextScanStats
  dsimp only
  refine ⟨clampScore_le_100 _, scoreToLevel_bijection _, ?_, ?_⟩
  · cases hcontains : prev.uniqueSources.contains src
    · simp only [Bool.not_false, ↓reduceIte]
      have hnotmem : src ∉ prev.uniqueSources := by
        intro hmem
        have : prev.uniqueSources.contains src = true := List.contains_iff_mem.mpr hmem
        rw [hcontains] at this
        contradiction
      exact List.nodup_cons.mpr ⟨hnotmem, hnodup⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      exact hnodup
  · cases hcontains : prev.uniqueSources.contains src
    · simp only [Bool.not_false, ↓reduceIte, List.length_cons]
      omega
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      omega

/-! ## Helper Lemmas: Tampering & Verdict Characterization -/

theorem tampered_verdict_never_accepted (doc : DocRecord) (d : DocId) (now : Nat)
    (nextLevel : RiskLevel)
    (hbroken :
      doc.outerTimestamp ≠ doc.validFrom ∨
      doc.outerSigValid = false ∨
      doc.framingValid = false ∨
      doc.innerUuid ≠ d ∨
      doc.innerSigValid = false ∨
      doc.innerHash ≠ doc.dbHash ∨
      doc.innerFileName ≠ doc.dbFileName) :
    computeVerdictStatus doc d now nextLevel ≠ .authentic ∧
    computeVerdictStatus doc d now nextLevel ≠ .cloned := by
  unfold computeVerdictStatus
  split
  · exact ⟨by decide, by decide⟩
  · split
    · exact ⟨by decide, by decide⟩
    · split
      · exact ⟨by decide, by decide⟩
      · split
        · exact ⟨by decide, by decide⟩
        · split
          · exact ⟨by decide, by decide⟩
          · split
            · exact ⟨by decide, by decide⟩
            · split
              · exact ⟨by decide, by decide⟩
              · split
                · exact ⟨by decide, by decide⟩
                · split
                  · exact ⟨by decide, by decide⟩
                  · exfalso
                    rcases hbroken with h | h | h | h | h | h | h <;> simp_all

/-- Complete soundness characterization: a verification status of `authentic` or `cloned`
    guarantees every temporal, framing, signature, UUID, hash, and filename check passed. -/
theorem accepted_verdict_implies_all_checks (doc : DocRecord) (d : DocId) (now : Nat)
    (nextLevel : RiskLevel)
    (hacc : computeVerdictStatus doc d now nextLevel = .authentic ∨
            computeVerdictStatus doc d now nextLevel = .cloned) :
    doc.validFrom ≤ now ∧
    now ≤ doc.validUntil ∧
    doc.outerTimestamp = doc.validFrom ∧
    doc.outerSigValid = true ∧
    doc.framingValid = true ∧
    doc.innerUuid = d ∧
    doc.innerSigValid = true ∧
    doc.innerHash = doc.dbHash ∧
    doc.innerFileName = doc.dbFileName := by
  unfold computeVerdictStatus at hacc
  split at hacc
  · rcases hacc with h | h <;> cases h
  · split at hacc
    · rcases hacc with h | h <;> cases h
    · split at hacc
      · rcases hacc with h | h <;> cases h
      · split at hacc
        · rcases hacc with h | h <;> cases h
        · split at hacc
          · rcases hacc with h | h <;> cases h
          · split at hacc
            · rcases hacc with h | h <;> cases h
            · split at hacc
              · rcases hacc with h | h <;> cases h
              · split at hacc
                · rcases hacc with h | h <;> cases h
                · split at hacc
                  · rcases hacc with h | h <;> cases h
                  · refine ⟨by omega, by omega, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp_all

theorem applyTamper_breaks_check (d : DocId) (doc : DocRecord) (mode : TamperMode)
    (hv : ValidTamper d doc mode) :
    let doc' := applyTamper doc mode
    doc'.outerTimestamp ≠ doc'.validFrom ∨
    doc'.outerSigValid = false ∨
    doc'.framingValid = false ∨
    doc'.innerUuid ≠ d ∨
    doc'.innerSigValid = false ∨
    doc'.innerHash ≠ doc'.dbHash ∨
    doc'.innerFileName ≠ doc'.dbFileName := by
  cases mode with
  | outerSig =>
    exact Or.inr (Or.inl rfl)
  | innerSig =>
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
  | dbHash h =>
    simp only [ValidTamper] at hv
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (Ne.symm hv))))))
  | innerUuid u =>
    simp only [ValidTamper] at hv
    exact Or.inr (Or.inr (Or.inr (Or.inl hv)))
  | dbFileName f =>
    simp only [ValidTamper] at hv
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Ne.symm hv))))))
  | validFrom vf =>
    simp only [ValidTamper] at hv
    exact Or.inl (Ne.symm hv)
  | framing =>
    exact Or.inr (Or.inr (Or.inl rfl))

/-! ## Base Case: `State.init` Satisfies `InductiveInvariant` -/

theorem init_inductiveInvariant : InductiveInvariant State.init := by
  refine
    { oneActiveKeyPerOwner := ?_
      defaultKeyIsActive := ?_
      tokenConsistency := ?_
      scoreBounds := ?_
      scoreLevelBijection := ?_
      uniqueSourcesBoundedByScans := ?_
      docTamperIntegrity := ?_
      tamperedNeverAccepted := ?_
      strictTenantIsolation := ?_
      revokedOrExpiredSessionRejected := ?_ }
  · intro o k1 k2 h1 _ _ _
    simp [State.init] at h1
  · intro k h
    simp [State.init] at h
  · intro t tok h
    simp [State.init] at h
  · intro d
    simp [State.init]
  · intro d
    simp [State.init]
  · intro d
    simp [State.init]
  · intro d doc h
    simp [State.init] at h
  · intro v hv
    simp [State.init] at hv
  · intro d doc h
    simp [State.init] at h
  · intro u hu
    simp [State.init] at hu

/-! ## Inductive Step: Every `Step` Preserves `InductiveInvariant` -/

theorem step_preserves_inductiveInvariant {s s' : State}
    (hinv : InductiveInvariant s) (hstep : Step s s') : InductiveInvariant s' := by
  cases hstep with
  | rotateKey k o withPriv hnone =>
    refine
      { oneActiveKeyPerOwner := ?_
        defaultKeyIsActive := ?_
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro o' k1 k2 ha1 ho1 ha2 ho2
      unfold rotateKeys at ha1 ho1 ha2 ho2
      by_cases h1 : k1 = k <;> by_cases h2 : k2 = k
      · rw [h1, h2]
      · simp only [h1, ↓reduceIte] at ha1 ho1
        simp only [h2, ↓reduceIte] at ha2 ho2
        split at ha2
        · cases ha2
        · rename_i hnot
          simp only [hnot, ↓reduceIte] at ho2
          exfalso
          exact hnot ⟨ha2, by rw [ho2, ← ho1]⟩
      · simp only [h2, ↓reduceIte] at ha2 ho2
        simp only [h1, ↓reduceIte] at ha1 ho1
        split at ha1
        · cases ha1
        · rename_i hnot
          simp only [hnot, ↓reduceIte] at ho1
          exfalso
          exact hnot ⟨ha1, by rw [ho1, ← ho2]⟩
      · simp only [h1, ↓reduceIte] at ha1 ho1
        simp only [h2, ↓reduceIte] at ha2 ho2
        split at ha1
        · cases ha1
        · rename_i hnot1
          simp only [hnot1, ↓reduceIte] at ho1
          split at ha2
          · cases ha2
          · rename_i hnot2
            simp only [hnot2, ↓reduceIte] at ho2
            exact hinv.oneActiveKeyPerOwner o' k1 k2 ha1 ho1 ha2 ho2
    · intro x hdef
      unfold rotateKeys at hdef ⊢
      by_cases hx : x = k
      · simp [hx]
      · simp only [hx, ↓reduceIte] at hdef ⊢
        split at hdef
        · cases hdef
        · rename_i hnot
          simp only [hnot, ↓reduceIte]
          exact hinv.defaultKeyIsActive x hdef
    · intro d doc hdoc
      have ⟨hne, hown⟩ := hinv.strictTenantIsolation d doc hdoc
      unfold rotateKeys
      have hkidNe : doc.keyId ≠ k := by
        intro heq
        rw [heq] at hne
        exact hne hnone
      simp only [hkidNe, ↓reduceIte]
      split
      · exact ⟨by simp, hown⟩
      · exact ⟨hne, hown⟩

  | revokeKey k o hact hown =>
    refine
      { oneActiveKeyPerOwner := ?_
        defaultKeyIsActive := ?_
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro o' k1 k2 ha1 ho1 ha2 ho2
      unfold updateFn at ha1 ho1 ha2 ho2
      by_cases h1 : k1 = k
      · simp [h1] at ha1
      · by_cases h2 : k2 = k
        · simp [h2] at ha2
        · simp only [h1, ↓reduceIte] at ha1 ho1
          simp only [h2, ↓reduceIte] at ha2 ho2
          exact hinv.oneActiveKeyPerOwner o' k1 k2 ha1 ho1 ha2 ho2
    · intro x hdef
      unfold updateFn at hdef ⊢
      by_cases hx : x = k
      · simp [hx] at hdef
      · simp only [hx, ↓reduceIte] at hdef ⊢
        exact hinv.defaultKeyIsActive x hdef
    · intro d doc hdoc
      have ⟨hne, hdocOwn⟩ := hinv.strictTenantIsolation d doc hdoc
      unfold updateFn
      by_cases hkid : doc.keyId = k
      · simp only [hkid, ↓reduceIte]
        exact ⟨by decide, by rw [← hkid]; exact hdocOwn⟩
      · simp only [hkid, ↓reduceIte]
        exact ⟨hne, hdocOwn⟩

  | deleteRevokedKey k o hrev hown =>
    refine
      { oneActiveKeyPerOwner := ?_
        defaultKeyIsActive := ?_
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro o' k1 k2 ha1 ho1 ha2 ho2
      unfold updateFn at ha1 ho1 ha2 ho2
      by_cases h1 : k1 = k
      · simp [h1] at ha1
      · by_cases h2 : k2 = k
        · simp [h2] at ha2
        · simp only [h1, ↓reduceIte] at ha1 ho1
          simp only [h2, ↓reduceIte] at ha2 ho2
          exact hinv.oneActiveKeyPerOwner o' k1 k2 ha1 ho1 ha2 ho2
    · intro x hdef
      unfold updateFn at hdef ⊢
      by_cases hx : x = k
      · simp [hx] at hdef
      · simp only [hx, ↓reduceIte] at hdef ⊢
        exact hinv.defaultKeyIsActive x hdef
    · intro d doc hdoc
      have ⟨hne, hdocOwn⟩ := hinv.strictTenantIsolation d doc hdoc
      unfold updateFn
      by_cases hkid : doc.keyId = k
      · simp only [hkid, ↓reduceIte]
        exact ⟨by decide, by rw [← hkid]; exact hdocOwn⟩
      · simp only [hkid, ↓reduceIte]
        exact ⟨hne, hdocOwn⟩

  | setDefaultKey k o hact hown =>
    refine
      { oneActiveKeyPerOwner := ?_
        defaultKeyIsActive := ?_
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro o' k1 k2 ha1 ho1 ha2 ho2
      have hpres : ∀ x, (setDefaultKeys s.keys k o x).state = (s.keys x).state ∧
          (setDefaultKeys s.keys k o x).owner = (s.keys x).owner := by
        intro x
        unfold setDefaultKeys
        by_cases hx : x = k
        · simp [hx]
        · simp only [hx, ↓reduceIte]
          split <;> exact ⟨rfl, rfl⟩
      exact hinv.oneActiveKeyPerOwner o' k1 k2
        ((hpres k1).1 ▸ ha1) ((hpres k1).2 ▸ ho1)
        ((hpres k2).1 ▸ ha2) ((hpres k2).2 ▸ ho2)
    · intro x hdef
      unfold setDefaultKeys at hdef ⊢
      by_cases hx : x = k
      · subst hx
        simp [hact]
      · simp only [hx, ↓reduceIte] at hdef ⊢
        split at hdef
        · cases hdef
        · rename_i hnot
          simp only [hnot, ↓reduceIte]
          exact hinv.defaultKeyIsActive x hdef
    · intro d doc hdoc
      have ⟨hne, hdocOwn⟩ := hinv.strictTenantIsolation d doc hdoc
      unfold setDefaultKeys
      by_cases hkid : doc.keyId = k
      · simp only [hkid, ↓reduceIte]
        exact ⟨by rw [← hkid]; exact hne, by rw [← hkid]; exact hdocOwn⟩
      · simp only [hkid, ↓reduceIte]
        split
        · exact ⟨hne, hdocOwn⟩
        · exact ⟨hne, hdocOwn⟩

  | issueDoc d o k vf vu h fname hnone hact hown hpriv hlt =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := ?_
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro d' doc hdoc htamp
      unfold updateFn at hdoc
      by_cases hd : d' = d
      · simp only [hd, ↓reduceIte, Option.some.injEq] at hdoc
        subst hdoc
        simp at htamp
      · simp only [hd, ↓reduceIte] at hdoc
        exact hinv.docTamperIntegrity d' doc hdoc htamp
    · intro d' doc hdoc
      unfold updateFn at hdoc
      by_cases hd : d' = d
      · simp only [hd, ↓reduceIte, Option.some.injEq] at hdoc
        subst hdoc
        exact ⟨by rw [hact]; decide, hown⟩
      · simp only [hd, ↓reduceIte] at hdoc
        exact hinv.strictTenantIsolation d' doc hdoc

  | issueToken t d ttl doc hnone hdoc httl =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := ?_
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro t' tok htok
      unfold updateFn at htok
      by_cases ht : t' = t
      · simp only [ht, ↓reduceIte, Option.some.injEq] at htok
        subst htok
        exact ⟨fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
      · simp only [ht, ↓reduceIte] at htok
        exact hinv.tokenConsistency t' tok htok

  | adversaryTamper d doc mode hdoc hvalid =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := ?_
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := ?_
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro d' doc' hdoc' htamp
      unfold updateFn at hdoc'
      by_cases hd : d' = d
      · subst hd
        simp only [↓reduceIte, Option.some.injEq] at hdoc'
        subst hdoc'
        exact applyTamper_breaks_check d' doc mode hvalid
      · simp only [hd, ↓reduceIte] at hdoc'
        exact hinv.docTamperIntegrity d' doc' hdoc' htamp
    · intro d' doc' hdoc'
      unfold updateFn at hdoc'
      by_cases hd : d' = d
      · subst hd
        simp only [↓reduceIte, Option.some.injEq] at hdoc'
        subst hdoc'
        have ⟨hne, hown⟩ := hinv.strictTenantIsolation d' doc hdoc
        cases mode <;> exact ⟨hne, hown⟩
      · simp only [hd, ↓reduceIte] at hdoc'
        exact hinv.strictTenantIsolation d' doc' hdoc'

  | verifyReplayBlocked d t doc hdoc hblocked =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := ?_
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro v hv htamp
      simp only [List.mem_cons] at hv
      rcases hv with rfl | hv'
      · exact ⟨by simp, by simp⟩
      · exact hinv.tamperedNeverAccepted v hv' htamp

  | verifyWithToken d t src doc tok hdoc htok hcan =>
    rcases hcan with ⟨hdocId, hunconsumed, hnotExp⟩
    have ⟨hcc0, _⟩ := (hinv.tokenConsistency t tok htok).1 hunconsumed
    have ⟨hnodup, hlen⟩ := hinv.uniqueSourcesBoundedByScans d
    have hscan := nextScanStats_preserves_invariants (s.scans d) src s.now hnodup hlen
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := ?_
        scoreBounds := ?_
        scoreLevelBijection := ?_
        uniqueSourcesBoundedByScans := ?_
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := ?_
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }
    · intro t' tok' htok'
      unfold updateFn at htok'
      by_cases ht : t' = t
      · simp only [ht, ↓reduceIte, Option.some.injEq] at htok'
        subst htok'
        refine ⟨(fun h => by cases h), (fun _ => ?_)⟩
        exact ⟨by simp [hcc0], ⟨s.now, rfl, hnotExp⟩⟩
      · simp only [ht, ↓reduceIte] at htok'
        exact hinv.tokenConsistency t' tok' htok'
    · intro d'
      unfold updateFn
      by_cases hd : d' = d
      · simp only [hd, ↓reduceIte]
        exact hscan.1
      · simp only [hd, ↓reduceIte]
        exact hinv.scoreBounds d'
    · intro d'
      unfold updateFn
      by_cases hd : d' = d
      · simp only [hd, ↓reduceIte]
        exact hscan.2.1
      · simp only [hd, ↓reduceIte]
        exact hinv.scoreLevelBijection d'
    · intro d'
      unfold updateFn
      by_cases hd : d' = d
      · simp only [hd, ↓reduceIte]
        exact ⟨hscan.2.2.1, hscan.2.2.2⟩
      · simp only [hd, ↓reduceIte]
        exact hinv.uniqueSourcesBoundedByScans d'
    · intro v hv htamp
      simp only [List.mem_cons] at hv
      rcases hv with rfl | hv'
      · have hbroken := hinv.docTamperIntegrity d doc hdoc htamp
        exact tampered_verdict_never_accepted doc d s.now
          (nextScanStats (s.scans d) src s.now).level hbroken
      · exact hinv.tamperedNeverAccepted v hv' htamp

  | issueSession sid o ttl hnone httl =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := ?_ }
    · intro u hu
      have ⟨hrev, hexp, sess, hsess, hown⟩ := hinv.revokedOrExpiredSessionRejected u hu
      refine ⟨hrev, hexp, ?_⟩
      unfold updateFn
      have hne : u.sessionId ≠ sid := by
        intro heq
        rw [heq, hnone] at hsess
        cases hsess
      simp only [hne, ↓reduceIte]
      exact ⟨sess, hsess, hown⟩

  | revokeSession sid sess hsess hnotrev =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := ?_ }
    · intro u hu
      have ⟨hrev, hexp, sess', hsess', hown⟩ := hinv.revokedOrExpiredSessionRejected u hu
      refine ⟨hrev, hexp, ?_⟩
      unfold updateFn
      by_cases heq : u.sessionId = sid
      · subst heq
        rw [hsess] at hsess'
        cases hsess'
        simp only [↓reduceIte]
        exact ⟨{ sess with revoked := true }, rfl, hown⟩
      · simp only [heq, ↓reduceIte]
        exact ⟨sess', hsess', hown⟩

  | useSession sid sess hsess hnotrev hnotexp =>
    refine
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := ?_ }
    · intro u hu
      simp only [List.mem_cons] at hu
      rcases hu with rfl | hu'
      · exact ⟨hnotrev, hnotexp, ⟨sess, hsess, rfl⟩⟩
      · exact hinv.revokedOrExpiredSessionRejected u hu'

  | tick dt hdt =>
    exact
      { oneActiveKeyPerOwner := hinv.oneActiveKeyPerOwner
        defaultKeyIsActive := hinv.defaultKeyIsActive
        tokenConsistency := hinv.tokenConsistency
        scoreBounds := hinv.scoreBounds
        scoreLevelBijection := hinv.scoreLevelBijection
        uniqueSourcesBoundedByScans := hinv.uniqueSourcesBoundedByScans
        docTamperIntegrity := hinv.docTamperIntegrity
        tamperedNeverAccepted := hinv.tamperedNeverAccepted
        strictTenantIsolation := hinv.strictTenantIsolation
        revokedOrExpiredSessionRejected := hinv.revokedOrExpiredSessionRejected }

/-! ## Main Reachability & Safety Theorems -/

theorem reachable_inductiveInvariant {s : State} (hr : Reachable s) : InductiveInvariant s := by
  induction hr with
  | init => exact init_inductiveInvariant
  | step _ hstep ih => exact step_preserves_inductiveInvariant ih hstep

theorem inductiveInvariant_implies_allSafety {s : State} (h : InductiveInvariant s) :
    AllSafetyInvariants s where
  oneActiveKeyPerOwner := h.oneActiveKeyPerOwner
  defaultKeyIsActive := h.defaultKeyIsActive
  atMostOneDefaultKeyPerOwner := by
    intro o k1 k2 hd1 ho1 hd2 ho2
    exact h.oneActiveKeyPerOwner o k1 k2
      (h.defaultKeyIsActive k1 hd1) ho1
      (h.defaultKeyIsActive k2 hd2) ho2
  singleUseToken := by
    intro t tok htok
    cases hc : tok.consumed
    · have ⟨h0, _⟩ := (h.tokenConsistency t tok htok).1 hc
      omega
    · have ⟨h1, _⟩ := (h.tokenConsistency t tok htok).2 hc
      omega
  noConsumeAfterExpiry := by
    intro t tok htok hc
    exact ((h.tokenConsistency t tok htok).2 hc).2
  scoreBounds := h.scoreBounds
  scoreLevelBijection := h.scoreLevelBijection
  uniqueSourcesBoundedByScans := h.uniqueSourcesBoundedByScans
  tamperedNeverAccepted := h.tamperedNeverAccepted
  strictTenantIsolation := h.strictTenantIsolation
  revokedOrExpiredSessionRejected := h.revokedOrExpiredSessionRejected

/-- Master safety theorem: every reachable state satisfies all 11 protocol safety invariants. -/
theorem all_safety_invariants_hold {s : State} (hr : Reachable s) : AllSafetyInvariants s :=
  inductiveInvariant_implies_allSafety (reachable_inductiveInvariant hr)

/-! ## Individual Exported Security Theorems -/

theorem one_active_key_per_owner {s : State} (hr : Reachable s) : OneActiveKeyPerOwner s :=
  (all_safety_invariants_hold hr).oneActiveKeyPerOwner

theorem default_key_is_active {s : State} (hr : Reachable s) : DefaultKeyIsActive s :=
  (all_safety_invariants_hold hr).defaultKeyIsActive

theorem at_most_one_default_key_per_owner {s : State} (hr : Reachable s) :
    AtMostOneDefaultKeyPerOwner s :=
  (all_safety_invariants_hold hr).atMostOneDefaultKeyPerOwner

theorem single_use_token {s : State} (hr : Reachable s) : SingleUseToken s :=
  (all_safety_invariants_hold hr).singleUseToken

theorem no_consume_after_expiry {s : State} (hr : Reachable s) : NoConsumeAfterExpiry s :=
  (all_safety_invariants_hold hr).noConsumeAfterExpiry

theorem score_bounds {s : State} (hr : Reachable s) : ScoreBounds s :=
  (all_safety_invariants_hold hr).scoreBounds

theorem score_level_bijection {s : State} (hr : Reachable s) : ScoreLevelBijection s :=
  (all_safety_invariants_hold hr).scoreLevelBijection

theorem unique_sources_bounded_by_scans {s : State} (hr : Reachable s) :
    UniqueSourcesBoundedByScans s :=
  (all_safety_invariants_hold hr).uniqueSourcesBoundedByScans

theorem tampered_never_accepted {s : State} (hr : Reachable s) : TamperedNeverAccepted s :=
  (all_safety_invariants_hold hr).tamperedNeverAccepted

theorem strict_tenant_isolation {s : State} (hr : Reachable s) : StrictTenantIsolation s :=
  (all_safety_invariants_hold hr).strictTenantIsolation

theorem revoked_or_expired_session_rejected {s : State} (hr : Reachable s) :
    RevokedOrExpiredSessionRejected s :=
  (all_safety_invariants_hold hr).revokedOrExpiredSessionRejected

/-- Replay resistance: once a token is consumed, expired, or bound to another document,
    `TokenCanConsume` is impossible. -/
theorem replay_cannot_consume (tok : TokenRecord) (d : DocId) (now : Nat)
    (h : tok.docId ≠ d ∨ tok.consumed = true ∨ tok.expiresAt ≤ now) :
    ¬ TokenCanConsume tok d now := by
  intro ⟨hdoc, hcons, hexp⟩
  rcases h with h1 | h2 | h3
  · exact h1 hdoc
  · rw [h2] at hcons
    cases hcons
  · omega

end SmartSecureQR
