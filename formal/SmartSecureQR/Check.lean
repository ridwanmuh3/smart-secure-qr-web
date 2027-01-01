import SmartSecureQR

/-!
# Axiom Audit Entry Point

Prints the exact axioms depended upon by the master safety theorem and framing proofs.
Verified by `tests/formal/lean-verification.spec.ts` to guarantee zero `sorryAx` and zero custom axioms.
-/

#print axioms SmartSecureQR.all_safety_invariants_hold
#print axioms SmartSecureQR.decode_encode_roundtrip
#print axioms SmartSecureQR.encode_injective
#print axioms SmartSecureQR.rationalDecay_bounds
#print axioms SmartSecureQR.accepted_verdict_implies_all_checks
#print axioms SmartSecureQR.replay_cannot_consume
