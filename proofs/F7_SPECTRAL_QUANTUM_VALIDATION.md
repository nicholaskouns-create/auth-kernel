# F7 spectral and quantum simulation: first-principles validation

**Scope:** An additive 15-predicate Boolean model of the existing F7 conjunction, not a reinterpretation of its signed registries, lineage rules, declassification, or eight evaluator invariants.

Let H=(C²)^⊗15, with each binary predicate x_i=1 for pass and x_i=0 for fail. Define K=Σ_i |0⟩⟨0|_i. Then K|x⟩=r(x)|x⟩, r(x)=Σ_i(1−x_i). Its eigenvalues 0,1,…,15 have multiplicities binom(15,r), so K is positive semidefinite, ker K=span{|111111111111111⟩}, dim ker K=1.

Define **P=∏_{j=1}^{15}(I−K/j)**. For r=0 the polynomial is 1, and for all integer r=1,…,15 a factor vanishes. Hence P=P†=P² and KP=0 exactly. For Γ=I−εK, the minimax constant-step rate over nonzero eigenvalues is ε*=2/(1+15)=1/8; the exact operator norm is **||Γⁿ−P||₂=(7/8)ⁿ**.

In a 15-qubit state-vector quantum simulation, O=I−2P is a unitary sign-flip oracle, and Grover iterations G=(2|s⟩⟨s|−I)O amplify the single accepted state. The uniform-state direct projection probability is 1/32768. Projection P is nonunitary and requires postselection or dilation if implemented physically; the oracle O is unitary.

Reproduce: `python -m pip install numpy sympy && python validation/f7_spectral_quantum_validation.py`.

Evidence distinctions: exact symbolic identity and linear algebra of the abstract Boolean carrier; computed classical state-vector simulation of an ideal quantum circuit; NOT a physical quantum experiment or full auth-kernel ML-DSA conformance replay. The canonical F7 implementation remains `validation/f7_reference_model.py` and `proofs/FOOTNOTE7_SEPARATION_PROFILE.md`. Its 15-predicate gate presentation groups some tests; this exhaustive Boolean space includes assignments that may not be reachable in an authenticated ledger.
