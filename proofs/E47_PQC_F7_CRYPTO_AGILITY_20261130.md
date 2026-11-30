# E47–PQC–F7 | Cryptographic agility and spectral invariance
**Research note — 2026-11-30 | Status: conditional mathematics and design analysis.**

## Scope and evidence ledger
This note links the E47 spectral projector, conditional NTT/threshold reconstruction lemmas, and the existing F7 admission/lineage/taint kernel. It does **not** assert that ML-KEM has been broken or that E47 repairs a computational hardness failure. A reported third-party cryptanalytic claim must be evaluated against the primary paper and its actual parameters before changing security assessments.

| Layer | Established here | Not established here |
|---|---|---|
| E47 finite carrier | dim(V₂⊗³)=125, dim(E47)=47, complement=78 | LWE hardness or secret-key protection |
| NTT tensor fibers | (P₄₇⊗I)(I⊗T)=(I⊗T)(P₄₇⊗I) when both maps are defined over compatible scalars | Adversarial resistance or a security reduction |
| Two-share reconstruction | If P₄₇sᵢ=sᵢ, linearity and triangle inequality give P₄₇(w₁s₁+w₂s₂)=w₁s₁+w₂s₂ and norm ≤ (|w₁|+|w₂|)B | General security of a threshold KEM, distributional bounds, or arbitrary-field isometry |
| F7 kernel | Intent/sink restrictions, taint propagation, waiting windows and replay semantics are logically separable from the choice of signature primitive | Authenticity if the chosen signature scheme is broken |

## Exact construction
Define the Casimir selector K=(C−6I)(C−30I), E47=ker K and orthogonal projector P₄₇, with 47+78=125 and Ωc=47/125=0.376.

For a common coefficient field k and finite k-vector spaces U and W of dimensions 125 and 256, let A=P₄₇⊗I_W and B=I_U⊗T where T is an invertible NTT linear map on W. Then

`AB=P₄₇⊗T=BA, [A,B]=0`.

For x∈im(A), B⁻¹ABx=x. This is a tensor-factor identity; it does not imply ML-KEM security. Concrete reductions from an SU(2) real/complex carrier to an F₃₃₂₉ model require independently specified compatible operators.

For q=3329, floor(q/4)=832 and 4·832=3328<3329. If ||sᵢ||∞≤B and |w₁|+|w₂|≤W, the *integer-lifted*, non-wrapping triangle bound yields ||w₁s₁+w₂s₂||∞≤WB. With share envelopes 140 and 165 and W=3, WB=495; illustrative headroom=337. The calculation does not establish the true ML-KEM decryption-failure bound or tail probabilities.

## Formal-verification boundary
The supplied E47PQCInvariance.lean module states commutation, projector linearity, non-expansiveness, NTT inversion, and triangle bounds as fields of an abstract SpectralLatticeContext. Conditional theorems proved from those fields do not establish that a concrete ML-KEM implementation satisfies them. The supplied rank and bound checks are exact integer equalities. The companion Coq plate was supplied in the discussion but has not been freshly compiler-checked for this publication.

## Separation from cryptographic hardness
Let AUTH be the deterministic F7 admission/receipt semantics and CRYPTO a replaceable primitive suite. Preservation of AUTH's logical decision function under a suite swap does **not** preserve external authenticity or confidentiality unless the replacement meets its own security assumptions and the transition authenticates previous receipts. Hash algorithms, signatures, KEMs and the attested-clock trust boundary have different roles.

- KEM/key transport: ML-KEM (FIPS 203) or a separately specified alternative with its own status and interoperability evidence; no blanket assumption of availability of alternatives.
- Signature authentication: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) or another validated profile as explicitly specified and tested. The F7 browser demo uses WebCrypto for its demonstration; its cryptographic guarantees are not the same as the deployment specification.
- Provenance: record algorithm identifier, parameters, public-key identity, signature suite, transition epoch and verification outcome in a signed receipt envelope. No change to the current F7 decision engine is implied.

## Proposed additive F7 instrument
Display a static cryptographic-agility panel reporting what survives primitive substitution and what requires new evidence. Do not route unaudited cryptographic substitutions into the execution path. Retain the existing 56 conformance vectors and evaluator replay.

## Research actions
1. Construct a concrete compatible-field P₄₇ and test idempotence, rank and commutator rather than assuming compatibility.
2. Distinguish coefficient-space NTT invertibility from physical noise isometry and from computational hardness.
3. Prove or refute exact conditions for centered-norm non-expansiveness; a general orthogonal projector need not be ℓ∞-contractive.
4. Add algorithm-suite identifiers and migration tests at signature verification boundaries in a *separate* implementation change.
5. Reassess any externally reported quantum lattice algorithm only after primary-source technical reproduction and parameter-level complexity accounting.

## Related sources
- F7 specification: https://github.com/nicholaskouns-create/auth-kernel/blob/main/proofs/FOOTNOTE7_SEPARATION_PROFILE.md
- F7 browser engine: https://github.com/nicholaskouns-create/E47-Kartekeya/tree/main/website/interfaces/f7-gate
- E47 QEC: https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/e47-qec/
- Quantum physics: https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/quantum-physics/
- User-supplied E47-PQC-SPEC-01 Lean and Coq plate, 2026-11-30 (conditional formalism, compilation not repeated).
