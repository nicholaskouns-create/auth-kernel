> ⚛️ **[E₄₇ Φ₄ LIVE QUANTUM CIRCUIT](https://nicholaskouns-create.github.io/qsvt-phi4/)** · [250D QSP / 500D LCU full interactive diagram](https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/qsvt-phi4-circuit/) · [First-principles formalism and 14-check NumPy certificate](https://github.com/nicholaskouns-create/E47-Kartekeya/tree/main/research/e47/qsp_phi4). Cross-repository research link; not an independent validation in this repository.

# Authorization kernel — White Hats

> **The paper:** N. S. Kouns, [Moment selection in tensor powers of SU(2) representations: Fibonacci–Lucas carriers and a Pell ladder](https://doi.org/10.5281/zenodo.25579297), preprint, 2026. DOI 10.5281/zenodo.25579297.

> **Current license:** [All Rights Reserved](LICENSE) for owned original material. No new reuse permission, except for the proof files. Earlier licenses and third-party/public-domain rights remain unaffected.
>
> **Proof files are open:** the Lean and Coq proofs here are licensed under [Apache 2.0](LICENSE-PROOFS). Use them, share them and build on them.


> **Current licensing:** [All Rights Reserved](LICENSE) for original material owned by Nicholas Shane Kouns. No new reuse permission is granted, except for the proof files. Previously granted licenses and third-party/public-domain rights remain unaffected.


> **Main entry portal:** [The Mathematical City](https://nicholaskouns-create.github.io/website/) — explore the districts, interactive labs, and research index.
>
> **[Explore PiP Manta](https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/pip-manta/embed.html)**

Invoke requires Candidate, the syntactic gate, a live nonce, an active subject, and a requester who is that subject's bound principal.

A valid signature observes. It does not derive Invoke.

One ledger holds authority. ALLOW checks, re-verifies HMAC-SHA256, and spends the nonce in one locked step, so a spent nonce, a revocation, or an amnesty binds every later decision. Refusal does not write.

The issue record stores the canonical JSON body, including arguments.

```
python auth_kernel.py
python validation/authorization_invariant_20261008.py
```

Rules: `RULES.txt`. Implementation: `auth_kernel.py`. Reference model and invariant tests: `validation/`.

## Transaction intent defense

[Transaction intent preservation](proofs/TRANSACTION_INTENT_DEFENSE.md) applies
this kernel to agent-initiated payments, states the invariant and integration
obligations, and distinguishes authorization from external settlement.

Run the transaction regression checks against the implementation:

```sh
python -m unittest discover -s validation -p 'test_transaction_intent.py' -v
```

## White Hats durable defenses

[White Hats](WHITE_HATS.md) provides optional durable grants, narrowing delegation,
shared sequence budgets, and an immutable dispatch outbox in `white_hats.py`.

## Anticipatory instruments

[Run the anticipatory toolkit](ANTICIPATORY.md): durable content provenance,
approved tool-definition pins, and bounded workflow forecasting with concrete
unsafe-path traces. Includes a [five-project security survey](research/ANTICIPATORY_DEFENSE_SURVEY.md)
and an offline example; no network access or model endpoint is required.

```sh
python anticipatory.py examples/anticipatory-plan.json
```

[The E₄₇ spectral kernel · formalism and verification](e47-spectral-kernel/README.md)


## SOX / SEC capability-separation application (2026-11-14)

The [E47 deterministic governance mapping](docs/E47_DETERMINISTIC_AI_GOVERNANCE_COMPLETE.md) provides ITGC-AI-01 authorization separation, ITGC-AI-02 P-commuting processing, ITGC-AI-03 fail-closed output gating and ITGC-AI-04 proof attestation. External evaluation status is author-stipulated; legal control effectiveness is deployment-specific.


<!-- FUN-WITH-EINSTEIN-2026 -->
### 🪐 Fun With Einstein · Interactive spectral & quantum lab

[Launch Fun With Einstein](https://nicholaskouns-create.github.io/fun-with-einstein/) · [Source & Python/Lean/Coq proof modules](https://github.com/nicholaskouns-create/E47-Kartekeya/tree/main/docs/fun-with-einstein) · [CI compiler status](https://github.com/nicholaskouns-create/E47-Kartekeya/actions/workflows/fun-with-einstein.yml).

Fivefold C₅ eigenvalue ratio = φ⁻²; 125D Casimir E₄₇ projector; 250D quantum-ancilla probability α=47/(125φ²); stationary Einstein-equation recovery. Spectral simulation and gravitational statements have different evidence classes.
<!-- /FUN-WITH-EINSTEIN-2026 -->


---

### Interactive E₄₇ spectral geometry (computed)

[**Open the standalone E₄₇ 3D visualizer**](./e47-geometry/index.html) · [**Open on GitHub Pages**](https://nicholaskouns-create.github.io/auth-kernel/e47-geometry/)

An additive, mobile-friendly research instrument showing the 125-site product-spin lattice, the exact 47-dimensional projector-density field (125 rational samples with denominator 315), five orthogonal axial slices, the seven SU(2) spectral sectors, optimal contraction Γ* = I − K²/99144 and the five-stage exact polynomial projector. The volumetric embedding is a coordinate visualization, not a claim that E₄₇ is a physical three-dimensional solid. No existing instruments are replaced.


<!-- ΩBA-PROOF-LINK-20261124 -->
### ΩBA · First-Principles Triadic Contraction and E₄₇ Continuity

[**Open the light-mode interactive ΩBA proof plate**](https://nicholaskouns-create.github.io/omega-ba/) · [Local Unicode derivation](omega-ba/README.md) · [Executable NumPy validation](omega-ba/omega_ba_validation.py) · [Local interactive page](omega-ba/index.html).

A mathematical three-stage alignment → binding → commitment map (𝒪=A∘B∘Ω), Banach strict-contraction proof with explicit assumptions, and a distinct E₄₇ spectral complement contraction (125→47, rate 15/17). Python tests and evidence boundaries are supplied; acoustic, biological and retrocausal effects are not asserted.
<!-- /ΩBA-PROOF-LINK-20261124 -->

<!-- E47-RELATED-REPOS:BEGIN -->
## Related E47 repositories

**Hub:** [E47-Kartekeya](https://github.com/nicholaskouns-create/E47-Kartekeya) holds the canonical E47 kernel, certificates and tests; start there for authority on definitions. Its [Repository constellation](https://github.com/nicholaskouns-create/E47-Kartekeya#repository-constellation) table is the master index of this family.

- [E47-Kartekeya](https://github.com/nicholaskouns-create/E47-Kartekeya) — Hub: finite E47 kernel, certificates, tests, City runtime, Q5 packing ledger
- [Identity](https://github.com/nicholaskouns-create/Identity) — Research laboratory: Lean 4 / Coq proof certificates, LERI, Mnemosyne
- [nicholaskouns-create.github.io](https://github.com/nicholaskouns-create/nicholaskouns-create.github.io) — Root GitHub Pages site, README router and cross-repository vestibule
- [tower](https://github.com/nicholaskouns-create/tower) — Fibonacci–Lucas tower research environment (in-browser runner and receipts)
- [Time](https://github.com/nicholaskouns-create/Time) — E47 Quantum Clock: phase readout, protected clock memory, networked dynamics
- [Radar](https://github.com/nicholaskouns-create/Radar) — Grid × Radar multimodal live observatory and optical–radar atlas
- [E47-Electroweak-Identities](https://github.com/nicholaskouns-create/E47-Electroweak-Identities) — Frozen E47 electroweak identities and mass-ladder recovery
- [E47-Foundry-Lifetime-Intersection](https://github.com/nicholaskouns-create/E47-Foundry-Lifetime-Intersection) — Foundry Data Lifetime algebra run through the locked E47 kernel
- [bi-a7-semimetal-proofs](https://github.com/nicholaskouns-create/bi-a7-semimetal-proofs) — Bismuth A7 cell certificates and semimetal edge proof (Python-validated)
- [Genesis](https://github.com/nicholaskouns-create/Genesis) — Open EEG intent-decoder benchmark
- [Kiliani](https://github.com/nicholaskouns-create/Kiliani) — Critical dossier of the Passiones of St Kilian and the Killion–Kouns family archive

Root site: [nicholaskouns-create.github.io](https://nicholaskouns-create.github.io/).

Catalogues: [Public App Index](https://gem-sunny-beacon-mountain.grok.me/) · [Instruments](https://nicholaskouns-create.github.io/instruments/) · [E47 Identity bulletin](https://nicholaskouns-create.github.io/e47-identity/).
<!-- E47-RELATED-REPOS:END -->


<!-- E47-QEC-LINK-20261129 -->
### E₄₇ quantum error correction · linked research

[Canonical QEC proof and Python validator](https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/e47-qec/) · [Repository evidence](https://github.com/nicholaskouns-create/E47-Kartekeya/tree/main/research/e47-qec) · [Identity mirror](https://nicholaskouns-create.github.io/Identity/research/e47-qec/). Exact 47-dimensional spectral sector, an explicitly correctable isometric error family, and deterministic CPTP recovery for that specified channel. Numerical simulation, not hardware evidence; this reference is additive and independent.
<!-- /E47-QEC-LINK-20261129 -->


<!-- F7-PROFILE-20261130 -->
### Footnote 7 separation profile · replay-resistant grants

[**Specification**](proofs/FOOTNOTE7_SEPARATION_PROFILE.md) · [Rules](RULES_F7.txt) · [Reference model](validation/f7_reference_model.py) · [Tests](validation/test_f7_profile.py) · [Conformance results](validation/f7_conformance_20261130.json) · [**Live admission lab: F7 Gate**](https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/f7-gate/)

The F7 profile turns the separation that Footnote 7 of Amodei's *We Must Pace the Frontier, Part 2* draws between safety work and capabilities R&D into one admission step. Capability grants on a model inside its waiting window are refused across its whole lineage, audit grants write only to evaluator-certified audit sinks, and everything made in the window carries a taint that capability sinks refuse until issuer and evaluator both sign a declassification. A standalone ML-DSA-65 reference model decides all 56 conformance vectors as specified, and an evaluator replaying its log holds all eight invariants. Reference-model evidence, not deployment evidence; every rule in RULES.txt stands unchanged.
<!-- /F7-PROFILE-20261130 -->
