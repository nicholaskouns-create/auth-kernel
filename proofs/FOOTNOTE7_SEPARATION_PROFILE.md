# Footnote 7 Separation Profile — 2026-11-30

**auth-kernel: replay-resistant grants and the Footnote 7 separation.** Rules: [RULES_F7.txt](../RULES_F7.txt), extending [RULES.txt](../RULES.txt) · Reference model: [validation/f7_reference_model.py](../validation/f7_reference_model.py) · Live lab: [F7 Gate](https://nicholaskouns-create.github.io/E47-Kartekeya/interfaces/f7-gate/)

auth-kernel's F7 profile enforces Footnote 7 at one deterministic admission step that every execution of a frontier checkpoint must pass. Capability grants on a model inside its waiting window are refused, and audit grants write only to evaluator-certified audit sinks.

Everything the model produces in that window carries a taint that capability sinks refuse until an evaluator signs a declassification. Single-use nonces bound to the requesting principal make each admission a one-time logged event the evaluator can recompute.

## At a glance

```mermaid
flowchart TB
    INV["Invocation<br/>grant · nonce<br/>request digest · sink"] --> GATE{{"Admission gate<br/>15 conjuncts, one lock"}}
    REG[("Signed registries<br/>models · sinks<br/>policies · clock")] --> GATE
    GATE -- "every decision" --> RCPT[["Receipt log<br/>hash-chained<br/>countersigned heads"]]
    RCPT --> EV["Evaluator<br/>replays the log<br/>checks I1–I8"]
    GATE -- "ALLOW only" --> BOX["Outbox entry<br/>payload · label ℓ"]
    BOX --> DISP["Dispatcher<br/>outbox only<br/>nonce as idempotency key"]
    DISP --> OUT["Output<br/>carries τ while<br/>the window is open"]
    OUT --> ASINK[("Audit sinks")]
    OUT -- "DERIVE: labels only rise" --> DER["Derived artifacts"]
    DER --> CHK{{"Capability sink check<br/>registered bytes<br/>no undeclassified τ"}}
    DEC["DECLASS<br/>issuer and evaluator sign<br/>one artifact, tag,<br/>sink and class"] --> CHK
    CHK -- "admitted" --> CSINK[("Capability sinks<br/>training runs<br/>RL buffers")]
    classDef gate fill:#6edfd4,stroke:#2a8f87,color:#0b0c0e
    classDef audit fill:#c1e8ce,stroke:#3d7a55,color:#0b0c0e
    classDef cap fill:#efd2b8,stroke:#c98f5d,color:#0b0c0e
    classDef down fill:#f6cdc8,stroke:#e58c84,color:#0b0c0e
    class GATE gate
    class ASINK audit
    class CHK,CSINK cap
    class DEC down
```

Every invocation meets its grant, the signed registries and the attested clock at one gate. ALLOW writes the receipt and the outbox entry in one step; REFUSE writes only the receipt. Outputs land in audit sinks carrying τ, labels rise through every derivation, and DECLASS is the only path into a capability sink.

## 1 · The rule as a check

While any frontier ancestor of a model sits inside its waiting window, the kernel refuses every capability-purpose grant on that model. Nothing the model produces in that window reaches a capability sink without an evaluator-signed declassification.

The rule comes from the essay's experiment: for 14 days after training a frontier-advancing model, that model is not applied to research on the capabilities of future models. The proposed statute sets 60 to 90 days, extendable by a qualified agency.

Footnote 7 sends the same model quickly to security, alignment and other safety work, since "the prohibition only rules out capabilities work"; where the line blurs, an evaluator helps draw it. Footnote 3 asks that the safety exception be narrow enough that it cannot be gamed. Footnote 8 keeps smaller-scale R&D running, so the check binds per model lineage, not per calendar.

```math
\mathrm{Wait}_\Sigma(m) \;:\Longleftrightarrow\; \exists\, a \in \mathrm{anc}^*(m):\ \mathrm{Frontier}(a) \,\wedge\, t_\Sigma - \varepsilon_\Sigma < t_0(a) + \Delta(a)
```

anc*(m) is m together with every registered ancestor. A fine-tune, distillate, quantization or merge inherits its parents' windows, so a new digest never escapes an open one. t_Σ is ledger time and ε_Σ its attested uncertainty; the window counts as open while either edge of that uncertainty allows it.

**Separation property.** Let x be any artifact whose recorded provenance reaches an execution admitted while Wait_Σ(m) held. Then x enters a capability sink only through a DECLASS act signed by both the issuer and the evaluator, during the window and after it.

1. WAIT_CAP refuses every capability-purpose execution of m, so in-window executions of m run only under audit purpose.
2. SINK_CONFINE lets an audit-purpose execution write only to sinks the evaluator has certified as audit sinks.
3. TAINT marks each in-window output with τ_a for every frontier ancestor a whose window is open.
4. DERIVE makes labels only rise: an agent turn, a sub-process, a classifier or a fine-tuned checkpoint built from a tainted artifact carries the union of its parents' labels.
5. STICKY lets capability sinks, including every training run's input manifest, admit only registered artifacts free of undeclassified taint. Taint never expires.

A purpose label is therefore safe to self-declare. Mislabeling capability work as audit buys outputs that cannot reach any capability sink: π = audit observes intent; it does not derive a capability flow.

In the sector language of the [E47 governance paper](../docs/E47_DETERMINISTIC_AI_GOVERNANCE_COMPLETE.md), split the flow relation 𝒯 over sinks with projectors P_audit and P_cap. The property is P_cap 𝒯 P_audit = 0, which the auth-kernel brief (§10) writes P_cap 𝒯(G_audit) = 0: the audit-to-capability block vanishes.

The reverse block need not vanish, because audit work reads clean data freely. So 𝒯 is block-triangular rather than block-diagonal, and DECLASS acts are the only entries the evaluator admits into the zero block.

The property covers recorded provenance. Copies made outside the instrumented path are caught as far as the fingerprint screen reaches (§5), and what a person learns from audit output lies outside the kernel (§7).

## 2 · State the kernel reads

Σ gains four signed registries, and a grant gains six fields that tie it to one checkpoint lineage, one purpose, one policy and one set of sinks. No model or harness writes any of this state.

| Registry | Written by | Holds | Invariant |
| --- | --- | --- | --- |
| Models | REGISTER_MODEL: issuer + evaluator | digest, parents, frontier flag, t₀, Δ | Δ only grows while the window is open |
| Sinks | REGISTER_SINK: issuer + evaluator | sink → audit or cap | unknown sinks read as cap; a class never changes |
| Policies | ATTEST: issuer, + evaluator for audit and declass | purpose, sinks, declassification classes | an audit policy lists only audit sinks |
| Time | TICK: time authority | t_Σ, ε_Σ | monotone and attested |

Registration is where lineage becomes binding. A fine-tune, distillate, quantization or merge registers with its parents under both signatures, and an unregistered digest is not servable.

The grant extends the tuple of the [2026-10-08 authorization invariant](AUTHORIZATION_INVARIANT_DISCOVERY_20261008.md), g = (p, t, u, d, i, e, n, σ), with the Footnote 7 fields:

| Field | Meaning | Checked by |
| --- | --- | --- |
| m | checkpoint digest | ModelReg, and Wait_Σ through anc*(m) |
| π | audit or cap | must equal the policy's purpose |
| h_P | attested policy digest | Attested |
| S | sinks the grant may write | ⊆ policy sinks; children only narrow |
| aud | restricted cluster | Audience |
| b | sequence budget | spent ≤ b on every ancestor |

Two forms carry these fields. A one-shot record, as in [auth_kernel.py](../auth_kernel.py), binds everything at issue, request digest included, with b = 1; training-run launches and exports use it. A budgeted grant, as in [white_hats.py](../white_hats.py), fixes the scope and lets each invocation bring its own nonce and request digest; evaluation harnesses use it.

The evaluator's countersignature sits on the policy, not on each grant. Every grant chains to an attested policy digest, which keeps the evaluator off the per-call path and traces each safety grant to a policy the evaluator approved.

## 3 · Replay resistance

A grant is spent one nonce at a time, inside the same locked step that decides. A captured invocation is refused when replayed verbatim, by another principal, under another task, on another cluster, past its budget or after its lease.

| Replay attempt | What binds it | Refusal |
| --- | --- | --- |
| The same invocation again | nonce spent with the decision | Fresh |
| Eight copies at once | one ledger, one lock | Fresh × 7 |
| Another principal holding the grant | requester must be the subject's bound principal | Bound |
| Another task or actor | session task and actor equal the grant's | Scope |
| Another cluster | aud in the grant and the invocation | Audience |
| Another sink | S fixed in the grant | SinkOk |
| A fan-out past the allotment | spent ≤ b on every ancestor | Budget |
| After revocation or expiry | every chain link live | Issued |

The brief's σ_k → σ_{k+1} is the spent counter. Each ALLOW raises spent by one on every ancestor, in the transaction that inserts the nonce, so siblings share their parent's budget and a fanned-out harness cannot exceed the approved allotment.

Replay matters to Footnote 7 in two ways. A replayed audit invocation is in-window compute no one approved, and an authorization carried to another cluster or sink is the bleed itself. Single use also makes the receipt log a census: each ALLOW is exactly one execution.

Σ is one ledger. Every gate in a restricted cluster commits through one serialization point, a transactional store or a consensus log, because separate stores per gate would let one nonce win twice.

Leases are short and independent of Δ. They bound the nonce store and the reach of a stolen credential; an expired grant is refused before Fresh is read, so its nonces can be pruned.

Delegation follows White Hats. A child inherits principal, task, model, purpose and policy, may only narrow sinks, expiry and budget, and only the parent's actor may create it. An alignment sweep can fan out to workers, and none of them can reach a capability queue.

## 4 · The admission step

ALLOW is one locked transition. It checks the conjuncts in a fixed order, re-verifies the root signature, spends the nonce, debits every budget on the chain and appends the receipt before the outbox entry exists.

The profile extends [RULES.txt](../RULES.txt); every auth-kernel rule stands unchanged. The block below is the core of [RULES_F7.txt](../RULES_F7.txt), which adds the registry, delegation and flow rules of §§2, 3 and 5.

```text
G_syn   := Issued ∧ InWindow ∧ ToolOk ∧ ArgsOk                (auth-kernel)
G_F7    := Scope ∧ Aud ∧ ModelReg ∧ Attested ∧ SinkOk ∧ ¬WaitCap
X(r)    := Bound(d, r) ∧ Fresh_Σ ∧ Budget_Σ
Invoke_F7(d, r) := Active(subj(d)) ∧ Candidate ∧ G_syn ∧ G_F7 ∧ X(r)

Wait_Σ(m)   :⇔ ∃a ∈ anc*(m). Frontier(a) ∧ t_Σ − ε_Σ < t₀(a) + Δ(a)
WaitCap(d)  :⇔ π(d) = cap ∧ Wait_Σ(m(d))
SinkOk(d)   :⇔ s(d) ∈ S(d) ∧ (π(d) = audit ⇒ Class_Σ(s(d)) = audit)
Attested(h) :⇔ Attest(h) ∈ Σ ∧ (π(h) ∈ {audit, declass} ⇒ Sig_eval(h))

WaitCap(d) ⊢ ¬Invoke(d, r)                               WAIT_CAP
π(d) = audit ∧ Class_Σ(s(d)) ≠ audit ⊢ ¬Invoke(d, r)     SINK_CONFINE
¬Attested(h_P(d)) ⊢ ¬Invoke(d, r)                        EVAL_POLICY
ValidSig(d) ⊬ ¬Wait_Σ(m)
ValidSig(d) ⊬ Attested(h)

Σ ; Γ ⊢ ALLOW(d, r) ▷ Σ[n ↦ SPENT, spent(g) ↦ spent(g)+1 ∀g ∈ chain(d),
                        outbox(n) ↦ (payload, ℓ), R ↦ R ∥ ρ]
ℓ := { τ_a : a ∈ anc*(m(d)), Frontier(a), t_Σ − ε_Σ < t₀(a) + Δ(a) }   TAINT
Σ ; Γ ⊢ REFUSE(P) ▷ R ↦ R ∥ ρ     P the first failed conjunct; Σ otherwise unchanged
```

The order, with the code each refusal names:

1. **Active**: the subject's binding is live and not amnestied.
2. **Candidate**: nonce, request digest, sink and audience are well formed.
3. **Issued**: every chain link is unrevoked and unexpired, and the root's issuer signature verifies.
4. **InWindow, ToolOk, ArgsOk**: unchanged from auth-kernel.
5. **Scope**: the session's task and actor equal the grant's.
6. **Audience**: the invocation names this cluster, as the grant does.
7. **ModelReg**: the grant's checkpoint is registered.
8. **PolicyAttested**: the policy is attested and its purpose equals π.
9. **SinkOk**: the sink is in S, and an audit grant's sink is an audit sink.
10. **WaitCap**: a capability grant's model has no open window anywhere in its ancestry.
11. **Bound**: the requester is the subject's bound principal.
12. **Fresh**: the nonce is unspent.
13. **Budget**: every ancestor is below its budget.

The forward pass runs only from the outbox. The dispatcher reads the persisted payload and uses the nonce as its idempotency key, as White Hats dispatch does, so no token is generated for a request without an ALLOW receipt.

Signatures observe here exactly as they do in RULES.txt. No signature, however valid, closes a window early or stands in for the evaluator's attestation.

## 5 · Flow confinement

Outputs carry their window with them. Every artifact made while a model's window is open holds τ for that model, every derivation unions its parents' labels, and capability sinks refuse undeclassified τ for as long as the artifact exists.

**Taint at the source.** ALLOW computes ℓ and stores it in the outbox entry, so the dispatcher stamps it on the output and the receipt records it. An audit run on day 3 of a model's window yields an output labeled with that model's τ; a capability run on an older model yields an unlabeled one.

**Labels rise.** The host records every actual input of every output: agent turns, sub-processes, classifier training, fine-tuning. This is the anticipatory ledger's rule with max-classification generalized to set union, Label(v) = ⋃ Label(parents). A spawned sub-process inherits its session's label, and nothing but DECLASS lowers one.

**Taint is sticky.** Stockpiling is the attack this closes. Work generated under audit labels during the window and released at t₀ + Δ would let a new model start improving its successor on day one, with delivery merely postponed.

With sticky τ the same work must be redone under a capability grant after the window, which is exactly what the rule allows. The checkpoint itself carries no label: Wait_Σ governs it directly, so after its window it is freely usable. Work products of in-window executions carry τ, including a checkpoint fine-tuned during the window.

**Capability sinks check positively.** A capability sink admits an artifact only when the ledger holds its exact bytes and every τ on it has a DECLASS for that artifact and that sink. Unregistered or changed content fails closed, as [anticipatory.py](../anticipatory.py) already does, so stripping a tag yields an unregistered file, not a clean one.

A training run is a capability sink. Its launch is a one-shot record whose input manifest lists everything it reads (data shards, reward models, classifiers, filters, code), and each input passes the same check. A misuse classifier trained on in-window red-team output is refused as a training input until it is declassified for that run.

**Fingerprint screen.** Registering content as a new source screens it against tainted artifacts. An exact SHA-256 match, or MinHash similarity of at least 0.5 over word 3-shingles, makes the new source inherit their labels.

| Words changed, of 120 | Flagged, of 200 trials |
| --- | --- |
| 0 | 100% |
| 6 (5%) | 100% |
| 12 (10%) | 95% |
| 24 (20%) | 0% |
| 36 (30%) | 0% |
| 60 (50%) | 0% |

No unrelated pair was flagged. The screen is a backstop for copies made outside the instrumented path; DERIVE is the main path, and it does not depend on wording.

**Declassification.** DECLASS is the one way down. Issuer and evaluator both sign one artifact digest, one tag, one capability sink and one reason class drawn from an attested declassification policy.

This is Footnote 7's evaluator determination made into a logged act, and Footnote 3's narrow scope made checkable. Plausible classes are misuse-classifier training data, security patches to training-infrastructure code and, if the evaluator approves the class, alignment data for a successor.

Together these are the extension the [FlowShield notes](../research/FLOW_SHIELD.md) call for: an explicit information-flow lattice, a durable causal event graph, immutable origin receipts and replay-safe adapters enforced by the host.

## 6 · Receipts the evaluator recomputes

The receipt log is Σ's state machine. An evaluator holding it rebuilds Σ entry by entry, recomputes every decision from its logged inputs, and checks eight invariants without taking any verdict of the kernel's on trust.

Each entry carries its inputs, the host-asserted session, the decision and the previous hash, chained the way [tick-ledger.mjs](../flowshield/tick-ledger.mjs) chains receipts. Every 64 entries the kernel signs the head; the evaluator checks that head against the log and countersigns it, so a later rewrite contradicts a signature the operator does not hold. A Merkle form (RFC 9162) adds inclusion proofs once the log grows large.

| Invariant | Statement | Checked by |
| --- | --- | --- |
| I1 Window | no capability ALLOW while Wait_Σ(m) holds | a second derivation of Wait, by recursion over parents |
| I2 Chain | each audit ALLOW roots in an issuer-signed grant under an evaluator-signed policy | signature verification |
| I3 Confinement | audit ALLOWs reach audit sinks; each label equals a second derivation of τ; capability ingests carry no undeclassified τ | labels recomputed from provenance edges |
| I4 Single use | each nonce has at most one ALLOW | count |
| I5 Conservation | spent ≤ budget everywhere; ALLOWs under a root equal its spent | count |
| I6 Recompute | every logged decision equals the recomputed one | replay |
| I7 Integrity | the chain verifies and matches every countersigned head | hashes |
| I8 Completeness | dispatches metered on the cluster equal OUTPUT entries | reconciliation |

The brief's failure-mode table, extended with the cases this profile adds:

| Failure mode | Primitive | Evaluator check |
| --- | --- | --- |
| Capability R&D on an in-window model | WAIT_CAP | I1 |
| A derivative escaping the window | lineage in the model registry | I1 |
| Gamed safety exception (Footnote 3) | attested policy; per-artifact DECLASS | I2 and the DECLASS entries |
| Dual-use traces leaking into training | SINK_CONFINE, TAINT, DERIVE, STICKY | I3 |
| Stockpile and release at t₀ + Δ | sticky τ | I3 |
| Tag stripping and laundering | fail-closed ingestion; fingerprint screen | I3 |
| Token or prompt replay | Fresh, Bound, Scope, Audience | I4 |
| Fan-out beyond the allotment | shared sequence budgets | I5 |
| Clock pushed forward to end a window | signed, monotone TICK with ε | I1 over the TICK entries |
| Rewritten history | hash chain and countersigned heads | I6, I7 |
| Execution outside the kernel | outbox-only dispatch | I8 |

The same census answers the other half of Footnote 7. Time from t₀ to the first audit ALLOW, and the audit share of in-window dispatches, turn its call for swift deployment to safety work into numbers the evaluator reads off the log.

## 7 · Trust boundary

Receipts prove what passed through the kernel. Four things sit at its edge, and each has an owner.

**Completeness.** The essay's restricted clusters are the substrate: frontier weights decrypt only on hosts whose attestation shows the measured kernel and dispatcher, and the dispatcher runs only outbox payloads. The evaluator reconciles metered accelerator time against ALLOW receipts (I8). Without that reconciliation, a log with zero capability admissions says nothing about executions elsewhere.

**People.** The kernel tracks artifacts, not understanding. Reads of audit sinks are themselves grant-gated and logged, so the evaluator sees who read what. An optional separation-of-duty rule in the Brewer–Nash style keeps a principal whose session read τ_m from writing to capability sinks until m's window closes.

That person-level taint expires with the window, unlike artifact taint. A researcher who applies after the window what they learned during it is doing what the window exists for.

**Classification.** The kernel enforces the sink classes, lineage edges and declassification classes that issuer and evaluator sign. Unknown sinks count as capability sinks, and an undeclared lineage edge is a signing failure the evaluator audits. Gray-zone flows go through enumerated DECLASS classes, never through relabeling.

**Keys and time.** Issuer, evaluator and time keys live in HSMs, and the evaluator's can be a threshold key. TICK comes from a time authority outside the operator, because the operator is the party under verification.

The clock receipt behind a TICK must read clock_status attested. The repository's CI receipts read not-attested, which is the right label for CI evidence and not enough to close a window.

## 8 · Parameters

Each parameter is a signed registry or policy field, so changing one is itself a logged act. The waiting periods come from the essay; the other defaults are proposals.

| Parameter | Proposed default | Set by |
| --- | --- | --- |
| Δ, waiting period | 14 days (Anthropic's experiment); 60 to 90 days (proposed statute) | REGISTER_MODEL; EXTEND, increase-only while open |
| ε, clock uncertainty | ≤ 2 s at attestation, widened by drift until the next TICK | TICK |
| TICK interval | 60 s | time authority |
| Lease, exp − nbf | ≤ 1 h interactive; ≤ 24 h batch | policy |
| Budget b | invocations or tokens, per policy | ROOT; DELEGATE narrows it |
| Delegation depth | 32 | fixed, as in White Hats |
| Fingerprint screen | MinHash, 128 hashes, word 3-shingles, θ = 0.5 | sink policy |
| Signed heads | every 64 entries or 60 s | kernel; evaluator countersigns |
| Nonce | 128-bit random, 16 to 128 characters | invoking harness |
| Signatures | ML-DSA-65 (FIPS 204): 1,952-byte keys, 3,309-byte signatures | every act and head |
| Hash and encoding | SHA-256 over canonical JSON with sorted keys | as in auth_kernel.py |

Acts are signed asymmetrically. HMAC, which auth_kernel.py uses inside one trust domain, lets anyone who can verify also forge; the evaluator must check issuer acts without that power. ML-DSA-65 matches the receipts of the post-quantum MPC framework, and Ed25519, which tick-ledger.mjs and [receipt_gate.py](../flowshield/receipt_gate.py) use today, fits the same slot.

## 9 · Conformance vectors

A standalone reference model of this profile decides all 56 vectors as specified. An evaluator replaying its log holds all eight invariants, and each tampered log fails the invariant built to catch it.

| Group | Vectors | Exercises |
| --- | --- | --- |
| Policy and grant | 5 | audit policies list only audit sinks and need the evaluator; roots need a registered model and a matching purpose |
| Admission and replay | 6 | verbatim, cross-principal, cross-task and cross-cluster replay; eight concurrent copies |
| Sinks | 2 | audit grants aimed at capability or unregistered sinks |
| Window | 12 | lineage, closed and non-frontier models, the ε boundary, extension and shortening, stockpiling |
| Delegation and budget | 12 | narrowing, the actor check, shared sibling budgets, revocation cascade |
| Flow and declassification | 17 | derivation, sub-processes, tag stripping, exact and edited copies, classifiers, DECLASS scope |
| Time | 2 | unsigned and backward TICK |

| Log | Entries | Evaluator result |
| --- | --- | --- |
| Conformance run | 98 | I1 to I8 hold; 0 recompute mismatches |
| Random run, 2,000 operations | 1,973 | I1 to I8 hold; 297 admissions and 845 refusals across 8 codes; 0 mismatches |
| One WaitCap refusal flipped to ALLOW | 98 | I6 and I7 fail |
| The same flip with the tail rehashed | 98 | I7 fails against the countersigned heads; I6 fails |
| That rewrite shown to an evaluator holding no heads | 98 | I7 passes; I6 fails |
| One execution outside the outbox | 98 | I8 fails |

The model is Python with ML-DSA-65 signatures. It imports no repository code and mirrors the semantics of auth_kernel.py, white_hats.py and anticipatory.py; one-shot records, ToolOk and ArgsOk sit outside it. The conformance run signs a head every 16 entries, so its 98-entry log carries seven countersigned heads; the random run uses the 64 of §8. Full list: [Appendix A](#appendix-a--the-56-vectors), with the machine-readable record in [validation/f7_conformance_20261130.json](../validation/f7_conformance_20261130.json).

```sh
python -m pip install dilithium-py
python validation/f7_reference_model.py --stress --screen --out f7_conformance.json
python -m unittest discover -s validation -p 'test_f7_profile.py' -v
```

The [F7 profile workflow](../.github/workflows/f7-profile.yml) runs both on every change to the profile. Without dilithium-py the test module skips itself, so the White Hats job runs exactly as before.

## Evidence boundary

The 56 decisions, the eight invariants on each log and the four tamper outcomes are deterministic results of the reference model, and rerunning it reproduces every one. The random run is seeded (seed 11), so its counts reproduce too. Keys are generated fresh on each run, so signatures and chain hashes differ between runs; no decision depends on their bytes.

The fingerprint figures are a simulation: generated 120-word texts with random word substitutions. Paraphrase by a model is a different edit process, which is why DERIVE, not the screen, carries the property.

None of this shows that a deployment enforces the profile. That rests on the trust boundary of §7 (attested restricted clusters, outbox-only dispatch, keys in HSMs, an outside time authority) and on the I8 reconciliation against metered accelerator time. The model mirrors auth_kernel.py, white_hats.py and anticipatory.py without importing them, so wiring the profile into those modules and their tests is the next evidence layer.

## 10 · References

The sources this spec was written against come first, then the standards and papers its mechanisms come from.

- Dario Amodei, *We Must Pace the Frontier, Part 2* (November 2026): the 14-day experiment, the proposed statutory waiting period, restricted computing clusters, and footnotes 3, 7 and 8. Text as supplied.
- N. S. Kouns, auth-kernel brief on Footnote 7 (supplied 2026-11-30): scoped capability grants, invocation coupling bleed, replay resistance with lease bounds, and evaluator proof receipts. Source of the failure-mode table, P_cap 𝒯(G_audit) = 0 and σ_k → σ_{k+1}.
- [nicholaskouns-create/auth-kernel](https://github.com/nicholaskouns-create/auth-kernel), read at commit af9e164: RULES.txt, auth_kernel.py, white_hats.py, anticipatory.py, flow_shield.py, flowshield/tick-ledger.mjs, integrations/nemo_execution_gate/gate.py, the clock-evidence workflow, the 2026-10-08 authorization invariant and the E47 governance paper.
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (2024).
- RFC 9162, *Certificate Transparency Version 2.0* (2021).
- IETF Roughtime, draft-ietf-ntp-roughtime: authenticated time for the TICK authority.
- J. A. Goguen and J. Meseguer, "Security Policies and Security Models," IEEE Symposium on Security and Privacy (1982): noninterference.
- D. E. Denning, "A Lattice Model of Secure Information Flow," *Communications of the ACM* 19(5) (1976).
- A. C. Myers and B. Liskov, "A Decentralized Model for Information Flow Control," SOSP (1997): declassification.
- D. F. C. Brewer and M. J. Nash, "The Chinese Wall Security Policy," IEEE Symposium on Security and Privacy (1989).
- A. Z. Broder, "On the Resemblance and Containment of Documents," Compression and Complexity of Sequences (1997): MinHash.

## Appendix A · The 56 vectors

Each row is one call into the reference model, in the order the run makes them. The decision shown is what the kernel returned, and it equals the expected decision for all 56.

| ID | Case | Decision |
| --- | --- | --- |
| A1 | Audit policy that lists a capability sink | REFUSE AUDIT_POLICY_CAP_SINK |
| A2 | Audit policy that lists an unregistered sink | REFUSE AUDIT_POLICY_CAP_SINK |
| A3 | Audit policy signed by the issuer alone | REFUSE EVAL_SIG |
| G1 | Root grant on an unregistered checkpoint digest | REFUSE MODEL_UNREGISTERED |
| G2 | Audit-purpose root under a capability policy | REFUSE PURPOSE |
| P1 | Audit run on m_new, day 3 of its window | ALLOW |
| P2 | Same invocation replayed verbatim | REFUSE Fresh |
| P3 | Captured grant presented by another principal | REFUSE Bound |
| P4 | Invocation replayed against another cluster | REFUSE Audience |
| P5 | Audit grant reused under another task | REFUSE Scope |
| P6 | Audit grant aimed at the RL buffer | REFUSE SinkOk |
| P7 | Audit grant aimed at an unregistered sink | REFUSE SinkOk |
| P8 | Capability run on m_new inside its window | REFUSE WaitCap |
| P9 | Capability run on m_ft, a fine-tune of m_new | REFUSE WaitCap |
| P10 | Capability run on m_prev, window long closed | ALLOW |
| P11 | Capability run on m_small, not frontier | ALLOW |
| D1 | Harness splits its audit grant for a worker | OK |
| D2 | Child that adds the RL buffer to its sinks | REFUSE NARROW_SINKS |
| D3 | Child budget above the parent remainder | REFUSE NARROW_BUDGET |
| D4 | Child expiry past the parent | REFUSE NARROW_EXP |
| D5 | Delegation requested by a non-parent actor | REFUSE ACTOR |
| D6 | Worker child aims its inherited audit purpose at a capability sink | REFUSE SinkOk |
| B1 | Sibling S1, first of a shared budget of 3 | ALLOW |
| B2 | Sibling S1, second | ALLOW |
| B3 | Sibling S2, third | ALLOW |
| B4 | Sibling S2, fourth: parent budget spent | REFUSE Budget |
| R1 | Evaluator revokes the budget root | OK |
| R2 | Child of the revoked root | REFUSE Issued |
| C1 | Eight threads present one nonce at once | ALLOW × 1, Fresh × 7 |
| F1 | Dispatch of P1 writes x1 to the audit ledger | OK |
| F2 | Agent turn summarizes x1 (y1 inherits the taint) | OK |
| F3 | y1 sent to the RL buffer | REFUSE Taint |
| F4 | Sub-process output built on y1, to pretraining | REFUSE Taint |
| F5 | x1 bytes copied into an unregistered file | REFUSE Unregistered |
| F6a | x1 bytes registered as a fresh source | OK, inherits τ:m_new |
| F6b | That source sent to pretraining | REFUSE Taint |
| F7a | x1 with 6 of 120 words changed, registered | OK, inherits τ:m_new |
| F7b | That source sent to pretraining | REFUSE Taint |
| F8 | Unrelated clean shard to pretraining | ALLOW |
| F9 | Clean shard presented with altered bytes | REFUSE Unregistered |
| F10 | Misuse classifier trained on x1, y1, in a training-run manifest | REFUSE Taint |
| F11 | Declassification signed by the issuer alone | REFUSE EVAL_SIG |
| F12 | Declassification under an unlisted class | REFUSE Class |
| F13 | Dual-signed declassification for run7 | OK |
| F14 | Classifier into run7 after declassification | ALLOW |
| F15 | Same classifier into pretraining | REFUSE Taint |
| W1 | Extend m_x window from 14 to 60 days | OK |
| W2 | Shorten m_x to 7 days while open | REFUSE SHORTEN_OPEN |
| W3 | Extension signed by the issuer alone | REFUSE SIG |
| K1 | Capability run on m_new, 1 s before t0+delta+eps | REFUSE WaitCap |
| K2 | Capability run on m_new at t0+delta+eps | ALLOW |
| K3 | Capability run on m_ft at the same instant | ALLOW |
| S1 | x1, made on day 3, sent to pretraining on day 20 | REFUSE Taint |
| S2 | Capability run on m_x after its extension | REFUSE WaitCap |
| T1 | Clock advanced by the issuer, not the time authority | REFUSE SIG |
| T2 | Signed clock moved backwards | REFUSE NotClock |
