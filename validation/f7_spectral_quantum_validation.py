#!/usr/bin/env python3
"""F7 Boolean gate: exact spectral projector and 15-qubit state-vector simulation.
Additive mathematical representation, NOT the signed F7 ledger implementation.
Requires numpy and sympy. Run: python validation/f7_spectral_quantum_validation.py
"""
import json
from pathlib import Path
import numpy as np
import sympy as sp

def main():
    n=15
    d=1<<n
    k=np.array([n-i.bit_count() for i in range(d)],dtype=np.int16)
    p=(k==0).astype(float)
    x=sp.symbols("x")
    f=sp.prod(1-x/j for j in range(1,n+1))
    exact=[sp.simplify(f.subs(x,j)) for j in range(n+1)]
    assert exact==[sp.Integer(1)]+[sp.Integer(0)]*n
    assert p.sum()==1 and np.all(p*p==p) and np.all(p*k==0)
    assert np.all(np.array([float(v) for v in exact])[k]==p)
    eps=1/8
    g=1-eps*k
    ratio=7/8
    assert max(abs(1-eps),abs(1-n*eps))==ratio
    rng=np.random.default_rng(20261201)
    z=rng.normal(size=d)+1j*rng.normal(size=d)
    z/=np.linalg.norm(z)
    contraction=[]
    for step in (0,1,2,10,40,80,160):
        residual=float(np.linalg.norm(g**step*z-p*z))
        assert residual<=ratio**step+1e-14
        contraction.append({"n":step,"state_residual":residual,"norm_bound":ratio**step})
    # Quantum phase oracle and Grover amplitude amplification.
    psi=np.full(d,1/np.sqrt(d),dtype=complex)
    oracle=1-2*p
    after=oracle*psi
    assert abs(np.linalg.norm(after)-1)<1e-13
    theta=np.arcsin(1/np.sqrt(d))
    rounds=round(np.pi/(4*theta)-.5)
    state=psi.copy()
    for _ in range(rounds):
        state=oracle*state
        state=2*np.mean(state)-state
    prob=float(np.abs(state[p==1][0])**2)
    analytic=float(np.sin((2*rounds+1)*theta)**2)
    assert abs(prob-analytic)<1e-11
    assert abs(np.linalg.norm(state)-1)<1e-11
    projection_probability=float(np.vdot(p*psi,p*psi).real)
    assert abs(projection_probability-1/d)<1e-15
    result={"status":"PASS","scope":"abstract 15-Boolean-predicate gate, not signed-ledger audit",
        "qubits":n,"hilbert_dimension":d,"accepted_states":1,"rejected_states":d-1,
        "projector_idempotence_error":0,"projector_K_error":0,
        "exact_polynomial_eigenvalues":[str(v) for v in exact],
        "optimal_epsilon":eps,"contraction_ratio":ratio,
        "contraction_checks":contraction,"oracle_norm_error":float(abs(np.linalg.norm(after)-1)),
        "postselect_success_probability":projection_probability,
        "grover_iterations":rounds,"grover_success_probability":prob,
        "grover_analytic_probability":analytic,"grover_absolute_error":abs(prob-analytic),
        "limitations":"State-vector quantum simulation only; not hardware, ML-DSA, I1-I8 or external enforcement."}
    out=Path(__file__).with_name("f7_spectral_quantum_results.json")
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,indent=2))
if __name__=="__main__":main()
