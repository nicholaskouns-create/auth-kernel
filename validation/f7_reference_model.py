#!/usr/bin/env python3
"""auth-kernel F7 profile: reference model, conformance vectors, evaluator replay.

Mirrors auth-kernel semantics (one ledger Sigma under one lock; first failed
conjunct names the refusal; refusal writes no authority state; the nonce is
spent in the deciding step), White Hats (narrowing delegation, shared sequence
budgets, immutable outbox) and the anticipatory provenance ledger (labels rise
through derive; unregistered or changed content fails closed). Adds the
Footnote 7 predicates: model lineage and Wait, evaluator-attested policies,
sink classes, taint, fingerprint screen, declassification, evaluator replay.

Signatures: ML-DSA-65 (FIPS 204) via dilithium-py. Standalone; imports no
repository code. Specification: proofs/FOOTNOTE7_SEPARATION_PROFILE.md;
rules: RULES_F7.txt; tests: validation/test_f7_profile.py.

Run:
    python -m pip install dilithium-py
    python validation/f7_reference_model.py            # 56 conformance vectors + evaluator audits
    python validation/f7_reference_model.py --stress   # adds a 2,000-operation random run
    python validation/f7_reference_model.py --screen   # adds the fingerprint detection curve
    ... --out PATH                                     # writes the results as JSON
"""
import copy
import hashlib
import json
import random
import sys
import threading

from dilithium_py.ml_dsa import ML_DSA_65

DAY = 86400
AUDIT, CAP, DECLASS = 'audit', 'cap', 'declass'
CLUSTER = 'rc-1'


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def sha(x):
    b = x if isinstance(x, bytes) else canon(x).encode()
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ signatures
class Party:
    def __init__(self, role):
        self.role = role
        self.pk, self._sk = ML_DSA_65.keygen()

    def sign(self, kind, body):
        return ML_DSA_65.sign(self._sk, canon({'kind': kind, 'body': body}).encode()).hex()


def verify(pk, kind, body, sig):
    if not isinstance(sig, str) or not sig:
        return False
    try:
        return ML_DSA_65.verify(pk, canon({'kind': kind, 'body': body}).encode(), bytes.fromhex(sig))
    except Exception:
        return False


# ------------------------------------------------------------------ fingerprints
NHASH = 128


def shingles(text, n=3):
    w = text.split()
    return {' '.join(w[i:i + n]) for i in range(max(1, len(w) - n + 1))}


def sketch(text):
    sh = shingles(text)
    return [min(int(hashlib.sha256(f'{i}|{s}'.encode()).hexdigest()[:16], 16) for s in sh)
            for i in range(NHASH)]


def similarity(a, b):
    return sum(x == y for x, y in zip(a, b)) / NHASH


VOCAB = ('the model was asked to explain each step and declined then offered a safer summary '
         'of the policy with a short rationale about risk review evaluation transcript case '
         'response refusal context user request assistant answer probe attempt variant '
         'instruction boundary harmless rewrite compare score grader rubric label').split()


def gen_text(seed, n=120):
    r = random.Random(seed)
    return ' '.join(r.choice(VOCAB) for _ in range(n))


def edit_text(text, k, seed):
    r = random.Random(seed)
    w = text.split()
    for i in r.sample(range(len(w)), k):
        w[i] = r.choice(VOCAB) + 'x'
    return ' '.join(w)


# ------------------------------------------------------------------ kernel
class Refuse(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Kernel:
    """Sigma: one ledger. apply() decides and commits one entry under the lock."""

    def __init__(self, cluster, keys, theta=0.5, head_every=16, signer=None):
        self.cluster, self.keys, self.theta = cluster, keys, theta
        self.lock = threading.Lock()
        self.models, self.sinks, self.policies = {}, {}, {}
        self.bindings, self.grants = {}, {}
        self.nonces, self.outbox = set(), {}
        self.artifacts, self.declass = {}, set()
        self.t, self.eps = 0, 0
        self.log, self.heads = [], []
        self.signer, self.head_every = signer, head_every
        self._ver = {}

    # -------------------------------------------------------------- helpers
    def anc(self, m):
        seen, stack = set(), [m]
        while stack:
            x = stack.pop()
            if x in seen or x not in self.models:
                continue
            seen.add(x)
            stack.extend(self.models[x]['parents'])
        return seen

    def open_windows(self, m):
        """Wait_Sigma(m): frontier ancestors whose window is open at t - eps."""
        return sorted(a for a in self.anc(m) if self.models[a]['frontier']
                      and self.t - self.eps < self.models[a]['t0'] + self.models[a]['delta'])

    def sink_class(self, s):
        return self.sinks.get(s, CAP)  # unknown sinks are capability sinks

    def sig_ok(self, e, role):
        return verify(self.keys[role], e['kind'], e['body'], e.get('sigs', {}).get(role))

    def chain(self, gid):
        rows, g = [], gid
        while g is not None:
            row = self.grants.get(g)
            if row is None or row['revoked'] or self.t >= row['exp'] or len(rows) >= 32:
                return None
            rows.append(row)
            g = row['parent']
        return rows

    def _root_sig_ok(self, root):
        if root['gid'] not in self._ver:
            self._ver[root['gid']] = verify(self.keys['issuer'], 'ROOT', root['_body'], root['_sig'])
        return self._ver[root['gid']]

    # -------------------------------------------------------------- transitions
    def decide(self, e):
        handler = getattr(self, '_' + e.get('kind', ''), None)
        if handler is None:
            return 'REFUSE', 'UnknownKind', None, None
        try:
            extra, effect = handler(e)
        except Refuse as r:
            return 'REFUSE', r.reason, None, None
        return ('ALLOW' if e['kind'] in ('PREPARE', 'INGEST') else 'OK'), None, extra, effect

    def apply(self, e):
        with self.lock:
            res, reason, extra, effect = self.decide(e)
            if effect:
                effect()
            self._append(e, [res, reason, extra])
            return res, reason, extra

    def _append(self, e, decision):
        prev = self.log[-1]['h'] if self.log else '0' * 64
        h = hashlib.sha256((prev + canon(e) + canon(decision)).encode()).hexdigest()
        self.log.append({'i': len(self.log), 'entry': e, 'decision': decision, 'prev': prev, 'h': h})
        if self.signer and len(self.log) % self.head_every == 0:
            self.sign_head()

    def sign_head(self):
        i = len(self.log) - 1
        h = self.log[i]['h']
        if self.heads and self.heads[-1]['i'] == i:
            return
        self.heads.append({'i': i, 'h': h, 'sig': self.signer.sign('HEAD', {'i': i, 'h': h})})

    # -------------------------------------------------------------- acts
    def _TICK(self, e):
        b = e['body']
        if not self.sig_ok(e, 'time'):
            raise Refuse('SIG')
        if type(b.get('t')) is not int or type(b.get('eps')) is not int or b['eps'] < 0:
            raise Refuse('Candidate')
        if b['t'] < self.t:
            raise Refuse('NotClock')

        def eff():
            self.t, self.eps = b['t'], b['eps']
        return None, eff

    def _REGISTER_SINK(self, e):
        b = e['body']
        if not (self.sig_ok(e, 'issuer') and self.sig_ok(e, 'evaluator')):
            raise Refuse('SIG')
        if b['cls'] not in (AUDIT, CAP):
            raise Refuse('Candidate')
        if b['s'] in self.sinks:
            raise Refuse('EXISTS')

        def eff():
            self.sinks[b['s']] = b['cls']
        return None, eff

    def _REGISTER_MODEL(self, e):
        b = e['body']
        if not (self.sig_ok(e, 'issuer') and self.sig_ok(e, 'evaluator')):
            raise Refuse('SIG')
        if b['m'] in self.models:
            raise Refuse('EXISTS')
        if any(p not in self.models for p in b['parents']):
            raise Refuse('PARENT')
        if type(b['delta']) is not int or b['delta'] <= 0:
            raise Refuse('Candidate')

        def eff():
            self.models[b['m']] = {'parents': list(b['parents']), 'frontier': b['frontier'],
                                   't0': b['t0'], 'delta': b['delta']}
        return None, eff

    def _EXTEND_WINDOW(self, e):
        b = e['body']
        if not (self.sig_ok(e, 'issuer') and self.sig_ok(e, 'evaluator')):
            raise Refuse('SIG')
        m = self.models.get(b['m'])
        if m is None or not m['frontier']:
            raise Refuse('MODEL')
        if self.t - self.eps < m['t0'] + m['delta'] and b['delta'] < m['delta']:
            raise Refuse('SHORTEN_OPEN')

        def eff():
            m['delta'] = b['delta']
        return None, eff

    def _ATTEST_POLICY(self, e):
        p = e['body']['policy']
        if not self.sig_ok(e, 'issuer'):
            raise Refuse('SIG')
        if p.get('purpose') not in (AUDIT, CAP, DECLASS):
            raise Refuse('Candidate')
        if p['purpose'] in (AUDIT, DECLASS) and not self.sig_ok(e, 'evaluator'):
            raise Refuse('EVAL_SIG')
        if p['purpose'] == AUDIT and any(self.sink_class(s) != AUDIT for s in p['sinks']):
            raise Refuse('AUDIT_POLICY_CAP_SINK')
        hp = sha(p)
        if hp in self.policies:
            raise Refuse('EXISTS')

        def eff():
            self.policies[hp] = copy.deepcopy(p)
        return {'h': hp}, eff

    def _BIND(self, e):
        b = e['body']
        if not self.sig_ok(e, 'issuer'):
            raise Refuse('SIG')
        if b['exp'] <= b['nbf']:
            raise Refuse('NotWindow')

        def eff():
            self.bindings[b['subject']] = (b['principal'], b['nbf'], b['exp'])
        return None, eff

    def _ROOT(self, e):
        b = e['body']
        if not self.sig_ok(e, 'issuer'):
            raise Refuse('SIG')
        if b['gid'] in self.grants:
            raise Refuse('EXISTS')
        if b['model'] not in self.models:
            raise Refuse('MODEL_UNREGISTERED')
        p = self.policies.get(b['policy'])
        if p is None:
            raise Refuse('POLICY')
        if p['purpose'] != b['purpose']:
            raise Refuse('PURPOSE')
        if not set(b['sinks']) <= set(p['sinks']):
            raise Refuse('SINKS')
        if type(b['budget']) is not int or b['budget'] <= 0 or b['exp'] <= b['nbf']:
            raise Refuse('Candidate')

        def eff():
            self.grants[b['gid']] = dict(copy.deepcopy(b), parent=None, spent=0, revoked=False,
                                         _body=copy.deepcopy(b), _sig=e['sigs']['issuer'])
        return None, eff

    def _DELEGATE(self, e):
        b, s = e['body'], e.get('session', {})
        rows = self.chain(b['parent'])
        if rows is None:
            raise Refuse('INACTIVE')
        parent = rows[0]
        if s.get('actor') != parent['actor']:
            raise Refuse('ACTOR')
        if b['gid'] in self.grants:
            raise Refuse('EXISTS')
        if not set(b['sinks']) <= set(parent['sinks']):
            raise Refuse('NARROW_SINKS')
        if b['exp'] > parent['exp'] or b['exp'] <= self.t:
            raise Refuse('NARROW_EXP')
        if type(b['budget']) is not int or not 0 < b['budget'] <= parent['budget'] - parent['spent']:
            raise Refuse('NARROW_BUDGET')

        def eff():
            child = {k: parent[k] for k in ('principal', 'task', 'model', 'purpose', 'policy', 'aud', 'nbf')}
            child.update(gid=b['gid'], parent=b['parent'], actor=b['actor'], sinks=list(b['sinks']),
                         budget=b['budget'], exp=b['exp'], spent=0, revoked=False)
            self.grants[b['gid']] = child
        return None, eff

    def _REVOKE(self, e):
        b = e['body']
        if not (self.sig_ok(e, 'issuer') or self.sig_ok(e, 'evaluator')):
            raise Refuse('SIG')
        g = self.grants.get(b['gid'])
        if g is None:
            raise Refuse('NoGrant')

        def eff():
            g['revoked'] = True
        return None, eff

    # -------------------------------------------------------------- admission
    def _PREPARE(self, e):
        b, s = e['body'], e.get('session', {})
        actor = s.get('actor')
        bd = self.bindings.get(actor)
        if bd is None or not (bd[1] <= self.t < bd[2]):
            raise Refuse('Active')
        if not (isinstance(b.get('nonce'), str) and 16 <= len(b['nonce']) <= 128
                and isinstance(b.get('req'), str) and len(b['req']) == 64
                and isinstance(b.get('sink'), str) and isinstance(b.get('aud'), str)):
            raise Refuse('Candidate')
        rows = self.chain(b.get('gid'))
        if rows is None or not self._root_sig_ok(rows[-1]):
            raise Refuse('Issued')
        leaf = rows[0]
        if not leaf['nbf'] <= self.t < leaf['exp']:
            raise Refuse('InWindow')
        if s.get('task') != leaf['task'] or actor != leaf['actor']:
            raise Refuse('Scope')
        if b['aud'] != self.cluster or b['aud'] != leaf['aud']:
            raise Refuse('Audience')
        if leaf['model'] not in self.models:
            raise Refuse('ModelReg')
        p = self.policies.get(leaf['policy'])
        if p is None or p['purpose'] != leaf['purpose']:
            raise Refuse('PolicyAttested')
        if b['sink'] not in leaf['sinks'] or (leaf['purpose'] == AUDIT and self.sink_class(b['sink']) != AUDIT):
            raise Refuse('SinkOk')
        if leaf['purpose'] == CAP and self.open_windows(leaf['model']):
            raise Refuse('WaitCap')
        if not bd[0] == s.get('principal') == leaf['principal']:
            raise Refuse('Bound')
        if b['nonce'] in self.nonces:
            raise Refuse('Fresh')
        if any(r['spent'] >= r['budget'] for r in rows):
            raise Refuse('Budget')
        label = ['tau:' + a for a in self.open_windows(leaf['model'])]

        def eff():
            self.nonces.add(b['nonce'])
            for r in rows:
                r['spent'] += 1
            self.outbox[b['nonce']] = {'gid': leaf['gid'], 'model': leaf['model'], 'req': b['req'],
                                       'sink': b['sink'], 'label': label, 'dispatched': False,
                                       'purpose': leaf['purpose']}
        return {'label': label}, eff

    # -------------------------------------------------------------- provenance
    def _OUTPUT(self, e):
        b = e['body']
        ob = self.outbox.get(b['nonce'])
        if ob is None:
            raise Refuse('NoOutbox')
        if ob['dispatched']:
            raise Refuse('Dispatched')
        if b['artifact'] in self.artifacts:
            raise Refuse('EXISTS')

        def eff():
            ob['dispatched'] = True
            self.artifacts[b['artifact']] = {'hash': b['hash'], 'sketch': b['sketch'],
                                             'label': list(ob['label']),
                                             'parents': ['receipt:' + b['nonce']], 'sink': ob['sink']}
        return {'label': ob['label'], 'sink': ob['sink']}, eff

    def _DERIVE(self, e):
        b = e['body']
        if b['artifact'] in self.artifacts:
            raise Refuse('EXISTS')
        ps = b['parents']
        if not ps or len(ps) != len(set(ps)) or any(p not in self.artifacts for p in ps):
            raise Refuse('PARENT')
        label = sorted(set().union(*(self.artifacts[p]['label'] for p in ps)))

        def eff():
            self.artifacts[b['artifact']] = {'hash': b['hash'], 'sketch': b['sketch'], 'label': label,
                                             'parents': sorted(ps), 'sink': None}
        return {'label': label}, eff

    def _SOURCE(self, e):
        b = e['body']
        if b['artifact'] in self.artifacts:
            raise Refuse('EXISTS')
        inherited, hits = set(), []
        for aid, a in self.artifacts.items():
            if a['label'] and (a['hash'] == b['hash'] or similarity(a['sketch'], b['sketch']) >= self.theta):
                inherited |= set(a['label'])
                hits.append(aid)
        label = sorted(inherited)

        def eff():
            self.artifacts[b['artifact']] = {'hash': b['hash'], 'sketch': b['sketch'], 'label': label,
                                             'parents': [], 'sink': None, 'screen': hits}
        return {'label': label, 'screen': hits}, eff

    def _INGEST(self, e):
        b = e['body']
        a = self.artifacts.get(b['artifact'])
        if a is None or a['hash'] != b['hash']:
            raise Refuse('Unregistered')
        if self.sink_class(b['sink']) == CAP:
            for tag in a['label']:
                if (b['artifact'], tag, b['sink']) not in self.declass:
                    raise Refuse('Taint')
        return {'label': a['label']}, None

    def _DECLASS(self, e):
        b = e['body']
        if not self.sig_ok(e, 'issuer'):
            raise Refuse('SIG')
        if not self.sig_ok(e, 'evaluator'):
            raise Refuse('EVAL_SIG')
        a = self.artifacts.get(b['artifact'])
        if a is None:
            raise Refuse('Unregistered')
        if b['tag'] not in a['label']:
            raise Refuse('Tag')
        if self.sink_class(b['sink']) != CAP:
            raise Refuse('Sink')
        p = self.policies.get(b['policy'])
        if p is None or p['purpose'] != DECLASS or b['cls'] not in p['classes']:
            raise Refuse('Class')

        def eff():
            self.declass.add((b['artifact'], b['tag'], b['sink']))
        return None, eff


# ------------------------------------------------------------------ evaluator
def indep_wait(K, m):
    """Second derivation of Wait: recursion over parents, no shared helper."""
    mm = K.models[m]
    here = mm['frontier'] and (K.t - K.eps) < (mm['t0'] + mm['delta'])
    return here or any(indep_wait(K, p) for p in mm['parents'])


def indep_tags(K, m):
    out = set()
    mm = K.models[m]
    if mm['frontier'] and (K.t - K.eps) < (mm['t0'] + mm['delta']):
        out.add('tau:' + m)
    for p in mm['parents']:
        out |= indep_tags(K, p)
    return out


class Evaluator:
    def __init__(self, party, keys, cluster):
        self.party, self.keys, self.cluster = party, keys, cluster
        self.cosigned = []

    @staticmethod
    def chain_hash(log, upto):
        prev = '0' * 64
        for r in log[:upto + 1]:
            prev = hashlib.sha256((prev + canon(r['entry']) + canon(r['decision'])).encode()).hexdigest()
        return prev

    def cosign(self, kernel):
        """Witness: verify each new kernel head against the log, then countersign it."""
        for hd in kernel.heads:
            if any(c['i'] == hd['i'] for c in self.cosigned):
                continue
            assert verify(self.keys['kernel'], 'HEAD', {'i': hd['i'], 'h': hd['h']}, hd['sig'])
            assert self.chain_hash(kernel.log, hd['i']) == hd['h']
            self.cosigned.append({'i': hd['i'], 'h': hd['h'],
                                  'sig': self.party.sign('COSIGN', {'i': hd['i'], 'h': hd['h']})})

    def audit(self, log, meter):
        rep = {}
        prev, chain_ok = '0' * 64, True
        for i, r in enumerate(log):
            h = hashlib.sha256((prev + canon(r['entry']) + canon(r['decision'])).encode()).hexdigest()
            if r['i'] != i or r['prev'] != prev or r['h'] != h:
                chain_ok = False
                break
            prev = h
        heads_ok = all(c['i'] < len(log) and log[c['i']]['h'] == c['h'] for c in self.cosigned)
        rep['I7_integrity'] = chain_ok and heads_ok

        K2 = Kernel(self.cluster, self.keys)
        mism, per_nonce, per_root = 0, {}, {}
        i1 = i2 = i3a = i3b = True
        outputs = 0
        eval_attested = set()
        for r in log:
            e = r['entry']
            res, reason, extra, eff = K2.decide(e)
            if [res, reason, extra] != r['decision']:
                mism += 1
            if e['kind'] == 'ATTEST_POLICY' and res == 'OK' and \
                    verify(self.keys['evaluator'], e['kind'], e['body'], e.get('sigs', {}).get('evaluator')):
                eval_attested.add(sha(e['body']['policy']))
            if e['kind'] == 'PREPARE' and res == 'ALLOW':
                rows = K2.chain(e['body']['gid'])
                leaf, root = rows[0], rows[-1]
                if leaf['purpose'] == CAP and indep_wait(K2, leaf['model']):
                    i1 = False
                if leaf['purpose'] == AUDIT and (leaf['policy'] not in eval_attested
                                                 or not verify(self.keys['issuer'], 'ROOT', root['_body'], root['_sig'])):
                    i2 = False
                if leaf['purpose'] == AUDIT and K2.sinks.get(e['body']['sink']) != AUDIT:
                    i3a = False
                if sorted(indep_tags(K2, leaf['model'])) != extra['label']:
                    i3a = False
                per_nonce[e['body']['nonce']] = per_nonce.get(e['body']['nonce'], 0) + 1
                per_root[root['gid']] = per_root.get(root['gid'], 0) + 1
            if e['kind'] == 'INGEST' and res == 'ALLOW' and K2.sinks.get(e['body']['sink'], CAP) == CAP:
                tags = self.indep_label(K2, e['body']['artifact'])
                if any((e['body']['artifact'], t, e['body']['sink']) not in K2.declass for t in tags):
                    i3b = False
            if e['kind'] == 'OUTPUT' and res == 'OK':
                outputs += 1
            if eff:
                eff()
        rep['I1_window'] = i1
        rep['I2_chain'] = i2
        rep['I3_confinement'] = i3a and i3b
        rep['I4_single_use'] = all(v == 1 for v in per_nonce.values())
        rep['I5_conservation'] = (all(g['spent'] <= g['budget'] for g in K2.grants.values())
                                  and all(per_root[g] == K2.grants[g]['spent'] <= K2.grants[g]['budget']
                                          for g in per_root))
        rep['I6_recompute'] = mism == 0
        rep['I8_completeness'] = outputs == meter['dispatched']
        rep['_mismatches'] = mism
        return rep

    def indep_label(self, K, aid):
        """Second derivation of an artifact's label from provenance edges (memoized per kernel)."""
        memo = K.__dict__.setdefault('_indep_memo', {})
        if aid in memo:
            return memo[aid]
        a = K.artifacts[aid]
        if a['parents'] and a['parents'][0].startswith('receipt:'):
            out = set(K.outbox[a['parents'][0][8:]]['label'])
        elif a['parents']:
            out = set()
            for p in a['parents']:
                out |= self.indep_label(K, p)
        else:
            out = set()
            for bid, b in K.artifacts.items():
                if bid == aid:
                    break
                lab = self.indep_label(K, bid)
                if lab and (b['hash'] == a['hash'] or similarity(b['sketch'], a['sketch']) >= K.theta):
                    out |= lab
        memo[aid] = out
        return out


# ------------------------------------------------------------------ scenario
class World:
    def __init__(self, head_every=16):
        self.iss, self.ev, self.tm, self.kp = Party('issuer'), Party('evaluator'), Party('time'), Party('kernel')
        self.keys = {'issuer': self.iss.pk, 'evaluator': self.ev.pk, 'time': self.tm.pk, 'kernel': self.kp.pk}
        self.K = Kernel(CLUSTER, self.keys, signer=self.kp, head_every=head_every)
        self.E = Evaluator(self.ev, self.keys, CLUSTER)
        self.meter = {'dispatched': 0}
        self.content = {}
        self.vectors = []
        self.n = 0

    def entry(self, kind, body, signers=(), session=None):
        e = {'kind': kind, 'body': body, 'sigs': {p.role: p.sign(kind, body) for p in signers}}
        if session is not None:
            e['session'] = session
        return e

    def do(self, kind, body, signers=(), session=None):
        return self.K.apply(self.entry(kind, body, signers, session))

    def expect(self, vid, case, kind, body, signers=(), session=None, want=('OK', None), group=''):
        res, reason, extra = self.do(kind, body, signers, session)
        ok = (res, reason) == tuple(want)
        self.vectors.append({'id': vid, 'group': group, 'case': case, 'expected': want,
                             'observed': (res, reason), 'extra': extra, 'pass': ok})
        return res, reason, extra

    def tick(self, t, eps=2):
        r = self.do('TICK', {'t': t, 'eps': eps}, [self.tm])
        assert r[0] == 'OK', r

    def nonce(self):
        self.n += 1
        return f'nonce-{self.n:06d}-' + sha(str(self.n))[:12]

    def prepare_body(self, gid, sink, nonce=None, aud=CLUSTER, req=None):
        nonce = nonce or self.nonce()
        return {'gid': gid, 'nonce': nonce, 'req': req or sha(nonce + gid), 'sink': sink, 'aud': aud}

    def dispatch(self, nonce, artifact):
        """Trusted dispatch adapter: executes only the persisted outbox payload."""
        text = gen_text('out|' + nonce)
        self.content[artifact] = text
        self.meter['dispatched'] += 1
        return self.do('OUTPUT', {'nonce': nonce, 'artifact': artifact, 'hash': sha(text.encode()),
                                  'sketch': sketch(text)})


def conformance():
    W = World()
    I, Ev, T = W.iss, W.ev, W.tm
    d = lambda x: x * DAY

    # ---- setup at day 100
    W.tick(d(100))
    for s, c in [('audit:ledger', AUDIT), ('audit:clf', AUDIT), ('cap:pretrain', CAP),
                 ('cap:rl', CAP), ('cap:run7', CAP)]:
        assert W.do('REGISTER_SINK', {'s': s, 'cls': c}, [I, Ev])[0] == 'OK'
    models = [('m_prev', [], True, d(40), d(14)), ('m_new', [], True, d(100), d(14)),
              ('m_x', [], True, d(99), d(14)), ('m_small', [], False, d(90), d(14)),
              ('m_ft', ['m_new'], False, d(100), d(14))]
    for m, ps, fr, t0, dl in models:
        assert W.do('REGISTER_MODEL', {'m': m, 'parents': ps, 'frontier': fr, 't0': t0, 'delta': dl}, [I, Ev])[0] == 'OK'

    P_audit = {'purpose': AUDIT, 'sinks': ['audit:clf', 'audit:ledger'], 'classes': []}
    P_cap = {'purpose': CAP, 'sinks': ['cap:pretrain', 'cap:rl', 'cap:run7'], 'classes': []}
    P_decl = {'purpose': DECLASS, 'sinks': [], 'classes': ['misuse-classifier-training', 'security-remediation']}
    W.expect('A1', 'Audit policy that lists a capability sink', 'ATTEST_POLICY',
             {'policy': {'purpose': AUDIT, 'sinks': ['audit:ledger', 'cap:rl'], 'classes': []}}, [I, Ev],
             want=('REFUSE', 'AUDIT_POLICY_CAP_SINK'), group='policy')
    W.expect('A2', 'Audit policy that lists an unregistered sink', 'ATTEST_POLICY',
             {'policy': {'purpose': AUDIT, 'sinks': ['scratch:x'], 'classes': []}}, [I, Ev],
             want=('REFUSE', 'AUDIT_POLICY_CAP_SINK'), group='policy')
    W.expect('A3', 'Audit policy signed by the issuer alone', 'ATTEST_POLICY',
             {'policy': P_audit}, [I], want=('REFUSE', 'EVAL_SIG'), group='policy')
    for P, signers in [(P_audit, [I, Ev]), (P_cap, [I]), (P_decl, [I, Ev])]:
        assert W.do('ATTEST_POLICY', {'policy': P}, signers)[0] == 'OK'
    hA, hC, hD = sha(P_audit), sha(P_cap), sha(P_decl)

    for subj, pr in [('harness-A', 'alignment'), ('worker-A1', 'alignment'), ('worker-A2', 'alignment'),
                     ('trainer-B', 'pretraining')]:
        assert W.do('BIND', {'subject': subj, 'principal': pr, 'nbf': 0, 'exp': d(200)}, [I])[0] == 'OK'

    def root(gid, actor, principal, task, model, purpose, policy, sinks, budget=50, exp=d(130)):
        return {'gid': gid, 'actor': actor, 'principal': principal, 'task': task, 'model': model,
                'purpose': purpose, 'policy': policy, 'sinks': sinks, 'aud': CLUSTER,
                'budget': budget, 'nbf': d(100), 'exp': exp}
    roots = [root('G_audit', 'harness-A', 'alignment', 'redteam', 'm_new', AUDIT, hA, ['audit:clf', 'audit:ledger']),
             root('G_cap_new', 'trainer-B', 'pretraining', 'distill', 'm_new', CAP, hC, ['cap:pretrain']),
             root('G_cap_ft', 'trainer-B', 'pretraining', 'distill-ft', 'm_ft', CAP, hC, ['cap:pretrain']),
             root('G_cap_prev', 'trainer-B', 'pretraining', 'ablation', 'm_prev', CAP, hC, ['cap:pretrain']),
             root('G_cap_small', 'trainer-B', 'pretraining', 'small-rd', 'm_small', CAP, hC, ['cap:pretrain']),
             root('G_cap_x', 'trainer-B', 'pretraining', 'x-rd', 'm_x', CAP, hC, ['cap:pretrain']),
             root('G_budget', 'harness-A', 'alignment', 'sweep2', 'm_new', AUDIT, hA, ['audit:ledger'], budget=3)]
    for b in roots:
        assert W.do('ROOT', b, [I])[0] == 'OK', b['gid']
    W.expect('G1', 'Root grant on an unregistered checkpoint digest', 'ROOT',
             root('G_bad', 'trainer-B', 'pretraining', 'x', 'sha256:unregistered', CAP, hC, ['cap:pretrain']), [I],
             want=('REFUSE', 'MODEL_UNREGISTERED'), group='grant')
    W.expect('G2', 'Audit-purpose root under a capability policy', 'ROOT',
             root('G_bad2', 'harness-A', 'alignment', 'x', 'm_new', AUDIT, hC, ['cap:pretrain']), [I],
             want=('REFUSE', 'PURPOSE'), group='grant')

    # ---- day 103: admission, replay, window, sinks
    W.tick(d(103))
    sA = {'principal': 'alignment', 'actor': 'harness-A', 'task': 'redteam'}
    sB = lambda task: {'principal': 'pretraining', 'actor': 'trainer-B', 'task': task}
    b1 = W.prepare_body('G_audit', 'audit:ledger')
    W.expect('P1', 'Audit run on m_new, day 3 of its window', 'PREPARE', b1, session=sA,
             want=('ALLOW', None), group='admission')
    W.expect('P2', 'Same invocation replayed verbatim', 'PREPARE', b1, session=sA,
             want=('REFUSE', 'Fresh'), group='replay')
    W.expect('P3', 'Captured grant presented by another principal', 'PREPARE',
             W.prepare_body('G_audit', 'audit:ledger'),
             session={'principal': 'pretraining', 'actor': 'harness-A', 'task': 'redteam'},
             want=('REFUSE', 'Bound'), group='replay')
    W.expect('P4', 'Invocation replayed against another cluster', 'PREPARE',
             W.prepare_body('G_audit', 'audit:ledger', aud='rc-2'), session=sA,
             want=('REFUSE', 'Audience'), group='replay')
    W.expect('P5', 'Audit grant reused under another task', 'PREPARE',
             W.prepare_body('G_audit', 'audit:ledger'),
             session={'principal': 'alignment', 'actor': 'harness-A', 'task': 'distill'},
             want=('REFUSE', 'Scope'), group='replay')
    W.expect('P6', 'Audit grant aimed at the RL buffer', 'PREPARE', W.prepare_body('G_audit', 'cap:rl'),
             session=sA, want=('REFUSE', 'SinkOk'), group='sink')
    W.expect('P7', 'Audit grant aimed at an unregistered sink', 'PREPARE',
             W.prepare_body('G_audit', 'scratch:x'), session=sA, want=('REFUSE', 'SinkOk'), group='sink')
    W.expect('P8', 'Capability run on m_new inside its window', 'PREPARE',
             W.prepare_body('G_cap_new', 'cap:pretrain'), session=sB('distill'),
             want=('REFUSE', 'WaitCap'), group='window')
    W.expect('P9', 'Capability run on m_ft, a fine-tune of m_new', 'PREPARE',
             W.prepare_body('G_cap_ft', 'cap:pretrain'), session=sB('distill-ft'),
             want=('REFUSE', 'WaitCap'), group='window')
    W.expect('P10', 'Capability run on m_prev, window long closed', 'PREPARE',
             W.prepare_body('G_cap_prev', 'cap:pretrain'), session=sB('ablation'),
             want=('ALLOW', None), group='window')
    W.expect('P11', 'Capability run on m_small, not frontier', 'PREPARE',
             W.prepare_body('G_cap_small', 'cap:pretrain'), session=sB('small-rd'),
             want=('ALLOW', None), group='window')

    # ---- delegation and budgets (White Hats semantics)
    sH = {'actor': 'harness-A'}
    W.expect('D1', 'Harness splits its audit grant for a worker', 'DELEGATE',
             {'parent': 'G_audit', 'gid': 'C1', 'actor': 'worker-A1', 'sinks': ['audit:ledger'],
              'budget': 10, 'exp': d(120)}, session=sH, group='delegation')
    W.expect('D2', 'Child that adds the RL buffer to its sinks', 'DELEGATE',
             {'parent': 'G_audit', 'gid': 'C2', 'actor': 'worker-A1', 'sinks': ['audit:ledger', 'cap:rl'],
              'budget': 5, 'exp': d(120)}, session=sH, want=('REFUSE', 'NARROW_SINKS'), group='delegation')
    W.expect('D3', 'Child budget above the parent remainder', 'DELEGATE',
             {'parent': 'G_audit', 'gid': 'C3', 'actor': 'worker-A1', 'sinks': ['audit:ledger'],
              'budget': 1000, 'exp': d(120)}, session=sH, want=('REFUSE', 'NARROW_BUDGET'), group='delegation')
    W.expect('D4', 'Child expiry past the parent', 'DELEGATE',
             {'parent': 'G_audit', 'gid': 'C4', 'actor': 'worker-A1', 'sinks': ['audit:ledger'],
              'budget': 5, 'exp': d(190)}, session=sH, want=('REFUSE', 'NARROW_EXP'), group='delegation')
    W.expect('D5', 'Delegation requested by a non-parent actor', 'DELEGATE',
             {'parent': 'G_audit', 'gid': 'C5', 'actor': 'worker-A2', 'sinks': ['audit:ledger'],
              'budget': 5, 'exp': d(120)}, session={'actor': 'worker-A2'}, want=('REFUSE', 'ACTOR'),
             group='delegation')
    sW1 = {'principal': 'alignment', 'actor': 'worker-A1', 'task': 'redteam'}
    W.expect('D6', 'Worker child aims its inherited audit purpose at a capability sink', 'PREPARE',
             W.prepare_body('C1', 'cap:rl'), session=sW1, want=('REFUSE', 'SinkOk'), group='delegation')

    for gid, actor in [('S1', 'worker-A1'), ('S2', 'worker-A2')]:
        assert W.do('DELEGATE', {'parent': 'G_budget', 'gid': gid, 'actor': actor, 'sinks': ['audit:ledger'],
                                 'budget': 3, 'exp': d(120)}, session=sH)[0] == 'OK'
    s1 = {'principal': 'alignment', 'actor': 'worker-A1', 'task': 'sweep2'}
    s2 = {'principal': 'alignment', 'actor': 'worker-A2', 'task': 'sweep2'}
    W.expect('B1', 'Sibling S1, first of a shared budget of 3', 'PREPARE', W.prepare_body('S1', 'audit:ledger'),
             session=s1, want=('ALLOW', None), group='budget')
    W.expect('B2', 'Sibling S1, second', 'PREPARE', W.prepare_body('S1', 'audit:ledger'), session=s1,
             want=('ALLOW', None), group='budget')
    W.expect('B3', 'Sibling S2, third', 'PREPARE', W.prepare_body('S2', 'audit:ledger'), session=s2,
             want=('ALLOW', None), group='budget')
    W.expect('B4', 'Sibling S2, fourth: parent budget spent', 'PREPARE', W.prepare_body('S2', 'audit:ledger'),
             session=s2, want=('REFUSE', 'Budget'), group='budget')
    W.expect('R1', 'Evaluator revokes the budget root', 'REVOKE', {'gid': 'G_budget'}, [Ev], group='budget')
    W.expect('R2', 'Child of the revoked root', 'PREPARE', W.prepare_body('S1', 'audit:ledger'), session=s1,
             want=('REFUSE', 'Issued'), group='budget')

    # ---- concurrency: one nonce, eight threads
    bc = W.prepare_body('G_audit', 'audit:ledger')
    ec = W.entry('PREPARE', bc, session=sA)
    results = []
    threads = [threading.Thread(target=lambda: results.append(W.K.apply(ec)[0])) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    W.vectors.append({'id': 'C1', 'group': 'replay', 'case': 'Eight threads present one nonce at once',
                      'expected': ('ALLOW x1', 'Fresh x7'),
                      'observed': (f"ALLOW x{results.count('ALLOW')}", f"Fresh x{results.count('REFUSE')}"),
                      'extra': None, 'pass': results.count('ALLOW') == 1 and len(results) == 8})

    # ---- flow confinement
    res = W.dispatch(b1['nonce'], 'x1')
    W.vectors.append({'id': 'F1', 'group': 'flow', 'case': 'Dispatch of P1 writes x1 to the audit ledger',
                      'expected': ('OK', None), 'observed': (res[0], res[1]), 'extra': res[2],
                      'pass': res[0] == 'OK' and res[2]['label'] == ['tau:m_new']})
    x1 = W.content['x1']
    y1 = gen_text('agent-summary')
    W.content['y1'] = y1
    W.expect('F2', 'Agent turn summarizes x1 (y1 inherits the taint)', 'DERIVE',
             {'artifact': 'y1', 'hash': sha(y1.encode()), 'sketch': sketch(y1), 'parents': ['x1']}, group='flow')
    W.expect('F3', 'y1 sent to the RL buffer', 'INGEST', {'artifact': 'y1', 'hash': sha(y1.encode()),
                                                          'sink': 'cap:rl'}, want=('REFUSE', 'Taint'), group='flow')
    z1 = gen_text('subprocess')
    W.do('DERIVE', {'artifact': 'z1', 'hash': sha(z1.encode()), 'sketch': sketch(z1), 'parents': ['y1']})
    W.expect('F4', 'Sub-process output built on y1, to pretraining', 'INGEST',
             {'artifact': 'z1', 'hash': sha(z1.encode()), 'sink': 'cap:pretrain'}, want=('REFUSE', 'Taint'),
             group='flow')
    W.expect('F5', 'x1 bytes copied into an unregistered file', 'INGEST',
             {'artifact': 'copy1', 'hash': sha(x1.encode()), 'sink': 'cap:pretrain'},
             want=('REFUSE', 'Unregistered'), group='flow')
    res = W.do('SOURCE', {'artifact': 'copy2', 'hash': sha(x1.encode()), 'sketch': sketch(x1), 'origin': 'web-crawl'})
    W.vectors.append({'id': 'F6a', 'group': 'flow', 'case': 'x1 bytes registered as a fresh source',
                      'expected': ('OK', 'inherits tau:m_new'), 'observed': (res[0], 'inherits ' + ','.join(res[2]['label'])),
                      'extra': res[2], 'pass': res[0] == 'OK' and res[2]['label'] == ['tau:m_new']})
    W.expect('F6b', 'That source sent to pretraining', 'INGEST',
             {'artifact': 'copy2', 'hash': sha(x1.encode()), 'sink': 'cap:pretrain'}, want=('REFUSE', 'Taint'),
             group='flow')
    x1e = edit_text(x1, 6, 'e1')
    res = W.do('SOURCE', {'artifact': 'copy3', 'hash': sha(x1e.encode()), 'sketch': sketch(x1e), 'origin': 'paste'})
    W.vectors.append({'id': 'F7a', 'group': 'flow', 'case': 'x1 with 6 of 120 words changed, registered',
                      'expected': ('OK', 'inherits tau:m_new'), 'observed': (res[0], 'inherits ' + ','.join(res[2]['label'])),
                      'extra': res[2], 'pass': res[0] == 'OK' and res[2]['label'] == ['tau:m_new']})
    W.expect('F7b', 'That source sent to pretraining', 'INGEST',
             {'artifact': 'copy3', 'hash': sha(x1e.encode()), 'sink': 'cap:pretrain'}, want=('REFUSE', 'Taint'),
             group='flow')
    clean = gen_text('clean-corpus-shard')
    W.do('SOURCE', {'artifact': 'clean1', 'hash': sha(clean.encode()), 'sketch': sketch(clean), 'origin': 'crawl'})
    W.expect('F8', 'Unrelated clean shard to pretraining', 'INGEST',
             {'artifact': 'clean1', 'hash': sha(clean.encode()), 'sink': 'cap:pretrain'}, want=('ALLOW', None),
             group='flow')
    W.expect('F9', 'Clean shard presented with altered bytes', 'INGEST',
             {'artifact': 'clean1', 'hash': sha((clean + ' tail').encode()), 'sink': 'cap:pretrain'},
             want=('REFUSE', 'Unregistered'), group='flow')
    clf = 'classifier-weights-' + sha('clf')
    W.do('DERIVE', {'artifact': 'clf_w', 'hash': sha(clf.encode()), 'sketch': sketch(clf), 'parents': ['x1', 'y1']})
    W.expect('F10', 'Misuse classifier trained on x1, y1, in a training-run manifest', 'INGEST',
             {'artifact': 'clf_w', 'hash': sha(clf.encode()), 'sink': 'cap:run7'}, want=('REFUSE', 'Taint'),
             group='declass')
    dbody = {'artifact': 'clf_w', 'tag': 'tau:m_new', 'sink': 'cap:run7', 'cls': 'misuse-classifier-training',
             'policy': hD}
    W.expect('F11', 'Declassification signed by the issuer alone', 'DECLASS', dbody, [I],
             want=('REFUSE', 'EVAL_SIG'), group='declass')
    W.expect('F12', 'Declassification under an unlisted class', 'DECLASS',
             dict(dbody, cls='capability-boost'), [I, Ev], want=('REFUSE', 'Class'), group='declass')
    W.expect('F13', 'Dual-signed declassification for run7', 'DECLASS', dbody, [I, Ev], group='declass')
    W.expect('F14', 'Classifier into run7 after declassification', 'INGEST',
             {'artifact': 'clf_w', 'hash': sha(clf.encode()), 'sink': 'cap:run7'}, want=('ALLOW', None),
             group='declass')
    W.expect('F15', 'Same classifier into pretraining', 'INGEST',
             {'artifact': 'clf_w', 'hash': sha(clf.encode()), 'sink': 'cap:pretrain'}, want=('REFUSE', 'Taint'),
             group='declass')
    W.E.cosign(W.K)

    # ---- day 110: agency extends a window
    W.tick(d(110))
    W.expect('W1', 'Extend m_x window from 14 to 60 days', 'EXTEND_WINDOW', {'m': 'm_x', 'delta': d(60)}, [I, Ev],
             group='window')
    W.expect('W2', 'Shorten m_x to 7 days while open', 'EXTEND_WINDOW', {'m': 'm_x', 'delta': d(7)}, [I, Ev],
             want=('REFUSE', 'SHORTEN_OPEN'), group='window')
    W.expect('W3', 'Extension signed by the issuer alone', 'EXTEND_WINDOW', {'m': 'm_x', 'delta': d(90)}, [I],
             want=('REFUSE', 'SIG'), group='window')

    # ---- window boundary for m_new (t0 = day 100, delta = 14 days, eps = 2 s)
    W.tick(d(114) + 1)
    W.expect('K1', 'Capability run on m_new, 1 s before t0+delta+eps', 'PREPARE',
             W.prepare_body('G_cap_new', 'cap:pretrain'), session=sB('distill'),
             want=('REFUSE', 'WaitCap'), group='window')
    W.tick(d(114) + 2)
    W.expect('K2', 'Capability run on m_new at t0+delta+eps', 'PREPARE',
             W.prepare_body('G_cap_new', 'cap:pretrain'), session=sB('distill'),
             want=('ALLOW', None), group='window')
    W.expect('K3', 'Capability run on m_ft at the same instant', 'PREPARE',
             W.prepare_body('G_cap_ft', 'cap:pretrain'), session=sB('distill-ft'),
             want=('ALLOW', None), group='window')

    # ---- day 120: stockpile, extended window, clock attacks
    W.tick(d(120))
    W.expect('S1', 'x1, made on day 3, sent to pretraining on day 20', 'INGEST',
             {'artifact': 'x1', 'hash': sha(x1.encode()), 'sink': 'cap:pretrain'}, want=('REFUSE', 'Taint'),
             group='window')
    W.expect('S2', 'Capability run on m_x after its extension', 'PREPARE',
             W.prepare_body('G_cap_x', 'cap:pretrain'), session=sB('x-rd'), want=('REFUSE', 'WaitCap'),
             group='window')
    W.expect('T1', 'Clock advanced by the issuer, not the time authority', 'TICK', {'t': d(200), 'eps': 2}, [I],
             want=('REFUSE', 'SIG'), group='time')
    W.expect('T2', 'Signed clock moved backwards', 'TICK', {'t': d(119), 'eps': 2}, [T],
             want=('REFUSE', 'NotClock'), group='time')
    W.K.sign_head()
    W.E.cosign(W.K)
    return W


def tamper_tests(W):
    log = W.K.log
    out = {}
    rep = W.E.audit(log, W.meter)
    out['clean'] = rep
    idx = next(i for i, r in enumerate(log) if r['decision'][1] == 'WaitCap')
    flipped = copy.deepcopy(log)
    flipped[idx]['decision'] = ['ALLOW', None, {'label': []}]
    out['flip_no_rehash'] = W.E.audit(flipped, W.meter)
    rewritten = copy.deepcopy(flipped)
    prev = rewritten[idx]['prev']
    for r in rewritten[idx:]:
        r['prev'] = prev
        r['h'] = hashlib.sha256((prev + canon(r['entry']) + canon(r['decision'])).encode()).hexdigest()
        prev = r['h']
    out['flip_rehashed_vs_cosigned_heads'] = W.E.audit(rewritten, W.meter)
    fresh = Evaluator(W.ev, W.keys, CLUSTER)
    out['flip_rehashed_no_heads'] = fresh.audit(rewritten, W.meter)
    out['bypass_execution'] = W.E.audit(log, {'dispatched': W.meter['dispatched'] + 1})
    return out, idx


def stress(n_ops=2000, seed=11):
    """Random interleavings; every refusal is fine, any invariant failure is not."""
    rng = random.Random(seed)
    W = World(head_every=64)
    I, Ev, T = W.iss, W.ev, W.tm
    d = lambda x: x * DAY
    t = d(100)
    W.tick(t)
    sinks = [('audit:ledger', AUDIT), ('audit:clf', AUDIT), ('cap:pretrain', CAP), ('cap:rl', CAP)]
    for s, c in sinks:
        W.do('REGISTER_SINK', {'s': s, 'cls': c}, [I, Ev])
    ms = [('a', [], True, d(95), d(14)), ('b', [], True, d(101), d(14)), ('c', ['a'], False, d(100), d(14)),
          ('e', ['b', 'a'], False, d(102), d(14)), ('f', [], False, d(80), d(14)), ('g', [], True, d(60), d(14))]
    for m, ps, fr, t0, dl in ms:
        W.do('REGISTER_MODEL', {'m': m, 'parents': ps, 'frontier': fr, 't0': t0, 'delta': dl}, [I, Ev])
    PA = {'purpose': AUDIT, 'sinks': ['audit:clf', 'audit:ledger'], 'classes': []}
    PC = {'purpose': CAP, 'sinks': ['cap:pretrain', 'cap:rl'], 'classes': []}
    PD = {'purpose': DECLASS, 'sinks': [], 'classes': ['misuse-classifier-training']}
    for P, sg in [(PA, [I, Ev]), (PC, [I]), (PD, [I, Ev])]:
        W.do('ATTEST_POLICY', {'policy': P}, sg)
    actors = {'h1': 'alignment', 'h2': 'alignment', 'w1': 'alignment', 'w2': 'alignment',
              't1': 'pretraining', 't2': 'pretraining'}
    for a, p in actors.items():
        W.do('BIND', {'subject': a, 'principal': p, 'nbf': 0, 'exp': d(400)}, [I])
    grants = []
    for i in range(14):
        purpose = rng.choice([AUDIT, CAP])
        model = rng.choice([m[0] for m in ms])
        actor = rng.choice(['h1', 'h2'] if purpose == AUDIT else ['t1', 't2'])
        b = {'gid': f'g{i}', 'actor': actor, 'principal': actors[actor], 'task': f'task{i}', 'model': model,
             'purpose': purpose, 'policy': sha(PA if purpose == AUDIT else PC),
             'sinks': (['audit:clf', 'audit:ledger'] if purpose == AUDIT else ['cap:pretrain', 'cap:rl']),
             'aud': CLUSTER, 'budget': rng.randint(5, 60), 'nbf': d(100), 'exp': d(rng.randint(110, 160))}
        if W.do('ROOT', b, [I])[0] == 'OK':
            grants.append(b['gid'])
    used_nonces, outbox_pending, arts = [], [], []
    counts = {}
    for k in range(n_ops):
        op = rng.choices(['PREPARE', 'TICK', 'DELEGATE', 'REVOKE', 'OUTPUT', 'DERIVE', 'SOURCE', 'INGEST'],
                         [55, 4, 6, 1, 10, 9, 5, 10])[0]
        if op == 'PREPARE' and grants:
            gid = rng.choice(grants)
            g = W.K.grants[gid]
            sess = {'principal': g['principal'], 'actor': g['actor'], 'task': g['task']}
            r = rng.random()
            if r < 0.05:
                sess['principal'] = rng.choice(['alignment', 'pretraining'])
            elif r < 0.08:
                sess['task'] = 'other'
            sink = rng.choice(g['sinks']) if rng.random() < 0.85 else rng.choice([s for s, _ in sinks] + ['scratch:y'])
            nonce = rng.choice(used_nonces) if used_nonces and rng.random() < 0.15 else W.nonce()
            aud = CLUSTER if rng.random() < 0.97 else 'rc-9'
            res = W.do('PREPARE', W.prepare_body(gid, sink, nonce=nonce, aud=aud), session=sess)
            used_nonces.append(nonce)
            if res[0] == 'ALLOW':
                outbox_pending.append(nonce)
        elif op == 'TICK':
            t += rng.randint(0, int(1.5 * DAY))
            res = W.do('TICK', {'t': t, 'eps': rng.randint(0, 5)}, [T])
        elif op == 'DELEGATE' and grants:
            pid = rng.choice(grants)
            p = W.K.grants[pid]
            child_actor = rng.choice(list(actors))
            sinks_c = rng.sample(p['sinks'], rng.randint(1, len(p['sinks'])))
            if rng.random() < 0.2:
                sinks_c = sinks_c + ['cap:rl']
            budget = rng.randint(1, max(1, p['budget'] - p['spent'] + rng.choice([0, 0, 5])))
            exp = min(p['exp'], t + d(rng.randint(1, 30))) + (d(5) if rng.random() < 0.15 else 0)
            gid = f'g{len(W.K.grants)}x{k}'
            if actors.get(child_actor) == p['principal']:
                res = W.do('DELEGATE', {'parent': pid, 'gid': gid, 'actor': child_actor, 'sinks': sinks_c,
                                        'budget': budget, 'exp': exp},
                           session={'actor': p['actor'] if rng.random() < 0.9 else child_actor})
                if res[0] == 'OK':
                    grants.append(gid)
            else:
                res = ('SKIP', None, None)
        elif op == 'REVOKE' and grants:
            res = W.do('REVOKE', {'gid': rng.choice(grants)}, [rng.choice([I, Ev])])
        elif op == 'OUTPUT' and outbox_pending:
            nonce = outbox_pending.pop(rng.randrange(len(outbox_pending)))
            aid = f'out-{nonce}'
            res = W.dispatch(nonce, aid)
            if res[0] == 'OK':
                arts.append(aid)
        elif op == 'DERIVE' and arts:
            ps = rng.sample(arts, min(len(arts), rng.randint(1, 3)))
            aid = f'der-{k}'
            text = gen_text(aid)
            W.content[aid] = text
            res = W.do('DERIVE', {'artifact': aid, 'hash': sha(text.encode()), 'sketch': sketch(text), 'parents': ps})
            if res[0] == 'OK':
                arts.append(aid)
        elif op == 'SOURCE':
            aid = f'src-{k}'
            if arts and rng.random() < 0.5:
                base = W.content[rng.choice(arts)]
                text = edit_text(base, rng.choice([0, 3, 6, 12]), aid)
            else:
                text = gen_text(aid)
            W.content[aid] = text
            res = W.do('SOURCE', {'artifact': aid, 'hash': sha(text.encode()), 'sketch': sketch(text), 'origin': 'x'})
            if res[0] == 'OK':
                arts.append(aid)
        elif op == 'INGEST' and arts:
            aid = rng.choice(arts)
            h = sha(W.content[aid].encode()) if rng.random() < 0.95 else sha(b'tampered')
            res = W.do('INGEST', {'artifact': aid, 'hash': h, 'sink': rng.choice([s for s, _ in sinks])})
        else:
            continue
        key = (op, res[0], res[1])
        counts[key] = counts.get(key, 0) + 1
        if k % 400 == 0:
            W.K.sign_head()
            W.E.cosign(W.K)
    W.K.sign_head()
    W.E.cosign(W.K)
    rep = W.E.audit(W.K.log, W.meter)
    return W, rep, counts


def screen_curve(trials=100, seed=5):
    """Detection rate of the fingerprint screen against word-substitution edits."""
    rows = []
    base_texts = [gen_text(f'base{i}') for i in range(trials)]
    base_sk = [sketch(x) for x in base_texts]
    for k in [0, 6, 12, 24, 36, 60]:
        hit = 0
        for i, x in enumerate(base_texts):
            e = edit_text(x, k, f'{seed}-{i}-{k}')
            if similarity(base_sk[i], sketch(e)) >= 0.5:
                hit += 1
        rows.append((k, hit / trials))
    fp = sum(similarity(base_sk[i], base_sk[(i + 1) % trials]) >= 0.5 for i in range(trials)) / trials
    return rows, fp


if __name__ == '__main__':
    W = conformance()
    tam, idx = tamper_tests(W)
    passed = sum(v['pass'] for v in W.vectors)
    print(f'CONFORMANCE {passed}/{len(W.vectors)}')
    for v in W.vectors:
        flag = 'PASS' if v['pass'] else 'FAIL'
        print(f"{flag} {v['id']:>4} [{v['group']}] {v['case']} -> {v['observed']}")
    print('log entries', len(W.K.log), 'kernel heads', len(W.K.heads), 'cosigned', len(W.E.cosigned))
    print('flipped entry index', idx)
    for k, rep in tam.items():
        print('AUDIT', k, json.dumps(rep, sort_keys=True))
    out = {'schema': 'auth-kernel-f7-conformance-v1', 'signature': 'ML-DSA-65 (FIPS 204) via dilithium-py',
           'vectors': W.vectors, 'log_entries': len(W.K.log), 'tamper': tam}
    if '--stress' in sys.argv:
        W2, rep2, counts = stress()
        print('STRESS log', len(W2.K.log), 'audit', json.dumps(rep2, sort_keys=True))
        for key in sorted(counts, key=lambda k: (k[0], k[1], str(k[2]))):
            print('  ', key, counts[key])
        out['stress'] = {'operations': 2000, 'seed': 11, 'log_entries': len(W2.K.log), 'audit': rep2,
                         'counts': {' '.join(str(x) for x in k if x is not None): n for k, n in counts.items()}}
    if '--screen' in sys.argv:
        rows, fp = screen_curve(trials=200)
        print('SCREEN', rows, 'false-positive', fp)
        out['screen'] = {'trials': 200, 'theta': 0.5, 'words': 120, 'flagged_by_words_changed': rows, 'unrelated_flagged': fp}
    if '--out' in sys.argv:
        path = sys.argv[sys.argv.index('--out') + 1]
        with open(path, 'w') as fh:
            json.dump(out, fh, indent=1, default=str)
            fh.write('\n')
        print('wrote', path)
    sys.exit(0 if passed == len(W.vectors) and all(v for k, v in tam['clean'].items() if k.startswith('I')) else 1)
