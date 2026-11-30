"""F7 separation profile: conformance vectors, evaluator audits and a seeded random run.

The reference model signs every act with ML-DSA-65 through dilithium-py. The
f7-profile workflow installs it. Where it is absent this module skips itself,
so the White Hats unittest job runs exactly as before.
"""
import importlib.util
import unittest

if importlib.util.find_spec('dilithium_py') is None:
    raise unittest.SkipTest('dilithium-py is not installed; .github/workflows/f7-profile.yml installs it')

import f7_reference_model as f7

INVARIANTS = ('I1_window', 'I2_chain', 'I3_confinement', 'I4_single_use',
              'I5_conservation', 'I6_recompute', 'I7_integrity', 'I8_completeness')


class FootnoteSevenProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = f7.conformance()
        cls.tamper, _ = f7.tamper_tests(cls.world)

    def assertHolds(self, rep, names):
        for name in names:
            self.assertTrue(rep[name], name)

    def test_every_vector_decides_as_specified(self):
        vectors = self.world.vectors
        self.assertEqual(len(vectors), 56)
        self.assertEqual([v['id'] for v in vectors if v['observed'] != v['expected']], [])

    def test_clean_log_holds_all_eight_invariants(self):
        rep = self.tamper['clean']
        self.assertHolds(rep, INVARIANTS)
        self.assertEqual(rep['_mismatches'], 0)

    def test_flipped_refusal_fails_recompute_and_integrity(self):
        rep = self.tamper['flip_no_rehash']
        self.assertFalse(rep['I6_recompute'])
        self.assertFalse(rep['I7_integrity'])

    def test_rehashed_rewrite_contradicts_the_countersigned_heads(self):
        rep = self.tamper['flip_rehashed_vs_cosigned_heads']
        self.assertFalse(rep['I7_integrity'])
        self.assertFalse(rep['I6_recompute'])

    def test_rewrite_shown_without_heads_still_fails_recompute(self):
        rep = self.tamper['flip_rehashed_no_heads']
        self.assertTrue(rep['I7_integrity'])
        self.assertFalse(rep['I6_recompute'])

    def test_execution_outside_the_outbox_fails_completeness_only(self):
        rep = self.tamper['bypass_execution']
        self.assertFalse(rep['I8_completeness'])
        self.assertHolds(rep, INVARIANTS[:-1])

    def test_seeded_random_run_keeps_every_invariant(self):
        _, rep, counts = f7.stress(n_ops=400, seed=11)
        self.assertHolds(rep, INVARIANTS)
        self.assertEqual(rep['_mismatches'], 0)
        admitted = sum(n for (op, verdict, _), n in counts.items() if op == 'PREPARE' and verdict == 'ALLOW')
        refused = sum(n for (op, verdict, _), n in counts.items() if op == 'PREPARE' and verdict == 'REFUSE')
        self.assertGreater(admitted, 0)
        self.assertGreater(refused, 0)


if __name__ == '__main__':
    unittest.main()
