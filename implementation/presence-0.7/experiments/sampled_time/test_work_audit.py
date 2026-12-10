"""Offline protocol checks. The single-opening fixture contains a genuine timestamp and Noir proof."""

import base64
import copy
import json
from math import comb
import unittest
from unittest.mock import patch

import work_audit as w


class WorkAuditTests(unittest.TestCase):
    def setUp(self):
        fixture = json.loads((w.HERE / "fixtures/work-audit-one.json").read_text())
        self.claim, self.audit = fixture["claim"], fixture["audit"]

    def test_genuine_work_and_opening(self):
        self.assertEqual(w.verify_legacy_audit(self.claim, self.audit), [0])

    def test_fixed_work_vector_and_large_draw(self):
        seed = w.legacy_draw_seed(bytes(32))
        self.assertEqual(seed.hex(), "875a9a4ba13f2f5f88358ff08f472d577d4532aa2d6c7554862314cd21a8c855")
        positions = w.sampled_positions(360000, seed, attempt_budget=w.LEGACY_ATTEMPTS)
        self.assertEqual(positions[:5], [168, 493, 638, 2561, 2646])
        self.assertEqual(len(set(positions)), 596)
        self.assertEqual(positions, sorted(positions))

    def test_budget_bound_is_exact(self):
        for n in [1, 36, 100, 1000, 360000, 3600000]:
            bad = (n + 99) // 100
            k = w.sample_size(n, attempt_budget=w.LEGACY_ATTEMPTS)
            self.assertLessEqual(comb(n - bad, k) * 20 * w.LEGACY_ATTEMPTS, comb(n, k))
            self.assertGreater(comb(n - bad, k - 1) * 20 * w.LEGACY_ATTEMPTS, comb(n, k - 1))

    def test_timing_nonce_difficulty_and_attempt_count_are_not_certificate_inputs(self):
        for name in ["nonce", "requested_at", "seed", "rounds", "attempt_budget"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                w.verify_legacy_audit(self.claim, dict(self.audit, **{name: 1}))
            with self.subTest(claim_field=name), self.assertRaises(ValueError):
                w.verify_legacy_audit(dict(self.claim, **{name: 1}), self.audit)

    def test_rebinding_to_another_claim(self):
        for key in ["issuer", "credential", "work_id", "allocation_id", "pdf_sha256", "root", "markers"]:
            changed = dict(self.claim)
            changed[key] = (
                ["00" * 32] if key == "markers" else "a" * 36 if key == "work_id" else "a" * 64
            )
            with self.subTest(key=key), self.assertRaises(ValueError):
                w.verify_legacy_audit(changed, self.audit)
        self.assertEqual(w.commitment(self.claim), w.commitment(dict(reversed(self.claim.items()))))

    def test_cannot_choose_output_or_skip_or_substitute_openings(self):
        # Isolate the framing checks with the known, independently tested output for this claim.
        with patch.object(w, "legacy_draw_seed", return_value=bytes.fromhex(self.audit["work_output"])):
            for altered in [
                dict(self.audit, work_output="00" * 32),
                dict(self.audit, openings=[]),
                dict(self.audit, openings=self.audit["openings"] * 2),
            ]:
                with self.assertRaises(ValueError):
                    w.verify_legacy_audit(self.claim, altered)
            for field, value in {
                "position": True,
                "leaf": "00" * 32,
                "path": ["00" * 32],
                "signature": base64.b64encode(bytes(512)).decode(),
                "signed_digest": "11" * 32,
                "proof": base64.b64encode(bytes(32)).decode(),
            }.items():
                altered = copy.deepcopy(self.audit)
                altered["openings"][0][field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    w.verify_legacy_audit(self.claim, altered)


if __name__ == "__main__":
    unittest.main()
