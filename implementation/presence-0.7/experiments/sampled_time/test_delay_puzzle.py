"""Test production difficulty with a saved known-answer vector. No expensive search in unit tests."""

import base64
import json
from math import comb
import unittest
from unittest.mock import patch

import delay_puzzle as delay
import work_audit as w


class PuzzleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = json.loads((w.HERE / "fixtures/delay-puzzle-v2.json").read_bytes())
        cls.challenge = bytes.fromhex(fixture["challenge"])
        cls.puzzle = fixture["puzzle"]
        cls.seed = bytes.fromhex(fixture["seed"])

    def test_full_difficulty_vector(self):
        self.assertEqual(delay.checked_seed(self.challenge, self.puzzle), self.seed)
        self.assertEqual(len(base64.b64decode(self.puzzle["proof"])), 200)

    def test_challenge_parameters_and_both_proof_halves(self):
        with self.assertRaises(ValueError):
            delay.checked_seed(bytes(32), self.puzzle)
        for patch_value in (
            {"steps": 150_000_000.0},
            {"steps": 1},
            {"proof": ""},
            {"nonce": 0},
        ):
            with self.subTest(patch=patch_value), self.assertRaises(ValueError):
                delay.checked_seed(self.challenge, self.puzzle | patch_value)
        for offset in (10, 115):
            wire = bytearray(base64.b64decode(self.puzzle["proof"]))
            wire[offset] ^= 1
            other = self.puzzle | {"proof": base64.b64encode(wire).decode()}
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                delay.checked_seed(self.challenge, other)

    def test_distinct_samples_and_minimality(self):
        for n, k in [
            (1, 1),
            (36, 35),
            (100, 95),
            (1000, 258),
            (360000, 298),
            (3600000, 299),
        ]:
            bad = (n + 99) // 100
            indices = w.sampled_positions(n, self.seed)
            self.assertEqual(len(set(indices)), k)
            self.assertLessEqual(20 * comb(n - bad, k), comb(n, k))
            self.assertGreater(20 * comb(n - bad, k - 1), comb(n, k - 1))

    def test_archived_work_cannot_satisfy_current_policy(self):
        f = json.loads((w.HERE / "fixtures/work-audit-one.json").read_bytes())
        with self.assertRaises(ValueError):
            w.verify_audit(f["claim"], f["audit"])

    def test_cached_puzzle_and_fresh_work_use_same_draw(self):
        f = json.loads((w.HERE / "fixtures/work-audit-one.json").read_bytes())
        claim = f["claim"]
        # Exercise actual issuance and checking with a small iteration count in this test only.
        with patch.object(delay, "STEPS", 12_000):
            audit = w.build_audit(claim, lambda i: f["audit"]["openings"][i])
            self.assertEqual(w.verify_audit(claim, audit), [0])
            with patch.object(
                delay, "solve", side_effect=AssertionError("unexpected redo")
            ):
                self.assertEqual(
                    audit,
                    w.build_audit(
                        claim,
                        lambda i: f["audit"]["openings"][i],
                        puzzle=audit["puzzle"],
                    ),
                )
            changed = dict(claim, allocation_id="another-edition")
            with self.assertRaises(ValueError):
                w.build_audit(changed, lambda i: None, puzzle=audit["puzzle"])
            for edits in (
                {"openings": []},
                {"claim": "00" * 32},
                {"work_output": "00" * 32},
            ):
                with self.assertRaises(ValueError):
                    w.verify_audit(claim, audit | edits)
        with self.assertRaises(ValueError):
            w.verify_audit(claim, audit)


class EditionEnvelopeTests(unittest.TestCase):
    def test_the_signed_edition_and_allocation_root_are_bound(self):
        import edition_audit as edition
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        signer = Ed25519PrivateKey.generate()
        issuer = signer.public_key().public_bytes_raw().hex()
        trust = {"registry_id": "test-registry", "public_key": issuer}
        body = dict(
            kind="attendance-allocation-v1",
            registry_id=trust["registry_id"],
            work_id="x" * 36,
            allocation_id="test",
            credited_seconds=1,
            nullifiers=["ab" * 32],
            pdf_sha256="ee" * 32,
            scoped_time={"policy": edition.merkle_time.POLICY, "credential": "77" * 32},
        )
        base = {
            "payload": body,
            "signature": signer.sign(edition.canonical(body)).hex(),
        }
        root = "aa" * 32
        audit = {"policy": w.POLICY}
        signature = signer.sign(edition.signed_message(base, root, audit)).hex()
        envelope = dict(
            kind=edition.KIND,
            statement=edition.STATEMENT,
            certificate=base,
            root=root,
            audit=audit,
            signature=signature,
        )
        with patch.object(w, "verify_audit", return_value=[0]) as check:
            self.assertEqual(edition.check_envelope(envelope, trust), 1)
            self.assertEqual(check.call_args.args[0]["issuer"], issuer)
            for changes in (
                {"root": "11" * 32},
                {"statement": "All time audited."},
                {"certificate": dict(base, signature="00" * 64)},
                {"audit": dict(audit, steps=1)},
            ):
                with self.assertRaises(ValueError):
                    edition.check_envelope(envelope | changes, trust)
            with self.assertRaises(ValueError):
                edition.check_envelope(envelope, trust | {"public_key": "11" * 32})
            with self.assertRaises(ValueError):
                edition.check_envelope(
                    envelope, trust | {"scoped_credentials": {issuer: "ff" * 32}}
                )


if __name__ == "__main__":
    unittest.main()
