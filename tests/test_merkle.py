"""Unit tests for MerkleProof Audit Log."""

import unittest

from merkleproof.tree import MerkleAuditLog


class TestMerkleAuditLog(unittest.TestCase):
    def test_inclusion_proof_and_tamper_rejection(self) -> None:
        log = MerkleAuditLog()
        events = [
            {"seq": 1, "actor": "alice", "action": "GRANT_ROLE"},
            {"seq": 2, "actor": "bob", "action": "ROTATE_KEY"},
            {"seq": 3, "actor": "carol", "action": "DEPLOY_PROD"},
            {"seq": 4, "actor": "dave", "action": "REVOKE_TOKEN"},
            {"seq": 5, "actor": "erin", "action": "EXPORT_AUDIT"},
        ]
        for ev in events:
            log.append(ev)

        root = log.root_hash
        proof = log.prove(2)
        self.assertTrue(MerkleAuditLog.verify_proof(events[2], proof, root))
        self.assertFalse(
            MerkleAuditLog.verify_proof({"seq": 3, "actor": "carol", "action": "TAMPERED"}, proof, root)
        )

    def test_checkpoint_and_integrity_check(self) -> None:
        log = MerkleAuditLog()
        log.append({"seq": 1, "action": "INIT"})
        log.append({"seq": 2, "action": "COMMIT"})
        checkpoint = log.export_checkpoint()
        self.assertEqual(checkpoint["size"], 2)
        self.assertEqual(checkpoint["root_hash"], log.root_hash)
        self.assertTrue(log.verify_log_integrity())

        log._records[0]["action"] = "ALTERED"
        self.assertFalse(log.verify_log_integrity())

    def test_append_batch_and_length(self) -> None:
        log = MerkleAuditLog()
        indices = log.append_batch([{"seq": 1}, {"seq": 2}, {"seq": 3}])
        self.assertEqual(indices, [0, 1, 2])
        self.assertEqual(len(log), 3)
        self.assertTrue(MerkleAuditLog.verify_proof({"seq": 2}, log.prove(1), log.root_hash))
        self.assertEqual(log.get_record(1), {"seq": 2})
        with self.assertRaises(IndexError):
            log.get_record(99)


if __name__ == "__main__":
    unittest.main()
