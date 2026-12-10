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


if __name__ == "__main__":
    unittest.main()
