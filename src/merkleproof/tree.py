"""Cryptographic SHA-256 Merkle tree and O(log n) inclusion proof verifier."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _hash_leaf(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(b"\x00" + encoded).hexdigest()


def _hash_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


class MerkleAuditLog:
    """Append-only cryptographic audit log supporting compact inclusion proofs."""

    def __init__(self) -> None:
        self._records: list[Any] = []
        self._leaves: list[str] = []

    def append(self, record: Any) -> int:
        idx = len(self._records)
        self._records.append(record)
        self._leaves.append(_hash_leaf(record))
        return idx

    def append_batch(self, records: list[Any]) -> list[int]:
        """Appends multiple records in order and returns their assigned indices."""
        return [self.append(rec) for rec in records]

    def __len__(self) -> int:
        return len(self._records)

    def _levels(self) -> list[list[str]]:
        if not self._leaves:
            return []
        levels: list[list[str]] = [list(self._leaves)]
        while len(levels[-1]) > 1:
            curr = levels[-1]
            nxt: list[str] = []
            for i in range(0, len(curr), 2):
                left = curr[i]
                right = curr[i + 1] if i + 1 < len(curr) else curr[i]
                nxt.append(_hash_node(left, right))
            levels.append(nxt)
        return levels

    @property
    def root_hash(self) -> str:
        levels = self._levels()
        return levels[-1][0] if levels else hashlib.sha256(b"").hexdigest()

    def prove(self, index: int) -> list[tuple[str, str]]:
        """Generates an O(log n) inclusion proof as [(sibling_hash, 'L' | 'R')]."""
        if index < 0 or index >= len(self._leaves):
            raise IndexError(f"Record index {index} out of range")
        levels = self._levels()
        proof: list[tuple[str, str]] = []
        idx = index
        for level in levels[:-1]:
            is_right = idx % 2 == 1
            sibling_idx = idx - 1 if is_right else (idx + 1 if idx + 1 < len(level) else idx)
            proof.append((level[sibling_idx], "L" if is_right else "R"))
            idx //= 2
        return proof

    @staticmethod
    def verify_proof(record: Any, proof: list[tuple[str, str]], expected_root: str) -> bool:
        """Verifies a record against a Merkle root without needing the full log."""
        current = _hash_leaf(record)
        for sibling, side in proof:
            if side == "L":
                current = _hash_node(sibling, current)
            elif side == "R":
                current = _hash_node(current, sibling)
            else:
                raise ValueError(f"Invalid sibling side: {side!r}")
        return current == expected_root

    def export_checkpoint(self) -> dict[str, Any]:
        """Returns a compact signed-ready checkpoint of log size and root hash."""
        return {"size": len(self._leaves), "root_hash": self.root_hash}

    def verify_log_integrity(self) -> bool:
        """Recomputes leaf hashes from stored records to detect in-memory tampering."""
        if len(self._records) != len(self._leaves):
            return False
        return all(_hash_leaf(rec) == leaf for rec, leaf in zip(self._records, self._leaves))

    def get_record(self, index: int) -> Any:
        """Returns the stored record at the given index."""
        if index < 0 or index >= len(self._records):
            raise IndexError(f"Record index {index} out of range")
        return self._records[index]
