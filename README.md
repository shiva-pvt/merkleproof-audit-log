# MerkleProof Audit Log

<p align="left">
  <img src="https://img.shields.io/badge/Domain-Cryptography_%26_Compliance-8B5CF6?style=flat-square" alt="Crypto"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square" alt="Python"/>
  <img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT"/>
</p>

**MerkleProof** is a tamper-evident append-only audit ledger using domain-separated **SHA-256 Merkle trees** (`0x00` leaves, `0x01` internal nodes) to generate and verify compact $O(\log n)$ inclusion proofs.

```mermaid
flowchart BT
  L0["0x00 || Event 0"] --> N01["0x01 || H0 || H1"]
  L1["0x00 || Event 1"] --> N01
  L2["0x00 || Event 2"] --> N22["0x01 || H2 || H2"]
  N01 --> Root["Merkle Root Hash"]
  N22 --> Root
```

## Quickstart

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
