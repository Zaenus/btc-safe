# btc-safe

Independent checks, measurements and test vectors for post-quantum Bitcoin,
plus the reference implementation of a shelved witness v3 output-type draft.
The repository is `btc-safe`; the Python package and CLI are `safe-btc`.

> **Research software.** Nothing here is a standard. The witness v3 output type
> in the BIP draft is **not active** on any Bitcoin network: coins sent to a
> mainnet `bc1r` address today can be taken by anyone. The tools default to
> testnet.

Bitcoin's post-quantum design work is happening in the Delving Bitcoin
[PQC output type discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749),
[BIP-360 (P2MR)](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
and [SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md).
This repository does not compete with them. It contributes work that any of
those designs can use.

## What is useful here

### 1. Verification cost of post-quantum signatures

How expensive is it for a node to verify post-quantum signatures, compared
with BIP-340 Schnorr? ML-DSA and SLH-DSA are measured on one pinned core, with
Bitcoin Core's own libsecp256k1 for Schnorr and OpenSSL 3.5 for the rest.
SHRINCS is converted from its published SHA-256 compression counts.

* **Per signature,** no NIST scheme matches Schnorr: ML-DSA-44 costs 3.6x,
  ML-DSA-65 5.5x, SLH-DSA-SHA2-128s 9.7x.
* **Per byte,** every scheme costs less CPU than Schnorr (0.08-0.38x). Blocks
  are limited by weight, so a block full of post-quantum spends needs less
  signature-checking CPU than a block full of Schnorr spends. The cost shows
  up as fewer transactions per block, not as slower validation.
* **For hash-based schemes, the SHA-256 hardware matters.** One Schnorr
  verification is worth about 599 SHA-256 compressions with SHA-NI, 197
  without, and 127 in the SHRINCS spec's figure. Cost arguments in compression
  units should say which yardstick they use.

Notes, data and caveats: [`docs/research/verification-cost.md`](docs/research/verification-cost.md).
Harness: [`tools/bench_verify/`](tools/bench_verify/) (C, reproducible with
one command).

### 2. Independent implementation of pqhd

[pqhd](https://github.com/pqdh/pqhd) derives post-quantum keys (ML-DSA,
SLH-DSA, ML-KEM) from a BIP-39 mnemonic. Its authors noted that its vectors
came from a single implementation. `src/safe_btc/pqhd.py` is a second one,
written from the spec alone: **all 162 published vectors match**. Public keys
were checked in OpenSSL and, for every scheme except ML-KEM-512, in a second
implementation too. The notes also propose a SHRINCS entry for the pqhd
registry ([pqhd issue #7](https://github.com/pqdh/pqhd/issues/7)).

Notes: [`docs/research/pqhd-independent-check.md`](docs/research/pqhd-independent-check.md).
Rerun: `python tools/verify_pqhd_vectors.py`.

### 3. Test vectors checked by independent implementers

The [test vectors](docs/bip/0001-test-vectors.json) for the ML-DSA-65 output
type in the BIP draft: 24 sighash cases, 46 spends (valid, invalid and
upgrade-hook) and 5 invalid addresses. Two outside developers checked them
from the BIP text alone, without reading this code
([issue #2](https://github.com/Zaenus/btc-safe/issues/2)):

* Blackcoin-Dev reproduced all 24 sighashes and verified the valid signatures
  with the pq-crystals reference C code.
* hyperminer wrote a validator from the spending rules and checked every spend
  with pq-crystals and OpenSSL. Over three rounds it agreed with all 46 spends
  without needing a change. Their notes led to clarified rules, 14 more
  edge-case spends and the invalid-address cases.

The vectors are specific to this draft's output format, but the cases they
cover carry over to any proposal that puts ML-DSA in Bitcoin:
non-canonical signature encodings (a wtxid malleability risk), hash type bytes,
FIPS 204 context separation, and SIGHASH_SINGLE edge cases.

## The shelved draft

The [BIP draft](docs/bip/0001-pq-address-format.md) (a personal research draft,
not submitted and not seeking adoption) defines a witness version 3 output
spent with **ML-DSA-65** (FIPS 204):

* Output: `OP_3 <TaggedHash("PQKeyCommit", key_type || pubkey)>`, encoded as a
  **bech32m** address: `bc1r...` (mainnet), `tb1r...` (testnet/signet),
  `bcrt1r...` (regtest).
* Witness: `<signature[||hash_type]> <key_type || pubkey>`, with the signature
  over a BIP-341-style sighash (tag `"PQSighash"`) and FIPS 204 context
  `"bitcoin:pq:tx"`.
* Unlike P2WPKH, a `bc1r` output stays quantum-resistant after its public key
  and signatures are revealed. The hash commitment keeps outputs small; it is
  not what provides security.
* A key type byte lets future soft forks add other signature schemes without
  spending another witness version.

It builds on echelonresearch's earlier
[witness v3 draft](https://delvingbitcoin.org/t/bip-draft-witness-version-3-ml-dsa-65-post-quantum-key-path-spending/2422)
(Delving Bitcoin, April 2026), which introduced the `bc1r` ML-DSA-65 output and
the `"PQSighash"` tag; the BIP lists what differs. It was shelved because the
field is heading elsewhere: post-quantum signatures as script leaves in P2MR
or a Taproot successor, with hash-based schemes such as SHRINCS favoured, not
a new post-quantum-only key-path output.

### Why this matters

Bitcoin's ECDSA and Schnorr signatures (secp256k1) can be broken by Shor's
algorithm on a cryptographically relevant quantum computer (CRQC):

* **Long-exposure attacks** hit keys already on-chain: P2PK, Taproot (the output
  key is in the scriptPubKey), and any address that has been spent from or
  reused, plus bare multisig. That was 7,159,718 BTC (35.6% of supply) at
  block 975,029 on 2026-11-08, per ChainQuery's weekly
  [UTXO-set walk](https://chainquery.com/reports/quantum-exposure).
* **Short-exposure attacks** hit any secp256k1 spend while it waits in the
  mempool, including never-reused P2WPKH.

Migration has to be done **before** a CRQC exists: soft forks take years to
activate, and moving tens of millions of UTXOs takes months of block space.

## Installation

```bash
git clone https://github.com/Zaenus/btc-safe.git
cd btc-safe
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Requires Python 3.10+ and `cryptography` 50 or newer (ML-DSA via OpenSSL).

## Quick start

```bash
safe-btc info                                   # parameters, sizes, status

# New recoverable key (prints a 24-word recovery phrase once, on stderr)
safe-btc generate-key -o my-key.json
safe-btc address --from-key my-key.json          # tb1r...

# Restore / derive more addresses from the phrase
safe-btc generate-key --restore --index 1 -o key-1.json

# Off-chain message signing (separate FIPS 204 context from transactions)
safe-btc sign --key my-key.json --message "hello"
safe-btc verify --address tb1r... --public-key <hex> --signature <hex> --message "hello"

# Classify addresses by quantum exposure and plan recoverable destinations
safe-btc migrate --addresses 1Abc...,bc1p... --mnemonic-file phrase.txt -o plan.json

# Watch the NUMS-key canary (any spend means secp256k1 is broken)
safe-btc canary --poll
```

Building and signing a spend (library):

```python
from safe_btc.keys import generate_key_from_mnemonic
from safe_btc.pq_addresses import compute_commitment, script_pubkey
from safe_btc.psbt import PQPsbt
from safe_btc.transaction import OutPoint, Transaction, TxIn, TxOut

key = generate_key_from_mnemonic(phrase)
utxo = TxOut(100_000, script_pubkey(compute_commitment(key.public_key)))
tx = Transaction(inputs=[TxIn(OutPoint.from_hex_txid(txid, 0))],
                 outputs=[TxOut(98_000, destination_script)])
psbt = PQPsbt.create(tx, [utxo])
psbt.sign_input(0, key)          # computes the sighash itself
psbt.finalize()
signed = psbt.extract()          # checked against the consensus rules
```

## Project structure

```
src/safe_btc/
  pq_signatures.py     ML-DSA-65 (seeded keygen, FIPS 204 contexts)
  pq_addresses.py      commitment, scriptPubKey, bech32m addresses, networks
  segwit_addr.py       BIP-173/350 reference code (vendored)
  transaction.py       tx serialization, BIP-341-style signature message
  consensus.py         reference spending rules and relay policy
  psbt.py              BIP-174 PSBTs with proprietary PQ fields
  keys.py              BIP-39 + hardened derivation, key files (0600)
  pqhd.py              independent implementation of pqhd (PQ keys from a mnemonic)
  wallet.py            exposure classifier, recoverable migration plans
  canary.py            NUMS-key canary with Esplora polling
  wallet_integration/  Electrum file helper, Core RPC, size/fee estimates
  cli.py               command-line interface
docs/
  bip/                 BIP draft + test vectors
  address-format.md    implementer summary
  migration-guide.md   user guide
  research/            signature aggregation, pqhd check + SHRINCS entry, verification cost
tools/
  generate_bip_vectors.py
  verify_pqhd_vectors.py  checks every pqhd vector and public key
  slh_dsa_ref.py          minimal FIPS 205 keygen for cross-checks
  bench_verify/           PQ vs BIP-340 verification benchmark (C, libsecp256k1 + OpenSSL)
tests/                 includes official BIP-341, BIP-350, BIP-85 and pqhd vectors
```

## Status

| Work | Status |
|---|---|
| Verification cost of ML-DSA, SLH-DSA and SHRINCS vs BIP-340 | Done, one machine ([notes](docs/research/verification-cost.md)) |
| Independent check of pqhd (all 162 vectors) | Done ([notes](docs/research/pqhd-independent-check.md)) |
| SHRINCS entry for the pqhd registry | Proposed ([pqhd #7](https://github.com/pqdh/pqhd/issues/7)) |
| Test vectors checked by independent implementers | Done, 46 of 46 spends ([issue #2](https://github.com/Zaenus/btc-safe/issues/2)) |
| Witness v3 reference implementation (keys, addresses, sighash, rules, PSBT) | Done; kept as reference |
| Migration planner, NUMS canary | Done |
| BIP submission, Bitcoin Core patch, ML-DSA-44 vs -65 | Not planned (draft shelved) |
| Signature aggregation | Research only ([notes](docs/research/signature-aggregation.md)) |

See [CHANGELOG.md](CHANGELOG.md) for what changed.

## Acknowledgments

echelonresearch for the earlier witness v3 draft; hyperminer and Blackcoin-Dev
for checking the test vectors from the text; conduition for the per-byte
SHRINCS estimate the benchmark notes compare against.

## License

MIT. `src/safe_btc/segwit_addr.py` is MIT-licensed code by Pieter Wuille.
