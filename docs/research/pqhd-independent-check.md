# pqhd: an independent implementation, and a proposed SHRINCS entry

Status: research notes, 2026-11-28. Nothing here is a standard.

[pqhd](https://github.com/pqdh/pqhd) (v0.1.0, draft, October 2026) derives
post-quantum keys from a 24-word BIP-39 mnemonic. It derives a hardened BIP-32
path under a BIP-85 application (`505153'`), then expands the BIP-85 entropy
with BIP85-DRNG-SHAKE256 into the key-generation inputs that a registry entry
specifies. The registry covers ML-KEM, ML-DSA and all twelve SLH-DSA parameter
sets.

This is the multi-algorithm "PQ keys from one seed" standard that the
[PQC output type discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749)
says wallets will need. safe-btc therefore does not define a competing
derivation. Instead it:

1. independently implements pqhd and reproduces every published vector, and
2. proposes how SHRINCS could be added to the registry, which pqhd does not
   cover yet.

## 1. Independent check

pqhd's test-vector README says: "The composed pqhd output (application
`505153'` plus the DRNG) has so far been produced by this one implementation
only." `src/safe_btc/pqhd.py` is a second implementation. It was written from
`spec/README.md` alone, without reading pqhd's reference code.

**Result: all 162 cases in all 18 vector files match exactly** (pqhd commit
`c98c938`). That covers the seed, path, BIP-85 entropy, DRNG output, split
inputs and public-key hash.

| Layer | How safe-btc checked it |
|-------|-------------------------|
| BIP-39 seed | python-mnemonic (Trezor), a different codebase from pqhd's stdlib PBKDF2 |
| BIP-32 hardened derivation and BIP-85 entropy | Own code; also checked against BIP-85's own test cases 1 and 2 |
| BIP85-DRNG-SHAKE256 | `hashlib.shake_256`; also checked against BIP-85's DRNG vector |
| ML-DSA-44/65/87 public keys | OpenSSL 3.5 and dilithium-py, both equal to pqhd's RustCrypto hashes |
| SLH-DSA (all 12) public keys | OpenSSL 3.5 and `tools/slh_dsa_ref.py` (a minimal FIPS 205 keygen written for this check), both equal to pqhd's hashes |
| ML-KEM-768/1024 public keys | OpenSSL 3.5 (CLI and `cryptography`), equal to pqhd's hashes |
| ML-KEM-512 public keys | OpenSSL 3.5 only, equal to pqhd's hashes |

ML-KEM-512 is the only entry whose public key was checked by just two
implementations (OpenSSL here, and RustCrypto in pqhd). Every other public key
was confirmed by three.

Reproduce with:

```bash
pip install -e ".[dev]"
python tools/verify_pqhd_vectors.py   # needs an openssl binary >= 3.5
pytest tests/test_pqhd.py
```

## 2. Proposed SHRINCS registry entry

pqhd excludes stateful hash-based signatures (LMS, HSS, XMSS, XMSS^MT). It
gives two reasons: NIST SP 800-208 requires that their secret keys never be
exported, and a mnemonic cannot restore the one-time-signature state.

Neither reason fully applies to
[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md):

- SHRINCS is not an SP 800-208 scheme.
- SHRINCS was designed for restore-from-seed. It has a stateless SLH-DSA-style
  component with a 2^40 signature budget, and the spec already requires: "If
  correct state is not available for any reason, such as when restoring from a
  static backup, then a SHRINCS implementation MUST refuse to sign with the
  stateful path." A key restored from a mnemonic stays usable, just without the
  compact stateful signatures.

SHRINCS keygen is `shrincs_keygen(seed: Bytes[48], sf_structure: Bytes[2])`.
The seed splits into `sk_seed`, `sk_prf` and `pk_seed`, 16 bytes each. That
fits pqhd directly, with one complication: the public key commits to
`sf_root`, which depends on `sf_structure` (a shape byte and a depth byte). A
wallet restoring from a mnemonic must recompute the same public key, so
**`sf_structure` has to be fixed by the registry entry**. It cannot be a free
choice at keygen time.

Sketch, in pqhd's registry format:

```json
{ "block": 5, "name": "SHRINCS", "type": "signature",
  "standard": "SHRINCS (draft)" },

{ "index": 500, "name": "SHRINCS-UXMSS-<depth>", "family": "SHRINCS",
  "status": "reserved", "output_bytes": 48,
  "inputs": [ {"name": "sk_seed", "bytes": 16},
              {"name": "sk_prf",  "bytes": 16},
              {"name": "pk_seed", "bytes": 16} ],
  "sf_structure": "00<depth>" }
```

- **One entry per tree structure.** For example, one unbalanced (UXMSS) entry
  and one balanced (BXMSS) entry, at depths the SHRINCS authors recommend. The
  depths here are placeholders. (pqhd's format would need a new
  `sf_structure` field, or the structure could be implied by the entry's name
  and `keygen` text.)
- **Status `reserved`** until the SHRINCS spec is final and its test vectors
  exist. pqhd's rules already say reserved entries MUST NOT be derived.
- **A security rule the entry needs:** a wallet MUST treat the stateful
  counter of a pqhd-derived SHRINCS key as lost, and sign only on the stateless
  path, unless the same device generated the mnemonic and has kept the counter
  in rollback-resistant storage ever since. Importing the mnemonic anywhere,
  including back into the original device after a wipe, yields stateless-only
  signing. This is SHRINCS's existing rule, applied to the only case pqhd
  creates.

## 3. Open questions for pqhd

These are worth asking the pqhd authors, not settled conclusions.

1. **The 24-word requirement.** pqhd rejects 12-word mnemonics, citing
   entropy (256 bits, about 128 against Grover). Many existing Bitcoin wallets
   use 12 words, and the 2749 thread discusses deriving an emergency PQ key
   from users' *existing* mnemonics. Would an explicit "128-bit, lower
   security category" mode, or a documented migration path, serve those users
   better than exclusion?
2. **Rooting in BIP-32.** pqhd notes that exposing a classical extended public
   key at or above `m/83696968'` lets a quantum attacker derive every pqhd key.
   In practice that means the master xpub, which some hardware and air-gapped
   setups export. In the bitcoindev thread on PQ HD wallets (2026-03-28),
   conduition warned against deriving PQ secrets from the BIP-32 master for
   exactly this reason. In 2749 he also suggested deriving the static PQ key
   from the seed with HKDF or HMAC directly, skipping BIP-32. The trade-off:
   BIP-85 reuse lets existing BIP-85 wallets implement pqhd with no new
   primitives. Is that worth the master-xpub dependency?
3. **Static keys.** In 2749, sipa argued for one static PQ key per wallet with
   no per-address derivation. In pqhd that is simply `account=0, index=0`. A
   sentence saying so would help Bitcoin wallet authors.

## Files

- `src/safe_btc/pqhd.py`: the implementation (stdlib, plus `cryptography`
  for in-process ML-DSA and ML-KEM public keys)
- `tools/slh_dsa_ref.py`: minimal FIPS 205 key generation, cross-checked
  against OpenSSL for all 12 parameter sets
- `tools/verify_pqhd_vectors.py`: full check of every vector and public key
- `tests/test_pqhd.py`: BIP-85 spec vectors, all pqhd derivation vectors,
  public keys, and input validation
- `tests/data/pqhd/`: pqhd's registry and vectors, vendored with provenance
