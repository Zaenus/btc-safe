# Changelog

## Unreleased

### Documentation
- README reworked to lead with what the repository offers now: the
  verification-cost measurements, the independent pqhd implementation, and
  the test vectors checked by independent implementers. The shelved witness
  v3 draft follows, and the roadmap is now a status table.
- The BIP says the spend verdict is for `input_index` and that every other
  input is valid, orders the two checks in rule 7.1, and records hyperminer's
  check of all 43 spends, the invalid addresses and the full derivation chain
  at `7ae644d` (issue #2).
- The BIP states exactly which message spends 43 to 45 are signed over
  (BIP-341's field rules applied to the undefined byte, `sha_outputs`
  included) and records hyperminer's final check: 46 of 46 spends at
  `3ff771f`.
- BIP spending rules clarified after hyperminer's independent validator
  (issue #2): the rules apply in order (rule 1 before rule 2); rule 2 allows an
  empty witness; an empty last element is never an annex; rule 7.1 applies to
  the stack after annex removal; a signature FIPS 204's `sigDecode` rejects is
  invalid. The relay policy states that P2WSH/tapscript element limits do not
  apply, and the reference key derivation is now specified in full.
- The BIP records hyperminer's checks of all 32 spends, the keys, addresses,
  derivation seeds and size figures at `a6890b5`.
- The BIP and the vector file now state that `sighash[].sig_msg` is the
  epoch-prefixed preimage (`0x00 || SigMsg`) and must be hashed as is.
  Blackcoin-Dev reported the ambiguity (issue #2).
- The BIP records the independent checks of the vectors at `a6890b5`:
  Blackcoin-Dev reproduced 24/24 sighashes from the text and verified the 11
  valid transaction signatures with pq-crystals' reference C code.
- `docs/research/verification-cost.md` adds hyperminer's warning about where
  a per-signature cost is charged (issue #2).

### Added
- Test vectors: spends 43 to 45, undefined hash types 0x04, 0x80 and 0x84
  signed over the SigMsg that carries the undefined byte, so a validator that
  skips the allowed-type list but writes the byte fails them at rule 7.2, not
  7.4. Suggested by hyperminer (issue #2).

### Changed
- Test vectors: spends 21 and 42 now give input 0 a valid signature, so the
  SIGHASH_SINGLE rule is the transaction's only defect. Other vectors are
  unchanged. The generator now asserts that every other input of each spend is
  valid.
- Test vectors: spends 32 to 42 (scriptSig on a 20-byte program, two
  non-canonical hint encodings, hash types 0x80 and 0x84, a 1,953-byte public
  key, the empty FIPS 204 context, a signature over the BIP-341 TapSighash, a
  one-element `0x50` stack, an undefined key type with an annex, and
  SIGHASH_SINGLE|ANYONECANPAY without a matching output) and a new
  `invalid_addresses` section. The first 32 spends are unchanged. Suggested by
  hyperminer (issue #2).
- `tools/bench_verify/`: a C benchmark of BIP-340 (libsecp256k1 v0.8.0)
  against ML-DSA and all 12 SLH-DSA sets (OpenSSL 3.5) on one pinned core, a
  per-compression SHA-256 benchmark (with and without SHA-NI), and an exact
  SHA-256 compression count for SLH-DSA-SHA2-128s/f verification.
- `docs/research/verification-cost.md`: results. Per signature, no NIST
  scheme matches BIP-340 (ML-DSA-44 is 3.6x). Per byte, all are 0.08-0.38x
  Schnorr's CPU cost. Hash-based costs relative to Schnorr shift about 5x with
  SHA-256 hardware (one BIP-340 verification is about 599 compressions with
  SHA-NI, 197 without, and 127 in the SHRINCS spec's benchmark).
- `safe_btc.pqhd`: an independent implementation of pqhd v0.1.0
  (github.com/pqdh/pqhd), the draft standard for deriving ML-DSA, SLH-DSA and
  ML-KEM keys from a BIP-39 mnemonic through BIP-85. It was written from the
  spec alone and reproduces all 162 published vectors. Every public key is
  cross-checked with OpenSSL plus a second implementation.
- `tools/verify_pqhd_vectors.py` and `tools/slh_dsa_ref.py` (minimal FIPS 205
  key generation, matching OpenSSL for all 12 SLH-DSA parameter sets).
- `docs/research/pqhd-independent-check.md`: results, a proposed SHRINCS
  registry entry, and open questions for pqhd.

### Documentation
- The BIP draft and README are marked as a personal research draft, not
  submitted and on hold, with pointers to the PQC output type discussion on
  Delving Bitcoin, BIP-360 and SHRINCS.
- The BIP draft and README now credit echelonresearch's April 2026 witness v3
  draft on Delving Bitcoin as prior work and list how this draft differs. The
  BIP no longer names that thread as its own discussion venue.
- The P2MR alternative is reassessed: the size difference is under 10 WU per
  input; the real trade-offs are Tapscript's 520-byte element limit versus
  witness v3's lack of a fallback leaf.
- Exposure figure updated to 7,159,718 BTC (35.6%) at block 975,029
  (ChainQuery weekly UTXO-set walk), alongside BIP-361's March estimate.

## 0.2.0 (2026-11-13)

This release fixes bugs that could lose funds, and revises the BIP draft after
community feedback. **Key files and addresses from 0.1 are not compatible and
should be discarded.** No 0.1 address was ever spendable, since witness v3 is
not active and 0.1 addresses had an invalid checksum.

### Fixed: could lose funds
- Addresses used the bech32 (BIP-173) checksum instead of bech32m (BIP-350), so
  every BIP-350 wallet rejected them. A vendored BIP-350 reference
  implementation is now used and the official BIP-350 vectors are tested.
- `migrate` generated a random key per destination and discarded it.
  Destinations are now derived from a BIP-39 seed and can be re-derived.
- `--mnemonic` and `generate_key_from_entropy` ignored their input and returned
  random keys. Keys are now derived deterministically (FIPS 204 seeded keygen).
- The CLI produced mainnet `bc1r` addresses, which are anyone-can-spend before
  activation. Testnet is now the default and mainnet needs `--allow-mainnet`.
- Taproot addresses were rated "low" risk. Their output key is on-chain, so
  they are now "high".

### Specification (BIP draft)
- New: the commitment is `TaggedHash("PQKeyCommit", key_type || pubkey)`, with
  a key type byte for future schemes and an upgrade hook for unknown types.
- New: a BIP-341-style signature message (tag `"PQSighash"`) replaces BIP-143,
  which was claimed in the docs but never implemented.
- New: FIPS 204 context strings separate transaction and message signatures.
- Fixed: scriptPubKey is `OP_3 OP_PUSHBYTES_32` (`5320...`), not `0x03 ...`.
- Fixed: witness order is `<signature> <key_blob>` everywhere.
- New: spending rules, annex handling, relay policy, sizes, wallet guidance,
  rationale and alternatives (P2MR, hybrid, ML-DSA-44, SLH-DSA, FN-DSA).
- Motivation now explains why migration must happen before a CRQC exists, and
  that witness v3 stays safe after the key is revealed (unlike P2WPKH).
- Test vectors: `docs/bip/0001-test-vectors.json`.
- Spending rules follow BIP-341's pattern: the key blob is always the last
  witness element and the stack shape is checked per key type, so future key
  types may use other witness layouts without a hard fork. Key type 0x50 is
  rejected explicitly, even when an annex is present.
- P2SH-wrapped witness v3 programs are explicitly left unencumbered and
  non-standard.
- Fixed the Delving Bitcoin discussion link.

### Other changes
- PSBT: real BIP-174 encoding. PQ fields use proprietary type `0xFC`; the
  previous proposal (0x07/0x08) collided with existing input types. Signing
  computes the sighash instead of accepting an arbitrary message.
- Fee and size estimates now apply the witness discount (1-in/2-out: ~1,455 vB,
  not ~5,384).
- Canary: the default is now a Taproot output keyed to the BIP-341 NUMS point
  (nobody holds its key), with Esplora polling.
- Key files store the 32-byte seed (not the 4,032-byte expanded key), are
  created with mode 0600 and are never overwritten silently.
- `generate-key` without `-o` no longer crashes.
- Removed the mock SNARK aggregation module: it could be forged, and
  pairing-based SNARKs are not post-quantum. See `docs/research/`.
- Dependencies: `pqcrypto` and `bech32` replaced by `cryptography` (OpenSSL
  ML-DSA) and `mnemonic`. Tests cross-check against `dilithium-py`.
- The library refuses to build outputs for undefined key types (those would
  be anyone-can-spend under the upgrade hook).
- Transaction and PSBT parsers reject non-canonical CompactSize, superfluous
  witness records, keydata on fixed-type PSBT keys, PSBT v2 and duplicate keys,
  and raise only ValueError on malformed input.
- Key files are written through a 0600 temp file and renamed into place, so
  the seed is never readable through old permissions or a symlink.
- Derivation paths must be ASCII decimal (no Unicode digits or underscores).
- `--spent-from` matches bech32 addresses case-insensitively.
- `--ask-passphrase` prompts for the BIP-39 passphrase; `--passphrase` warns.
- RPC URLs: percent-encoded credentials and IPv6 hosts work.
- CI on GitHub Actions.
