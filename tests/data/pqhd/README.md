# pqhd test vectors (vendored)

`registry.json` and `100.json` to `311.json` are unmodified copies of pqhd's
`registry/registry.json` and `test-vectors/*.json`:

- Source: https://github.com/pqdh/pqhd
- Commit: `c98c9389875e280a6726edb57a62b8b58859bd18` (2026-10-12), pqhd v0.1.0
- License: MIT OR Apache-2.0, at the copyright holders' terms in that repository

Used by `tests/test_pqhd.py` and `tools/verify_pqhd_vectors.py` to check
safe-btc's independent implementation (`src/safe_btc/pqhd.py`).
