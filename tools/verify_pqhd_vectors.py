#!/usr/bin/env python3
"""
Check pqhd's published test vectors with safe-btc's independent implementation.

For every case in tests/data/pqhd/*.json (a copy of pqhd's test-vectors/):

1. Re-derive seed, path, BIP-85 entropy, DRNG output and split inputs with
   ``safe_btc.pqhd`` and compare each field.
2. Compute the public key with the OpenSSL 3.5+ command line, and again with a
   second implementation, and compare both with pqhd's ``public_key_sha256``
   (which pqhd computed with RustCrypto):

   * ML-DSA:      dilithium-py
   * SLH-DSA:     tools/slh_dsa_ref.py
   * ML-KEM-768/1024: ``cryptography`` (OpenSSL-based, so not independent of 1)
   * ML-KEM-512:  OpenSSL only

    pip install -e ".[dev]"
    python tools/verify_pqhd_vectors.py

Exits non-zero on any mismatch.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import slh_dsa_ref  # noqa: E402

from safe_btc import pqhd  # noqa: E402

PK_LEN = {"ML-KEM-512": 800, "ML-KEM-768": 1184, "ML-KEM-1024": 1568, "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}


def openssl_public_key(name: str, keygen_input: bytes) -> bytes:
    n = PK_LEN.get(name) or 2 * slh_dsa_ref.PARAMS[name].n
    with tempfile.TemporaryDirectory() as d:
        key, pub = os.path.join(d, "k.pem"), os.path.join(d, "p.der")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", name, "-pkeyopt", f"hexseed:{keygen_input.hex()}", "-out", key],
            check=True,
            capture_output=True,
        )
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub], check=True, capture_output=True)
        return Path(pub).read_bytes()[-n:]  # SubjectPublicKeyInfo ends with the raw key


def second_public_key(d: pqhd.Derived) -> tuple[str, bytes] | None:
    name = d.scheme.name
    if d.scheme.family == "ML-DSA":
        from dilithium_py import ml_dsa

        return "dilithium-py", getattr(ml_dsa, name.replace("-", "_")).key_derive(d.output)[0]
    if d.scheme.family == "SLH-DSA":
        return "slh_dsa_ref", slh_dsa_ref.public_key_from_seed(name, d.output)
    if name in ("ML-KEM-768", "ML-KEM-1024"):
        return "cryptography", pqhd.public_key(d)
    return None


def main() -> int:
    files = sorted(glob.glob(str(ROOT / "tests" / "data" / "pqhd" / "[0-9]*.json")))
    if not files:
        print("no vectors in tests/data/pqhd/", file=sys.stderr)
        return 1
    seeds: dict[tuple[str, str], bytes] = {}
    failures: list[str] = []
    by_scheme: dict[str, dict] = defaultdict(lambda: {"cases": 0, "second": set()})
    for f in files:
        v = json.loads(Path(f).read_text())
        for c in v["cases"]:
            where = f"{v['name']} {c['path']} passphrase={c['passphrase']!r}"
            key = (c["mnemonic"], c["passphrase"])
            if key not in seeds:
                seeds[key] = pqhd.mnemonic_to_seed(*key)
            d = pqhd.derive_from_seed(seeds[key], c["coin_type"], v["scheme"], c["account"], c["index"])
            got = {
                "seed": seeds[key].hex(),
                "path": d.path,
                "bip85_entropy": d.bip85_entropy.hex(),
                "output": d.output.hex(),
                "inputs": {k: x.hex() for k, x in d.inputs.items()},
            }
            for field_name, value in got.items():
                if c[field_name] != value:
                    failures.append(f"{where}: {field_name} differs")
            pk = openssl_public_key(v["name"], d.output)
            if hashlib.sha256(pk).hexdigest() != c["public_key_sha256"]:
                failures.append(f"{where}: OpenSSL public key hash differs from pqhd's")
            second = second_public_key(d)
            if second is not None:
                label, pk2 = second
                by_scheme[v["name"]]["second"].add(label)
                if pk2 != pk:
                    failures.append(f"{where}: {label} public key differs from OpenSSL")
            by_scheme[v["name"]]["cases"] += 1

    print(f"{'scheme':22s} cases  public key checked with")
    for name, r in by_scheme.items():
        impls = ", ".join(["OpenSSL CLI", *sorted(r["second"]), "pqhd hash (RustCrypto)"])
        print(f"{name:22s} {r['cases']:5d}  {impls}")
    total = sum(r["cases"] for r in by_scheme.values())
    if failures:
        print(f"\n{len(failures)} mismatches:")
        print("\n".join(failures))
        return 1
    print(f"\nall {total} cases match pqhd {pqhd.REGISTRY_VERSION} (every derivation field and every public key)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
