"""
Independent implementation of pqhd v0.1.0: post-quantum keys from a BIP-39
mnemonic, via BIP-32 and BIP-85.

pqhd is a draft standard by others: https://github.com/pqdh/pqhd (spec at
``spec/README.md``). This module was written from the spec text alone, without
reading pqhd's own reference code, so that agreement with pqhd's test vectors
is an independent check. See ``docs/research/pqhd-independent-check.md``.

Derivation, for ``(coin_type, scheme, account, index)``::

    seed    = BIP-39(mnemonic, passphrase)                       # 24 words only
    k       = BIP-32 private key at
              m/83696968'/505153'/coin_type'/scheme'/account'/index'
    entropy = HMAC-SHA512(key="bip-entropy-from-k", msg=k)        # BIP-85
    output  = SHAKE256(entropy)[0:L]                              # BIP85-DRNG-SHAKE256

``output`` is split into the scheme's key-generation inputs, per the registry.

Only hardened private derivation is used, which needs HMAC and addition mod n
but no elliptic-curve point arithmetic.

**Draft.** pqhd says: do not protect real assets with keys derived under a
draft. The same applies here.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field

BIP85_PURPOSE = 83696968
PQHD_APP = 505153  # ASCII "PQS"
REGISTRY_VERSION = "0.1.0"
HARDENED = 0x80000000
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass(frozen=True)
class Scheme:
    index: int
    name: str
    family: str
    inputs: tuple[tuple[str, int], ...]
    status: str = "active"

    @property
    def output_bytes(self) -> int:
        return sum(n for _, n in self.inputs)


def _slh(index: int, name: str, n: int) -> Scheme:
    return Scheme(index, name, "SLH-DSA", (("SK.seed", n), ("SK.prf", n), ("PK.seed", n)))


# pqhd registry v0.1.0 (registry/registry.json), active entries only.
# tests/test_pqhd.py checks this table against a vendored copy of that file.
SCHEMES: dict[int, Scheme] = {
    s.index: s
    for s in [
        Scheme(100, "ML-KEM-512", "ML-KEM", (("d", 32), ("z", 32))),
        Scheme(101, "ML-KEM-768", "ML-KEM", (("d", 32), ("z", 32))),
        Scheme(102, "ML-KEM-1024", "ML-KEM", (("d", 32), ("z", 32))),
        Scheme(200, "ML-DSA-44", "ML-DSA", (("xi", 32),)),
        Scheme(201, "ML-DSA-65", "ML-DSA", (("xi", 32),)),
        Scheme(202, "ML-DSA-87", "ML-DSA", (("xi", 32),)),
        *(
            _slh(300 + 6 * f + 2 * lvl + v, f"SLH-DSA-{fam}-{bits}{var}", bits // 8)
            for f, fam in enumerate(("SHA2", "SHAKE"))
            for lvl, bits in enumerate((128, 192, 256))
            for v, var in enumerate(("s", "f"))
        ),
    ]
}
SCHEMES_BY_NAME = {s.name: s for s in SCHEMES.values()}


@dataclass(frozen=True)
class Derived:
    """Every intermediate value of one derivation, as in pqhd's test vectors."""

    scheme: Scheme
    coin_type: int
    account: int
    index: int
    path: str
    bip85_entropy: bytes = field(repr=False)
    output: bytes = field(repr=False)

    @property
    def inputs(self) -> dict[str, bytes]:
        out, pos = {}, 0
        for name, n in self.scheme.inputs:
            out[name] = self.output[pos : pos + n]
            pos += n
        return out


# --- BIP-32 (hardened private derivation only) ---------------------------------


class DerivationError(ValueError):
    """BIP-32 produced an invalid key. pqhd requires failing, not skipping."""


def bip32_master(seed: bytes) -> tuple[int, bytes]:
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k = int.from_bytes(i[:32], "big")
    if k == 0 or k >= SECP256K1_N:
        raise DerivationError("invalid BIP-32 master key")
    return k, i[32:]


def bip32_hardened_child(k: int, chain_code: bytes, index: int) -> tuple[int, bytes]:
    if not HARDENED <= index <= 0xFFFFFFFF:
        raise ValueError("only hardened derivation is supported")
    i = hmac.new(chain_code, b"\x00" + k.to_bytes(32, "big") + struct.pack(">I", index), hashlib.sha512).digest()
    il = int.from_bytes(i[:32], "big")
    child = (il + k) % SECP256K1_N
    if il >= SECP256K1_N or child == 0:
        raise DerivationError(f"invalid BIP-32 child key at index {index}")
    return child, i[32:]


def bip32_derive(k: int, chain_code: bytes, path: list[int]) -> bytes:
    """Private key (32 bytes) at a hardened ``path`` below ``(k, chain_code)``."""
    for index in path:
        k, chain_code = bip32_hardened_child(k, chain_code, index)
    return k.to_bytes(32, "big")


# --- BIP-85 ------------------------------------------------------------------------


def bip85_entropy(k: bytes) -> bytes:
    return hmac.new(b"bip-entropy-from-k", k, hashlib.sha512).digest()


def bip85_drng(entropy: bytes, length: int) -> bytes:
    """BIP85-DRNG-SHAKE256: the first ``length`` bytes of SHAKE256(entropy)."""
    if len(entropy) != 64:
        raise ValueError("BIP85-DRNG-SHAKE256 input must be 64 bytes")
    return hashlib.shake_256(entropy).digest(length)


# --- pqhd --------------------------------------------------------------------------


def _check_level(label: str, v: int) -> None:
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < HARDENED:
        raise ValueError(f"{label} must be an integer in [0, 2^31)")


def _scheme(scheme: int | str) -> Scheme:
    s = SCHEMES_BY_NAME.get(scheme) if isinstance(scheme, str) else SCHEMES.get(scheme)
    if s is None:
        raise ValueError(f"scheme {scheme!r} is not an active pqhd {REGISTRY_VERSION} registry entry")
    return s


def path_for(coin_type: int, scheme: int, account: int = 0, index: int = 0) -> list[int]:
    for label, v in (("coin_type", coin_type), ("scheme", scheme), ("account", account), ("index", index)):
        _check_level(label, v)
    return [x | HARDENED for x in (BIP85_PURPOSE, PQHD_APP, coin_type, scheme, account, index)]


def path_string(path: list[int]) -> str:
    return "m/" + "/".join(f"{x & ~HARDENED}'" for x in path)


def derive_from_seed(seed: bytes, coin_type: int, scheme: int | str, account: int = 0, index: int = 0) -> Derived:
    """pqhd steps 2-4, from a 64-byte BIP-39 seed."""
    if len(seed) != 64:
        raise ValueError("pqhd takes the 64-byte BIP-39 seed")
    s = _scheme(scheme)
    path = path_for(coin_type, s.index, account, index)
    k = bip32_derive(*bip32_master(seed), path)
    entropy = bip85_entropy(k)
    return Derived(s, coin_type, account, index, path_string(path), entropy, bip85_drng(entropy, s.output_bytes))


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """pqhd step 1: BIP-39 seed. Exactly 24 words, checksum verified."""
    words = mnemonic.split()
    if len(words) != 24:
        raise ValueError(f"pqhd requires a 24-word mnemonic, got {len(words)} words")
    from .keys import mnemonic_to_seed as bip39_seed  # validates words and checksum, NFKD

    return bip39_seed(" ".join(words), passphrase)


def derive(mnemonic: str, passphrase: str, coin_type: int, scheme: int | str, account: int = 0, index: int = 0) -> Derived:
    """Full pqhd derivation from a mnemonic."""
    return derive_from_seed(mnemonic_to_seed(mnemonic, passphrase), coin_type, scheme, account, index)


# --- public keys (what the local libraries support) ---------------------------------


def public_key(d: Derived) -> bytes:
    """
    Public key for ML-DSA and ML-KEM-768/1024, via OpenSSL (``cryptography``).

    SLH-DSA and ML-KEM-512 are not exposed by ``cryptography``;
    ``tools/verify_pqhd_vectors.py`` computes those with the OpenSSL CLI.
    """
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

    classes = {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey,
        "ML-KEM-768": mlkem.MLKEM768PrivateKey,
        "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
    }
    cls = classes.get(d.scheme.name)
    if cls is None:
        raise NotImplementedError(f"no in-process key generation for {d.scheme.name}")
    return cls.from_seed_bytes(d.output).public_key().public_bytes_raw()
