"""
Minimal pure-Python SLH-DSA (FIPS 205) **key generation**, for cross-checking.

Only ``slh_keygen_internal`` (Algorithm 18) is implemented: given
``SK.seed || SK.prf || PK.seed`` it computes ``PK.root`` and returns the public
key ``PK.seed || PK.root``. There is no signing or verification.

This exists so the SLH-DSA public keys in the derivation test vectors are
checked by two independent implementations (this file and OpenSSL 3.5).
It is slow and not constant-time. Do not use it to handle real keys.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

# ADRS types (FIPS 205, section 4.2)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)

LG_W = 4
W = 16


@dataclass(frozen=True)
class Params:
    name: str
    n: int
    h: int
    d: int
    sha2: bool

    @property
    def hp(self) -> int:  # h' : height of each XMSS tree
        return self.h // self.d

    @property
    def wots_len(self) -> int:
        len1 = 8 * self.n // LG_W
        len2 = ((len1 * (W - 1)).bit_length() - 1) // LG_W + 1
        return len1 + len2


# FIPS 205, Table 2 (only the fields keygen needs)
PARAMS = {
    p.name: p
    for p in [
        Params(f"SLH-DSA-{fam}-{lvl}{v}", n, h, d, fam == "SHA2")
        for fam in ("SHA2", "SHAKE")
        for (lvl, v, n, h, d) in [
            (128, "s", 16, 63, 7),
            (128, "f", 16, 66, 22),
            (192, "s", 24, 63, 7),
            (192, "f", 24, 66, 22),
            (256, "s", 32, 64, 8),
            (256, "f", 32, 68, 17),
        ]
    ]
}


class _Adrs:
    """32-byte address: layer(4) | tree(12) | type(4) | word1(4) | word2(4) | word3(4)."""

    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(self) -> None:
        self.layer = self.tree = self.type = self.w1 = self.w2 = self.w3 = 0

    def copy(self) -> "_Adrs":
        a = _Adrs()
        a.layer, a.tree, a.type, a.w1, a.w2, a.w3 = self.layer, self.tree, self.type, self.w1, self.w2, self.w3
        return a

    def set_type_and_clear(self, t: int) -> None:
        self.type, self.w1, self.w2, self.w3 = t, 0, 0, 0

    def full(self) -> bytes:
        return (
            self.layer.to_bytes(4, "big")
            + self.tree.to_bytes(12, "big")
            + self.type.to_bytes(4, "big")
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )

    def compressed(self) -> bytes:  # ADRSc, FIPS 205 section 11.2
        return (
            self.layer.to_bytes(1, "big")
            + self.tree.to_bytes(8, "big")
            + self.type.to_bytes(1, "big")
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )


class _Hash:
    """F, H, T_l and PRF for one parameter set and one PK.seed (FIPS 205, sections 11.1-11.2)."""

    def __init__(self, p: Params, pk_seed: bytes) -> None:
        self.p, self.pk_seed = p, pk_seed
        n = p.n
        if p.sha2:
            self._s256 = hashlib.sha256(pk_seed + bytes(64 - n))
            # Category 1 uses SHA-256 throughout; categories 3 and 5 use
            # SHA-512 for H and T_l.
            self._big = self._s256 if n == 16 else hashlib.sha512(pk_seed + bytes(128 - n))

    def _sha(self, base, adrs: _Adrs, m: bytes) -> bytes:
        h = base.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[: self.p.n]

    def _shake(self, adrs: _Adrs, m: bytes) -> bytes:
        return hashlib.shake_256(self.pk_seed + adrs.full() + m).digest(self.p.n)

    def F(self, adrs: _Adrs, m: bytes) -> bytes:
        return self._sha(self._s256, adrs, m) if self.p.sha2 else self._shake(adrs, m)

    def PRF(self, adrs: _Adrs, sk_seed: bytes) -> bytes:
        return self._sha(self._s256, adrs, sk_seed) if self.p.sha2 else self._shake(adrs, sk_seed)

    def T(self, adrs: _Adrs, m: bytes) -> bytes:  # H is T with two blocks
        return self._sha(self._big, adrs, m) if self.p.sha2 else self._shake(adrs, m)


def _wots_pkgen(hs: _Hash, sk_seed: bytes, adrs: _Adrs) -> bytes:
    """FIPS 205 Algorithm 6."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.w1 = adrs.w1
    parts = []
    for i in range(hs.p.wots_len):
        sk_adrs.w2 = i
        tmp = hs.PRF(sk_adrs, sk_seed)
        adrs.w2 = i
        for j in range(W - 1):  # chain(sk, 0, w-1)
            adrs.w3 = j
            tmp = hs.F(adrs, tmp)
        parts.append(tmp)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.w1 = adrs.w1
    return hs.T(pk_adrs, b"".join(parts))


def _xmss_node(hs: _Hash, sk_seed: bytes, i: int, z: int, adrs: _Adrs) -> bytes:
    """FIPS 205 Algorithm 9."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.w1 = i
        return _wots_pkgen(hs, sk_seed, adrs)
    left = _xmss_node(hs, sk_seed, 2 * i, z - 1, adrs)
    right = _xmss_node(hs, sk_seed, 2 * i + 1, z - 1, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.w2 = z  # tree height
    adrs.w3 = i  # tree index
    return hs.T(adrs, left + right)


def keygen_internal(name: str, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 18. Returns ``(public_key, secret_key)``."""
    p = PARAMS[name]
    if not len(sk_seed) == len(sk_prf) == len(pk_seed) == p.n:
        raise ValueError(f"{name} needs three {p.n}-byte inputs")
    adrs = _Adrs()
    adrs.layer = p.d - 1
    root = _xmss_node(_Hash(p, pk_seed), sk_seed, 0, p.hp, adrs)
    return pk_seed + root, sk_seed + sk_prf + pk_seed + root


def public_key_from_seed(name: str, seed: bytes) -> bytes:
    """Public key from the 3n-byte ``SK.seed || SK.prf || PK.seed`` (OpenSSL's ``hexseed`` layout)."""
    n = PARAMS[name].n
    if len(seed) != 3 * n:
        raise ValueError(f"{name} seed must be {3 * n} bytes")
    return keygen_internal(name, seed[:n], seed[n : 2 * n], seed[2 * n :])[0]
