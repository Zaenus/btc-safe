#!/usr/bin/env python3
"""
Expected SHA-256 compressions to verify one SLH-DSA-SHA2-128{s,f} signature
over a 32-byte message (FIPS 205 pure mode, empty context).

This is hardware- and implementation-independent. Assumes the usual
optimization that the 64-byte block ``PK.seed || 0^48`` is compressed once per
signature and its midstate reused, as SHRINCS's own cost figures do. Only the
security category 1 sets are covered: categories 3 and 5 use SHA-512 for H and
T_l, so their costs are not in SHA-256 compressions.

WOTS+ chain lengths depend on the message digest. The average is a Monte Carlo
estimate over random digests. The worst case maximizes the chain steps over all
digit vectors (a signer can grind the randomizer R towards it).

    python3 tools/bench_verify/slh_dsa_compressions.py
"""

from __future__ import annotations

import random
from dataclasses import dataclass

N, LG_W, W = 16, 4, 16
LEN1 = 8 * N // LG_W  # 32
LEN2 = 3
LEN = LEN1 + LEN2
ADRSC = 22  # compressed address bytes


def blocks(nbytes: int) -> int:
    """SHA-256 compressions for a message of nbytes (padding adds >= 9 bytes)."""
    return (nbytes + 9 + 63) // 64


def blocks_after_midstate(nbytes: int) -> int:
    """Compressions for a tweakable hash whose first 64-byte block (PK.seed || 0^48) is cached."""
    return (64 + nbytes + 9 + 63) // 64 - 1


@dataclass(frozen=True)
class P:
    name: str
    h: int
    d: int
    a: int
    k: int
    m: int

    @property
    def hp(self) -> int:
        return self.h // self.d


SETS = [P("SLH-DSA-SHA2-128s", 63, 7, 12, 14, 30), P("SLH-DSA-SHA2-128f", 66, 22, 6, 33, 34)]


def wots_chain_steps(rng: random.Random) -> int:
    """F calls to recompute one WOTS+ public key from a signature over a random n-byte digest."""
    digits = [rng.randrange(W) for _ in range(LEN1)]
    csum = sum(W - 1 - x for x in digits) << ((8 - (LEN2 * LG_W) % 8) % 8)
    cs = csum.to_bytes(2, "big")
    cdigits = [cs[0] >> 4, cs[0] & 15, cs[1] >> 4][:LEN2]
    return sum(W - 1 - x for x in digits + cdigits)


def chain_steps(digits: list[int]) -> int:
    csum = sum(W - 1 - x for x in digits) << ((8 - (LEN2 * LG_W) % 8) % 8)
    cs = csum.to_bytes(2, "big")
    return sum(W - 1 - x for x in digits + [cs[0] >> 4, cs[0] & 15, cs[1] >> 4])


def worst_chain_steps() -> int:
    """Maximum over all message digit vectors; only the digit sum matters for the checksum."""
    best = 0
    for total in range(LEN1 * (W - 1) + 1):  # sum of message digits
        digits = [W - 1] * (total // (W - 1)) + [total % (W - 1)]
        digits = (digits + [0] * LEN1)[:LEN1]
        best = max(best, chain_steps(digits))
    return best


def count(p: P, trials: int = 20000, seed: int = 1) -> dict[str, float]:
    rng = random.Random(seed)
    f = blocks_after_midstate(ADRSC + N)  # F
    hh = blocks_after_midstate(ADRSC + 2 * N)  # H
    t_len = blocks_after_midstate(ADRSC + LEN * N)  # T_len (WOTS+ pk compression)
    t_k = blocks_after_midstate(ADRSC + p.k * N)  # T_k (FORS roots)
    # H_msg: SHA-256(R || PK.seed || PK.root || M') then MGF1 over R || PK.seed || digest.
    m_prime = 2 + 32  # 0x00 || len(ctx)=0 || 32-byte message
    h_msg = blocks(3 * N + m_prime) + -(-p.m // 32) * blocks(2 * N + 32 + 4)
    fors = p.k * (f + p.a * hh) + t_k
    chains = sum(wots_chain_steps(rng) for _ in range(trials)) / trials
    per_layer = chains * f + t_len + p.hp * hh
    worst_layer = worst_chain_steps() * f + t_len + p.hp * hh
    midstates = 1  # PK.seed || 0^48, compressed once
    total = midstates + h_msg + fors + p.d * per_layer
    worst = midstates + h_msg + fors + p.d * worst_layer
    return {"h_msg": h_msg, "fors": fors, "wots_chain_avg": chains, "per_layer": per_layer, "total": total, "worst": worst}


def main() -> None:
    print("| Parameter set | H_msg | FORS | Hypertree, average (d x per layer) | Total, average | Total, worst case |")
    print("|---|---:|---:|---:|---:|---:|")
    for p in SETS:
        c = count(p)
        print(
            f"| {p.name} | {c['h_msg']} | {c['fors']} | {p.d} x {c['per_layer']:.0f} = {p.d * c['per_layer']:,.0f} "
            f"| {c['total']:,.0f} | {c['worst']:,.0f} |"
        )


if __name__ == "__main__":
    main()
