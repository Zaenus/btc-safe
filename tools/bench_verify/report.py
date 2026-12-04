#!/usr/bin/env python3
"""
Turn bench_verify output (JSON lines) into a Markdown table relative to BIP-340.

Columns:
  bytes        public key + signature: what a spend puts on chain for one key
  verify       time to verify from raw bytes (key parse + verify). --stat min
               (default) uses the fastest batch, which is the most robust
               estimate on a machine with other load; --stat median uses the
               median batch.
  x Schnorr    verify time relative to BIP-340
  x bytes      on-chain bytes relative to BIP-340 (96 bytes)
  CPU/byte     (x Schnorr) / (x bytes). Below 1, the scheme costs less CPU per
               byte than Schnorr does, so a byte-based limit already bounds
               its validation cost. Above 1, it needs extra weight or a
               separate validation budget.

    python3 tools/bench_verify/report.py [--stat min|median] RESULTS.jsonl [MORE.jsonl ...]

With several result files (repeated runs), min takes the fastest batch over all
runs and median takes the median of the per-run medians.
"""

from __future__ import annotations

import json
import statistics
import sys


def load(paths: list[str], stat: str) -> list[dict]:
    runs = [[json.loads(line) for line in open(p) if line.strip()] for p in paths]
    rows = []
    for i, r in enumerate(runs[0]):
        same = [run[i] for run in runs]
        if any(x["scheme"] != r["scheme"] for x in same):
            sys.exit("result files list different schemes")
        r = dict(r)
        for key in ("verify_ns", "from_raw_ns"):
            r[key] = min(x[key + "_min"] for x in same) if stat == "min" else statistics.median(x[key] for x in same)
        rows.append(r)
    return rows


def main(paths: list[str], stat: str = "min") -> None:
    rows = load(paths, stat)
    base = next(r for r in rows if r["scheme"] == "BIP-340 Schnorr")
    b_time = base["from_raw_ns"]
    b_bytes = base["pk_bytes"] + base["sig_bytes"]
    print("| Scheme | pk + sig (bytes) | Verify, µs (key pre-parsed) | Verify from raw, µs | x Schnorr | x bytes | CPU/byte vs Schnorr |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        size = r["pk_bytes"] + r["sig_bytes"]
        t_ratio = r["from_raw_ns"] / b_time
        s_ratio = size / b_bytes
        print(
            f"| {r['scheme']} | {r['pk_bytes']} + {r['sig_bytes']} = {size:,} | {r['verify_ns'] / 1000:,.1f} "
            f"| {r['from_raw_ns'] / 1000:,.1f} | {t_ratio:,.1f} | {s_ratio:,.1f} | {t_ratio / s_ratio:.2f} |"
        )
    print()
    print(f"Statistic: {stat} of 41 timed batches x {len(paths)} run(s). Implementations: {base['impl']}; "
          f"{next((r['impl'] for r in rows if r is not base), 'n/a')}.")


if __name__ == "__main__":
    args = sys.argv[1:]
    stat = "min"
    if "--stat" in args:
        i = args.index("--stat")
        stat = args[i + 1]
        del args[i : i + 2]
    if stat not in ("min", "median"):
        sys.exit("--stat must be min or median")
    main(args or ["results.jsonl"], stat)
