# Verification cost of post-quantum signatures, relative to BIP-340

Status: research notes, measured 2026-12-04 on one machine. Treat the figures
as a reproducible data point, not a definitive benchmark.

The [PQC output type discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749)
on Delving Bitcoin asks how expensive post-quantum verification is compared
with Schnorr. sipa proposed a rule of thumb: "aiming for roughly the same
signature verificiation as BIP-340". This note measures ML-DSA and SLH-DSA
against BIP-340 on one core, using Bitcoin Core's own libsecp256k1 for
Schnorr. It also expresses the hash-based schemes, SHRINCS included, in
SHA-256 compressions, a unit that does not depend on any implementation.

## Summary

1. **Per signature, no NIST scheme meets the rule of thumb.** Verifying from
   raw bytes, ML-DSA-44 costs 3.6× a BIP-340 verification here, ML-DSA-65
   5.5×, and SLH-DSA-SHA2-128s 9.7× (3.7× for an implementation without
   per-hash overhead, on CPUs with SHA instructions).
2. **Per byte, every scheme is cheaper than Schnorr.** Verification CPU per
   byte of public key plus signature is 0.08–0.16× Schnorr's for ML-DSA and
   SLH-DSA-SHA2, and 0.17–0.38× for SLH-DSA-SHAKE. A byte- or weight-based
   limit therefore already bounds their validation cost. Read
   byte-for-byte, that leaves room for a witness discount of roughly 2.5× to
   12× before PQ verification costs more CPU per byte than Schnorr does today.
3. **For hash-based schemes, the answer depends on the SHA-256 hardware.** One
   BIP-340 verification takes as long as about **599 SHA-256 compressions with
   SHA-NI**, about **197 in software**, and **127** in the SHRINCS spec's
   benchmark (libsecp256k1's plain-C SHA-256). Under SHA-NI, a worst-case
   stateful SHRINCS verification (509 compressions) costs 0.85× a Schnorr
   verification, and a worst-case stateless one (2,792) costs 4.7×. Against
   the 127 yardstick, those become 4.0× and 22×.
4. **OpenSSL's SLH-DSA spends about 2.65× the ideal hash cost** on both 128s
   and 128f. The measured times fit the compression counts with a constant
   overhead per hash call, which supports using compression counts to compare
   schemes. The OpenSSL timings are upper bounds.

## Setup

| | |
|---|---|
| CPU | Intel Core i7-13650HX, one performance core (CPU 10, up to 4.9 GHz), SHA-NI and AVX2, turbo on |
| OS / compiler | Linux 7.0, GCC 15.2, `-O2` |
| Schnorr | libsecp256k1 v0.8.0 (`6e2c8bc`), `secp256k1_schnorrsig_verify` |
| ML-DSA, SLH-DSA | OpenSSL 3.5.5 (`EVP_DigestVerify`, pure mode, empty context) |
| Message | 32 bytes, standing in for a sighash |
| Statistic | Fastest of 41 timed batches (about 20 ms each), over 3 runs. Batch medians are within 10% of this. |

"From raw" times parse the raw public key and then verify, which is what a
node does for each input. Raw results are in
[`data/verification-cost-2026-12-04/`](data/verification-cost-2026-12-04/).

## Measured verification time

| Scheme | pk + sig (bytes) | Verify, µs (key pre-parsed) | Verify from raw, µs | x Schnorr | x bytes | CPU/byte vs Schnorr |
|---|---:|---:|---:|---:|---:|---:|
| BIP-340 Schnorr | 32 + 64 = 96 | 17.9 | 20.5 | 1.0 | 1.0 | 1.00 |
| ML-DSA-44 | 1312 + 2420 = 3,732 | 70.2 | 74.3 | 3.6 | 38.9 | 0.09 |
| ML-DSA-65 | 1952 + 3309 = 5,261 | 107.6 | 113.1 | 5.5 | 54.8 | 0.10 |
| ML-DSA-87 | 2592 + 4627 = 7,219 | 168.4 | 175.1 | 8.5 | 75.2 | 0.11 |
| SLH-DSA-SHA2-128s | 32 + 7856 = 7,888 | 197.1 | 198.2 | 9.7 | 82.2 | 0.12 |
| SLH-DSA-SHA2-128f | 32 + 17088 = 17,120 | 581.7 | 582.9 | 28.4 | 178.3 | 0.16 |
| SLH-DSA-SHA2-192s | 48 + 16224 = 16,272 | 371.3 | 372.8 | 18.2 | 169.5 | 0.11 |
| SLH-DSA-SHA2-192f | 48 + 35664 = 35,712 | 953.8 | 953.1 | 46.4 | 372.0 | 0.12 |
| SLH-DSA-SHA2-256s | 64 + 29792 = 29,856 | 515.3 | 516.2 | 25.1 | 311.0 | 0.08 |
| SLH-DSA-SHA2-256f | 64 + 49856 = 49,920 | 958.8 | 950.9 | 46.3 | 520.0 | 0.09 |
| SLH-DSA-SHAKE-128s | 32 + 7856 = 7,888 | 504.0 | 506.7 | 24.7 | 82.2 | 0.30 |
| SLH-DSA-SHAKE-128f | 32 + 17088 = 17,120 | 1,399.2 | 1,399.1 | 68.1 | 178.3 | 0.38 |
| SLH-DSA-SHAKE-192s | 48 + 16224 = 16,272 | 735.8 | 743.0 | 36.2 | 169.5 | 0.21 |
| SLH-DSA-SHAKE-192f | 48 + 35664 = 35,712 | 2,167.6 | 2,170.4 | 105.7 | 372.0 | 0.28 |
| SLH-DSA-SHAKE-256s | 64 + 29792 = 29,856 | 1,079.1 | 1,079.6 | 52.6 | 311.0 | 0.17 |
| SLH-DSA-SHAKE-256f | 64 + 49856 = 49,920 | 2,199.0 | 2,195.1 | 106.9 | 520.0 | 0.21 |

Column meanings:
- **x Schnorr**: verify-from-raw time relative to BIP-340.
- **x bytes**: public key plus signature relative to BIP-340's 96 bytes.
- **CPU/byte vs Schnorr**: their quotient. Below 1 means less CPU per byte
  than Schnorr.

## In SHA-256 compressions

A single SHA-256 compression (one 64-byte block, OpenSSL `SHA256_Transform`) on
the same core: **34.2 ns with SHA-NI** and **103.9 ns with SHA-NI disabled**
(`OPENSSL_ia32cap=:~0x20000000`). Both figures varied by under 1% across six
runs. BIP-340 verification from raw bytes (20.5 µs) therefore equals:

| Yardstick | Compressions per BIP-340 verification | Per byte of the 64-byte signature |
|---|---:|---:|
| SHA-NI (this machine) | 599 | 9.37 |
| Software SHA-256, OpenSSL assembly (this machine) | 197 | 3.08 |
| SHRINCS spec (libsecp256k1's C SHA-256, another machine) | 127 | 1.98 |

Hash-based verification costs, converted with each yardstick (x = multiple of
one BIP-340 verification):

| Scheme | SHA-256 compressions | x Schnorr, SHA-NI | x Schnorr, software | x Schnorr, 127 yardstick |
|---|---:|---:|---:|---:|
| SHRINCS stateful (min – max) | 255 – 509 | 0.43 – 0.85 | 1.3 – 2.6 | 2.0 – 4.0 |
| SHRINCS stateless (min – max) | 467 – 2,792 | 0.78 – 4.7 | 2.4 – 14.2 | 3.7 – 22.0 |
| SLH-DSA-SHA2-128s (average / worst) | 2,196 / 3,894 | 3.7 / 6.5 | 11.1 / 19.7 | 17.3 / 30.7 |
| SLH-DSA-SHA2-128f (average / worst) | 6,415 / 11,753 | 10.7 / 19.6 | 32.5 / 59.6 | 50.5 / 92.5 |

Sources for the counts:
- **SHRINCS:** from its spec (commit `ab78e53`).
- **SLH-DSA:** from `tools/bench_verify/slh_dsa_compressions.py`, assuming a
  cached `PK.seed` midstate, the optimization SHRINCS's figures also assume.
  The worst case for 128s (3,894) agrees with the spec's statement that
  stateless SHRINCS needs 28% fewer compressions than SLH-DSA-SHA2-128s in the
  worst case (which implies about 3,878).

Per byte, SHRINCS's maximum of 0.483 compressions per signature byte is
0.05× Schnorr's with SHA-NI (about 1/19), 0.16× in software (about 1/6), and
0.24× against the 127 yardstick (about 1/4). This agrees with conduition's
estimate in [post 9 of the thread](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749/9):
about 1/16 of Schnorr's cost per byte with SHA-256 hardware acceleration, and
about 1/4 without.

**Which yardstick should consensus use?** The limit has to hold on the
slowest hardware that must keep up with the chain, not on a fast laptop.
SHA-NI is common on recent x86 CPUs, and ARMv8 has SHA-2 instructions, but
not every device has them (the Raspberry Pi 4's CPU, for example, does not).
The 127 figure is a conservative choice. The point here is that the ratio
moves about 5× with the hardware, so cost arguments in compression units
should say which yardstick they use.

## Caveats

- **One machine.** One CPU model, turbo enabled, an otherwise idle system.
  Absolute times will differ elsewhere; the ratios should travel better.
- **Unequal optimization.** libsecp256k1 is heavily optimized for exactly
  this operation. OpenSSL's ML-DSA and SLH-DSA are general-purpose
  implementations, and SLH-DSA shows clear per-hash-call overhead (see the
  summary). Optimized implementations (AVX2 ML-DSA, multi-buffer SHA-256 for
  hash-based schemes) should narrow the gap; they were not measured here.
- **Single verifications only.** Batch verification, where a node uses it,
  would favour Schnorr.
- **Byte-for-byte comparison.** The "CPU/byte" column compares public key plus
  signature bytes and ignores where those bytes sit. A real weight rule depends
  on whether the key is in the output (4 WU per byte) or in the witness
  (1 WU per byte).
- **Where a per-signature cost is charged matters.** hyperminer, who runs
  ML-DSA-44 in consensus on another chain, reports a pitfall
  ([issue #2](https://github.com/Zaenus/btc-safe/issues/2)). They set a
  sigop-style count for these signatures from a different implementation's
  benchmark, and it came out about 28× too high. Worse, it was charged where
  legacy sigop counting sees *output* scripts, so it caps how many
  post-quantum outputs a block can create, not how many verifications it
  does. Their advice: if a budget is added, measure on the node first, and
  check which transaction the cost is charged to.
- **Average versus worst case.** SLH-DSA averages assume random digests. A
  signer can grind toward the worst case, so limits should use the worst-case
  column.

## Reproduce

```bash
tools/bench_verify/run.sh 10   # CPU 10 = a performance core here; builds libsecp256k1 v0.8.0
python3 tools/bench_verify/report.py --stat min run1.jsonl run2.jsonl run3.jsonl
python3 tools/bench_verify/slh_dsa_compressions.py
```

`run.sh` needs git, cmake, a C compiler and OpenSSL 3.5+ headers. Run it on
an idle machine.
