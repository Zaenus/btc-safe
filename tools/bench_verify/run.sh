#!/usr/bin/env bash
# Build libsecp256k1 (pinned) and the harness, then run the verification
# benchmark pinned to one CPU core.
#
#   tools/bench_verify/run.sh [CPU] [FILTER]
#
# CPU defaults to 0; on hybrid CPUs choose a performance core. FILTER limits the
# OpenSSL schemes (e.g. "ML-DSA"). Needs git, cmake, a C compiler and OpenSSL
# 3.5+ development headers. Writes results to tools/bench_verify/results.jsonl
# and results_sha256.jsonl, and prints a table (tools/bench_verify/report.py).
set -euo pipefail

SECP_TAG=v0.8.0
SECP_COMMIT=6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="$HERE/.build"
CPU="${1:-0}"
FILTER="${2:-}"

if [ ! -f "$BUILD/secp/lib/libsecp256k1.a" ]; then
    rm -rf "$BUILD/secp-src" "$BUILD/secp"
    git clone -q --depth 1 --branch "$SECP_TAG" https://github.com/bitcoin-core/secp256k1.git "$BUILD/secp-src"
    test "$(git -C "$BUILD/secp-src" rev-parse HEAD)" = "$SECP_COMMIT" || { echo "unexpected libsecp256k1 commit" >&2; exit 1; }
    cmake -S "$BUILD/secp-src" -B "$BUILD/secp" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON \
        -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
        -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF >/dev/null
    cmake --build "$BUILD/secp" -j >/dev/null
fi

cc -O2 -o "$BUILD/bench_verify" "$HERE/bench_verify.c" \
    -I"$BUILD/secp-src/include" -DSECP_VERSION="\"$SECP_TAG\"" \
    "$BUILD/secp/lib/libsecp256k1.a" -lcrypto

cc -O2 -o "$BUILD/bench_sha256" "$HERE/bench_sha256.c" -lcrypto

echo "running on CPU $CPU (load: $(cut -d' ' -f1-3 /proc/loadavg))" >&2
taskset -c "$CPU" "$BUILD/bench_verify" $FILTER | tee "$HERE/results.jsonl"
{
    taskset -c "$CPU" "$BUILD/bench_sha256"
    OPENSSL_ia32cap=:~0x20000000 taskset -c "$CPU" "$BUILD/bench_sha256"
} | tee "$HERE/results_sha256.jsonl"
python3 "$HERE/report.py" "$HERE/results.jsonl"
