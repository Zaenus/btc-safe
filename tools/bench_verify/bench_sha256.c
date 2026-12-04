/*
 * Time one SHA-256 compression (a single 64-byte block) with OpenSSL's
 * SHA256_Transform, the unit hash-based signature costs are quoted in.
 *
 * OpenSSL uses the SHA-NI instructions when the CPU has them. To measure the
 * software path on the same machine, disable them at run time:
 *
 *   OPENSSL_ia32cap=:~0x20000000 ./bench_sha256
 *
 * Prints one JSON object. Built and run by tools/bench_verify/run.sh.
 */

#define _GNU_SOURCE
#define OPENSSL_SUPPRESS_DEPRECATED /* SHA256_Transform is the only per-block API */
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define BATCHES 41
#define ITERS 200000

static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(void) {
    SHA256_CTX ctx;
    unsigned char block[64] = {0};
    double per[BATCHES];
    SHA256_Init(&ctx);
    for (int b = 0; b < BATCHES; b++) {
        double t0 = now_ns();
        for (int i = 0; i < ITERS; i++) {
            SHA256_Transform(&ctx, block);
            block[0] = (unsigned char)ctx.h[0]; /* chain blocks so calls cannot be skipped */
        }
        per[b] = (now_ns() - t0) / ITERS;
    }
    qsort(per, BATCHES, sizeof(double), cmp_double);
    const char *cap = getenv("OPENSSL_ia32cap");
    printf("{\"op\": \"SHA-256 compression\", \"impl\": \"%s\", \"sha_ni_disabled\": %s, "
           "\"ns\": %.2f, \"ns_min\": %.2f}\n",
           OpenSSL_version(OPENSSL_VERSION), cap ? "true" : "false", per[BATCHES / 2], per[0]);
    return 0;
}
