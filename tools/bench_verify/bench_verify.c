/*
 * Signature verification cost: BIP-340 Schnorr (libsecp256k1) versus
 * ML-DSA and SLH-DSA (OpenSSL 3.5+), in one harness on one core.
 *
 * For each scheme it signs a 32-byte message (standing in for a sighash) and
 * times two things:
 *
 *   verify      verification with the public key already parsed
 *   from_raw    parse the raw public key, then verify, as a node does for
 *               each input (the key and signature arrive as witness bytes)
 *
 * Each figure is the median per-operation time over many timed batches.
 * Output is one JSON object per scheme, one per line.
 *
 * Build and run with tools/bench_verify/run.sh.
 */

#define _GNU_SOURCE
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BATCHES 41
#define TARGET_BATCH_NS 20000000.0 /* ~20 ms per timed batch */

static const unsigned char MSG[32] = "safe-btc verify benchmark msg32";

static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void die(const char *what) {
    fprintf(stderr, "error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

typedef int (*op_fn)(void *state);

/* Median and minimum ns per call of op(state). Every call must return 1. */
static void measure(op_fn op, void *state, double *median, double *min) {
    long iters = 1;
    for (;;) { /* calibrate the batch size */
        double t0 = now_ns();
        for (long i = 0; i < iters; i++)
            if (op(state) != 1) die("operation failed during calibration");
        double dt = now_ns() - t0;
        if (dt > TARGET_BATCH_NS / 4 || iters > (1L << 30)) {
            iters = (long)(iters * TARGET_BATCH_NS / (dt > 1 ? dt : 1)) + 1;
            break;
        }
        iters *= 2;
    }
    double per_op[BATCHES];
    for (int b = 0; b < BATCHES; b++) {
        double t0 = now_ns();
        for (long i = 0; i < iters; i++)
            if (op(state) != 1) die("operation failed");
        per_op[b] = (now_ns() - t0) / iters;
    }
    qsort(per_op, BATCHES, sizeof(double), cmp_double);
    *median = per_op[BATCHES / 2];
    *min = per_op[0];
}

static void report(const char *scheme, const char *impl, size_t pk, size_t sig, double v_med, double v_min,
                   double r_med, double r_min) {
    printf("{\"scheme\": \"%s\", \"impl\": \"%s\", \"pk_bytes\": %zu, \"sig_bytes\": %zu, "
           "\"verify_ns\": %.1f, \"verify_ns_min\": %.1f, \"from_raw_ns\": %.1f, \"from_raw_ns_min\": %.1f}\n",
           scheme, impl, pk, sig, v_med, v_min, r_med, r_min);
    fflush(stdout);
}

/* ---- BIP-340 Schnorr via libsecp256k1 --------------------------------------- */

typedef struct {
    secp256k1_context *ctx;
    secp256k1_xonly_pubkey pk;
    unsigned char pk_raw[32], sig[64];
} schnorr_state;

static int schnorr_verify(void *p) {
    schnorr_state *s = p;
    return secp256k1_schnorrsig_verify(s->ctx, s->sig, MSG, 32, &s->pk);
}

static int schnorr_from_raw(void *p) {
    schnorr_state *s = p;
    secp256k1_xonly_pubkey pk;
    if (!secp256k1_xonly_pubkey_parse(s->ctx, &pk, s->pk_raw)) return 0;
    return secp256k1_schnorrsig_verify(s->ctx, s->sig, MSG, 32, &pk);
}

static void bench_schnorr(void) {
    schnorr_state s;
    unsigned char sk[32];
    secp256k1_keypair kp;
    for (int i = 0; i < 32; i++) sk[i] = (unsigned char)(i + 1);
    s.ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (!secp256k1_keypair_create(s.ctx, &kp, sk)) die("secp256k1 keypair");
    if (!secp256k1_keypair_xonly_pub(s.ctx, &s.pk, NULL, &kp)) die("secp256k1 xonly");
    secp256k1_xonly_pubkey_serialize(s.ctx, s.pk_raw, &s.pk);
    if (!secp256k1_schnorrsig_sign32(s.ctx, s.sig, MSG, &kp, NULL)) die("secp256k1 sign");
    s.sig[0] ^= 1; /* sanity: a corrupted signature must fail */
    if (schnorr_verify(&s) != 0) die("corrupted Schnorr signature verified");
    s.sig[0] ^= 1;
    double vm, vn, rm, rn;
    measure(schnorr_verify, &s, &vm, &vn);
    measure(schnorr_from_raw, &s, &rm, &rn);
    report("BIP-340 Schnorr", "libsecp256k1 " SECP_VERSION, 32, 64, vm, vn, rm, rn);
    secp256k1_context_destroy(s.ctx);
}

/* ---- ML-DSA / SLH-DSA via OpenSSL ------------------------------------------- */

typedef struct {
    const char *alg;
    EVP_PKEY *pkey;
    EVP_MD_CTX *md;
    unsigned char *pk_raw, *sig;
    size_t pk_len, sig_len;
} ossl_state;

static int ossl_verify_with(ossl_state *s, EVP_PKEY *pkey) {
    EVP_MD_CTX_reset(s->md);
    if (EVP_DigestVerifyInit_ex(s->md, NULL, NULL, NULL, NULL, pkey, NULL) != 1) return 0;
    return EVP_DigestVerify(s->md, s->sig, s->sig_len, MSG, sizeof MSG);
}

static int ossl_verify(void *p) {
    ossl_state *s = p;
    return ossl_verify_with(s, s->pkey);
}

static int ossl_from_raw(void *p) {
    ossl_state *s = p;
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key_ex(NULL, s->alg, NULL, s->pk_raw, s->pk_len);
    if (!pk) return 0;
    int ok = ossl_verify_with(s, pk);
    EVP_PKEY_free(pk);
    return ok;
}

static void bench_openssl(const char *alg) {
    ossl_state s = {.alg = alg};
    EVP_PKEY *priv = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    if (!priv) die(alg);
    if (EVP_PKEY_get_raw_public_key(priv, NULL, &s.pk_len) != 1) die("public key length");
    s.pk_raw = malloc(s.pk_len);
    if (EVP_PKEY_get_raw_public_key(priv, s.pk_raw, &s.pk_len) != 1) die("public key");

    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    if (EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, priv, NULL) != 1) die("sign init");
    if (EVP_DigestSign(sctx, NULL, &s.sig_len, MSG, sizeof MSG) != 1) die("signature length");
    s.sig = malloc(s.sig_len);
    if (EVP_DigestSign(sctx, s.sig, &s.sig_len, MSG, sizeof MSG) != 1) die("sign");
    EVP_MD_CTX_free(sctx);

    s.pkey = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, s.pk_raw, s.pk_len);
    if (!s.pkey) die("public key import");
    s.md = EVP_MD_CTX_new();
    s.sig[s.sig_len / 2] ^= 1; /* sanity: a corrupted signature must fail */
    if (ossl_verify(&s) == 1) die("corrupted signature verified");
    ERR_clear_error();
    s.sig[s.sig_len / 2] ^= 1;

    double vm, vn, rm, rn;
    measure(ossl_verify, &s, &vm, &vn);
    measure(ossl_from_raw, &s, &rm, &rn);
    report(alg, OpenSSL_version(OPENSSL_VERSION), s.pk_len, s.sig_len, vm, vn, rm, rn);

    EVP_MD_CTX_free(s.md);
    EVP_PKEY_free(s.pkey);
    EVP_PKEY_free(priv);
    free(s.pk_raw);
    free(s.sig);
}

int main(int argc, char **argv) {
    static const char *const ALGS[] = {
        "ML-DSA-44",          "ML-DSA-65",          "ML-DSA-87",          "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",  "SLH-DSA-SHA2-192s",  "SLH-DSA-SHA2-192f",  "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",  "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
    };
    bench_schnorr();
    for (size_t i = 0; i < sizeof ALGS / sizeof *ALGS; i++)
        if (argc < 2 || strstr(ALGS[i], argv[1])) bench_openssl(ALGS[i]);
    return 0;
}
