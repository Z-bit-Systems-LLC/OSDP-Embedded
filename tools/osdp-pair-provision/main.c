// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* osdp-pair-provision — issue a PD pairing credential and emit it as a C
 * header a device build can #include.
 *
 * OSDP 3 asymmetric pairing needs three things on the PD before it can run: an
 * X.509 device certificate to present, the matching ML-DSA-44 private key, and
 * a trust anchor to authenticate the ACU against. Producing that set is an
 * offline step, not something a PD does at run time, so it lives in a host
 * tool.
 *
 * The trust anchor here is the OSDP.Net DEMONSTRATION CA, which is derived
 * from the published fixed seed 0x40..0x5F and is therefore reproducible by
 * anyone. That is what makes interop testing possible without exchanging key
 * material, and exactly why the output is unfit for production: every
 * "private" key it can issue is derivable by anyone who reads this file. The
 * emitted header says so, loudly.
 *
 * The CA's private key never reaches the emitted header — only the device's
 * own certificate and key, plus the CA's PUBLIC key as the anchor. A firmware
 * image has no use for a signing key it should never wield, and one sitting
 * in a build tree invites being mistaken for a real one.
 *
 * Host-only tool: stdio and stdlib are fine here, unlike core/ and pd/. */

#include "osdp/osdp_pair.h"
#include "osdp_pair_pqclean.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* SHA-256 of the demo CA's ML-DSA-44 public key, as published by OSDP.Net and
 * pinned by tests/test_pair_crypto.c. Checked after regenerating the CA: if
 * the vendored PQClean ever changes how a seed expands into a keypair, every
 * credential this tool issues would silently stop chaining to the CA the peer
 * trusts, and the failure would surface as an unexplained pairing rejection
 * on a bench. Better to refuse here. */
static const uint8_t k_demo_ca_pubkey_sha256[32] = {
    0x6C,0x1C,0x65,0x07,0x19,0x79,0x22,0x5A,0x13,0x9B,0x3E,0xC8,0x46,0x88,
    0xE2,0x68,0x8E,0xC3,0x0F,0xAB,0xE8,0xCC,0x51,0x0C,0xB6,0x88,0xBC,0x43,
    0x5F,0x2D,0x3C,0xB9,
};

/* SHA-256 fingerprint of the demo CA's certificate, as published by OSDP.Net
 * and pinned by tests/test_pair_interop.c. */
static const uint8_t k_demo_ca_cert_sha256[32] = {
    0x03,0x2A,0x6E,0x03,0x37,0x50,0xE0,0x76,0x36,0xA2,0x7B,0x3B,0x06,0x6C,
    0xA1,0xB9,0x76,0xE9,0xEB,0x1A,0xE6,0x81,0xA4,0x8E,0x60,0x11,0xDD,0xF0,
    0x72,0xB1,0x9B,0xD4,
};

#define DEMO_CA_SEED_FIRST 0x40U
#define DEMO_CA_SEED_LEN   32U
#define DEMO_CA_NAME       "OSDP-DEMO-CA"

typedef struct {
    const char *out_path;
    const char *manufacturer;
    const char *model;
    const char *serial;
    unsigned    device_seed;
    const char *guard;
} cli_t;

static void usage(void)
{
    fprintf(stderr,
        "osdp-pair-provision — issue a demo-CA-signed PD pairing credential\n"
        "\n"
        "  --out <path>            header to write (default pair_credentials.h)\n"
        "  --manufacturer <text>   subject manufacturer (default \"Z-bit Systems\")\n"
        "  --model <text>          subject model        (default \"osdp-pd-mock\")\n"
        "  --serial <text>         subject serial       (default \"PD-0001\")\n"
        "  --device-seed <0-255>   first byte of the device key seed (default 0x80).\n"
        "                          The device key is derived deterministically, so a\n"
        "                          given seed always yields the same credential.\n"
        "  --guard <IDENT>         include guard (default OSDP_PAIR_CREDENTIALS_H)\n"
        "\n"
        "Output is DEMONSTRATION material: the CA is the published OSDP.Net demo\n"
        "CA and the device key is seed-derived, so both are reproducible by\n"
        "anyone. Use for interop and benchmarking only.\n");
}

static bool parse_args(int argc, char **argv, cli_t *out)
{
    out->out_path     = "pair_credentials.h";
    out->manufacturer = "Z-bit Systems";
    out->model        = "osdp-pd-mock";
    out->serial       = "PD-0001";
    out->device_seed  = 0x80U;
    out->guard        = "OSDP_PAIR_CREDENTIALS_H";

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage();
            return false;
        } else if (strcmp(a, "--out") == 0 && i + 1 < argc) {
            out->out_path = argv[++i];
        } else if (strcmp(a, "--manufacturer") == 0 && i + 1 < argc) {
            out->manufacturer = argv[++i];
        } else if (strcmp(a, "--model") == 0 && i + 1 < argc) {
            out->model = argv[++i];
        } else if (strcmp(a, "--serial") == 0 && i + 1 < argc) {
            out->serial = argv[++i];
        } else if (strcmp(a, "--guard") == 0 && i + 1 < argc) {
            out->guard = argv[++i];
        } else if (strcmp(a, "--device-seed") == 0 && i + 1 < argc) {
            out->device_seed = (unsigned)strtoul(argv[++i], NULL, 0) & 0xFFU;
        } else {
            fprintf(stderr, "unknown option: %s\n\n", a);
            usage();
            return false;
        }
    }
    return true;
}

static void fill_iota(uint8_t *buf, size_t len, uint8_t first)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(first + i);
    }
}

/* Sign deterministically (FIPS 204: zero bytes in place of the randomness), so
 * that a given set of options always yields the same certificate. */
static osdp_status_t issue(const osdp_pair_crypto_t *ca,
                           const osdp_x509_cert_t *cert,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    static const uint8_t zero[32] = {0};
    osdp_pair_pqclean_seed_clear();
    osdp_pair_pqclean_seed_push(zero, sizeof(zero));
    return osdp_x509_issue(ca, cert, out, out_cap, out_len);
}

/* Rebuild the demo CA's own certificate, field for field as OSDP.Net does. */
static osdp_status_t issue_ca_cert(const osdp_pair_crypto_t *ca,
                                   const uint8_t ca_pubkey[OSDP_MLDSA44_PK_LEN],
                                   uint8_t *out, size_t out_cap, size_t *out_len)
{
    static const uint8_t serial_no[] = {1};
    uint8_t key_id[OSDP_X509_KEY_ID_LEN];
    const osdp_status_t s = osdp_x509_key_id(ca, ca_pubkey, key_id);
    if (s != OSDP_OK) {
        return s;
    }
    const osdp_x509_cert_t cert = {
        .serial             = serial_no,
        .serial_len         = sizeof(serial_no),
        .not_before         = 1577836800,      /* 2020-01-01 */
        .not_after          = 253402300799,    /* 9999-12-31T23:59:59Z */
        .model              = DEMO_CA_NAME,    /* the common name */
        .model_len          = sizeof(DEMO_CA_NAME) - 1,
        .public_key         = ca_pubkey,
        .public_key_len     = OSDP_MLDSA44_PK_LEN,
        .subject_key_id     = key_id,
        .subject_key_id_len = sizeof(key_id),
        .is_ca              = true,
    };
    return issue(ca, &cert, out, out_cap, out_len);
}

/* Issue an X.509 certificate for `subject_pubkey`, signed by `ca`. */
static osdp_status_t issue_cert(const osdp_pair_crypto_t *ca,
                                const osdp_pair_trust_t *anchor,
                                const uint8_t subject_pubkey[OSDP_MLDSA44_PK_LEN],
                                const cli_t *cli,
                                uint8_t *out, size_t out_cap, size_t *out_len)
{
    static const uint8_t serial_no[] = {1,2,3,4,5,6,7,8};
    const osdp_x509_cert_t cert = {
        .serial               = serial_no,
        .serial_len           = sizeof(serial_no),
        .issuer               = anchor->ca_name,
        .issuer_len           = anchor->ca_name_len,
        /* A wide window on purpose. Nothing checks it yet (see
         * docs/BENCHMARK_PD_PLAN.md section 2.1), and a credential that
         * expires mid-bench would be a confusing way to discover that. */
        .not_before           = 1700000000,
        .not_after            = 4102444800,    /* 2100-01-01 */
        .manufacturer         = cli->manufacturer,
        .manufacturer_len     = strlen(cli->manufacturer),
        .model                = cli->model,
        .model_len            = strlen(cli->model),
        .subject_serial       = cli->serial,
        .subject_serial_len   = strlen(cli->serial),
        .public_key           = subject_pubkey,
        .public_key_len       = OSDP_MLDSA44_PK_LEN,
        .authority_key_id     = anchor->ca_key_id,
        .authority_key_id_len = anchor->ca_key_id_len,
    };
    return issue(ca, &cert, out, out_cap, out_len);
}

static void emit_bytes(FILE *f, const char *name, const uint8_t *b, size_t n)
{
    fprintf(f, "static const uint8_t %s[%zu] = {\n", name, n);
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "%s0x%02X,", (i % 12 == 0) ? "    " : " ", b[i]);
        if (i % 12 == 11 || i + 1 == n) {
            fputc('\n', f);
        }
    }
    fprintf(f, "};\n\n");
}

int main(int argc, char **argv)
{
    cli_t cli;
    if (!parse_args(argc, argv, &cli)) {
        return 2;
    }

    static osdp_pair_pqclean_ctx_t ca_ctx, dev_ctx;
    static osdp_pair_crypto_t      ca_crypto, dev_crypto;
    osdp_pair_pqclean_crypto_init(&ca_crypto, &ca_ctx);
    osdp_pair_pqclean_crypto_init(&dev_crypto, &dev_ctx);

    /* --- Regenerate the demo CA and verify it is the published one. ------ */
    uint8_t ca_seed[DEMO_CA_SEED_LEN];
    fill_iota(ca_seed, sizeof(ca_seed), DEMO_CA_SEED_FIRST);
    osdp_pair_pqclean_seed_clear();
    osdp_pair_pqclean_seed_push(ca_seed, sizeof(ca_seed));
    if (osdp_pair_pqclean_gen_dsa(&ca_ctx) != OSDP_OK) {
        fprintf(stderr, "error: could not generate the demo CA keypair\n");
        return 1;
    }

    uint8_t ca_hash[32];
    if (ca_crypto.sha256(ca_crypto.user, ca_ctx.dsa_pk,
                         OSDP_MLDSA44_PK_LEN, ca_hash) != OSDP_OK) {
        fprintf(stderr, "error: SHA-256 of the CA public key failed\n");
        return 1;
    }
    if (memcmp(ca_hash, k_demo_ca_pubkey_sha256, sizeof(ca_hash)) != 0) {
        fprintf(stderr,
                "error: regenerated demo CA does not match the published\n"
                "       thumbprint. Credentials issued now would not chain to\n"
                "       the CA a peer trusts. Refusing to emit.\n");
        return 1;
    }

    static uint8_t ca_cert[OSDP_X509_CERT_MAX];
    size_t ca_cert_len = 0;
    osdp_pair_trust_t anchor;
    uint8_t ca_fingerprint[32];
    if (issue_ca_cert(&ca_crypto, ca_ctx.dsa_pk, ca_cert, sizeof(ca_cert),
                      &ca_cert_len) != OSDP_OK
        || osdp_pair_trust_ca_cert(ca_cert, ca_cert_len, &anchor) != OSDP_OK
        || osdp_x509_thumbprint(&ca_crypto, ca_cert, ca_cert_len,
                                ca_fingerprint) != OSDP_OK) {
        fprintf(stderr, "error: could not rebuild the demo CA certificate\n");
        return 1;
    }
    if (memcmp(ca_fingerprint, k_demo_ca_cert_sha256,
               sizeof(ca_fingerprint)) != 0) {
        fprintf(stderr,
                "error: rebuilt demo CA certificate does not match the published\n"
                "       fingerprint, so a peer may not accept what it issues.\n"
                "       Refusing to emit.\n");
        return 1;
    }

    /* --- Device keypair, derived from its own seed. ---------------------- */
    uint8_t dev_seed[DEMO_CA_SEED_LEN];
    fill_iota(dev_seed, sizeof(dev_seed), (uint8_t)cli.device_seed);
    osdp_pair_pqclean_seed_clear();
    osdp_pair_pqclean_seed_push(dev_seed, sizeof(dev_seed));
    if (osdp_pair_pqclean_gen_dsa(&dev_ctx) != OSDP_OK) {
        fprintf(stderr, "error: could not generate the device keypair\n");
        return 1;
    }

    /* Guard against the device seed colliding with the CA's: a device holding
     * the CA key could mint credentials for anything the peer trusts. */
    if (memcmp(dev_ctx.dsa_pk, ca_ctx.dsa_pk, OSDP_MLDSA44_PK_LEN) == 0) {
        fprintf(stderr,
                "error: --device-seed reproduces the demo CA's own key.\n");
        return 1;
    }

    static uint8_t cert[OSDP_X509_CERT_MAX];
    size_t cert_len = 0;
    if (issue_cert(&ca_crypto, &anchor, dev_ctx.dsa_pk, &cli,
                   cert, sizeof(cert), &cert_len) != OSDP_OK) {
        fprintf(stderr, "error: could not issue the device certificate; each identity\n"
                "       field is limited to 64 characters, and --serial to letters, digits,\n"
                "       space and '()+,-./:=?\n");
        return 1;
    }

    /* --- Emit. ----------------------------------------------------------- */
    FILE *f = fopen(cli.out_path, "w");
    if (f == NULL) {
        fprintf(stderr, "error: cannot open %s for writing\n", cli.out_path);
        return 1;
    }

    fprintf(f,
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "// Copyright (C) 2026 Z-bit Systems, LLC\n"
        "//\n"
        "// GENERATED by osdp-pair-provision. Do not edit.\n"
        "//\n"
        "// DEMONSTRATION CREDENTIALS — NOT FOR PRODUCTION.\n"
        "// The trust anchor is the OSDP.Net demo CA, derived from the published\n"
        "// seed 0x%02X..0x%02X, and the device key below is derived from seed\n"
        "// 0x%02X.. by the same public procedure. Both are reproducible by\n"
        "// anyone; the private key here is private in name only. Suitable for\n"
        "// interop and benchmarking, and for nothing else.\n"
        "//\n"
        "// Subject: %s / %s / %s\n"
        "\n"
        "#ifndef %s\n"
        "#define %s\n"
        "\n"
        "#include <stdint.h>\n"
        "\n",
        DEMO_CA_SEED_FIRST, DEMO_CA_SEED_FIRST + DEMO_CA_SEED_LEN - 1,
        cli.device_seed,
        cli.manufacturer, cli.model, cli.serial,
        cli.guard, cli.guard);

    fprintf(f,
        "/* Subject identity, for logging. */\n"
        "#define OSDP_PAIR_CREDENTIALS_SUBJECT \"%s / %s / %s\"\n\n",
        cli.manufacturer, cli.model, cli.serial);

    fprintf(f, "/* The PD's X.509 certificate (DER), signed by the demo CA. */\n");
    emit_bytes(f, "osdp_pair_device_cert", cert, cert_len);

    fprintf(f, "/* The PD's long-term ML-DSA-44 public key. */\n");
    emit_bytes(f, "osdp_pair_device_pk", dev_ctx.dsa_pk, OSDP_MLDSA44_PK_LEN);

    fprintf(f, "/* The PD's long-term ML-DSA-44 private key. */\n");
    emit_bytes(f, "osdp_pair_device_sk", dev_ctx.dsa_sk,
               OSDP_PAIR_PQCLEAN_DSA_SK_LEN);

    fprintf(f,
        "/* Trust anchor: the demo CA's PUBLIC key. Its private half is\n"
        " * deliberately absent — a PD never signs on the CA's behalf. */\n");
    emit_bytes(f, "osdp_pair_ca_pk", ca_ctx.dsa_pk, OSDP_MLDSA44_PK_LEN);

    fprintf(f, "/* The demo CA's subject name and key identifier, which the peer's\n"
               " * certificate must name as its issuer. */\n");
    emit_bytes(f, "osdp_pair_ca_name", anchor.ca_name, anchor.ca_name_len);
    emit_bytes(f, "osdp_pair_ca_key_id", anchor.ca_key_id, anchor.ca_key_id_len);

    fprintf(f, "#endif /* %s */\n", cli.guard);
    fclose(f);

    fprintf(stderr,
            "osdp-pair-provision: wrote %s\n"
            "  demo CA verified against the published thumbprint\n"
            "  device cert %zu bytes, subject %s / %s / %s\n",
            cli.out_path, cert_len,
            cli.manufacturer, cli.model, cli.serial);
    return 0;
}
