// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Certificates checked against other implementations. The rest of the pairing
 * suite round-trips our own encoder through our own decoder, which cannot
 * show that anyone else agrees.
 *
 *   - OSDP.Net: rebuild the two certificates whose fingerprints it publishes
 *     (docs/pairing-overview.md section 9.1). A fingerprint covers every byte,
 *     signature included, so a match means the encodings are identical.
 *   - OpenSSL: accept a certificate it issued, laid out differently. */

#include "osdp/osdp_pair.h"
#include "osdp_pair_pqclean.h"
#include "pair_test_cert.h"
#include "vectors/openssl_device_cert.h"
#include "unity.h"

#include <string.h>

/* SHA-256 of the demo CA's ML-DSA-44 public key. */
static const uint8_t k_demo_ca_pubkey_sha256[32] = {
    0x6C,0x1C,0x65,0x07,0x19,0x79,0x22,0x5A,0x13,0x9B,0x3E,0xC8,0x46,0x88,
    0xE2,0x68,0x8E,0xC3,0x0F,0xAB,0xE8,0xCC,0x51,0x0C,0xB6,0x88,0xBC,0x43,
    0x5F,0x2D,0x3C,0xB9,
};
/* CertificateAuthority.Demo().EncodeCertificate(). */
static const uint8_t k_osdp_net_ca_fingerprint[32] = {
    0x03,0x2A,0x6E,0x03,0x37,0x50,0xE0,0x76,0x36,0xA2,0x7B,0x3B,0x06,0x6C,
    0xA1,0xB9,0x76,0xE9,0xEB,0x1A,0xE6,0x81,0xA4,0x8E,0x60,0x11,0xDD,0xF0,
    0x72,0xB1,0x9B,0xD4,
};
/* The device certificate issued to ACME Access / AR-200 / SN-0001. */
static const uint8_t k_osdp_net_device_fingerprint[32] = {
    0x35,0x81,0xB1,0x56,0xB0,0xDB,0x99,0x17,0xD1,0xFF,0xB2,0x6F,0x65,0x4D,
    0xFD,0x0A,0x26,0xBB,0x17,0x80,0x20,0xAC,0x65,0x12,0x49,0x84,0x1B,0xEC,
    0x50,0xFA,0xE1,0xB8,
};

static osdp_pair_pqclean_ctx_t s_ca_ctx, s_dev_ctx;
static osdp_pair_crypto_t      s_ca, s_dev;
static uint8_t                 s_key_id[OSDP_X509_KEY_ID_LEN];

static void gen_key(osdp_pair_pqclean_ctx_t *ctx, uint8_t first)
{
    uint8_t seed[32];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(first + i);
    }
    osdp_pair_pqclean_seed_clear();
    osdp_pair_pqclean_seed_push(seed, sizeof(seed));
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_pqclean_gen_dsa(ctx));
}

void setUp(void)
{
    osdp_pair_pqclean_crypto_init(&s_ca, &s_ca_ctx);
    osdp_pair_pqclean_crypto_init(&s_dev, &s_dev_ctx);
    gen_key(&s_ca_ctx, 0x40);
    gen_key(&s_dev_ctx, 0x11);
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_key_id(&s_ca, s_ca_ctx.dsa_pk, s_key_id));
}
void tearDown(void) {}

/* FIPS 204 deterministic signing is the hedged variant with 32 zero bytes in
 * place of the randomness, which is what OSDP.Net's CA uses. */
static size_t issue_deterministic(const osdp_x509_cert_t *cert,
                                  uint8_t *buf, size_t cap)
{
    static const uint8_t zero[32] = { 0 };
    osdp_pair_pqclean_seed_push(zero, sizeof(zero));
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_issue(&s_ca, cert, buf, cap, &n));
    return n;
}

static size_t issue_ca(uint8_t *buf, size_t cap)
{
    static const uint8_t serial[] = { 1 };
    const osdp_x509_cert_t ca = {
        .serial             = serial,
        .serial_len         = sizeof(serial),
        .not_before         = 1577836800,      /* 2020-01-01 */
        .not_after          = 253402300799,    /* 9999-12-31T23:59:59Z */
        .model              = "OSDP-DEMO-CA",  /* the common name */
        .model_len          = 12,
        .public_key         = s_ca_ctx.dsa_pk,
        .public_key_len     = OSDP_MLDSA44_PK_LEN,
        .subject_key_id     = s_key_id,
        .subject_key_id_len = sizeof(s_key_id),
        .is_ca              = true,
    };
    return issue_deterministic(&ca, buf, cap);
}

static void test_regenerated_demo_ca_matches_the_published_key(void)
{
    uint8_t hash[32];
    TEST_ASSERT_EQUAL(OSDP_OK,
        s_ca.sha256(s_ca.user, s_ca_ctx.dsa_pk, OSDP_MLDSA44_PK_LEN, hash));
    TEST_ASSERT_EQUAL_MEMORY(k_demo_ca_pubkey_sha256, hash, sizeof(hash));
}

static void test_ca_certificate_is_identical_to_osdp_net(void)
{
    static uint8_t buf[OSDP_X509_CERT_MAX];
    const size_t n = issue_ca(buf, sizeof(buf));

    uint8_t tp[32];
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_thumbprint(&s_ca, buf, n, tp));
    TEST_ASSERT_EQUAL_MEMORY(k_osdp_net_ca_fingerprint, tp, sizeof(tp));

    osdp_pair_trust_t trust;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_trust_ca_cert(buf, n, &trust));
    TEST_ASSERT_EQUAL_MEMORY(s_ca_ctx.dsa_pk, trust.ca_pubkey,
                             OSDP_MLDSA44_PK_LEN);
    TEST_ASSERT_EQUAL_size_t(sizeof(k_demo_ca_name), trust.ca_name_len);
    TEST_ASSERT_EQUAL_MEMORY(k_demo_ca_name, trust.ca_name,
                             sizeof(k_demo_ca_name));
}

static void test_device_certificate_is_identical_to_osdp_net(void)
{
    static const uint8_t serial[] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    };
    const osdp_x509_cert_t dev = {
        .serial               = serial,
        .serial_len           = sizeof(serial),
        .issuer               = k_demo_ca_name,
        .issuer_len           = sizeof(k_demo_ca_name),
        .not_before           = 1700000000,
        .not_after            = 2000000000,
        .manufacturer         = "ACME Access",
        .manufacturer_len     = 11,
        .model                = "AR-200",
        .model_len            = 6,
        .subject_serial       = "SN-0001",
        .subject_serial_len   = 7,
        .public_key           = s_dev_ctx.dsa_pk,
        .public_key_len       = OSDP_MLDSA44_PK_LEN,
        .authority_key_id     = s_key_id,
        .authority_key_id_len = sizeof(s_key_id),
    };
    static uint8_t buf[OSDP_X509_CERT_MAX];
    const size_t n = issue_deterministic(&dev, buf, sizeof(buf));

    uint8_t tp[32];
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_thumbprint(&s_ca, buf, n, tp));
    TEST_ASSERT_EQUAL_MEMORY(k_osdp_net_device_fingerprint, tp, sizeof(tp));
}

static void test_openssl_certificate_decodes_and_verifies(void)
{
    osdp_x509_cert_t cert;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_decode(k_openssl_device_cert, sizeof(k_openssl_device_cert),
                         &cert));

    static const uint8_t serial[] = {
        0xF1, 0xE2, 0xD3, 0xC4, 0xB5, 0xA6, 0x97, 0x88,
    };
    TEST_ASSERT_EQUAL_size_t(sizeof(serial), cert.serial_len);
    TEST_ASSERT_EQUAL_MEMORY(serial, cert.serial, sizeof(serial));
    TEST_ASSERT_EQUAL_size_t(sizeof(k_demo_ca_name), cert.issuer_len);
    TEST_ASSERT_EQUAL_MEMORY(k_demo_ca_name, cert.issuer,
                             sizeof(k_demo_ca_name));
    TEST_ASSERT_EQUAL_size_t(11, cert.manufacturer_len);
    TEST_ASSERT_EQUAL_MEMORY("ACME Access", cert.manufacturer, 11);
    TEST_ASSERT_EQUAL_size_t(6, cert.model_len);
    TEST_ASSERT_EQUAL_MEMORY("AR-200", cert.model, 6);
    TEST_ASSERT_EQUAL_size_t(7, cert.subject_serial_len);
    TEST_ASSERT_EQUAL_MEMORY("SN-0001", cert.subject_serial, 7);
    TEST_ASSERT_EQUAL_MEMORY(s_dev_ctx.dsa_pk, cert.public_key,
                             OSDP_MLDSA44_PK_LEN);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_verify(&s_ca, &cert, s_ca_ctx.dsa_pk));
    TEST_ASSERT_NOT_EQUAL(OSDP_OK,
        osdp_x509_verify(&s_ca, &cert, s_dev_ctx.dsa_pk));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_regenerated_demo_ca_matches_the_published_key);
    RUN_TEST(test_ca_certificate_is_identical_to_osdp_net);
    RUN_TEST(test_device_certificate_is_identical_to_osdp_net);
    RUN_TEST(test_openssl_certificate_decodes_and_verifies);
    return UNITY_END();
}
