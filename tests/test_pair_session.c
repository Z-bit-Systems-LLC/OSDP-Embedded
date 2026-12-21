// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Phase 4/5 pure-session loopback: the real PD-responder and ACU-initiator
 * handshake state machines run against each other over the PQClean backend
 * and must derive an identical SCBK. Certificates are CA-signed; trust is a
 * CA public key. Plus untrusted-CA and tampered-message negatives. */

#include "osdp/osdp_pair.h"
#include "osdp_pair_pqclean.h"
#include "pair_test_cert.h"
#include "unity.h"

#include <string.h>

/* Three crypto contexts: a CA (signs device certs), the ACU, and the PD. */
static osdp_pair_crypto_t   ca_crypto,  acu_crypto,  pd_crypto;
static osdp_pair_pqclean_ctx_t ca_ctx,     acu_ctx,     pd_ctx;

/* Device certificates (CA-signed) presented during the handshake. */
static uint8_t acu_cert[OSDP_X509_CERT_MAX]; static size_t acu_cert_len;
static uint8_t pd_cert[OSDP_X509_CERT_MAX];  static size_t pd_cert_len;

void setUp(void)
{
    osdp_pair_pqclean_crypto_init(&ca_crypto,  &ca_ctx);
    osdp_pair_pqclean_crypto_init(&acu_crypto, &acu_ctx);
    osdp_pair_pqclean_crypto_init(&pd_crypto,  &pd_ctx);
    osdp_pair_pqclean_seed_clear();

    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_pqclean_gen_dsa(&ca_ctx));
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_pqclean_gen_dsa(&acu_ctx));
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_pqclean_gen_dsa(&pd_ctx));

    acu_cert_len = pair_test_make_cert(
        &ca_crypto, ca_ctx.dsa_pk, acu_ctx.dsa_pk,
        "ACME", "ACU-1", "SN-ACU", acu_cert, sizeof(acu_cert));
    pd_cert_len  = pair_test_make_cert(
        &ca_crypto, ca_ctx.dsa_pk, pd_ctx.dsa_pk,
        "ACME", "PD-1", "SN-PD", pd_cert, sizeof(pd_cert));
}
void tearDown(void) {}

/* Session state — static to keep them off the (large) stack frame. */
static osdp_pair_acu_session_t acu;
static osdp_pair_pd_session_t  pd;
static uint8_t msg1[8192], msg2[8192], msg3[4096], result[128];
static size_t  n1, n2, n3, nr;

static void setup_sessions(const uint8_t *pd_ca, const uint8_t *acu_ca)
{
    osdp_pair_local_t acu_local = { acu_cert, acu_cert_len };
    osdp_pair_local_t pd_local  = { pd_cert,  pd_cert_len };
    osdp_pair_trust_t acu_trust = { .ca_pubkey = acu_ca };
    osdp_pair_trust_t pd_trust  = { .ca_pubkey = pd_ca };

    osdp_pair_acu_init(&acu, &acu_crypto, &acu_local, &acu_trust);
    osdp_pair_pd_init(&pd, &pd_crypto, &pd_local, &pd_trust);
}

static void run_full_exchange(void)
{
    setup_sessions(ca_ctx.dsa_pk, ca_ctx.dsa_pk);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));

    bool is_reject = true;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                  &is_reject));
    TEST_ASSERT_FALSE(is_reject);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_msg2(&acu, msg2, n2, msg3, sizeof(msg3), &n3));

    bool ok = false;
    uint8_t pd_scbk[OSDP_PAIR_SCBK_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg3(&pd, msg3, n3, &ok, pd_scbk));
    TEST_ASSERT_TRUE(ok);

    /* Persistence succeeds -> success Result. */
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_build_result(&pd, OSDP_PAIR_STATUS_SUCCESS,
                                  result, sizeof(result), &nr));

    uint8_t acu_scbk[OSDP_PAIR_SCBK_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_result(&acu, result, nr, acu_scbk));

    /* The whole point: both sides independently derive the same SCBK. */
    TEST_ASSERT_EQUAL_MEMORY(pd_scbk, acu_scbk, OSDP_PAIR_SCBK_LEN);
    TEST_ASSERT_EQUAL(OSDP_PAIR_PD_COMPLETE, pd.state);
    TEST_ASSERT_EQUAL(OSDP_PAIR_ACU_COMPLETE, acu.state);
}

static void test_full_handshake_derives_matching_scbk(void)
{
    run_full_exchange();

    /* The PD authenticated the ACU's identity, and vice versa. */
    TEST_ASSERT_EQUAL_MEMORY("SN-ACU", pd.peer.serial, pd.peer.serial_len);
    TEST_ASSERT_EQUAL_MEMORY("SN-PD", acu.peer.serial, acu.peer.serial_len);
}

/* The PD trusts a different CA than signed the ACU cert -> PD rejects at
 * Message 1 with a rejection Result, and the ACU sees the failure. */
static void test_pd_rejects_untrusted_acu(void)
{
    /* PD trusts the PD-context key (not the CA) -> ACU cert won't verify. */
    setup_sessions(pd_ctx.dsa_pk, ca_ctx.dsa_pk);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));

    bool is_reject = false;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                  &is_reject));
    TEST_ASSERT_TRUE(is_reject);
    TEST_ASSERT_EQUAL(OSDP_PAIR_PD_FAILED, pd.state);

    /* The rejection Result is not a valid Message 2 for the ACU. */
    TEST_ASSERT_NOT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_msg2(&acu, msg2, n2, msg3, sizeof(msg3), &n3));
}

/* A tampered Message 3 must fail the PD's signature/MAC verification. */
static void test_pd_rejects_tampered_msg3(void)
{
    setup_sessions(ca_ctx.dsa_pk, ca_ctx.dsa_pk);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));
    bool is_reject = true;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                  &is_reject));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_msg2(&acu, msg2, n2, msg3, sizeof(msg3), &n3));

    /* Flip a byte inside Message 3's signature region. */
    msg3[10] ^= 0x01;

    bool ok = true;
    uint8_t pd_scbk[OSDP_PAIR_SCBK_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg3(&pd, msg3, n3, &ok, pd_scbk));
    TEST_ASSERT_FALSE(ok);
}

/* The ACU must reject a Result whose MAC is wrong. */
static void test_acu_rejects_bad_result_mac(void)
{
    setup_sessions(ca_ctx.dsa_pk, ca_ctx.dsa_pk);

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));
    bool is_reject = true;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                  &is_reject));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_msg2(&acu, msg2, n2, msg3, sizeof(msg3), &n3));
    bool ok = false;
    uint8_t pd_scbk[OSDP_PAIR_SCBK_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg3(&pd, msg3, n3, &ok, pd_scbk));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_build_result(&pd, OSDP_PAIR_STATUS_SUCCESS,
                                  result, sizeof(result), &nr));

    /* Corrupt the last byte (inside mac_R). */
    result[nr - 1] ^= 0x01;

    uint8_t acu_scbk[OSDP_PAIR_SCBK_LEN];
    TEST_ASSERT_NOT_EQUAL(OSDP_OK,
        osdp_pair_acu_process_result(&acu, result, nr, acu_scbk));
    TEST_ASSERT_EQUAL(OSDP_PAIR_ACU_FAILED, acu.state);
}

/* An unknown version or suite is a protocol error, not a trust failure. */
static void test_pd_rejects_unknown_version_and_suite(void)
{
    /* tag, array(6), version, suite: both are one-byte CBOR integers. */
    for (size_t at = 2; at <= 3; at++) {
        setup_sessions(ca_ctx.dsa_pk, ca_ctx.dsa_pk);
        TEST_ASSERT_EQUAL(OSDP_OK,
            osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));
        TEST_ASSERT_EQUAL_HEX8(0x01, msg1[at]);
        msg1[at] = 0x02;

        bool is_reject = false;
        TEST_ASSERT_EQUAL(OSDP_OK,
            osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                      &is_reject));
        TEST_ASSERT_TRUE(is_reject);
        osdp_pair_result_t r;
        TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_result_decode(msg2, n2, &r));
        TEST_ASSERT_EQUAL_UINT64(OSDP_PAIR_STATUS_PROTOCOL, r.status);
    }
}

/* Whether a PD with this trust anchor accepts the ACU's Message 1. */
static bool pd_accepts_acu(const osdp_pair_trust_t *trust)
{
    setup_sessions(ca_ctx.dsa_pk, ca_ctx.dsa_pk);
    pd.trust = *trust;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_acu_create_msg1(&acu, msg1, sizeof(msg1), &n1));
    bool is_reject = false;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_pd_process_msg1(&pd, msg1, n1, msg2, sizeof(msg2), &n2,
                                  &is_reject));
    if (is_reject) {
        osdp_pair_result_t r;
        TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_result_decode(msg2, n2, &r));
        TEST_ASSERT_EQUAL_UINT64(OSDP_PAIR_STATUS_AUTH_FAIL, r.status);
    }
    return !is_reject;
}

/* With the CA's name or key identifier configured, a good signature alone is
 * not enough. */
static void test_ca_name_and_key_id_must_match(void)
{
    uint8_t name[sizeof(k_demo_ca_name)];
    uint8_t key_id[OSDP_X509_KEY_ID_LEN];
    (void)memcpy(name, k_demo_ca_name, sizeof(name));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_key_id(&ca_crypto, ca_ctx.dsa_pk, key_id));

    const osdp_pair_trust_t trust = {
        .ca_pubkey = ca_ctx.dsa_pk,
        .ca_name   = name,   .ca_name_len   = sizeof(name),
        .ca_key_id = key_id, .ca_key_id_len = sizeof(key_id),
    };
    TEST_ASSERT_TRUE(pd_accepts_acu(&trust));

    name[sizeof(name) - 1U] ^= 0x01;
    TEST_ASSERT_FALSE(pd_accepts_acu(&trust));
    name[sizeof(name) - 1U] ^= 0x01;

    key_id[0] ^= 0x01;
    TEST_ASSERT_FALSE(pd_accepts_acu(&trust));
}

/* Pinning takes a self-signed certificate whose fingerprint is listed. */
static void test_pinned_self_signed_certificate(void)
{
    static const uint8_t serial_no[] = { 1 };
    const osdp_x509_cert_t cert = {
        .serial = serial_no, .serial_len = sizeof(serial_no),
        .not_before = 1700000000, .not_after = 2000000000,
        .model = "ACU-1", .model_len = 5,
        .public_key = acu_ctx.dsa_pk, .public_key_len = OSDP_MLDSA44_PK_LEN,
    };
    uint8_t pins[2][OSDP_PAIR_HASH_LEN] = { { 0 } };
    const osdp_pair_trust_t trust = {
        .pinned_thumbprints = (const uint8_t (*)[OSDP_PAIR_HASH_LEN])pins,
        .pinned_count       = 2,
    };

    /* A pinned certificate that a CA issued is not self-signed. */
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_thumbprint(&acu_crypto, acu_cert, acu_cert_len, pins[1]));
    TEST_ASSERT_FALSE(pd_accepts_acu(&trust));

    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_issue(&acu_crypto, &cert, acu_cert, sizeof(acu_cert),
                        &acu_cert_len));
    TEST_ASSERT_FALSE(pd_accepts_acu(&trust));       /* not pinned yet */
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_thumbprint(&acu_crypto, acu_cert, acu_cert_len, pins[1]));
    TEST_ASSERT_TRUE(pd_accepts_acu(&trust));
}

/* Both names at 64 four-byte characters: the peer sees them whole, and the
 * messages carrying the certificates fit their buffers. */
static void test_longest_names_survive_a_handshake(void)
{
    static char name[OSDP_PAIR_NAME_MAX + 1U];
    for (size_t i = 0; i < OSDP_PAIR_STR_MAX; i++) {
        (void)memcpy(&name[4U * i], "\xF0\x9F\x94\x92", 4U);
    }
    static char serial[OSDP_PAIR_STR_MAX + 1U];
    (void)memset(serial, '7', OSDP_PAIR_STR_MAX);

    acu_cert_len = pair_test_make_cert(
        &ca_crypto, ca_ctx.dsa_pk, acu_ctx.dsa_pk,
        name, name, serial, acu_cert, sizeof(acu_cert));
    pd_cert_len = pair_test_make_cert(
        &ca_crypto, ca_ctx.dsa_pk, pd_ctx.dsa_pk,
        name, name, serial, pd_cert, sizeof(pd_cert));

    run_full_exchange();
    TEST_ASSERT_EQUAL_size_t(OSDP_PAIR_NAME_MAX, pd.peer.manufacturer_len);
    TEST_ASSERT_EQUAL_MEMORY(name, pd.peer.manufacturer, OSDP_PAIR_NAME_MAX);
    TEST_ASSERT_EQUAL_size_t(OSDP_PAIR_NAME_MAX, acu.peer.model_len);
    TEST_ASSERT_EQUAL_MEMORY(name, acu.peer.model, OSDP_PAIR_NAME_MAX);
    TEST_ASSERT_EQUAL_size_t(OSDP_PAIR_STR_MAX, acu.peer.serial_len);
}

/* OSDP_X509_TBS_MAX is chosen so that the largest certificate still fits. */
static void test_largest_certificate_fits_message_2(void)
{
    static uint8_t cert[OSDP_X509_CERT_MAX], ct[OSDP_PAIR_CT_LEN];
    static uint8_t core[OSDP_PAIR_CORE_MAX], out[OSDP_PAIR_MSG_MAX];
    static uint8_t sig[OSDP_PAIR_SIG_LEN];
    const uint8_t nonce[OSDP_PAIR_NONCE_LEN] = { 0 };
    const uint8_t mac[OSDP_PAIR_MAC_LEN] = { 0 };
    size_t core_len = 0, n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_msg2_core_encode(nonce, sizeof(nonce), ct, sizeof(ct),
                                   OSDP_PAIR_CRED_CERT, cert, sizeof(cert),
                                   core, sizeof(core), &core_len));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_pair_msg2_encode(core, core_len, sig, sizeof(sig),
                              mac, sizeof(mac), out, sizeof(out), &n));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_full_handshake_derives_matching_scbk);
    RUN_TEST(test_pd_rejects_untrusted_acu);
    RUN_TEST(test_pd_rejects_tampered_msg3);
    RUN_TEST(test_acu_rejects_bad_result_mac);
    RUN_TEST(test_pd_rejects_unknown_version_and_suite);
    RUN_TEST(test_ca_name_and_key_id_must_match);
    RUN_TEST(test_pinned_self_signed_certificate);
    RUN_TEST(test_longest_names_survive_a_handshake);
    RUN_TEST(test_largest_certificate_fits_message_2);
    return UNITY_END();
}
