// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Tests for the PD-side Secure Channel handshake (SCS_11..14).
 *
 * The PD's SC state lives in pd->sc; the application bootstraps it by
 * supplying a crypto vtable, an SCBK and/or SCBK-D, and a cUID. Once
 * configured, the PD answers inbound CHLNG/SCRYPT commands, generates
 * RND.B from the crypto vtable's RNG, computes the Client Cryptogram
 * and Initial R-MAC, and ends in `session.established = true` ready
 * for SCS_15..18 traffic in subsequent commits. */

#include "osdp/osdp_commands.h"
#include "osdp/osdp_crc.h"
#include "osdp/osdp_frame.h"
#include "osdp/osdp_pd.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp_sc.h"
#include "sc_test_aes.h"
#include "unity.h"

#include <string.h>

void setUp(void)
{
    /* Reset the test PRNG to a fixed seed so tests get the same RND.B. */
    sc_test_crypto_seed_prng(0xDEADBEEFu);
}
void tearDown(void) {}

/* ---- Mock transport ----------------------------------------------------*/

#define MOCK_BUF_LEN 4096U   /* room for a spec-scale SC frame in both directions */

typedef struct mock_transport {
    uint8_t  incoming[MOCK_BUF_LEN];
    size_t   incoming_len;
    size_t   incoming_off;
    uint8_t  outgoing[MOCK_BUF_LEN];
    size_t   outgoing_len;
    uint32_t now_ms;
} mock_transport_t;

static int mock_read(void *user, uint8_t *buf, size_t cap)
{
    mock_transport_t *m = (mock_transport_t *)user;
    /* Defensive: if a test resets incoming_len without resetting
     * incoming_off, the unsigned subtraction would wrap and we'd
     * read past the end of m->incoming. Clamp here. */
    if (m->incoming_off > m->incoming_len) {
        return 0;
    }
    const size_t avail = m->incoming_len - m->incoming_off;
    const size_t n = (cap < avail) ? cap : avail;
    if (n > 0) {
        (void)memcpy(buf, &m->incoming[m->incoming_off], n);
        m->incoming_off += n;
    }
    return (int)n;
}

/* Reset the mock's incoming buffer to a clean slate before pushing
 * fresh bytes for the next test step. */
static void mock_reset_incoming(mock_transport_t *m)
{
    m->incoming_len = 0;
    m->incoming_off = 0;
}

static int mock_write(void *user, const uint8_t *buf, size_t len)
{
    mock_transport_t *m = (mock_transport_t *)user;
    const size_t free_room = MOCK_BUF_LEN - m->outgoing_len;
    const size_t n = (len < free_room) ? len : free_room;
    if (n > 0) {
        (void)memcpy(&m->outgoing[m->outgoing_len], buf, n);
        m->outgoing_len += n;
    }
    return (int)n;
}

static uint32_t mock_now_ms(void *user)
{
    return ((const mock_transport_t *)user)->now_ms;
}

static void mock_init(mock_transport_t *m, osdp_pd_transport_t *t)
{
    (void)memset(m, 0, sizeof(*m));
    t->read   = mock_read;
    t->write  = mock_write;
    t->now_ms = mock_now_ms;
    t->user   = m;
}

/* ---- Test fixtures -----------------------------------------------------*/

static const uint8_t kSCBK_D[OSDP_SC_KEY_LEN] = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
};
static const uint8_t kSCBK[OSDP_SC_KEY_LEN] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
};
static const uint8_t kCUID[OSDP_SC_CUID_LEN] = {
    0xCA, 0xFE, 0x00, 0x10, 0x01, 0xEF, 0xBE, 0xAD,
};
static const uint8_t kRndA[OSDP_SC_RND_LEN] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
};

/* ---- Helpers -----------------------------------------------------------*/

/* Set up a PD in installation mode: SCBK-D is the only key it holds, so
 * handshakes use selector 0. */
static void configure_pd_install_mode(osdp_pd_t *pd, mock_transport_t *m,
                                      osdp_pd_transport_t *t)
{
    mock_init(m, t);
    osdp_pd_init(pd, 0x05);
    osdp_pd_set_transport(pd, t);
    osdp_pd_set_sc_crypto(pd, sc_test_crypto_tiny_aes());
    osdp_pd_set_sc_scbk_d(pd, kSCBK_D);
    osdp_pd_set_sc_cuid  (pd, kCUID);
}

/* Set up a PD that holds an SCBK, so handshakes use selector 1. It is given
 * SCBK-D as well, as an application that always sets both would, and has to
 * refuse it. */
static void configure_pd_sc(osdp_pd_t *pd, mock_transport_t *m,
                            osdp_pd_transport_t *t)
{
    configure_pd_install_mode(pd, m, t);
    osdp_pd_set_sc_scbk(pd, kSCBK);
}

/* Inject a SCB-bearing command for `address` at the given SCB type / data
 * byte with the supplied payload. */
static void inject_sc_command_to(mock_transport_t *m, uint8_t address,
                                 uint8_t scb_type, uint8_t scb_data_byte,
                                 uint8_t cmd_code,
                                 const uint8_t *payload, size_t payload_len,
                                 uint8_t sequence)
{
    osdp_frame_t f = {0};
    f.address      = address;
    f.reply        = false;
    f.sequence     = sequence;
    f.integrity    = OSDP_INTEGRITY_CRC;
    f.has_scb      = true;
    f.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + 1U);
    f.scb_type     = scb_type;
    f.scb_data     = &scb_data_byte;
    f.scb_data_len = 1;
    f.code         = cmd_code;
    f.payload      = payload;
    f.payload_len  = payload_len;

    uint8_t buf[OSDP_FRAME_MAX_LEN];
    size_t  built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_build(&f, buf, sizeof(buf), &built));
    TEST_ASSERT_LESS_OR_EQUAL_size_t(MOCK_BUF_LEN - m->incoming_len, built);
    (void)memcpy(&m->incoming[m->incoming_len], buf, built);
    m->incoming_len += built;
}

/* The same, for the PD's own address. */
static void inject_sc_command(mock_transport_t *m,
                              uint8_t scb_type, uint8_t scb_data_byte,
                              uint8_t cmd_code,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t sequence)
{
    inject_sc_command_to(m, 0x05, scb_type, scb_data_byte, cmd_code,
                         payload, payload_len, sequence);
}

static void decode_first_outgoing(const mock_transport_t *m,
                                  osdp_frame_t *out)
{
    TEST_ASSERT_GREATER_OR_EQUAL(OSDP_FRAME_MIN_LEN_CKSUM, m->outgoing_len);
    /* The builder prepends spec-5.7 marking byte(s) ahead of the SOM;
     * decode the SOM-aligned frame. */
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_decode(m->outgoing + OSDP_FRAME_MARK_LEN,
                                        m->outgoing_len - OSDP_FRAME_MARK_LEN,
                                        out));
}

/* ---- Tests --------------------------------------------------------------*/

static void test_unconfigured_pd_still_naks_sc_frames(void)
{
    /* No SC configuration → existing NAK 0x05 behaviour. */
    mock_transport_t m;
    osdp_pd_transport_t t;
    mock_init(&m, &t);
    osdp_pd_t pd;
    osdp_pd_init(&pd, 0x05);
    osdp_pd_set_transport(&pd, &t);

    inject_sc_command(&m, OSDP_SCS_11, /*selector*/ 0,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

static void test_chlng_yields_ccrypt_reply(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_install_mode(&pd, &m, &t);

    inject_sc_command(&m, OSDP_SCS_11, /*selector*/ 0  /* SCBK-D */,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_TRUE(reply.reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
    TEST_ASSERT_TRUE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_12, reply.scb_type);
    TEST_ASSERT_EQUAL_size_t(1, reply.scb_data_len);
    TEST_ASSERT_EQUAL_HEX8(0, reply.scb_data[0]);  /* selector echoed */
    TEST_ASSERT_EQUAL_size_t(
        OSDP_SC_CUID_LEN + OSDP_SC_RND_LEN + OSDP_SC_CRYPTOGRAM_LEN,
        reply.payload_len);
    /* First 8 bytes of payload are our cUID. */
    TEST_ASSERT_EQUAL_MEMORY(kCUID, reply.payload, OSDP_SC_CUID_LEN);

    /* Verify the Client Cryptogram is exactly what the algorithm
     * predicts: derive S-ENC ourselves and run the cryptogram. */
    const uint8_t *rnd_b = &reply.payload[OSDP_SC_CUID_LEN];
    const uint8_t *got_client = &reply.payload[OSDP_SC_CUID_LEN +
                                               OSDP_SC_RND_LEN];
    osdp_sc_session_keys_t expected_keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_derive_session_keys(sc_test_crypto_tiny_aes(),
                                    kSCBK_D, kRndA, &expected_keys));
    uint8_t expected_client[OSDP_SC_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_client_cryptogram(sc_test_crypto_tiny_aes(),
                                  expected_keys.s_enc,
                                  kRndA, rnd_b, expected_client));
    TEST_ASSERT_EQUAL_MEMORY(expected_client, got_client,
                             OSDP_SC_CRYPTOGRAM_LEN);

    /* Session is not yet established — only after SCRYPT. */
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

static void test_full_handshake_establishes_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    /* Step 1: CHLNG. */
    inject_sc_command(&m, OSDP_SCS_11, /*selector*/ 1 /* SCBK */,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    /* Decode CCRYPT. */
    osdp_frame_t ccrypt;
    decode_first_outgoing(&m, &ccrypt);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, ccrypt.code);

    uint8_t rnd_b[OSDP_SC_RND_LEN];
    (void)memcpy(rnd_b, &ccrypt.payload[OSDP_SC_CUID_LEN], OSDP_SC_RND_LEN);

    /* Compute Server Cryptogram with SCBK to send to the PD. */
    osdp_sc_session_keys_t keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_derive_session_keys(sc_test_crypto_tiny_aes(),
                                    kSCBK, kRndA, &keys));
    uint8_t server_crypto[OSDP_SC_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_server_cryptogram(sc_test_crypto_tiny_aes(),
                                  keys.s_enc,
                                  kRndA, rnd_b, server_crypto));

    /* Step 2: SCRYPT. Clear the outgoing buffer first so we see only
     * the new RMAC_I reply. */
    m.outgoing_len = 0;
    inject_sc_command(&m, OSDP_SCS_13, /*selector*/ 1,
                      OSDP_CMD_SCRYPT, server_crypto,
                      sizeof(server_crypto), 2);
    osdp_pd_tick(&pd);

    osdp_frame_t rmac_i;
    decode_first_outgoing(&m, &rmac_i);
    TEST_ASSERT_TRUE(rmac_i.reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, rmac_i.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_14, rmac_i.scb_type);
    TEST_ASSERT_EQUAL_HEX8(0x01, rmac_i.scb_data[0]);  /* status = ok */
    TEST_ASSERT_EQUAL_size_t(OSDP_SC_MAC_LEN, rmac_i.payload_len);

    /* Verify the R-MAC is what the algorithm predicts. */
    uint8_t expected_rmac[OSDP_SC_MAC_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_initial_rmac(sc_test_crypto_tiny_aes(),
                             keys.s_mac1, keys.s_mac2,
                             server_crypto, expected_rmac));
    TEST_ASSERT_EQUAL_MEMORY(expected_rmac, rmac_i.payload, OSDP_SC_MAC_LEN);

    /* Session is now established and seeded with the Initial R-MAC. */
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
    TEST_ASSERT_EQUAL_MEMORY(expected_rmac, pd.sc.session.last_outbound_mac,
                             OSDP_SC_MAC_LEN);
    TEST_ASSERT_EQUAL_MEMORY(expected_rmac, pd.sc.session.last_inbound_mac,
                             OSDP_SC_MAC_LEN);
}

static void test_scrypt_without_chlng_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    static const uint8_t fake_server_crypto[OSDP_SC_CRYPTOGRAM_LEN] = {0};
    inject_sc_command(&m, OSDP_SCS_13, 1, OSDP_CMD_SCRYPT,
                      fake_server_crypto, sizeof(fake_server_crypto), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

static void test_chlng_with_unconfigured_key_selector_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    mock_init(&m, &t);
    osdp_pd_t pd;
    osdp_pd_init(&pd, 0x05);
    osdp_pd_set_transport(&pd, &t);
    osdp_pd_set_sc_crypto(&pd, sc_test_crypto_tiny_aes());
    /* Configure ONLY SCBK-D, not SCBK. */
    osdp_pd_set_sc_scbk_d(&pd, kSCBK_D);
    osdp_pd_set_sc_cuid  (&pd, kCUID);

    /* CHLNG with selector = 1 (SCBK) — but SCBK isn't set. */
    inject_sc_command(&m, OSDP_SCS_11, /*selector*/ 1,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
}

static void test_chlng_with_wrong_payload_length_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    /* RND.A of 7 bytes (should be 8). */
    static const uint8_t short_rnd[7] = {1,2,3,4,5,6,7};
    inject_sc_command(&m, OSDP_SCS_11, 1, OSDP_CMD_CHLNG,
                      short_rnd, sizeof(short_rnd), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_CMD_LENGTH, reply.payload[0]);
}

static void test_scrypt_with_bad_cryptogram_yields_status_failure(void)
{
    /* Per spec D.1.3.4: if Server Cryptogram doesn't verify, the PD
     * sends RMAC_I with SCB data byte 0xFF and does not establish
     * the session. */
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    /* Step 1: CHLNG (so the PD gets to "got_chlng" state). */
    inject_sc_command(&m, OSDP_SCS_11, 1, OSDP_CMD_CHLNG,
                      kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);
    m.outgoing_len = 0;

    /* Step 2: SCRYPT with deliberately-wrong cryptogram. */
    static const uint8_t wrong[OSDP_SC_CRYPTOGRAM_LEN] = {0xFF};
    inject_sc_command(&m, OSDP_SCS_13, 1, OSDP_CMD_SCRYPT,
                      wrong, sizeof(wrong), 2);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_14, reply.scb_type);
    TEST_ASSERT_EQUAL_HEX8(0xFF, reply.scb_data[0]);  /* failure status */
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

static void test_scs_15_pre_established_returns_unsupported(void)
{
    /* Without an established session, SCS_15..18 traffic NAKs (the
     * handshake must complete first). */
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    static const uint8_t mac_only[OSDP_FRAME_MAC_LEN] = {0};
    /* Build SCS_15 frame manually. */
    osdp_frame_t f = {0};
    f.address      = 0x05;
    f.integrity    = OSDP_INTEGRITY_CRC;
    f.sequence     = 1;
    f.has_scb      = true;
    f.scb_length   = OSDP_SCB_MIN_LEN;
    f.scb_type     = OSDP_SCS_15;
    f.code         = OSDP_CMD_POLL;
    f.mac          = mac_only;
    f.mac_len      = OSDP_FRAME_MAC_LEN;
    uint8_t buf[64]; size_t built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&f, buf, sizeof(buf), &built));
    (void)memcpy(m.incoming, buf, built);
    m.incoming_len = built;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
}

/* ---- Phase 3b: operational SCS_15..18 ---------------------------------- */

/* Run a full handshake with the PD at `address` (SQN 1, then 2) and return
 * the simulated ACU's mirror session afterward. Useful as a setup for
 * operational tests. */
static void perform_handshake_at(osdp_pd_t *pd, mock_transport_t *m,
                                 uint8_t address, uint8_t selector,
                                 osdp_sc_session_t *acu_session_out)
{
    /* CHLNG → CCRYPT */
    inject_sc_command_to(m, address, OSDP_SCS_11, selector,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(pd);
    osdp_frame_t ccrypt;
    decode_first_outgoing(m, &ccrypt);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, ccrypt.code);
    TEST_ASSERT_EQUAL_HEX8(address, ccrypt.address);
    uint8_t rnd_b[OSDP_SC_RND_LEN];
    (void)memcpy(rnd_b, &ccrypt.payload[OSDP_SC_CUID_LEN], OSDP_SC_RND_LEN);

    /* Compute Server Cryptogram on the ACU side. */
    const uint8_t *key = (selector == 1) ? kSCBK : kSCBK_D;
    osdp_sc_session_keys_t keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_derive_session_keys(sc_test_crypto_tiny_aes(),
                                    key, kRndA, &keys));
    uint8_t server_crypto[OSDP_SC_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_server_cryptogram(sc_test_crypto_tiny_aes(),
                                  keys.s_enc, kRndA, rnd_b, server_crypto));

    /* SCRYPT → RMAC_I */
    m->outgoing_len = 0;
    inject_sc_command_to(m, address, OSDP_SCS_13, selector,
                         OSDP_CMD_SCRYPT, server_crypto,
                         sizeof(server_crypto), 2);
    osdp_pd_tick(pd);
    osdp_frame_t rmac_i;
    decode_first_outgoing(m, &rmac_i);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, rmac_i.code);
    TEST_ASSERT_EQUAL_HEX8(address, rmac_i.address);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(pd));

    /* Build the ACU's mirror session: same keys, both MAC chain
     * entries seeded with the same Initial R-MAC. */
    osdp_sc_session_init(acu_session_out);
    acu_session_out->keys = keys;
    (void)memcpy(acu_session_out->last_outbound_mac,
                 rmac_i.payload, OSDP_SC_MAC_LEN);
    (void)memcpy(acu_session_out->last_inbound_mac,
                 rmac_i.payload, OSDP_SC_MAC_LEN);
    acu_session_out->established = true;

    /* Clear outgoing for clean per-test setup. */
    m->outgoing_len = 0;
}

/* The same, at the PD's own address. */
static void perform_handshake(osdp_pd_t *pd, mock_transport_t *m,
                              uint8_t selector,
                              osdp_sc_session_t *acu_session_out)
{
    perform_handshake_at(pd, m, 0x05, selector, acu_session_out);
}

/* Application handler for SC operational tests: ACK for POLL,
 * a fixed osdp_PDID-style payload for ID, otherwise NOT_SUPPORTED. */
static const uint8_t kSamplePdid[12] = {
    0xCA, 0xFE, 0x00, 0x10, 0x01,
    0xEF, 0xBE, 0xAD, 0xDE,
    0x01, 0x02, 0x03,
};

static osdp_status_t sc_app_handler(void *user, uint8_t cmd_code,
                                    const uint8_t *payload,
                                    size_t payload_len,
                                    osdp_pd_reply_t *reply)
{
    (void)user; (void)payload; (void)payload_len;
    switch (cmd_code) {
    case OSDP_CMD_POLL:
        reply->code        = OSDP_REPLY_ACK;
        reply->payload     = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    case OSDP_CMD_ID:
        reply->code        = OSDP_REPLY_PDID;
        reply->payload     = kSamplePdid;
        reply->payload_len = sizeof(kSamplePdid);
        return OSDP_OK;
    default:
        return OSDP_ERR_NOT_SUPPORTED;
    }
}

static void test_scs_15_round_trip_yields_scs_16_ack(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* ACU builds a SCS_15 POLL: empty payload, MAC over header+code. */
    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_15;
    cmd_template.code        = OSDP_CMD_POLL;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    /* Decode the PD's reply and verify it's a well-formed SCS_16 ACK. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_TRUE(reply.reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, reply.scb_type);
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN, reply.mac_len);

    /* Unwrap on the ACU side; expect the inner code to be ACK. */
    uint8_t plain[64]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
    TEST_ASSERT_EQUAL_size_t(0, plain_len);
}

static void test_scs_17_encrypted_round_trip(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* ACU builds a SCS_17 ID command (1-byte ID type payload). */
    static const uint8_t id_payload = 0x00;
    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_ID;
    cmd_template.payload     = &id_payload;
    cmd_template.payload_len = 1;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);

    uint8_t plain[64]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, reply.code);
    TEST_ASSERT_EQUAL_size_t(sizeof(kSamplePdid), plain_len);
    TEST_ASSERT_EQUAL_MEMORY(kSamplePdid, plain, sizeof(kSamplePdid));
}

static void test_scs_15_unknown_command_yields_scs_18_nak(void)
{
    /* Send a TEXT command under SCS_15. The default handler doesn't
     * know TEXT, so the PD replies with a NAK. The NAK carries a
     * 1-byte reason payload, so per the symmetric wrap rule it goes
     * out as data-bearing SCS_18, not the MAC-only SCS_16. */
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_install_mode(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 0, &acu);

    static const uint8_t text_payload[] = {0,1,0,1,1,0};
    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_15;
    cmd_template.code        = OSDP_CMD_TEXT;
    cmd_template.payload     = text_payload;
    cmd_template.payload_len = sizeof(text_payload);

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);

    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, plain_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNKNOWN_CMD, plain[0]);
}

/* Spec D.6: "If the PD identifies an issue with a session it should reset the
 * session by issuing an unencrypted NAK error code 0x06 on SQN zero." A command
 * whose MAC does not verify is such an issue. */
static void test_scs_15_with_tampered_mac_naks_on_sqn_zero_and_ends_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address    = 0x05;
    cmd_template.integrity  = OSDP_INTEGRITY_CRC;
    cmd_template.sequence   = 3;
    cmd_template.has_scb    = true;
    cmd_template.scb_length = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type   = OSDP_SCS_15;
    cmd_template.code       = OSDP_CMD_POLL;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    /* Flip a bit in the MAC and recompute CRC so the frame still
     * decodes at Layer 1. */
    const size_t crc_offset = cmd_wire_len - 2;
    const size_t mac_offset = crc_offset - OSDP_FRAME_MAC_LEN;
    cmd_wire[mac_offset] ^= 0x10;
    /* Recompute CRC over the frame only (skip the marking byte(s)). */
    const uint16_t crc = osdp_crc16(cmd_wire + OSDP_FRAME_MARK_LEN,
                                    crc_offset - OSDP_FRAME_MARK_LEN);
    cmd_wire[crc_offset]     = (uint8_t)(crc & 0xFFu);
    cmd_wire[crc_offset + 1] = (uint8_t)((crc >> 8) & 0xFFu);

    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_TRUE(reply.reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, reply.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, reply.payload_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));

    /* The ACU recovers with a fresh handshake. */
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
}

/* ---- Link-level errors during Secure Channel (spec D.6) -----------------
 *
 * "In SC mode if the PD detects a link level error such as a CRC error it may
 * either ignore the command and wait for the ACU to retransmit it or respond
 * with an unencrypted NAK error code 0x01 on SQN zero to terminate the
 * session." This PD answers. */

/* Wrap a SCS_15 POLL at `sequence` with the ACU mirror, corrupt its CRC, and
 * leave it as the PD's only pending input. */
static void inject_corrupt_scs_15_poll(mock_transport_t *m,
                                       osdp_sc_session_t *acu,
                                       uint8_t address,
                                       uint8_t sequence)
{
    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address    = address;
    cmd_template.integrity  = OSDP_INTEGRITY_CRC;
    cmd_template.sequence   = sequence;
    cmd_template.has_scb    = true;
    cmd_template.scb_length = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type   = OSDP_SCS_15;
    cmd_template.code       = OSDP_CMD_POLL;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    cmd_wire[cmd_wire_len - 1] ^= 0xFF;   /* corrupt the CRC MSB */

    mock_reset_incoming(m);
    (void)memcpy(m->incoming, cmd_wire, cmd_wire_len);
    m->incoming_len = cmd_wire_len;
}

static void test_bad_crc_during_session_naks_on_sqn_zero_and_ends_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    inject_corrupt_scs_15_poll(&m, &acu, /*address*/ 0x05, /*sequence*/ 3);
    osdp_pd_tick(&pd);

    /* Unencrypted NAK 0x01 on SQN zero: no SCB, no MAC. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_TRUE(reply.reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, reply.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, reply.payload_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_BAD_CHECK, reply.payload[0]);

    /* The session is over on this side too. */
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));

    /* The ACU recovers by re-handshaking and resending: both work. */
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address    = 0x05;
    cmd_template.integrity  = OSDP_INTEGRITY_CRC;
    cmd_template.sequence   = 3;
    cmd_template.has_scb    = true;
    cmd_template.scb_length = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type   = OSDP_SCS_15;
    cmd_template.code       = OSDP_CMD_POLL;
    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;
    osdp_pd_tick(&pd);

    osdp_frame_t ack;
    decode_first_outgoing(&m, &ack);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, ack.scb_type);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &ack,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, ack.code);
}

/* D.6 covers a session. Mid-handshake there is none to terminate: the NAK
 * carries the command's own SQN, and the half-done handshake survives, so
 * an ACU that resends the damaged osdp_SCRYPT still completes it. */
static void test_bad_crc_mid_handshake_naks_on_command_sqn_and_keeps_handshake(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    /* CHLNG → CCRYPT. */
    inject_sc_command(&m, OSDP_SCS_11, 1, OSDP_CMD_CHLNG,
                      kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);
    osdp_frame_t ccrypt;
    decode_first_outgoing(&m, &ccrypt);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, ccrypt.code);
    uint8_t rnd_b[OSDP_SC_RND_LEN];
    (void)memcpy(rnd_b, &ccrypt.payload[OSDP_SC_CUID_LEN], OSDP_SC_RND_LEN);

    osdp_sc_session_keys_t keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_derive_session_keys(sc_test_crypto_tiny_aes(),
                                    kSCBK, kRndA, &keys));
    uint8_t server_crypto[OSDP_SC_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_server_cryptogram(sc_test_crypto_tiny_aes(),
                                  keys.s_enc, kRndA, rnd_b, server_crypto));

    /* SCRYPT arrives with a bad CRC. */
    mock_reset_incoming(&m);
    inject_sc_command(&m, OSDP_SCS_13, 1, OSDP_CMD_SCRYPT,
                      server_crypto, sizeof(server_crypto), 2);
    m.incoming[m.incoming_len - 1] ^= 0xFF;
    m.outgoing_len = 0;
    osdp_pd_tick(&pd);

    osdp_frame_t nak;
    decode_first_outgoing(&m, &nak);
    TEST_ASSERT_FALSE(nak.has_scb);
    TEST_ASSERT_EQUAL_UINT8(2, nak.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, nak.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_BAD_CHECK, nak.payload[0]);

    /* The resend, intact, completes the handshake. */
    mock_reset_incoming(&m);
    inject_sc_command(&m, OSDP_SCS_13, 1, OSDP_CMD_SCRYPT,
                      server_crypto, sizeof(server_crypto), 2);
    m.outgoing_len = 0;
    osdp_pd_tick(&pd);
    osdp_frame_t rmac_i;
    decode_first_outgoing(&m, &rmac_i);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, rmac_i.code);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
}

/* ---- Regression: SQN-cache must compare bytes, not just SQN -------------
 *
 * Reproduces the failure observed against OSDP.Net's ACUConsole on
 * 2026-05-04: under certain conditions the ACU sends two consecutive
 * commands with the SAME SQN — once after the wraparound 3→1, then
 * again with 1 because its own state-reset path doesn't increment SQN.
 * The PD's retransmit cache (spec 5.9) was matching on SQN ALONE, so
 * the second frame (a different command with the same SQN) hit the
 * cache and replayed the stale reply from the previous command. The
 * ACU saw a wrong-type reply and the SC chain broke for ~8 seconds
 * until its offline timeout fired and it restarted the handshake.
 *
 * Spec 5.9: a retransmit has IDENTICAL wire bytes to the original.
 * Two different commands with the same SQN are NOT retransmits; the
 * PD must process the second one fresh. The cache must therefore
 * compare wire bytes (or at minimum the command code + SCB), not
 * just SQN. */
static void test_scs_15_different_cmd_same_sqn_processes_fresh(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* Command #1: POLL under SCS_15 with SQN=3, the one after the
     * handshake's 1 and 2. */
    osdp_frame_t poll1;
    (void)memset(&poll1, 0, sizeof(poll1));
    poll1.address    = 0x05;
    poll1.integrity  = OSDP_INTEGRITY_CRC;
    poll1.sequence   = 3;
    poll1.has_scb    = true;
    poll1.scb_length = OSDP_SCB_MIN_LEN;
    poll1.scb_type   = OSDP_SCS_15;
    poll1.code       = OSDP_CMD_POLL;

    uint8_t poll1_wire[64]; size_t poll1_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &poll1,
                           poll1_wire, sizeof(poll1_wire), &poll1_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, poll1_wire, poll1_wire_len);
    m.incoming_len = poll1_wire_len;
    osdp_pd_tick(&pd);
    /* Decode and verify-unwrap the ACK so the simulated ACU's chain
     * advances exactly as a real ACU's would. */
    osdp_frame_t poll1_reply;
    decode_first_outgoing(&m, &poll1_reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, poll1_reply.scb_type);
    uint8_t ack1_plain[16]; size_t ack1_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu,
                             &poll1_reply, ack1_plain, sizeof(ack1_plain),
                             &ack1_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, poll1_reply.code);
    m.outgoing_len = 0;

    /* Command #2: same SQN=3 but different code (LSTAT instead of POLL).
     * This simulates the ACUConsole behaviour: same SQN as the previous
     * command, but the bytes are clearly different. The PD must NOT
     * treat this as a retransmit — it must process LSTAT fresh and
     * emit a SCS_16 NAK 0x03. */
    osdp_frame_t lstat;
    (void)memset(&lstat, 0, sizeof(lstat));
    lstat.address    = 0x05;
    lstat.integrity  = OSDP_INTEGRITY_CRC;
    lstat.sequence   = 3;       /* same SQN as the prior POLL */
    lstat.has_scb    = true;
    lstat.scb_length = OSDP_SCB_MIN_LEN;
    lstat.scb_type   = OSDP_SCS_15;
    lstat.code       = OSDP_CMD_LSTAT;

    uint8_t lstat_wire[64]; size_t lstat_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &lstat,
                           lstat_wire, sizeof(lstat_wire), &lstat_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, lstat_wire, lstat_wire_len);
    m.incoming_len = lstat_wire_len;
    osdp_pd_tick(&pd);

    /* The PD must speak — and must not parrot the cached POLL/ACK. */
    TEST_ASSERT_GREATER_THAN_size_t(0, m.outgoing_len);
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    /* NAK carries a 1-byte reason payload, so the wrap step picks
     * the encrypted variant (SCS_18) even though the inbound LSTAT
     * came in as SCS_15. See wrap.c — payload presence dictates the
     * SCB type. */
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    /* If the SQN-only cache fired, this would still be ACK (the cached
     * POLL reply). With the bytes-comparison fix, it's a fresh NAK 0x03
     * for the unknown LSTAT command. */
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK,        reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNKNOWN_CMD,  plain[0]);
}

/* ---- Regression: empty reply to SCS_17 cmd uses SCS_16 ------------------
 *
 * Reproduces the failure observed against OSDP.Net's ACUConsole on
 * 2026-05-04: the ACU sends an osdp_OUT under SCS_17 (encrypted, with
 * the 16-byte output-control payload), expecting an osdp_ACK reply.
 * Our PD was wrapping the empty ACK as SCS_18, which produces 16 bytes
 * of all-padding ciphertext (one 0x80 byte plus 15 zero bytes,
 * encrypted). OSDP.Net's depad logic in IncomingMessage.cs treats that
 * 0-byte case as a depad failure and rejects the reply, freezing the
 * SCS chain at the previous SQN.
 *
 * Per spec D.1.4 ("SCS_17 and SCS_18 also include encrypted message
 * DATA"), the encrypted-payload SCB types are reserved for messages
 * with actual data to encrypt. Empty replies (ACK, etc.) belong under
 * SCS_16 even when the command came in under SCS_17. The PD's MAC
 * chain still rolls correctly either way, but SCS_16 is more spec-
 * aligned and interoperates with OSDP.Net. */
static void test_scs_17_cmd_with_empty_reply_uses_scs_16(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* SCS_17-wrapped POLL: SQN=3, no payload from the cmd side either,
     * but the SCB type is SCS_17 (encrypted). Our default test handler
     * returns ACK with no payload — the empty case. */
    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address    = 0x05;
    cmd_template.integrity  = OSDP_INTEGRITY_CRC;
    cmd_template.sequence   = 3;
    cmd_template.has_scb    = true;
    cmd_template.scb_length = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type   = OSDP_SCS_17;
    cmd_template.code       = OSDP_CMD_POLL;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;
    osdp_pd_tick(&pd);

    /* Decode the reply. The PD must have used SCS_16 (not SCS_18) for
     * the empty ACK, even though the inbound was SCS_17. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, reply.scb_type);
    /* Plain (no encryption): payload is right there as the wire bytes,
     * and for an ACK that means zero. */
    TEST_ASSERT_EQUAL_size_t(0, reply.payload_len);

    /* And the chain still works — verify the ACU side can unwrap it. */
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
    TEST_ASSERT_EQUAL_size_t(0, plain_len);
}

/* ---- Regression: post-NAK chain stays in sync ----------------------------
 *
 * Companion to the bytes-vs-SQN test above. After the PD emits a NAK
 * for an unknown command, the rolling MAC chain has to be in sync for
 * the NEXT (different) command — same scenario, different angle. */
static void test_scs_15_nak_then_valid_poll_chains_correctly(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* Step 1: send an unknown command — TEXT — under SCS_15 with SQN=3.
     * The handler does not implement TEXT, so we expect a SCS_16 NAK. */
    static const uint8_t text_payload[] = {0,1,0,1,1,0};
    osdp_frame_t bad_cmd;
    (void)memset(&bad_cmd, 0, sizeof(bad_cmd));
    bad_cmd.address     = 0x05;
    bad_cmd.integrity   = OSDP_INTEGRITY_CRC;
    bad_cmd.sequence    = 3;
    bad_cmd.has_scb     = true;
    bad_cmd.scb_length  = OSDP_SCB_MIN_LEN;
    bad_cmd.scb_type    = OSDP_SCS_15;
    bad_cmd.code        = OSDP_CMD_TEXT;
    bad_cmd.payload     = text_payload;
    bad_cmd.payload_len = sizeof(text_payload);

    uint8_t bad_wire[64]; size_t bad_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &bad_cmd,
                           bad_wire, sizeof(bad_wire), &bad_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, bad_wire, bad_wire_len);
    m.incoming_len = bad_wire_len;
    osdp_pd_tick(&pd);

    /* Decode and unwrap the NAK on the ACU side so its chain advances.
     * NAK has a 1-byte reason payload, so wrap picks the encrypted
     * variant (SCS_18) regardless of the inbound SCS_15. */
    osdp_frame_t nak_reply;
    decode_first_outgoing(&m, &nak_reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, nak_reply.scb_type);
    uint8_t nak_plain[16]; size_t nak_plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &nak_reply,
                             nak_plain, sizeof(nak_plain), &nak_plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK,        nak_reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNKNOWN_CMD,  nak_plain[0]);

    /* Clear the outgoing buffer so the next assertion sees only the
     * follow-up reply, not the NAK we just consumed. */
    m.outgoing_len = 0;

    /* Step 2: send a valid POLL with SQN=0 (next SQN per spec wraparound
     * 3 → 0 → 1 ...; ACUConsole observed in the wild uses SQN bits
     * 0x0e here, which is SQN=2 — the absolute value doesn't matter
     * for this test, only that it differs from the NAK's SQN). The
     * PD must reply SCS_16 ACK and the wrap chain must verify. */
    osdp_frame_t poll_cmd;
    (void)memset(&poll_cmd, 0, sizeof(poll_cmd));
    poll_cmd.address    = 0x05;
    poll_cmd.integrity  = OSDP_INTEGRITY_CRC;
    poll_cmd.sequence   = 0;
    poll_cmd.has_scb    = true;
    poll_cmd.scb_length = OSDP_SCB_MIN_LEN;
    poll_cmd.scb_type   = OSDP_SCS_15;
    poll_cmd.code       = OSDP_CMD_POLL;

    uint8_t poll_wire[64]; size_t poll_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &poll_cmd,
                           poll_wire, sizeof(poll_wire), &poll_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, poll_wire, poll_wire_len);
    m.incoming_len = poll_wire_len;
    osdp_pd_tick(&pd);

    /* The PD must speak. If we silently drop here, the live ACU times
     * out and restarts the whole SC session. */
    TEST_ASSERT_GREATER_THAN_size_t(0, m.outgoing_len);

    osdp_frame_t ack_reply;
    decode_first_outgoing(&m, &ack_reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, ack_reply.scb_type);

    uint8_t ack_plain[16]; size_t ack_plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &ack_reply,
                             ack_plain, sizeof(ack_plain), &ack_plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, ack_reply.code);
    TEST_ASSERT_EQUAL_size_t(0, ack_plain_len);
}

/* ---- KEYSET runtime rotation -----------------------------------------*/

/* App handler that ACKs everything the spec baseline supports — including
 * KEYSET. The library applies the new SCBK after this returns OSDP_OK. */
static osdp_status_t keyset_friendly_handler(void                 *user,
                                             uint8_t               cmd_code,
                                             const uint8_t        *payload,
                                             size_t                payload_len,
                                             osdp_pd_reply_t      *reply)
{
    (void)user; (void)payload; (void)payload_len;
    switch (cmd_code) {
    case OSDP_CMD_POLL:
    case OSDP_CMD_KEYSET:
        reply->code        = OSDP_REPLY_ACK;
        reply->payload     = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    default:
        return OSDP_ERR_NOT_SUPPORTED;
    }
}

/* Send a SCS_17 KEYSET carrying a valid 16-byte SCBK under an
 * established session, expect SCS_16 ACK, and verify that:
 *   - pd->sc.scbk now equals the new key (rotation actually applied);
 *   - the live session keys are unchanged (no force-restart);
 *   - pd_sc_established() still returns true.
 *
 * This is the behavior the user asked for: rotate the stored SCBK
 * without forcing the ACU to re-handshake mid-session. */
static void test_keyset_under_sc_rotates_scbk_without_restart(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, keyset_friendly_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    /* Capture session keys + counters before the KEYSET — they must
     * survive the rotation untouched. */
    uint8_t s_enc_before [OSDP_SC_KEY_LEN];
    uint8_t s_mac1_before[OSDP_SC_KEY_LEN];
    uint8_t s_mac2_before[OSDP_SC_KEY_LEN];
    (void)memcpy(s_enc_before,  pd.sc.session.keys.s_enc,  OSDP_SC_KEY_LEN);
    (void)memcpy(s_mac1_before, pd.sc.session.keys.s_mac1, OSDP_SC_KEY_LEN);
    (void)memcpy(s_mac2_before, pd.sc.session.keys.s_mac2, OSDP_SC_KEY_LEN);

    /* The new SCBK that the ACU is rotating us to. Deliberately
     * different from kSCBK / kSCBK_D so the assertion below is sharp. */
    static const uint8_t kNewSCBK[OSDP_SC_KEY_LEN] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
    };

    uint8_t keyset_payload[OSDP_KEYSET_HEADER_BYTES + OSDP_SC_KEY_LEN];
    keyset_payload[0] = OSDP_KEYSET_KEY_TYPE_SCBK;
    keyset_payload[1] = OSDP_SC_KEY_LEN;
    (void)memcpy(&keyset_payload[2], kNewSCBK, OSDP_SC_KEY_LEN);

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_KEYSET;
    cmd_template.payload     = keyset_payload;
    cmd_template.payload_len = sizeof(keyset_payload);

    uint8_t cmd_wire[128]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    /* Reply: SCS_16 ACK (empty payload → unencrypted SCS_16 variant). */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, reply.scb_type);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
    TEST_ASSERT_EQUAL_size_t(0, plain_len);

    /* The whole point of this test: the rotated key is in pd.sc.scbk
     * and the session state is unchanged. */
    TEST_ASSERT_TRUE(pd.sc.scbk_set);
    TEST_ASSERT_EQUAL_MEMORY(kNewSCBK, pd.sc.scbk, OSDP_SC_KEY_LEN);
    TEST_ASSERT_EQUAL_MEMORY(s_enc_before,  pd.sc.session.keys.s_enc,  OSDP_SC_KEY_LEN);
    TEST_ASSERT_EQUAL_MEMORY(s_mac1_before, pd.sc.session.keys.s_mac1, OSDP_SC_KEY_LEN);
    TEST_ASSERT_EQUAL_MEMORY(s_mac2_before, pd.sc.session.keys.s_mac2, OSDP_SC_KEY_LEN);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
}

/* If the ACU sends a KEYSET with a malformed payload (wrong length,
 * unsupported key_type, etc.), the library overrides the app handler's
 * ACK with a NAK so the ACU sees the failure. The stored SCBK must be
 * left untouched — corrupting it on a bad write would brick the PD. */
static void test_keyset_with_malformed_payload_naks_and_preserves_scbk(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, keyset_friendly_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    uint8_t scbk_before[OSDP_SC_KEY_LEN];
    (void)memcpy(scbk_before, pd.sc.scbk, OSDP_SC_KEY_LEN);

    /* Header says 16-byte key but payload only carries 4 bytes — the
     * decoder rejects this. */
    static const uint8_t lying_payload[6] = { 0x01, 0x10, 1, 2, 3, 4 };

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_KEYSET;
    cmd_template.payload     = lying_payload;
    cmd_template.payload_len = sizeof(lying_payload);

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, plain_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID, plain[0]);

    /* Stored SCBK must NOT have changed. */
    TEST_ASSERT_EQUAL_MEMORY(scbk_before, pd.sc.scbk, OSDP_SC_KEY_LEN);
}

/* A KEYSET whose envelope is well-formed (key_length matches the trailing
 * bytes) but whose key_type is not SCBK is a *recognized* command with an
 * invalid record — spec Table 47 error 0x09 "Unable to process command
 * record", NOT 0x03 "Unknown Command Code" (KEYSET is implemented). The
 * PD must NAK 0x09 and leave the stored SCBK untouched. */
static void test_keyset_unsupported_key_type_naks_0x09(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, keyset_friendly_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    uint8_t scbk_before[OSDP_SC_KEY_LEN];
    (void)memcpy(scbk_before, pd.sc.scbk, OSDP_SC_KEY_LEN);

    /* key_type 0x02 (not SCBK), key_length 16, 16 bytes of key material.
     * The envelope is internally consistent, so the decoder accepts it;
     * the PD refuses the unsupported key_type. */
    uint8_t bad_type_payload[OSDP_KEYSET_HEADER_BYTES + OSDP_SC_KEY_LEN];
    bad_type_payload[0] = 0x02;
    bad_type_payload[1] = OSDP_SC_KEY_LEN;
    for (size_t i = 0; i < OSDP_SC_KEY_LEN; ++i) {
        bad_type_payload[OSDP_KEYSET_HEADER_BYTES + i] = (uint8_t)(0xA0 + i);
    }

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_KEYSET;
    cmd_template.payload     = bad_type_payload;
    cmd_template.payload_len = sizeof(bad_type_payload);

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, plain_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID, plain[0]);

    /* Stored SCBK must NOT have changed. */
    TEST_ASSERT_EQUAL_MEMORY(scbk_before, pd.sc.scbk, OSDP_SC_KEY_LEN);
}

/* ---- osdp_COMSET under Secure Channel ---------------------------------*/

/* A COMSET arriving under an established session is answered with an
 * SCS_18-wrapped osdp_COM (reporting the new values), and the PD adopts
 * the new address afterwards. The SC session keys survive — like KEYSET,
 * COMSET does not force a re-handshake; the ACU re-establishes comms on
 * the new parameters when it chooses. */
static void test_comset_under_sc_reports_com_and_moves_address(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    uint8_t s_enc_before[OSDP_SC_KEY_LEN];
    (void)memcpy(s_enc_before, pd.sc.session.keys.s_enc, OSDP_SC_KEY_LEN);

    const osdp_comset_cmd_t cs = { .address = 0x0A, .baud_rate = 115200u };
    uint8_t comset_payload[OSDP_COMSET_PAYLOAD_BYTES];
    size_t  cs_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_comset_build(&cs, comset_payload, sizeof(comset_payload), &cs_len));

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_COMSET;
    cmd_template.payload     = comset_payload;
    cmd_template.payload_len = cs_len;

    uint8_t cmd_wire[64]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    /* Reply: SCS_18 (data-bearing) osdp_COM reporting the new values. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_UINT8(0x05, reply.address);   /* still the old address */
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);
    uint8_t plain[16]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_COM, reply.code);

    osdp_com_t com;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_com_decode(plain, plain_len, &com));
    TEST_ASSERT_EQUAL_UINT8(0x0A, com.address);
    TEST_ASSERT_EQUAL_UINT32(115200u, com.baud_rate);

    /* Address adopted; session keys untouched and still established. */
    TEST_ASSERT_EQUAL_UINT8(0x0A, pd.address);
    TEST_ASSERT_EQUAL_MEMORY(s_enc_before, pd.sc.session.keys.s_enc,
                             OSDP_SC_KEY_LEN);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
}

/* ---- Regression: clear-text SQN 0 drops a stale SC session -------------
 *
 * Mirrors OSDP.Net commit 02e478476. A clear-text command at sequence 0
 * means the ACU is (re)starting the connection, so any established Secure
 * Channel session is stale: the PD must drop it and answer the ACU's
 * rediscovery (osdp_CAP / osdp_ID) in the clear until a fresh handshake
 * runs. A *secure* frame at sequence 0 is part of a handshake and must
 * NOT trigger the drop; a non-zero-sequence clear-text command must leave
 * the session intact. */

static void inject_plaintext_command(mock_transport_t *m, uint8_t cmd_code,
                                     const uint8_t *payload, size_t payload_len,
                                     uint8_t sequence)
{
    osdp_frame_t f = {0};
    f.address     = 0x05;
    f.reply       = false;
    f.sequence    = sequence;
    f.integrity   = OSDP_INTEGRITY_CRC;
    f.has_scb     = false;
    f.code        = cmd_code;
    f.payload     = payload;
    f.payload_len = payload_len;

    uint8_t buf[OSDP_FRAME_MAX_LEN];
    size_t  built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&f, buf, sizeof(buf), &built));
    mock_reset_incoming(m);
    (void)memcpy(m->incoming, buf, built);
    m->incoming_len = built;
}

/* Sequence 0 is the ACU's connection-restart sentinel (spec 5.9): the stale
 * session is dropped without that counting as an interleaving violation. But
 * dropping the session is ALL it buys — the command still has to satisfy the
 * secure-mode allowlist, so a restricted command (POLL) is still refused
 * NAK 0x06. SQN 0 is not an escape hatch around Secure Channel. */
static void test_cleartext_sqn0_resets_session_but_still_enforces_allowlist(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    /* Clear-text POLL at SQN 0 during an established session. */
    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_POLL, NULL, 0, /*sequence*/ 0);
    osdp_pd_tick(&pd);

    /* Session dropped... */
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));

    /* ...but POLL is not on the allowlist, so it is still refused. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

/* The reconnect the SQN-0 reset exists to serve: a discovery command at
 * sequence 0 drops the stale session AND is answered, so the ACU is back in
 * discovery in a single message rather than a NAK/retry round trip. */
static void test_cleartext_sqn0_discovery_resets_session_and_processes(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_ID, NULL, 0, /*sequence*/ 0);
    osdp_pd_tick(&pd);

    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, reply.code);
}

static void test_cleartext_nonzero_sqn_also_drops_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    /* ANY clear-text command during an established session tears it down —
     * SQN 2 included, not just the SQN-0 restart case — and is answered
     * NAK 0x06. */
    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_POLL, NULL, 0, /*sequence*/ 2);
    osdp_pd_tick(&pd);

    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

static void test_cleartext_restricted_before_sc_naks_encryption_required(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    /* PD keyed for full security (operational SCBK), no session yet. A
     * restricted clear-text command (POLL) is refused NAK 0x06 — the ACU
     * must establish SC first. Discovery commands (ID/CAP/COMSET) would
     * still be answered in the clear; POLL is not one of them.
     *
     * Deliberately at sequence 0: the restart sentinel drops a stale session
     * but does NOT exempt the command from this allowlist, so SQN 0 cannot be
     * used to drive a full-security PD in the clear. */
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
    inject_plaintext_command(&m, OSDP_CMD_POLL, NULL, 0, /*sequence*/ 0);
    osdp_pd_tick(&pd);

    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

/* ---- osdp_FILETRANSFER under Secure Channel ----------------------------*/

static osdp_status_t sc_file_eval(void *user, const osdp_pd_file_info_t *info)
{
    int *complete = (int *)user;
    if (info->complete) {
        *complete = 1;
    }
    return OSDP_OK;
}

/* A FILETRANSFER carried as SCS_17 is reassembled by the core and answered
 * with an osdp_FTSTAT wrapped as SCS_18; the SC session survives it. */
static void test_filetransfer_under_sc_yields_scs_18_ftstat(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    static uint8_t rxbuf[64];
    int complete = 0;
    osdp_pd_set_file_receiver(&pd, rxbuf, sizeof(rxbuf), sc_file_eval, &complete);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* Whole 4-byte file in one SCS_17 fragment. */
    static const uint8_t frag[4] = { 0x11, 0x22, 0x33, 0x44 };
    const osdp_filetransfer_cmd_t ft = {
        .ft_type       = OSDP_FT_TYPE_OPAQUE,
        .total_size    = 4,
        .offset        = 0,
        .fragment_size = 4,
        .data          = frag,
        .data_len      = 4,
    };
    uint8_t ft_payload[OSDP_FILETRANSFER_HEADER_BYTES + 4];
    size_t  ft_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_filetransfer_build(&ft, ft_payload, sizeof(ft_payload), &ft_len));

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_FILETRANSFER;
    cmd_template.payload     = ft_payload;
    cmd_template.payload_len = ft_len;

    uint8_t cmd_wire[128]; size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);

    uint8_t plain[64]; size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_FTSTAT, reply.code);

    osdp_ftstat_t st;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_ftstat_decode(plain, plain_len, &st));
    TEST_ASSERT_EQUAL_INT16(OSDP_FTSTAT_PROCESSED, st.status_detail);

    TEST_ASSERT_EQUAL_INT(1, complete);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(frag, rxbuf, 4);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
}

/* ---- Caller-supplied buffers on the SC path ---------------------------- */

/* Echoes the decrypted payload straight back. The reply payload IS the
 * pointer the core handed the handler, which on this path is the PD's
 * rx_plain region — so this also proves rx_plain and tx are distinct
 * storage. If they aliased, osdp_sc_wrap_frame would be writing the
 * outbound frame over the very bytes it is reading as the payload. */
static osdp_status_t sc_echo_handler(void *user, uint8_t cmd_code,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     osdp_pd_reply_t *reply)
{
    (void)user; (void)cmd_code;
    reply->code        = OSDP_REPLY_RAW;
    reply->payload     = payload;
    reply->payload_len = payload_len;
    return OSDP_OK;
}

/* An SCS_17 exchange whose plaintext is larger than any existing SC test
 * sends, driven entirely through caller-bound tx / rx_plain regions. Proves
 * the SC path goes through the bindings (it decrypted into the bound
 * rx_plain, and re-encrypted out of it into the bound tx) and that the two
 * regions are genuinely distinct storage — the handler hands back the exact
 * pointer it was given, so any tx/rx_plain overlap corrupts the echo.
 *
 * The payload here is modest; the companion
 * test_sc_payload_past_the_old_scratch_limit_round_trips below covers the
 * large case. */
static void test_bound_buffers_carry_a_large_sc_exchange(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    static uint8_t tx[OSDP_FRAME_MAX_LEN];
    static uint8_t rx_plain[OSDP_FRAME_MAX_LEN];
    const osdp_pd_buffers_t bufs = {
        .tx = tx, .tx_cap = sizeof(tx),
        .rx_plain = rx_plain, .rx_plain_cap = sizeof(rx_plain),
    };
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pd_set_buffers(&pd, &bufs));

    osdp_pd_set_command_handler(&pd, sc_echo_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    static uint8_t big[200];
    for (size_t i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t)((i * 7U) & 0xFFU);
    }

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_TEXT;
    cmd_template.payload     = big;
    cmd_template.payload_len = sizeof(big);

    static uint8_t cmd_wire[OSDP_FRAME_MAX_LEN];
    size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));
    mock_reset_incoming(&m);
    TEST_ASSERT_LESS_OR_EQUAL_size_t(MOCK_BUF_LEN, cmd_wire_len);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);

    static uint8_t plain[OSDP_FRAME_MAX_LEN];
    size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RAW, reply.code);
    /* Every byte round-tripped: decrypted into rx_plain, handed to the app,
     * re-encrypted out of rx_plain into tx, and back. */
    TEST_ASSERT_EQUAL_size_t(sizeof(big), plain_len);
    TEST_ASSERT_EQUAL_MEMORY(big, plain, sizeof(big));
}

/* Secure Channel message size is bounded by the caller's buffer, not by any
 * fixed internal array.
 *
 * osdp_sc_wrap_frame used to encrypt through a 256-byte stack scratch, which
 * capped every SC message there however much output capacity was supplied —
 * so a PD could advertise a 512-byte receive buffer in PDCAP and then fail to
 * produce anything over ~240 under SC. It now encrypts directly into the
 * output at the offset osdp_frame_payload_offset reports.
 *
 * 600 bytes is chosen to sit well past the old ceiling: if the scratch ever
 * comes back, this fails immediately. */
static void test_sc_payload_past_the_old_scratch_limit_round_trips(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    /* The PD needs room for a 600-byte plaintext in both directions. */
    static uint8_t tx[OSDP_FRAME_MAX_LEN];
    static uint8_t rx_plain[OSDP_FRAME_MAX_LEN];
    const osdp_pd_buffers_t bufs = {
        .tx = tx, .tx_cap = sizeof(tx),
        .rx_plain = rx_plain, .rx_plain_cap = sizeof(rx_plain),
    };
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pd_set_buffers(&pd, &bufs));
    osdp_pd_set_command_handler(&pd, sc_echo_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    static uint8_t big[600];
    for (size_t i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t)((i * 31U) & 0xFFU);
    }

    osdp_frame_t cmd_template;
    (void)memset(&cmd_template, 0, sizeof(cmd_template));
    cmd_template.address     = 0x05;
    cmd_template.integrity   = OSDP_INTEGRITY_CRC;
    cmd_template.sequence    = 3;
    cmd_template.has_scb     = true;
    cmd_template.scb_length  = OSDP_SCB_MIN_LEN;
    cmd_template.scb_type    = OSDP_SCS_17;
    cmd_template.code        = OSDP_CMD_TEXT;
    cmd_template.payload     = big;
    cmd_template.payload_len = sizeof(big);

    static uint8_t cmd_wire[OSDP_FRAME_MAX_LEN];
    size_t cmd_wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd_template,
                           cmd_wire, sizeof(cmd_wire), &cmd_wire_len));

    mock_reset_incoming(&m);
    TEST_ASSERT_LESS_OR_EQUAL_size_t(MOCK_BUF_LEN, cmd_wire_len);
    (void)memcpy(m.incoming, cmd_wire, cmd_wire_len);
    m.incoming_len = cmd_wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);

    static uint8_t plain[OSDP_FRAME_MAX_LEN];
    size_t plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &reply,
                             plain, sizeof(plain), &plain_len));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RAW, reply.code);
    /* All 600 bytes survived encrypt-in-place on the way out and
     * decrypt-into-rx_plain on the way in, twice (command and reply). */
    TEST_ASSERT_EQUAL_size_t(sizeof(big), plain_len);
    TEST_ASSERT_EQUAL_MEMORY(big, plain, sizeof(big));
}

/* ---- osdp_BUSY under an established Secure Channel ---------------------
 *
 * Spec 7.19 makes osdp_BUSY one of only three replies allowed outside the
 * SCS packet format. The subtle part is not that it goes out plaintext — it
 * is that it must leave the rolling MAC chain untouched, because the ACU's
 * next SCS_17 will be MACed against the chain state from BEFORE the BUSY.
 * Advancing it would desync the session and the ACU would tear it down.
 */

static osdp_status_t busy_then_ok_handler(void *user, uint8_t cmd_code,
                                          const uint8_t *payload,
                                          size_t payload_len,
                                          osdp_pd_reply_t *reply)
{
    (void)cmd_code; (void)payload; (void)payload_len;
    int *busy_left = (int *)user;
    reply->code        = OSDP_REPLY_ACK;
    reply->payload     = NULL;
    reply->payload_len = 0;
    if (*busy_left > 0) {
        (*busy_left)--;
        return OSDP_ERR_BUSY;
    }
    return OSDP_OK;
}

static void test_busy_under_sc_is_plaintext_and_preserves_the_mac_chain(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    int busy_left = 1;
    osdp_pd_set_command_handler(&pd, busy_then_ok_handler, &busy_left);

    osdp_sc_session_t acu;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);

    /* Snapshot the ACU's chain state so we can prove the PD did not move
     * its own copy: the two must still agree after the BUSY. */
    const osdp_sc_session_t acu_before = acu;

    osdp_frame_t poll;
    (void)memset(&poll, 0, sizeof(poll));
    poll.address    = 0x05;
    poll.integrity  = OSDP_INTEGRITY_CRC;
    poll.sequence   = 2;
    poll.has_scb    = true;
    poll.scb_length = OSDP_SCB_MIN_LEN;
    poll.scb_type   = OSDP_SCS_15;
    poll.code       = OSDP_CMD_POLL;

    uint8_t wire[64];
    size_t  wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &poll,
                           wire, sizeof(wire), &wire_len));
    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, wire, wire_len);
    m.incoming_len = wire_len;

    osdp_pd_tick(&pd);

    osdp_frame_t busy;
    decode_first_outgoing(&m, &busy);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_BUSY, busy.code);
    /* Plaintext: no security block at all, despite an established session. */
    TEST_ASSERT_FALSE(busy.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, busy.sequence);          /* spec 7.19 */
    TEST_ASSERT_EQUAL_size_t(0, busy.payload_len);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));      /* session survives */

    /* The decisive part: the ACU, whose chain state never advanced, sends its
     * next secure command against the SAME chain. If the PD had advanced its
     * own last_inbound_mac while emitting the BUSY, this would fail to
     * verify and be dropped. */
    acu = acu_before;
    poll.sequence = 3;
    wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &poll,
                           wire, sizeof(wire), &wire_len));
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    (void)memcpy(m.incoming, wire, wire_len);
    m.incoming_len = wire_len;
    osdp_pd_tick(&pd);

    osdp_frame_t ack;
    decode_first_outgoing(&m, &ack);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_16, ack.scb_type);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, ack.code);

    /* And it unwraps cleanly on the ACU side, which is the real proof the
     * chains are still in lockstep. */
    uint8_t plain[64];
    size_t  plain_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), &acu, &ack,
                             plain, sizeof(plain), &plain_len));
}

/* ---- Out-of-sequence commands under Secure Channel --------------------- */

/* Put one SCS_15 POLL on the wire. `forge_mac` damages the MAC and repairs the
 * CRC, so the frame decodes and only authentication can reject it. */
static void send_sc_poll(osdp_pd_t *pd, mock_transport_t *m,
                         osdp_sc_session_t *acu, uint8_t address,
                         uint8_t sequence, bool forge_mac)
{
    osdp_frame_t poll;
    (void)memset(&poll, 0, sizeof(poll));
    poll.address    = address;
    poll.integrity  = OSDP_INTEGRITY_CRC;
    poll.sequence   = sequence;
    poll.has_scb    = true;
    poll.scb_length = OSDP_SCB_MIN_LEN;
    poll.scb_type   = OSDP_SCS_15;
    poll.code       = OSDP_CMD_POLL;

    uint8_t wire[64];
    size_t  wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), acu, &poll,
                           wire, sizeof(wire), &wire_len));
    if (forge_mac) {
        const size_t crc_at = wire_len - 2;
        wire[crc_at - 1] ^= 0x10;
        const uint16_t crc = osdp_crc16(wire + OSDP_FRAME_MARK_LEN,
                                        crc_at - OSDP_FRAME_MARK_LEN);
        wire[crc_at]     = (uint8_t)(crc & 0xFFu);
        wire[crc_at + 1] = (uint8_t)(crc >> 8);
    }

    mock_reset_incoming(m);
    m->outgoing_len = 0;
    (void)memcpy(m->incoming, wire, wire_len);
    m->incoming_len = wire_len;
    osdp_pd_tick(pd);
}

/* Decode the PD's reply and unwrap it as the ACU, which fails if the two MAC
 * chains have come apart. Returns the plaintext length. */
static size_t receive_sc_reply(const mock_transport_t *m,
                               osdp_sc_session_t *acu,
                               osdp_frame_t *reply, uint8_t plain[16])
{
    size_t plain_len = 0;
    decode_first_outgoing(m, reply);
    TEST_ASSERT_TRUE(reply->has_scb);
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_unwrap_frame(sc_test_crypto_tiny_aes(), acu, reply,
                             plain, 16, &plain_len));
    return plain_len;
}

/* The ACU sends SQN 3, it is lost, and the ACU moves on to SQN 1. That command
 * verifies, because its MAC chains from the PD's last reply, so only the SQN
 * shows a command went missing. The NAK stays inside the session, and the
 * session carries on. */
static void test_skipped_sequence_under_sc_naks_inside_the_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    osdp_frame_t      reply;
    uint8_t           plain[16];
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);   /* SQN 1, 2 */

    send_sc_poll(&pd, &m, &acu, 0x05, 1, false);
    TEST_ASSERT_EQUAL_size_t(1, receive_sc_reply(&m, &acu, &reply, plain));
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_18, reply.scb_type);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNEXPECTED_SEQUENCE, plain[0]);
    TEST_ASSERT_EQUAL_UINT8(1, reply.sequence);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    send_sc_poll(&pd, &m, &acu, 0x05, 2, false);
    (void)receive_sc_reply(&m, &acu, &reply, plain);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
}

/* A frame that fails its MAC proves nothing about where the ACU is. It is
 * refused for that, not for its SQN, and the sequence is forgotten with the
 * session: the ACU's next command is accepted on whatever SQN it uses. */
static void test_unauthenticated_frame_forgets_the_sequence(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    osdp_frame_t      reply;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);   /* SQN 1, 2 */

    send_sc_poll(&pd, &m, &acu, 0x05, 1, true);         /* 3 would be next */
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);

    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_ID, NULL, 0, 1);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, reply.code);
}

/* A handshake frame out of sequence is refused before it touches the session.
 * The PD holds SCBK-D only, so the clear-text POLL that sets the reference is
 * answered rather than refused 0x06. */
static void test_out_of_sequence_handshake_is_refused(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    mock_init(&m, &t);
    osdp_pd_init(&pd, 0x05);
    osdp_pd_set_transport(&pd, &t);
    osdp_pd_set_sc_crypto(&pd, sc_test_crypto_tiny_aes());
    osdp_pd_set_sc_scbk_d(&pd, kSCBK_D);
    osdp_pd_set_sc_cuid(&pd, kCUID);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_frame_t reply;
    inject_plaintext_command(&m, OSDP_CMD_POLL, NULL, 0, 1);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);

    m.outgoing_len = 0;
    inject_sc_command(&m, OSDP_SCS_11, /*selector*/ 0,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 3);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNEXPECTED_SEQUENCE, reply.payload[0]);

    /* The PD agrees on SQN 3 now, so a handshake from SQN 1 goes through. */
    osdp_sc_session_t acu;
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    perform_handshake(&pd, &m, /*selector*/ 0, &acu);
}

/* Spec 5.9 Table 1: 0x7F works "just as if it matched" the PD's own address.
 * For Secure Channel that means the handshake replies go to 0xFF too
 * (perform_handshake_at checks both), and traffic then runs there. */
static void test_secure_session_at_the_config_address(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    osdp_frame_t      reply;
    uint8_t           plain[16];
    perform_handshake_at(&pd, &m, OSDP_CONFIG_ADDR, /*selector*/ 1, &acu);

    send_sc_poll(&pd, &m, &acu, OSDP_CONFIG_ADDR, 3, false);
    (void)receive_sc_reply(&m, &acu, &reply, plain);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_CONFIG_ADDR, reply.address);

    send_sc_poll(&pd, &m, &acu, OSDP_CONFIG_ADDR, 2, false);
    TEST_ASSERT_EQUAL_size_t(1, receive_sc_reply(&m, &acu, &reply, plain));
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNEXPECTED_SEQUENCE, plain[0]);
    TEST_ASSERT_EQUAL_HEX8(OSDP_CONFIG_ADDR, reply.address);
}

/* A damaged command sent to 0x7F ends the session as one sent to the PD's own
 * address does, and the NAK goes back to 0xFF. */
static void test_bad_crc_during_session_at_the_config_address(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_sc_session_t acu;
    perform_handshake_at(&pd, &m, OSDP_CONFIG_ADDR, /*selector*/ 1, &acu);
    inject_corrupt_scs_15_poll(&m, &acu, OSDP_CONFIG_ADDR, /*sequence*/ 3);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_CONFIG_ADDR, reply.address);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, reply.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_BAD_CHECK, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

/* ---- osdp_KEYSET that is refused ---------------------------------------
 *
 * The PD's key and the ACU's must change together or not at all: whenever the
 * ACU hears anything but ACK, the PD keeps the key it had. */

typedef struct {
    osdp_status_t status;        /* what the handler returns for KEYSET     */
    uint8_t       reply_code;    /* what it puts in the reply first; 0 = leave */
    unsigned int  keyset_calls;
} keyset_app_t;

static osdp_status_t scripted_keyset_handler(void            *user,
                                             uint8_t          cmd_code,
                                             const uint8_t   *payload,
                                             size_t           payload_len,
                                             osdp_pd_reply_t *reply)
{
    static const uint8_t refused = OSDP_NAK_RECORD_INVALID;
    keyset_app_t *app = (keyset_app_t *)user;
    (void)payload; (void)payload_len;

    if (cmd_code != OSDP_CMD_KEYSET) {
        return OSDP_ERR_NOT_SUPPORTED;
    }
    app->keyset_calls++;
    if (app->reply_code != 0) {
        reply->code        = app->reply_code;
        reply->payload     = &refused;
        reply->payload_len = 1;
    }
    return app->status;
}

/* Lay out an osdp_KEYSET payload for a key of `key_len` bytes of 0xA7. */
static size_t keyset_payload(uint8_t key_type, uint8_t key_len, uint8_t out[34])
{
    out[0] = key_type;
    out[1] = key_len;
    (void)memset(&out[OSDP_KEYSET_HEADER_BYTES], 0xA7, key_len);
    return OSDP_KEYSET_HEADER_BYTES + (size_t)key_len;
}

/* Send one osdp_KEYSET inside a new session on the key `selector` picks, and
 * return the NAK code that comes back, or 0 for an ACK. */
static uint8_t keyset_under_sc_on(osdp_pd_t *pd, mock_transport_t *m,
                                  uint8_t selector,
                                  uint8_t key_type, uint8_t key_len)
{
    osdp_sc_session_t acu;
    perform_handshake(pd, m, selector, &acu);   /* SQN 1, 2 */

    uint8_t      payload[34];
    osdp_frame_t cmd;
    (void)memset(&cmd, 0, sizeof(cmd));
    cmd.address     = 0x05;
    cmd.integrity   = OSDP_INTEGRITY_CRC;
    cmd.sequence    = 3;
    cmd.has_scb     = true;
    cmd.scb_length  = OSDP_SCB_MIN_LEN;
    cmd.scb_type    = OSDP_SCS_17;
    cmd.code        = OSDP_CMD_KEYSET;
    cmd.payload     = payload;
    cmd.payload_len = keyset_payload(key_type, key_len, payload);

    mock_reset_incoming(m);
    m->outgoing_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_wrap_frame(sc_test_crypto_tiny_aes(), &acu, &cmd,
                           m->incoming, sizeof(m->incoming),
                           &m->incoming_len));
    osdp_pd_tick(pd);

    osdp_frame_t reply;
    uint8_t      plain[16] = {0};
    const size_t plain_len = receive_sc_reply(m, &acu, &reply, plain);
    if (reply.code == OSDP_REPLY_ACK) {
        return 0;
    }
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, plain_len);
    return plain[0];
}

/* The same, in a session on the PD's SCBK. */
static uint8_t keyset_under_sc(osdp_pd_t *pd, mock_transport_t *m,
                               uint8_t key_type, uint8_t key_len)
{
    return keyset_under_sc_on(pd, m, /*selector*/ 1, key_type, key_len);
}

static void test_keyset_the_application_refuses_keeps_the_key(void)
{
    static const struct {
        osdp_status_t status;
        uint8_t       reply_code;
        uint8_t       expected_nak;
    } cases[] = {
        { OSDP_ERR_NOT_SUPPORTED, 0,              OSDP_NAK_UNKNOWN_CMD    },
        { OSDP_ERR_INVALID_ARG,   0,              OSDP_NAK_RECORD_INVALID },
        { OSDP_ERR_BAD_PAYLOAD,   0,              OSDP_NAK_CMD_LENGTH     },
        { OSDP_OK,                OSDP_REPLY_NAK, OSDP_NAK_RECORD_INVALID },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mock_transport_t m;
        osdp_pd_transport_t t;
        osdp_pd_t pd;
        keyset_app_t app = { cases[i].status, cases[i].reply_code, 0 };
        configure_pd_sc(&pd, &m, &t);
        osdp_pd_set_command_handler(&pd, scripted_keyset_handler, &app);

        TEST_ASSERT_EQUAL_HEX8(cases[i].expected_nak,
            keyset_under_sc(&pd, &m, OSDP_KEYSET_KEY_TYPE_SCBK,
                            OSDP_SC_KEY_LEN));
        TEST_ASSERT_EQUAL_UINT(1, app.keyset_calls);
        TEST_ASSERT_EQUAL_MEMORY(kSCBK, pd.sc.scbk, OSDP_SC_KEY_LEN);
    }
}

static void test_keyset_without_a_handler_keeps_the_key(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_sc(&pd, &m, &t);

    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNKNOWN_CMD,
        keyset_under_sc(&pd, &m, OSDP_KEYSET_KEY_TYPE_SCBK, OSDP_SC_KEY_LEN));
    TEST_ASSERT_EQUAL_MEMORY(kSCBK, pd.sc.scbk, OSDP_SC_KEY_LEN);
}

/* The handler is where an application persists the key, so it must not be
 * offered one the PD is about to turn down. */
static void test_keyset_the_pd_cannot_use_never_reaches_the_application(void)
{
    static const struct { uint8_t key_type, key_len; } cases[] = {
        { OSDP_KEYSET_KEY_TYPE_SCBK,        8  },
        { OSDP_KEYSET_KEY_TYPE_SCBK,        32 },
        { OSDP_KEYSET_KEY_TYPE_SCBK_AES256, 32 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mock_transport_t m;
        osdp_pd_transport_t t;
        osdp_pd_t pd;
        keyset_app_t app = { OSDP_OK, 0, 0 };
        configure_pd_sc(&pd, &m, &t);
        osdp_pd_set_command_handler(&pd, scripted_keyset_handler, &app);

        TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID,
            keyset_under_sc(&pd, &m, cases[i].key_type, cases[i].key_len));
        TEST_ASSERT_EQUAL_UINT(0, app.keyset_calls);
        TEST_ASSERT_EQUAL_MEMORY(kSCBK, pd.sc.scbk, OSDP_SC_KEY_LEN);
    }
}

/* In the clear the stakes are higher: a first key also switches the PD to
 * refusing clear-text commands, which would lock out an ACU told NAK. */
static void test_refused_clear_text_keyset_does_not_key_the_pd(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    keyset_app_t app = { OSDP_ERR_INVALID_ARG, 0, 0 };
    mock_init(&m, &t);
    osdp_pd_init(&pd, 0x05);
    osdp_pd_set_transport(&pd, &t);
    osdp_pd_set_sc_crypto(&pd, sc_test_crypto_tiny_aes());
    osdp_pd_set_sc_cuid(&pd, kCUID);
    osdp_pd_set_command_handler(&pd, scripted_keyset_handler, &app);

    uint8_t      payload[34];
    const size_t len = keyset_payload(OSDP_KEYSET_KEY_TYPE_SCBK,
                                      OSDP_SC_KEY_LEN, payload);
    osdp_frame_t reply;
    inject_plaintext_command(&m, OSDP_CMD_KEYSET, payload, len, 1);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_FALSE(pd.sc.scbk_set);

    /* The same command, accepted this time, does key it. */
    app.status     = OSDP_OK;
    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_KEYSET, payload, len, 2);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);
    TEST_ASSERT_TRUE(pd.sc.scbk_set);
    TEST_ASSERT_EQUAL_MEMORY(&payload[OSDP_KEYSET_HEADER_BYTES], pd.sc.scbk,
                             OSDP_SC_KEY_LEN);
}

/* ---- Leaving installation mode (spec D.7) ------------------------------
 *
 * SCBK-D is printed in the spec. Once a PD holds a key of its own, accepting
 * SCBK-D would let anyone on the line open a session and replace that key. */

/* Send an osdp_CHLNG for `selector` on SQN 0, which is in sequence whatever
 * came before, and decode the reply. */
static void challenge(osdp_pd_t *pd, mock_transport_t *m, uint8_t selector,
                      osdp_frame_t *reply)
{
    mock_reset_incoming(m);
    m->outgoing_len = 0;
    inject_sc_command(m, OSDP_SCS_11, selector,
                      OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 0);
    osdp_pd_tick(pd);
    decode_first_outgoing(m, reply);
}

static void assert_default_key_refused(osdp_pd_t *pd, mock_transport_t *m)
{
    osdp_frame_t reply;
    challenge(pd, m, /*selector*/ 0, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
}

/* A key set by the application counts, in either order: this is the restart
 * case, with a stored key loaded next to an SCBK-D that is always set. */
static void test_keyed_pd_refuses_the_default_key(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    osdp_frame_t reply;

    configure_pd_sc(&pd, &m, &t);
    assert_default_key_refused(&pd, &m);
    osdp_pd_set_sc_scbk_d(&pd, kSCBK_D);
    assert_default_key_refused(&pd, &m);

    /* Its own key still works, and a session on it outlives the refusal. */
    osdp_sc_session_t acu;
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    perform_handshake(&pd, &m, /*selector*/ 1, &acu);
    assert_default_key_refused(&pd, &m);
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));

    challenge(&pd, &m, /*selector*/ 1, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
}

static void test_keyset_ends_installation_mode(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    keyset_app_t app = { OSDP_ERR_INVALID_ARG, 0, 0 };
    configure_pd_install_mode(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, scripted_keyset_handler, &app);

    /* Refused by the application: the PD has no key yet, so it stays. */
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID,
        keyset_under_sc_on(&pd, &m, /*selector*/ 0,
                           OSDP_KEYSET_KEY_TYPE_SCBK, OSDP_SC_KEY_LEN));
    TEST_ASSERT_FALSE(pd.sc.scbk_set);

    /* Accepted. The session that carried it goes on, but no new one can be
     * opened on SCBK-D. */
    app.status = OSDP_OK;
    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    TEST_ASSERT_EQUAL_HEX8(0,
        keyset_under_sc_on(&pd, &m, /*selector*/ 0,
                           OSDP_KEYSET_KEY_TYPE_SCBK, OSDP_SC_KEY_LEN));
    TEST_ASSERT_TRUE(osdp_pd_sc_established(&pd));
    assert_default_key_refused(&pd, &m);
}

/* A handshake on SCBK-D that was under way when the PD was keyed must not
 * finish: it would open a session on the key the PD no longer accepts. */
static void test_default_key_handshake_cannot_finish_once_keyed(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    keyset_app_t app = { OSDP_OK, 0, 0 };
    osdp_frame_t reply;
    configure_pd_install_mode(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, scripted_keyset_handler, &app);

    challenge(&pd, &m, /*selector*/ 0, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
    osdp_sc_session_keys_t keys;
    uint8_t                server_crypto[OSDP_SC_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_derive_session_keys(sc_test_crypto_tiny_aes(),
                                    kSCBK_D, kRndA, &keys));
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_sc_server_cryptogram(sc_test_crypto_tiny_aes(), keys.s_enc, kRndA,
                                  &reply.payload[OSDP_SC_CUID_LEN],
                                  server_crypto));

    uint8_t      payload[34];
    const size_t len = keyset_payload(OSDP_KEYSET_KEY_TYPE_SCBK,
                                      OSDP_SC_KEY_LEN, payload);
    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_KEYSET, payload, len, 1);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);

    mock_reset_incoming(&m);
    m.outgoing_len = 0;
    inject_sc_command(&m, OSDP_SCS_13, /*selector*/ 0, OSDP_CMD_SCRYPT,
                      server_crypto, sizeof(server_crypto), 2);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_FALSE(osdp_pd_sc_established(&pd));
}

static osdp_status_t counting_handler(void            *user,
                                      uint8_t          cmd_code,
                                      const uint8_t   *payload,
                                      size_t           payload_len,
                                      osdp_pd_reply_t *reply)
{
    unsigned int *calls = (unsigned int *)user;
    (void)payload; (void)payload_len; (void)reply;
    calls[cmd_code]++;
    return OSDP_OK;
}

/* Every command code there is, sent in the clear to a PD that osdp_KEYSET has
 * just keyed. Only the three commands spec D.1 lists may be acted on, on
 * SQN 0 or any other. Each frame carries a well-formed osdp_KEYSET payload,
 * so a gap would show as a changed key as well. */
static void test_newly_keyed_pd_answers_only_discovery_in_the_clear(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    unsigned int calls[256] = {0};
    configure_pd_install_mode(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, counting_handler, calls);
    TEST_ASSERT_EQUAL_HEX8(0,
        keyset_under_sc_on(&pd, &m, /*selector*/ 0,
                           OSDP_KEYSET_KEY_TYPE_SCBK, OSDP_SC_KEY_LEN));
    TEST_ASSERT_EQUAL_UINT(1, calls[OSDP_CMD_KEYSET]);
    (void)memset(calls, 0, sizeof(calls));

    uint8_t key[OSDP_SC_KEY_LEN];
    (void)memcpy(key, pd.sc.scbk, sizeof(key));
    uint8_t other_key[OSDP_KEYSET_HEADER_BYTES + OSDP_SC_KEY_LEN];
    (void)memset(other_key, 0x5E, sizeof(other_key));
    other_key[0] = OSDP_KEYSET_KEY_TYPE_SCBK;
    other_key[1] = OSDP_SC_KEY_LEN;

    for (unsigned int code = 0; code <= 0xFFU; code++) {
        const bool allowed = code == OSDP_CMD_ID || code == OSDP_CMD_CAP ||
                             code == OSDP_CMD_COMSET;
        for (uint8_t sequence = 0; sequence <= 1U; sequence++) {
            osdp_frame_t reply;
            m.outgoing_len = 0;
            inject_plaintext_command(&m, (uint8_t)code, other_key,
                                     sizeof(other_key), sequence);
            osdp_pd_tick(&pd);
            decode_first_outgoing(&m, &reply);

            const bool refused = reply.code == OSDP_REPLY_NAK &&
                                 reply.payload[0] == OSDP_NAK_ENCRYPTION_REQUIRED;
            TEST_ASSERT_EQUAL_MESSAGE(!allowed, refused, "wrong command refused");
        }
        TEST_ASSERT_EQUAL_UINT_MESSAGE(
            (code == OSDP_CMD_ID || code == OSDP_CMD_CAP) ? 2U : 0U,
            calls[code], "wrong command reached the application");
    }
    TEST_ASSERT_EQUAL_MEMORY(key, pd.sc.scbk, sizeof(key));
}

/* A factory reset: without its key the PD is back in installation mode, and
 * without SCBK-D too it has no Secure Channel at all. */
static void test_clearing_the_keys(void)
{
    static const uint8_t zeros[OSDP_SC_KEY_LEN] = {0};
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    osdp_frame_t reply;
    configure_pd_sc(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, sc_app_handler, NULL);

    osdp_pd_clear_sc_scbk(&pd);
    TEST_ASSERT_EQUAL_MEMORY(zeros, pd.sc.scbk, OSDP_SC_KEY_LEN);
    challenge(&pd, &m, /*selector*/ 1, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    challenge(&pd, &m, /*selector*/ 0, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
    m.outgoing_len = 0;
    inject_plaintext_command(&m, OSDP_CMD_POLL, NULL, 0, 0);
    osdp_pd_tick(&pd);
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, reply.code);

    osdp_pd_clear_sc_scbk_d(&pd);
    TEST_ASSERT_EQUAL_MEMORY(zeros, pd.sc.scbk_d, OSDP_SC_KEY_LEN);
    assert_default_key_refused(&pd, &m);

    osdp_pd_clear_sc_scbk(NULL);
    osdp_pd_clear_sc_scbk_d(NULL);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_unconfigured_pd_still_naks_sc_frames);
    RUN_TEST(test_chlng_yields_ccrypt_reply);
    RUN_TEST(test_full_handshake_establishes_session);
    RUN_TEST(test_scrypt_without_chlng_naks);
    RUN_TEST(test_chlng_with_unconfigured_key_selector_naks);
    RUN_TEST(test_chlng_with_wrong_payload_length_naks);
    RUN_TEST(test_scrypt_with_bad_cryptogram_yields_status_failure);
    RUN_TEST(test_scs_15_pre_established_returns_unsupported);
    /* Phase 3b: operational SCS_15..18. */
    RUN_TEST(test_scs_15_round_trip_yields_scs_16_ack);
    RUN_TEST(test_scs_17_encrypted_round_trip);
    RUN_TEST(test_scs_15_unknown_command_yields_scs_18_nak);
    RUN_TEST(test_scs_15_with_tampered_mac_naks_on_sqn_zero_and_ends_session);
    RUN_TEST(test_bad_crc_during_session_naks_on_sqn_zero_and_ends_session);
    RUN_TEST(test_bad_crc_mid_handshake_naks_on_command_sqn_and_keeps_handshake);
    /* Regression: same-SQN-different-bytes must process fresh. */
    RUN_TEST(test_scs_15_different_cmd_same_sqn_processes_fresh);
    /* Regression: empty reply to SCS_17 cmd uses SCS_16, not SCS_18. */
    RUN_TEST(test_scs_17_cmd_with_empty_reply_uses_scs_16);
    /* Regression: post-NAK chain. */
    RUN_TEST(test_scs_15_nak_then_valid_poll_chains_correctly);
    /* KEYSET runtime rotation. */
    RUN_TEST(test_keyset_under_sc_rotates_scbk_without_restart);
    RUN_TEST(test_keyset_with_malformed_payload_naks_and_preserves_scbk);
    RUN_TEST(test_keyset_unsupported_key_type_naks_0x09);
    RUN_TEST(test_keyset_the_application_refuses_keeps_the_key);
    RUN_TEST(test_keyset_without_a_handler_keeps_the_key);
    RUN_TEST(test_keyset_the_pd_cannot_use_never_reaches_the_application);
    RUN_TEST(test_refused_clear_text_keyset_does_not_key_the_pd);
    /* Leaving installation mode. */
    RUN_TEST(test_keyed_pd_refuses_the_default_key);
    RUN_TEST(test_keyset_ends_installation_mode);
    RUN_TEST(test_default_key_handshake_cannot_finish_once_keyed);
    RUN_TEST(test_newly_keyed_pd_answers_only_discovery_in_the_clear);
    RUN_TEST(test_clearing_the_keys);
    RUN_TEST(test_comset_under_sc_reports_com_and_moves_address);
    /* File transfer under SC. */
    RUN_TEST(test_filetransfer_under_sc_yields_scs_18_ftstat);

    RUN_TEST(test_bound_buffers_carry_a_large_sc_exchange);
    RUN_TEST(test_sc_payload_past_the_old_scratch_limit_round_trips);

    RUN_TEST(test_busy_under_sc_is_plaintext_and_preserves_the_mac_chain);
    /* Regression: clear-text SQN 0 drops a stale SC session. */
    RUN_TEST(test_cleartext_sqn0_resets_session_but_still_enforces_allowlist);
    RUN_TEST(test_cleartext_sqn0_discovery_resets_session_and_processes);
    RUN_TEST(test_cleartext_nonzero_sqn_also_drops_session);
    RUN_TEST(test_cleartext_restricted_before_sc_naks_encryption_required);
    /* Out-of-sequence commands, and 0x7F as the PD's own address. */
    RUN_TEST(test_skipped_sequence_under_sc_naks_inside_the_session);
    RUN_TEST(test_unauthenticated_frame_forgets_the_sequence);
    RUN_TEST(test_out_of_sequence_handshake_is_refused);
    RUN_TEST(test_secure_session_at_the_config_address);
    RUN_TEST(test_bad_crc_during_session_at_the_config_address);
    return UNITY_END();
}
