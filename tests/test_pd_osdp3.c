// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Tests for the PD-side OSDP 3 handshake (SCS_21..24) and
 * operational traffic (SCS_25..28). The PD's OSDP 3 state lives in pd->osdp3;
 * the application supplies a crypto vtable, a 32-byte SCBK, and a cUID.
 * The simulated ACU is built from the OSDP 3 primitives (osdp3_*), so
 * these tests exercise the real PD state machine end to end. */

#include "osdp/osdp_commands.h"
#include "osdp/osdp_crc.h"
#include "osdp/osdp_frame.h"
#include "osdp/osdp_pd.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp3.h"
#include "osdp3_test_crypto.h"
#include "unity.h"

#include <string.h>

void setUp(void)
{
    osdp3_test_crypto_seed_prng(0xA5A5F00Du);
}
void tearDown(void) {}

/* ---- Mock transport ----------------------------------------------------*/

#define MOCK_BUF_LEN 1024U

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

/* ---- Fixtures ----------------------------------------------------------*/

static const uint8_t kSCBK[OSDP3_KEY_LEN] = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
};
static const uint8_t kCUID[OSDP3_CUID_LEN] = {
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
};
static const uint8_t kRndA[OSDP3_RND_LEN] = {
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
};

#define PD_ADDR 0x05u

static void configure_pd_osdp3(osdp_pd_t *pd, mock_transport_t *m,
                             osdp_pd_transport_t *t)
{
    mock_init(m, t);
    osdp_pd_init(pd, PD_ADDR);
    osdp_pd_set_transport(pd, t);
    osdp_pd_set_osdp3_crypto(pd, osdp3_test_crypto());
    osdp_pd_set_osdp3_scbk(pd, kSCBK);
    osdp_pd_set_osdp3_cuid(pd, kCUID);
}

/* Inject an OSDP 3 handshake command (SCB length 3: selector data byte). */
static void inject_osdp3_handshake(mock_transport_t *m,
                                 uint8_t scb_type, uint8_t selector,
                                 uint8_t cmd_code,
                                 const uint8_t *payload, size_t payload_len,
                                 uint8_t sequence)
{
    osdp_frame_t f = {0};
    f.address      = PD_ADDR;
    f.sequence     = sequence;
    f.integrity    = OSDP_INTEGRITY_CRC;
    f.has_scb      = true;
    f.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + 1U);
    f.scb_type     = scb_type;
    f.scb_data     = &selector;
    f.scb_data_len = 1;
    f.code         = cmd_code;
    f.payload      = payload;
    f.payload_len  = payload_len;

    uint8_t buf[OSDP_FRAME_MAX_LEN];
    size_t  built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_build(&f, buf, sizeof(buf), &built));
    mock_reset_incoming(m);
    (void)memcpy(m->incoming, buf, built);
    m->incoming_len = built;
}

static void decode_first_outgoing(const mock_transport_t *m, osdp_frame_t *out)
{
    TEST_ASSERT_GREATER_OR_EQUAL(OSDP_FRAME_MIN_LEN_CKSUM, m->outgoing_len);
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_decode(m->outgoing + OSDP_FRAME_MARK_LEN,
                                        m->outgoing_len - OSDP_FRAME_MARK_LEN,
                                        out));
}

/* ---- Handshake tests ---------------------------------------------------*/

static void test_unconfigured_pd_naks_osdp3_frames(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    mock_init(&m, &t);
    osdp_pd_t pd;
    osdp_pd_init(&pd, PD_ADDR);
    osdp_pd_set_transport(&pd, &t);

    inject_osdp3_handshake(&m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));
}

static void test_chlng_yields_ccrypt(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    inject_osdp3_handshake(&m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_TRUE(reply.reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_22, reply.scb_type);
    TEST_ASSERT_EQUAL_HEX8(OSDP3_SELECTOR, reply.scb_data[0]);
    TEST_ASSERT_EQUAL_size_t(
        OSDP3_CUID_LEN + OSDP3_RND_LEN + OSDP3_CRYPTOGRAM_LEN,
        reply.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(kCUID, reply.payload, OSDP3_CUID_LEN);

    /* Client Cryptogram must match what the algorithm predicts. */
    const uint8_t *rnd_b = &reply.payload[OSDP3_CUID_LEN];
    const uint8_t *got_client =
        &reply.payload[OSDP3_CUID_LEN + OSDP3_RND_LEN];
    osdp3_session_keys_t keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_derive_session_keys(osdp3_test_crypto(), kSCBK, kRndA, rnd_b,
                                     &keys));
    uint8_t expected[OSDP3_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_client_cryptogram(osdp3_test_crypto(), keys.s_enc, kRndA, rnd_b,
                                   expected));
    TEST_ASSERT_EQUAL_MEMORY(expected, got_client, OSDP3_CRYPTOGRAM_LEN);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));
}

static void test_chlng_wrong_selector_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    /* Selector 0x01 is an OSDP 2 device-key selector, not OSDP 3. */
    inject_osdp3_handshake(&m, OSDP_SCS_21, 0x01,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNSUPPORTED_SCB, reply.payload[0]);
}

/* Drive a full handshake, leaving the PD established and returning the
 * mirror ACU session (keys + cUID + counter 0). It runs on SQN 2 and 3, so the
 * first command after it is in sequence on SQN 1. */
static void perform_osdp3_handshake(osdp_pd_t *pd, mock_transport_t *m,
                                  osdp3_session_t *acu_out)
{
    inject_osdp3_handshake(m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 2);
    osdp_pd_tick(pd);
    osdp_frame_t ccrypt;
    decode_first_outgoing(m, &ccrypt);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, ccrypt.code);

    uint8_t rnd_b[OSDP3_RND_LEN];
    (void)memcpy(rnd_b, &ccrypt.payload[OSDP3_CUID_LEN], OSDP3_RND_LEN);

    osdp3_session_keys_t keys;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_derive_session_keys(osdp3_test_crypto(), kSCBK, kRndA, rnd_b,
                                     &keys));
    uint8_t server_crypto[OSDP3_CRYPTOGRAM_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_server_cryptogram(osdp3_test_crypto(), keys.s_enc, kRndA, rnd_b,
                                   server_crypto));

    m->outgoing_len = 0;
    inject_osdp3_handshake(m, OSDP_SCS_23, OSDP3_SELECTOR,
                         OSDP_CMD_SCRYPT, server_crypto,
                         sizeof(server_crypto), 3);
    osdp_pd_tick(pd);
    osdp_frame_t rmac_i;
    decode_first_outgoing(m, &rmac_i);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, rmac_i.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_24, rmac_i.scb_type);
    TEST_ASSERT_EQUAL_HEX8(OSDP3_STATUS_OK, rmac_i.scb_data[0]);
    TEST_ASSERT_EQUAL_size_t(0, rmac_i.payload_len);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(pd));

    osdp3_session_init(acu_out);
    acu_out->keys = keys;
    (void)memcpy(acu_out->cuid, kCUID, OSDP3_CUID_LEN);
    acu_out->counter     = 0;
    acu_out->established  = true;

    m->outgoing_len = 0;
}

static void test_full_handshake_establishes_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));
    TEST_ASSERT_EQUAL_UINT32(0u, pd.osdp3.session.counter);
    TEST_ASSERT_EQUAL_MEMORY(kCUID, pd.osdp3.session.cuid, OSDP3_CUID_LEN);
}

static void test_scrypt_bad_cryptogram_status_fail(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    inject_osdp3_handshake(&m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 1);
    osdp_pd_tick(&pd);
    m.outgoing_len = 0;

    static const uint8_t wrong[OSDP3_CRYPTOGRAM_LEN] = {0xFF};
    inject_osdp3_handshake(&m, OSDP_SCS_23, OSDP3_SELECTOR,
                         OSDP_CMD_SCRYPT, wrong, sizeof(wrong), 2);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_RMAC_I, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP3_STATUS_FAIL, reply.scb_data[0]);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));
}

static void test_scrypt_without_chlng_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    static const uint8_t fake[OSDP3_CRYPTOGRAM_LEN] = {0};
    inject_osdp3_handshake(&m, OSDP_SCS_23, OSDP3_SELECTOR,
                         OSDP_CMD_SCRYPT, fake, sizeof(fake), 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));
}

/* ---- Operational tests -------------------------------------------------*/

static const uint8_t kSamplePdid[12] = {
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    0x01, 0x02, 0x03, 0x04,
};

static osdp_status_t osdp3_app_handler(void *user, uint8_t cmd_code,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     osdp_pd_reply_t *reply)
{
    (void)user; (void)payload; (void)payload_len;
    switch (cmd_code) {
    case OSDP_CMD_POLL:
        reply->code = OSDP_REPLY_ACK; reply->payload = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    case OSDP_CMD_ID:
        reply->code = OSDP_REPLY_PDID; reply->payload = kSamplePdid;
        reply->payload_len = sizeof(kSamplePdid);
        return OSDP_OK;
    default:
        return OSDP_ERR_NOT_SUPPORTED;
    }
}

/* Wrap a command on the ACU side, feed it to the PD, and decode the
 * PD's reply frame. */
static void acu_send(mock_transport_t *m, osdp_pd_t *pd,
                     osdp3_session_t *acu, uint8_t scb_type,
                     uint8_t code, const uint8_t *payload, size_t plen,
                     uint8_t sequence, osdp_frame_t *reply_out)
{
    osdp_frame_t tmpl = {0};
    tmpl.address     = PD_ADDR;
    tmpl.sequence    = sequence;
    tmpl.integrity   = OSDP_INTEGRITY_CRC;
    tmpl.has_scb     = true;
    tmpl.scb_length  = OSDP_SCB_MIN_LEN;
    tmpl.scb_type    = scb_type;
    tmpl.code        = code;
    tmpl.payload     = plen ? payload : NULL;
    tmpl.payload_len = plen;

    uint8_t wire[128]; size_t wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_wrap_frame(osdp3_test_crypto(), acu, &tmpl, wire, sizeof(wire),
                            &wire_len));
    mock_reset_incoming(m);
    (void)memcpy(m->incoming, wire, wire_len);
    m->incoming_len = wire_len;
    m->outgoing_len = 0;
    osdp_pd_tick(pd);
    decode_first_outgoing(m, reply_out);
}

static void test_operational_poll_yields_encrypted_ack(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_POLL, NULL, 0, 1, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_28, reply.scb_type);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, code);
    TEST_ASSERT_EQUAL_size_t(0, plen);
    /* Counters stayed in lockstep across the exchange. */
    TEST_ASSERT_EQUAL_UINT32(pd.osdp3.session.counter, acu.counter);
}

static void test_operational_encrypted_id_round_trip(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    static const uint8_t id_payload = 0x00;
    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_ID, &id_payload, 1, 1,
             &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_28, reply.scb_type);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, code);
    TEST_ASSERT_EQUAL_size_t(sizeof(kSamplePdid), plen);
    TEST_ASSERT_EQUAL_MEMORY(kSamplePdid, plain, sizeof(kSamplePdid));
}

static void test_operational_unknown_cmd_yields_encrypted_nak(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    static const uint8_t text_payload[] = {0, 1, 0, 1, 1, 0};
    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_TEXT, text_payload,
             sizeof(text_payload), 1, &reply);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, code);
    TEST_ASSERT_EQUAL_size_t(1, plen);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNKNOWN_CMD, plain[0]);
}

/* The PD's answer to a command that failed its tag: an unencrypted osdp_NAK 0x06
 * on SQN zero, and the session is over (spec D.6). */
static void expect_authentication_refused(const osdp_pd_t        *pd,
                                          const mock_transport_t *m)
{
    osdp_frame_t reply;
    decode_first_outgoing(m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, reply.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, reply.payload_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(pd));
}

static void test_operational_tampered_tag_naks_and_ends_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    osdp_frame_t tmpl = {0};
    tmpl.address    = PD_ADDR;
    tmpl.sequence   = 1;
    tmpl.integrity  = OSDP_INTEGRITY_CRC;
    tmpl.has_scb    = true;
    tmpl.scb_length = OSDP_SCB_MIN_LEN;
    tmpl.scb_type   = OSDP_SCS_27;
    tmpl.code       = OSDP_CMD_POLL;

    uint8_t wire[128]; size_t wire_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_wrap_frame(osdp3_test_crypto(), &acu, &tmpl, wire, sizeof(wire),
                            &wire_len));
    /* Flip a tag byte and fix the CRC so the frame still decodes. */
    const size_t crc_off = wire_len - 2;
    wire[crc_off - 4] ^= 0x20;
    const uint16_t crc = osdp_crc16(wire + OSDP_FRAME_MARK_LEN,
                                    crc_off - OSDP_FRAME_MARK_LEN);
    wire[crc_off]     = (uint8_t)(crc & 0xFFu);
    wire[crc_off + 1] = (uint8_t)((crc >> 8) & 0xFFu);

    mock_reset_incoming(&m);
    (void)memcpy(m.incoming, wire, wire_len);
    m.incoming_len = wire_len;
    m.outgoing_len = 0;
    osdp_pd_tick(&pd);
    expect_authentication_refused(&pd, &m);
}

/* ---- Sequence and damaged commands under OSDP 3 (spec 5.9, D.6) --------*/

/* Unwrap the PD's reply with the ACU mirror; returns the payload length. */
static size_t open_reply(osdp3_session_t *acu, const osdp_frame_t *reply,
                         uint8_t *code, uint8_t plain[32])
{
    size_t plen = 0;
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_28, reply->scb_type);
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), acu, reply, code,
                              plain, 32, &plen));
    return plen;
}

static void test_out_of_sequence_command_is_naked_inside_the_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    osdp_frame_t reply;
    uint8_t code = 0, plain[32];
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_POLL, NULL, 0, 1, &reply);
    (void)open_reply(&acu, &reply, &code, plain);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, code);

    /* 1 -> 3 skips one: refused, encrypted, and the session carries on. */
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_POLL, NULL, 0, 3, &reply);
    TEST_ASSERT_EQUAL_size_t(1, open_reply(&acu, &reply, &code, plain));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNEXPECTED_SEQUENCE, plain[0]);

    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_POLL, NULL, 0, 1, &reply);
    (void)open_reply(&acu, &reply, &code, plain);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, code);
    TEST_ASSERT_EQUAL_UINT32(pd.osdp3.session.counter, acu.counter);
}

static void test_out_of_sequence_handshake_is_refused(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);   /* ends on SQN 3 */

    inject_osdp3_handshake(&m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 2);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_UNEXPECTED_SEQUENCE, reply.payload[0]);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));
}

/* A frame that fails its tag proves nothing about where the ACU is. The sequence
 * is forgotten with the session, so a new handshake may start on any SQN: with
 * a reference of 3 kept or taken from the forged frame, SQN 2 would be a gap. */
static void test_unverified_frame_forgets_the_sequence(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);   /* ends on SQN 3 */

    osdp3_session_t forger = acu;
    forger.keys.s_enc[0] ^= 0x01u;
    osdp_frame_t tmpl = {0};
    tmpl.address    = PD_ADDR;
    tmpl.sequence   = 3;
    tmpl.integrity  = OSDP_INTEGRITY_CRC;
    tmpl.has_scb    = true;
    tmpl.scb_length = OSDP_SCB_MIN_LEN;
    tmpl.scb_type   = OSDP_SCS_27;
    tmpl.code       = OSDP_CMD_POLL;
    mock_reset_incoming(&m);
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_wrap_frame(osdp3_test_crypto(), &forger, &tmpl, m.incoming,
                            sizeof(m.incoming), &m.incoming_len));
    osdp_pd_tick(&pd);
    expect_authentication_refused(&pd, &m);

    m.outgoing_len = 0;
    perform_osdp3_handshake(&pd, &m, &acu);   /* starts on SQN 2 */
}

static void test_bad_crc_during_session_naks_on_sqn_zero_and_ends_session(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    osdp_frame_t tmpl = {0};
    tmpl.address    = PD_ADDR;
    tmpl.sequence   = 1;
    tmpl.integrity  = OSDP_INTEGRITY_CRC;
    tmpl.has_scb    = true;
    tmpl.scb_length = OSDP_SCB_MIN_LEN;
    tmpl.scb_type   = OSDP_SCS_27;
    tmpl.code       = OSDP_CMD_POLL;
    mock_reset_incoming(&m);
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_wrap_frame(osdp3_test_crypto(), &acu, &tmpl, m.incoming,
                            sizeof(m.incoming), &m.incoming_len));
    m.incoming[m.incoming_len - 1] ^= 0xFFu;
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0, reply.sequence);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_BAD_CHECK, reply.payload[0]);
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));

    /* The ACU recovers by re-handshaking. */
    m.outgoing_len = 0;
    perform_osdp3_handshake(&pd, &m, &acu);
}

/* Spec 5.9 Table 1: 0x7F works as if it matched the PD's own address, and the
 * reply to it goes to 0xFF — handshake replies included. */
static void test_handshake_at_the_config_address(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);

    inject_osdp3_handshake(&m, OSDP_SCS_21, OSDP3_SELECTOR,
                         OSDP_CMD_CHLNG, kRndA, sizeof(kRndA), 0);
    /* Readdress the built frame: ADDR follows SOM, and the CRC covers it. */
    uint8_t *frame = &m.incoming[OSDP_FRAME_MARK_LEN];
    const size_t crc_off = m.incoming_len - OSDP_FRAME_MARK_LEN - 2u;
    frame[1] = OSDP_CONFIG_ADDR;
    const uint16_t crc = osdp_crc16(frame, crc_off);
    frame[crc_off]      = (uint8_t)(crc & 0xFFu);
    frame[crc_off + 1u] = (uint8_t)((crc >> 8) & 0xFFu);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_CCRYPT, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_CONFIG_ADDR, reply.address);
}

/* ---- KEYSET rotation under OSDP 3 -----------------------------------------*/

static osdp_status_t keyset_handler(void *user, uint8_t cmd_code,
                                    const uint8_t *payload, size_t payload_len,
                                    osdp_pd_reply_t *reply)
{
    (void)user; (void)payload; (void)payload_len;
    switch (cmd_code) {
    case OSDP_CMD_POLL:
    case OSDP_CMD_KEYSET:
        reply->code = OSDP_REPLY_ACK; reply->payload = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    default:
        return OSDP_ERR_NOT_SUPPORTED;
    }
}

static void test_keyset_osdp3_rotates_scbk_without_restart(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, keyset_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    /* KEYSET payload: type 0x02, length 0x20, 32 new key bytes. */
    uint8_t new_key[OSDP3_KEY_LEN];
    for (unsigned i = 0; i < OSDP3_KEY_LEN; i++) {
        new_key[i] = (uint8_t)(0x50u + i);
    }
    uint8_t ks_payload[2 + OSDP3_KEY_LEN];
    ks_payload[0] = OSDP_KEYSET_KEY_TYPE_SCBK_AES256;
    ks_payload[1] = OSDP3_KEY_LEN;
    (void)memcpy(&ks_payload[2], new_key, OSDP3_KEY_LEN);

    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_KEYSET,
             ks_payload, sizeof(ks_payload), 1, &reply);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_ACK, code);
    /* SCBK rotated in place; live session still up. */
    TEST_ASSERT_EQUAL_MEMORY(new_key, pd.osdp3.scbk, OSDP3_KEY_LEN);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));
}

static void test_keyset_osdp3_wrong_length_naks(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, keyset_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    /* Type 0x02 but a 16-byte key — invalid for AES-256. */
    uint8_t ks_payload[2 + 16];
    ks_payload[0] = OSDP_KEYSET_KEY_TYPE_SCBK_AES256;
    ks_payload[1] = 16;
    (void)memset(&ks_payload[2], 0x11, 16);

    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_KEYSET,
             ks_payload, sizeof(ks_payload), 1, &reply);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID, plain[0]);
}

typedef struct {
    osdp_status_t status;        /* what the handler returns for KEYSET */
    unsigned int  keyset_calls;
} keyset_app_t;

static osdp_status_t scripted_keyset_handler(void *user, uint8_t cmd_code,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             osdp_pd_reply_t *reply)
{
    keyset_app_t *app = (keyset_app_t *)user;
    (void)payload; (void)payload_len; (void)reply;
    if (cmd_code != OSDP_CMD_KEYSET) {
        return OSDP_ERR_NOT_SUPPORTED;
    }
    app->keyset_calls++;
    return app->status;
}

/* Send an osdp_KEYSET for a key of `key_len` bytes in a new OSDP 3 session and
 * check that the PD answers NAK 0x09 and keeps the keys it had. */
static void expect_keyset_refused(keyset_app_t *app, uint8_t key_type,
                                  uint8_t key_len)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, scripted_keyset_handler, app);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    uint8_t payload[OSDP_KEYSET_HEADER_BYTES + OSDP3_KEY_LEN];
    payload[0] = key_type;
    payload[1] = key_len;
    (void)memset(&payload[OSDP_KEYSET_HEADER_BYTES], 0xA7, key_len);

    osdp_frame_t reply;
    uint8_t code = 0, plain[32];
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_KEYSET, payload,
             OSDP_KEYSET_HEADER_BYTES + (size_t)key_len, 1, &reply);
    TEST_ASSERT_EQUAL_size_t(1, open_reply(&acu, &reply, &code, plain));
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_RECORD_INVALID, plain[0]);
    TEST_ASSERT_EQUAL_MEMORY(kSCBK, pd.osdp3.scbk, OSDP3_KEY_LEN);
    TEST_ASSERT_FALSE(pd.sc.scbk_set);
}

static void test_keyset_the_application_refuses_keeps_the_key(void)
{
    keyset_app_t app = { OSDP_ERR_INVALID_ARG, 0 };
    expect_keyset_refused(&app, OSDP_KEYSET_KEY_TYPE_SCBK_AES256,
                          OSDP3_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT(1, app.keyset_calls);
}

/* An OSDP 3 session takes only its own kind of key: an OSDP 2 one is refused
 * rather than stored for a channel the ACU did not mean. */
static void test_keyset_the_pd_cannot_use_never_reaches_the_application(void)
{
    keyset_app_t app = { OSDP_OK, 0 };
    expect_keyset_refused(&app, OSDP_KEYSET_KEY_TYPE_SCBK, OSDP_SC_KEY_LEN);
    expect_keyset_refused(&app, OSDP_KEYSET_KEY_TYPE_SCBK, OSDP3_KEY_LEN);
    expect_keyset_refused(&app, OSDP_KEYSET_KEY_TYPE_SCBK_AES256,
                          OSDP_SC_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT(0, app.keyset_calls);
}

/* ---- Clear-text policy under an established OSDP 3 session ------------------
 *
 * Two rules, split on the sequence number, both version-agnostic (identical
 * under OSDP 2 — see test_pd_sc.c):
 *   - SQN 0 is the ACU's connection-restart sentinel: the stale session is
 *     dropped and the command is PROCESSED, so a reconnect costs one message.
 *   - SQN != 0 during an established session is a protocol violation (spec D,
 *     "interleaving USC packets during communication in a SCS is NOT
 *     allowed"): the session is dropped and the command refused NAK 0x06. */

static void inject_plaintext_command_osdp3(mock_transport_t *m,
                                         uint8_t cmd_code, uint8_t sequence)
{
    osdp_frame_t f = {0};
    f.address     = PD_ADDR;
    f.sequence    = sequence;
    f.integrity   = OSDP_INTEGRITY_CRC;
    f.code        = cmd_code;
    f.payload     = NULL;
    f.payload_len = 0;

    uint8_t buf[OSDP_FRAME_MAX_LEN];
    size_t  built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&f, buf, sizeof(buf), &built));
    mock_reset_incoming(m);
    (void)memcpy(m->incoming, buf, built);
    m->incoming_len = built;
}

/* SQN 0 = connection restart: the stale session is dropped, but the command
 * still has to satisfy the secure-mode allowlist. A restricted command (POLL)
 * is refused NAK 0x06 — SQN 0 is not an escape hatch around OSDP 3. */
static void test_cleartext_sqn0_resets_osdp3_session_but_enforces_allowlist(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));

    m.outgoing_len = 0;
    inject_plaintext_command_osdp3(&m, OSDP_CMD_POLL, /*sequence*/ 0);
    osdp_pd_tick(&pd);

    /* Session dropped... */
    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));

    /* ...but POLL is not on the allowlist, so it is still refused. */
    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

/* The reconnect the SQN-0 reset exists to serve, OSDP 3 flavour: a discovery
 * command at sequence 0 drops the stale session AND is answered. */
static void test_cleartext_sqn0_discovery_resets_osdp3_and_processes(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));

    m.outgoing_len = 0;
    inject_plaintext_command_osdp3(&m, OSDP_CMD_ID, /*sequence*/ 0);
    osdp_pd_tick(&pd);

    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, reply.code);
}

/* SQN != 0 during an established session is an interleaving violation, not a
 * restart: session dropped and the command refused NAK 0x06 in the clear. */
static void test_cleartext_nonzero_sqn_drops_osdp3_session_with_nak(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);
    TEST_ASSERT_TRUE(osdp_pd_osdp3_established(&pd));

    m.outgoing_len = 0;
    inject_plaintext_command_osdp3(&m, OSDP_CMD_POLL, /*sequence*/ 1);
    osdp_pd_tick(&pd);

    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_FALSE(reply.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_size_t(1, reply.payload_len);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

/* The pre-handshake refusal now covers an OSDP 3-keyed PD as well as an
 * OSDP 2-keyed one: with no session up, a restricted clear-text command at a
 * non-zero SQN is refused NAK 0x06 even though only osdp3.scbk is set. */
static void test_osdp3_keyed_pd_refuses_restricted_cleartext_before_sc(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    TEST_ASSERT_FALSE(osdp_pd_osdp3_established(&pd));
    TEST_ASSERT_TRUE(pd.osdp3.scbk_set);
    TEST_ASSERT_FALSE(pd.sc.scbk_set);

    m.outgoing_len = 0;
    inject_plaintext_command_osdp3(&m, OSDP_CMD_POLL, /*sequence*/ 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_NAK, reply.code);
    TEST_ASSERT_EQUAL_HEX8(OSDP_NAK_ENCRYPTION_REQUIRED, reply.payload[0]);
}

/* ...but a discovery command (osdp_ID) still gets through, so the ACU can
 * find the PD and bring OSDP 3 up. */
static void test_osdp3_keyed_pd_allows_discovery_cleartext_before_sc(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, osdp3_app_handler, NULL);

    m.outgoing_len = 0;
    inject_plaintext_command_osdp3(&m, OSDP_CMD_ID, /*sequence*/ 1);
    osdp_pd_tick(&pd);

    osdp_frame_t reply;
    decode_first_outgoing(&m, &reply);
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_PDID, reply.code);
}

/* ---- Library-handled commands must behave identically under OSDP 3 ---------
 *
 * osdp_COMSET and osdp_FILETRANSFER are intercepted by the core rather than
 * reaching cmd_cb: COMSET mutates the PD address (which only the state
 * machine owns) and mandates an osdp_COM reply, and FILETRANSFER is
 * reassembled by the core into the caller's buffer with a mandated
 * osdp_FTSTAT reply. The plaintext and OSDP 2 paths both do this. These tests
 * pin the same behaviour for OSDP 3, which is the path most likely to drift
 * because it is a separate dispatch function. */

/* An application handler that ACKs POLL and NAKs everything else, so a
 * library-handled command reaching cmd_cb shows up unmistakably as a NAK
 * rather than being masked by a blanket ACK. */
static osdp_status_t strict_handler(void *user, uint8_t cmd_code,
                                    const uint8_t *payload, size_t len,
                                    osdp_pd_reply_t *reply)
{
    (void)user; (void)payload; (void)len;
    if (cmd_code == OSDP_CMD_POLL) {
        reply->code = OSDP_REPLY_ACK;
        reply->payload = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    }
    return OSDP_ERR_NOT_SUPPORTED;   /* -> NAK 0x03 if it ever gets here */
}

static void test_comset_under_osdp3_is_library_handled(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, strict_handler, NULL);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    /* COMSET: new address 0x09, 19200 baud (LE). */
    const uint8_t payload[5] = { 0x09, 0x00, 0x4B, 0x00, 0x00 };

    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_COMSET,
             payload, sizeof(payload), 1, &reply);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));

    /* The core must answer osdp_COM itself — not let the app NAK it. */
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_COM, code);
    TEST_ASSERT_EQUAL_size_t(OSDP_COM_PAYLOAD_BYTES, plen);
    TEST_ASSERT_EQUAL_HEX8(0x09, plain[0]);

    /* ...and the address switch must actually take effect afterwards. */
    TEST_ASSERT_EQUAL_HEX8(0x09, pd.address);
}

static osdp_status_t osdp3_file_eval(void *user, const osdp_pd_file_info_t *info)
{
    unsigned *seen = (unsigned *)user;
    *seen += (unsigned)info->fragment_len;
    return OSDP_OK;
}

static void test_filetransfer_under_osdp3_is_library_handled(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp_pd_set_command_handler(&pd, strict_handler, NULL);

    uint8_t   filebuf[64];
    unsigned  seen = 0;
    osdp_pd_set_file_receiver(&pd, filebuf, sizeof(filebuf),
                              osdp3_file_eval, &seen);

    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    /* One complete 4-byte file in a single fragment at offset 0. */
    const uint8_t frag[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t payload[OSDP_FILETRANSFER_HEADER_BYTES + sizeof(frag)];
    const osdp_filetransfer_cmd_t ft = {
        .ft_type       = OSDP_FT_TYPE_OPAQUE,
        .total_size    = sizeof(frag),
        .offset        = 0,
        .fragment_size = sizeof(frag),
        .data          = frag,
        .data_len      = sizeof(frag),
    };
    size_t plen_built = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_filetransfer_build(&ft, payload, sizeof(payload), &plen_built));

    osdp_frame_t reply;
    acu_send(&m, &pd, &acu, OSDP_SCS_27, OSDP_CMD_FILETRANSFER,
             payload, plen_built, 1, &reply);

    uint8_t code = 0, plain[32]; size_t plen = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp3_unwrap_frame(osdp3_test_crypto(), &acu, &reply, &code,
                              plain, sizeof(plain), &plen));

    /* The core must reassemble and answer osdp_FTSTAT itself. */
    TEST_ASSERT_EQUAL_HEX8(OSDP_REPLY_FTSTAT, code);
    TEST_ASSERT_EQUAL_size_t(OSDP_FTSTAT_PAYLOAD_BYTES, plen);
    TEST_ASSERT_EQUAL_UINT(sizeof(frag), seen);

    osdp_ftstat_t st;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_ftstat_decode(plain, plen, &st));
    TEST_ASSERT_EQUAL_INT16(OSDP_FTSTAT_PROCESSED, st.status_detail);
}

/* A fragment has to fit the ACU's receive buffer in an OSDP 3 session too, not
 * just the PD's transmit buffer. The answer is checked against a real frame:
 * that size stays within the limit, and one byte more does not. */
static void test_max_fragment_payload_honours_the_acu_size_under_osdp3(void)
{
    mock_transport_t m;
    osdp_pd_transport_t t;
    osdp_pd_t pd;
    configure_pd_osdp3(&pd, &m, &t);
    osdp3_session_t acu;
    perform_osdp3_handshake(&pd, &m, &acu);

    const size_t limit = osdp_pd_acu_rx_size(&pd);   /* the 128-byte default */
    TEST_ASSERT_LESS_THAN_size_t(pd.tx_cap, limit);
    const size_t fragment = osdp_pd_max_fragment_payload(&pd);
    TEST_ASSERT_GREATER_THAN_size_t(0, fragment);

    static const uint8_t body[256] = { 0 };
    static uint8_t       wire[512];
    for (size_t extra = 0; extra <= 1; extra++) {
        osdp_frame_t reply = {0};
        reply.address     = PD_ADDR;
        reply.reply       = true;
        reply.sequence    = 1;
        reply.integrity   = OSDP_INTEGRITY_CRC;
        reply.has_scb     = true;
        reply.scb_length  = OSDP_SCB_MIN_LEN;
        reply.scb_type    = OSDP_SCS_28;
        reply.code        = OSDP_REPLY_MFGREP;
        reply.payload     = body;
        reply.payload_len = OSDP_MP_HEADER_BYTES + fragment + extra;
        TEST_ASSERT_LESS_OR_EQUAL_size_t(sizeof(body), reply.payload_len);

        size_t written = 0;
        TEST_ASSERT_EQUAL(OSDP_OK,
            osdp3_wrap_frame(osdp3_test_crypto(), &pd.osdp3.session, &reply,
                             wire, sizeof(wire), &written));
        /* The sizing helpers count the marking byte against the limit. */
        TEST_ASSERT_EQUAL(extra == 0, written <= limit);
    }
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_unconfigured_pd_naks_osdp3_frames);
    RUN_TEST(test_chlng_yields_ccrypt);
    RUN_TEST(test_chlng_wrong_selector_naks);
    RUN_TEST(test_full_handshake_establishes_session);
    RUN_TEST(test_scrypt_bad_cryptogram_status_fail);
    RUN_TEST(test_scrypt_without_chlng_naks);
    RUN_TEST(test_operational_poll_yields_encrypted_ack);
    RUN_TEST(test_operational_encrypted_id_round_trip);
    RUN_TEST(test_operational_unknown_cmd_yields_encrypted_nak);
    RUN_TEST(test_operational_tampered_tag_naks_and_ends_session);
    RUN_TEST(test_out_of_sequence_command_is_naked_inside_the_session);
    RUN_TEST(test_out_of_sequence_handshake_is_refused);
    RUN_TEST(test_unverified_frame_forgets_the_sequence);
    RUN_TEST(test_bad_crc_during_session_naks_on_sqn_zero_and_ends_session);
    RUN_TEST(test_handshake_at_the_config_address);
    RUN_TEST(test_keyset_osdp3_rotates_scbk_without_restart);
    RUN_TEST(test_keyset_osdp3_wrong_length_naks);
    RUN_TEST(test_keyset_the_application_refuses_keeps_the_key);
    RUN_TEST(test_keyset_the_pd_cannot_use_never_reaches_the_application);
    RUN_TEST(test_cleartext_sqn0_resets_osdp3_session_but_enforces_allowlist);
    RUN_TEST(test_cleartext_sqn0_discovery_resets_osdp3_and_processes);
    RUN_TEST(test_cleartext_nonzero_sqn_drops_osdp3_session_with_nak);
    RUN_TEST(test_osdp3_keyed_pd_refuses_restricted_cleartext_before_sc);
    RUN_TEST(test_osdp3_keyed_pd_allows_discovery_cleartext_before_sc);
    RUN_TEST(test_comset_under_osdp3_is_library_handled);
    RUN_TEST(test_filetransfer_under_osdp3_is_library_handled);
    RUN_TEST(test_max_fragment_payload_honours_the_acu_size_under_osdp3);
    return UNITY_END();
}
