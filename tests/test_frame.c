// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "osdp/osdp_checksum.h"
#include "osdp/osdp_crc.h"
#include "osdp/osdp_frame.h"
#include "unity.h"

#include <stdint.h>

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

/* ---- Helpers -------------------------------------------------------------
 *
 * Build a tiny OSDP frame on the stack so individual tests don't have to
 * compute integrity bytes by hand. */

static size_t build_checksum_frame(uint8_t *buf, size_t cap,
                                   uint8_t addr, bool reply, uint8_t seq,
                                   uint8_t code,
                                   const uint8_t *payload, size_t payload_len)
{
    osdp_frame_t f = {0};
    f.address     = (uint8_t)(addr & OSDP_ADDR_MASK);
    f.reply       = reply;
    f.sequence    = seq;
    f.integrity   = OSDP_INTEGRITY_CHECKSUM;
    f.code        = code;
    f.payload     = payload;
    f.payload_len = payload_len;
    size_t written = 0;
    const osdp_status_t s = osdp_frame_build(&f, buf, cap, &written);
    TEST_ASSERT_EQUAL(OSDP_OK, s);
    /* osdp_frame_build prepends the spec-5.7 marking byte(s) ahead of
     * the SOM. These helpers hand back a SOM-aligned frame (the form
     * the decode/inspect tests expect), so drop the marking and return
     * the frame length. test_build_prepends_marking_byte covers that
     * the marking is actually emitted. */
    TEST_ASSERT_TRUE(written >= OSDP_FRAME_MARK_LEN);
    (void)memmove(buf, buf + OSDP_FRAME_MARK_LEN, written - OSDP_FRAME_MARK_LEN);
    return written - OSDP_FRAME_MARK_LEN;
}

static size_t build_crc_frame(uint8_t *buf, size_t cap,
                              uint8_t addr, bool reply, uint8_t seq,
                              uint8_t code,
                              const uint8_t *payload, size_t payload_len)
{
    osdp_frame_t f = {0};
    f.address     = (uint8_t)(addr & OSDP_ADDR_MASK);
    f.reply       = reply;
    f.sequence    = seq;
    f.integrity   = OSDP_INTEGRITY_CRC;
    f.code        = code;
    f.payload     = payload;
    f.payload_len = payload_len;
    size_t written = 0;
    const osdp_status_t s = osdp_frame_build(&f, buf, cap, &written);
    TEST_ASSERT_EQUAL(OSDP_OK, s);
    /* osdp_frame_build prepends the spec-5.7 marking byte(s) ahead of
     * the SOM. These helpers hand back a SOM-aligned frame (the form
     * the decode/inspect tests expect), so drop the marking and return
     * the frame length. test_build_prepends_marking_byte covers that
     * the marking is actually emitted. */
    TEST_ASSERT_TRUE(written >= OSDP_FRAME_MARK_LEN);
    (void)memmove(buf, buf + OSDP_FRAME_MARK_LEN, written - OSDP_FRAME_MARK_LEN);
    return written - OSDP_FRAME_MARK_LEN;
}

/* Decode the SOM-aligned frame inside a freshly-built buffer, skipping
 * the spec-5.7 marking byte(s) osdp_frame_build prepends ahead of the
 * SOM. Use after a direct osdp_frame_build into `buf`. */
static osdp_status_t decode_built(const uint8_t *buf, size_t n,
                                  osdp_frame_t *out)
{
    if (n < OSDP_FRAME_MARK_LEN) {
        return OSDP_ERR_TRUNCATED;
    }
    return osdp_frame_decode(buf + OSDP_FRAME_MARK_LEN,
                             n - OSDP_FRAME_MARK_LEN, out);
}

/* ---- Decode happy-path tests ---------------------------------------------*/

static void test_decode_minimal_poll_checksum(void)
{
    /* Hand-built smallest possible frame: ACU sends osdp_POLL (0x60) to
     * address 0x00 with sequence 0, checksum mode, no SCB.
     *
     *   SOM   ADDR  LEN_LSB LEN_MSB CTRL  CODE  CKSUM
     *   0x53  0x00  0x07    0x00    0x00  0x60  0x46
     *
     * sum = 0x53 + 0 + 7 + 0 + 0 + 0x60 = 0xBA → cksum = 0x46.
     */
    static const uint8_t frame[] = { 0x53, 0x00, 0x07, 0x00, 0x00, 0x60, 0x46 };
    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, sizeof(frame), &f));
    TEST_ASSERT_EQUAL_HEX8(0x00, f.address);
    TEST_ASSERT_FALSE(f.reply);
    TEST_ASSERT_EQUAL_UINT8(0, f.sequence);
    TEST_ASSERT_EQUAL(OSDP_INTEGRITY_CHECKSUM, f.integrity);
    TEST_ASSERT_FALSE(f.has_scb);
    TEST_ASSERT_EQUAL_HEX8(0x60, f.code);
    TEST_ASSERT_EQUAL_size_t(0, f.payload_len);
    TEST_ASSERT_NULL(f.payload);
    TEST_ASSERT_EQUAL_PTR(frame, f.raw);
    TEST_ASSERT_EQUAL_size_t(sizeof(frame), f.raw_len);
}

static void test_decode_minimal_poll_crc(void)
{
    /* ACU poll with CRC mode (CTRL bit 2 set). */
    uint8_t frame[16];
    const size_t n = build_crc_frame(frame, sizeof(frame),
                                     0x12, false, 1, 0x60, NULL, 0);
    TEST_ASSERT_EQUAL_size_t(8, n); /* 5 hdr + 1 code + 2 CRC */

    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x12, f.address);
    TEST_ASSERT_FALSE(f.reply);
    TEST_ASSERT_EQUAL_UINT8(1, f.sequence);
    TEST_ASSERT_EQUAL(OSDP_INTEGRITY_CRC, f.integrity);
    TEST_ASSERT_FALSE(f.has_scb);
    TEST_ASSERT_EQUAL_HEX8(0x60, f.code);
}

static void test_decode_reply_flag_set(void)
{
    uint8_t frame[16];
    const size_t n = build_checksum_frame(frame, sizeof(frame),
                                          0x05, /* reply = */ true,
                                          2, 0x40 /* osdp_ACK */, NULL, 0);
    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x05, f.address);
    TEST_ASSERT_TRUE(f.reply);
    TEST_ASSERT_EQUAL_HEX8(0x40, f.code);
    /* Verify the on-wire ADDR byte has the reply flag bit. */
    TEST_ASSERT_TRUE((frame[1] & OSDP_REPLY_FLAG) != 0);
}

static void test_decode_broadcast_address(void)
{
    uint8_t frame[16];
    const size_t n = build_crc_frame(frame, sizeof(frame),
                                     OSDP_BROADCAST_ADDR, false, 0,
                                     0x60, NULL, 0);
    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX8(OSDP_BROADCAST_ADDR, f.address);
}

static void test_decode_with_payload_round_trip(void)
{
    static const uint8_t payload[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
    uint8_t frame[64];
    const size_t n = build_crc_frame(frame, sizeof(frame),
                                     0x03, false, 3, 0x69 /* osdp_LED */,
                                     payload, sizeof(payload));

    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x69, f.code);
    TEST_ASSERT_EQUAL_size_t(sizeof(payload), f.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(payload, f.payload, sizeof(payload));
    TEST_ASSERT_EQUAL_PTR(&frame[6], f.payload); /* zero-copy slice */
}

static void test_decode_with_scb_no_data(void)
{
    /* Manually construct a frame with SCB present (CTRL bit 3), checksum
     * integrity, SCB length 2 (header only), type 0x11 (SCS_11). */
    uint8_t frame[16];
    const uint16_t total = 9;  /* 5 hdr + 2 SCB + 1 code + 1 cksum */
    frame[0] = OSDP_SOM;
    frame[1] = 0x07;  /* address 7, no reply */
    frame[2] = (uint8_t)(total & 0xFF);
    frame[3] = (uint8_t)((total >> 8) & 0xFF);
    frame[4] = OSDP_CTRL_SCB;  /* checksum + SCB present */
    frame[5] = 0x02;  /* SCB length = 2 (just len + type) */
    frame[6] = 0x11;  /* SCB type = SCS_11 */
    frame[7] = 0x76;  /* osdp_CHLNG */
    frame[8] = osdp_checksum(frame, 8);

    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, total, &f));
    TEST_ASSERT_TRUE(f.has_scb);
    TEST_ASSERT_EQUAL_UINT8(0x02, f.scb_length);
    TEST_ASSERT_EQUAL_HEX8(0x11, f.scb_type);
    TEST_ASSERT_EQUAL_size_t(0, f.scb_data_len);
    TEST_ASSERT_NULL(f.scb_data);
    TEST_ASSERT_EQUAL_HEX8(0x76, f.code);
}

static void test_decode_with_scb_data_round_trip(void)
{
    static const uint8_t scb_data[] = { 0x01, 0xAA, 0xBB };
    static const uint8_t payload[]  = { 0x42 };

    osdp_frame_t built = {0};
    built.address      = 0x10;
    built.reply        = false;
    built.sequence     = 1;
    built.integrity    = OSDP_INTEGRITY_CRC;
    built.has_scb      = true;
    built.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + sizeof(scb_data));
    built.scb_type     = 0x11;
    built.scb_data     = scb_data;
    built.scb_data_len = sizeof(scb_data);
    built.code         = 0x76;
    built.payload      = payload;
    built.payload_len  = sizeof(payload);

    uint8_t buf[32];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&built, buf, sizeof(buf), &n));

    /* Build prepends the spec-5.7 marking byte(s); decode expects
     * SOM-aligned input, so skip past them. */
    osdp_frame_t got = {0};
    TEST_ASSERT_TRUE(n >= OSDP_FRAME_MARK_LEN);
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(buf + OSDP_FRAME_MARK_LEN,
                                                 n - OSDP_FRAME_MARK_LEN, &got));
    TEST_ASSERT_EQUAL_HEX8(built.address, got.address);
    TEST_ASSERT_EQUAL_UINT8(built.sequence, got.sequence);
    TEST_ASSERT_EQUAL(OSDP_INTEGRITY_CRC, got.integrity);
    TEST_ASSERT_TRUE(got.has_scb);
    TEST_ASSERT_EQUAL_UINT8(built.scb_length, got.scb_length);
    TEST_ASSERT_EQUAL_HEX8(built.scb_type, got.scb_type);
    TEST_ASSERT_EQUAL_size_t(sizeof(scb_data), got.scb_data_len);
    TEST_ASSERT_EQUAL_MEMORY(scb_data, got.scb_data, sizeof(scb_data));
    TEST_ASSERT_EQUAL_HEX8(built.code, got.code);
    TEST_ASSERT_EQUAL_size_t(sizeof(payload), got.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(payload, got.payload, sizeof(payload));
}

static void test_decode_then_rebuild_produces_byte_identical_output(void)
{
    /* Symmetry: take a known frame, decode it, build it from the decoded
     * struct, and verify the bytes are identical. */
    static const uint8_t original[] = {
        0x53, 0x80 | 0x05, 0x08, 0x00, 0x04 | 0x02, 0x40,
        0x00, 0x00 /* CRC placeholder, computed below */
    };
    uint8_t frame[16];
    memcpy(frame, original, sizeof(original));
    const uint16_t crc = osdp_crc16(frame, sizeof(original) - 2);
    frame[6] = (uint8_t)(crc & 0xFF);
    frame[7] = (uint8_t)((crc >> 8) & 0xFF);

    osdp_frame_t f = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(frame, sizeof(original), &f));

    uint8_t rebuilt[16];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_build(&f, rebuilt, sizeof(rebuilt), &n));
    /* Rebuilt output carries the marking byte(s) ahead of the SOM; the
     * frame proper (past the marking) must match the original bytes. */
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MARK_LEN + sizeof(original), n);
    TEST_ASSERT_EQUAL_MEMORY(frame, rebuilt + OSDP_FRAME_MARK_LEN, sizeof(original));
}

/* ---- Marking-byte (spec 5.7) tests --------------------------------------*/

static void test_build_prepends_marking_byte(void)
{
    /* osdp_frame_build must emit OSDP_FRAME_MARK_LEN 0xFF marking
     * byte(s) ahead of the SOM (spec 5.7), excluded from the LEN field
     * and the integrity check. */
    osdp_frame_t f = {0};
    f.address   = 0x10;
    f.reply     = true;
    f.sequence  = 1;
    f.integrity = OSDP_INTEGRITY_CRC;
    f.code      = 0x40;  /* osdp_ACK */

    uint8_t buf[16];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&f, buf, sizeof(buf), &n));

    /* Leading byte(s) are the marking; the frame proper starts at SOM. */
    for (size_t m = 0; m < OSDP_FRAME_MARK_LEN; m++) {
        TEST_ASSERT_EQUAL_HEX8(OSDP_FRAME_MARK, buf[m]);
    }
    TEST_ASSERT_EQUAL_HEX8(OSDP_SOM, buf[OSDP_FRAME_MARK_LEN]);

    /* The LEN field (frame bytes 2..3, i.e. buf MARK_LEN+2..+3) counts
     * only the frame, not the marking: 5 hdr + 1 code + 2 CRC = 8. */
    const uint16_t len_field =
        (uint16_t)((uint16_t)buf[OSDP_FRAME_MARK_LEN + 2] |
                   ((uint16_t)buf[OSDP_FRAME_MARK_LEN + 3] << 8));
    TEST_ASSERT_EQUAL_size_t(8, len_field);
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MARK_LEN + 8, n);

    /* The SOM-aligned frame must decode cleanly. */
    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_decode(buf + OSDP_FRAME_MARK_LEN,
                                                 n - OSDP_FRAME_MARK_LEN, &got));
    TEST_ASSERT_EQUAL_HEX8(0x40, got.code);
    TEST_ASSERT_TRUE(got.reply);
}

/* ---- Decode error-path tests --------------------------------------------*/

static void test_decode_rejects_null_args(void)
{
    osdp_frame_t f;
    uint8_t buf[8] = {0};
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, osdp_frame_decode(NULL, 8, &f));
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, osdp_frame_decode(buf,  8, NULL));
}

static void test_decode_rejects_truncated_buffer(void)
{
    osdp_frame_t f;
    uint8_t tiny[3] = { 0x53, 0x00, 0x00 };
    TEST_ASSERT_EQUAL(OSDP_ERR_TRUNCATED, osdp_frame_decode(tiny, 3, &f));
}

static void test_decode_rejects_bad_som(void)
{
    osdp_frame_t f;
    static const uint8_t frame[] = { 0x52, 0x00, 0x07, 0x00, 0x00, 0x60, 0x47 };
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_SOM,
                      osdp_frame_decode(frame, sizeof(frame), &f));
}

static void test_decode_rejects_bad_length_field(void)
{
    osdp_frame_t f;
    /* LEN says 8 but buffer is 7. */
    static const uint8_t frame[] = { 0x53, 0x00, 0x08, 0x00, 0x00, 0x60, 0x46 };
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_LENGTH,
                      osdp_frame_decode(frame, sizeof(frame), &f));
}

static void test_decode_rejects_reserved_ctrl_bits(void)
{
    /* Build a valid frame, then set a reserved bit in CTRL and recompute
     * checksum so length/integrity look fine. */
    uint8_t frame[8];
    const size_t n = build_checksum_frame(frame, sizeof(frame),
                                          0, false, 0, 0x60, NULL, 0);
    frame[4] |= 0x10;  /* set reserved bit */
    frame[n - 1] = osdp_checksum(frame, n - 1);

    osdp_frame_t f;
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_CTRL, osdp_frame_decode(frame, n, &f));
}

static void test_decode_rejects_bad_crc(void)
{
    uint8_t frame[16];
    const size_t n = build_crc_frame(frame, sizeof(frame),
                                     0x12, false, 2, 0x60, NULL, 0);
    frame[n - 1] ^= 0xFF;  /* corrupt MSB of CRC */
    osdp_frame_t f;
    (void)memset(&f, 0xEE, sizeof(f));  /* poison so populated != zero-init */
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_CRC, osdp_frame_decode(frame, n, &f));
    /* Identity is still surfaced on an integrity failure so a PD can NAK
     * 0x01 a bad-check command addressed to it (see osdp_frame.h). */
    TEST_ASSERT_EQUAL_HEX8(0x12, f.address);
    TEST_ASSERT_FALSE(f.reply);
    TEST_ASSERT_EQUAL_UINT8(2, f.sequence);
    TEST_ASSERT_EQUAL(OSDP_INTEGRITY_CRC, f.integrity);
}

static void test_decode_rejects_bad_checksum(void)
{
    uint8_t frame[8];
    const size_t n = build_checksum_frame(frame, sizeof(frame),
                                          0x0A, false, 1, 0x60, NULL, 0);
    frame[n - 1] ^= 0xFF;
    osdp_frame_t f;
    (void)memset(&f, 0xEE, sizeof(f));  /* poison so populated != zero-init */
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_CHECKSUM, osdp_frame_decode(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x0A, f.address);
    TEST_ASSERT_FALSE(f.reply);
    TEST_ASSERT_EQUAL_UINT8(1, f.sequence);
    TEST_ASSERT_EQUAL(OSDP_INTEGRITY_CHECKSUM, f.integrity);
}

static void test_decode_rejects_scb_length_below_min(void)
{
    /* SCB present, but SEC_BLK_LEN = 1 (must be >= 2). */
    uint8_t frame[16];
    const uint16_t total = 9;
    frame[0] = OSDP_SOM;
    frame[1] = 0x00;
    frame[2] = (uint8_t)(total & 0xFF);
    frame[3] = 0x00;
    frame[4] = OSDP_CTRL_SCB;
    frame[5] = 0x01;   /* invalid */
    frame[6] = 0x11;
    frame[7] = 0x76;
    frame[8] = osdp_checksum(frame, 8);

    osdp_frame_t f;
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_LENGTH,
                      osdp_frame_decode(frame, total, &f));
}

static void test_decode_rejects_scb_overflowing_frame(void)
{
    /* SCB length larger than frame can possibly hold. */
    uint8_t frame[16];
    const uint16_t total = 9;
    frame[0] = OSDP_SOM;
    frame[1] = 0x00;
    frame[2] = (uint8_t)(total & 0xFF);
    frame[3] = 0x00;
    frame[4] = OSDP_CTRL_SCB;
    frame[5] = 0x10;   /* claims 16-byte SCB but frame is 9 bytes */
    frame[6] = 0x11;
    frame[7] = 0x00;
    frame[8] = osdp_checksum(frame, 8);

    osdp_frame_t f;
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_LENGTH,
                      osdp_frame_decode(frame, total, &f));
}

/* ---- Build error-path tests ---------------------------------------------*/

static void test_build_rejects_null_args(void)
{
    osdp_frame_t f = {0};
    f.integrity = OSDP_INTEGRITY_CHECKSUM;
    f.code = 0x60;

    uint8_t buf[8];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, osdp_frame_build(NULL, buf, 8, &n));
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, osdp_frame_build(&f, NULL, 8, &n));
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, osdp_frame_build(&f, buf, 8, NULL));
}

static void test_build_rejects_buffer_too_small(void)
{
    osdp_frame_t f = {0};
    f.integrity = OSDP_INTEGRITY_CHECKSUM;
    f.code = 0x60;

    /* Min checksum frame is 7 bytes; with the marking byte the builder
     * needs 8. 6 is short either way. */
    uint8_t buf[6];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_BUFFER_TOO_SMALL,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
    TEST_ASSERT_EQUAL_size_t(0, n);
}

static void test_build_rejects_address_out_of_range(void)
{
    osdp_frame_t f = {0};
    f.address = 0x80;   /* invalid: bit 7 reserved for reply flag */
    f.integrity = OSDP_INTEGRITY_CHECKSUM;
    f.code = 0x60;
    uint8_t buf[16]; size_t n;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

static void test_build_rejects_sequence_out_of_range(void)
{
    osdp_frame_t f = {0};
    f.sequence = 4;     /* only 0..3 valid */
    f.integrity = OSDP_INTEGRITY_CHECKSUM;
    f.code = 0x60;
    uint8_t buf[16]; size_t n;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

static void test_build_rejects_inconsistent_scb(void)
{
    osdp_frame_t f = {0};
    f.integrity    = OSDP_INTEGRITY_CHECKSUM;
    f.code         = 0x76;
    f.has_scb      = true;
    f.scb_length   = 5;            /* claims 3 data bytes (5 - 2) */
    f.scb_type     = 0x11;
    static const uint8_t bad[] = { 0xAA };  /* but only 1 byte provided */
    f.scb_data     = bad;
    f.scb_data_len = 1;

    uint8_t buf[32]; size_t n;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

/* Regression: the checksum must cover the frame body only, never the
 * (stale) integrity slot itself. The original builder folded the slot
 * into the sum via an unsequenced `buf[off++] = osdp_checksum(buf, off)`,
 * which on some toolchains checksummed `off + 1` bytes — producing a
 * wrong, buffer-history-dependent value (the a5/99 ping-pong seen on the
 * wire). Pre-poison the whole buffer, including the slot, so any such
 * regression yields a checksum that disagrees with a clean recompute. */
static void test_build_checksum_excludes_stale_integrity_slot(void)
{
    static const uint8_t payload[3] = { 0xAA, 0xBB, 0xCC };

    osdp_frame_t f = {0};
    f.address     = 0x00;
    f.reply       = true;
    f.integrity   = OSDP_INTEGRITY_CHECKSUM;
    f.code        = 0x46;     /* osdp_PDCAP */
    f.payload     = payload;
    f.payload_len = sizeof(payload);

    uint8_t buf[32];
    (void)memset(buf, 0x99, sizeof(buf));  /* poison incl. the slot */
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&f, buf, sizeof(buf), &n));

    /* Emitted checksum must equal a clean checksum over the frame body
     * only — i.e. excluding both the marking byte(s) ahead of the SOM
     * and the trailing checksum slot itself. */
    const uint8_t *frame = buf + OSDP_FRAME_MARK_LEN;
    const size_t frame_len = n - OSDP_FRAME_MARK_LEN;
    TEST_ASSERT_EQUAL_HEX8(osdp_checksum(frame, frame_len - 1),
                           frame[frame_len - 1]);

    /* And the frame must round-trip through the decoder. */
    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, decode_built(buf, n, &got));
    TEST_ASSERT_EQUAL_size_t(sizeof(payload), got.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(payload, got.payload, sizeof(payload));
}

/* ---- SCS_15..18 MAC handling -------------------------------------------*/

static void test_decode_splits_mac_for_scs_15_frame(void)
{
    /* Build an SCS_15 (ACU→PD plain+MAC) frame with a known MAC and
     * decode it; the four trailing bytes before CRC must come back
     * via `mac` / `mac_len`, NOT inside `payload`. */
    static const uint8_t mac_bytes[OSDP_FRAME_MAC_LEN] = {
        0xCA, 0xFE, 0xBA, 0xBE
    };
    static const uint8_t inner_payload[3] = { 0x11, 0x22, 0x33 };

    osdp_frame_t built = {0};
    built.address      = 0x05;
    built.integrity    = OSDP_INTEGRITY_CRC;
    built.has_scb      = true;
    built.scb_length   = OSDP_SCB_MIN_LEN;
    built.scb_type     = OSDP_SCS_15;
    built.code         = 0x60;     /* osdp_POLL */
    built.payload      = inner_payload;
    built.payload_len  = sizeof(inner_payload);
    built.mac          = mac_bytes;
    built.mac_len      = OSDP_FRAME_MAC_LEN;

    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&built, buf, sizeof(buf), &n));

    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, decode_built(buf, n, &got));
    TEST_ASSERT_TRUE(got.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_15, got.scb_type);
    TEST_ASSERT_EQUAL_size_t(sizeof(inner_payload), got.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(inner_payload, got.payload, sizeof(inner_payload));
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN, got.mac_len);
    TEST_ASSERT_EQUAL_MEMORY(mac_bytes, got.mac, OSDP_FRAME_MAC_LEN);
}

static void test_decode_handles_scs_15_with_zero_inner_payload(void)
{
    /* osdp_POLL under SCS_15 has empty data; the post-code area is
     * exactly 4 bytes of MAC. */
    static const uint8_t mac_bytes[OSDP_FRAME_MAC_LEN] = {
        0x11, 0x22, 0x33, 0x44
    };
    osdp_frame_t built = {0};
    built.address      = 0x10;
    built.integrity    = OSDP_INTEGRITY_CRC;
    built.has_scb      = true;
    built.scb_length   = OSDP_SCB_MIN_LEN;
    built.scb_type     = OSDP_SCS_16;  /* PD→ACU variant */
    built.reply        = true;
    built.code         = 0x40;     /* osdp_ACK */
    built.mac          = mac_bytes;
    built.mac_len      = OSDP_FRAME_MAC_LEN;

    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&built, buf, sizeof(buf), &n));

    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, decode_built(buf, n, &got));
    TEST_ASSERT_EQUAL_size_t(0, got.payload_len);
    TEST_ASSERT_NULL(got.payload);
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN, got.mac_len);
    TEST_ASSERT_EQUAL_MEMORY(mac_bytes, got.mac, OSDP_FRAME_MAC_LEN);
}

static void test_decode_rejects_scs_17_with_room_for_mac_only(void)
{
    /* SCS_17 (encrypted+MAC) without enough bytes for both encrypted
     * data AND a 4-byte MAC. Concretely: post-code area is 3 bytes,
     * which is shorter than the minimum 4-byte MAC. */
    uint8_t buf[16];
    /* Manually craft a frame: SOM, ADDR, LEN(2), CTRL with SCB+CRC,
     * SCB len/type, code, 3 trailing bytes, 2-byte CRC. */
    const uint16_t total = 12;
    buf[0] = OSDP_SOM;
    buf[1] = 0x05;
    buf[2] = (uint8_t)(total & 0xFF);
    buf[3] = (uint8_t)(total >> 8);
    buf[4] = (uint8_t)(OSDP_CTRL_USE_CRC | OSDP_CTRL_SCB);
    buf[5] = OSDP_SCB_MIN_LEN;
    buf[6] = OSDP_SCS_17;
    buf[7] = 0x60;             /* code */
    buf[8] = 0xAA;             /* would be MAC byte 0 ... */
    buf[9] = 0xBB;             /* but only 3 trailing bytes */
    buf[10] = 0xCC;
    /* Compute CRC over bytes 0..9 inclusive. */
    const uint16_t crc = osdp_crc16(buf, total - 2);
    buf[total - 2] = (uint8_t)(crc & 0xFF);
    buf[total - 1] = (uint8_t)((crc >> 8) & 0xFF);

    osdp_frame_t f;
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_PAYLOAD,
                      osdp_frame_decode(buf, total, &f));
}

static void test_build_rejects_missing_mac_for_scs_15(void)
{
    osdp_frame_t f = {0};
    f.address    = 0x05;
    f.integrity  = OSDP_INTEGRITY_CRC;
    f.has_scb    = true;
    f.scb_length = OSDP_SCB_MIN_LEN;
    f.scb_type   = OSDP_SCS_15;
    f.code       = 0x60;
    /* mac_len intentionally 0 */
    uint8_t buf[32]; size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

static void test_build_rejects_unexpected_mac_for_scs_11(void)
{
    /* SCS_11 is a handshake frame and must NOT carry a MAC. */
    static const uint8_t mac_bytes[OSDP_FRAME_MAC_LEN] = {1,2,3,4};
    osdp_frame_t f = {0};
    f.address    = 0x05;
    f.integrity  = OSDP_INTEGRITY_CRC;
    f.has_scb    = true;
    f.scb_length = OSDP_SCB_MIN_LEN;
    f.scb_type   = OSDP_SCS_11;
    f.code       = 0x76;
    f.mac        = mac_bytes;
    f.mac_len    = OSDP_FRAME_MAC_LEN;
    uint8_t buf[32]; size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

static void test_build_rejects_mac_when_scb_absent(void)
{
    /* No SCB at all but caller sets a MAC — invalid. */
    static const uint8_t mac_bytes[OSDP_FRAME_MAC_LEN] = {1,2,3,4};
    osdp_frame_t f = {0};
    f.address   = 0x05;
    f.integrity = OSDP_INTEGRITY_CRC;
    f.code      = 0x60;
    f.mac       = mac_bytes;
    f.mac_len   = OSDP_FRAME_MAC_LEN;
    uint8_t buf[32]; size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

static void test_scs_helpers_classify_correctly(void)
{
    TEST_ASSERT_FALSE(osdp_scb_has_mac(OSDP_SCS_11));
    TEST_ASSERT_FALSE(osdp_scb_has_mac(OSDP_SCS_14));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_15));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_16));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_17));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_18));
    TEST_ASSERT_FALSE(osdp_scb_has_mac(0x19));   /* unallocated */

    TEST_ASSERT_FALSE(osdp_scb_is_encrypted(OSDP_SCS_15));
    TEST_ASSERT_FALSE(osdp_scb_is_encrypted(OSDP_SCS_16));
    TEST_ASSERT_TRUE (osdp_scb_is_encrypted(OSDP_SCS_17));
    TEST_ASSERT_TRUE (osdp_scb_is_encrypted(OSDP_SCS_18));
}

/* ---- SCS_21..28 (OSDP 3) framing -----------------------------*/

static void test_scs2_helpers_classify_correctly(void)
{
    /* Handshake OSDP 3 types carry no MAC. */
    TEST_ASSERT_FALSE(osdp_scb_has_mac(OSDP_SCS_21));
    TEST_ASSERT_FALSE(osdp_scb_has_mac(OSDP_SCS_24));
    /* Operational OSDP 3 types carry a 16-byte GCM tag. */
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_25));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_26));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_27));
    TEST_ASSERT_TRUE (osdp_scb_has_mac(OSDP_SCS_28));
    TEST_ASSERT_FALSE(osdp_scb_has_mac(0x29));   /* unallocated */

    /* Tag length is SC-version specific. */
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN,     osdp_scb_mac_len(OSDP_SCS_15));
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN_OSDP3, osdp_scb_mac_len(OSDP_SCS_25));
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN_OSDP3, osdp_scb_mac_len(OSDP_SCS_28));
    TEST_ASSERT_EQUAL_size_t(0,                      osdp_scb_mac_len(OSDP_SCS_21));

    /* Only SCS_27/28 are encrypted among the OSDP 3 set. */
    TEST_ASSERT_FALSE(osdp_scb_is_encrypted(OSDP_SCS_25));
    TEST_ASSERT_FALSE(osdp_scb_is_encrypted(OSDP_SCS_26));
    TEST_ASSERT_TRUE (osdp_scb_is_encrypted(OSDP_SCS_27));
    TEST_ASSERT_TRUE (osdp_scb_is_encrypted(OSDP_SCS_28));
}

static void test_decode_splits_16byte_tag_for_scs_27_frame(void)
{
    /* An SCS_27 (ACU→PD encrypted+tag) frame: the 16 trailing bytes
     * before CRC must come back via `mac` / `mac_len`, and NOT be part
     * of `payload`. Here `code` is the first ciphertext byte — the OSDP 3
     * layer decrypts code||payload as a unit; the framing layer just
     * splits the tag off the tail. */
    static const uint8_t tag[OSDP_FRAME_MAC_LEN_OSDP3] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
    };
    static const uint8_t ct_tail[3] = { 0xAA, 0xBB, 0xCC };

    osdp_frame_t built = {0};
    built.address      = 0x05;
    built.integrity    = OSDP_INTEGRITY_CRC;
    built.has_scb      = true;
    /* OSDP 3 operational SCB is length 2 (no selector data byte). */
    built.scb_length   = OSDP_SCB_MIN_LEN;
    built.scb_type     = OSDP_SCS_27;
    built.code         = 0x80;   /* first ciphertext byte */
    built.payload      = ct_tail;
    built.payload_len  = sizeof(ct_tail);
    built.mac          = tag;
    built.mac_len      = OSDP_FRAME_MAC_LEN_OSDP3;

    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&built, buf, sizeof(buf), &n));

    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, decode_built(buf, n, &got));
    TEST_ASSERT_TRUE(got.has_scb);
    TEST_ASSERT_EQUAL_HEX8(OSDP_SCS_27, got.scb_type);
    TEST_ASSERT_EQUAL_HEX8(0x80, got.code);
    TEST_ASSERT_EQUAL_size_t(sizeof(ct_tail), got.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(ct_tail, got.payload, sizeof(ct_tail));
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN_OSDP3, got.mac_len);
    TEST_ASSERT_EQUAL_MEMORY(tag, got.mac, OSDP_FRAME_MAC_LEN_OSDP3);
}

static void test_decode_scs_28_minimal_ciphertext(void)
{
    /* Smallest OSDP 3 encrypted frame: a single ciphertext byte (an
     * encrypted 1-byte plaintext such as an ACK code) plus a 16-byte
     * tag. After splitting the tag, the inner payload is empty and the
     * lone ciphertext byte lands in `code`. Mirrors the annex Ack
     * example shape. */
    static const uint8_t tag[OSDP_FRAME_MAC_LEN_OSDP3] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
    };
    osdp_frame_t built = {0};
    built.address      = 0x00;
    built.integrity    = OSDP_INTEGRITY_CRC;
    built.reply        = true;
    built.has_scb      = true;
    built.scb_length   = OSDP_SCB_MIN_LEN;
    built.scb_type     = OSDP_SCS_28;
    built.code         = 0x77;   /* the single ciphertext byte */
    built.mac          = tag;
    built.mac_len      = OSDP_FRAME_MAC_LEN_OSDP3;

    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_build(&built, buf, sizeof(buf), &n));

    osdp_frame_t got = {0};
    TEST_ASSERT_EQUAL(OSDP_OK, decode_built(buf, n, &got));
    TEST_ASSERT_EQUAL_HEX8(0x77, got.code);
    TEST_ASSERT_EQUAL_size_t(0, got.payload_len);
    TEST_ASSERT_NULL(got.payload);
    TEST_ASSERT_EQUAL_size_t(OSDP_FRAME_MAC_LEN_OSDP3, got.mac_len);
    TEST_ASSERT_EQUAL_MEMORY(tag, got.mac, OSDP_FRAME_MAC_LEN_OSDP3);
}

static void test_decode_rejects_scs_27_shorter_than_tag(void)
{
    /* Post-code area is 8 bytes — shorter than the 16-byte OSDP 3 tag
     * (once the code byte is consumed). Must be rejected. */
    uint8_t buf[32];
    const uint16_t total = 17;   /* hdr5 + scb2 + code1 + 7 + crc2 */
    buf[0] = OSDP_SOM;
    buf[1] = 0x05;
    buf[2] = (uint8_t)(total & 0xFF);
    buf[3] = (uint8_t)(total >> 8);
    buf[4] = (uint8_t)(OSDP_CTRL_USE_CRC | OSDP_CTRL_SCB);
    buf[5] = OSDP_SCB_MIN_LEN;
    buf[6] = OSDP_SCS_27;
    buf[7] = 0x80;                       /* code / first ciphertext byte */
    for (unsigned i = 8; i < total - 2u; i++) {
        buf[i] = (uint8_t)i;             /* 7 trailing bytes, < 16 */
    }
    const uint16_t crc = osdp_crc16(buf, total - 2);
    buf[total - 2] = (uint8_t)(crc & 0xFF);
    buf[total - 1] = (uint8_t)((crc >> 8) & 0xFF);

    osdp_frame_t f;
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_PAYLOAD,
                      osdp_frame_decode(buf, total, &f));
}

static void test_build_rejects_wrong_tag_len_for_scs_27(void)
{
    /* SCS_27 needs a 16-byte tag; a 4-byte one (OSDP 2-sized) is invalid. */
    static const uint8_t mac_bytes[OSDP_FRAME_MAC_LEN] = {1, 2, 3, 4};
    osdp_frame_t f = {0};
    f.address    = 0x05;
    f.integrity  = OSDP_INTEGRITY_CRC;
    f.has_scb    = true;
    f.scb_length = OSDP_SCB_MIN_LEN;
    f.scb_type   = OSDP_SCS_27;
    f.code       = 0x80;
    f.mac        = mac_bytes;
    f.mac_len    = OSDP_FRAME_MAC_LEN;   /* wrong: OSDP 3 wants 16 */
    uint8_t buf[32]; size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_build(&f, buf, sizeof(buf), &n));
}

/* ---- Symmetry: build → decode → build is byte-identical -----------------*/

static void test_build_decode_build_is_symmetric(void)
{
    static const uint8_t payloads[][8] = {
        {0},
        { 0x01 },
        { 0xAA, 0xBB, 0xCC, 0xDD },
        { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 },
    };
    static const size_t plens[] = { 0, 1, 4, 8 };

    for (size_t pi = 0; pi < sizeof(plens) / sizeof(plens[0]); pi++) {
        for (int crc = 0; crc <= 1; crc++) {
            for (int rpl = 0; rpl <= 1; rpl++) {
                for (uint8_t addr = 0; addr <= OSDP_BROADCAST_ADDR; addr += 0x1Fu) {
                    osdp_frame_t f = {0};
                    f.address     = addr;
                    f.reply       = (rpl != 0);
                    f.sequence    = (uint8_t)(pi & OSDP_CTRL_SQN_MASK);
                    f.integrity   = crc ? OSDP_INTEGRITY_CRC
                                        : OSDP_INTEGRITY_CHECKSUM;
                    f.code        = (uint8_t)(0x60u + (uint8_t)pi);
                    f.payload     = (plens[pi] > 0) ? payloads[pi] : NULL;
                    f.payload_len = plens[pi];

                    uint8_t buf1[64], buf2[64];
                    size_t n1 = 0, n2 = 0;
                    TEST_ASSERT_EQUAL(OSDP_OK,
                                      osdp_frame_build(&f, buf1, sizeof(buf1), &n1));

                    osdp_frame_t got = {0};
                    TEST_ASSERT_EQUAL(OSDP_OK,
                                      decode_built(buf1, n1, &got));
                    TEST_ASSERT_EQUAL(OSDP_OK,
                                      osdp_frame_build(&got, buf2, sizeof(buf2), &n2));
                    /* Both builds emit the same marking prefix, so the
                     * full buffers (marking + frame) stay byte-identical. */
                    TEST_ASSERT_EQUAL_size_t(n1, n2);
                    TEST_ASSERT_EQUAL_MEMORY(buf1, buf2, n1);
                }
            }
        }
    }
}

/* ---- Payload placement and sizing ---------------------------------------
 *
 * osdp_frame_payload_offset and osdp_frame_max_payload both restate part of
 * osdp_frame_build's layout arithmetic, which makes them exactly the kind of
 * helper that rots: a change to framing that misses one of them is silent
 * corruption (offset) or silent truncation (max payload).
 *
 * So none of these tests hard-code an expected number. Each one asks the
 * helper, then checks the answer against what osdp_frame_build actually does.
 * If the two ever disagree, the test fails without anyone having to remember
 * to update a constant. */

/* Fill in a frame template with the given shape; payload left unset. */
static void shape_frame(osdp_frame_t *f, bool has_scb, uint8_t scb_type,
                        osdp_integrity_t integrity)
{
    (void)memset(f, 0, sizeof(*f));
    f->address   = 0x05;
    f->sequence  = 1;
    f->integrity = integrity;
    f->code      = 0x60U;   /* osdp_POLL; test_frame stays free of codec headers */
    if (has_scb) {
        f->has_scb    = true;
        f->scb_length = OSDP_SCB_MIN_LEN;
        f->scb_type   = scb_type;
    }
}

static void test_payload_offset_matches_where_build_puts_the_payload(void)
{
    /* A recognizable payload, then locate it in the built frame and compare
     * against what the helper predicted. */
    static const uint8_t marker[4] = { 0xDE, 0xAD, 0xBE, 0xEF };

    /* No SCB, and an SCB-bearing handshake frame (SCS_11 carries no MAC, so
     * it can be built without one) — the two layouts the offset must span. */
    const uint8_t scb_types[] = { 0x00, OSDP_SCS_11 };
    for (size_t i = 0; i < sizeof(scb_types) / sizeof(scb_types[0]); i++) {
        const bool has_scb = (scb_types[i] != 0x00);

        osdp_frame_t f;
        shape_frame(&f, has_scb, scb_types[i], OSDP_INTEGRITY_CRC);
        f.payload     = marker;
        f.payload_len = sizeof(marker);

        size_t predicted = 0;
        TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_payload_offset(&f, &predicted));

        uint8_t buf[64];
        size_t  written = 0;
        TEST_ASSERT_EQUAL(OSDP_OK,
                          osdp_frame_build(&f, buf, sizeof(buf), &written));

        TEST_ASSERT_GREATER_THAN_size_t(predicted + sizeof(marker), written);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(marker, &buf[predicted], sizeof(marker));
    }
}

static void test_payload_offset_rejects_bad_arguments(void)
{
    osdp_frame_t f;
    size_t       off = 0;

    shape_frame(&f, false, 0x00, OSDP_INTEGRITY_CRC);
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_payload_offset(NULL, &off));
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_payload_offset(&f, NULL));

    /* Inconsistent SCB: same validation osdp_frame_build applies, so a
     * caller that got OSDP_OK can trust the offset it was handed. */
    shape_frame(&f, true, OSDP_SCS_11, OSDP_INTEGRITY_CRC);
    f.scb_length   = OSDP_SCB_MIN_LEN + 2U;   /* claims 2 data bytes... */
    f.scb_data_len = 0;                       /* ...but supplies none    */
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,
                      osdp_frame_payload_offset(&f, &off));
}

/* The in-place build path osdp_sc_wrap_frame depends on: stage the payload
 * at the reported offset inside the output buffer, hand build a template
 * pointing there, and get a correct frame rather than a self-memcpy. */
static void test_build_accepts_a_payload_already_in_place(void)
{
    osdp_frame_t f;
    shape_frame(&f, false, 0x00, OSDP_INTEGRITY_CRC);

    uint8_t buf[64];
    (void)memset(buf, 0, sizeof(buf));

    size_t off = 0;
    f.payload_len = 5;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_payload_offset(&f, &off));

    /* Write the payload straight into its final position. */
    static const uint8_t body[5] = { 1, 2, 3, 4, 5 };
    (void)memcpy(&buf[off], body, sizeof(body));
    f.payload = &buf[off];

    size_t written = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_build(&f, buf, sizeof(buf), &written));

    /* Decoding must yield the payload intact and a valid CRC — proving the
     * skipped copy left the right bytes and the integrity covers them. */
    osdp_frame_t out;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_decode(buf + OSDP_FRAME_MARK_LEN,
                                        written - OSDP_FRAME_MARK_LEN, &out));
    TEST_ASSERT_EQUAL_size_t(sizeof(body), out.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(body, out.payload, sizeof(body));
}

/* The sizing contract, checked against reality in both directions: the
 * reported maximum must build, and one byte more must not. */
static void test_max_payload_is_exactly_what_build_accepts(void)
{
    static uint8_t body[256];
    (void)memset(body, 0xA5, sizeof(body));

    const size_t caps[] = { 32, 64, 100, 200 };
    const osdp_integrity_t modes[] = { OSDP_INTEGRITY_CRC,
                                       OSDP_INTEGRITY_CHECKSUM };

    for (size_t c = 0; c < sizeof(caps) / sizeof(caps[0]); c++) {
        for (size_t mi = 0; mi < sizeof(modes) / sizeof(modes[0]); mi++) {
            osdp_frame_t f;
            shape_frame(&f, false, 0x00, modes[mi]);

            size_t max = 0;
            TEST_ASSERT_EQUAL(OSDP_OK,
                              osdp_frame_max_payload(&f, caps[c], &max));
            TEST_ASSERT_LESS_THAN_size_t(sizeof(body), max);

            uint8_t buf[256];
            size_t  written = 0;

            /* Exactly the reported maximum must fit. */
            f.payload     = body;
            f.payload_len = max;
            TEST_ASSERT_EQUAL(OSDP_OK,
                              osdp_frame_build(&f, buf, caps[c], &written));
            TEST_ASSERT_LESS_OR_EQUAL_size_t(caps[c], written);

            /* One more must not — otherwise the helper is under-reporting
             * and a fragmenter would waste capacity on every packet. */
            f.payload_len = max + 1U;
            TEST_ASSERT_EQUAL(OSDP_ERR_BUFFER_TOO_SMALL,
                              osdp_frame_build(&f, buf, caps[c], &written));
        }
    }
}

/* With a huge buffer the protocol, not the buffer, is the binding limit. */
static void test_max_payload_honours_the_spec_frame_limit(void)
{
    osdp_frame_t f;
    shape_frame(&f, false, 0x00, OSDP_INTEGRITY_CRC);

    size_t max = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_max_payload(&f, 100000U, &max));
    TEST_ASSERT_LESS_THAN_size_t(OSDP_FRAME_MAX_LEN, max);

    static uint8_t body[OSDP_FRAME_MAX_LEN];
    static uint8_t buf [OSDP_FRAME_MAX_LEN + 16U];
    (void)memset(body, 0x5A, sizeof(body));

    f.payload     = body;
    f.payload_len = max;
    size_t written = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
                      osdp_frame_build(&f, buf, sizeof(buf), &written));

    f.payload_len = max + 1U;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG,   /* over the spec 5.6 maximum */
                      osdp_frame_build(&f, buf, sizeof(buf), &written));
}

/* "Nothing fits" is an answer, not an error — a fragmenter can act on 0. */
static void test_max_payload_reports_zero_for_a_hopeless_buffer(void)
{
    osdp_frame_t f;
    shape_frame(&f, false, 0x00, OSDP_INTEGRITY_CRC);

    size_t max = 12345;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_max_payload(&f, 4, &max));
    TEST_ASSERT_EQUAL_size_t(0, max);

    max = 12345;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_frame_max_payload(&f, 0, &max));
    TEST_ASSERT_EQUAL_size_t(0, max);
}

int main(void)
{
    UNITY_BEGIN();
    /* Decode happy paths. */
    RUN_TEST(test_decode_minimal_poll_checksum);
    RUN_TEST(test_decode_minimal_poll_crc);
    RUN_TEST(test_decode_reply_flag_set);
    RUN_TEST(test_decode_broadcast_address);
    RUN_TEST(test_decode_with_payload_round_trip);
    RUN_TEST(test_decode_with_scb_no_data);
    RUN_TEST(test_decode_with_scb_data_round_trip);
    RUN_TEST(test_decode_then_rebuild_produces_byte_identical_output);
    /* Decode error paths. */
    RUN_TEST(test_decode_rejects_null_args);
    RUN_TEST(test_decode_rejects_truncated_buffer);
    RUN_TEST(test_decode_rejects_bad_som);
    RUN_TEST(test_decode_rejects_bad_length_field);
    RUN_TEST(test_decode_rejects_reserved_ctrl_bits);
    RUN_TEST(test_decode_rejects_bad_crc);
    RUN_TEST(test_decode_rejects_bad_checksum);
    RUN_TEST(test_decode_rejects_scb_length_below_min);
    RUN_TEST(test_decode_rejects_scb_overflowing_frame);
    /* Build error paths. */
    RUN_TEST(test_build_rejects_null_args);
    RUN_TEST(test_build_rejects_buffer_too_small);
    RUN_TEST(test_build_rejects_address_out_of_range);
    RUN_TEST(test_build_rejects_sequence_out_of_range);
    RUN_TEST(test_build_rejects_inconsistent_scb);
    RUN_TEST(test_build_checksum_excludes_stale_integrity_slot);
    /* Spec 5.7 marking byte. */
    RUN_TEST(test_build_prepends_marking_byte);
    /* SCS MAC handling. */
    RUN_TEST(test_decode_splits_mac_for_scs_15_frame);
    RUN_TEST(test_decode_handles_scs_15_with_zero_inner_payload);
    RUN_TEST(test_decode_rejects_scs_17_with_room_for_mac_only);
    RUN_TEST(test_build_rejects_missing_mac_for_scs_15);
    RUN_TEST(test_build_rejects_unexpected_mac_for_scs_11);
    RUN_TEST(test_build_rejects_mac_when_scb_absent);
    RUN_TEST(test_scs_helpers_classify_correctly);
    /* SCS_21..28 (OSDP 3) framing. */
    RUN_TEST(test_scs2_helpers_classify_correctly);
    RUN_TEST(test_decode_splits_16byte_tag_for_scs_27_frame);
    RUN_TEST(test_decode_scs_28_minimal_ciphertext);
    RUN_TEST(test_decode_rejects_scs_27_shorter_than_tag);
    RUN_TEST(test_build_rejects_wrong_tag_len_for_scs_27);
    /* Payload placement + sizing helpers — see definitions above main(). */
    RUN_TEST(test_payload_offset_matches_where_build_puts_the_payload);
    RUN_TEST(test_payload_offset_rejects_bad_arguments);
    RUN_TEST(test_build_accepts_a_payload_already_in_place);
    RUN_TEST(test_max_payload_is_exactly_what_build_accepts);
    RUN_TEST(test_max_payload_honours_the_spec_frame_limit);
    RUN_TEST(test_max_payload_reports_zero_for_a_hopeless_buffer);
    /* Symmetry. */
    RUN_TEST(test_build_decode_build_is_symmetric);
    return UNITY_END();
}
