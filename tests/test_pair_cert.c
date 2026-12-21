// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* X.509 certificate encode/decode, structure only: placeholder key and
 * signature bytes, no crypto. Signing, fingerprints and foreign certificates
 * are in test_pair_crypto.c and test_pair_interop.c. */

#include "osdp/osdp_pair.h"
#include "pair_test_cert.h"
#include "unity.h"

#include <string.h>

static uint8_t s_pubkey[OSDP_MLDSA44_PK_LEN];
static uint8_t s_sig[OSDP_MLDSA44_SIG_LEN];
static uint8_t s_key_id[OSDP_X509_KEY_ID_LEN];
static const uint8_t s_serial[] = {
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
};

static uint8_t          s_buf[OSDP_X509_CERT_MAX + 1024U];
static size_t           s_len;
static osdp_x509_cert_t s_in, s_got;

/* Every test starts from a valid CA-issued certificate in s_buf. */
void setUp(void)
{
    /* Constant fills, so a byte pattern a test patches cannot also turn up
     * inside the key or the signature. */
    (void)memset(s_pubkey, 0xAA, sizeof(s_pubkey));
    (void)memset(s_sig, 0xBB, sizeof(s_sig));
    (void)memset(s_key_id, 0xCC, sizeof(s_key_id));

    const osdp_x509_cert_t c = {
        .serial               = s_serial,
        .serial_len           = sizeof(s_serial),
        .issuer               = k_demo_ca_name,
        .issuer_len           = sizeof(k_demo_ca_name),
        .not_before           = 1700000000,
        .not_after            = 2000000000,
        .manufacturer         = "Z-bit Systems",
        .manufacturer_len     = 13,
        .model                = "R1",
        .model_len            = 2,
        .subject_serial       = "SN-00042",
        .subject_serial_len   = 8,
        .public_key           = s_pubkey,
        .public_key_len       = sizeof(s_pubkey),
        .authority_key_id     = s_key_id,
        .authority_key_id_len = sizeof(s_key_id),
        .signature            = s_sig,
        .signature_len        = sizeof(s_sig),
    };
    s_in = c;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_encode(&s_in, s_buf, sizeof(s_buf), &s_len));
}
void tearDown(void) {}

static osdp_status_t encode(void)
{
    return osdp_x509_encode(&s_in, s_buf, sizeof(s_buf), &s_len);
}

static osdp_status_t decode(void)
{
    return osdp_x509_decode(s_buf, s_len, &s_got);
}

static void assert_malformed(void)
{
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_PAYLOAD, decode());
}

static size_t find(const void *pattern, size_t n)
{
    size_t i = 0;
    while (i + n <= s_len && memcmp(&s_buf[i], pattern, n) != 0) {
        i++;
    }
    TEST_ASSERT_TRUE_MESSAGE(i + n <= s_len, "pattern to patch not found");
    return i;
}

/* Overwrite the first occurrence of `from`, leaving every length alone. */
static void patch(const void *from, const void *to, size_t n)
{
    (void)memcpy(&s_buf[find(from, n)], to, n);
}

/* Insert bytes, then grow the 2-byte length at each listed offset. */
static void insert(size_t at, const uint8_t *bytes, size_t n,
                   const size_t *lengths, size_t count)
{
    (void)memmove(&s_buf[at + n], &s_buf[at], s_len - at);
    (void)memcpy(&s_buf[at], bytes, n);
    s_len += n;
    for (size_t i = 0; i < count; i++) {
        const size_t v = ((size_t)s_buf[lengths[i]] << 8)
                       + s_buf[lengths[i] + 1U] + n;
        s_buf[lengths[i]]      = (uint8_t)(v >> 8);
        s_buf[lengths[i] + 1U] = (uint8_t)v;
    }
}

/* ---- Round trips -------------------------------------------------------- */

static void test_round_trip(void)
{
    TEST_ASSERT_EQUAL(OSDP_OK, decode());

    TEST_ASSERT_EQUAL_size_t(sizeof(s_serial), s_got.serial_len);
    TEST_ASSERT_EQUAL_MEMORY(s_serial, s_got.serial, sizeof(s_serial));
    TEST_ASSERT_EQUAL_size_t(sizeof(k_demo_ca_name), s_got.issuer_len);
    TEST_ASSERT_EQUAL_MEMORY(k_demo_ca_name, s_got.issuer,
                             sizeof(k_demo_ca_name));
    TEST_ASSERT_EQUAL_INT64(1700000000, s_got.not_before);
    TEST_ASSERT_EQUAL_INT64(2000000000, s_got.not_after);
    TEST_ASSERT_EQUAL_size_t(13, s_got.manufacturer_len);
    TEST_ASSERT_EQUAL_MEMORY("Z-bit Systems", s_got.manufacturer, 13);
    TEST_ASSERT_EQUAL_size_t(2, s_got.model_len);
    TEST_ASSERT_EQUAL_MEMORY("R1", s_got.model, 2);
    TEST_ASSERT_EQUAL_size_t(8, s_got.subject_serial_len);
    TEST_ASSERT_EQUAL_MEMORY("SN-00042", s_got.subject_serial, 8);
    TEST_ASSERT_EQUAL_MEMORY(s_pubkey, s_got.public_key, sizeof(s_pubkey));
    TEST_ASSERT_EQUAL_MEMORY(s_sig, s_got.signature, sizeof(s_sig));
    TEST_ASSERT_EQUAL_size_t(sizeof(s_key_id), s_got.authority_key_id_len);
    TEST_ASSERT_EQUAL_MEMORY(s_key_id, s_got.authority_key_id,
                             sizeof(s_key_id));
    TEST_ASSERT_NULL(s_got.subject_key_id);
    TEST_ASSERT_TRUE(s_got.has_key_usage);
    TEST_ASSERT_EQUAL_HEX8(0x80, s_got.key_usage);
    TEST_ASSERT_FALSE(s_got.is_ca);
}

static void test_reencoding_a_decoded_cert_is_identical(void)
{
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    static uint8_t again[OSDP_X509_CERT_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_encode(&s_got, again, sizeof(again), &n));
    TEST_ASSERT_EQUAL_size_t(s_len, n);
    TEST_ASSERT_EQUAL_MEMORY(s_buf, again, n);
}

static void test_tbs_slice_matches_encode_tbs(void)
{
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    static uint8_t tbs[OSDP_X509_TBS_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_encode_tbs(&s_in, tbs, sizeof(tbs), &n));
    TEST_ASSERT_EQUAL_size_t(n, s_got.tbs_len);
    TEST_ASSERT_EQUAL_MEMORY(tbs, s_got.tbs, n);
}

static void test_self_signed_names_itself(void)
{
    s_in.issuer           = NULL;
    s_in.authority_key_id = NULL;
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_size_t(s_got.subject_len, s_got.issuer_len);
    TEST_ASSERT_EQUAL_MEMORY(s_got.subject, s_got.issuer, s_got.issuer_len);
    TEST_ASSERT_NULL(s_got.authority_key_id);
}

static void test_blank_identity_fields_are_left_out(void)
{
    s_in.manufacturer_len   = 0;
    s_in.subject_serial_len = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_size_t(0, s_got.manufacturer_len);
    TEST_ASSERT_EQUAL_size_t(2, s_got.model_len);
    TEST_ASSERT_EQUAL_size_t(0, s_got.subject_serial_len);
}

static void test_validity_round_trips_across_encodings(void)
{
    /* Epoch, a leap day, both sides of the UTCTime/GeneralizedTime switch,
     * 2100 (not a leap year), and the last representable second. */
    static const int64_t t[] = {
        0, 951782400, 1709251199, 2524607999, 2524608000, 4107542400,
        253402300799,
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        s_in.not_before = t[i];
        s_in.not_after  = t[i];
        TEST_ASSERT_EQUAL(OSDP_OK, encode());
        TEST_ASSERT_EQUAL(OSDP_OK, decode());
        TEST_ASSERT_EQUAL_INT64(t[i], s_got.not_before);
        TEST_ASSERT_EQUAL_INT64(t[i], s_got.not_after);
    }
    /* 1700000000 and 2000000000, checked against an independent rendering. */
    s_in.not_before = 1700000000;
    s_in.not_after  = 2000000000;
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    (void)find("\x17\x0D" "231114221320Z" "\x17\x0D" "330518033320Z", 30);
}

static void test_serial_number_sign_and_padding(void)
{
    static const uint8_t high[] = { 0x00, 0x00, 0xFF, 0x01 };
    s_in.serial     = high;
    s_in.serial_len = sizeof(high);
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    (void)find("\x02\x03\x00\xFF\x01", 5);     /* sign octet added */
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_size_t(2, s_got.serial_len);
    TEST_ASSERT_EQUAL_MEMORY(&high[2], s_got.serial, 2);
}

static void test_largest_names_fit_the_advertised_buffer(void)
{
    static char big[OSDP_PAIR_STR_MAX];
    (void)memset(big, 'x', sizeof(big));
    s_in.manufacturer = s_in.model = s_in.subject_serial = big;
    s_in.manufacturer_len = s_in.model_len = s_in.subject_serial_len =
        sizeof(big);
    /* Self-signed, so the names count twice. */
    s_in.issuer = NULL;
    TEST_ASSERT_EQUAL(OSDP_OK,
        osdp_x509_encode(&s_in, s_buf, OSDP_X509_CERT_MAX, &s_len));
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_size_t(sizeof(big), s_got.subject_serial_len);
}

/* The limit is 64 characters, whatever they take in UTF-8. */
static void test_name_limit_counts_characters(void)
{
    static const char *const chars[] = {
        "x", "\xC3\xBC", "\xE6\x9D\xB1", "\xF0\x9F\x94\x92",
    };
    static char text[OSDP_PAIR_NAME_MAX + 4U];
    for (size_t width = 1; width <= 4U; width++) {
        for (size_t i = 0; i < OSDP_PAIR_STR_MAX + 1U; i++) {
            (void)memcpy(&text[i * width], chars[width - 1U], width);
        }
        const size_t full = OSDP_PAIR_STR_MAX * width;
        s_in.manufacturer     = s_in.model     = text;
        s_in.manufacturer_len = s_in.model_len = full;
        TEST_ASSERT_EQUAL(OSDP_OK, encode());
        TEST_ASSERT_EQUAL(OSDP_OK, decode());
        TEST_ASSERT_EQUAL_size_t(full, s_got.manufacturer_len);
        TEST_ASSERT_EQUAL_MEMORY(text, s_got.manufacturer, full);
        TEST_ASSERT_EQUAL_size_t(full, s_got.model_len);

        s_in.model_len = full + width;
        TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    }
}

/* The decoder enforces it too: 65 two-byte characters, spliced in. */
static void test_decode_refuses_a_65_character_name(void)
{
    static char text[2U * OSDP_PAIR_STR_MAX];
    for (size_t i = 0; i < OSDP_PAIR_STR_MAX; i++) {
        (void)memcpy(&text[2U * i], "\xC3\xBC", 2U);
    }
    s_in.model     = text;
    s_in.model_len = sizeof(text);
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    TEST_ASSERT_EQUAL(OSDP_OK, decode());

    /* Same length, one more character: two ASCII bytes for one u-umlaut. */
    patch("\xC3\xBC\xC3\xBC", "xx\xC3\xBC", 4U);
    assert_malformed();
}

/* ---- Encoder refusals --------------------------------------------------- */

static void test_encode_needs_exactly_the_reported_size(void)
{
    static uint8_t out[OSDP_X509_CERT_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_encode(&s_in, out, s_len, &n));
    TEST_ASSERT_EQUAL_size_t(s_len, n);
    for (size_t cap = 0; cap < s_len; cap += 13U) {
        TEST_ASSERT_EQUAL(OSDP_ERR_BUFFER_TOO_SMALL,
                          osdp_x509_encode(&s_in, out, cap, &n));
    }
    TEST_ASSERT_EQUAL(OSDP_ERR_BUFFER_TOO_SMALL,
                      osdp_x509_encode(&s_in, out, s_len - 1U, &n));
}

static void test_encode_refuses_what_x509_cannot_carry(void)
{
    static const uint8_t zero[2] = { 0, 0 };
    static uint8_t       long_serial[20];
    (void)memset(long_serial, 0xFF, sizeof(long_serial));
    static char big[OSDP_PAIR_STR_MAX + 1U];
    (void)memset(big, 'x', sizeof(big));
    const osdp_x509_cert_t good = s_in;

    s_in.serial = zero; s_in.serial_len = sizeof(zero);
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.serial = long_serial; s_in.serial_len = sizeof(long_serial);
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());   /* 21 with sign */
    s_in = good;
    s_in.model = big; s_in.model_len = sizeof(big);
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.subject_serial = "SN_1"; s_in.subject_serial_len = 4;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());   /* not Printable */
    s_in = good;
    s_in.model = "\xFF"; s_in.model_len = 1;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());   /* not UTF-8 */
    s_in = good;
    s_in.manufacturer_len = s_in.model_len = s_in.subject_serial_len = 0;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.not_after = s_in.not_before - 1;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.not_before = -1;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.not_after = 253402300800;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
    s_in = good;
    s_in.public_key_len = 16;
    TEST_ASSERT_EQUAL(OSDP_ERR_INVALID_ARG, encode());
}

/* ---- Decoder refusals --------------------------------------------------- */

typedef struct {
    const char *what;
    const char *from, *to;
    size_t      n;
} patch_case_t;

/* Same-length edits, mirroring OSDP.Net's Decode_OutsideProfile_Throws. */
static void test_decode_refuses_out_of_profile_edits(void)
{
    static const patch_case_t cases[] = {
        { "v2", "\xA0\x03\x02\x01\x02", "\xA0\x03\x02\x01\x01", 5 },
        { "ML-DSA-65", "\x65\x03\x04\x03\x11", "\x65\x03\x04\x03\x12", 5 },
        { "unknown critical", "\x55\x1D\x0F\x01\x01\xFF",
                              "\x55\x1D\x63\x01\x01\xFF", 6 },
        { "encoded default", "\x55\x1D\x0F\x01\x01\xFF",
                             "\x55\x1D\x0F\x01\x01\x00", 6 },
        { "non-DER boolean", "\x55\x1D\x0F\x01\x01\xFF",
                             "\x55\x1D\x0F\x01\x01\x01", 6 },
        { "no digitalSignature", "\x03\x02\x07\x80", "\x03\x02\x06\x40", 4 },
        { "dirty unused bits", "\x03\x02\x07\x80", "\x03\x02\x07\x81", 4 },
        { "negative serial", "\x02\x08\x10", "\x02\x08\x90", 3 },
        { "padded serial", "\x02\x08\x10\x20", "\x02\x08\x00\x20", 4 },
        { "repeated CN", "\x55\x04\x0A", "\x55\x04\x03", 3 },
        { "repeated extension", "\x55\x1D\x23", "\x55\x1D\x0F", 3 },
        { "UTF8 serialNumber", "\x13\x08SN-0", "\x0C\x08SN-0", 6 },
        { "bad printable", "SN-00042", "SN_00042", 8 },
        { "bad UTF-8", "Z-bit Systems", "Z-bit\xC0\x80ystems", 13 },
        { "month 13", "231114221320Z", "231314221320Z", 13 },
        { "31 November", "231114221320Z", "231131221320Z", 13 },
        { "29 February", "231114221320Z", "230229221320Z", 13 },
        { "hour 24", "231114221320Z", "231114241320Z", 13 },
        { "no Z", "231114221320Z", "231114221320+", 13 },
        { "key unused bits", "\x03\x82\x05\x21\x00", "\x03\x82\x05\x21\x01", 5 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST_ASSERT_EQUAL(OSDP_OK, encode());
        patch(cases[i].from, cases[i].to, cases[i].n);
        TEST_ASSERT_EQUAL_MESSAGE(OSDP_ERR_BAD_PAYLOAD, decode(),
                                  cases[i].what);
    }
}

/* The control for the table above: a legal same-length edit still decodes. */
static void test_decode_ignores_unknown_noncritical_extension(void)
{
    patch("\x55\x1D\x23", "\x55\x1D\x63", 3);  /* AKI is not critical */
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_NULL(s_got.authority_key_id);
}

static void test_decode_ignores_other_subject_attributes(void)
{
    /* C=US as an extra RDN ahead of O. */
    static const uint8_t country[] = {
        0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        'U', 'S',
    };
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    const size_t subject = (size_t)(s_got.subject - s_buf);
    TEST_ASSERT_TRUE(s_got.subject_len + sizeof(country) < 0x80U);
    const size_t outer[] = { 2U, 6U };         /* Certificate, TBS */
    insert(subject + 2U, country, sizeof(country), outer, 2U);
    s_buf[subject + 1U] = (uint8_t)(s_buf[subject + 1U] + sizeof(country));

    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_MEMORY("R1", s_got.model, 2);
}

static void test_decode_refuses_non_minimal_length(void)
{
    /* The serial number's 0x08 length spelled as 0x81 0x08. */
    static const uint8_t pad[] = { 0x81 };
    const size_t outer[] = { 2U, 6U };
    insert(find("\x02\x08\x10\x20", 4) + 1U, pad, 1U, outer, 2U);
    assert_malformed();
}

static void test_decode_refuses_indefinite_length(void)
{
    s_buf[2] = 0x30; s_buf[3] = 0x80;
    (void)memmove(s_buf, &s_buf[2], s_len - 2U);
    s_len -= 2U;
    s_buf[s_len++] = 0x00;
    s_buf[s_len++] = 0x00;
    assert_malformed();
}

/* Grow the TBS to `tbs_len` with a well-formed, non-critical extension. */
static void pad_tbs_to(size_t tbs_len)
{
    static const uint8_t aki[] = { 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23 };
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    const size_t now = (((size_t)s_buf[6] << 8) | s_buf[7]) + 4U;
    const size_t n   = tbs_len - now - 4U;     /* 4 for the longer headers */

    static uint8_t ext[1024];
    TEST_ASSERT_TRUE(n >= 0x100U + 13U && n <= sizeof(ext));
    const uint8_t ext_head[] = {
        0x30, 0x82, (uint8_t)((n - 4U) >> 8), (uint8_t)(n - 4U),
        0x06, 0x03, 0x55, 0x1D, 0x63,
        0x04, 0x82, (uint8_t)((n - 13U) >> 8), (uint8_t)(n - 13U),
    };
    (void)memcpy(ext, ext_head, sizeof(ext_head));

    /* The [3] and SEQUENCE ahead of the extensions have 1-byte lengths, so
     * rebuild both in the 2-byte form. */
    const size_t at  = find(aki, sizeof(aki));
    const size_t seq = s_buf[at - 1U] + n;
    const uint8_t head[] = {
        0xA3, 0x82, (uint8_t)((seq + 4U) >> 8), (uint8_t)(seq + 4U),
        0x30, 0x82, (uint8_t)(seq >> 8), (uint8_t)seq,
    };
    const size_t outer[] = { 2U, 6U };         /* Certificate, TBS */
    insert(at, ext, n, outer, 2U);
    insert(at - 4U, head, 4U, outer, 2U);
    (void)memcpy(&s_buf[at - 4U], head, sizeof(head));
}

static void test_tbs_size_limit_is_exact(void)
{
    pad_tbs_to(OSDP_X509_TBS_MAX);
    TEST_ASSERT_EQUAL(OSDP_OK, decode());
    TEST_ASSERT_EQUAL_size_t(OSDP_X509_TBS_MAX, s_got.tbs_len);

    pad_tbs_to(OSDP_X509_TBS_MAX + 1U);
    assert_malformed();
}

static void test_decode_refuses_trailing_bytes(void)
{
    s_buf[s_len++] = 0x00;
    assert_malformed();
}

static void test_decode_refuses_every_truncation(void)
{
    const size_t full = s_len;
    for (s_len = 0; s_len < full; s_len++) {
        assert_malformed();
    }
}

/* Every single-byte corruption of the structure must be handled without
 * reading out of bounds; the sanitizer build is what gives this teeth. */
static void test_decode_survives_any_corrupt_byte(void)
{
    static uint8_t good[sizeof(s_buf)];
    (void)memcpy(good, s_buf, s_len);
    for (size_t i = 0; i < s_len; i++) {
        /* Skip the interiors of the key and signature: opaque bytes. */
        if ((good[i] == 0xAA || good[i] == 0xBB) && i > 0U
            && good[i - 1U] == good[i]) {
            continue;
        }
        for (unsigned v = 0; v < 256U; v++) {
            s_buf[i] = (uint8_t)v;
            (void)decode();
            (void)osdp_x509_decode_ca(s_buf, s_len, &s_got);
        }
        s_buf[i] = good[i];
    }
}

/* ---- CA certificates ---------------------------------------------------- */

static void test_ca_and_device_certs_are_not_interchangeable(void)
{
    TEST_ASSERT_EQUAL(OSDP_ERR_BAD_PAYLOAD,
                      osdp_x509_decode_ca(s_buf, s_len, &s_got));

    s_in.is_ca              = true;
    s_in.issuer             = NULL;
    s_in.authority_key_id   = NULL;
    s_in.subject_key_id     = s_key_id;
    s_in.subject_key_id_len = sizeof(s_key_id);
    TEST_ASSERT_EQUAL(OSDP_OK, encode());
    assert_malformed();
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_decode_ca(s_buf, s_len, &s_got));
    TEST_ASSERT_TRUE(s_got.is_ca);
    TEST_ASSERT_EQUAL_MEMORY(s_key_id, s_got.subject_key_id,
                             sizeof(s_key_id));

    osdp_pair_trust_t trust;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_pair_trust_ca_cert(s_buf, s_len, &trust));
    TEST_ASSERT_EQUAL_PTR(s_got.public_key, trust.ca_pubkey);
    TEST_ASSERT_EQUAL_PTR(s_got.subject, trust.ca_name);
    TEST_ASSERT_EQUAL_PTR(s_got.subject_key_id, trust.ca_key_id);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_round_trip);
    RUN_TEST(test_reencoding_a_decoded_cert_is_identical);
    RUN_TEST(test_tbs_slice_matches_encode_tbs);
    RUN_TEST(test_self_signed_names_itself);
    RUN_TEST(test_blank_identity_fields_are_left_out);
    RUN_TEST(test_validity_round_trips_across_encodings);
    RUN_TEST(test_serial_number_sign_and_padding);
    RUN_TEST(test_largest_names_fit_the_advertised_buffer);
    RUN_TEST(test_name_limit_counts_characters);
    RUN_TEST(test_decode_refuses_a_65_character_name);
    RUN_TEST(test_encode_needs_exactly_the_reported_size);
    RUN_TEST(test_encode_refuses_what_x509_cannot_carry);
    RUN_TEST(test_decode_refuses_out_of_profile_edits);
    RUN_TEST(test_decode_ignores_unknown_noncritical_extension);
    RUN_TEST(test_decode_ignores_other_subject_attributes);
    RUN_TEST(test_decode_refuses_non_minimal_length);
    RUN_TEST(test_decode_refuses_indefinite_length);
    RUN_TEST(test_tbs_size_limit_is_exact);
    RUN_TEST(test_decode_refuses_trailing_bytes);
    RUN_TEST(test_decode_refuses_every_truncation);
    RUN_TEST(test_decode_survives_any_corrupt_byte);
    RUN_TEST(test_ca_and_device_certs_are_not_interchangeable);
    return UNITY_END();
}
