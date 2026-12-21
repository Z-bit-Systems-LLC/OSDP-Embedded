// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "osdp/osdp_pair.h"

#include <stdint.h>
#include <string.h>

/* X.509 v3 (RFC 5280) with ML-DSA-44 keys and signatures (RFC 9881), limited
 * to the pairing profile. The reader accepts DER only: definite, minimal
 * lengths and nothing left over. */

#define TAG_BOOLEAN      0x01U
#define TAG_INTEGER      0x02U
#define TAG_BIT_STRING   0x03U
#define TAG_OCTET_STRING 0x04U
#define TAG_OID          0x06U
#define TAG_UTF8         0x0CU
#define TAG_PRINTABLE    0x13U
#define TAG_UTC_TIME     0x17U
#define TAG_GEN_TIME     0x18U
#define TAG_SEQUENCE     0x30U
#define TAG_SET          0x31U
#define TAG_KEY_ID       0x80U   /* [0] IMPLICIT in AuthorityKeyIdentifier */
#define TAG_VERSION      0xA0U   /* [0] EXPLICIT */
#define TAG_EXTENSIONS   0xA3U   /* [3] EXPLICIT */

#define SERIAL_MAX       20U     /* content octets, RFC 5280 4.1.2.2 */
#define KU_DIGITAL_SIG   0x80U
#define KU_CERT_SIGN     0x04U

/* 9999-12-31T23:59:59Z, the last instant X.509 can express. */
#define TIME_MAX         253402300799LL

/* AlgorithmIdentifier { id-ml-dsa-44 }; RFC 9881 requires no parameters. */
static const uint8_t k_alg_mldsa44[] = {
    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x11,
};
static const uint8_t k_version3[] = { 0x02, 0x01, 0x02 };

static const uint8_t k_oid_cn[]            = { 0x55, 0x04, 0x03 };
static const uint8_t k_oid_serial_number[] = { 0x55, 0x04, 0x05 };
static const uint8_t k_oid_org[]           = { 0x55, 0x04, 0x0A };
static const uint8_t k_oid_ski[]           = { 0x55, 0x1D, 0x0E };
static const uint8_t k_oid_key_usage[]     = { 0x55, 0x1D, 0x0F };
static const uint8_t k_oid_basic[]         = { 0x55, 0x1D, 0x13 };
static const uint8_t k_oid_aki[]           = { 0x55, 0x1D, 0x23 };

/* ---- Character sets and time -------------------------------------------- */

static bool is_printable(const uint8_t *s, size_t n)
{
    static const char extra[] = " '()+,-./:=?";
    for (size_t i = 0; i < n; i++) {
        const uint8_t c = s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9')) {
            continue;
        }
        if (memchr(extra, c, sizeof(extra) - 1U) == NULL) {
            return false;
        }
    }
    return true;
}

/* RFC 3629: no overlong forms, no surrogates, nothing past U+10FFFF. */
static bool is_utf8(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        const uint8_t c = s[i++];
        size_t   more;
        uint32_t cp, min;
        if (c < 0x80U) {
            continue;
        } else if ((c & 0xE0U) == 0xC0U) {
            more = 1; cp = c & 0x1FU; min = 0x80U;
        } else if ((c & 0xF0U) == 0xE0U) {
            more = 2; cp = c & 0x0FU; min = 0x800U;
        } else if ((c & 0xF8U) == 0xF0U) {
            more = 3; cp = c & 0x07U; min = 0x10000U;
        } else {
            return false;
        }
        if (n - i < more) {
            return false;
        }
        while (more-- > 0U) {
            const uint8_t t = s[i++];
            if ((t & 0xC0U) != 0x80U) {
                return false;
            }
            cp = (cp << 6) | (t & 0x3FU);
        }
        if (cp < min || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
            return false;
        }
    }
    return true;
}

/* Whether valid UTF-8 text is within the identity field limit. */
static bool is_short_enough(const uint8_t *s, size_t n)
{
    if (n > OSDP_PAIR_NAME_MAX) {
        return false;
    }
    size_t chars = 0;
    for (size_t i = 0; i < n; i++) {
        if ((s[i] & 0xC0U) != 0x80U) {   /* not a continuation byte */
            chars++;
        }
    }
    return chars <= OSDP_PAIR_STR_MAX;
}

/* Days since 1970-01-01 in the proleptic Gregorian calendar. Years are
 * counted from March so the leap day falls at the end. */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    if (m <= 2U) {
        y--;
    }
    const int64_t era = y / 400;                   /* y is never negative */
    const int64_t yoe = y - era * 400;
    const int64_t doy = (int64_t)(153U * (m > 2U ? m - 3U : m + 9U) + 2U) / 5
                        + (int64_t)d - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

static void civil_from_days(int64_t days, unsigned *y, unsigned *m, unsigned *d)
{
    const int64_t z   = days + 719468;             /* callers pass days >= 0 */
    const int64_t era = z / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp  = (5 * doy + 2) / 153;
    *d = (unsigned)(doy - (153 * mp + 2) / 5 + 1);
    *m = (unsigned)(mp < 10 ? mp + 3 : mp - 9);
    *y = (unsigned)(yoe + era * 400 + (*m <= 2U ? 1 : 0));
}

/* ---- DER writer ---------------------------------------------------------
 *
 * Fills the buffer from the end backwards, so every length is known by the
 * time its header is written. */

typedef struct der_writer {
    uint8_t *buf;
    size_t   pos;       /* first byte written so far */
    bool     overflow;
} der_writer_t;

static void put(der_writer_t *w, const void *src, size_t n)
{
    if (w->overflow || n > w->pos) {
        w->overflow = true;
        return;
    }
    if (n > 0U) {
        w->pos -= n;
        (void)memcpy(&w->buf[w->pos], src, n);
    }
}

static void put_byte(der_writer_t *w, uint8_t b)
{
    put(w, &b, 1U);
}

/* Prefix everything written since `end` with a tag and length. */
static void put_header(der_writer_t *w, uint8_t tag, size_t end)
{
    const size_t len = end - w->pos;
    if (len > 0xFFFFU) {
        w->overflow = true;
        return;
    }
    if (len < 0x80U) {
        put_byte(w, (uint8_t)len);
    } else {
        put_byte(w, (uint8_t)(len & 0xFFU));
        if (len > 0xFFU) {
            put_byte(w, (uint8_t)(len >> 8));
            put_byte(w, 0x82U);
        } else {
            put_byte(w, 0x81U);
        }
    }
    put_byte(w, tag);
}

static void put_attribute(der_writer_t *w, const uint8_t oid[3],
                          uint8_t string_tag, const char *value, size_t n)
{
    if (n == 0U) {
        return;         /* X.509 has no empty attribute values */
    }
    const size_t end = w->pos;
    put(w, value, n);
    put_header(w, string_tag, end);
    const size_t oid_end = w->pos;
    put(w, oid, 3U);
    put_header(w, TAG_OID, oid_end);
    put_header(w, TAG_SEQUENCE, end);
    put_header(w, TAG_SET, end);
}

static void put_subject(der_writer_t *w, const osdp_x509_cert_t *cert)
{
    const size_t end = w->pos;
    put_attribute(w, k_oid_serial_number, TAG_PRINTABLE,
                  cert->subject_serial, cert->subject_serial_len);
    put_attribute(w, k_oid_cn, TAG_UTF8, cert->model, cert->model_len);
    put_attribute(w, k_oid_org, TAG_UTF8,
                  cert->manufacturer, cert->manufacturer_len);
    put_header(w, TAG_SEQUENCE, end);
}

/* RFC 5280: UTCTime through 2049, GeneralizedTime from 2050. */
static void put_time(der_writer_t *w, int64_t t)
{
    const int64_t  days = t / 86400;
    const unsigned secs = (unsigned)(t % 86400);
    unsigned y, m, d;
    civil_from_days(days, &y, &m, &d);

    const unsigned field[7] = {
        y / 100U, y % 100U, m, d, secs / 3600U, (secs / 60U) % 60U, secs % 60U,
    };
    char text[15];
    for (size_t i = 0; i < 7U; i++) {
        text[2U * i]      = (char)('0' + field[i] / 10U);
        text[2U * i + 1U] = (char)('0' + field[i] % 10U);
    }
    text[14] = 'Z';

    const size_t end = w->pos;
    if (y <= 2049U) {
        put(w, &text[2], sizeof(text) - 2U);
        put_header(w, TAG_UTC_TIME, end);
    } else {
        put(w, text, sizeof(text));
        put_header(w, TAG_GEN_TIME, end);
    }
}

static void put_extensions(der_writer_t *w, const osdp_x509_cert_t *cert)
{
    /* The key identifiers have a fixed size, so each extension is a constant
     * header followed by at most 20 bytes. */
    static const uint8_t aki_head[] = {
        0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16,
        0x80, 0x14,
    };
    static const uint8_t ski_head[] = {
        0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14,
    };
    /* critical, digitalSignature */
    static const uint8_t usage_device[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04,
        0x04, 0x03, 0x02, 0x07, 0x80,
    };
    /* critical, keyCertSign */
    static const uint8_t usage_ca[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04,
        0x04, 0x03, 0x02, 0x02, 0x04,
    };
    /* critical, CA with pathLenConstraint 0: pairing has no intermediates */
    static const uint8_t basic_ca[] = {
        0x30, 0x12, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04,
        0x08, 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00,
    };

    const size_t end = w->pos;
    if (cert->is_ca) {
        put(w, basic_ca, sizeof(basic_ca));
        put(w, usage_ca, sizeof(usage_ca));
    } else {
        put(w, usage_device, sizeof(usage_device));
    }
    if (cert->subject_key_id != NULL) {
        put(w, cert->subject_key_id, OSDP_X509_KEY_ID_LEN);
        put(w, ski_head, sizeof(ski_head));
    }
    if (cert->authority_key_id != NULL) {
        put(w, cert->authority_key_id, OSDP_X509_KEY_ID_LEN);
        put(w, aki_head, sizeof(aki_head));
    }
    put_header(w, TAG_SEQUENCE, end);
    put_header(w, TAG_EXTENSIONS, end);
}

static bool text_fits(const char *s, size_t n)
{
    return n == 0U
        || (s != NULL && is_short_enough((const uint8_t *)s, n));
}

static bool key_id_fits(const uint8_t *id, size_t n)
{
    return id == NULL || n == OSDP_X509_KEY_ID_LEN;
}

static bool can_encode(const osdp_x509_cert_t *c)
{
    if (!text_fits(c->manufacturer, c->manufacturer_len)
        || !text_fits(c->model, c->model_len)
        || !text_fits(c->subject_serial, c->subject_serial_len)
        || c->manufacturer_len + c->model_len + c->subject_serial_len == 0U) {
        return false;
    }
    if (!is_utf8((const uint8_t *)c->manufacturer, c->manufacturer_len)
        || !is_utf8((const uint8_t *)c->model, c->model_len)
        || !is_printable((const uint8_t *)c->subject_serial,
                         c->subject_serial_len)) {
        return false;
    }
    if (c->public_key == NULL || c->public_key_len != OSDP_MLDSA44_PK_LEN) {
        return false;
    }
    if (c->not_before < 0 || c->not_after < c->not_before
        || c->not_after > TIME_MAX) {
        return false;
    }
    return key_id_fits(c->authority_key_id, c->authority_key_id_len)
        && key_id_fits(c->subject_key_id, c->subject_key_id_len);
}

/* Encode the TBS so that it starts at buf[at]. */
static osdp_status_t encode_tbs_at(const osdp_x509_cert_t *cert, uint8_t *buf,
                                   size_t cap, size_t at, size_t *tbs_len)
{
    if (!can_encode(cert)) {
        return OSDP_ERR_INVALID_ARG;
    }
    const uint8_t *serial   = cert->serial;
    size_t         serial_n = serial != NULL ? cert->serial_len : 0U;
    while (serial_n > 0U && serial[0] == 0U) {
        serial++;
        serial_n--;
    }
    if (serial_n == 0U
        || serial_n + (serial[0] >= 0x80U ? 1U : 0U) > SERIAL_MAX) {
        return OSDP_ERR_INVALID_ARG;
    }

    der_writer_t w = { buf, cap, false };

    put_extensions(&w, cert);

    size_t end = w.pos;
    put(&w, cert->public_key, cert->public_key_len);
    put_byte(&w, 0x00U);                           /* no unused bits */
    put_header(&w, TAG_BIT_STRING, end);
    put(&w, k_alg_mldsa44, sizeof(k_alg_mldsa44));
    put_header(&w, TAG_SEQUENCE, end);

    put_subject(&w, cert);

    end = w.pos;
    put_time(&w, cert->not_after);
    put_time(&w, cert->not_before);
    put_header(&w, TAG_SEQUENCE, end);

    if (cert->issuer != NULL) {
        put(&w, cert->issuer, cert->issuer_len);
    } else {
        put_subject(&w, cert);
    }
    put(&w, k_alg_mldsa44, sizeof(k_alg_mldsa44));

    end = w.pos;
    put(&w, serial, serial_n);
    if (serial[0] >= 0x80U) {
        put_byte(&w, 0x00U);                       /* keep it positive */
    }
    put_header(&w, TAG_INTEGER, end);

    end = w.pos;
    put(&w, k_version3, sizeof(k_version3));
    put_header(&w, TAG_VERSION, end);

    put_header(&w, TAG_SEQUENCE, cap);

    if (w.overflow) {
        return OSDP_ERR_BUFFER_TOO_SMALL;
    }
    const size_t n = cap - w.pos;
    if (n > OSDP_X509_TBS_MAX) {
        return OSDP_ERR_INVALID_ARG;               /* names too long together */
    }
    if (at > w.pos) {
        return OSDP_ERR_BUFFER_TOO_SMALL;
    }
    (void)memmove(&buf[at], &buf[w.pos], n);
    *tbs_len = n;
    return OSDP_OK;
}

osdp_status_t osdp_x509_encode_tbs(const osdp_x509_cert_t *cert,
                                   uint8_t *buf, size_t buf_cap,
                                   size_t *written)
{
    if (cert == NULL || buf == NULL || written == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    return encode_tbs_at(cert, buf, buf_cap, 0U, written);
}

/* The outer SEQUENCE always holds a 2420-byte signature and stays far below
 * 64 KB, so its header is always 4 bytes and the TBS starts at offset 4. */
#define CERT_HEAD_LEN 4U

/* Encode everything except the signature bytes; report where they go. */
static osdp_status_t encode_unsigned(const osdp_x509_cert_t *cert,
                                     uint8_t *buf, size_t cap,
                                     size_t *tbs_len, size_t *sig_at)
{
    static const uint8_t sig_head[] = { 0x03, 0x82, 0x09, 0x75, 0x00 };

    size_t n = 0;
    const osdp_status_t st = encode_tbs_at(cert, buf, cap, CERT_HEAD_LEN, &n);
    if (st != OSDP_OK) {
        return st;
    }
    const size_t content = n + sizeof(k_alg_mldsa44) + sizeof(sig_head)
                         + OSDP_MLDSA44_SIG_LEN;
    if (cap < CERT_HEAD_LEN + content) {
        return OSDP_ERR_BUFFER_TOO_SMALL;
    }
    buf[0] = TAG_SEQUENCE;
    buf[1] = 0x82U;
    buf[2] = (uint8_t)(content >> 8);
    buf[3] = (uint8_t)(content & 0xFFU);
    size_t at = CERT_HEAD_LEN + n;
    (void)memcpy(&buf[at], k_alg_mldsa44, sizeof(k_alg_mldsa44));
    at += sizeof(k_alg_mldsa44);
    (void)memcpy(&buf[at], sig_head, sizeof(sig_head));
    at += sizeof(sig_head);

    *tbs_len = n;
    *sig_at  = at;
    return OSDP_OK;
}

osdp_status_t osdp_x509_encode(const osdp_x509_cert_t *cert,
                               uint8_t *buf, size_t buf_cap,
                               size_t *written)
{
    if (cert == NULL || buf == NULL || written == NULL
        || cert->signature == NULL
        || cert->signature_len != OSDP_MLDSA44_SIG_LEN) {
        return OSDP_ERR_INVALID_ARG;
    }
    size_t tbs_len = 0, sig_at = 0;
    const osdp_status_t st = encode_unsigned(cert, buf, buf_cap,
                                             &tbs_len, &sig_at);
    if (st != OSDP_OK) {
        return st;
    }
    (void)memcpy(&buf[sig_at], cert->signature, OSDP_MLDSA44_SIG_LEN);
    *written = sig_at + OSDP_MLDSA44_SIG_LEN;
    return OSDP_OK;
}

osdp_status_t osdp_x509_issue(const osdp_pair_crypto_t *issuer,
                              const osdp_x509_cert_t *cert,
                              uint8_t *buf, size_t buf_cap,
                              size_t *written)
{
    if (issuer == NULL || issuer->ml_dsa44_sign == NULL
        || cert == NULL || buf == NULL || written == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    size_t tbs_len = 0, sig_at = 0;
    osdp_status_t st = encode_unsigned(cert, buf, buf_cap, &tbs_len, &sig_at);
    if (st != OSDP_OK) {
        return st;
    }
    st = issuer->ml_dsa44_sign(issuer->user, &buf[CERT_HEAD_LEN], tbs_len,
                               &buf[sig_at]);
    if (st != OSDP_OK) {
        return st;
    }
    *written = sig_at + OSDP_MLDSA44_SIG_LEN;
    return OSDP_OK;
}

/* ---- DER reader --------------------------------------------------------- */

typedef struct der_span {
    const uint8_t *p;
    size_t         n;
} der_span_t;

/* Take one TLV off the front of `r`. `whole`, if wanted, receives the header
 * and content together. */
static bool take(der_span_t *r, uint8_t *tag, der_span_t *content,
                 der_span_t *whole)
{
    if (r->n < 2U || (r->p[0] & 0x1FU) == 0x1FU) {
        return false;                    /* the profile has no long tags */
    }
    size_t head = 2U;
    size_t len  = r->p[1];
    if (len >= 0x80U) {
        const size_t count = len & 0x7FU;
        /* 0x80 is BER's indefinite length; no certificate needs 3 octets. */
        if (count == 0U || count > 2U || r->n < 2U + count) {
            return false;
        }
        len = r->p[2];
        if (count == 2U) {
            len = (len << 8) | r->p[3];
        }
        if (len < (count == 2U ? 0x100U : 0x80U)) {
            return false;                /* not the minimal form */
        }
        head += count;
    }
    if (len > r->n - head) {
        return false;
    }
    *tag       = r->p[0];
    content->p = &r->p[head];
    content->n = len;
    if (whole != NULL) {
        whole->p = r->p;
        whole->n = head + len;
    }
    r->p += head + len;
    r->n -= head + len;
    return true;
}

static bool take_tag(der_span_t *r, uint8_t tag, der_span_t *content)
{
    uint8_t got;
    return take(r, &got, content, NULL) && got == tag;
}

static bool span_is(const der_span_t *s, const uint8_t *bytes, size_t n)
{
    return s->n == n && memcmp(s->p, bytes, n) == 0;
}

static bool take_oid(der_span_t *r, der_span_t *oid)
{
    if (!take_tag(r, TAG_OID, oid) || oid->n == 0U
        || (oid->p[oid->n - 1U] & 0x80U) != 0U) {
        return false;
    }
    bool first = true;                   /* first octet of a subidentifier */
    for (size_t i = 0; i < oid->n; i++) {
        if (first && oid->p[i] == 0x80U) {
            return false;                /* padded, so not minimal */
        }
        first = (oid->p[i] & 0x80U) == 0U;
    }
    return true;
}

static bool take_algorithm(der_span_t *r)
{
    if (r->n < sizeof(k_alg_mldsa44)
        || memcmp(r->p, k_alg_mldsa44, sizeof(k_alg_mldsa44)) != 0) {
        return false;
    }
    r->p += sizeof(k_alg_mldsa44);
    r->n -= sizeof(k_alg_mldsa44);
    return true;
}

/* A BIT STRING holding exactly `n` whole bytes. */
static bool take_bytes(der_span_t *r, size_t n, const uint8_t **out)
{
    der_span_t bits;
    if (!take_tag(r, TAG_BIT_STRING, &bits) || bits.n != n + 1U
        || bits.p[0] != 0U) {
        return false;
    }
    *out = &bits.p[1];
    return true;
}

static bool take_serial(der_span_t *r, osdp_x509_cert_t *out)
{
    der_span_t v;
    if (!take_tag(r, TAG_INTEGER, &v) || v.n == 0U || v.n > SERIAL_MAX
        || v.p[0] >= 0x80U) {
        return false;
    }
    if (v.p[0] == 0U) {
        /* Either the value zero or a sign octet, and a sign octet is only
         * minimal ahead of a set high bit. */
        if (v.n == 1U || v.p[1] < 0x80U) {
            return false;
        }
        v.p++;
        v.n--;
    }
    out->serial     = v.p;
    out->serial_len = v.n;
    return true;
}

static bool take_time(der_span_t *r, int64_t *out)
{
    uint8_t    tag;
    der_span_t v;
    if (!take(r, &tag, &v, NULL)) {
        return false;
    }
    const bool   utc    = tag == TAG_UTC_TIME;
    const size_t digits = utc ? 12U : 14U;
    if ((!utc && tag != TAG_GEN_TIME) || v.n != digits + 1U
        || v.p[digits] != (uint8_t)'Z') {
        return false;
    }
    unsigned field[7] = { 0 };           /* century, year, month, ... */
    for (size_t i = 0; i < digits; i++) {
        if (v.p[i] < (uint8_t)'0' || v.p[i] > (uint8_t)'9') {
            return false;
        }
        unsigned *f = &field[(i + (utc ? 2U : 0U)) / 2U];
        *f = *f * 10U + (unsigned)(v.p[i] - (uint8_t)'0');
    }
    if (utc) {
        field[0] = field[1] >= 50U ? 19U : 20U;
    }
    const unsigned y = field[0] * 100U + field[1];
    const unsigned m = field[2], d = field[3];
    if ((!utc && y <= 2049U) || m < 1U || m > 12U || d < 1U
        || field[4] > 23U || field[5] > 59U || field[6] > 59U) {
        return false;
    }
    static const uint8_t month_days[12] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
    };
    const bool leap = (y % 4U == 0U && y % 100U != 0U) || y % 400U == 0U;
    if (d > month_days[m - 1U] + (m == 2U && leap ? 1U : 0U)) {
        return false;
    }
    *out = days_from_civil((int64_t)y, m, d) * 86400
         + (int64_t)(field[4] * 3600U + field[5] * 60U + field[6]);
    return true;
}

/* DER orders the members of a SET OF by their encoding. */
static bool in_set_order(const der_span_t *a, const der_span_t *b)
{
    const int c = memcmp(a->p, b->p, a->n < b->n ? a->n : b->n);
    return c < 0 || (c == 0 && a->n <= b->n);
}

/* Record an identity attribute; false if it repeats or does not fit. */
static bool set_text(const char **dst, size_t *dst_len, const der_span_t *v)
{
    if (*dst != NULL || !is_short_enough(v->p, v->n)) {
        return false;
    }
    *dst     = (const char *)v->p;
    *dst_len = v->n;
    return true;
}

/* Parse a Name. With `id` set, pick the device identity out of it; other
 * attributes are ignored. */
static bool take_name(der_span_t *r, der_span_t *encoded, osdp_x509_cert_t *id)
{
    uint8_t    tag;
    der_span_t rdns;
    if (!take(r, &tag, &rdns, encoded) || tag != TAG_SEQUENCE) {
        return false;
    }
    while (rdns.n > 0U) {
        der_span_t set, prev = { NULL, 0U };
        if (!take_tag(&rdns, TAG_SET, &set) || set.n == 0U) {
            return false;
        }
        while (set.n > 0U) {
            der_span_t attr, whole, oid, value;
            if (!take(&set, &tag, &attr, &whole) || tag != TAG_SEQUENCE
                || (prev.p != NULL && !in_set_order(&prev, &whole))) {
                return false;
            }
            prev = whole;
            if (!take_oid(&attr, &oid) || !take(&attr, &tag, &value, NULL)
                || attr.n != 0U) {
                return false;
            }
            const bool org = span_is(&oid, k_oid_org, sizeof(k_oid_org));
            const bool cn  = span_is(&oid, k_oid_cn, sizeof(k_oid_cn));
            const bool sn  = span_is(&oid, k_oid_serial_number,
                                     sizeof(k_oid_serial_number));
            if (!org && !cn && !sn) {
                continue;
            }
            if (tag == TAG_PRINTABLE) {
                if (!is_printable(value.p, value.n)) {
                    return false;
                }
            } else if (sn || tag != TAG_UTF8 || !is_utf8(value.p, value.n)) {
                return false;
            }
            if (id == NULL) {
                continue;
            }
            const bool stored =
                org ? set_text(&id->manufacturer, &id->manufacturer_len, &value)
              : cn  ? set_text(&id->model, &id->model_len, &value)
                    : set_text(&id->subject_serial, &id->subject_serial_len,
                               &value);
            if (!stored) {
                return false;
            }
        }
    }
    return true;
}

static bool read_extension(const der_span_t *oid, der_span_t value,
                           bool critical, osdp_x509_cert_t *out)
{
    der_span_t v;
    uint8_t    tag;

    if (span_is(oid, k_oid_aki, sizeof(k_oid_aki))) {
        if (!take_tag(&value, TAG_SEQUENCE, &v)) {
            return false;
        }
        /* keyIdentifier is optional and comes first; an issuer and serial
         * may follow it, which pairing does not use. */
        if (v.n > 0U && (v.p[0] & 0xDFU) == TAG_KEY_ID) {
            der_span_t id;
            if (!take_tag(&v, TAG_KEY_ID, &id)) {
                return false;
            }
            out->authority_key_id     = id.p;
            out->authority_key_id_len = id.n;
        }
    } else if (span_is(oid, k_oid_ski, sizeof(k_oid_ski))) {
        if (!take_tag(&value, TAG_OCTET_STRING, &v)) {
            return false;
        }
        out->subject_key_id     = v.p;
        out->subject_key_id_len = v.n;
    } else if (span_is(oid, k_oid_key_usage, sizeof(k_oid_key_usage))) {
        if (!take_tag(&value, TAG_BIT_STRING, &v) || v.n == 0U
            || v.p[0] > 7U || (v.n == 1U && v.p[0] != 0U)
            || (v.p[v.n - 1U] & ((1U << v.p[0]) - 1U)) != 0U) {
            return false;
        }
        out->has_key_usage = true;
        out->key_usage     = v.n > 1U ? v.p[1] : 0U;
    } else if (span_is(oid, k_oid_basic, sizeof(k_oid_basic))) {
        if (!take_tag(&value, TAG_SEQUENCE, &v)) {
            return false;
        }
        if (v.n > 0U && v.p[0] == TAG_BOOLEAN) {
            der_span_t ca;
            if (!take(&v, &tag, &ca, NULL) || ca.n != 1U
                || (ca.p[0] != 0x00U && ca.p[0] != 0xFFU)) {
                return false;
            }
            out->is_ca = ca.p[0] == 0xFFU;
        }
    } else {
        return !critical;
    }
    return value.n == 0U;
}

static bool read_extensions(der_span_t list, osdp_x509_cert_t *out)
{
    const der_span_t all = list;
    if (list.n == 0U) {
        return false;
    }
    while (list.n > 0U) {
        const uint8_t *const here = list.p;
        der_span_t ext, oid, value;
        if (!take_tag(&list, TAG_SEQUENCE, &ext) || !take_oid(&ext, &oid)) {
            return false;
        }

        /* Reject repeats by re-walking the ones already accepted; that needs
         * no storage, and real certificates carry a handful. */
        der_span_t seen = { all.p, (size_t)(here - all.p) };
        while (seen.n > 0U) {
            der_span_t e, o;
            if (!take_tag(&seen, TAG_SEQUENCE, &e) || !take_oid(&e, &o)
                || span_is(&o, oid.p, oid.n)) {
                return false;
            }
        }

        bool critical = false;
        if (ext.n > 0U && ext.p[0] == TAG_BOOLEAN) {
            der_span_t b;
            /* FALSE is the default, which DER never encodes. */
            if (!take_tag(&ext, TAG_BOOLEAN, &b) || b.n != 1U
                || b.p[0] != 0xFFU) {
                return false;
            }
            critical = true;
        }
        if (!take_tag(&ext, TAG_OCTET_STRING, &value) || ext.n != 0U
            || !read_extension(&oid, value, critical, out)) {
            return false;
        }
    }
    return true;
}

static bool read_tbs(der_span_t tbs, bool device, osdp_x509_cert_t *out)
{
    der_span_t v, name;

    if (!take_tag(&tbs, TAG_VERSION, &v)
        || !span_is(&v, k_version3, sizeof(k_version3))
        || !take_serial(&tbs, out) || !take_algorithm(&tbs)) {
        return false;
    }

    if (!take_name(&tbs, &name, NULL)) {
        return false;
    }
    out->issuer     = name.p;
    out->issuer_len = name.n;

    if (!take_tag(&tbs, TAG_SEQUENCE, &v) || !take_time(&v, &out->not_before)
        || !take_time(&v, &out->not_after) || v.n != 0U) {
        return false;
    }

    if (!take_name(&tbs, &name, device ? out : NULL)) {
        return false;
    }
    out->subject     = name.p;
    out->subject_len = name.n;

    if (!take_tag(&tbs, TAG_SEQUENCE, &v) || !take_algorithm(&v)
        || !take_bytes(&v, OSDP_MLDSA44_PK_LEN, &out->public_key)
        || v.n != 0U) {
        return false;
    }
    out->public_key_len = OSDP_MLDSA44_PK_LEN;

    /* Anything here but extensions (the obsolete unique identifiers, say) is
     * outside the profile. */
    if (tbs.n > 0U) {
        der_span_t list;
        if (!take_tag(&tbs, TAG_EXTENSIONS, &v)
            || !take_tag(&v, TAG_SEQUENCE, &list) || v.n != 0U
            || !read_extensions(list, out)) {
            return false;
        }
    }
    return tbs.n == 0U;
}

static bool read_cert(const uint8_t *buf, size_t len, bool device,
                      osdp_x509_cert_t *out)
{
    der_span_t in = { buf, len };
    der_span_t cert, tbs, whole;
    uint8_t    tag;

    if (!take_tag(&in, TAG_SEQUENCE, &cert) || in.n != 0U
        || !take(&cert, &tag, &tbs, &whole) || tag != TAG_SEQUENCE
        || whole.n > OSDP_X509_TBS_MAX || !read_tbs(tbs, device, out)
        || !take_algorithm(&cert)
        || !take_bytes(&cert, OSDP_MLDSA44_SIG_LEN, &out->signature)
        || cert.n != 0U) {
        return false;
    }
    out->signature_len = OSDP_MLDSA44_SIG_LEN;
    out->tbs           = whole.p;
    out->tbs_len       = whole.n;
    return true;
}

osdp_status_t osdp_x509_decode(const uint8_t *buf, size_t len,
                               osdp_x509_cert_t *out)
{
    if (out == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    (void)memset(out, 0, sizeof(*out));
    if (buf == NULL || !read_cert(buf, len, true, out)) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    /* A CA certificate must not pass for a device, a key barred from signing
     * cannot sign the transcript, and an anonymous subject names no one. */
    if (out->is_ca
        || (out->has_key_usage && (out->key_usage & KU_DIGITAL_SIG) == 0U)
        || (out->manufacturer == NULL && out->model == NULL
            && out->subject_serial == NULL)) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    return OSDP_OK;
}

osdp_status_t osdp_x509_decode_ca(const uint8_t *buf, size_t len,
                                  osdp_x509_cert_t *out)
{
    if (out == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    (void)memset(out, 0, sizeof(*out));
    if (buf == NULL || !read_cert(buf, len, false, out)) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    if (!out->is_ca
        || (out->has_key_usage && (out->key_usage & KU_CERT_SIGN) == 0U)) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    return OSDP_OK;
}

/* ---- Hashes and verification (HAL-backed) ------------------------------- */

osdp_status_t osdp_x509_key_id(const osdp_pair_crypto_t *crypto,
                               const uint8_t pubkey[OSDP_MLDSA44_PK_LEN],
                               uint8_t out[OSDP_X509_KEY_ID_LEN])
{
    if (crypto == NULL || crypto->sha256 == NULL
        || pubkey == NULL || out == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    uint8_t hash[OSDP_PAIR_HASH_LEN];
    const osdp_status_t st = crypto->sha256(crypto->user, pubkey,
                                            OSDP_MLDSA44_PK_LEN, hash);
    if (st == OSDP_OK) {
        (void)memcpy(out, hash, OSDP_X509_KEY_ID_LEN);
    }
    return st;
}

osdp_status_t osdp_x509_thumbprint(const osdp_pair_crypto_t *crypto,
                                   const uint8_t *cert_bytes, size_t cert_len,
                                   uint8_t out[OSDP_PAIR_HASH_LEN])
{
    if (crypto == NULL || crypto->sha256 == NULL
        || cert_bytes == NULL || out == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    return crypto->sha256(crypto->user, cert_bytes, cert_len, out);
}

osdp_status_t osdp_x509_verify(const osdp_pair_crypto_t *crypto,
                               const osdp_x509_cert_t *cert,
                               const uint8_t issuer_pubkey[OSDP_MLDSA44_PK_LEN])
{
    if (crypto == NULL || crypto->ml_dsa44_verify == NULL
        || cert == NULL || issuer_pubkey == NULL
        || cert->tbs == NULL || cert->signature == NULL
        || cert->signature_len != OSDP_MLDSA44_SIG_LEN) {
        return OSDP_ERR_INVALID_ARG;
    }
    return crypto->ml_dsa44_verify(crypto->user, issuer_pubkey,
                                   cert->tbs, cert->tbs_len, cert->signature);
}
