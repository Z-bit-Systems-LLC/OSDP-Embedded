// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Issues the CA-signed device certificates the pairing tests present. */

#ifndef PAIR_TEST_CERT_H
#define PAIR_TEST_CERT_H

#include "osdp/osdp_pair.h"
#include "unity.h"

#include <string.h>

/* DER Name: CN=OSDP-DEMO-CA. */
static const uint8_t k_demo_ca_name[] = {
    0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
    0x0C, 'O', 'S', 'D', 'P', '-', 'D', 'E', 'M', 'O', '-', 'C', 'A',
};

/* `ca` holds the signing key whose public half is `ca_pubkey`. */
static size_t pair_test_make_cert(const osdp_pair_crypto_t *ca,
                                  const uint8_t ca_pubkey[OSDP_MLDSA44_PK_LEN],
                                  const uint8_t subject_pubkey[OSDP_MLDSA44_PK_LEN],
                                  const char *mfr, const char *model,
                                  const char *serial,
                                  uint8_t *out, size_t out_cap)
{
    static const uint8_t serial_no[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t key_id[OSDP_X509_KEY_ID_LEN];
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_key_id(ca, ca_pubkey, key_id));

    const osdp_x509_cert_t cert = {
        .serial               = serial_no,
        .serial_len           = sizeof(serial_no),
        .issuer               = k_demo_ca_name,
        .issuer_len           = sizeof(k_demo_ca_name),
        .not_before           = 1700000000,
        .not_after            = 2000000000,
        .manufacturer         = mfr,
        .manufacturer_len     = strlen(mfr),
        .model                = model,
        .model_len            = strlen(model),
        .subject_serial       = serial,
        .subject_serial_len   = strlen(serial),
        .public_key           = subject_pubkey,
        .public_key_len       = OSDP_MLDSA44_PK_LEN,
        .authority_key_id     = key_id,
        .authority_key_id_len = sizeof(key_id),
    };
    size_t n = 0;
    TEST_ASSERT_EQUAL(OSDP_OK, osdp_x509_issue(ca, &cert, out, out_cap, &n));
    return n;
}

#endif /* PAIR_TEST_CERT_H */
