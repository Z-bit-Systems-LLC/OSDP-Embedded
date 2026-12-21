// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#ifndef OSDP_PAIR_H
#define OSDP_PAIR_H

#include "osdp/osdp_pair_crypto.h"
#include "osdp/osdp_multipart.h"
#include "osdp/osdp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* osdp_pair — OSDP 3 asymmetric device pairing.
 *
 * Pairing is a cleartext, pre-secure-channel exchange whose only output is
 * the 32-byte OSDP 3 SCBK; after it completes, the existing SCS_21..28
 * handshake + record layer run unchanged with that key. It mirrors
 * OSDP.Net feature/osdp3 (src/OSDP.Net/Pairing/) byte-for-byte and is a
 * self-contained, opt-in module (CMake target osdp::pair) — nothing in the
 * baseline codecs or the OSDP 3 record layer depends on it.
 *
 * See docs/pairing-design.md for the full protocol, crypto, and plan. This
 * header grows across the implementation phases; this file currently
 * exposes only the Phase 0 transport layer:
 *
 *   - The fragment carrier codec for osdp_PAIR (0xB0) / osdp_PAIRR (0x8A).
 *   - A minimal, in-order multipart reassembler and its outbound
 *     fragmentation counterpart.
 *
 * Everything here is pure: no allocation, no globals, no I/O; all buffers
 * are caller-owned. */

/* ---- Provisional wire constants ----------------------------------------
 *
 * The pairing profile is experimental / NOT SIA-assigned; these values
 * mirror OSDP.Net feature/osdp3 exactly and are centralized here so a
 * future spec reassignment is a one-file change. The OSDP command/reply
 * codes themselves live with the rest of the code set (OSDP_CMD_PAIR in
 * osdp_commands.h, OSDP_REPLY_PAIRR in osdp_replies.h). */

/* Reassembled-message type tags (first byte of the reassembled payload). */
#define OSDP_PAIR_MSG_TYPE_1       0x01U   /* Message 1  (ACU -> PD) */
#define OSDP_PAIR_MSG_TYPE_2       0x02U   /* Message 2  (PD -> ACU) */
#define OSDP_PAIR_MSG_TYPE_3       0x03U   /* Message 3  (ACU -> PD) */
#define OSDP_PAIR_MSG_TYPE_RESULT  0x04U   /* Result     (PD -> ACU) */

/* Default outbound fragment payload size and the session inactivity
 * timeout, both per the reference. The default applies only when the peer's
 * receive capacity is unknown; see OSDP_PAIR_MAX_FRAGMENT_SIZE. */
#define OSDP_PAIR_DEFAULT_FRAGMENT_SIZE  128U
#define OSDP_PAIR_SESSION_TIMEOUT_MS     30000U

/* Ceiling on an outbound pairing fragment's payload, and hence on the one
 * scratch buffer the PAIRR emitter needs. The driver sizes each fragment from
 * what the peer and this PD can actually take (osdp_pd_max_fragment_payload)
 * and clamps to this, so raising it costs stack and lowering it costs poll
 * round-trips: Message 2 is ~7.6 KB, which is ~62 fragments at the 128-byte
 * default and ~16 at 512.
 *
 * 512 matches OSDP_PD_BUF_LEN, so a PD on the default buffers is never
 * clamped below what it could actually transmit. Overridable like the other
 * buffer constants — a PD with larger buffers facing an ACU that declares a
 * large osdp_ACURXSIZE wants this raised to match. */
#ifndef OSDP_PAIR_MAX_FRAGMENT_SIZE
#define OSDP_PAIR_MAX_FRAGMENT_SIZE      512U
#endif

/* Recommended reassembly-buffer size. The largest pairing message
 * (Message 2, PD -> ACU) is ~7.6 KB; this bounds an integrator's single
 * caller-owned arena with headroom and is used as the on-wire sanity
 * ceiling by the reassembler. (Exact per-message sizes are pinned in the
 * message-codec phase.) */
#define OSDP_PAIR_MSG_MAX  8192U

/* ---- Fragment carrier ---------------------------------------------------
 *
 * osdp_PAIR and osdp_PAIRR are multi-part messages, and their 6-byte header
 * turned out to be byte-identical to the spec's Table 4 (5.10) rather than
 * merely similar to it. The transport therefore lives in
 * core/src/shared/multipart.c and is shared with every other multi-part
 * message; pairing was simply the first consumer to need it.
 *
 * The names below are the ones to use. `osdp_mp_*` handles the header, the
 * sequencing rules, reassembly and fragmentation; the caller supplies the
 * OSDP framing and the 0xB0 / 0x8A code byte around the DATA it produces.
 * See osdp/osdp_multipart.h. */

/* ---- X.509 certificate --------------------------------------------------
 *
 * Devices present a standard X.509 v3 certificate (RFC 5280) in DER, with an
 * ML-DSA-44 key and signature encoded per RFC 9881:
 *
 *   serialNumber   positive INTEGER, at most 20 octets
 *   issuer         the CA's subject name; the subject itself if self-signed
 *   validity       UTCTime through 2049, GeneralizedTime from 2050
 *   subject        O = manufacturer, CN = model, serialNumber = serial
 *                  number (802.1AR)
 *   extensions     authorityKeyIdentifier (CA-issued only) and a critical
 *                  keyUsage of digitalSignature
 *   signature      pure ML-DSA-44, empty context, over the DER TBS
 *
 * Only the device's own certificate is exchanged, so it must be issued
 * directly by the trusted CA; intermediate CAs are not supported.
 *
 * The decoders are strict: DER only, no trailing bytes, no other algorithm,
 * no repeated or unknown critical extension. Unknown non-critical extensions
 * and other subject attributes are ignored. They are also zero-copy: pointer
 * fields alias the input buffer, which must outlive the decoded cert. */

/* Longest device identity field, in characters as X.509 counts them, and the
 * bytes that can take in UTF-8. The serial number is ASCII, so for it the two
 * are the same. Anything longer is refused, never truncated. */
#define OSDP_PAIR_STR_MAX      64U
#define OSDP_PAIR_NAME_MAX     (4U * OSDP_PAIR_STR_MAX)

/* Largest accepted TBS: the largest whose certificate still fits a Message 2
 * of OSDP_PAIR_MSG_MAX. The profile's own certificates come to about 1.6 KB,
 * nearly all of it key; the rest is room for names and extensions added by
 * other PKI tooling. A CA-issued certificate can use both names at full
 * length; a self-signed one carries its subject twice, which leaves about 300
 * bytes for the three identity fields together. */
#define OSDP_X509_TBS_MAX      2168U

/* Buffer that holds any certificate the encoder can produce: the TBS, the
 * outer header (4), the algorithm (13), and the signature with its own
 * header (5). */
#define OSDP_X509_CERT_MAX     (OSDP_X509_TBS_MAX + 22U + OSDP_MLDSA44_SIG_LEN)

/* Key identifier length: SHA-256 of the public key, leftmost 160 bits
 * (RFC 7093 method 1). */
#define OSDP_X509_KEY_ID_LEN   20U

typedef struct osdp_x509_cert {
    const uint8_t *serial;                /* big-endian, no sign octet      */
    size_t         serial_len;

    /* Encoded DER Name. NULL when encoding means "same as the subject",
     * which is what makes a certificate self-signed. */
    const uint8_t *issuer;
    size_t         issuer_len;

    int64_t        not_before;            /* Unix seconds                   */
    int64_t        not_after;             /* Unix seconds                   */

    /* Subject identity. An absent field has length 0; at least one must be
     * present. manufacturer and model are UTF-8, subject_serial is limited to
     * PrintableString: letters, digits, space and '()+,-./:=?
     * osdp_x509_decode_ca leaves these unset. */
    const char    *manufacturer;
    size_t         manufacturer_len;
    const char    *model;
    size_t         model_len;
    const char    *subject_serial;
    size_t         subject_serial_len;

    const uint8_t *public_key;            /* OSDP_MLDSA44_PK_LEN bytes      */
    size_t         public_key_len;

    /* Extensions, NULL when absent. Encoding takes only identifiers of
     * OSDP_X509_KEY_ID_LEN; decoding accepts any length. */
    const uint8_t *authority_key_id;
    size_t         authority_key_id_len;
    const uint8_t *subject_key_id;
    size_t         subject_key_id_len;

    /* Encode a CA certificate (basicConstraints plus keyCertSign) rather than
     * a device certificate. */
    bool           is_ca;

    const uint8_t *signature;             /* OSDP_MLDSA44_SIG_LEN bytes     */
    size_t         signature_len;

    /* Set by the decoders only; the encoders ignore them. */
    bool           has_key_usage;
    uint8_t        key_usage;             /* first octet of the bit string  */
    const uint8_t *subject;               /* encoded DER Name               */
    size_t         subject_len;
    const uint8_t *tbs;                   /* exact bytes that were signed   */
    size_t         tbs_len;
} osdp_x509_cert_t;

/* Decode a device certificate. Also refuses a CA certificate, a keyUsage
 * without digitalSignature, a subject with no identity field, and an identity
 * field longer than OSDP_PAIR_STR_MAX characters. Checks no signature. */
osdp_status_t osdp_x509_decode(const uint8_t *buf, size_t len,
                               osdp_x509_cert_t *out);

/* Decode a CA certificate: it must have basicConstraints cA, and keyCertSign
 * if it has a keyUsage. Checks no signature. */
osdp_status_t osdp_x509_decode_ca(const uint8_t *buf, size_t len,
                                  osdp_x509_cert_t *out);

/* Encode just the TBS, for signing somewhere other than the crypto HAL. */
osdp_status_t osdp_x509_encode_tbs(const osdp_x509_cert_t *cert,
                                   uint8_t *buf, size_t buf_cap,
                                   size_t *written);

/* Encode the full certificate around an existing `signature`. */
osdp_status_t osdp_x509_encode(const osdp_x509_cert_t *cert,
                               uint8_t *buf, size_t buf_cap,
                               size_t *written);

/* Encode and sign with the issuer's ML-DSA-44 key, held by `issuer`. The
 * cert's own signature field is ignored. */
osdp_status_t osdp_x509_issue(const osdp_pair_crypto_t *issuer,
                              const osdp_x509_cert_t *cert,
                              uint8_t *buf, size_t buf_cap,
                              size_t *written);

/* Derive a public key's identifier, for the two key-identifier extensions. */
osdp_status_t osdp_x509_key_id(const osdp_pair_crypto_t *crypto,
                               const uint8_t pubkey[OSDP_MLDSA44_PK_LEN],
                               uint8_t out[OSDP_X509_KEY_ID_LEN]);

/* SHA-256 of the full DER encoding: the standard certificate fingerprint, as
 * printed by `openssl x509 -fingerprint -sha256`. */
osdp_status_t osdp_x509_thumbprint(const osdp_pair_crypto_t *crypto,
                                   const uint8_t *cert_bytes, size_t cert_len,
                                   uint8_t out[OSDP_PAIR_HASH_LEN]);

/* Verify a decoded certificate's ML-DSA-44 signature under `issuer_pubkey`
 * (a CA key, or the cert's own public_key for a self-signed cert). Returns
 * OSDP_OK iff the signature is valid. */
osdp_status_t osdp_x509_verify(const osdp_pair_crypto_t *crypto,
                               const osdp_x509_cert_t *cert,
                               const uint8_t issuer_pubkey[OSDP_MLDSA44_PK_LEN]);

/* ---- Key schedule -------------------------------------------------------
 *
 * The pairing key schedule turns the ML-KEM shared secret `ss` and the
 * transcript hashes into the three key-confirmation keys and the final OSDP 3
 * SCBK (HKDF-SHA256, RFC 5869):
 *
 *   PRK  = HKDF-Extract(salt = TH2, ikm = ss)
 *   K_m2 = HKDF-Expand(PRK, "osdp-pair confirm2", 32)
 *   K_m3 = HKDF-Expand(PRK, "osdp-pair confirm3", 32)
 *   K_m4 = HKDF-Expand(PRK, "osdp-pair confirm4", 32)
 *   SCBK = HKDF-Expand(HKDF-Extract(salt = TH4, ikm = ss),
 *                      "osdp-pair scbk", 32)
 *
 * TH2 binds both nonces + both certs; TH4 additionally binds both
 * signatures and both confirmation MACs, so the SCBK is unique to this
 * exact pairing. (The transcript hashes themselves are produced by the
 * message layer, which owns the byte spans they cover.) */

#define OSDP_PAIR_SS_LEN   OSDP_MLKEM_SS_LEN  /* 32 — ML-KEM shared secret */
#define OSDP_PAIR_SCBK_LEN OSDP_PAIR_HASH_LEN /* 32 — derived OSDP 3 SCBK     */

/* HKDF info labels and the message-signature domain separators. */
#define OSDP_PAIR_INFO_CONFIRM2   "osdp-pair confirm2"
#define OSDP_PAIR_INFO_CONFIRM3   "osdp-pair confirm3"
#define OSDP_PAIR_INFO_CONFIRM4   "osdp-pair confirm4"
#define OSDP_PAIR_INFO_SCBK       "osdp-pair scbk"
#define OSDP_PAIR_SIG_DOMAIN_MSG2 "OSDP-PAIR-v1-msg2"
#define OSDP_PAIR_SIG_DOMAIN_MSG3 "OSDP-PAIR-v1-msg3"

typedef struct osdp_pair_confirm_keys {
    uint8_t km2[OSDP_PAIR_HASH_LEN];
    uint8_t km3[OSDP_PAIR_HASH_LEN];
    uint8_t km4[OSDP_PAIR_HASH_LEN];
} osdp_pair_confirm_keys_t;

/* Derive the three key-confirmation keys from `ss` and TH2. */
osdp_status_t osdp_pair_derive_confirm_keys(
    const osdp_pair_crypto_t *crypto,
    const uint8_t             ss [OSDP_PAIR_SS_LEN],
    const uint8_t             th2[OSDP_PAIR_HASH_LEN],
    osdp_pair_confirm_keys_t *out);

/* Derive the final OSDP 3 SCBK from `ss` and TH4. */
osdp_status_t osdp_pair_derive_scbk(
    const osdp_pair_crypto_t *crypto,
    const uint8_t             ss [OSDP_PAIR_SS_LEN],
    const uint8_t             th4[OSDP_PAIR_HASH_LEN],
    uint8_t                   out_scbk[OSDP_PAIR_SCBK_LEN]);

/* ---- Pairing messages ---------------------------------------------------
 *
 * Each of the four messages is a 1-byte type tag followed by a canonical
 * CBOR body (see PairingMessages.cs). Decoders are zero-copy: pointer
 * fields alias the input `wire` buffer, which must outlive the model.
 *
 *   Msg1 (ACU->PD)  tag 0x01  array(6): uint ver, uint suite, bstr nonce_a,
 *                             bstr ek, uint cred_type, bstr cred
 *   Msg2 (PD->ACU)  tag 0x02  array(3): bstr core, bstr sig_p, bstr mac_p
 *                   core      array(4): bstr nonce_p, bstr ct, uint cred_type,
 *                             bstr cred   (nested as a byte string)
 *   Msg3 (ACU->PD)  tag 0x03  array(2): bstr sig_a, bstr mac_a
 *   Result (PD->ACU) tag 0x04 array(2): uint status, bstr mac (may be empty) */

#define OSDP_PAIR_NONCE_LEN  16U    /* RND.A / RND.B                        */
#define OSDP_PAIR_CT_LEN     OSDP_MLKEM768_CT_LEN
#define OSDP_PAIR_SIG_LEN    OSDP_MLDSA44_SIG_LEN
#define OSDP_PAIR_MAC_LEN    OSDP_PAIR_HASH_LEN

/* Fixed Message-1 header values and the credential-type selector. */
#define OSDP_PAIR_PROTOCOL_VERSION 1U
#define OSDP_PAIR_CIPHER_SUITE     1U
#define OSDP_PAIR_CRED_CERT        0U
#define OSDP_PAIR_CRED_THUMBPRINT  1U

/* Upper bound on the encoded Message-2 core (drives the TH2 scratch). The
 * core is nonce_p(16) + ct(1088) + cred_type + a credential that is either a
 * 32-byte thumbprint or a full X.509 cert (~4 KB), plus CBOR headers. */
#define OSDP_PAIR_CORE_MAX   6144U

typedef struct osdp_pair_msg1 {
    uint64_t       version;
    uint64_t       suite;
    const uint8_t *nonce_a;   size_t nonce_a_len;   /* 16                   */
    const uint8_t *ek;        size_t ek_len;        /* 1184                 */
    uint64_t       cred_type;                       /* 0 cert / 1 thumbprint*/
    const uint8_t *cred;      size_t cred_len;
    const uint8_t *wire;      size_t wire_len;      /* full wire, for TH1    */
} osdp_pair_msg1_t;

typedef struct osdp_pair_msg2 {
    const uint8_t *core;      size_t core_len;      /* encoded array(4), TH2 */
    const uint8_t *nonce_p;   size_t nonce_p_len;   /* 16                   */
    const uint8_t *ct;        size_t ct_len;        /* 1088                 */
    uint64_t       cred_type;
    const uint8_t *cred;      size_t cred_len;
    const uint8_t *sig_p;     size_t sig_p_len;     /* 2420                 */
    const uint8_t *mac_p;     size_t mac_p_len;     /* 32                   */
} osdp_pair_msg2_t;

typedef struct osdp_pair_msg3 {
    const uint8_t *sig_a;     size_t sig_a_len;     /* 2420                 */
    const uint8_t *mac_a;     size_t mac_a_len;     /* 32                   */
} osdp_pair_msg3_t;

typedef struct osdp_pair_result {
    uint64_t       status;                          /* PairingStatus wire   */
    const uint8_t *mac;       size_t mac_len;       /* 32 on success, else 0*/
} osdp_pair_result_t;

/* Message 1. */
osdp_status_t osdp_pair_msg1_encode(const uint8_t *nonce_a, size_t nonce_a_len,
                                    const uint8_t *ek, size_t ek_len,
                                    uint64_t cred_type,
                                    const uint8_t *cred, size_t cred_len,
                                    uint8_t *buf, size_t buf_cap, size_t *written);
osdp_status_t osdp_pair_msg1_decode(const uint8_t *wire, size_t len,
                                    osdp_pair_msg1_t *out);

/* Message 2: encode the core (array(4)) first, then the outer message. */
osdp_status_t osdp_pair_msg2_core_encode(const uint8_t *nonce_p, size_t nonce_p_len,
                                         const uint8_t *ct, size_t ct_len,
                                         uint64_t cred_type,
                                         const uint8_t *cred, size_t cred_len,
                                         uint8_t *buf, size_t buf_cap, size_t *written);
osdp_status_t osdp_pair_msg2_encode(const uint8_t *core, size_t core_len,
                                    const uint8_t *sig_p, size_t sig_p_len,
                                    const uint8_t *mac_p, size_t mac_p_len,
                                    uint8_t *buf, size_t buf_cap, size_t *written);
osdp_status_t osdp_pair_msg2_decode(const uint8_t *wire, size_t len,
                                    osdp_pair_msg2_t *out);

/* Message 3. */
osdp_status_t osdp_pair_msg3_encode(const uint8_t *sig_a, size_t sig_a_len,
                                    const uint8_t *mac_a, size_t mac_a_len,
                                    uint8_t *buf, size_t buf_cap, size_t *written);
osdp_status_t osdp_pair_msg3_decode(const uint8_t *wire, size_t len,
                                    osdp_pair_msg3_t *out);

/* Result. Pass mac_len 0 for a non-success status. */
osdp_status_t osdp_pair_result_encode(uint64_t status,
                                      const uint8_t *mac, size_t mac_len,
                                      uint8_t *buf, size_t buf_cap, size_t *written);
osdp_status_t osdp_pair_result_decode(const uint8_t *wire, size_t len,
                                      osdp_pair_result_t *out);

/* ---- Transcript hashes --------------------------------------------------
 *
 *   TH1 = SHA256(message1_wire)                 (includes the type tag)
 *   TH2 = SHA256(TH1 || core)                   (core = encoded array(4))
 *   TH3 = SHA256(TH2 || sig_p || mac_p)
 *   TH4 = SHA256(TH3 || sig_a || mac_a)
 *
 * TH2..TH4 concatenate onto a bounded stack scratch and hash once via the
 * one-shot HAL SHA-256 (no incremental-hash HAL surface). */
osdp_status_t osdp_pair_th1(const osdp_pair_crypto_t *crypto,
                            const uint8_t *msg1_wire, size_t len,
                            uint8_t out_th1[OSDP_PAIR_HASH_LEN]);
osdp_status_t osdp_pair_th2(const osdp_pair_crypto_t *crypto,
                            const uint8_t th1[OSDP_PAIR_HASH_LEN],
                            const uint8_t *core, size_t core_len,
                            uint8_t out_th2[OSDP_PAIR_HASH_LEN]);
osdp_status_t osdp_pair_th3(const osdp_pair_crypto_t *crypto,
                            const uint8_t th2[OSDP_PAIR_HASH_LEN],
                            const uint8_t sig_p[OSDP_PAIR_SIG_LEN],
                            const uint8_t mac_p[OSDP_PAIR_MAC_LEN],
                            uint8_t out_th3[OSDP_PAIR_HASH_LEN]);
osdp_status_t osdp_pair_th4(const osdp_pair_crypto_t *crypto,
                            const uint8_t th3[OSDP_PAIR_HASH_LEN],
                            const uint8_t sig_a[OSDP_PAIR_SIG_LEN],
                            const uint8_t mac_a[OSDP_PAIR_MAC_LEN],
                            uint8_t out_th4[OSDP_PAIR_HASH_LEN]);

/* ---- Session state machines --------------------------------------------
 *
 * Transport-free responder (PD) and initiator (ACU) handshakes that
 * orchestrate the codecs + crypto above. Pure: no allocation, no I/O; the
 * caller owns the session struct and every message buffer, and drives the
 * exchange step by step. The higher layers (osdp::pd / osdp::acu) wrap these
 * with fragment reassembly, timeouts, and the cleartext->OSDP 3 handoff.
 *
 * Both sides present a full X.509 certificate (credential type "cert") and
 * authenticate the peer against a trust anchor: either a CA public key (the
 * peer cert must be CA-signed) or a set of pinned thumbprints (the peer cert
 * must be self-consistent and its thumbprint pinned). Thumbprint-reference
 * presentation (peer sends only a 32-byte thumbprint) is not yet
 * supported. */

/* Result status byte (wire), mirroring PairingStatus. */
#define OSDP_PAIR_STATUS_SUCCESS      0x00U
#define OSDP_PAIR_STATUS_AUTH_FAIL    0x01U
#define OSDP_PAIR_STATUS_PERSIST_FAIL 0x02U
#define OSDP_PAIR_STATUS_POLICY       0x03U
#define OSDP_PAIR_STATUS_PROTOCOL     0x04U

/* Trust anchor: set exactly one of `ca_pubkey` or the pinned set.
 *
 * With a CA, `ca_name` additionally requires the peer to name that CA as its
 * issuer, and `ca_key_id` requires the peer's authorityKeyIdentifier, if it
 * has one, to match. Leave them NULL to check the signature alone.
 * osdp_pair_trust_ca_cert fills in all three from the CA's certificate. */
typedef struct osdp_pair_trust {
    const uint8_t *ca_pubkey;   /* ML-DSA-44 CA key (1312), or NULL         */
    const uint8_t *ca_name;     /* the CA's encoded DER subject, or NULL    */
    size_t         ca_name_len;
    const uint8_t *ca_key_id;   /* the CA's subjectKeyIdentifier, or NULL   */
    size_t         ca_key_id_len;
    const uint8_t (*pinned_thumbprints)[OSDP_PAIR_HASH_LEN]; /* or NULL      */
    size_t         pinned_count;
} osdp_pair_trust_t;

/* Trust the CA described by a DER certificate. The certificate is trusted
 * because the caller supplies it, so its own signature and validity are not
 * checked. `out` aliases `der`, which must outlive it. */
osdp_status_t osdp_pair_trust_ca_cert(const uint8_t *der, size_t len,
                                      osdp_pair_trust_t *out);

/* This side's credential to present: its DER X.509 certificate. The
 * matching ML-DSA-44 signing key lives in the crypto HAL's `user` context. */
typedef struct osdp_pair_local {
    const uint8_t *cert;
    size_t         cert_len;
} osdp_pair_local_t;

/* The authenticated peer, captured during validation. */
typedef struct osdp_pair_peer {
    uint8_t pubkey[OSDP_MLDSA44_PK_LEN];
    uint8_t thumbprint[OSDP_PAIR_HASH_LEN];
    char    manufacturer[OSDP_PAIR_NAME_MAX]; size_t manufacturer_len;
    char    model[OSDP_PAIR_NAME_MAX];        size_t model_len;
    char    serial[OSDP_PAIR_STR_MAX];        size_t serial_len;
} osdp_pair_peer_t;

/* ---- PD responder ---- */

typedef enum osdp_pair_pd_state {
    OSDP_PAIR_PD_IDLE = 0,
    OSDP_PAIR_PD_AWAIT_MSG3,
    OSDP_PAIR_PD_AWAIT_PERSIST,
    OSDP_PAIR_PD_COMPLETE,
    OSDP_PAIR_PD_FAILED
} osdp_pair_pd_state_t;

typedef struct osdp_pair_pd_session {
    const osdp_pair_crypto_t *crypto;
    osdp_pair_local_t         local;
    osdp_pair_trust_t         trust;
    osdp_pair_pd_state_t      state;

    uint8_t nonce_p[OSDP_PAIR_NONCE_LEN];
    uint8_t ss[OSDP_PAIR_SS_LEN];
    uint8_t th2[OSDP_PAIR_HASH_LEN];
    uint8_t th4[OSDP_PAIR_HASH_LEN];
    osdp_pair_confirm_keys_t ck;
    uint8_t sig_p[OSDP_PAIR_SIG_LEN];   /* retained from Msg2 for TH3 */
    uint8_t mac_p[OSDP_PAIR_MAC_LEN];
    uint8_t scbk[OSDP_PAIR_SCBK_LEN];
    osdp_pair_peer_t peer;
} osdp_pair_pd_session_t;

/* Initialise a PD session with its credential and trust anchor. */
void osdp_pair_pd_init(osdp_pair_pd_session_t *s,
                       const osdp_pair_crypto_t *crypto,
                       const osdp_pair_local_t *local,
                       const osdp_pair_trust_t *trust);

/* Consume Message 1 and produce the response. On success `*out` is Message 2
 * and `*is_rejection` is false; on a validation/protocol failure `*out` is a
 * rejection Result and `*is_rejection` is true (either way it is the bytes to
 * send). A hard error (buffer too small, crypto fault) returns non-OK. */
osdp_status_t osdp_pair_pd_process_msg1(osdp_pair_pd_session_t *s,
                                        const uint8_t *msg1_wire, size_t len,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len, bool *is_rejection);

/* Consume Message 3 and verify the ACU. On a valid exchange `*ok` is true and
 * the derived SCBK is written to `out_scbk` (the caller then persists it and
 * calls build_result); on verification failure `*ok` is false. */
osdp_status_t osdp_pair_pd_process_msg3(osdp_pair_pd_session_t *s,
                                        const uint8_t *msg3_wire, size_t len,
                                        bool *ok,
                                        uint8_t out_scbk[OSDP_PAIR_SCBK_LEN]);

/* Build the Result reply. `status` is OSDP_PAIR_STATUS_SUCCESS once the key
 * is persisted (adds mac_R over TH4), or a failure code (empty MAC). */
osdp_status_t osdp_pair_pd_build_result(osdp_pair_pd_session_t *s,
                                        uint64_t status,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len);

/* ---- ACU initiator ---- */

typedef enum osdp_pair_acu_state {
    OSDP_PAIR_ACU_CREATED = 0,
    OSDP_PAIR_ACU_AWAIT_MSG2,
    OSDP_PAIR_ACU_AWAIT_RESULT,
    OSDP_PAIR_ACU_COMPLETE,
    OSDP_PAIR_ACU_FAILED
} osdp_pair_acu_state_t;

typedef struct osdp_pair_acu_session {
    const osdp_pair_crypto_t *crypto;
    osdp_pair_local_t         local;
    osdp_pair_trust_t         trust;
    osdp_pair_acu_state_t     state;

    uint8_t nonce_a[OSDP_PAIR_NONCE_LEN];
    uint8_t th1[OSDP_PAIR_HASH_LEN];
    uint8_t th4[OSDP_PAIR_HASH_LEN];
    osdp_pair_confirm_keys_t ck;
    uint8_t scbk[OSDP_PAIR_SCBK_LEN];
    osdp_pair_peer_t peer;
} osdp_pair_acu_session_t;

/* Initialise an ACU session with its credential and trust anchor. */
void osdp_pair_acu_init(osdp_pair_acu_session_t *s,
                        const osdp_pair_crypto_t *crypto,
                        const osdp_pair_local_t *local,
                        const osdp_pair_trust_t *trust);

/* Produce Message 1 (generates the ephemeral ML-KEM keypair + nonce). */
osdp_status_t osdp_pair_acu_create_msg1(osdp_pair_acu_session_t *s,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len);

/* Consume Message 2 (validate the PD, decapsulate, confirm) and produce
 * Message 3. On peer-validation / verification failure returns non-OK and
 * moves to FAILED (the ACU aborts). */
osdp_status_t osdp_pair_acu_process_msg2(osdp_pair_acu_session_t *s,
                                         const uint8_t *msg2_wire, size_t len,
                                         uint8_t *out, size_t out_cap,
                                         size_t *out_len);

/* Consume the Result: verify mac_R and, on success, expose the SCBK. A
 * rejection Result or a bad MAC returns non-OK. */
osdp_status_t osdp_pair_acu_process_result(osdp_pair_acu_session_t *s,
                                           const uint8_t *result_wire, size_t len,
                                           uint8_t out_scbk[OSDP_PAIR_SCBK_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* OSDP_PAIR_H */
