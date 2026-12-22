// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "pd_internal.h"

#include "osdp/osdp_commands.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp3.h"

#include <string.h>

/* PD-side OSDP 3 state machine (SCS_21..28), parallel to pd_sc.c.
 *
 *   SCS_21 osdp_CHLNG  → SCS_22 osdp_CCRYPT   (challenge → client crypto)
 *   SCS_23 osdp_SCRYPT → SCS_24 osdp_RMAC_I   (server crypto → status)
 *   SCS_25/27 command  → SCS_26/28 reply      (operational, GCM)
 *
 * Differences from OSDP 2 that matter here: session keys derive from BOTH
 * RND.A and RND.B (so we derive after generating RND.B); the CCRYPT
 * payload is 56 bytes (cUID||RND.B||ClientCryptogram); RMAC_I carries no
 * payload — only a status byte in the SCB (0x02 ok / 0xFF fail); and the
 * session is anti-replayed by a shared counter, not a rolling MAC. */

/* ---- Helpers ---------------------------------------------------------- */

bool osdp_pd_internal_osdp3_configured(const osdp_pd_t *pd)
{
    if (pd == NULL || !pd->osdp3.crypto_set || !pd->osdp3.cuid_set) {
        return false;
    }
    return pd->osdp3.scbk_set;
}

/* Build a handshake reply (SCS_22 or SCS_24) into the bound TX buffer. The SCB
 * carries a single data byte: the version selector (0x02) for CCRYPT,
 * or the status byte for RMAC_I. */
static osdp_status_t build_handshake_reply(osdp_pd_t          *pd,
                                           const osdp_frame_t *cmd,
                                           uint8_t             scb_type,
                                           uint8_t             scb_data_byte,
                                           uint8_t             reply_code,
                                           const uint8_t      *payload,
                                           size_t              payload_len,
                                           size_t             *out_len)
{
    osdp_frame_t reply;
    (void)memset(&reply, 0, sizeof(reply));
    /* Mirror the inbound address, as every other reply does: a handshake
     * started at 0x7F is answered at 0xFF (spec 5.9 Table 1, Note 2). */
    reply.address      = cmd->address;
    reply.reply        = true;
    reply.sequence     = cmd->sequence;
    reply.integrity    = cmd->integrity;
    reply.has_scb      = true;
    reply.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + 1U);
    reply.scb_type     = scb_type;
    reply.scb_data     = &scb_data_byte;
    reply.scb_data_len = 1U;
    reply.code         = reply_code;
    reply.payload      = payload;
    reply.payload_len  = payload_len;
    return osdp_frame_build(&reply, pd->tx, pd->tx_cap, out_len);
}

/* Apply an OSDP 3 KEYSET (KeyType 0x02, 32-byte AES-256 SCBK) arriving
 * under the secure channel. Like OSDP 2, the rotated key takes effect on
 * the NEXT handshake; the live session keeps running. Returns
 * OSDP_ERR_BAD_PAYLOAD for a malformed / wrong-type / wrong-length
 * record so the caller can NAK 0x09; the stored SCBK is untouched on
 * failure. */
osdp_status_t osdp_pd_internal_apply_osdp3_keyset(osdp_pd_t     *pd,
                                                const uint8_t *payload,
                                                size_t         payload_len)
{
    osdp_keyset_cmd_t parsed;
    const osdp_status_t s = osdp_keyset_decode(payload, payload_len, &parsed);
    if (s != OSDP_OK) {
        return s;
    }
    if (parsed.key_type != OSDP_KEYSET_KEY_TYPE_SCBK_AES256) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    if (parsed.key_length != OSDP3_KEY_LEN || parsed.key_data == NULL) {
        return OSDP_ERR_BAD_PAYLOAD;
    }
    (void)memcpy(pd->osdp3.scbk, parsed.key_data, OSDP3_KEY_LEN);
    pd->osdp3.scbk_set = true;
    return OSDP_OK;
}

/* ---- SCS_21: osdp_CHLNG → SCS_22: osdp_CCRYPT ------------------------- */

static size_t handle_chlng(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    if (cmd->code != OSDP_CMD_CHLNG) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNKNOWN_CMD, &n);
        return n;
    }
    /* Payload must be exactly the 16-byte RND.A. */
    if (cmd->payload_len != OSDP3_RND_LEN) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_CMD_LENGTH, &n);
        return n;
    }
    /* SCB data must select OSDP 3 (0x02). Anything else: we don't support
     * that security block variant → NAK 0x05. */
    if (cmd->scb_data_len < 1U || cmd->scb_data == NULL ||
        cmd->scb_data[0] != OSDP3_SELECTOR) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    if (pd->osdp3.crypto.rand_bytes == NULL) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Generate RND.B, then derive the session keys from both randoms. */
    osdp_status_t s = pd->osdp3.crypto.rand_bytes(
        pd->osdp3.crypto.user, pd->osdp3.rnd_b, OSDP3_RND_LEN);
    if (s != OSDP_OK) {
        return 0;
    }
    (void)memcpy(pd->osdp3.rnd_a, cmd->payload, OSDP3_RND_LEN);

    s = osdp3_derive_session_keys(&pd->osdp3.crypto, pd->osdp3.scbk,
                                     pd->osdp3.rnd_a, pd->osdp3.rnd_b,
                                     &pd->osdp3.session.keys);
    if (s != OSDP_OK) {
        return 0;
    }

    uint8_t client_crypto[OSDP3_CRYPTOGRAM_LEN];
    s = osdp3_client_cryptogram(&pd->osdp3.crypto,
                                   pd->osdp3.session.keys.s_enc,
                                   pd->osdp3.rnd_a, pd->osdp3.rnd_b,
                                   client_crypto);
    if (s != OSDP_OK) {
        return 0;
    }

    /* CCRYPT payload: cUID(8) || RND.B(16) || ClientCryptogram(32). */
    uint8_t reply_payload[OSDP3_CUID_LEN + OSDP3_RND_LEN +
                          OSDP3_CRYPTOGRAM_LEN];
    (void)memcpy(&reply_payload[0], pd->osdp3.cuid, OSDP3_CUID_LEN);
    (void)memcpy(&reply_payload[OSDP3_CUID_LEN],
                 pd->osdp3.rnd_b, OSDP3_RND_LEN);
    (void)memcpy(&reply_payload[OSDP3_CUID_LEN + OSDP3_RND_LEN],
                 client_crypto, OSDP3_CRYPTOGRAM_LEN);

    size_t built = 0;
    s = build_handshake_reply(pd, cmd, OSDP_SCS_22, OSDP3_SELECTOR,
                              OSDP_REPLY_CCRYPT,
                              reply_payload, sizeof(reply_payload), &built);
    if (s != OSDP_OK) {
        return 0;
    }
    pd->osdp3.got_chlng = true;
    pd->osdp3.session.established = false;   /* not until SCRYPT verifies */
    return built;
}

/* ---- SCS_23: osdp_SCRYPT → SCS_24: osdp_RMAC_I ----------------------- */

static size_t handle_scrypt(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    if (cmd->code != OSDP_CMD_SCRYPT) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNKNOWN_CMD, &n);
        return n;
    }
    if (cmd->payload_len != OSDP3_CRYPTOGRAM_LEN) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_CMD_LENGTH, &n);
        return n;
    }
    if (!pd->osdp3.got_chlng) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    if (cmd->scb_data_len < 1U || cmd->scb_data == NULL ||
        cmd->scb_data[0] != OSDP3_SELECTOR) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Verify the Server Cryptogram. */
    uint8_t expected[OSDP3_CRYPTOGRAM_LEN];
    osdp_status_t s = osdp3_server_cryptogram(
        &pd->osdp3.crypto, pd->osdp3.session.keys.s_enc,
        pd->osdp3.rnd_a, pd->osdp3.rnd_b, expected);
    if (s != OSDP_OK) {
        return 0;
    }
    const bool crypto_ok =
        memcmp(expected, cmd->payload, OSDP3_CRYPTOGRAM_LEN) == 0;

    if (!crypto_ok) {
        /* Status 0xFF, no session. */
        size_t built = 0;
        (void)build_handshake_reply(pd, cmd, OSDP_SCS_24,
                                    OSDP3_STATUS_FAIL,
                                    OSDP_REPLY_RMAC_I, NULL, 0, &built);
        pd->osdp3.got_chlng = false;
        pd->osdp3.session.established = false;
        return built;
    }

    /* Success: seed the session — counter 0, cUID stored for nonce
     * derivation, established. RMAC_I carries an empty payload; the
     * status byte 0x02 signals acceptance. */
    (void)memcpy(pd->osdp3.session.cuid, pd->osdp3.cuid, OSDP3_CUID_LEN);
    pd->osdp3.session.counter     = 0;
    pd->osdp3.session.established  = true;
    pd->osdp3.got_chlng           = false;

    size_t built = 0;
    s = build_handshake_reply(pd, cmd, OSDP_SCS_24, OSDP3_STATUS_OK,
                              OSDP_REPLY_RMAC_I, NULL, 0, &built);
    if (s != OSDP_OK) {
        return 0;
    }
    return built;
}

/* ---- SCS_25 / SCS_27: operational traffic ---------------------------- */

static size_t handle_operational(osdp_pd_t *pd, const osdp_frame_t *cmd,
                                 bool *authentic)
{
    if (!pd->osdp3.session.established) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Unwrap: verify the GCM tag and (for SCS_27) decrypt code||data. As on
     * the OSDP 2 path the plaintext goes to the bound rx_plain region, kept
     * distinct from the TX buffer the reply is framed into. */
    uint8_t cmd_code = 0;
    size_t  plaintext_len = 0;
    osdp_status_t s = osdp3_unwrap_frame(
        &pd->osdp3.crypto, &pd->osdp3.session, cmd,
        &cmd_code, pd->rx_plain, pd->rx_plain_cap, &plaintext_len);
    if (s != OSDP_OK) {
        /* Tag mismatch / decrypt failure: silent drop, let the ACU
         * time out and recover (annex Error Recovery). Every failure counts
         * as unauthenticated: GCM verifies as it decrypts, so nothing about a
         * frame that failed here has been shown to come from the ACU. */
        *authentic = false;
        return 0;
    }

    /* Decide the reply via the shared dispatch, exactly as the plaintext and
     * OSDP 2 paths do. Before this was unified, OSDP 3 called cmd_cb directly and
     * intercepted neither osdp_COMSET nor osdp_FILETRANSFER, so under OSDP 3 a
     * COMSET never switched the PD address and a FILETRANSFER never reached
     * the registered receiver. Only the SCS_28 framing below is specific to
     * this path. */
    osdp_pd_reply_t            reply;
    osdp_pd_dispatch_outcome_t outcome;
    static const uint8_t       bad_sequence = OSDP_NAK_UNEXPECTED_SEQUENCE;

    if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
        /* Reached only by an ACU that skips an SQN while its message counter
         * stays in step; one that lost a command is out of step and failed
         * the tag check above. The refusal is an ordinary reply, wrapped
         * below, so the counter moves on both sides. */
        reply.code        = OSDP_REPLY_NAK;
        reply.payload     = &bad_sequence;
        reply.payload_len = 1;
        outcome           = OSDP_PD_DISPATCH_SEND;
    } else {
        outcome = osdp_pd_internal_dispatch(pd, OSDP_PD_CH_OSDP3, cmd_code,
                                            pd->rx_plain, plaintext_len,
                                            &reply);
    }
    if (outcome == OSDP_PD_DISPATCH_DROP) {
        return 0;  /* unrecognised handler error — drop */
    }
    if (outcome == OSDP_PD_DISPATCH_BUSY) {
        /* As on the OSDP 2 path: osdp_BUSY is framed plaintext at sequence 0
         * and never wrapped, so the shared message counter is left alone.
         * Advancing it here would desync both peers' nonces. */
        size_t busy_len = 0;
        return (osdp_pd_internal_build_busy(pd, cmd, &busy_len) == OSDP_OK)
                   ? busy_len : 0;
    }

    /* Reply is always the encrypted PD→ACU variant (SCS_28). */
    osdp_frame_t reply_template;
    (void)memset(&reply_template, 0, sizeof(reply_template));
    /* Mirror the inbound destination address — see the matching comment in
     * pd_sc.c and the plaintext build_reply in pd.c (spec 5.9 Note 2). */
    reply_template.address    = cmd->address;
    reply_template.reply      = true;
    reply_template.sequence   = cmd->sequence;
    reply_template.integrity  = cmd->integrity;
    reply_template.has_scb    = true;
    reply_template.scb_length = OSDP_SCB_MIN_LEN;
    reply_template.scb_type   = OSDP_SCS_28;

    reply_template.code        = reply.code;
    reply_template.payload     = reply.payload;
    reply_template.payload_len = reply.payload_len;

    size_t built = 0;
    s = osdp3_wrap_frame(&pd->osdp3.crypto, &pd->osdp3.session,
                            &reply_template,
                            pd->tx, pd->tx_cap, &built);
    if (s != OSDP_OK) {
        return 0;
    }
    return built;
}

/* ---- Dispatch --------------------------------------------------------- */

size_t osdp_pd_internal_handle_osdp3_into_tx(osdp_pd_t          *pd,
                                           const osdp_frame_t *cmd,
                                           bool               *authentic)
{
    switch (cmd->scb_type) {
    case OSDP_SCS_21:
    case OSDP_SCS_23:
        /* Handshake frames carry no tag, so the sequence is checked before
         * they touch any session state, as on the OSDP 2 path. */
        if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
            size_t n = 0;
            (void)osdp_pd_internal_build_nak(pd, cmd,
                                             OSDP_NAK_UNEXPECTED_SEQUENCE, &n);
            return n;
        }
        return (cmd->scb_type == OSDP_SCS_21) ? handle_chlng(pd, cmd)
                                              : handle_scrypt(pd, cmd);
    case OSDP_SCS_25:
    case OSDP_SCS_27:
        return handle_operational(pd, cmd, authentic);
    default: {
        /* Reply-direction OSDP 3 types (22/24/26/28) or anything else are
         * out of spec on the ACU→PD path. */
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    }
}
