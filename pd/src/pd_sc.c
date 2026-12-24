// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "pd_internal.h"

#include "osdp/osdp_commands.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp_sc.h"

#include <string.h>

/* ---- Helpers ---------------------------------------------------------- */

bool osdp_pd_internal_sc_configured(const osdp_pd_t *pd)
{
    if (pd == NULL || !pd->sc.crypto_set || !pd->sc.cuid_set) {
        return false;
    }
    /* Must have at least one of SCBK or SCBK-D — otherwise we can't
     * complete a handshake regardless of which one the ACU asks for. */
    return pd->sc.scbk_set || pd->sc.scbk_d_set;
}

/* The active key for this handshake, or NULL if the requested selector
 * isn't configured or isn't allowed.
 *
 * SCBK-D is printed in the spec, so it authenticates nobody. It counts only
 * while the PD holds no key of its own: D.7 has a PD leave installation mode
 * after a successful osdp_KEYSET, and allows no SCBK-D in full security.
 * Testing scbk_set here covers a key loaded at startup as well as one that
 * just arrived, so an application that always sets both is safe too. */
static const uint8_t *select_handshake_key(const osdp_pd_t *pd,
                                           uint8_t selector)
{
    if (selector == 1U && pd->sc.scbk_set) {
        return pd->sc.scbk;
    }
    if (selector == 0U && pd->sc.scbk_d_set && !pd->sc.scbk_set) {
        return pd->sc.scbk_d;
    }
    return NULL;
}

/* Build a non-MAC handshake reply (SCS_12 or SCS_14) into the bound TX
 * buffer. Used by both CHLNG-handler and SCRYPT-handler. */
static osdp_status_t build_handshake_reply(osdp_pd_t          *pd,
                                           const osdp_frame_t *cmd,
                                           uint8_t             scb_type,
                                           uint8_t             scb_selector_or_status,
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
    /* SCB structure: LEN + TYPE + 1 data byte (the selector or
     * status). SEC_BLK_LEN value is the total size including itself. */
    reply.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + 1U);
    reply.scb_type     = scb_type;
    reply.scb_data     = &scb_selector_or_status;
    reply.scb_data_len = 1U;
    reply.code         = reply_code;
    reply.payload      = payload;
    reply.payload_len  = payload_len;
    return osdp_frame_build(&reply, pd->tx, pd->tx_cap, out_len);
}

/* ---- SCS_11: osdp_CHLNG → SCS_12: osdp_CCRYPT ------------------------- */

static size_t handle_chlng(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    /* Frame validity. CHLNG always has command code osdp_CHLNG (0x76). */
    if (cmd->code != OSDP_CMD_CHLNG) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNKNOWN_CMD, &n);
        return n;
    }
    /* Payload must be exactly the 8-byte RND.A. */
    if (cmd->payload_len != OSDP_SC_RND_LEN) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_CMD_LENGTH, &n);
        return n;
    }
    /* SCB data must carry the 1-byte key selector. */
    if (cmd->scb_data_len < 1U || cmd->scb_data == NULL) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    const uint8_t selector = cmd->scb_data[0];
    const uint8_t *key = select_handshake_key(pd, selector);
    if (key == NULL) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Generate RND.B. We need a working RNG callback. */
    if (pd->sc.crypto.rand_bytes == NULL) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    osdp_status_t s = pd->sc.crypto.rand_bytes(
        pd->sc.crypto.user, pd->sc.rnd_b, OSDP_SC_RND_LEN);
    if (s != OSDP_OK) {
        return 0;
    }
    (void)memcpy(pd->sc.rnd_a, cmd->payload, OSDP_SC_RND_LEN);
    pd->sc.key_selector = selector;

    /* Derive session keys, then compute Client Cryptogram. */
    s = osdp_sc_derive_session_keys(&pd->sc.crypto, key, pd->sc.rnd_a,
                                    &pd->sc.session.keys);
    if (s != OSDP_OK) {
        return 0;
    }
    uint8_t client_crypto[OSDP_SC_CRYPTOGRAM_LEN];
    s = osdp_sc_client_cryptogram(&pd->sc.crypto,
                                  pd->sc.session.keys.s_enc,
                                  pd->sc.rnd_a, pd->sc.rnd_b,
                                  client_crypto);
    if (s != OSDP_OK) {
        return 0;
    }

    /* CCRYPT payload: cUID(8) || RND.B(8) || ClientCryptogram(16). */
    uint8_t reply_payload[OSDP_SC_CUID_LEN + OSDP_SC_RND_LEN +
                          OSDP_SC_CRYPTOGRAM_LEN];
    (void)memcpy(&reply_payload[0],
                 pd->sc.cuid, OSDP_SC_CUID_LEN);
    (void)memcpy(&reply_payload[OSDP_SC_CUID_LEN],
                 pd->sc.rnd_b, OSDP_SC_RND_LEN);
    (void)memcpy(&reply_payload[OSDP_SC_CUID_LEN + OSDP_SC_RND_LEN],
                 client_crypto, OSDP_SC_CRYPTOGRAM_LEN);

    size_t built = 0;
    s = build_handshake_reply(pd, cmd,
                              OSDP_SCS_12, selector,
                              OSDP_REPLY_CCRYPT,
                              reply_payload, sizeof(reply_payload),
                              &built);
    if (s != OSDP_OK) {
        return 0;
    }
    pd->sc.got_chlng = true;
    pd->sc.session.established = false;  /* not yet — wait for SCRYPT */
    return built;
}

/* ---- SCS_13: osdp_SCRYPT → SCS_14: osdp_RMAC_I ------------------------ */

static size_t handle_scrypt(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    if (cmd->code != OSDP_CMD_SCRYPT) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNKNOWN_CMD, &n);
        return n;
    }
    if (cmd->payload_len != OSDP_SC_CRYPTOGRAM_LEN) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_CMD_LENGTH, &n);
        return n;
    }
    if (!pd->sc.got_chlng) {
        /* SCRYPT without prior CHLNG is a protocol violation. */
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    if (cmd->scb_data_len < 1U || cmd->scb_data == NULL) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    if (select_handshake_key(pd, pd->sc.key_selector) == NULL) {
        /* The key this handshake began with has been withdrawn since: the PD
         * was keyed between the two steps, by a clear-text osdp_KEYSET or by
         * the application. Finishing would open a session on SCBK-D after
         * the PD stopped accepting it. */
        pd->sc.got_chlng = false;
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Verify the Server Cryptogram matches what we'd compute. */
    uint8_t expected[OSDP_SC_CRYPTOGRAM_LEN];
    osdp_status_t s = osdp_sc_server_cryptogram(
        &pd->sc.crypto, pd->sc.session.keys.s_enc,
        pd->sc.rnd_a, pd->sc.rnd_b, expected);
    if (s != OSDP_OK) {
        return 0;
    }
    /* Per spec D.1.3.4, mismatch → SEC_BLK_DATA[0] = 0xFF status, no
     * R-MAC, session not established. */
    const bool crypto_ok =
        memcmp(expected, cmd->payload, OSDP_SC_CRYPTOGRAM_LEN) == 0;

    if (!crypto_ok) {
        size_t built = 0;
        const uint8_t fail_status = 0xFFU;
        const uint8_t empty_payload[1] = {0};
        (void)build_handshake_reply(pd, cmd,
                                    OSDP_SCS_14, fail_status,
                                    OSDP_REPLY_RMAC_I,
                                    empty_payload, 0,
                                    &built);
        pd->sc.got_chlng = false;
        pd->sc.session.established = false;
        return built;
    }

    /* Compute Initial R-MAC. */
    uint8_t initial_rmac[OSDP_SC_MAC_LEN];
    s = osdp_sc_initial_rmac(&pd->sc.crypto,
                             pd->sc.session.keys.s_mac1,
                             pd->sc.session.keys.s_mac2,
                             cmd->payload,
                             initial_rmac);
    if (s != OSDP_OK) {
        return 0;
    }

    /* Send RMAC_I with status = 0x01 (ok) and payload = Initial R-MAC. */
    size_t built = 0;
    s = build_handshake_reply(pd, cmd,
                              OSDP_SCS_14, 0x01U,
                              OSDP_REPLY_RMAC_I,
                              initial_rmac, sizeof(initial_rmac),
                              &built);
    if (s != OSDP_OK) {
        return 0;
    }

    /* Seed the session: both directions of the rolling chain start
     * at the Initial R-MAC. */
    (void)memcpy(pd->sc.session.last_outbound_mac,
                 initial_rmac, OSDP_SC_MAC_LEN);
    (void)memcpy(pd->sc.session.last_inbound_mac,
                 initial_rmac, OSDP_SC_MAC_LEN);
    pd->sc.session.established = true;
    pd->sc.got_chlng = false;
    return built;
}

/* ---- SCS_15 / SCS_17: operational traffic ---------------------------- */

static size_t handle_operational(osdp_pd_t *pd, const osdp_frame_t *cmd,
                                 bool *authentic)
{
    if (!pd->sc.session.established) {
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }

    /* Unwrap: verify MAC and (for SCS_17) decrypt the payload. The plaintext
     * lands in the bound rx_plain region rather than on the stack — a PD that
     * expects large commands rebinds it without this function growing a
     * multi-kilobyte frame on a constrained MCU. It is deliberately not the
     * TX buffer: the reply below may point back into this plaintext while
     * osdp_sc_wrap_frame is writing the outbound frame. */
    size_t  plaintext_len = 0;
    osdp_status_t s = osdp_sc_unwrap_frame(
        &pd->sc.crypto, &pd->sc.session, cmd,
        pd->rx_plain, pd->rx_plain_cap, &plaintext_len);
    if (s != OSDP_OK) {
        /* BAD_CRC is how the unwrap reports a MAC mismatch, and nothing else
         * there returns it. process_frame answers that and ends the session
         * (spec D.6). Any other failure, such as a payload larger than
         * rx_plain, is dropped in silence and the session kept: the MAC
         * verified, so the two chains are still in step. */
        if (s == OSDP_ERR_BAD_CRC) {
            *authentic = false;
        }
        return 0;
    }

    osdp_pd_reply_t            reply;
    osdp_pd_dispatch_outcome_t outcome;
    static const uint8_t       bad_sequence = OSDP_NAK_UNEXPECTED_SEQUENCE;

    if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
        /* The MAC does not catch a skipped SQN: a command chains from the
         * PD's last REPLY, so when the ACU gives up on a command the PD never
         * received, its next one still verifies. The refusal is an ordinary
         * reply framed below, inside the session (spec D.6) — NAK 0x04 is not
         * among the replies allowed outside the SCS format — which keeps the
         * two MAC chains in step. */
        reply.code        = OSDP_REPLY_NAK;
        reply.payload     = &bad_sequence;
        reply.payload_len = 1;
        outcome           = OSDP_PD_DISPATCH_SEND;
    } else {
        /* Decide the reply via the shared dispatch, exactly as the plaintext
         * and SC2 paths do — library-handled osdp_COMSET / osdp_FILETRANSFER,
         * the application handler, the KEYSET hook and reader-state
         * observation all live there. Only the SCS framing below is specific
         * to this path. */
        outcome = osdp_pd_internal_dispatch(pd, OSDP_PD_CH_SC1, cmd->code,
                                            pd->rx_plain, plaintext_len,
                                            &reply);
    }
    if (outcome == OSDP_PD_DISPATCH_DROP) {
        return 0;  /* unrecognised handler error — drop */
    }
    if (outcome == OSDP_PD_DISPATCH_BUSY) {
        /* Spec 7.19: osdp_BUSY leaves the Secure Channel. It is framed
         * plaintext at sequence 0 and must not touch the MAC chain, so it
         * bypasses osdp_sc_wrap_frame entirely — returning here before the
         * wrap below is what keeps `session` untouched. */
        size_t busy_len = 0;
        return (osdp_pd_internal_build_busy(pd, cmd, &busy_len) == OSDP_OK)
                   ? busy_len : 0;
    }

    /* Reply SCB type picks the reply-direction encrypted variant
     * (SCS_18). `osdp_sc_wrap_frame` enforces the project-wide
     * convention that the SCB type is dictated by payload presence,
     * not by the inbound type — so an empty reply is coerced
     * SCS_18→SCS_16, and conversely a data-bearing event reply (RAW
     * / KEYPAD / LSTATR triggered by an empty POLL) stays as SCS_18
     * regardless of whether the inbound was SCS_15 or SCS_17. */
    osdp_frame_t reply_template;
    (void)memset(&reply_template, 0, sizeof(reply_template));
    /* Mirror the inbound destination address, matching the plaintext path
     * (spec 5.9 Note 2): a command addressed to the configuration address
     * 0x7F must be answered at 0x7F | reply-flag, not at the PD's own
     * address. A session brought up at 0x7F runs there too, so this is not a
     * no-op. */
    reply_template.address     = cmd->address;
    reply_template.reply       = true;
    reply_template.sequence    = cmd->sequence;
    reply_template.integrity   = cmd->integrity;
    reply_template.has_scb     = true;
    reply_template.scb_length  = OSDP_SCB_MIN_LEN;
    reply_template.scb_type    = OSDP_SCS_18;

    reply_template.code        = reply.code;
    reply_template.payload     = reply.payload;
    reply_template.payload_len = reply.payload_len;

    size_t built = 0;
    s = osdp_sc_wrap_frame(&pd->sc.crypto, &pd->sc.session,
                           &reply_template,
                           pd->tx, pd->tx_cap, &built);
    if (s != OSDP_OK) {
        return 0;
    }
    return built;
}

/* ---- Dispatch --------------------------------------------------------- */

size_t osdp_pd_internal_handle_sc_into_tx(osdp_pd_t          *pd,
                                          const osdp_frame_t *cmd,
                                          bool               *authentic)
{
    switch (cmd->scb_type) {
    case OSDP_SCS_11:
    case OSDP_SCS_13:
        /* Handshake frames carry no MAC, so the sequence is checked before
         * they touch any session state. The NAK is plaintext, like every
         * other handshake refusal. */
        if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
            size_t n = 0;
            (void)osdp_pd_internal_build_nak(pd, cmd,
                                             OSDP_NAK_UNEXPECTED_SEQUENCE, &n);
            return n;
        }
        return (cmd->scb_type == OSDP_SCS_11) ? handle_chlng(pd, cmd)
                                              : handle_scrypt(pd, cmd);
    case OSDP_SCS_15:
    case OSDP_SCS_17:
        return handle_operational(pd, cmd, authentic);
    default: {
        /* SCB types we never expect on the ACU→PD direction
         * (SCS_12/14/16/18 are reply-direction; anything else is
         * out-of-spec). NAK with unsupported-SCB. */
        size_t n = 0;
        (void)osdp_pd_internal_build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n);
        return n;
    }
    }
}
