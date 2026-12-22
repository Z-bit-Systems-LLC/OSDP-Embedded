// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* ACU-side OSDP 3 handshake + operational traffic, parallel to
 * acu_sc.c. Drives SCS_21..24 after osdp_acu_start_osdp3_handshake and
 * transparently wraps/unwraps SCS_25..28 once ESTABLISHED.
 *
 *   SCS_21 osdp_CHLNG  (ACU→PD): RND.A[16], SCB selector 0x02.
 *   SCS_22 osdp_CCRYPT (PD→ACU): cUID[8] || RND.B[16] || ClientCrypto[32].
 *   SCS_23 osdp_SCRYPT (ACU→PD): ServerCryptogram[32].
 *   SCS_24 osdp_RMAC_I (PD→ACU): empty; SCB byte 0x02 ok / 0xFF fail.
 *
 * OSDP 3 differs from OSDP 2: keys derive from RND.A AND RND.B (so we derive
 * in the CCRYPT handler once RND.B is known); RMAC_I carries no payload;
 * the session is anti-replayed by a shared counter (seeded at 0), not a
 * rolling MAC chain; and the reply CODE is inside the GCM ciphertext, so
 * we deliver the DECRYPTED code, not frame->code. */

#include "acu_internal.h"

#include "osdp/osdp_commands.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp3.h"

#include <string.h>

/* ---- Helpers ---------------------------------------------------------- */

static void reset_osdp3_handshake(osdp_acu_pd_slot_t *slot, bool clear_session)
{
    slot->osdp3_phase = OSDP_ACU_SC_IDLE;
    (void)memset(slot->osdp3_rnd_a, 0, sizeof(slot->osdp3_rnd_a));
    (void)memset(slot->osdp3_rnd_b, 0, sizeof(slot->osdp3_rnd_b));
    (void)memset(slot->osdp3_cuid,  0, sizeof(slot->osdp3_cuid));
    if (clear_session) {
        osdp3_session_init(&slot->osdp3_session);
    }
}

static void fire_sc_event(osdp_acu_t               *acu,
                          uint8_t                   pd_address,
                          osdp_acu_sc_event_kind_t  kind)
{
    if (acu->sc_event_cb == NULL) {
        return;
    }
    const osdp_acu_sc_event_t event = {
        .pd_address = pd_address,
        .kind       = kind,
    };
    acu->sc_event_cb(acu->sc_event_user, &event);
}

static uint32_t now_ms_or_zero(const osdp_acu_t *acu)
{
    if (acu->transport.now_ms == NULL) {
        return 0U;
    }
    return acu->transport.now_ms(acu->transport.user);
}

static uint8_t advance_sqn(uint8_t seq)
{
    return (seq >= 3U) ? 1U : (uint8_t)(seq + 1U);
}

/* Send a plaintext OSDP 3 handshake command (CHLNG/SCRYPT): SCB length 3
 * with the 0x02 OSDP 3 selector byte. */
static osdp_status_t send_osdp3_cmd(osdp_acu_t          *acu,
                                  osdp_acu_pd_slot_t  *slot,
                                  uint8_t              scb_type,
                                  uint8_t              cmd_code,
                                  const uint8_t       *payload,
                                  size_t               payload_len)
{
    uint8_t selector = OSDP3_SELECTOR;
    osdp_frame_t frame;
    (void)memset(&frame, 0, sizeof(frame));
    frame.address      = slot->address;
    frame.reply        = false;
    frame.sequence     = (uint8_t)(slot->next_seq & 0x03U);
    frame.integrity    = acu->integrity;
    frame.has_scb      = true;
    frame.scb_length   = (uint8_t)(OSDP_SCB_MIN_LEN + 1U);
    frame.scb_type     = scb_type;
    frame.scb_data     = &selector;
    frame.scb_data_len = 1U;
    frame.code         = cmd_code;
    frame.payload      = payload;
    frame.payload_len  = payload_len;

    size_t written = 0;
    osdp_status_t s = osdp_frame_build(&frame, acu->tx_buf,
                                       OSDP_ACU_BUF_LEN, &written);
    if (s != OSDP_OK) {
        return s;
    }
    const int tx = acu->transport.write(acu->transport.user,
                                        acu->tx_buf, written);
    if (tx < 0 || (size_t)tx != written) {
        return OSDP_ERR_NOT_SUPPORTED;
    }

    slot->waiting         = true;
    slot->pending_seq     = frame.sequence;
    slot->pending_code    = cmd_code;
    slot->pending_sent_ms = now_ms_or_zero(acu);
    return OSDP_OK;
}

/* ---- Configuration check ---------------------------------------------- */

bool osdp_acu_internal_osdp3_configured(const osdp_acu_t          *acu,
                                      const osdp_acu_pd_slot_t  *slot)
{
    if (acu == NULL || slot == NULL)             return false;
    if (!acu->osdp3_crypto_set)                    return false;
    if (acu->osdp3_crypto.kmac256 == NULL)         return false;
    if (acu->osdp3_crypto.aes256_gcm_encrypt == NULL) return false;
    if (acu->osdp3_crypto.aes256_gcm_decrypt == NULL) return false;
    if (acu->osdp3_crypto.aes256_ecb_encrypt == NULL) return false;
    if (acu->osdp3_crypto.rand_bytes == NULL)      return false;
    return slot->osdp3_scbk_set;
}

/* ---- Step 1: send CHLNG (SCS_21) -------------------------------------- */

osdp_status_t osdp_acu_internal_send_chlng2(osdp_acu_t          *acu,
                                            osdp_acu_pd_slot_t  *slot)
{
    osdp_status_t s = acu->osdp3_crypto.rand_bytes(acu->osdp3_crypto.user,
                                                 slot->osdp3_rnd_a,
                                                 OSDP3_RND_LEN);
    if (s != OSDP_OK) {
        return s;
    }
    s = send_osdp3_cmd(acu, slot, OSDP_SCS_21, OSDP_CMD_CHLNG,
                     slot->osdp3_rnd_a, OSDP3_RND_LEN);
    if (s != OSDP_OK) {
        return s;
    }
    slot->osdp3_phase = OSDP_ACU_SC_AWAITING_CCRYPT;
    return OSDP_OK;
}

/* ---- Step 2: handle CCRYPT (SCS_22), send SCRYPT (SCS_23) ------------- */

void osdp_acu_internal_handle_ccrypt2(osdp_acu_t          *acu,
                                      osdp_acu_pd_slot_t  *slot,
                                      const osdp_frame_t  *frame)
{
    if (frame->sequence != slot->pending_seq) {
        return;  /* stale */
    }
    if (frame->code != OSDP_REPLY_CCRYPT ||
        frame->scb_data_len < 1U || frame->scb_data == NULL ||
        frame->scb_data[0] != OSDP3_SELECTOR ||
        frame->payload_len !=
            (OSDP3_CUID_LEN + OSDP3_RND_LEN + OSDP3_CRYPTOGRAM_LEN)) {
        slot->waiting = false;
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }

    const uint8_t *cuid  = &frame->payload[0];
    const uint8_t *rnd_b = &frame->payload[OSDP3_CUID_LEN];
    const uint8_t *got_client =
        &frame->payload[OSDP3_CUID_LEN + OSDP3_RND_LEN];
    (void)memcpy(slot->osdp3_cuid,  cuid,  OSDP3_CUID_LEN);
    (void)memcpy(slot->osdp3_rnd_b, rnd_b, OSDP3_RND_LEN);

    osdp3_session_keys_t keys;
    osdp_status_t s = osdp3_derive_session_keys(
        &acu->osdp3_crypto, slot->osdp3_scbk,
        slot->osdp3_rnd_a, slot->osdp3_rnd_b, &keys);
    if (s != OSDP_OK) {
        slot->waiting = false;
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }

    uint8_t expected_client[OSDP3_CRYPTOGRAM_LEN];
    s = osdp3_client_cryptogram(&acu->osdp3_crypto, keys.s_enc,
                                   slot->osdp3_rnd_a, slot->osdp3_rnd_b,
                                   expected_client);
    if (s != OSDP_OK ||
        memcmp(expected_client, got_client, OSDP3_CRYPTOGRAM_LEN) != 0) {
        slot->waiting = false;
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }

    /* Stash keys for the operational path; session completes on RMAC_I. */
    slot->osdp3_session.keys = keys;

    uint8_t server_crypto[OSDP3_CRYPTOGRAM_LEN];
    s = osdp3_server_cryptogram(&acu->osdp3_crypto, keys.s_enc,
                                   slot->osdp3_rnd_a, slot->osdp3_rnd_b,
                                   server_crypto);
    if (s != OSDP_OK) {
        slot->waiting = false;
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }

    slot->next_seq = advance_sqn(slot->pending_seq);
    slot->waiting  = false;

    s = send_osdp3_cmd(acu, slot, OSDP_SCS_23, OSDP_CMD_SCRYPT,
                     server_crypto, OSDP3_CRYPTOGRAM_LEN);
    if (s != OSDP_OK) {
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }
    slot->osdp3_phase = OSDP_ACU_SC_AWAITING_RMAC_I;
}

/* ---- Step 3: handle RMAC_I (SCS_24), fire ESTABLISHED ---------------- */

void osdp_acu_internal_handle_rmac_i2(osdp_acu_t          *acu,
                                      osdp_acu_pd_slot_t  *slot,
                                      const osdp_frame_t  *frame)
{
    if (frame->sequence != slot->pending_seq) {
        return;  /* stale */
    }
    if (frame->code != OSDP_REPLY_RMAC_I ||
        frame->scb_data_len < 1U || frame->scb_data == NULL ||
        frame->scb_data[0] != OSDP3_STATUS_OK ||
        frame->payload_len != 0U) {
        slot->waiting = false;
        reset_osdp3_handshake(slot, true);
        fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED);
        return;
    }

    /* Seed the shared session: counter 0, cUID for the nonce. */
    (void)memcpy(slot->osdp3_session.cuid, slot->osdp3_cuid, OSDP3_CUID_LEN);
    slot->osdp3_session.counter     = 0;
    slot->osdp3_session.established  = true;
    slot->osdp3_resend_due           = false;

    slot->next_seq = advance_sqn(slot->pending_seq);
    slot->waiting  = false;
    slot->online        = true;
    slot->last_reply_ms = now_ms_or_zero(acu);

    slot->osdp3_phase = OSDP_ACU_SC_ESTABLISHED;
    fire_sc_event(acu, slot->address, OSDP_ACU_SC_EVENT_ESTABLISHED);
}

/* ---- Session termination + operational reply handling ---------------- */

/* Return the slot to IDLE and report which event, if any, that warrants. As
 * in acu_sc.c, it fires nothing itself, so every callback runs with the slot
 * already consistent. */
static bool reset_osdp3_state(osdp_acu_pd_slot_t        *slot,
                              osdp_acu_sc_event_kind_t  *kind)
{
    bool fire = false;
    *kind = OSDP_ACU_SC_EVENT_SESSION_LOST;
    switch (slot->osdp3_phase) {
    case OSDP_ACU_SC_ESTABLISHED:
        fire = true;
        break;
    case OSDP_ACU_SC_AWAITING_CCRYPT:
    case OSDP_ACU_SC_AWAITING_RMAC_I:
        *kind = OSDP_ACU_SC_EVENT_HANDSHAKE_FAILED;
        fire = true;
        break;
    case OSDP_ACU_SC_IDLE:
    default:
        break;
    }

    slot->waiting  = false;
    slot->next_seq = 0U;
    reset_osdp3_handshake(slot, /*clear_session*/ true);
    return fire;
}

void osdp_acu_internal_terminate_osdp3(osdp_acu_t          *acu,
                                     osdp_acu_pd_slot_t  *slot)
{
    if (slot == NULL) return;

    osdp_acu_sc_event_kind_t kind;
    if (reset_osdp3_state(slot, &kind)) {
        fire_sc_event(acu, slot->address, kind);
    }
}

void osdp_acu_internal_terminate_osdp3_on_nak(osdp_acu_t          *acu,
                                            osdp_acu_pd_slot_t  *slot,
                                            const osdp_frame_t  *frame)
{
    if (slot == NULL || frame == NULL) return;

    const uint8_t address  = slot->address;
    const uint8_t cmd_code = slot->pending_code;

    osdp_acu_sc_event_kind_t kind;
    const bool fire = reset_osdp3_state(slot, &kind);

    /* The PD answered, so it is still there. */
    slot->online        = true;
    slot->last_reply_ms = now_ms_or_zero(acu);

    /* The NAK first, so the application knows which command the PD did not
     * act on before it hears that the channel is gone. */
    if (acu->reply_cb != NULL) {
        const osdp_acu_reply_event_t event = {
            .pd_address  = address,
            .cmd_code    = cmd_code,
            .reply_code  = frame->code,
            .payload     = frame->payload,
            .payload_len = frame->payload_len,
        };
        acu->reply_cb(acu->reply_user, &event);
    }
    if (fire) {
        fire_sc_event(acu, address, kind);
    }
}

/* ---- Operational commands --------------------------------------------- */

osdp_status_t osdp_acu_internal_wrap_osdp3_command(osdp_acu_t          *acu,
                                                 osdp_acu_pd_slot_t  *slot,
                                                 const osdp_frame_t  *frame,
                                                 size_t              *written)
{
    /* Wrapping a command advances the counter that both directions draw their
     * nonce from, so by the time a reply is overdue this side is at N+1. The PD
     * is still at N if the command was lost, and has encrypted its reply at N+1
     * if the reply was. Encrypting the resend at N+1 is therefore wrong both
     * ways: unreadable in the first case, and in the second a second message
     * under a spent GCM nonce, which exposes both plaintexts and the
     * authentication key. The frame sent at N, repeated exactly, is right in
     * both: the PD either reads it for the first time or recognises the
     * retransmit and replays its reply (spec 5.9). */
    const uint32_t counter = slot->osdp3_session.counter;
    if (slot->osdp3_resend_due) {
        slot->osdp3_session.counter = counter - 1U;
    }

    const osdp_status_t s = osdp3_wrap_frame(
        &acu->osdp3_crypto, &slot->osdp3_session, frame,
        acu->tx_buf, sizeof(acu->tx_buf), written);
    if (s != OSDP_OK) {
        slot->osdp3_session.counter = counter;
        return s;
    }

    const size_t check_len =
        (frame->integrity == OSDP_INTEGRITY_CRC) ? 2U : 1U;
    const uint8_t *tag = &acu->tx_buf[*written - check_len - OSDP3_TAG_LEN];
    if (!slot->osdp3_resend_due) {
        (void)memcpy(slot->osdp3_sent_tag, tag, OSDP3_TAG_LEN);
        return OSDP_OK;
    }
    if (memcmp(slot->osdp3_sent_tag, tag, OSDP3_TAG_LEN) == 0) {
        slot->osdp3_resend_due = false;
        return OSDP_OK;
    }

    /* A different command under a nonce already used. It must not leave this
     * buffer, and there is no counter value known to be safe for it. */
    (void)memset(acu->tx_buf, 0, *written);
    *written = 0;
    osdp_acu_internal_terminate_osdp3(acu, slot);
    return OSDP_ERR_NOT_SUPPORTED;
}

void osdp_acu_internal_handle_osdp3_reply(osdp_acu_t          *acu,
                                        osdp_acu_pd_slot_t  *slot,
                                        const osdp_frame_t  *frame)
{
    /* A SQN=0 reply during ESTABLISHED is a reset signal (spec 5.9). */
    if (frame->sequence == 0U) {
        osdp_acu_internal_terminate_osdp3(acu, slot);
        return;
    }
    if (!slot->waiting || frame->sequence != slot->pending_seq) {
        return;
    }

    /* GCM-verify + decrypt. The reply code lives inside the ciphertext. */
    uint8_t reply_code = 0;
    uint8_t plaintext[OSDP_ACU_BUF_LEN];
    size_t  plaintext_len = 0;
    osdp_status_t s = osdp3_unwrap_frame(
        &acu->osdp3_crypto, &slot->osdp3_session, frame,
        &reply_code, plaintext, sizeof(plaintext), &plaintext_len);
    if (s != OSDP_OK) {
        /* Auth failure → encryption sync lost; tear down (spec D.1.4). */
        osdp_acu_internal_terminate_osdp3(acu, slot);
        return;
    }

    /* Deliver via the shared path, but with the DECRYPTED reply code
     * (frame->code is a ciphertext byte for SCS_28). */
    osdp_frame_t decoded = *frame;
    decoded.code = reply_code;
    osdp_acu_internal_deliver_reply(acu, slot, &decoded,
                                    plaintext, plaintext_len);
}
