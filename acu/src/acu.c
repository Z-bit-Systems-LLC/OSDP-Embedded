// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "osdp/osdp_acu.h"

#include "acu_internal.h"

#include "osdp/osdp_commands.h"
#include "osdp/osdp_frame.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp_sc.h"
#include "osdp/osdp3.h"

#include <string.h>

/* ---- Internal helpers --------------------------------------------------*/

static osdp_acu_pd_slot_t *find_slot_by_address(osdp_acu_t *acu,
                                                uint8_t address)
{
    for (size_t i = 0; i < acu->pd_count; i++) {
        if (acu->pds[i].in_use && acu->pds[i].address == address) {
            return &acu->pds[i];
        }
    }
    return NULL;
}

static const osdp_acu_pd_slot_t *find_slot_by_address_const(
    const osdp_acu_t *acu, uint8_t address)
{
    for (size_t i = 0; i < acu->pd_count; i++) {
        if (acu->pds[i].in_use && acu->pds[i].address == address) {
            return &acu->pds[i];
        }
    }
    return NULL;
}

/* Sequence number progression per spec 5.9 Table 2: 0, 1, 2, 3, 1, 2, 3,
 * ... — SQN zero used only for the very first command on a fresh slot. */
static uint8_t advance_sqn(uint8_t current)
{
    if (current >= 3U) {
        return 1U;
    }
    return (uint8_t)(current + 1U);
}

static uint32_t now_ms_or_zero(const osdp_acu_t *acu)
{
    if (acu->transport.now_ms == NULL) {
        return 0U;
    }
    return acu->transport.now_ms(acu->transport.user);
}

/* True for osdp_NAK 0x01: the PD received the command with bad check
 * characters and did not act on it (spec Table 47). */
static bool is_bad_check_nak(uint8_t        reply_code,
                             const uint8_t *payload,
                             size_t         payload_len)
{
    return reply_code == OSDP_REPLY_NAK && payload != NULL &&
           payload_len >= 1U && payload[0] == OSDP_NAK_BAD_CHECK;
}

/* True for a reply that says the PD has not acted on the command, so it is
 * still the one outstanding and is resent on the same SQN: osdp_NAK 0x01,
 * or osdp_BUSY (spec 5.4: the ACU may "re-send the same command as it would
 * if the command delivery timed out"). */
static bool command_left_unprocessed(uint8_t        reply_code,
                                     const uint8_t *payload,
                                     size_t         payload_len)
{
    return reply_code == OSDP_REPLY_BUSY ||
           is_bad_check_nak(reply_code, payload, payload_len);
}

/* ---- Reader LED bank ---------------------------------------------------*/

/* Find the bank slot tracking (pd_address, reader_no, led_no), claiming a
 * free one on first sighting. Returns NULL only when every slot is in use. */
static osdp_acu_led_slot_t *acu_led_slot(osdp_acu_t *acu, uint8_t pd_address,
                                         uint8_t reader_no, uint8_t led_no)
{
    osdp_acu_led_slot_t *free_slot = NULL;
    for (size_t i = 0; i < OSDP_ACU_MAX_LEDS; i++) {
        osdp_acu_led_slot_t *s = &acu->leds[i];
        if (s->used && s->pd_address == pd_address &&
            s->reader_no == reader_no && s->led_no == led_no) {
            return s;
        }
        if (!s->used && free_slot == NULL) {
            free_slot = s;
        }
    }
    if (free_slot != NULL) {
        free_slot->used       = true;
        free_slot->pd_address = pd_address;
        free_slot->reader_no  = reader_no;
        free_slot->led_no     = led_no;
        free_slot->last_color = OSDP_LED_BLACK;
        osdp_led_init(&free_slot->state);
    }
    return free_slot;
}

/* Recompute every tracked LED's resolved colour at `now` and fire the
 * change callback for any that flipped since the last report. */
static void acu_led_refresh(osdp_acu_t *acu, uint32_t now)
{
    if (acu->led_cb == NULL) {
        return;
    }
    for (size_t i = 0; i < OSDP_ACU_MAX_LEDS; i++) {
        osdp_acu_led_slot_t *s = &acu->leds[i];
        if (!s->used) {
            continue;
        }
        const uint8_t color = osdp_led_color(&s->state, now);
        if (color != s->last_color) {
            s->last_color = color;
            acu->led_cb(acu->led_user, s->pd_address, s->reader_no,
                        s->led_no, color);
        }
    }
}

/* Fold an outbound osdp_LED command (the plaintext the application passed
 * to osdp_acu_send_command) into the bank, then re-resolve so any colour
 * change fires the callback. A no-op for any other command code. */
static void acu_observe_led(osdp_acu_t *acu, uint8_t pd_address,
                            uint8_t cmd_code,
                            const uint8_t *payload, size_t payload_len)
{
    if (cmd_code != OSDP_CMD_LED) {
        return;
    }
    osdp_led_record_t recs[OSDP_ACU_MAX_LEDS];
    size_t n = 0;
    if (osdp_led_decode(payload, payload_len, recs,
                        OSDP_ACU_MAX_LEDS, &n) != OSDP_OK) {
        return;
    }
    const uint32_t now = now_ms_or_zero(acu);
    for (size_t i = 0; i < n; i++) {
        osdp_acu_led_slot_t *s =
            acu_led_slot(acu, pd_address, recs[i].reader_no, recs[i].led_no);
        if (s != NULL) {
            osdp_led_apply(&s->state, &recs[i], now);
        }
    }
    acu_led_refresh(acu, now);
}

/* Find the buzzer slot for (pd_address, reader_no), claiming a free one on
 * first sighting. Returns NULL only when every slot is in use. */
static osdp_acu_buz_slot_t *acu_buz_slot(osdp_acu_t *acu, uint8_t pd_address,
                                         uint8_t reader_no)
{
    osdp_acu_buz_slot_t *free_slot = NULL;
    for (size_t i = 0; i < OSDP_ACU_MAX_BUZZERS; i++) {
        osdp_acu_buz_slot_t *s = &acu->buzzers[i];
        if (s->used && s->pd_address == pd_address &&
            s->reader_no == reader_no) {
            return s;
        }
        if (!s->used && free_slot == NULL) {
            free_slot = s;
        }
    }
    if (free_slot != NULL) {
        free_slot->used          = true;
        free_slot->pd_address    = pd_address;
        free_slot->reader_no     = reader_no;
        free_slot->last_sounding = false;
        osdp_buz_init(&free_slot->state);
    }
    return free_slot;
}

/* Recompute every tracked buzzer's sounding state at `now` and fire the
 * change callback for any that flipped since the last report. */
static void acu_buz_refresh(osdp_acu_t *acu, uint32_t now)
{
    if (acu->buzzer_cb == NULL) {
        return;
    }
    for (size_t i = 0; i < OSDP_ACU_MAX_BUZZERS; i++) {
        osdp_acu_buz_slot_t *s = &acu->buzzers[i];
        if (!s->used) {
            continue;
        }
        const bool sounding = osdp_buz_sounding(&s->state, now);
        if (sounding != s->last_sounding) {
            s->last_sounding = sounding;
            acu->buzzer_cb(acu->buzzer_user, s->pd_address, s->reader_no,
                           sounding, s->state.tone);
        }
    }
}

/* Fold an outbound osdp_BUZ into the bank, then re-resolve so any sounding
 * change fires the callback. A no-op for any other command code. */
static void acu_observe_buzzer(osdp_acu_t *acu, uint8_t pd_address,
                               uint8_t cmd_code,
                               const uint8_t *payload, size_t payload_len)
{
    if (cmd_code != OSDP_CMD_BUZ) {
        return;
    }
    osdp_buz_cmd_t buz;
    if (osdp_buz_decode(payload, payload_len, &buz) != OSDP_OK) {
        return;
    }
    const uint32_t now = now_ms_or_zero(acu);
    osdp_acu_buz_slot_t *s = acu_buz_slot(acu, pd_address, buz.reader_no);
    if (s != NULL) {
        osdp_buz_apply(&s->state, &buz, now);
    }
    acu_buz_refresh(acu, now);
}

/* ---- Reply ingestion ---------------------------------------------------*/

void osdp_acu_internal_deliver_reply(osdp_acu_t           *acu,
                                     osdp_acu_pd_slot_t   *slot,
                                     const osdp_frame_t   *frame,
                                     const uint8_t        *payload,
                                     size_t                payload_len)
{
    slot->online        = true;
    slot->last_reply_ms = now_ms_or_zero(acu);
    const uint8_t cmd_code = slot->pending_code;
    slot->waiting   = false;
    /* A reply acknowledges the command, so the next one takes the next SQN
     * (spec 5.9 Table 2) — except osdp_NAK 0x01 and osdp_BUSY. Both say the
     * PD never acted on the command (damaged on the wire; no resource free
     * to take it), and the resend goes out on the SAME SQN, as after a
     * timeout (spec 7.1 and 5.8 for the NAK, 5.4 for BUSY). Moving on would
     * tell the PD its last reply was received and ask it to treat the resend
     * as a new command, which a PD policing the sequence answers with
     * NAK 0x04. */
    slot->next_seq  = command_left_unprocessed(frame->code, payload,
                                               payload_len)
                          ? slot->pending_seq
                          : advance_sqn(slot->pending_seq);

    if (acu->reply_cb != NULL) {
        const osdp_acu_reply_event_t event = {
            .pd_address  = frame->address,
            .cmd_code    = cmd_code,
            .reply_code  = frame->code,
            .payload     = payload,
            .payload_len = payload_len,
        };
        acu->reply_cb(acu->reply_user, &event);
    }
}

static bool awaiting_handshake_reply(osdp_acu_sc_phase_t phase)
{
    return phase == OSDP_ACU_SC_AWAITING_CCRYPT ||
           phase == OSDP_ACU_SC_AWAITING_RMAC_I;
}

/* End the session or handshake `frame` has just closed, on whichever channel
 * version the slot is using — starting a handshake on one idles the other, so
 * at most one is live. `answers_pending` is true when the frame is a NAK to
 * the outstanding command, which the application then hears about first. */
static void end_secure_channel(osdp_acu_t          *acu,
                               osdp_acu_pd_slot_t  *slot,
                               const osdp_frame_t  *frame,
                               bool                 answers_pending)
{
    if (slot->osdp3_phase != OSDP_ACU_SC_IDLE) {
        if (answers_pending) {
            osdp_acu_internal_terminate_osdp3_on_nak(acu, slot, frame);
        } else {
            osdp_acu_internal_terminate_osdp3(acu, slot);
        }
        return;
    }
    if (answers_pending) {
        osdp_acu_internal_terminate_sc_on_nak(acu, slot, frame);
    } else {
        osdp_acu_internal_terminate_sc(acu, slot);
    }
}

static void process_reply(osdp_acu_t *acu, const osdp_frame_t *frame)
{
    /* Reply must be addressed to a registered PD. */
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, frame->address);
    if (slot == NULL) {
        return;
    }

    /* osdp_BUSY (spec 7.19): the PD could not take the command yet. It is
     * handled ahead of the SQN-zero and plaintext checks below because it
     * meets both — and is exempt from both:
     *
     *   - "The sequence number of this reply will always be set to 0", and
     *     5.9 reads SQN zero as a reset request "except during osdp_BUSY".
     *     Matching it against pending_seq instead would drop every BUSY to a
     *     command on SQN 1..3, leaving the application a reply timeout.
     *   - It is sent "outside the secure channel and should not influence
     *     the secured messages that are sent before or after", and D.1.4
     *     lets it through unsecured. So no phase of the handshake or the
     *     session changes, and the MAC chain is untouched: a resend on the
     *     kept SQN wraps to the same bytes, the command "in its original
     *     form" that 7.19 asks the ACU to repeat. OSDP 3 differs: the PD
     *     verified the command before declining it, so both counters have
     *     moved on and the resend is encrypted under the next one.
     *
     * The command's own SQN is also accepted, from a PD that echoes it. A BUSY
     * when nothing is outstanding answers nothing and is dropped — not
     * treated as the reset an SQN-zero reply would otherwise be. */
    if (frame->code == OSDP_REPLY_BUSY) {
        if (slot->waiting &&
            (frame->sequence == 0U || frame->sequence == slot->pending_seq)) {
            osdp_acu_internal_deliver_reply(acu, slot, frame, frame->payload,
                                            frame->payload_len);
        }
        return;
    }

    /* A NAK that answers the outstanding command: on its SQN, or on SQN
     * zero, the form spec D.6 gives a PD that resets the connection as it
     * refuses (NAK 0x01 for a command damaged on the wire, 0x06 for a
     * session it no longer trusts). Either way the PD did not act on the
     * command. When such a NAK also ends the secure channel or the
     * handshake, it still reaches reply_cb — ahead of the SC event — so the
     * application learns which command to send again once the channel is
     * back, instead of the command silently vanishing with the session. */
    const bool nak_to_pending =
        slot->waiting && frame->code == OSDP_REPLY_NAK &&
        (frame->sequence == slot->pending_seq || frame->sequence == 0U);

    /* The two rules below are the same for either channel version. */
    const bool channel_up = slot->sc_phase    == OSDP_ACU_SC_ESTABLISHED ||
                            slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED;

    /* Spec 5.9: "a PD may respond with SQN zero to indicate the ACU
     * shall reset the sequence including clearing any secure channel
     * session that is currently active." A SQN=0 reply during an
     * ESTABLISHED session is a session-reset signal; tear down. We
     * gate on ESTABLISHED so the handshake's own SQN=0 echo (CHLNG
     * → CCRYPT, both at SQN=0 on a fresh slot) doesn't loop back as
     * a reset. */
    if (frame->sequence == 0U && channel_up) {
        end_secure_channel(acu, slot, frame, nak_to_pending);
        return;
    }

    /* Spec D.1.4: once the secure channel is established, a non-BUSY
     * plaintext reply terminates the session. The PD is misbehaving
     * (or the session got out of sync); reset and let the application
     * re-handshake. BUSY, the exemption, was handled above. */
    if (channel_up) {
        end_secure_channel(acu, slot, frame, nak_to_pending);
        return;
    }

    /* A NAK to osdp_CHLNG or osdp_SCRYPT ends the handshake: a PD holding
     * a different key refuses CHLNG (typically NAK 0x06), one without
     * Secure Channel does not know the command (0x03), one without this
     * version of it refuses the security block (0x05), and either way no
     * CCRYPT / RMAC_I is coming. Without this the NAK reached reply_cb and
     * the slot sat in AWAITING_* with no HANDSHAKE_FAILED, which an
     * application waiting on sc_event_cb never sees end — the offline timer
     * that would eventually fire it is refreshed by every reply the PD
     * gives in the meantime. The pending_code check keeps a NAK to a
     * plaintext command sent after a handshake step timed out from being
     * mistaken for a refusal of the handshake. */
    if (nak_to_pending &&
        (awaiting_handshake_reply(slot->sc_phase) ||
         awaiting_handshake_reply(slot->osdp3_phase)) &&
        (slot->pending_code == OSDP_CMD_CHLNG ||
         slot->pending_code == OSDP_CMD_SCRYPT)) {
        end_secure_channel(acu, slot, frame, nak_to_pending);
        return;
    }

    /* If we are not waiting for a reply from this PD, the reply is
     * unsolicited or stale — drop it. */
    if (!slot->waiting) {
        return;
    }

    /* Sequence number must match the command we sent. */
    if (frame->sequence != slot->pending_seq) {
        return;
    }

    osdp_acu_internal_deliver_reply(acu, slot, frame,
                                    frame->payload, frame->payload_len);
}

/* ---- Timeout / online tracking ----------------------------------------*/

static void scan_timeouts_and_offline(osdp_acu_t *acu)
{
    if (acu->transport.now_ms == NULL) {
        return;
    }
    const uint32_t now = acu->transport.now_ms(acu->transport.user);

    for (size_t i = 0; i < acu->pd_count; i++) {
        osdp_acu_pd_slot_t *slot = &acu->pds[i];
        if (!slot->in_use) {
            continue;
        }

        /* Reply timeout. */
        if (slot->waiting) {
            const uint32_t elapsed = now - slot->pending_sent_ms;
            if (elapsed > OSDP_ACU_REPLY_TIMEOUT_MS) {
                const uint8_t addr = slot->address;
                const uint8_t code = slot->pending_code;
                const uint8_t seq  = slot->pending_seq;
                slot->waiting = false;
                /* Per spec retry semantics: keep next_seq pointing at
                 * the same SQN so the caller's retry uses it. */
                slot->next_seq = seq;
                slot->osdp3_resend_due =
                    slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED;
                if (acu->timeout_cb != NULL) {
                    const osdp_acu_timeout_event_t event = {
                        .pd_address = addr,
                        .cmd_code   = code,
                        .cmd_seq    = seq,
                    };
                    acu->timeout_cb(acu->timeout_user, &event);
                }
            }
        }

        /* Online window. Spec 5.7: a PD that hasn't responded for
         * OSDP_ACU_OFFLINE_TIMEOUT_MS is considered offline. If a
         * Secure Channel session was active, that session also
         * terminates — encryption synchronization can't be assumed
         * after a multi-second silence — and we fire SESSION_LOST
         * (or HANDSHAKE_FAILED, if the slot was mid-handshake when
         * the line went silent) so the application knows to re-
         * initialize before resuming traffic. */
        if (slot->online) {
            const uint32_t since = now - slot->last_reply_ms;
            if (since > OSDP_ACU_OFFLINE_TIMEOUT_MS) {
                slot->online = false;
                if (slot->sc_phase != OSDP_ACU_SC_IDLE) {
                    osdp_acu_internal_terminate_sc(acu, slot);
                }
                if (slot->osdp3_phase != OSDP_ACU_SC_IDLE) {
                    osdp_acu_internal_terminate_osdp3(acu, slot);
                }
            }
        }
    }
}

/* ---- API ---------------------------------------------------------------*/

void osdp_acu_init(osdp_acu_t          *acu,
                   osdp_acu_pd_slot_t  *pd_slots,
                   size_t               pd_count)
{
    if (acu == NULL) {
        return;
    }
    (void)memset(acu, 0, sizeof(*acu));
    acu->pds       = pd_slots;
    acu->pd_count  = (pd_slots != NULL) ? pd_count : 0U;
    acu->integrity = OSDP_INTEGRITY_CRC;
    osdp_stream_init(&acu->rx);
    if (acu->pds != NULL) {
        (void)memset(acu->pds, 0, sizeof(*acu->pds) * acu->pd_count);
    }
}

void osdp_acu_set_transport(osdp_acu_t *acu,
                            const osdp_acu_transport_t *transport)
{
    if (acu == NULL || transport == NULL) {
        return;
    }
    acu->transport = *transport;
}

void osdp_acu_set_reply_handler(osdp_acu_t *acu,
                                osdp_acu_reply_cb cb, void *user)
{
    if (acu == NULL) {
        return;
    }
    acu->reply_cb   = cb;
    acu->reply_user = user;
}

void osdp_acu_set_timeout_handler(osdp_acu_t *acu,
                                  osdp_acu_timeout_cb cb, void *user)
{
    if (acu == NULL) {
        return;
    }
    acu->timeout_cb   = cb;
    acu->timeout_user = user;
}

void osdp_acu_set_integrity(osdp_acu_t *acu, osdp_integrity_t integrity)
{
    if (acu == NULL) {
        return;
    }
    acu->integrity = integrity;
}

osdp_status_t osdp_acu_register_pd(osdp_acu_t *acu,
                                   size_t      slot_index,
                                   uint8_t     pd_address)
{
    if (acu == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (slot_index >= acu->pd_count) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (pd_address > OSDP_BROADCAST_ADDR) {
        return OSDP_ERR_INVALID_ARG;
    }
    osdp_acu_pd_slot_t *slot = &acu->pds[slot_index];
    (void)memset(slot, 0, sizeof(*slot));
    slot->in_use   = true;
    slot->address  = pd_address;
    slot->next_seq = 0U;       /* spec: first command on a fresh PD = 0 */
    return OSDP_OK;
}

osdp_status_t osdp_acu_send_command(osdp_acu_t    *acu,
                                    uint8_t        pd_address,
                                    uint8_t        cmd_code,
                                    const uint8_t *payload,
                                    size_t         payload_len)
{
    if (acu == NULL || (payload_len > 0 && payload == NULL)) {
        return OSDP_ERR_INVALID_ARG;
    }
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (slot->waiting) {
        return OSDP_ERR_NOT_SUPPORTED;  /* one outstanding cmd per PD */
    }
    if (acu->transport.write == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }

    osdp_frame_t frame = {0};
    frame.address     = pd_address;
    frame.reply       = false;
    frame.sequence    = (uint8_t)(slot->next_seq & 0x03U);
    frame.integrity   = acu->integrity;
    frame.code        = cmd_code;
    frame.payload     = payload;
    frame.payload_len = payload_len;

    size_t written = 0;
    osdp_status_t br;

    /* Once Secure Channel is established for this slot, every command
     * is automatically wrapped — no per-command opt-in. We pick the
     * command-direction encrypted variant (SCS_17); `osdp_sc_wrap_frame`
     * coerces to SCS_15 for empty payloads (project convention from
     * spec D.1.4) and would coerce the other way too if a caller
     * passed SCS_15 with data. */
    if (slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED) {
        /* OSDP 3: always the encrypted command variant (SCS_27); the
         * command/reply code is encrypted with the data. */
        frame.has_scb    = true;
        frame.scb_length = OSDP_SCB_MIN_LEN;
        frame.scb_type   = OSDP_SCS_27;
        br = osdp_acu_internal_wrap_osdp3_command(acu, slot, &frame,
                                                &written);
    } else if (slot->sc_phase == OSDP_ACU_SC_ESTABLISHED) {
        frame.has_scb     = true;
        frame.scb_length  = OSDP_SCB_MIN_LEN;
        frame.scb_type    = OSDP_SCS_17;
        br = osdp_sc_wrap_frame(&acu->sc_crypto, &slot->sc_session,
                                &frame, acu->tx_buf, sizeof(acu->tx_buf),
                                &written);
    } else {
        br = osdp_frame_build(&frame, acu->tx_buf,
                              sizeof(acu->tx_buf), &written);
    }
    if (br != OSDP_OK) {
        return br;
    }
    const int tx = acu->transport.write(acu->transport.user,
                                        acu->tx_buf, written);
    if (tx < 0 || (size_t)tx != written) {
        /* Some of the frame may be on the wire, so under OSDP 3 its nonce
         * counts as used and only the same frame may follow. */
        slot->osdp3_resend_due = slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED;
        return OSDP_ERR_NOT_SUPPORTED;  /* short write — TX layer issue */
    }

    slot->waiting        = true;
    slot->pending_seq    = frame.sequence;
    slot->pending_code   = cmd_code;
    slot->pending_sent_ms = now_ms_or_zero(acu);

    /* The command is on the wire — mirror any osdp_LED into the local LED
     * bank so the ACU's colour query / change callback reflect what it
     * just told the reader to display, and surface any osdp_BUZ as a beep
     * event. */
    acu_observe_led(acu, pd_address, cmd_code, payload, payload_len);
    acu_observe_buzzer(acu, pd_address, cmd_code, payload, payload_len);
    return OSDP_OK;
}

/* Spec 5.8: abort a receive that has stalled mid-frame. Call after draining
 * osdp_stream_next, so anything the decoder still holds is by definition an
 * incomplete frame. The PD-side twin is check_interchar_timeout in pd/src/pd.c
 * and the reasoning is identical; only the direction differs — here it is a
 * PD's reply that stopped arriving.
 *
 * Without this, a truncated reply's bytes sit in the decoder indefinitely: the
 * reply timeout fires and clears slot->waiting, but nothing empties acu->rx,
 * so the application's retry produces a reply that gets decoded onto the stale
 * prefix and fails its CRC. Every subsequent retry meets the same
 * misalignment, which is the same trap the PD side had.
 *
 * The elapsed time is measured from the last change in the buffered count, not
 * from the last tick — a reply arriving slowly but steadily keeps refreshing
 * the deadline, while one that stops advancing trips it. Without a now_ms
 * clock there is nothing to measure, so the abort never fires and the decoder
 * behaves as it always did. */
static void check_interchar_timeout(osdp_acu_t *acu)
{
    const size_t pending = osdp_stream_pending(&acu->rx);

    if (pending == 0) {
        acu->rx_partial_len = 0;
        return;
    }
    if (acu->transport.now_ms == NULL) {
        return;
    }

    const uint32_t now = acu->transport.now_ms(acu->transport.user);

    if (pending != acu->rx_partial_len) {
        /* Progress since the last look — restart the clock. */
        acu->rx_partial_len = pending;
        acu->rx_partial_ms  = now;
        return;
    }

    /* Unsigned subtraction wraps cleanly modulo 2^32, as in the offline
     * check, so a monotonic-clock wraparound cannot fake an expiry. */
    if ((now - acu->rx_partial_ms) >= OSDP_ACU_INTERCHAR_TIMEOUT_MS) {
        osdp_stream_reset(&acu->rx);
        acu->rx_partial_len = 0;
    }
}

void osdp_acu_tick(osdp_acu_t *acu)
{
    if (acu == NULL || acu->transport.read == NULL) {
        return;
    }

    /* Examine timeouts before consuming new bytes — a reply that
     * arrives during this tick won't undo the timeout decision (we
     * already missed the deadline). */
    scan_timeouts_and_offline(acu);

    /* Keep reading until the transport reports nothing left. A short read is
     * not evidence that the transport is drained — on a UART it usually means
     * only that the rest of the frame has yet to clock in, and on a batching
     * transport it is the normal shape of a delivery. Stopping there leaves
     * bytes in the driver's queue for a whole tick, which the inter-character
     * check below would then read as a stalled receive.
     *
     * Bounded at one stream buffer's worth per tick: past that the decoder is
     * overwriting its own oldest bytes, so further reading in this tick cannot
     * produce a frame it has not already been given — and the bound is what
     * stops a transport that never runs dry from spinning here forever. */
    uint8_t chunk[128];
    size_t  drained = 0;
    for (;;) {
        const int n = acu->transport.read(acu->transport.user,
                                          chunk, sizeof(chunk));
        if (n <= 0) {
            break;
        }
        (void)osdp_stream_feed(&acu->rx, chunk, (size_t)n);
        drained += (size_t)n;
        if (drained >= OSDP_STREAM_BUFFER_LEN) {
            break;
        }
    }

    for (;;) {
        osdp_frame_t frame;
        const osdp_status_t r = osdp_stream_next(&acu->rx, &frame);
        if (r == OSDP_ERR_TRUNCATED) {
            break;
        }
        if (r != OSDP_OK) {
            continue;  /* stream advanced past a bad frame */
        }
        /* ACU only consumes replies. */
        if (!frame.reply) {
            continue;
        }

        /* Route SCB-bearing replies. The SC handshake replies (SCS_12
         * CCRYPT, SCS_14 RMAC_I) are consumed internally and never
         * surface in the application's reply_cb. Operational SC
         * replies (SCS_16, SCS_18) are unwrapped and the plaintext
         * delivered through the normal reply_cb path. */
        if (frame.has_scb) {
            osdp_acu_pd_slot_t *slot = find_slot_by_address(acu,
                                                            frame.address);
            if (slot == NULL) continue;
            switch (frame.scb_type) {
            case OSDP_SCS_12:
                if (slot->sc_phase == OSDP_ACU_SC_AWAITING_CCRYPT) {
                    osdp_acu_internal_handle_ccrypt(acu, slot, &frame);
                }
                break;
            case OSDP_SCS_14:
                if (slot->sc_phase == OSDP_ACU_SC_AWAITING_RMAC_I) {
                    osdp_acu_internal_handle_rmac_i(acu, slot, &frame);
                }
                break;
            case OSDP_SCS_16:
            case OSDP_SCS_18:
                if (slot->sc_phase == OSDP_ACU_SC_ESTABLISHED) {
                    osdp_acu_internal_handle_sc_reply(acu, slot, &frame);
                }
                break;
            /* OSDP 3 (SCS_22..28), routed by osdp3_phase. */
            case OSDP_SCS_22:
                if (slot->osdp3_phase == OSDP_ACU_SC_AWAITING_CCRYPT) {
                    osdp_acu_internal_handle_ccrypt2(acu, slot, &frame);
                }
                break;
            case OSDP_SCS_24:
                if (slot->osdp3_phase == OSDP_ACU_SC_AWAITING_RMAC_I) {
                    osdp_acu_internal_handle_rmac_i2(acu, slot, &frame);
                }
                break;
            case OSDP_SCS_26:
            case OSDP_SCS_28:
                if (slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED) {
                    osdp_acu_internal_handle_osdp3_reply(acu, slot, &frame);
                }
                break;
            default:
                break;
            }
            continue;
        }
        process_reply(acu, &frame);
    }

    /* Spec 5.8. Anything the decoder still holds at this point is an
     * incomplete frame — the loop above ran until it said OSDP_ERR_TRUNCATED.
     * If that residue stops growing for the timeout, the PD stopped mid-reply
     * and the receive is aborted so the decoder resynchronizes on the next
     * SOM instead of decoding the retry across the boundary. */
    check_interchar_timeout(acu);

    /* Re-resolve the LED + buzzer banks so time-driven changes (LED timer
     * expiry / flash, buzzer beep/silence edges) reach the change callbacks
     * even on ticks with no outbound command. No-op without a now_ms clock. */
    const uint32_t now = now_ms_or_zero(acu);
    acu_led_refresh(acu, now);
    acu_buz_refresh(acu, now);
}

bool osdp_acu_is_pd_online(const osdp_acu_t *acu, uint8_t pd_address)
{
    if (acu == NULL) {
        return false;
    }
    const osdp_acu_pd_slot_t *slot = find_slot_by_address_const(acu,
                                                                pd_address);
    return slot != NULL && slot->online;
}

bool osdp_acu_is_pd_busy(const osdp_acu_t *acu, uint8_t pd_address)
{
    if (acu == NULL) {
        return false;
    }
    const osdp_acu_pd_slot_t *slot = find_slot_by_address_const(acu,
                                                                pd_address);
    return slot != NULL && slot->waiting;
}

/* ---- Reader LED observation --------------------------------------------*/

void osdp_acu_set_led_handler(osdp_acu_t *acu, osdp_acu_led_cb cb, void *user)
{
    if (acu == NULL) {
        return;
    }
    acu->led_cb   = cb;
    acu->led_user = user;
}

void osdp_acu_set_buzzer_handler(osdp_acu_t *acu, osdp_acu_buzzer_cb cb,
                                 void *user)
{
    if (acu == NULL) {
        return;
    }
    acu->buzzer_cb   = cb;
    acu->buzzer_user = user;
}

bool osdp_acu_buzzer_sounding(const osdp_acu_t *acu, uint8_t pd_address,
                             uint8_t reader_no)
{
    if (acu == NULL) {
        return false;
    }
    const uint32_t now = now_ms_or_zero(acu);
    for (size_t i = 0; i < OSDP_ACU_MAX_BUZZERS; i++) {
        const osdp_acu_buz_slot_t *s = &acu->buzzers[i];
        if (s->used && s->pd_address == pd_address &&
            s->reader_no == reader_no) {
            return osdp_buz_sounding(&s->state, now);
        }
    }
    return false;
}

uint8_t osdp_acu_led_color(const osdp_acu_t *acu, uint8_t pd_address,
                           uint8_t reader_no, uint8_t led_no)
{
    if (acu == NULL) {
        return OSDP_LED_BLACK;
    }
    const uint32_t now = now_ms_or_zero(acu);
    for (size_t i = 0; i < OSDP_ACU_MAX_LEDS; i++) {
        const osdp_acu_led_slot_t *s = &acu->leds[i];
        if (s->used && s->pd_address == pd_address &&
            s->reader_no == reader_no && s->led_no == led_no) {
            return osdp_led_color(&s->state, now);
        }
    }
    return OSDP_LED_BLACK;
}

/* ---- Secure Channel API -------------------------------------------------*/

void osdp_acu_set_sc_crypto(osdp_acu_t              *acu,
                            const osdp_sc_crypto_t  *crypto)
{
    if (acu == NULL || crypto == NULL) {
        return;
    }
    acu->sc_crypto     = *crypto;
    acu->sc_crypto_set = true;
}

osdp_status_t osdp_acu_set_pd_scbk(osdp_acu_t   *acu,
                                   uint8_t       pd_address,
                                   const uint8_t scbk[OSDP_SC_KEY_LEN])
{
    if (acu == NULL || scbk == NULL) return OSDP_ERR_INVALID_ARG;
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) return OSDP_ERR_INVALID_ARG;
    (void)memcpy(slot->scbk, scbk, OSDP_SC_KEY_LEN);
    slot->scbk_set = true;
    return OSDP_OK;
}

osdp_status_t osdp_acu_set_pd_scbk_d(osdp_acu_t   *acu,
                                     uint8_t       pd_address,
                                     const uint8_t scbk_d[OSDP_SC_KEY_LEN])
{
    if (acu == NULL || scbk_d == NULL) return OSDP_ERR_INVALID_ARG;
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) return OSDP_ERR_INVALID_ARG;
    (void)memcpy(slot->scbk_d, scbk_d, OSDP_SC_KEY_LEN);
    slot->scbk_d_set = true;
    return OSDP_OK;
}

void osdp_acu_set_sc_event_handler(osdp_acu_t           *acu,
                                   osdp_acu_sc_event_cb  cb,
                                   void                 *user)
{
    if (acu == NULL) return;
    acu->sc_event_cb   = cb;
    acu->sc_event_user = user;
}

osdp_status_t osdp_acu_start_sc_handshake(osdp_acu_t *acu,
                                          uint8_t     pd_address,
                                          bool        use_default_key)
{
    if (acu == NULL) return OSDP_ERR_INVALID_ARG;
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) return OSDP_ERR_INVALID_ARG;
    if (acu->transport.write == NULL) return OSDP_ERR_INVALID_ARG;
    if (!osdp_acu_internal_sc_configured(acu, slot, use_default_key)) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (slot->waiting) {
        return OSDP_ERR_NOT_SUPPORTED;
    }
    /* Reset any prior session state — we're starting fresh. */
    osdp_sc_session_init(&slot->sc_session);
    slot->sc_phase    = OSDP_ACU_SC_IDLE;
    slot->osdp3_phase = OSDP_ACU_SC_IDLE;

    return osdp_acu_internal_send_chlng(acu, slot, use_default_key);
}

bool osdp_acu_is_pd_sc_established(const osdp_acu_t *acu,
                                   uint8_t           pd_address)
{
    if (acu == NULL) return false;
    const osdp_acu_pd_slot_t *slot = find_slot_by_address_const(acu,
                                                                pd_address);
    return slot != NULL && slot->sc_phase == OSDP_ACU_SC_ESTABLISHED;
}

/* ---- OSDP 3 API ----------------------------------------------*/

void osdp_acu_set_osdp3_crypto(osdp_acu_t               *acu,
                             const osdp3_crypto_t  *crypto)
{
    if (acu == NULL || crypto == NULL) {
        return;
    }
    acu->osdp3_crypto     = *crypto;
    acu->osdp3_crypto_set = true;
}

osdp_status_t osdp_acu_set_pd_osdp3_scbk(osdp_acu_t   *acu,
                                       uint8_t       pd_address,
                                       const uint8_t scbk[OSDP3_KEY_LEN])
{
    if (acu == NULL || scbk == NULL) return OSDP_ERR_INVALID_ARG;
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) return OSDP_ERR_INVALID_ARG;
    (void)memcpy(slot->osdp3_scbk, scbk, OSDP3_KEY_LEN);
    slot->osdp3_scbk_set = true;
    return OSDP_OK;
}

osdp_status_t osdp_acu_start_osdp3_handshake(osdp_acu_t *acu,
                                           uint8_t     pd_address)
{
    if (acu == NULL) return OSDP_ERR_INVALID_ARG;
    osdp_acu_pd_slot_t *slot = find_slot_by_address(acu, pd_address);
    if (slot == NULL) return OSDP_ERR_INVALID_ARG;
    if (acu->transport.write == NULL) return OSDP_ERR_INVALID_ARG;
    if (!osdp_acu_internal_osdp3_configured(acu, slot)) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (slot->waiting) {
        return OSDP_ERR_NOT_SUPPORTED;
    }
    osdp3_session_init(&slot->osdp3_session);
    slot->osdp3_phase = OSDP_ACU_SC_IDLE;
    slot->sc_phase    = OSDP_ACU_SC_IDLE;

    return osdp_acu_internal_send_chlng2(acu, slot);
}

bool osdp_acu_is_pd_osdp3_established(const osdp_acu_t *acu,
                                   uint8_t           pd_address)
{
    if (acu == NULL) return false;
    const osdp_acu_pd_slot_t *slot = find_slot_by_address_const(acu,
                                                                pd_address);
    return slot != NULL && slot->osdp3_phase == OSDP_ACU_SC_ESTABLISHED;
}
