// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#ifndef OSDP_ACU_INTERNAL_H
#define OSDP_ACU_INTERNAL_H

/* Cross-file declarations private to the osdp::acu library. Not part
 * of the public API. */

#include "osdp/osdp_acu.h"
#include "osdp/osdp_frame.h"

#include <stdbool.h>

/* Whether `slot` has the configuration needed to start an SC
 * handshake using the requested key mode. */
bool osdp_acu_internal_sc_configured(const osdp_acu_t          *acu,
                                     const osdp_acu_pd_slot_t  *slot,
                                     bool                       use_default_key);

/* Build CHLNG into acu->tx_buf and write it to the transport. On
 * success, populates slot->sc_phase = AWAITING_CCRYPT, slot->sc_rnd_a,
 * slot->sc_key_selector, slot->next_seq, slot->waiting, etc. The
 * caller is osdp_acu_start_sc_handshake. */
osdp_status_t osdp_acu_internal_send_chlng(osdp_acu_t          *acu,
                                           osdp_acu_pd_slot_t  *slot,
                                           bool                 use_default_key);

/* Consume an inbound CCRYPT (SCS_12) reply for the given PD slot,
 * validate the Client Cryptogram, and (on success) build + send
 * SCRYPT advancing the slot to AWAITING_RMAC_I. On any cryptographic
 * failure fires the application's sc_event_cb with HANDSHAKE_FAILED
 * and resets the slot to IDLE. */
void osdp_acu_internal_handle_ccrypt(osdp_acu_t          *acu,
                                     osdp_acu_pd_slot_t  *slot,
                                     const osdp_frame_t  *frame);

/* Consume an inbound RMAC_I (SCS_14) reply, validate the Initial
 * R-MAC, and on success transition the slot to ESTABLISHED with the
 * session keys + rolling MAC chain seeded. Fires sc_event_cb with
 * either ESTABLISHED or HANDSHAKE_FAILED. */
void osdp_acu_internal_handle_rmac_i(osdp_acu_t          *acu,
                                     osdp_acu_pd_slot_t  *slot,
                                     const osdp_frame_t  *frame);

/* Tear down an established session: clear sc_session.established,
 * reset sc_phase to IDLE, clear the SQN cache, and fire
 * OSDP_ACU_SC_EVENT_SESSION_LOST for the application. Used both on
 * inbound MAC failures and on plain replies arriving while SC is
 * active (spec D.1.4). */
void osdp_acu_internal_terminate_sc(osdp_acu_t          *acu,
                                    osdp_acu_pd_slot_t  *slot);

/* As osdp_acu_internal_terminate_sc, for a plaintext osdp_NAK that answers
 * the slot's outstanding command and ends its session or handshake: resets
 * the slot, hands the NAK to reply_cb with the command it answers, then fires
 * SESSION_LOST or HANDSHAKE_FAILED. The caller has established that `frame`
 * is such a NAK. */
void osdp_acu_internal_terminate_sc_on_nak(osdp_acu_t          *acu,
                                           osdp_acu_pd_slot_t  *slot,
                                           const osdp_frame_t  *frame);

/* Handle an inbound SCS_16 / SCS_18 reply for a slot whose session
 * is ESTABLISHED. Verifies the MAC, decrypts (for SCS_18), and
 * delivers the plaintext payload through the application's
 * reply_cb just like a non-SC reply. On MAC verification failure,
 * tears down the session via osdp_acu_internal_terminate_sc. */
void osdp_acu_internal_handle_sc_reply(osdp_acu_t          *acu,
                                       osdp_acu_pd_slot_t  *slot,
                                       const osdp_frame_t  *frame);

/* Shared between the plaintext and SC-unwrapped reply paths in acu.c
 * and acu_sc.c. Mark the PD online, advance the slot's SQN past the
 * just-replied command (except after osdp_NAK 0x01 or osdp_BUSY, whose
 * resend reuses the SQN), and fire reply_cb with the supplied
 * (plaintext) payload bytes. The caller has already validated SQN
 * and any MAC/payload-decryption upstream. */
void osdp_acu_internal_deliver_reply(osdp_acu_t          *acu,
                                     osdp_acu_pd_slot_t  *slot,
                                     const osdp_frame_t  *frame,
                                     const uint8_t       *payload,
                                     size_t               payload_len);

/* ---- OSDP 3 (parallel to the OSDP 2 helpers above) ------------- */

/* Whether the ACU + slot have the OSDP 3 config needed to start a
 * handshake (OSDP 3 crypto vtable with the required callbacks + a per-PD
 * 32-byte SCBK). */
bool osdp_acu_internal_osdp3_configured(const osdp_acu_t          *acu,
                                      const osdp_acu_pd_slot_t  *slot);

/* Build CHLNG (SCS_21) into acu->tx_buf and send it, advancing the
 * slot to AWAITING_CCRYPT. */
osdp_status_t osdp_acu_internal_send_chlng2(osdp_acu_t          *acu,
                                            osdp_acu_pd_slot_t  *slot);

/* Consume CCRYPT (SCS_22): validate the Client Cryptogram, derive
 * keys, send SCRYPT (SCS_23). On failure fires HANDSHAKE_FAILED. */
void osdp_acu_internal_handle_ccrypt2(osdp_acu_t          *acu,
                                      osdp_acu_pd_slot_t  *slot,
                                      const osdp_frame_t  *frame);

/* Consume RMAC_I (SCS_24): check the status byte (0x02 ok / 0xFF fail),
 * seed the session (counter 0, cUID), transition to ESTABLISHED, and
 * fire ESTABLISHED or HANDSHAKE_FAILED. */
void osdp_acu_internal_handle_rmac_i2(osdp_acu_t          *acu,
                                      osdp_acu_pd_slot_t  *slot,
                                      const osdp_frame_t  *frame);

/* Tear down an OSDP 3 session (or abort a handshake), fire the matching
 * event, and reset the slot's OSDP 3 fields to IDLE. */
void osdp_acu_internal_terminate_osdp3(osdp_acu_t          *acu,
                                     osdp_acu_pd_slot_t  *slot);

/* Wrap `frame` as SCS_27 into acu->tx_buf for a slot whose OSDP 3 session is
 * ESTABLISHED. After a timeout (slot->osdp3_resend_due) this reproduces the
 * unanswered frame under its original nonce, and refuses anything else: it
 * ends the session and returns OSDP_ERR_NOT_SUPPORTED with nothing to send. */
osdp_status_t osdp_acu_internal_wrap_osdp3_command(osdp_acu_t          *acu,
                                                 osdp_acu_pd_slot_t  *slot,
                                                 const osdp_frame_t  *frame,
                                                 size_t              *written);

/* The OSDP 3 counterpart of osdp_acu_internal_terminate_sc_on_nak. */
void osdp_acu_internal_terminate_osdp3_on_nak(osdp_acu_t          *acu,
                                            osdp_acu_pd_slot_t  *slot,
                                            const osdp_frame_t  *frame);

/* Handle an inbound SCS_26 / SCS_28 reply on an ESTABLISHED OSDP 3 slot:
 * GCM-verify + decrypt, deliver the plaintext via reply_cb. On auth
 * failure, terminates the session. */
void osdp_acu_internal_handle_osdp3_reply(osdp_acu_t          *acu,
                                        osdp_acu_pd_slot_t  *slot,
                                        const osdp_frame_t  *frame);

#endif /* OSDP_ACU_INTERNAL_H */
