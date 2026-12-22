// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "osdp/osdp_pd.h"

#include "osdp/osdp_commands.h"
#include "osdp/osdp_frame.h"
#include "osdp/osdp_multipart.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp_sc.h"
#include "osdp/osdp3.h"

#include "pd_internal.h"

#include <string.h>

/* ---- Helpers ------------------------------------------------------------*/

/* Build a reply frame in the bound TX buffer and return its length. Mirrors
 * the inbound frame's address (with the reply flag set), sequence
 * number, and integrity mode, per spec section 5.9. */
static osdp_status_t build_reply(osdp_pd_t                *pd,
                                 const osdp_frame_t       *cmd,
                                 const osdp_pd_reply_t    *reply,
                                 size_t                   *out_len)
{
    osdp_frame_t out;
    (void)memset(&out, 0, sizeof(out));
    /* Mirror the inbound destination address (spec 5.9 Note 2). A command
     * addressed to 0x7F (the configuration/broadcast address) is answered at
     * 0x7F + reply flag = 0xFF, not at the PD's own address; a command to the
     * configured address is answered there. cmd->address is the decoded 7-bit
     * value, so this is either pd->address or OSDP_CONFIG_ADDR. */
    out.address     = cmd->address;
    out.reply       = true;
    out.sequence    = cmd->sequence;
    out.integrity   = cmd->integrity;
    /* SCB-bearing replies are deferred to iteration 3 with SC. */
    out.code        = reply->code;
    out.payload     = reply->payload;
    out.payload_len = reply->payload_len;
    return osdp_frame_build(&out, pd->tx, pd->tx_cap, out_len);
}

osdp_status_t osdp_pd_internal_build_busy(osdp_pd_t          *pd,
                                          const osdp_frame_t *cmd,
                                          size_t             *out_len)
{
    if (pd == NULL || cmd == NULL || out_len == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }

    /* Spec 7.19 puts three rules on osdp_BUSY, all of them exceptions to how
     * every other reply is framed, and all three live here so no caller has
     * to remember them:
     *
     *   1. The sequence number is always 0, not the inbound SQN. Mirroring
     *      the command's SQN — which build_reply does for everything else —
     *      would be wrong.
     *   2. It goes out PLAINTEXT even during an established Secure Channel,
     *      and must not advance the MAC chain. So this builds the frame
     *      directly instead of routing through osdp_sc_wrap_frame, and it is
     *      why the SC paths call this rather than framing BUSY themselves.
     *      osdp_BUSY is one of only three replies (with osdp_NAK 0x01 and
     *      0x06) the spec permits outside the SCS format.
     *   3. It must not be cached as the retransmit answer: the ACU repeats
     *      the command in its original form until it gets something else, so
     *      replaying a stale BUSY would answer a command the PD is by then
     *      ready to handle. process_frame honours pd->reply_cacheable. */
    pd->reply_cacheable = false;

    osdp_frame_t out;
    (void)memset(&out, 0, sizeof(out));
    out.address     = cmd->address;   /* mirror, as elsewhere (5.9 Note 2) */
    out.reply       = true;
    out.sequence    = 0;              /* rule 1 */
    out.integrity   = cmd->integrity;
    out.code        = OSDP_REPLY_BUSY;
    out.payload     = NULL;
    out.payload_len = 0;              /* Table 62: DATA omitted */
    return osdp_frame_build(&out, pd->tx, pd->tx_cap, out_len);
}

/* Build a NAK reply with the given error code into the bound TX buffer. */
static osdp_status_t build_nak(osdp_pd_t          *pd,
                               const osdp_frame_t *cmd,
                               uint8_t             error_code,
                               size_t             *out_len)
{
    const osdp_pd_reply_t reply = {
        .code        = OSDP_REPLY_NAK,
        .payload     = &error_code,
        .payload_len = 1,
    };
    return build_reply(pd, cmd, &reply, out_len);
}

/* Apply an incoming KEYSET payload to the PD's SCBK. Called from
 * both the plaintext (pd.c) and SC (pd_sc.c) dispatch paths after
 * the application handler has ACK'd the command.
 *
 * Spec semantic: the new SCBK takes effect on the *next* handshake.
 * The existing SC session (session keys, SQN, etc.) keeps running —
 * the ACU initiates a fresh handshake when it wants to switch to
 * the rotated key. This matches how real PDs behave: KEYSET is an
 * out-of-band write to persistent storage; SC continues until
 * either side decides to re-handshake. */
osdp_status_t osdp_pd_internal_apply_keyset(osdp_pd_t     *pd,
                                            const uint8_t *payload,
                                            size_t         payload_len)
{
    osdp_keyset_cmd_t parsed;
    const osdp_status_t s = osdp_keyset_decode(payload, payload_len, &parsed);
    if (s != OSDP_OK) {
        return s;  /* malformed envelope → caller NAK's */
    }
    if (parsed.key_type != OSDP_KEYSET_KEY_TYPE_SCBK) {
        /* v2.2 baseline defines only SCBK. A recognized command carrying
         * an unusable record parameter is spec Table 47 error 0x09
         * "Unable to process command record" — NOT 0x03, which the spec
         * reserves for command codes the PD does not implement (and
         * KEYSET *is* implemented). The caller maps this onto NAK 0x09. */
        return OSDP_ERR_BAD_PAYLOAD;
    }
    if (parsed.key_length != OSDP_SC_KEY_LEN || parsed.key_data == NULL) {
        /* Wrong key size is likewise an invalid record → NAK 0x09. */
        return OSDP_ERR_BAD_PAYLOAD;
    }

    /* Overwrite the stored SCBK and mark it set. The crypto vtable,
     * cuid, scbk_d, and the live session keys (s_enc / s_mac1 /
     * s_mac2 / counters in pd->sc.session) are all left alone. */
    (void)memcpy(pd->sc.scbk, parsed.key_data, OSDP_SC_KEY_LEN);
    pd->sc.scbk_set = true;
    return OSDP_OK;
}

/* Highest address a COMSET may assign (spec 6.13 Table 22: 0x00..0x7E).
 * 0x7F is the configuration/broadcast address (OSDP_CONFIG_ADDR): the PD
 * always responds to it, but it is never a valid COMSET assignment target,
 * so a request to set the working address to 0x7F is rejected. */
#define OSDP_PD_MAX_ADDR 0x7EU

osdp_status_t osdp_pd_internal_comset_effective(osdp_pd_t     *pd,
                                                const uint8_t *payload,
                                                size_t         payload_len,
                                                uint8_t       *eff_addr,
                                                uint32_t      *eff_baud,
                                                uint8_t       *com_payload)
{
    osdp_comset_cmd_t req;
    osdp_status_t s = osdp_comset_decode(payload, payload_len, &req);
    if (s != OSDP_OK) {
        return s;  /* malformed → caller NAK's with bad-length */
    }

    /* Seed the effective values with the request, then let the
     * application override them if it cannot comply (spec 6.13). */
    uint8_t  addr = req.address;
    uint32_t baud = req.baud_rate;
    if (pd->comset_cb != NULL) {
        pd->comset_cb(pd->comset_user, req.address, req.baud_rate,
                      &addr, &baud);
    }
    /* An out-of-range effective address means "can't comply" — keep the
     * current address rather than adopting an unaddressable value. */
    if (addr > OSDP_PD_MAX_ADDR) {
        addr = pd->address;
    }

    const osdp_com_t com = { .address = addr, .baud_rate = baud };
    size_t written = 0;
    s = osdp_com_build(&com, com_payload, OSDP_COM_PAYLOAD_BYTES, &written);
    if (s != OSDP_OK) {
        return s;
    }
    *eff_addr = addr;
    *eff_baud = baud;
    return OSDP_OK;
}

void osdp_pd_internal_apply_comset(osdp_pd_t *pd)
{
    pd->comset_pending = false;
    pd->address        = pd->comset_new_address;
    /* The address change invalidates the retransmit / SQN cache: a resend
     * of the COMSET would arrive at the old address and no longer match,
     * and the ACU will reset the sequence when it reconnects at the new
     * parameters. Drop the cache so the reconnect starts clean. */
    pd->have_last = false;
    if (pd->comset_applied_cb != NULL) {
        pd->comset_applied_cb(pd->comset_user,
                              pd->comset_new_address, pd->comset_new_baud);
    }
}

osdp_status_t osdp_pd_internal_filetransfer(osdp_pd_t     *pd,
                                            const uint8_t *payload,
                                            size_t         payload_len,
                                            uint8_t       *ftstat_payload)
{
    /* No handler bound → the PD does not implement file transfer. The
     * caller turns this into NAK 0x03 (Unknown Command Code). */
    if (pd->file_cb == NULL) {
        return OSDP_ERR_NOT_SUPPORTED;
    }

    /* Two modes, distinguished by whether a reassembly buffer was supplied:
     *   - reassembly (file_buf != NULL): the core copies each fragment into
     *     the buffer and hands the accumulated file to the callback. Bounded
     *     by file_cap.
     *   - streaming  (file_buf == NULL): the core hands each fragment to the
     *     callback as it arrives without accumulating (for RAM-constrained
     *     targets that persist fragments to flash). No capacity ceiling. */
    const bool streaming = (pd->file_buf == NULL);

    osdp_filetransfer_cmd_t ft;
    if (osdp_filetransfer_decode(payload, payload_len, &ft) != OSDP_OK) {
        return OSDP_ERR_BAD_PAYLOAD;  /* undecodable frame → caller NAKs 0x02 */
    }

    /* Reassembly bookkeeping. Any invariant violation aborts the transfer:
     * we report FtStatusDetail = -1 and drop the active state so the ACU can
     * restart from offset 0. */
    bool ok = true;
    if (ft.offset == 0) {
        /* First fragment: (re)start the transfer. */
        pd->ft_active   = true;
        pd->ft_type     = ft.ft_type;
        pd->ft_total    = ft.total_size;
        pd->ft_received = 0;
        if (!streaming && ft.total_size > pd->file_cap) {
            ok = false;  /* file won't fit the receiver buffer */
        }
    } else if (!pd->ft_active) {
        ok = false;      /* continuation with no transfer in progress */
    } else if (ft.offset != pd->ft_received) {
        ok = false;      /* gap / out-of-order / non-monotonic offset */
    } else if (ft.ft_type != pd->ft_type || ft.total_size != pd->ft_total) {
        ok = false;      /* transfer parameters changed mid-stream */
    }
    if (ok && ft.fragment_size > 0) {
        /* 64-bit math so a hostile offset+size can't wrap. */
        const uint64_t end = (uint64_t)ft.offset + ft.fragment_size;
        if (end > pd->ft_total) {
            ok = false;  /* fragment runs past the declared size */
        } else if (!streaming && end > pd->file_cap) {
            ok = false;  /* fragment runs past the receiver buffer */
        }
    }

    osdp_ftstat_t st = {
        .action         = 0,
        .delay_ms       = 0,
        .status_detail  = OSDP_FTSTAT_OK,
        .update_msg_max = 0,
    };

    if (!ok) {
        pd->ft_active     = false;
        st.status_detail  = OSDP_FTSTAT_ABORT;
    } else {
        /* Reassembly mode copies the fragment into the buffer; streaming mode
         * leaves it in place (the callback reads info->fragment). Either way
         * advance the running offset for progress + monotonicity. */
        if (ft.fragment_size > 0 && ft.data != NULL) {
            if (!streaming) {
                (void)memcpy(&pd->file_buf[ft.offset], ft.data,
                             ft.fragment_size);
            }
            pd->ft_received += ft.fragment_size;
        }
        const bool complete = (pd->ft_received >= pd->ft_total);

        const osdp_pd_file_info_t info = {
            .ft_type      = pd->ft_type,
            .total_size   = pd->ft_total,
            .offset       = ft.offset,
            .fragment     = ft.data,
            .fragment_len = ft.fragment_size,
            .data         = streaming ? NULL : pd->file_buf,
            .received     = pd->ft_received,
            .complete     = complete,
        };
        const osdp_status_t verdict = pd->file_cb(pd->file_user, &info);

        switch (verdict) {
        case OSDP_OK:
            st.status_detail = complete ? OSDP_FTSTAT_PROCESSED
                                        : OSDP_FTSTAT_OK;
            break;
        case OSDP_ERR_BAD_PAYLOAD:
            st.status_detail = OSDP_FTSTAT_MALFORMED;
            break;
        case OSDP_ERR_NOT_SUPPORTED:
            st.status_detail = OSDP_FTSTAT_UNRECOGNIZED;
            break;
        default:
            st.status_detail = OSDP_FTSTAT_ABORT;
            break;
        }

        /* A negative verdict or a clean completion ends the transfer. */
        if (st.status_detail < 0 || complete) {
            pd->ft_active = false;
        }
    }

    size_t written = 0;
    return osdp_ftstat_build(&st, ftstat_payload,
                             OSDP_FTSTAT_PAYLOAD_BYTES, &written);
}

/* Exposed under a stable name (declared in pd_internal.h) so the SC
 * handlers in pd_sc.c can build NAKs without duplicating the helper.
 * Same signature as the static `build_nak` above. */
osdp_status_t osdp_pd_internal_build_nak(osdp_pd_t          *pd,
                                         const osdp_frame_t *cmd,
                                         uint8_t             error_code,
                                         size_t             *out_len)
{
    return build_nak(pd, cmd, error_code, out_len);
}

/* Exposed for the pairing driver (pd_pair.c) to emit ACK / osdp_PAIRR. */
osdp_status_t osdp_pd_internal_build_reply(osdp_pd_t             *pd,
                                           const osdp_frame_t    *cmd,
                                           const osdp_pd_reply_t *reply,
                                           size_t                *out_len)
{
    return build_reply(pd, cmd, reply, out_len);
}

/* Send `len` bytes from `buf` via the bound transport, resuming until the
 * whole frame is out or the transport stops accepting bytes.
 *
 * A transport `write()` is permitted to accept less than it was offered — a
 * UART driver with a bounded TX FIFO, a non-blocking descriptor, a USB bridge
 * mid-flush. This used to issue one call and discard the count, which
 * truncated the frame and put a partial message on the wire. The failure that
 * produces is unusually nasty: small replies always fit in one call so
 * everything works, and only large ones break, where they present as the peer
 * timing out waiting for a message it can never complete, followed by
 * whatever bytes did land being mistaken for the start of the next frame.
 *
 * The loop is bounded by `len`: each iteration either advances `sent` or
 * stops. A transport that can take nothing right now returns 0 and the frame
 * is abandoned rather than spun on — the ACU's retry is the recovery path,
 * and blocking a freestanding state machine here would be worse.
 *
 * On a non-empty send the PD is considered to have just communicated:
 * refresh last_comm_ms and set online = true so spec 5.7's 8-second silence
 * window starts over. */
static void send_bytes(osdp_pd_t *pd, const uint8_t *buf, size_t len)
{
    if (pd->transport.write == NULL || len == 0) {
        return;
    }

    size_t sent = 0;
    while (sent < len) {
        const int n = pd->transport.write(pd->transport.user,
                                          &buf[sent], len - sent);
        if (n <= 0) {
            break;
        }
        sent += (size_t)n;
    }

    if (sent == 0) {
        return;   /* nothing reached the wire; not evidence of comms */
    }

    if (pd->transport.now_ms != NULL) {
        pd->last_comm_ms = pd->transport.now_ms(pd->transport.user);
    }
    pd->online = true;
}

/* If the PD has been online but no reply has been sent for longer than
 * OSDP_PD_OFFLINE_TIMEOUT_MS, transition to offline and clear the
 * sequence-number cache so the next reconnect starts cleanly. No-op
 * when the transport does not provide a now_ms callback. */
static void check_offline_timeout(osdp_pd_t *pd)
{
    if (!pd->online || pd->transport.now_ms == NULL) {
        return;
    }
    const uint32_t now = pd->transport.now_ms(pd->transport.user);
    /* Unsigned subtraction wraps cleanly modulo 2^32, so a 49.7-day
     * monotonic wraparound doesn't spuriously trigger an offline. */
    const uint32_t elapsed = now - pd->last_comm_ms;
    if (elapsed > OSDP_PD_OFFLINE_TIMEOUT_MS) {
        pd->online    = false;
        pd->have_last = false;  /* drop SQN cache; ACU will reset SQN */
        /* Spec 7.11/7.12: "unreported card/keypad data is deleted in case of,
         * or during, a communication loss." Delivering a credential read
         * minutes ago to an ACU that has since reconnected would be worse
         * than losing it — the ACU would act on a stale presentation. */
        osdp_pd_clear_events(pd);
    }
}

/* Spec 5.8: abort a receive that has stalled mid-frame. Call after draining
 * osdp_stream_next, so anything the decoder still holds is by definition an
 * incomplete frame.
 *
 * The elapsed time is measured from the last change in the buffered count,
 * not from the last tick — a frame arriving slowly but steadily keeps
 * refreshing the deadline, while one that stops advancing trips it. Without a
 * now_ms clock there is nothing to measure, so the abort never fires and the
 * decoder behaves as it always did. */
static void check_interchar_timeout(osdp_pd_t *pd)
{
    const size_t pending = osdp_stream_pending(&pd->rx);

    if (pending == 0) {
        pd->rx_partial_len = 0;
        return;
    }
    if (pd->transport.now_ms == NULL) {
        return;
    }

    const uint32_t now = pd->transport.now_ms(pd->transport.user);

    if (pending != pd->rx_partial_len) {
        /* Progress since the last look — restart the clock. */
        pd->rx_partial_len = pending;
        pd->rx_partial_ms  = now;
        return;
    }

    /* Unsigned subtraction wraps cleanly modulo 2^32, as in the offline
     * check, so a monotonic-clock wraparound cannot fake an expiry. */
    if ((now - pd->rx_partial_ms) >= OSDP_PD_INTERCHAR_TIMEOUT_MS) {
        osdp_stream_reset(&pd->rx);
        pd->rx_partial_len = 0;
    }
}

/* Answer a command addressed to this PD that failed its check characters with
 * osdp_NAK 0x01 (spec Table 47), sent PLAINTEXT whatever the channel state:
 * NAK 0x01 is one of the three replies the spec permits outside the SCS
 * format. `cmd` carries only the frame identity osdp_frame_decode surfaces on
 * an integrity failure (address, reply, sequence, integrity), which is all
 * build_reply reads.
 *
 * Outside a Secure Channel session the NAK carries the command's SQN, so the
 * ACU resends the command on that same SQN (spec 7.1, 5.8).
 *
 * During an established session spec D.6 allows a PD exactly two responses to
 * a link-level error: ignore the command and wait for the ACU to retransmit,
 * or answer with an unencrypted NAK 0x01 on SQN ZERO, which terminates the
 * session. Answering on the command's own SQN while keeping the session — what
 * this PD used to do — is neither, and an ACU that follows D.6 cannot tell
 * whether the command was carried out. This PD takes the second option, so the
 * ACU learns at once instead of after a reply timeout, and drops its own
 * session to match. The ACU then re-handshakes and resends the command, which
 * the PD never acted on. SQN zero resets the sequence as well (spec 5.9
 * Table 2), so the retransmit cache goes with the session.
 *
 * OSDP 3 needs the same answer for a further reason. Its peers share one
 * message counter that the ACU has already advanced for this command, so an
 * ACU that re-encrypts a resend rather than repeating the frame can never be
 * understood again in this session. Ending it is what lets both recover. */
static void reject_bad_check(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    osdp_frame_t answered = *cmd;
    if (pd->sc.session.established) {
        osdp_sc_session_init(&pd->sc.session);
        pd->sc.got_chlng   = false;
        pd->have_last      = false;
        answered.sequence  = 0;
    }
    if (pd->osdp3.session.established) {
        osdp3_session_init(&pd->osdp3.session);
        pd->osdp3.got_chlng = false;
        pd->have_last       = false;
        answered.sequence   = 0;
    }

    size_t nak_len = 0;
    if (build_nak(pd, &answered, OSDP_NAK_BAD_CHECK, &nak_len) == OSDP_OK &&
        nak_len > 0) {
        send_bytes(pd, pd->tx, nak_len);
    }
}

/* Clear-text (unsecured) commands a full-security PD still answers before a
 * Secure Channel session is established: the discovery and comms-config
 * commands the ACU legitimately needs to find the PD and bring SC up
 * (osdp_ID, osdp_CAP, osdp_COMSET). Every other clear-text command is
 * refused with NAK 0x06 until SC is established. The SCS_11..14 handshake
 * itself carries an SCB and never reaches this clear-text path, so it does
 * not need to be listed here. */
static bool clear_command_allowed_pre_sc(uint8_t code)
{
    return code == OSDP_CMD_ID ||
           code == OSDP_CMD_CAP ||
           code == OSDP_CMD_COMSET;
}

/* Whether a frame's destination address is one this PD answers. Spec 5.9
 * Table 1 (ADDR, Note 2): each PD accepts and responds to 0x7F "just as if it
 * matched its communication address", so there is one test for both and nothing
 * downstream may treat them differently, bar mirroring the address into the
 * reply. */
static bool addressed_to_pd(const osdp_pd_t *pd, uint8_t address)
{
    return address == pd->address || address == OSDP_CONFIG_ADDR;
}

bool osdp_pd_internal_sequence_unexpected(const osdp_pd_t    *pd,
                                          const osdp_frame_t *cmd)
{
    if (cmd->sequence == 0 || !pd->have_last) {
        return false;
    }
    const uint8_t next =
        (pd->last_seq >= 3U) ? 1U : (uint8_t)(pd->last_seq + 1U);
    return cmd->sequence != next && cmd->sequence != pd->last_seq;
}

/* Compute the reply for a fresh command into the bound TX buffer and return
 * the byte count (or 0 if the command should produce no reply at all
 * — e.g. an internal handler error). *authentic is cleared for a Secure
 * Channel frame whose MAC did not verify; see process_frame. */
static size_t handle_command_into_tx(osdp_pd_t *pd, const osdp_frame_t *cmd,
                                     bool *authentic)
{
    /* OSDP 3 asymmetric pairing (opt-in). A cleartext osdp_PAIR — or a POLL
     * while a multi-fragment Message 2 is mid-delivery — is handled by the
     * attached pairing driver through its hook, entirely ahead of the SC and
     * application paths. Dispatched through the pointer so pd.c carries no
     * pairing dependency.
     *
     * This runs BEFORE the clear-text Secure Channel policy below: osdp_PAIR
     * and the mid-delivery POLL are both unsecured frames, so a PD that
     * already holds an operational SCBK would otherwise refuse them NAK 0x06
     * and pairing could never run. */
    if (pd->pair != NULL) {
        const osdp_pd_pair_hook_t *h = (const osdp_pd_pair_hook_t *)pd->pair;
        if (h->wants(pd, cmd)) {
            /* A gap here is a lost pairing fragment, or a lost POLL that
             * would have collected one. Refuse it before the driver moves. */
            if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
                size_t n = 0;
                (void)build_nak(pd, cmd, OSDP_NAK_UNEXPECTED_SEQUENCE, &n);
                return n;
            }
            return h->handle(pd, cmd);
        }
    }

    /* Secure Channel: SCB-bearing frames (the SCS_11..14 handshake and the
     * SCS_15..18 operational traffic) go to the SC handler if the application
     * has supplied enough configuration; otherwise fall back to the
     * historical "NAK 0x05" behaviour. OSDP 3 SCB types (0x21..0x28) route
     * to the OSDP 3 state machine; the OSDP 2 types (0x11..0x18) to OSDP 2. */
    if (cmd->has_scb) {
        if (cmd->scb_type >= OSDP_SCS_21 && cmd->scb_type <= OSDP_SCS_28) {
            if (osdp_pd_internal_osdp3_configured(pd)) {
                return osdp_pd_internal_handle_osdp3_into_tx(pd, cmd,
                                                             authentic);
            }
            size_t n = 0;
            if (build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n) != OSDP_OK) {
                return 0;
            }
            return n;
        }
        if (osdp_pd_internal_sc_configured(pd)) {
            return osdp_pd_internal_handle_sc_into_tx(pd, cmd, authentic);
        }
        size_t n = 0;
        if (build_nak(pd, cmd, OSDP_NAK_UNSUPPORTED_SCB, &n) != OSDP_OK) {
            return 0;
        }
        return n;
    }

    /* Clear-text (unsecured, "USC") command. A *secure* (SCB-bearing) frame is
     * handled above and never reaches here, so this is the USC policy.
     *
     * Sequence 0 is the ACU's connection-restart sentinel (spec 5.9): it is
     * only sent when the link is being (re)started, so any Secure Channel
     * session the PD still believes in is stale and is dropped — OSDP 2 and OSDP 3
     * alike — WITHOUT that counting as an interleaving violation. Dropping the
     * session is all SQN 0 buys, though: the command still has to satisfy the
     * secure-mode allowlist below. Once a PD is keyed for full security only
     * the discovery/config commands are ever answered in the clear, whatever
     * the sequence number; SQN 0 is not an escape hatch around Secure Channel.
     *
     * Sequence != 0 during an established session IS an interleaving violation
     * (spec D "Interleaving USC packets during communication in a SCS is NOT
     * allowed"): drop the session and answer osdp_NAK 0x06 immediately, so the
     * ACU sees the refusal rather than a silently-processed command. */
    if (cmd->sequence == 0) {
        if (pd->sc.session.established) {
            osdp_sc_session_init(&pd->sc.session);
            pd->sc.got_chlng = false;
        }
        if (pd->osdp3.session.established) {
            osdp3_session_init(&pd->osdp3.session);
            pd->osdp3.got_chlng = false;
        }
    } else {
        if (pd->sc.session.established) {
            osdp_sc_session_init(&pd->sc.session);
            pd->sc.got_chlng = false;
            size_t n = 0;
            (void)build_nak(pd, cmd, OSDP_NAK_ENCRYPTION_REQUIRED, &n);
            return n;
        }
        if (pd->osdp3.session.established) {
            osdp3_session_init(&pd->osdp3.session);
            pd->osdp3.got_chlng = false;
            size_t n = 0;
            (void)build_nak(pd, cmd, OSDP_NAK_ENCRYPTION_REQUIRED, &n);
            return n;
        }
    }

    /* Secure-mode allowlist, applied at EVERY sequence number including 0.
     * A PD keyed for full security (an operational SCBK is set for either
     * channel version — not merely SCBK-D) answers only the discovery/config
     * commands the ACU needs to find it and bring SC up: osdp_ID, osdp_CAP,
     * osdp_COMSET. Everything else is refused osdp_NAK 0x06 until a session
     * exists. A PD with no operational key (clear-only or install-only) is
     * not in secure mode and falls through, processing clear-text normally.
     *
     * NAK 0x06 is one of the few replies the spec permits in the clear, so
     * build_nak's plaintext frame is correct even when a session was active a
     * moment ago. */
    if ((pd->sc.scbk_set || pd->osdp3.scbk_set) &&
        !clear_command_allowed_pre_sc(cmd->code)) {
        size_t n = 0;
        (void)build_nak(pd, cmd, OSDP_NAK_ENCRYPTION_REQUIRED, &n);
        return n;
    }

    /* Out of sequence: refuse it before it can act. Checked after the
     * security refusals above, which tell the ACU something more useful. */
    if (osdp_pd_internal_sequence_unexpected(pd, cmd)) {
        size_t n = 0;
        (void)build_nak(pd, cmd, OSDP_NAK_UNEXPECTED_SEQUENCE, &n);
        return n;
    }

    /* Decide the reply. Everything that knows what a command MEANS —
     * library-handled osdp_COMSET / osdp_FILETRANSFER, the application
     * handler, the KEYSET hook, reader-state observation — lives in the
     * shared dispatch (pd_dispatch.c) so the plaintext, OSDP 2 and OSDP 3 paths
     * cannot drift apart. All that is left here is plaintext framing. */
    osdp_pd_reply_t reply;
    const osdp_pd_dispatch_outcome_t outcome =
        osdp_pd_internal_dispatch(pd, OSDP_PD_CH_PLAIN, cmd->code,
                                  cmd->payload, cmd->payload_len, &reply);
    size_t built = 0;
    switch (outcome) {
    case OSDP_PD_DISPATCH_BUSY:
        return (osdp_pd_internal_build_busy(pd, cmd, &built) == OSDP_OK)
                   ? built : 0;
    case OSDP_PD_DISPATCH_DROP:
        return 0;  /* unrecognised handler error — drop silently */
    case OSDP_PD_DISPATCH_SEND:
    default:
        return (build_reply(pd, cmd, &reply, &built) == OSDP_OK) ? built : 0;
    }
}

/* Cache the command we just accepted alongside the reply we just
 * built, so a future byte-identical retransmit can replay the reply
 * without re-executing the command (spec 5.9). Frames whose raw
 * bytes don't fit in our cache (oversized commands) are simply not
 * cached — they'll always be processed fresh, which is conservative
 * and correct. */
static void cache_reply(osdp_pd_t          *pd,
                        const osdp_frame_t *cmd,
                        size_t              reply_len)
{
    /* Cache the reply verbatim, but only if it fits. With the default
     * bindings the reply cache is the same size as the TX buffer so this
     * never bites; a caller that binds a smaller cache than TX gets no
     * replay for oversized replies rather than a truncated one — the ACU's
     * retransmit is then processed fresh, which is always correct. */
    if (reply_len > 0 && reply_len <= pd->rpl_cache_cap) {
        (void)memcpy(pd->rpl_cache, pd->tx, reply_len);
        pd->last_reply_len = reply_len;
    } else {
        pd->last_reply_len = 0;
    }

    /* Cache the inbound command's wire bytes for retransmit detection.
     * If raw isn't available or is too large, skip caching the cmd —
     * the next frame will then bypass the cache and process fresh. */
    if (cmd->raw != NULL && cmd->raw_len > 0 &&
        cmd->raw_len <= pd->cmd_cache_cap) {
        (void)memcpy(pd->cmd_cache, cmd->raw, cmd->raw_len);
        pd->last_cmd_len = cmd->raw_len;
    } else {
        pd->last_cmd_len = 0;
    }
}

/* True iff `cmd` is byte-identical to the previously accepted command,
 * which per spec 5.9 is the unambiguous marker of a retransmit. SQN
 * zero is the session-reset sentinel and never counts as a retransmit
 * regardless of cache contents. */
static bool is_retransmit(const osdp_pd_t    *pd,
                          const osdp_frame_t *cmd)
{
    if (cmd->sequence == 0 || !pd->have_last) {
        return false;
    }
    if (pd->last_cmd_len == 0 || cmd->raw == NULL) {
        return false;
    }
    if (cmd->raw_len != pd->last_cmd_len) {
        return false;
    }
    return memcmp(pd->cmd_cache, cmd->raw, cmd->raw_len) == 0;
}

/* Process one accepted command frame: dispatch, build reply, cache,
 * transmit. Honours the byte-identical retransmit rule from spec 5.9. */
static void process_frame(osdp_pd_t *pd, const osdp_frame_t *cmd)
{
    if (is_retransmit(pd, cmd)) {
        if (pd->last_reply_len > 0) {
            send_bytes(pd, pd->rpl_cache, pd->last_reply_len);
        }
        return;
    }

    /* Assume the reply is cacheable; the BUSY builder is the one thing that
     * clears this, since the ACU repeats a BUSY'd command in its original
     * form and would otherwise be answered from the cache forever. */
    pd->reply_cacheable = true;

    bool         authentic = true;
    const size_t built     = handle_command_into_tx(pd, cmd, &authentic);
    if (!authentic) {
        /* The MAC did not verify, so nothing shows this came from the ACU and
         * it gets no reply. It must not move the sequence reference either:
         * one forged or damaged frame would otherwise make the ACU's next
         * genuine command look out of sequence. */
        return;
    }

    if (pd->reply_cacheable) {
        cache_reply(pd, cmd, built);
    } else {
        /* Not cached, and the previous cache entry must go too: leaving it
         * would let an unrelated later retransmit match a stale command. */
        pd->last_reply_len = 0;
        pd->last_cmd_len   = 0;
    }

    /* Every command received becomes the reference for the next one, including
     * one refused with NAK 0x04. Holding the old reference instead would leave
     * an ACU that carries on counting out of step: its next command would land
     * back on the last accepted SQN, where an identical POLL would be answered
     * from the cache with a stale reply. Adopting the refused SQN costs the
     * ACU one NAK, after which the two sides agree again. */
    pd->last_seq  = cmd->sequence;
    pd->have_last = true;

    if (built > 0) {
        send_bytes(pd, pd->tx, built);
    }

    /* osdp_COMSET: the new comms parameters take effect only AFTER the
     * osdp_COM reply has been transmitted at the old parameters (spec
     * 6.13). Apply the staged change now — this also drops the SQN cache
     * populated by cache_reply() above. */
    if (pd->comset_pending) {
        osdp_pd_internal_apply_comset(pd);
    }

    /* Deterministic cleartext->OSDP 3 handoff: the pairing driver applies a
     * freshly-derived SCBK to the OSDP 3 channel strictly AFTER its Result reply
     * has been transmitted (above). Idempotent; a no-op unless a Result was
     * just sent. */
    if (pd->pair != NULL) {
        ((const osdp_pd_pair_hook_t *)pd->pair)->post_send(pd);
    }
}

/* ---- API ----------------------------------------------------------------*/

void osdp_pd_init(osdp_pd_t *pd, uint8_t address)
{
    if (pd == NULL) {
        return;
    }
    (void)memset(pd, 0, sizeof(*pd));
    pd->address = (uint8_t)(address & 0x7FU);
    osdp_stream_init(&pd->rx);

    /* Point every working region at its embedded array. From here on the
     * library only ever goes through these pointers, so osdp_pd_set_buffers
     * can swap any of them for caller-owned storage without touching another
     * line of the state machine. */
    pd->tx            = pd->tx_buf;
    pd->tx_cap        = sizeof(pd->tx_buf);
    pd->rx_plain      = pd->rx_plain_buf;
    pd->rx_plain_cap  = sizeof(pd->rx_plain_buf);
    pd->rpl_cache     = pd->last_reply;
    pd->rpl_cache_cap = sizeof(pd->last_reply);
    pd->cmd_cache     = pd->last_cmd;
    pd->cmd_cache_cap = sizeof(pd->last_cmd);

    /* Until an ACU sends osdp_ACURXSIZE, assume the conservative default from
     * spec 6.26 rather than the protocol maximum — over-estimating the peer's
     * buffer produces replies it silently drops. */
    pd->acu_rx_size = OSDP_PD_DEFAULT_ACU_RX_SIZE;
}

osdp_status_t osdp_pd_set_buffers(osdp_pd_t *pd, const osdp_pd_buffers_t *bufs)
{
    if (pd == NULL || bufs == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }

    /* Validate every supplied region before applying any of them, so a
     * rejected call is a no-op rather than a half-applied binding. A NULL
     * pointer means "leave this region alone", whatever its capacity field
     * says. */
    const uint8_t *const ptrs[] = { bufs->tx, bufs->rx_plain,
                                    bufs->rpl_cache, bufs->cmd_cache };
    const size_t         caps[] = { bufs->tx_cap, bufs->rx_plain_cap,
                                    bufs->rpl_cache_cap, bufs->cmd_cache_cap };
    for (size_t i = 0; i < sizeof(ptrs) / sizeof(ptrs[0]); i++) {
        if (ptrs[i] != NULL && caps[i] < OSDP_PD_BUF_MIN_LEN) {
            return OSDP_ERR_BUFFER_TOO_SMALL;
        }
    }

    if (bufs->tx != NULL) {
        pd->tx     = bufs->tx;
        pd->tx_cap = bufs->tx_cap;
    }
    if (bufs->rx_plain != NULL) {
        pd->rx_plain     = bufs->rx_plain;
        pd->rx_plain_cap = bufs->rx_plain_cap;
    }
    /* Rebinding a retransmit cache invalidates what it recorded: the lengths
     * describe bytes in storage the PD is about to stop reading. Drop the
     * whole cache entry rather than leave it pointing at a stale mixture. */
    if (bufs->rpl_cache != NULL) {
        pd->rpl_cache     = bufs->rpl_cache;
        pd->rpl_cache_cap = bufs->rpl_cache_cap;
        pd->last_reply_len = 0;
        pd->have_last      = false;
    }
    if (bufs->cmd_cache != NULL) {
        pd->cmd_cache     = bufs->cmd_cache;
        pd->cmd_cache_cap = bufs->cmd_cache_cap;
        pd->last_cmd_len  = 0;
        pd->have_last     = false;
    }

    return OSDP_OK;
}

void osdp_pd_set_transport(osdp_pd_t *pd,
                           const osdp_pd_transport_t *transport)
{
    if (pd == NULL || transport == NULL) {
        return;
    }
    pd->transport = *transport;
}

void osdp_pd_set_command_handler(osdp_pd_t *pd,
                                 osdp_pd_command_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->cmd_cb   = cb;
    pd->cmd_user = user;
}

/* Largest reply payload that fits in a packet of `cap` total bytes, given the
 * channel this PD is on right now. Shared by osdp_pd_max_reply_payload (which
 * passes the bound TX capacity) and osdp_pd_max_fragment_payload (which passes
 * whichever of that and the ACU's declared capacity is smaller). */
static size_t max_payload_for_cap(const osdp_pd_t *pd, size_t cap)
{
    /* Describe the reply this PD would send right now. Only the header
     * fields matter to the sizing helpers; the payload is what we're
     * solving for. A reply always mirrors the inbound integrity mode, and
     * CRC (2 bytes) is both the common case and the conservative one. */
    osdp_frame_t shape;
    (void)memset(&shape, 0, sizeof(shape));
    shape.address   = pd->address;
    shape.reply     = true;
    shape.integrity = OSDP_INTEGRITY_CRC;

    size_t        max = 0;
    osdp_status_t s;

    if (pd->osdp3.session.established) {
        shape.has_scb    = true;
        shape.scb_length = OSDP_SCB_MIN_LEN;
        shape.scb_type   = OSDP_SCS_28;   /* data-bearing PD→ACU */
        s = osdp3_max_payload(&shape, pd->tx_cap, &max);
    } else if (pd->sc.session.established) {
        shape.has_scb    = true;
        shape.scb_length = OSDP_SCB_MIN_LEN;
        shape.scb_type   = OSDP_SCS_18;   /* data-bearing PD→ACU */
        s = osdp_sc_max_payload(&shape, cap, &max);
    } else {
        s = osdp_frame_max_payload(&shape, cap, &max);
    }

    return (s == OSDP_OK) ? max : 0;
}

size_t osdp_pd_max_reply_payload(const osdp_pd_t *pd)
{
    if (pd == NULL) {
        return 0;
    }
    return max_payload_for_cap(pd, pd->tx_cap);
}

size_t osdp_pd_max_fragment_payload(const osdp_pd_t *pd)
{
    if (pd == NULL) {
        return 0;
    }

    /* Both limits are whole-packet numbers, so taking the smaller BEFORE the
     * framing arithmetic is what makes this correct: osdp_frame_max_payload /
     * osdp_sc_max_payload subtract the header, integrity and (under SC) the
     * security block and padding from whatever capacity they are handed. Doing
     * the min on the two payload figures instead would subtract that overhead
     * from the ACU's limit twice on the branch where the ACU is the smaller. */
    size_t cap = pd->tx_cap;
    if ((size_t)pd->acu_rx_size < cap) {
        cap = (size_t)pd->acu_rx_size;
    }

    const size_t max = max_payload_for_cap(pd, cap);

    /* The multi-part header rides INSIDE the payload (spec 5.10 Table 4), so
     * it comes off the top of what the framer will carry. */
    if (max <= OSDP_MP_HEADER_BYTES) {
        return 0;
    }
    return max - OSDP_MP_HEADER_BYTES;
}

/* ---- Poll-response event queue -----------------------------------------
 *
 * Records are laid out back to back from offset 0:
 *
 *     [u16 payload_len LE][u8 reply_code][payload bytes]
 *
 * Deliberately NOT a wrapping ring. A wrap would split a payload across the
 * end of the buffer, and the dequeue hands the payload straight to the framer
 * as a contiguous slice. Compacting on dequeue costs a memmove of whatever is
 * still queued — bounded by the buffer, and queues here hold a handful of
 * events between polls ~50 ms apart — in exchange for every record staying in
 * one piece. */

#define EVENT_HEADER_BYTES 3U   /* u16 length + u8 reply code */

void osdp_pd_set_event_queue(osdp_pd_t *pd, uint8_t *buf, size_t cap)
{
    if (pd == NULL) {
        return;
    }
    pd->event_buf = buf;
    pd->event_cap = (buf != NULL) ? cap : 0;
    pd->event_len = 0;   /* rebinding discards whatever was queued */
}

void osdp_pd_clear_events(osdp_pd_t *pd)
{
    if (pd == NULL) {
        return;
    }
    pd->event_len = 0;
}

bool osdp_pd_event_pending(const osdp_pd_t *pd)
{
    return pd != NULL && pd->event_len > 0;
}

osdp_status_t osdp_pd_enqueue_event(osdp_pd_t *pd, uint8_t reply_code,
                                    const uint8_t *payload, size_t len)
{
    if (pd == NULL || pd->event_buf == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    if (len > 0 && payload == NULL) {
        return OSDP_ERR_INVALID_ARG;
    }
    /* The length is stored as a u16, so anything larger cannot be recorded
     * faithfully — reject rather than truncate. */
    if (len > 0xFFFFU) {
        return OSDP_ERR_INVALID_ARG;
    }

    const size_t need = EVENT_HEADER_BYTES + len;
    if (need > pd->event_cap - pd->event_len) {
        /* Full. The application decides whether this event mattered — only
         * it knows whether a dropped card read is recoverable. */
        return OSDP_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t *at = &pd->event_buf[pd->event_len];
    at[0] = (uint8_t)(len & 0xFFU);
    at[1] = (uint8_t)((len >> 8) & 0xFFU);
    at[2] = reply_code;
    if (len > 0) {
        (void)memcpy(&at[EVENT_HEADER_BYTES], payload, len);
    }
    pd->event_len += need;
    return OSDP_OK;
}

bool osdp_pd_internal_dequeue_event(osdp_pd_t *pd, osdp_pd_reply_t *reply)
{
    if (pd == NULL || reply == NULL || pd->event_buf == NULL ||
        pd->event_len < EVENT_HEADER_BYTES) {
        return false;
    }

    const size_t len = (size_t)pd->event_buf[0] |
                       ((size_t)pd->event_buf[1] << 8);
    const uint8_t code   = pd->event_buf[2];
    const size_t  record = EVENT_HEADER_BYTES + len;
    if (record > pd->event_len) {
        /* Corrupt queue — impossible via the public API, but never read past
         * what we hold. Drop everything rather than emit garbage. */
        pd->event_len = 0;
        return false;
    }

    /* Copy the payload out before compacting: the memmove below is about to
     * overwrite the bytes it currently sits on. The scratch is also what
     * every other library-built reply points at, so its lifetime rule (valid
     * until the caller has framed the reply) already covers this. */
    if (len > OSDP_PD_REPLY_SCRATCH_LEN) {
        /* Enqueued larger than we can hand back. Drop this record and report
         * empty rather than truncate a card number. */
        (void)memmove(pd->event_buf, &pd->event_buf[record],
                      pd->event_len - record);
        pd->event_len -= record;
        return false;
    }
    if (len > 0) {
        (void)memcpy(pd->reply_scratch, &pd->event_buf[EVENT_HEADER_BYTES],
                     len);
    }

    (void)memmove(pd->event_buf, &pd->event_buf[record],
                  pd->event_len - record);
    pd->event_len -= record;

    reply->code        = code;
    reply->payload     = (len > 0) ? pd->reply_scratch : NULL;
    reply->payload_len = len;
    return true;
}

/* ---- Miscellaneous command hooks ---------------------------------------*/

void osdp_pd_set_status_provider(osdp_pd_t *pd,
                                 const osdp_pd_status_provider_t *p,
                                 void *user)
{
    if (pd == NULL) {
        return;
    }
    if (p != NULL) {
        pd->status = *p;
    } else {
        (void)memset(&pd->status, 0, sizeof(pd->status));
    }
    pd->status_user = user;
}

void osdp_pd_set_mfg_receiver(osdp_pd_t *pd, uint8_t *buf, size_t cap,
                              osdp_pd_mfg_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    osdp_mp_reasm_init(&pd->mfg_reasm, buf, cap);
    pd->mfg_cb   = cb;
    pd->mfg_user = user;
    (void)memset(pd->mfg_vendor, 0, sizeof(pd->mfg_vendor));
}

void osdp_pd_set_abort_handler(osdp_pd_t *pd, osdp_pd_abort_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->abort_cb   = cb;
    pd->abort_user = user;
}

void osdp_pd_set_acurxsize_handler(osdp_pd_t *pd, osdp_pd_acurxsize_cb cb,
                                   void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->acurxsize_cb   = cb;
    pd->acurxsize_user = user;
}

uint16_t osdp_pd_acu_rx_size(const osdp_pd_t *pd)
{
    return (pd != NULL) ? pd->acu_rx_size : 0;
}

void osdp_pd_set_keepactive_handler(osdp_pd_t *pd, osdp_pd_keepactive_cb cb,
                                    void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->keepactive_cb   = cb;
    pd->keepactive_user = user;
}

bool osdp_pd_is_online(const osdp_pd_t *pd)
{
    if (pd == NULL) {
        return false;
    }
    return pd->online;
}

/* ---- Reader LED bank -----------------------------------------------------*/

/* Monotonic clock helper. Falls back to time 0 when the transport doesn't
 * supply now_ms — in which case temporary-timer expiry and flashing simply
 * don't advance, but command-driven colour changes still resolve. */
static uint32_t pd_now_ms(const osdp_pd_t *pd)
{
    if (pd->transport.now_ms != NULL) {
        return pd->transport.now_ms(pd->transport.user);
    }
    return 0U;
}

/* Find the bank slot already tracking (reader_no, led_no), or NULL if this
 * LED has not been seen. Claims nothing — the capacity pre-check below
 * needs to ask about a slot without consuming one. */
static osdp_pd_led_slot_t *pd_led_slot_find(const osdp_pd_t *pd,
                                            uint8_t reader_no, uint8_t led_no)
{
    for (size_t i = 0; i < OSDP_PD_MAX_LEDS; i++) {
        /* Cast: the bank is logically mutable, the search is not. */
        osdp_pd_led_slot_t *s = (osdp_pd_led_slot_t *)&pd->leds[i];
        if (s->used && s->reader_no == reader_no && s->led_no == led_no) {
            return s;
        }
    }
    return NULL;
}

/* How many slots are still unclaimed. */
static size_t pd_led_slots_free(const osdp_pd_t *pd)
{
    size_t n = 0;
    for (size_t i = 0; i < OSDP_PD_MAX_LEDS; i++) {
        if (!pd->leds[i].used) {
            n++;
        }
    }
    return n;
}

/* Find the bank slot tracking (reader_no, led_no), claiming a free one on
 * first sighting. Returns NULL only when every slot is already in use by
 * other LEDs — which the caller has ruled out in advance, so a NULL here
 * is a bug rather than a deployment size. */
static osdp_pd_led_slot_t *pd_led_slot(osdp_pd_t *pd,
                                       uint8_t reader_no, uint8_t led_no)
{
    osdp_pd_led_slot_t *s = pd_led_slot_find(pd, reader_no, led_no);
    if (s != NULL) {
        return s;
    }
    for (size_t i = 0; i < OSDP_PD_MAX_LEDS; i++) {
        osdp_pd_led_slot_t *free_slot = &pd->leds[i];
        if (!free_slot->used) {
            free_slot->used       = true;
            free_slot->reader_no  = reader_no;
            free_slot->led_no     = led_no;
            free_slot->last_color = OSDP_LED_BLACK;
            osdp_led_init(&free_slot->state);
            return free_slot;
        }
    }
    return NULL;
}

/* Recompute every tracked LED's displayed colour at `now` and fire the
 * change callback for any that flipped since the last report. Cheap and
 * idempotent; safe to call after every command and on every tick. */
static void pd_led_refresh(osdp_pd_t *pd, uint32_t now)
{
    if (pd->led_cb == NULL) {
        return;
    }
    for (size_t i = 0; i < OSDP_PD_MAX_LEDS; i++) {
        osdp_pd_led_slot_t *s = &pd->leds[i];
        if (!s->used) {
            continue;
        }
        const uint8_t color = osdp_led_color(&s->state, now);
        if (color != s->last_color) {
            s->last_color = color;
            pd->led_cb(pd->led_user, s->reader_no, s->led_no, color);
        }
    }
}

/* ---- Reader buzzer bank --------------------------------------------------*/

/* Find the buzzer slot for `reader_no`, claiming a free one on first
 * sighting. Returns NULL only when every slot is in use by other readers. */
static osdp_pd_buz_slot_t *pd_buz_slot(osdp_pd_t *pd, uint8_t reader_no)
{
    osdp_pd_buz_slot_t *free_slot = NULL;
    for (size_t i = 0; i < OSDP_PD_MAX_BUZZERS; i++) {
        osdp_pd_buz_slot_t *s = &pd->buzzers[i];
        if (s->used && s->reader_no == reader_no) {
            return s;
        }
        if (!s->used && free_slot == NULL) {
            free_slot = s;
        }
    }
    if (free_slot != NULL) {
        free_slot->used          = true;
        free_slot->reader_no     = reader_no;
        free_slot->last_sounding = false;
        osdp_buz_init(&free_slot->state);
    }
    return free_slot;
}

/* Recompute every tracked buzzer's sounding state at `now` and fire the
 * change callback for any that flipped since the last report — the beep /
 * silence edges of the pattern, including the final silence. */
static void pd_buz_refresh(osdp_pd_t *pd, uint32_t now)
{
    if (pd->buzzer_cb == NULL) {
        return;
    }
    for (size_t i = 0; i < OSDP_PD_MAX_BUZZERS; i++) {
        osdp_pd_buz_slot_t *s = &pd->buzzers[i];
        if (!s->used) {
            continue;
        }
        const bool sounding = osdp_buz_sounding(&s->state, now);
        if (sounding != s->last_sounding) {
            s->last_sounding = sounding;
            pd->buzzer_cb(pd->buzzer_user, s->reader_no, sounding,
                          s->state.tone);
        }
    }
}

/* The commands the PD decodes and acts on without the application's help.
 *
 * This is the list the dispatch consults to decide that a command cannot
 * honestly be NAKed as "unknown", so it lives here next to the code that
 * does the decoding rather than in the dispatch — adding a command to
 * observe_command() below without adding it here would leave the PD
 * refusing a command it had just carried out. */
bool osdp_pd_internal_is_observed_command(uint8_t cmd_code)
{
    return cmd_code == OSDP_CMD_LED || cmd_code == OSDP_CMD_BUZ;
}

/* Decode one LED record out of a multi-record osdp_LED payload. Goes back
 * through the codec per record rather than decoding the whole array at once
 * so the bank's capacity never limits how many records a *command* may
 * carry: osdp_led_decode fails a payload it cannot fit in the destination
 * array, and sizing that array by OSDP_PD_MAX_LEDS would turn a legal
 * nine-record command into a decode failure on an eight-LED PD. Costs one
 * record of stack instead of OSDP_PD_MAX_LEDS of it, too. */
static osdp_status_t pd_led_record_at(const uint8_t     *payload,
                                      size_t             index,
                                      osdp_led_record_t *out)
{
    size_t n = 0;
    return osdp_led_decode(&payload[index * OSDP_LED_RECORD_BYTES],
                           OSDP_LED_RECORD_BYTES, out, 1, &n);
}

/* Can the bank take every LED this command addresses?
 *
 * Answered before anything is applied, so a command that does not fit is
 * refused whole rather than lighting the first eight LEDs of nine and then
 * NAKing — the ACU would have no way to tell which half happened. Counts
 * only the *new* (reader, led) pairs: one already tracked needs no slot,
 * and a pair repeated within the same command needs one slot, not two. */
static bool pd_led_bank_can_fit(const osdp_pd_t *pd,
                                const uint8_t   *payload,
                                size_t           count)
{
    size_t needed = 0;
    for (size_t i = 0; i < count; i++) {
        osdp_led_record_t rec;
        if (pd_led_record_at(payload, i, &rec) != OSDP_OK) {
            return false;
        }
        if (pd_led_slot_find(pd, rec.reader_no, rec.led_no) != NULL) {
            continue;  /* already tracked */
        }
        bool seen_earlier = false;
        for (size_t j = 0; j < i && !seen_earlier; j++) {
            osdp_led_record_t prev;
            if (pd_led_record_at(payload, j, &prev) == OSDP_OK) {
                seen_earlier = (prev.reader_no == rec.reader_no &&
                                prev.led_no == rec.led_no);
            }
        }
        if (!seen_earlier) {
            needed++;
        }
    }
    return needed <= pd_led_slots_free(pd);
}

/* Transparently fold an inbound command into the reader-LED / -buzzer banks.
 * A no-op for everything except osdp_LED and osdp_BUZ; for those it decodes
 * the command, applies it to the matching slot, then re-resolves state so
 * any change fires the callback. Declared in pd_internal.h and called from
 * osdp_pd_internal_dispatch, which both the plaintext and Secure Channel
 * paths funnel through, so it always sees plaintext bytes.
 *
 * The return value is what the dispatch answers the ACU with when the
 * application expressed no opinion, so it distinguishes the ways this can
 * decline to act:
 *
 *   OSDP_OK                 decoded, and every record reached its slot
 *   OSDP_ERR_BAD_PAYLOAD    the payload did not decode      -> NAK 0x02
 *   OSDP_ERR_INVALID_ARG    decoded, but the bank is full   -> NAK 0x09
 *   OSDP_ERR_NOT_SUPPORTED  not a command this observes (the dispatch does
 *                           not consult the result in that case)
 *
 * The bank-full case is the one worth stating plainly: an LED this PD has
 * no room to track is an LED whose callback never fires, so the physical
 * light never moves. ACKing that would promise the ACU something the
 * hardware will not do. Raise OSDP_PD_MAX_LEDS for a reader with more
 * LEDs than the default bank holds. */
osdp_status_t osdp_pd_internal_observe_command(osdp_pd_t     *pd,
                                               uint8_t        cmd_code,
                                               const uint8_t *payload,
                                               size_t         payload_len)
{
    if (pd == NULL || !osdp_pd_internal_is_observed_command(cmd_code)) {
        return OSDP_ERR_NOT_SUPPORTED;
    }

    if (cmd_code == OSDP_CMD_LED) {
        /* The record split is checked here rather than inferred from a
         * whole-array decode, so "too many records for my bank" stays
         * distinct from "not a well-formed payload". */
        if (payload == NULL || payload_len == 0 ||
            (payload_len % OSDP_LED_RECORD_BYTES) != 0) {
            return OSDP_ERR_BAD_PAYLOAD;
        }
        const size_t count = payload_len / OSDP_LED_RECORD_BYTES;

        if (!pd_led_bank_can_fit(pd, payload, count)) {
            return OSDP_ERR_INVALID_ARG;
        }

        const uint32_t now = pd_now_ms(pd);
        for (size_t i = 0; i < count; i++) {
            osdp_led_record_t rec;
            if (pd_led_record_at(payload, i, &rec) != OSDP_OK) {
                return OSDP_ERR_BAD_PAYLOAD;
            }
            osdp_pd_led_slot_t *s =
                pd_led_slot(pd, rec.reader_no, rec.led_no);
            if (s == NULL) {
                /* pd_led_bank_can_fit said otherwise. */
                return OSDP_ERR_INVALID_ARG;
            }
            osdp_led_apply(&s->state, &rec, now);
        }
        pd_led_refresh(pd, now);
        return OSDP_OK;
    }

    if (cmd_code == OSDP_CMD_BUZ) {
        osdp_buz_cmd_t buz;
        if (osdp_buz_decode(payload, payload_len, &buz) != OSDP_OK) {
            return OSDP_ERR_BAD_PAYLOAD;
        }
        const uint32_t now = pd_now_ms(pd);
        osdp_pd_buz_slot_t *s = pd_buz_slot(pd, buz.reader_no);
        if (s == NULL) {
            return OSDP_ERR_INVALID_ARG;  /* no room to track this reader */
        }
        osdp_buz_apply(&s->state, &buz, now);
        pd_buz_refresh(pd, now);
        return OSDP_OK;
    }

    return OSDP_ERR_NOT_SUPPORTED;
}

void osdp_pd_set_led_handler(osdp_pd_t *pd, osdp_pd_led_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->led_cb   = cb;
    pd->led_user = user;
}

void osdp_pd_set_buzzer_handler(osdp_pd_t *pd, osdp_pd_buzzer_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->buzzer_cb   = cb;
    pd->buzzer_user = user;
}

void osdp_pd_set_comset_handler(osdp_pd_t                *pd,
                                osdp_pd_comset_cb         decide,
                                osdp_pd_comset_applied_cb applied,
                                void                     *user)
{
    if (pd == NULL) {
        return;
    }
    pd->comset_cb         = decide;
    pd->comset_applied_cb = applied;
    pd->comset_user       = user;
}

void osdp_pd_set_file_receiver(osdp_pd_t *pd, uint8_t *buf, size_t cap,
                               osdp_pd_file_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    pd->file_buf  = buf;
    pd->file_cap  = cap;
    pd->file_cb   = cb;
    pd->file_user = user;
    /* Rebinding a receiver discards any transfer that was mid-flight. */
    pd->ft_active   = false;
    pd->ft_received = 0;
}

void osdp_pd_set_file_stream(osdp_pd_t *pd, osdp_pd_file_cb cb, void *user)
{
    if (pd == NULL) {
        return;
    }
    /* Streaming mode: no reassembly buffer. file_buf == NULL is the mode
     * flag that osdp_pd_internal_filetransfer keys off. */
    pd->file_buf  = NULL;
    pd->file_cap  = 0;
    pd->file_cb   = cb;
    pd->file_user = user;
    pd->ft_active   = false;
    pd->ft_received = 0;
}

bool osdp_pd_buzzer_sounding(const osdp_pd_t *pd, uint8_t reader_no)
{
    if (pd == NULL) {
        return false;
    }
    const uint32_t now = pd_now_ms(pd);
    for (size_t i = 0; i < OSDP_PD_MAX_BUZZERS; i++) {
        const osdp_pd_buz_slot_t *s = &pd->buzzers[i];
        if (s->used && s->reader_no == reader_no) {
            return osdp_buz_sounding(&s->state, now);
        }
    }
    return false;
}

uint8_t osdp_pd_led_color(const osdp_pd_t *pd,
                          uint8_t reader_no, uint8_t led_no)
{
    if (pd == NULL) {
        return OSDP_LED_BLACK;
    }
    const uint32_t now = pd_now_ms(pd);
    for (size_t i = 0; i < OSDP_PD_MAX_LEDS; i++) {
        const osdp_pd_led_slot_t *s = &pd->leds[i];
        if (s->used && s->reader_no == reader_no && s->led_no == led_no) {
            return osdp_led_color(&s->state, now);
        }
    }
    return OSDP_LED_BLACK;
}

/* ---- Secure Channel configuration ---------------------------------------*/

void osdp_pd_set_sc_crypto(osdp_pd_t              *pd,
                           const osdp_sc_crypto_t *crypto)
{
    if (pd == NULL || crypto == NULL) {
        return;
    }
    pd->sc.crypto     = *crypto;
    pd->sc.crypto_set = true;
    osdp_sc_session_init(&pd->sc.session);
    pd->sc.got_chlng  = false;
}

void osdp_pd_set_sc_scbk(osdp_pd_t       *pd,
                         const uint8_t    scbk[OSDP_SC_KEY_LEN])
{
    if (pd == NULL || scbk == NULL) {
        return;
    }
    (void)memcpy(pd->sc.scbk, scbk, OSDP_SC_KEY_LEN);
    pd->sc.scbk_set = true;
}

void osdp_pd_set_sc_scbk_d(osdp_pd_t     *pd,
                           const uint8_t  scbk_d[OSDP_SC_KEY_LEN])
{
    if (pd == NULL || scbk_d == NULL) {
        return;
    }
    (void)memcpy(pd->sc.scbk_d, scbk_d, OSDP_SC_KEY_LEN);
    pd->sc.scbk_d_set = true;
}

void osdp_pd_set_sc_cuid(osdp_pd_t     *pd,
                         const uint8_t  cuid[OSDP_SC_CUID_LEN])
{
    if (pd == NULL || cuid == NULL) {
        return;
    }
    (void)memcpy(pd->sc.cuid, cuid, OSDP_SC_CUID_LEN);
    pd->sc.cuid_set = true;
}

bool osdp_pd_sc_established(const osdp_pd_t *pd)
{
    if (pd == NULL) {
        return false;
    }
    return pd->sc.session.established;
}

/* ---- OSDP 3 configuration -------------------------------------*/

void osdp_pd_set_osdp3_crypto(osdp_pd_t               *pd,
                            const osdp3_crypto_t *crypto)
{
    if (pd == NULL || crypto == NULL) {
        return;
    }
    pd->osdp3.crypto     = *crypto;
    pd->osdp3.crypto_set = true;
    osdp3_session_init(&pd->osdp3.session);
    pd->osdp3.got_chlng  = false;
}

void osdp_pd_set_osdp3_scbk(osdp_pd_t     *pd,
                          const uint8_t  scbk[OSDP3_KEY_LEN])
{
    if (pd == NULL || scbk == NULL) {
        return;
    }
    (void)memcpy(pd->osdp3.scbk, scbk, OSDP3_KEY_LEN);
    pd->osdp3.scbk_set = true;
}

void osdp_pd_set_osdp3_cuid(osdp_pd_t     *pd,
                          const uint8_t  cuid[OSDP3_CUID_LEN])
{
    if (pd == NULL || cuid == NULL) {
        return;
    }
    (void)memcpy(pd->osdp3.cuid, cuid, OSDP3_CUID_LEN);
    pd->osdp3.cuid_set = true;
}

bool osdp_pd_osdp3_established(const osdp_pd_t *pd)
{
    if (pd == NULL) {
        return false;
    }
    return pd->osdp3.session.established;
}

void osdp_pd_tick(osdp_pd_t *pd)
{
    if (pd == NULL || pd->transport.read == NULL) {
        return;
    }

    /* Check the offline timeout BEFORE consuming new bytes — keeps
     * is_online() honest even when the caller is ticking only to
     * check timing without expecting incoming traffic. */
    check_offline_timeout(pd);

    /* Drain whatever the transport has now.
     *
     * Keep reading until the transport reports nothing left. A short read is
     * not evidence that the transport is drained — on a UART it usually means
     * only that the rest of the frame has yet to clock in, and treating it as
     * "empty" leaves bytes sitting in the driver's queue for a whole tick.
     * The loop ends on the read that returns 0, which is the only reliable
     * signal, so the exit condition no longer depends on the chunk size.
     *
     * The drain is bounded at one stream buffer's worth per tick. Past that
     * the decoder is overwriting its own oldest bytes, so further reading in
     * this tick cannot produce a frame it has not already been given — and
     * the bound is what stops a transport that never runs dry from spinning
     * here forever. */
    uint8_t chunk[128];
    size_t  drained = 0;
    for (;;) {
        const int n = pd->transport.read(pd->transport.user,
                                         chunk, sizeof(chunk));
        if (n <= 0) {
            break;
        }
        (void)osdp_stream_feed(&pd->rx, chunk, (size_t)n);
        drained += (size_t)n;
        if (drained >= OSDP_STREAM_BUFFER_LEN) {
            break;
        }
    }

    /* Process every fully-received frame. */
    for (;;) {
        osdp_frame_t cmd;
        const osdp_status_t r = osdp_stream_next(&pd->rx, &cmd);
        if (r == OSDP_ERR_TRUNCATED) {
            break;
        }
        if (r != OSDP_OK) {
            /* A frame that failed its integrity check but is addressed to
             * this PD gets an explicit osdp_NAK 0x01 (spec Table 47 / §5)
             * instead of leaving the ACU to wait out the reply timeout; see
             * reject_bad_check for the SQN it carries and what it does to a
             * Secure Channel session. Only integrity failures earn a reply —
             * the frame's structure and address bytes are sound, just its
             * check characters aren't. Other decode errors (bad
             * SOM/length/ctrl, truncation, line noise) can't be trusted to
             * be addressed to us, so they stay silent. 0x7F earns the NAK
             * exactly as the PD's own address does (spec 5.9 Table 1). */
            if ((r == OSDP_ERR_BAD_CRC || r == OSDP_ERR_BAD_CHECKSUM) &&
                !cmd.reply && addressed_to_pd(pd, cmd.address)) {
                reject_bad_check(pd, &cmd);
            }
            continue;  /* stream auto-advanced past the bad frame */
        }
        if (cmd.reply) {
            continue;  /* wrong direction for a PD */
        }
        if (!addressed_to_pd(pd, cmd.address)) {
            continue;
        }

        process_frame(pd, &cmd);
    }

    /* Spec 5.8 inter-character timeout. Anything the decoder still holds at
     * this point is an incomplete frame — the loop above ran until it said
     * OSDP_ERR_TRUNCATED. If that residue stops growing for the timeout, the
     * sender stopped mid-frame (a dropped byte on the line is the usual
     * cause) and the receive is aborted so the decoder resynchronizes on the
     * next SOM.
     *
     * Aborting is not merely tidy. The retained bytes sit in front of the
     * sender's retransmission, which the decoder then counts toward the
     * abandoned frame's length and decodes across the boundary — so a frame
     * that arrived perfectly fails its CRC and earns a NAK 0x01. Every
     * subsequent retry meets the same misalignment, so one lost byte takes
     * the link down until something else resets it. */
    check_interchar_timeout(pd);

    /* Re-resolve the LED and buzzer banks so time-driven changes (LED
     * timer expiry / flash edges, buzzer beep/silence edges and end-of-
     * pattern) reach the change callbacks even on ticks that processed no
     * command. No-op without a now_ms clock. */
    const uint32_t now = pd_now_ms(pd);
    pd_led_refresh(pd, now);
    pd_buz_refresh(pd, now);
}
