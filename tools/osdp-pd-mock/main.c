// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* osdp-pd-mock — interactive PD on a serial port.
 *
 * Acts as an OSDP Peripheral Device on a real (or virtual) RS-485 /
 * COM port, so a developer can validate this stack against an
 * independent ACU implementation (OSDP.Net's ACUConsole, a hardware
 * controller, etc.) by wiring the two together.
 *
 * Configuration is via CLI flags or the OSDP_INTEROP_PD_PORT env var.
 * Run with --help for the full list. The application command
 * callback handles a baseline set of commands (POLL, ID, CAP, LED,
 * BUZ, OUT, TEXT, COMSET, KEYSET) so the ACU's first poll, capability
 * exchange, and basic output exercise all work out of the box.
 *
 * Secure Channel is opt-in via --sc=scbkd (the spec's well-known
 * default install key) or --sc=scbk:HEX (a custom 32-hex-char key).
 *
 * This is a host tool, not a library — it links libc, parses argv,
 * and prints to stderr. The actual PD library (osdp::pd) and core
 * (osdp::core, osdp::messages) remain freestanding-friendly. */

#include "aes_adapter.h"
#include "pair_adapter.h"
#include "osdp/osdp_commands.h"
#include "osdp/osdp_dispatch.h"
#include "osdp/osdp_pd.h"
#include "osdp/osdp_replies.h"
#include "osdp/osdp_sc.h"
#include "osdp/osdp3.h"
#include "osdp/osdp_sc_crypto.h"
#include "osdp3_adapter.h"
#include "serial.h"

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Volatile flag set by Ctrl-C / SIGINT --------------------------- */

static volatile sig_atomic_t g_should_exit = 0;
static void on_signal(int sig) { (void)sig; g_should_exit = 1; }

/* ---- Defaults ------------------------------------------------------- */

#define DEFAULT_BAUD     9600U
#define DEFAULT_ADDRESS  0x00U

/* Default PDID — vendor "ZBC" (made up, replace freely) + a fixed
 * version/serial. The first 8 bytes of this layout (vendor[3] +
 * model + version + serial[0..2]) form the cUID used by Secure
 * Channel handshakes. */
static const osdp_pdid_t kDefaultPdid = {
    .vendor_code    = { 'Z', 'B', 'C' },
    .model          = 0x01,
    .version        = 0x00,
    .serial         = 0x00000001UL,   /* LE on the wire */
    .firmware_major = 0,
    .firmware_minor = 1,
    .firmware_build = 0,
};

/* Default capability set, mirroring OSDP.Net's PDConsole reference PD
 * (src/PDConsole/appsettings.json) so an ACU that interoperates with
 * PDConsole treats this mock identically. Function codes follow spec
 * Annex B (== OSDP.Net's CapabilityFunction enum).
 *
 * The Communication Security record (FC 9) is what gates Secure Channel:
 * per spec B.10 BOTH bytes are "Bit 0 = AES128 support", so the
 * key-exchange (num_objects) byte must be 0x01. The previous value 0x04
 * left bit 0 CLEAR — advertising "no AES128 key exchange" — so a
 * spec-conformant ACU would never initiate a handshake. */
/* Function codes 8 (CheckCharacterSupport), 9 (CommunicationSecurity) and 10
 * (Receive BufferSize) are deliberately absent: the library computes all three
 * from its own state and injects them into every osdp_CAP answer, and
 * osdp_pd_set_pdcap rejects an application that tries to supply them. That is
 * what gets this tool an fn 10 record it never used to send — and gets its
 * two size bytes in the LSB-then-MSB order Annex B's field names disguise. */
/* Pairing state, ~22 KB of message buffers. File scope rather than a local in
 * main() so it does not sit on the stack; a real PD would put it in .bss the
 * same way, and only when it enables pairing at all. */
static osdp_pd_pair_t g_pair;

static const osdp_pdcap_record_t kDefaultPdcap[] = {
    { .function_code = 1,  .compliance_level = 4, .num_objects = 1 }, /* ContactStatusMonitoring */
    { .function_code = 2,  .compliance_level = 4, .num_objects = 1 }, /* OutputControl */
    { .function_code = 3,  .compliance_level = 1, .num_objects = 0 }, /* CardDataFormat (num must be 0x00 per spec B.4) */
    { .function_code = 4,  .compliance_level = 4, .num_objects = 1 }, /* ReaderLEDControl */
    { .function_code = 5,  .compliance_level = 2, .num_objects = 1 }, /* ReaderAudibleOutput */
    { .function_code = 6,  .compliance_level = 1, .num_objects = 1 }, /* ReaderTextOutput */
    { .function_code = 12, .compliance_level = 0, .num_objects = 0 }, /* SmartCardSupport */
    { .function_code = 13, .compliance_level = 0, .num_objects = 1 }, /* Readers */
    { .function_code = 16, .compliance_level = 2, .num_objects = 0 }, /* OSDPVersion */
};
#define DEFAULT_PDCAP_COUNT (sizeof(kDefaultPdcap) / sizeof(kDefaultPdcap[0]))

/* ---- Application command handler ------------------------------------ */

typedef struct app_state {
    osdp_pdid_t          pdid;
    osdp_pdcap_record_t  pdcap[16];
    size_t               pdcap_count;
    uint8_t              address;
    uint32_t             baud;      /* current line rate (for COMSET) */
    int                  verbose;

    /* Scratch for build_* outputs returned to the PD via reply.payload. */
    uint8_t              scratch[OSDP_PD_BUF_LEN];

    /* Running total of file bytes streamed in (for the -v progress log). */
    uint32_t             file_received;

    /* Reported through the status provider; flipped by --tamper so an
     * operator can watch the ACU react to a state change. */
    bool                 tamper;

    /* Last osdp_ACURXSIZE the ACU declared, for the -v log. */
    uint16_t             acu_rx_size;

    /* Poll-response event queue storage, handed to the library. Sized for a
     * handful of queued card reads. */
    uint8_t              events[512];
} app_state_t;

static const char *cmd_name(uint8_t code)
{
    switch (code) {
    case OSDP_CMD_POLL:   return "POLL";
    case OSDP_CMD_ID:     return "ID";
    case OSDP_CMD_CAP:    return "CAP";
    case OSDP_CMD_LED:    return "LED";
    case OSDP_CMD_BUZ:    return "BUZ";
    case OSDP_CMD_TEXT:   return "TEXT";
    case OSDP_CMD_OUT:    return "OUT";
    case OSDP_CMD_COMSET: return "COMSET";
    case OSDP_CMD_KEYSET: return "KEYSET";
    case OSDP_CMD_FILETRANSFER: return "FILETRANSFER";
    case OSDP_CMD_LSTAT:  return "LSTAT";
    case OSDP_CMD_ISTAT:  return "ISTAT";
    case OSDP_CMD_OSTAT:  return "OSTAT";
    case OSDP_CMD_RSTAT:  return "RSTAT";
    case OSDP_CMD_CHLNG:  return "CHLNG";
    case OSDP_CMD_SCRYPT: return "SCRYPT";
    default:              return "?";
    }
}

static const char *reply_name(uint8_t code)
{
    switch (code) {
    case OSDP_REPLY_ACK:    return "ACK";
    case OSDP_REPLY_NAK:    return "NAK";
    case OSDP_REPLY_PDID:   return "PDID";
    case OSDP_REPLY_PDCAP:  return "PDCAP";
    case OSDP_REPLY_LSTATR: return "LSTATR";
    case OSDP_REPLY_ISTATR: return "ISTATR";
    case OSDP_REPLY_OSTATR: return "OSTATR";
    case OSDP_REPLY_RSTATR: return "RSTATR";
    case OSDP_REPLY_RAW:    return "RAW";
    case OSDP_REPLY_KEYPAD: return "KEYPAD";
    case OSDP_REPLY_COM:    return "COM";
    case OSDP_REPLY_BUSY:   return "BUSY";
    case OSDP_REPLY_CCRYPT: return "CCRYPT";
    case OSDP_REPLY_RMAC_I: return "RMAC_I";
    default:                return "?";
    }
}

static void hex_dump(FILE *f, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%s%02X", i ? " " : "", buf[i]);
    }
}

/* ---- Raw RX tap (-vv) ------------------------------------------------ *
 * The application command handler only sees decoded, non-SCB commands;
 * Secure Channel handshake frames (CHLNG/SCRYPT) and SCS_15..18 wraps
 * are consumed below it and never surface. To diagnose whether an ACU
 * is even attempting SC, -vv wraps the transport read callback and dumps
 * every inbound byte chunk as it arrives off the wire. Tools may use
 * globals; the core library never does. */
/* Silent variant of the tap above. -vv hex-dumps every byte to unbuffered
 * stderr, which costs enough time per chunk to change the very inter-delivery
 * gaps it is being used to measure — an observer effect large enough to turn a
 * passing link into a failing one. --rx-gap-stats records (gap, size) pairs
 * into memory and prints a histogram at shutdown instead. */
#define RX_GAP_SAMPLES 8192

static struct {
    int (*real_read)(void *user, uint8_t *buf, size_t cap);
    int (*real_write)(void *user, const uint8_t *buf, size_t len);
    uint32_t (*now_ms)(void *user);
    uint32_t last_rx_ms;   /* clock at the last non-empty read */
    int verbose;
    bool     gap_stats;
    const osdp_pd_t *pd;   /* to sample osdp_stream_pending at read time */
    uint32_t gaps[RX_GAP_SAMPLES];
    uint16_t sizes[RX_GAP_SAMPLES];
    uint16_t held[RX_GAP_SAMPLES];  /* partial-frame bytes held going in */
    size_t   n_gaps;
    size_t   bytes_this_tick;
    /* Set by the tick loop when it sees a spec-5.8 abort. The gap that caused
     * it cannot be read off the histogram — the abort zeroes the residue, so
     * by the next read there is no partial frame to attribute it to. Instead
     * the flag is carried forward and the NEXT delivery records how long the
     * line was actually quiet, which is the number a candidate timeout has to
     * clear. */
    bool     abort_pending;
    uint32_t abort_gaps[RX_GAP_SAMPLES];
    size_t   n_abort_gaps;
} g_tap;

static int read_tap(void *user, uint8_t *buf, size_t cap)
{
    /* Sampled before the read: this is the residue the decoder was still
     * holding while the gap elapsed. A gap can only abort a receive if there
     * was a receive in progress, so the two have to be recorded together. */
    const size_t pending = (g_tap.pd != NULL)
                               ? osdp_stream_pending(&g_tap.pd->rx) : 0U;
    const int n = g_tap.real_read(user, buf, cap);
    if (n > 0) {
        g_tap.bytes_this_tick += (size_t)n;
    }
    if (n > 0 && g_tap.gap_stats && g_tap.now_ms != NULL) {
        const uint32_t now = g_tap.now_ms(user);
        if (g_tap.abort_pending) {
            g_tap.abort_pending = false;
            if (g_tap.n_abort_gaps < RX_GAP_SAMPLES) {
                g_tap.abort_gaps[g_tap.n_abort_gaps++] = now - g_tap.last_rx_ms;
            }
        }
        if (g_tap.n_gaps < RX_GAP_SAMPLES) {
            g_tap.gaps[g_tap.n_gaps]  = now - g_tap.last_rx_ms;
            g_tap.sizes[g_tap.n_gaps] = (uint16_t)n;
            g_tap.held[g_tap.n_gaps]  = (uint16_t)pending;
            g_tap.n_gaps++;
        }
        g_tap.last_rx_ms = now;
    }
    if (n > 0 && g_tap.verbose >= 2) {
        /* The gap since the previous delivery is the number that matters for
         * spec 5.8: it is what the PD's inter-character timeout measures, and
         * on a USB-serial adapter it is set by the adapter's latency timer,
         * not by the wire. */
        uint32_t now = 0, gap = 0;
        if (g_tap.now_ms != NULL) {
            now = g_tap.now_ms(user);
            gap = now - g_tap.last_rx_ms;
            g_tap.last_rx_ms = now;
        }
        fprintf(stderr, "    [%ums +%ums] rx[%d] ", now, gap, n);
        hex_dump(stderr, buf, (size_t)n);
        fputc('\n', stderr);
    }
    return n;
}

/* The TX side matters for the same reason the RX side does, and more so for
 * pairing: osdp_PAIR and osdp_PAIRR are handled by the pairing driver above
 * the application callback, so an ACK, a NAK and a dropped frame all look
 * identical in the decoded log — which is to say, absent. Only the reply code
 * is dumped, not the whole frame, since a PAIRR fragment is ~500 bytes and
 * burying the exchange in hex defeats the purpose. */
static int write_tap(void *user, const uint8_t *buf, size_t len)
{
    if (len > 0 && g_tap.verbose >= 2) {
        /* Skip the leading 0xFF mark bytes to find the SOM, then the reply
         * code sits at offset 5 (SOM, addr, len_lsb, len_msb, ctrl). */
        size_t off = 0;
        while (off < len && buf[off] == 0xFFu) { off++; }
        if (len - off > 5) {
            const uint8_t code = buf[off + 5];
            /* For a multi-part reply the 6-byte spec-5.10 header is the first
             * thing in the payload, and it is what a stalled transfer shows up
             * in — a repeating offset, or a total that does not match. */
            if ((code == OSDP_REPLY_PAIRR) && (len - off >= 12)) {
                const uint8_t *h = &buf[off + 6];
                fprintf(stderr,
                        "    tx[%zu] reply 0x%02X  mp total=%u off=%u frag=%u\n",
                        len, code,
                        (unsigned)(h[0] | (h[1] << 8)),
                        (unsigned)(h[2] | (h[3] << 8)),
                        (unsigned)(h[4] | (h[5] << 8)));
            } else if ((code == OSDP_REPLY_NAK) && (len - off >= 7)) {
                /* The error code is the whole point of a NAK, and the pairing
                 * driver has several NAK paths that are indistinguishable
                 * without it. */
                fprintf(stderr, "    tx[%zu] reply 0x%02X  nak=0x%02X\n",
                        len, code, buf[off + 6]);
            } else {
                fprintf(stderr, "    tx[%zu] reply 0x%02X\n", len, code);
            }
        } else {
            fprintf(stderr, "    tx[%zu] (short)\n", len);
        }
    }
    return g_tap.real_write(user, buf, len);
}

/* Look up the declared object count for a PDCAP function code (e.g. the
 * number of inputs for FC1, outputs for FC2). Status reports must carry
 * one byte per declared object, so the report length is derived from the
 * advertised capabilities. Returns `dflt` when the function code isn't
 * present in the capability set. */
static uint8_t cap_num_objects(const app_state_t *s, uint8_t fc, uint8_t dflt)
{
    for (size_t i = 0; i < s->pdcap_count; i++) {
        if (s->pdcap[i].function_code == fc) {
            return s->pdcap[i].num_objects;
        }
    }
    return dflt;
}

/* ---- Status providers (osdp_LSTAT / ISTAT / OSTAT / RSTAT) --------------
 *
 * The library frames the reports; these supply the values. A real PD would
 * read GPIO here — the mock reports a healthy device, and lets the operator
 * force a tamper with --tamper so the ACU can be seen reacting to a change.
 * The counts come from the PD's own advertised PDCAP, so what it reports and
 * what it claims cannot drift. */

static void status_local(void *user, uint8_t *tamper, uint8_t *power)
{
    const app_state_t *s = (const app_state_t *)user;
    *tamper = s->tamper ? OSDP_LSTATR_TAMPER : OSDP_LSTATR_NORMAL;
    *power  = OSDP_LSTATR_NORMAL;
}

static size_t status_fill(const app_state_t *s, uint8_t fc, uint8_t value,
                          uint8_t *out, size_t cap)
{
    size_t n = cap_num_objects(s, fc, 1);
    if (n > cap) {
        n = cap;
    }
    (void)memset(out, value, n);
    return n;
}

static size_t status_inputs(void *user, uint8_t *out, size_t cap)
{
    return status_fill((const app_state_t *)user, 1 /* contact monitor */,
                       OSDP_ISTATR_INACTIVE, out, cap);
}

static size_t status_outputs(void *user, uint8_t *out, size_t cap)
{
    return status_fill((const app_state_t *)user, 2 /* output control */,
                       OSDP_OSTATR_INACTIVE, out, cap);
}

static size_t status_readers(void *user, uint8_t *out, size_t cap)
{
    return status_fill((const app_state_t *)user, 13 /* readers */,
                       OSDP_RSTATR_NORMAL, out, cap);
}

/* ---- Library-handled command hooks -------------------------------------- */

static osdp_status_t on_abort(void *user)
{
    app_state_t *s = (app_state_t *)user;
    fprintf(stderr, "*** ABORT: operation cancelled by ACU\n");
    s->file_received = 0;
    return OSDP_OK;
}

static void on_acurxsize(void *user, uint16_t max_size)
{
    app_state_t *s = (app_state_t *)user;
    fprintf(stderr, "*** ACURXSIZE: ACU can receive %u bytes\n",
            (unsigned)max_size);
    s->acu_rx_size = max_size;
}

static osdp_status_t on_keepactive(void *user, uint16_t time_ms)
{
    (void)user;
    fprintf(stderr, "*** KEEPACTIVE: hold reader active for %u ms\n",
            (unsigned)time_ms);
    return OSDP_OK;
}

static osdp_status_t app_handler(void           *user,
                                 uint8_t         cmd_code,
                                 const uint8_t  *payload,
                                 size_t          payload_len,
                                 osdp_pd_reply_t *reply)
{
    app_state_t *s = (app_state_t *)user;

    if (s->verbose >= 1) {
        fprintf(stderr, "<-- recv   PD 0x%02X  cmd %s",
                s->address, cmd_name(cmd_code));
        if (payload_len > 0) {
            fprintf(stderr, "  payload[%zu]=", payload_len);
            hex_dump(stderr, payload, payload_len);
        }
        fputc('\n', stderr);
    }

    osdp_status_t r = OSDP_OK;
    switch (cmd_code) {
    case OSDP_CMD_POLL:
        reply->code        = OSDP_REPLY_ACK;
        reply->payload     = NULL;
        reply->payload_len = 0;
        break;

    case OSDP_CMD_ID: {
        size_t built = 0;
        r = osdp_pdid_build(&s->pdid, s->scratch,
                            sizeof(s->scratch), &built);
        if (r != OSDP_OK) { r = OSDP_ERR_BAD_PAYLOAD; break; }
        reply->code        = OSDP_REPLY_PDID;
        reply->payload     = s->scratch;
        reply->payload_len = built;
        break;
    }

    /* osdp_CAP is answered by the library from the records bound with
     * osdp_pd_set_pdcap in main(), so it never reaches this handler — the same
     * arrangement as osdp_COMSET below. Falling back to a hand-built reply
     * here would only differ from the library's by omitting the three reserved
     * records it computes, so there is nothing useful to keep. */

    /* osdp_COMSET is intercepted by the library (it replies osdp_COM and
     * mutates the PD address), so it never reaches this handler — see the
     * comset decide/applied hooks registered in main(). */
    case OSDP_CMD_LED:
    case OSDP_CMD_BUZ:
    case OSDP_CMD_OUT:
    case OSDP_CMD_TEXT:
    case OSDP_CMD_KEYSET:
        reply->code        = OSDP_REPLY_ACK;
        reply->payload     = NULL;
        reply->payload_len = 0;
        break;

    /* osdp_LSTAT / ISTAT / OSTAT / RSTAT no longer appear here: they are
     * answered by the library from the status provider registered in main().
     * This mock used to hand-build all four reports, which is exactly the
     * duplication osdp_pd_set_status_provider removed. Likewise osdp_ABORT,
     * osdp_ACURXSIZE and osdp_KEEPACTIVE are library-handled via their hooks. */

    case OSDP_CMD_MFG: {
        /* Manufacturer-specific messages stay with the application by
         * design — only the vendor knows what the bytes mean. Answer our own
         * vendor code and refuse anyone else's. */
        osdp_mfg_cmd_t req;
        if (osdp_mfg_decode(payload, payload_len, &req) != OSDP_OK) {
            r = OSDP_ERR_BAD_PAYLOAD;
            break;
        }
        if (memcmp(req.vendor_code, s->pdid.vendor_code, 3) != 0) {
            r = OSDP_ERR_INVALID_ARG;    /* -> NAK 0x09 */
            break;
        }
        /* Echo the request data back, so the ACU can check the round-trip. */
        osdp_mfgrep_t rep = { .data = req.data, .data_len = req.data_len };
        (void)memcpy(rep.vendor_code, s->pdid.vendor_code, 3);
        size_t built = 0;
        r = osdp_mfgrep_build(&rep, s->scratch, sizeof(s->scratch), &built);
        if (r != OSDP_OK) { r = OSDP_ERR_BAD_PAYLOAD; break; }
        reply->code        = OSDP_REPLY_MFGREP;
        reply->payload     = s->scratch;
        reply->payload_len = built;
        break;
    }

    default:
        r = OSDP_ERR_NOT_SUPPORTED;
        break;
    }

    /* Mirror the outbound reply (or framework-synthesized NAK for an
     * unsupported command) so the user can see both halves of the
     * exchange. SC handshake / SCS_15..18 wrap-unwrap happen below this
     * layer and don't surface here. */
    if (r == OSDP_OK) {
        fprintf(stderr, "--> reply  PD 0x%02X  cmd %s -> %s",
                s->address, cmd_name(cmd_code), reply_name(reply->code));
        if (reply->payload_len > 0) {
            fprintf(stderr, "  payload[%zu]=", reply->payload_len);
            hex_dump(stderr, reply->payload, reply->payload_len);
        }
        fputc('\n', stderr);
    } else if (r == OSDP_ERR_NOT_SUPPORTED) {
        fprintf(stderr,
                "--> reply  PD 0x%02X  cmd %s -> NAK  nak_code=0x03\n",
                s->address, cmd_name(cmd_code));
    }

    return r;
}

/* ---- CLI -------------------------------------------------------------- */

typedef struct cli {
    const char  *port;
    unsigned int baud;
    uint8_t      address;
    enum {
        SC_NONE,
        SC_SCBKD,
        SC_SCBK_CUSTOM,
        SC_SCBK2          /* OSDP 3: 32-byte AES-256 SCBK */
    }            sc_mode;
    uint8_t      sc_custom_key[OSDP_SC_KEY_LEN];
    uint8_t      osdp3_key[OSDP3_KEY_LEN];
    bool         pair;          /* OSDP 3 asymmetric pairing; supersedes sc_mode */
    int          verbose;
    bool         tamper;        /* report tamper in osdp_LSTATR */
    unsigned int card_every_ms; /* 0 = off; queue an osdp_RAW this often */
    bool         rx_gap_stats;  /* histogram of inter-delivery RX gaps */
    unsigned int run_ms;        /* 0 = until Ctrl-C; else exit after this long */
} cli_t;

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s [options]\n"
        "  --port NAME        serial port (default $OSDP_INTEROP_PD_PORT)\n"
        "                       Win32 examples: COM3, \\\\\\\\.\\\\COM23\n"
        "                       POSIX examples: /dev/ttyUSB0, /dev/cu.usbserial-XXX\n"
        "  --address N        7-bit PD address (0x00..0x7E, default 0x00)\n"
        "  --rx-gap-stats     histogram of RX inter-delivery gaps + a count\n"
        "                       of spec-5.8 inter-character aborts, printed\n"
        "                       at shutdown (unlike -vv, does not perturb\n"
        "                       the timing it measures)\n"
        "  --run-ms N         exit after N ms via the normal shutdown path\n"
        "  --baud N           baud rate (default 9600)\n"
        "  --sc=MODE          Secure Channel: 'off' (default), 'scbkd' (SCBK-D),\n"
        "                                     'scbk:HEX32' (OSDP 2 custom 16-byte key),\n"
        "                                     'scbk2:HEX64' (OSDP 3 AES-256 32-byte key)\n"
        "  --pair             OSDP 3 asymmetric pairing (ML-KEM-768 / ML-DSA-44).\n"
        "                       Configures OSDP 3 with NO pre-shared key and waits\n"
        "                       for an ACU to pair; the derived SCBK is applied in\n"
        "                       place, so the ACU's next CHLNG establishes OSDP 3 on\n"
        "                       the same connection. Overrides --sc. Uses a\n"
        "                       demonstration credential — see osdp-pair-provision.\n"
        "  --tamper           report a tamper condition in osdp_LSTATR\n"
        "  --card-every MS    queue a synthetic card read (osdp_RAW) every MS\n"
        "                       milliseconds, delivered on the next osdp_POLL\n"
        "  -v / -vv           print decoded commands (-v) or every byte (-vv)\n"
        "  -h, --help         this help\n",
        prog);
}

/* Parse `n*2` hex chars into an n-byte key. Returns true on success. */
static bool parse_hex_keyn(const char *s, uint8_t *out, size_t n)
{
    if (s == NULL || strlen(s) != n * 2U) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        if (sscanf(s + i * 2, "%2x", &b) != 1) return false;
        out[i] = (uint8_t)b;
    }
    return true;
}

static bool parse_args(int argc, char **argv, cli_t *out)
{
    (void)memset(out, 0, sizeof(*out));
    out->port    = getenv("OSDP_INTEROP_PD_PORT");
    out->baud    = DEFAULT_BAUD;
    out->address = DEFAULT_ADDRESS;
    out->sc_mode = SC_NONE;
    out->verbose = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(argv[0]);
            exit(0);
        } else if (strcmp(a, "-v") == 0) {
            out->verbose = 1;
        } else if (strcmp(a, "-vv") == 0) {
            out->verbose = 2;
        } else if (strcmp(a, "--rx-gap-stats") == 0) {
            out->rx_gap_stats = true;
        } else if (strcmp(a, "--run-ms") == 0 && i + 1 < argc) {
            out->run_ms = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "--tamper") == 0) {
            out->tamper = true;
        } else if (strcmp(a, "--pair") == 0) {
            out->pair = true;
        } else if (strcmp(a, "--card-every") == 0 && i + 1 < argc) {
            out->card_every_ms = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
            out->port = argv[++i];
        } else if (strcmp(a, "--baud") == 0 && i + 1 < argc) {
            out->baud = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "--address") == 0 && i + 1 < argc) {
            const unsigned long v = strtoul(argv[++i], NULL, 0);
            /* A configured working address is 0x00..0x7E. 0x7F is the
             * configuration/broadcast address: the PD always also responds
             * to it, but it is never assigned as a working address. */
            if (v > 0x7EU) {
                fprintf(stderr, "address out of range: 0x%lx\n", v);
                return false;
            }
            out->address = (uint8_t)v;
        } else if (strncmp(a, "--sc=", 5) == 0) {
            const char *mode = a + 5;
            if (strcmp(mode, "off") == 0) {
                out->sc_mode = SC_NONE;
            } else if (strcmp(mode, "scbkd") == 0) {
                out->sc_mode = SC_SCBKD;
            } else if (strncmp(mode, "scbk2:", 6) == 0) {
                if (!parse_hex_keyn(mode + 6, out->osdp3_key,
                                    OSDP3_KEY_LEN)) {
                    fprintf(stderr,
                            "--sc=scbk2:HEX requires 64 hex chars (32 bytes)\n");
                    return false;
                }
                out->sc_mode = SC_SCBK2;
            } else if (strncmp(mode, "scbk:", 5) == 0) {
                if (!parse_hex_keyn(mode + 5, out->sc_custom_key,
                                    OSDP_SC_KEY_LEN)) {
                    fprintf(stderr,
                            "--sc=scbk:HEX requires 32 hex chars (16 bytes)\n");
                    return false;
                }
                out->sc_mode = SC_SCBK_CUSTOM;
            } else {
                fprintf(stderr, "unknown --sc mode: %s\n", mode);
                return false;
            }
        } else {
            fprintf(stderr, "unknown argument: %s\n", a);
            usage(argv[0]);
            return false;
        }
    }

    if (out->port == NULL || out->port[0] == '\0') {
        fprintf(stderr,
                "no port specified — set $OSDP_INTEROP_PD_PORT or pass --port\n");
        return false;
    }
    return true;
}

/* ---- osdp_COMSET hooks ----------------------------------------------- */

/* Threaded into the COMSET callbacks: the open serial port (to switch its
 * baud) and the app state (to track the current address/baud and honour
 * -v verbosity). */
typedef struct comset_ctx {
    serial_ctx_t *serial;
    app_state_t  *app;
} comset_ctx_t;

/* Decide phase: accept the requested address; accept the requested baud
 * only if the serial layer can actually switch to it, otherwise keep the
 * current rate so the osdp_COM reply is truthful (spec 6.13). */
static void mock_comset_decide(void *user, uint8_t req_addr, uint32_t req_baud,
                               uint8_t *eff_addr, uint32_t *eff_baud)
{
    comset_ctx_t *c = (comset_ctx_t *)user;
    *eff_addr = req_addr;
    if (serial_baud_supported(req_baud)) {
        *eff_baud = req_baud;
    } else {
        *eff_baud = c->app->baud;
        fprintf(stderr,
                "COMSET: requested baud %u unsupported, keeping %u\n",
                (unsigned)req_baud, (unsigned)c->app->baud);
    }
}

/* Apply phase: the osdp_COM reply has been sent and the PD has already
 * adopted `address`. Mirror it into the app state and switch the UART baud
 * (a real PD would also persist both to non-volatile storage here). */
static void mock_comset_applied(void *user, uint8_t address, uint32_t baud)
{
    comset_ctx_t *c = (comset_ctx_t *)user;
    c->app->address = address;
    if (baud != c->app->baud) {
        char err[128];
        if (serial_set_baud(c->serial, baud, err, sizeof(err))) {
            c->app->baud = baud;
        } else {
            fprintf(stderr, "COMSET: serial_set_baud(%u) failed: %s\n",
                    (unsigned)baud, err);
        }
    }
    fprintf(stderr, "=== COMSET applied: address 0x%02X, baud %u ===\n",
            address, (unsigned)c->app->baud);
}

/* ---- osdp_FILETRANSFER receiver -------------------------------------- */

/* Per-fragment file evaluation in STREAMING mode: the library hands us each
 * fragment (info->fragment / fragment_len) as it arrives without buffering
 * the whole file — info->data is NULL — so RAM use is independent of file
 * size. A real PD would write info->fragment straight to a flash staging
 * partition here (and could validate a firmware header at offset 0, rejecting
 * with OSDP_ERR_BAD_PAYLOAD → FtStatusDetail -3). We just log progress and
 * accept, which makes the library report proceed (0) mid-file and processed
 * (1) on the final fragment. */
static osdp_status_t mock_file_eval(void *user, const osdp_pd_file_info_t *info)
{
    app_state_t *app = (app_state_t *)user;
    app->file_received = info->received;
    if (app->verbose > 0) {
        fprintf(stderr,
                "FILETRANSFER: type 0x%02X  %u/%u bytes  offset %u%s\n",
                info->ft_type, (unsigned)info->received,
                (unsigned)info->total_size, (unsigned)info->offset,
                info->complete ? "  [complete]" : "");
    }
    if (info->complete) {
        fprintf(stderr,
                "=== FILETRANSFER complete: %u bytes (type 0x%02X) ===\n",
                (unsigned)info->total_size, info->ft_type);
    }
    return OSDP_OK;
}

/* ---- Main ------------------------------------------------------------ */

/* Derive the 8-byte cUID from a PDID per spec D.4.3: cUID is the first
 * 8 bytes of the PDID byte stream (vendor[3] + model + version +
 * serial[0..2]). */
static void cuid_from_pdid(const osdp_pdid_t *pdid,
                           uint8_t out[OSDP_SC_CUID_LEN])
{
    uint8_t pdid_bytes[OSDP_PDID_PAYLOAD_BYTES];
    size_t  built = 0;
    if (osdp_pdid_build(pdid, pdid_bytes, sizeof(pdid_bytes), &built)
            != OSDP_OK || built < OSDP_SC_CUID_LEN) {
        (void)memset(out, 0, OSDP_SC_CUID_LEN);
        return;
    }
    (void)memcpy(out, pdid_bytes, OSDP_SC_CUID_LEN);
}

int main(int argc, char **argv)
{
    cli_t cli;
    if (!parse_args(argc, argv, &cli)) return 2;

    /* Application state for the command callback. */
    app_state_t app;
    (void)memset(&app, 0, sizeof(app));
    app.pdid        = kDefaultPdid;
    app.pdcap_count = DEFAULT_PDCAP_COUNT;
    (void)memcpy(app.pdcap, kDefaultPdcap, sizeof(kDefaultPdcap));
    app.address     = cli.address;
    app.baud        = cli.baud;
    app.verbose     = cli.verbose;
    app.tamper      = cli.tamper;
    app.acu_rx_size = 0;

    /* Open the serial port. */
    osdp_pd_transport_t transport;
    char err[256];
    serial_ctx_t *serial = serial_open(cli.port, cli.baud,
                                       &transport, err, sizeof(err));
    if (serial == NULL) {
        fprintf(stderr, "osdp-pd-mock: %s\n", err);
        return 1;
    }

    /* Install the raw-RX tap (-vv) by wrapping the transport's read
     * callback before the PD copies the vtable. */
    g_tap.real_read  = transport.read;
    g_tap.real_write = transport.write;
    g_tap.now_ms     = transport.now_ms;
    g_tap.verbose    = cli.verbose;
    g_tap.gap_stats  = cli.rx_gap_stats;
    transport.read   = read_tap;
    transport.write  = write_tap;

    /* Initialise the PD. */
    osdp_pd_t pd;
    osdp_pd_init(&pd, cli.address);
    g_tap.pd = &pd;
    osdp_pd_set_transport(&pd, &transport);
    osdp_pd_set_command_handler(&pd, app_handler, &app);

    /* osdp_COMSET: let the library drive the reply/address change and use
     * the applied hook to switch the UART baud on this host tool. */
    comset_ctx_t comset_ctx = { .serial = serial, .app = &app };
    osdp_pd_set_comset_handler(&pd, mock_comset_decide, mock_comset_applied,
                               &comset_ctx);

    /* osdp_FILETRANSFER: use STREAMING mode — the library hands each fragment
     * to mock_file_eval without buffering the whole file, so the tool handles
     * arbitrarily large images with no reassembly buffer. */
    osdp_pd_set_file_stream(&pd, mock_file_eval, &app);

    /* Status reports (osdp_LSTAT / ISTAT / OSTAT / RSTAT) are built by the
     * library from these; the mock used to hand-build all four. */
    static const osdp_pd_status_provider_t status_provider = {
        .local   = status_local,
        .inputs  = status_inputs,
        .outputs = status_outputs,
        .readers = status_readers,
    };
    osdp_pd_set_status_provider(&pd, &status_provider, &app);

    /* Poll-response queue: --card-every feeds synthetic osdp_RAW reads into
     * it, and the library returns them in place of the ACK on the next poll. */
    osdp_pd_set_event_queue(&pd, app.events, sizeof(app.events));

    /* Library-handled commands with application-visible side effects. */
    osdp_pd_set_abort_handler     (&pd, on_abort,      &app);
    osdp_pd_set_acurxsize_handler (&pd, on_acurxsize,  &app);
    osdp_pd_set_keepactive_handler(&pd, on_keepactive, &app);

    /* The PDCAP consistency check lives further down, after Secure Channel is
     * configured — that is the point at which this PD's real capabilities are
     * known. */

    /* Optionally configure Secure Channel. The crypto vtable, the cUID
     * (derived from our PDID), and the requested key all need to be
     * set before the first inbound CHLNG / SCRYPT. */
    if (cli.pair) {
        /* Pairing mode: OSDP 3 is configured except for its key, because
         * deriving that key is exactly what pairing is for. The SCBK lands in
         * pd->osdp3 when the exchange completes, and the ACU's next CHLNG then
         * runs the ordinary SCS_21..28 handshake on the same connection. */
        uint8_t cuid[OSDP3_CUID_LEN];
        cuid_from_pdid(&app.pdid, cuid);
        osdp_pd_set_osdp3_crypto(&pd, pd_mock_osdp3_crypto());
        osdp_pd_set_osdp3_cuid  (&pd, cuid);
        if (!pd_mock_pair_attach(&pd, &g_pair)) {
            serial_close(serial);
            return 1;
        }
    } else if (cli.sc_mode == SC_SCBK2) {
        /* OSDP 3: AES-256-GCM / KMAC256, 32-byte SCBK, 8-byte cUID. */
        uint8_t cuid[OSDP3_CUID_LEN];
        cuid_from_pdid(&app.pdid, cuid);
        osdp_pd_set_osdp3_crypto(&pd, pd_mock_osdp3_crypto());
        osdp_pd_set_osdp3_cuid  (&pd, cuid);
        osdp_pd_set_osdp3_scbk  (&pd, cli.osdp3_key);
    } else if (cli.sc_mode != SC_NONE) {
        uint8_t cuid[OSDP_SC_CUID_LEN];
        cuid_from_pdid(&app.pdid, cuid);
        osdp_pd_set_sc_crypto(&pd, pd_mock_aes_crypto());
        osdp_pd_set_sc_cuid  (&pd, cuid);
        if (cli.sc_mode == SC_SCBKD) {
            osdp_pd_set_sc_scbk_d(&pd, OSDP_SCBK_DEFAULT);
        } else { /* SC_SCBK_CUSTOM */
            osdp_pd_set_sc_scbk(&pd, cli.sc_custom_key);
        }
    }

    /* Hand the capability set to the library, which answers osdp_CAP with it
     * from here on plus the three records it computes for itself (fn 8, 9 and
     * 10 — see kDefaultPdcap). The AES128 advertisement that used to be
     * patched in by hand here is one of those: fn 9 now reports this PD's real
     * key state, so there is nothing left to correct.
     *
     * Runs AFTER the Secure Channel setup above, because that is what the
     * computed records describe. An earlier version of the equivalent check
     * sat before it and reported every --sc run as inconsistent, which is
     * exactly the false alarm that gets a check switched off.
     *
     * osdp_pd_set_pdcap validates before it binds, so a rejection means this
     * tool is advertising something it cannot honour. Report and carry on
     * unbound — osdp_CAP then falls through to the handler, which no longer
     * answers it, so the ACU sees a NAK rather than a plausible lie. */
    {
        size_t bad = 0;
        const osdp_status_t cap_bind =
            osdp_pd_set_pdcap(&pd, app.pdcap, app.pdcap_count, &bad);
        if (cap_bind != OSDP_OK) {
            fprintf(stderr,
                    "warning: PDCAP record %zu (function code %u) was "
                    "rejected (%d); osdp_CAP will not be answered\n",
                    bad, (unsigned)app.pdcap[bad].function_code,
                    (int)cap_bind);
        }
    }

    fprintf(stderr,
            "osdp-pd-mock: PD listening on %s @ %u baud, address 0x%02x,"
            " SC=%s (Ctrl-C to exit)\n",
            cli.port, cli.baud, cli.address,
            cli.pair                      ? "OSDP 3 via pairing (no pre-shared key)"
          : cli.sc_mode == SC_NONE        ? "off"
          : cli.sc_mode == SC_SCBKD       ? "SCBK-D"
          : cli.sc_mode == SC_SCBK2       ? "OSDP 3 (AES-256)"
                                          : "SCBK (custom)");
    if (cli.pair) {
        fprintf(stderr,
                "osdp-pd-mock: pairing credential subject %s"
                " (demonstration CA — not for production)\n",
                pd_mock_pair_subject());
    }

    /* Catch Ctrl-C for orderly shutdown. */
    signal(SIGINT, on_signal);

    /* Tick loop. The application command callback can't observe Secure
     * Channel (CHLNG/SCRYPT and SCS_15..18 wrap/unwrap happen below it),
     * so watch the established flag here and announce transitions. */
    bool     sc_was_up    = false;
    uint32_t last_card_ms = 0;   /* clock at the last synthetic card read */
    uint32_t card_serial  = 0;
    /* --run-ms exists so an unattended trial ends through the normal shutdown
     * path: killing the process skips it, and with it the --rx-gap-stats
     * summary. */
    const uint32_t start_ms = (transport.now_ms != NULL)
                                  ? transport.now_ms(transport.user) : 0U;
    /* Counts spec-5.8 aborts exactly. Nothing else can empty the decoder on a
     * tick that read no bytes: osdp_stream_next only retires a frame when new
     * input completes one. So "no bytes read, residue went from >0 to 0" is
     * the inter-character timeout firing, and the residue is how much of a
     * frame it threw away. */
    size_t prev_pending = 0, aborts = 0, aborted_bytes = 0;
    while (!g_should_exit) {
        g_tap.bytes_this_tick = 0;
        osdp_pd_tick(&pd);
        if (cli.rx_gap_stats) {
            const size_t now_pending = osdp_stream_pending(&pd.rx);
            if (g_tap.bytes_this_tick == 0U && prev_pending > 0U &&
                now_pending == 0U) {
                aborts++;
                aborted_bytes += prev_pending;
                g_tap.abort_pending = true;
            }
            prev_pending = now_pending;
        }

        if (cli.run_ms > 0U && transport.now_ms != NULL &&
            (uint32_t)(transport.now_ms(transport.user) - start_ms) >=
                cli.run_ms) {
            break;
        }

        if (cli.sc_mode != SC_NONE) {
            const bool sc_now = (cli.sc_mode == SC_SCBK2)
                                    ? osdp_pd_osdp3_established(&pd)
                                    : osdp_pd_sc_established(&pd);
            if (sc_now != sc_was_up) {
                fprintf(stderr, "=== Secure Channel%s %s ===\n",
                        cli.sc_mode == SC_SCBK2 ? " 2" : "",
                        sc_now ? "ESTABLISHED" : "torn down");
                sc_was_up = sc_now;
            }
        }

        /* Synthetic card reads. A real PD would enqueue from its reader ISR;
         * the timing here just gives an ACU something to observe. The library
         * returns the queued osdp_RAW in place of the ACK on the next poll,
         * and discards anything still queued if the link drops (spec
         * 7.11/7.12), so a card read never arrives late after a reconnect. */
        if (cli.card_every_ms > 0 && transport.now_ms != NULL) {
            /* Real clock, not a tick count: one loop iteration is a tick plus
             * whatever the serial I/O took, which is nowhere near the 2 ms
             * sleep. Counting iterations made --card-every 2000 fire roughly
             * every 11 s. */
            const uint32_t now = transport.now_ms(transport.user);
            if (last_card_ms == 0) {
                last_card_ms = now;
            }
            if ((uint32_t)(now - last_card_ms) >= cli.card_every_ms) {
                last_card_ms = now;
                card_serial++;

                /* 26-bit Wiegand-shaped payload: reader 0, format 0,
                 * bit count 26, then the card bits. Content is arbitrary —
                 * what matters on the wire is that a RAW appears. */
                const uint8_t bits[4] = {
                    (uint8_t)(card_serial >> 16), (uint8_t)(card_serial >> 8),
                    (uint8_t)card_serial,         0x00,
                };
                const osdp_raw_t raw = {
                    .reader_no    = 0,
                    .format_code  = 0,
                    .bit_count    = 26,
                    .bit_data     = bits,
                    .bit_data_len = sizeof(bits),
                };
                uint8_t body[32];
                size_t  body_len = 0;
                if (osdp_raw_build(&raw, body, sizeof(body),
                                   &body_len) == OSDP_OK) {
                    const osdp_status_t q =
                        osdp_pd_enqueue_event(&pd, OSDP_REPLY_RAW,
                                              body, body_len);
                    if (q == OSDP_OK) {
                        fprintf(stderr, "*** queued card read #%u "
                                        "(delivered on next POLL)\n",
                                (unsigned)card_serial);
                    } else {
                        fprintf(stderr, "*** card read #%u DROPPED "
                                        "(queue full)\n",
                                (unsigned)card_serial);
                    }
                }
            }
        }

        serial_sleep_ms(2);  /* a 9600-baud byte is ~1ms; 2ms is fine */
    }

    fprintf(stderr, "\nosdp-pd-mock: shutting down\n");

    if (g_tap.gap_stats) {
        /* Buckets chosen around OSDP_PD_INTERCHAR_TIMEOUT_MS: anything at or
         * past it is a gap that aborts a receive in progress. */
        static const uint32_t edge[] = { 1, 5, 10, 15, 20, 30, 50, 100 };
        size_t   bucket[9] = { 0 };
        size_t   over = 0, mid_frame = 0, fatal = 0;
        uint32_t worst = 0, worst_mid = 0;
        for (size_t i = 1; i < g_tap.n_gaps; i++) {   /* skip the first, no predecessor */
            const uint32_t g = g_tap.gaps[i];
            size_t b = 0;
            while (b < 8U && g >= edge[b]) { b++; }
            bucket[b]++;
            if (g >= OSDP_PD_INTERCHAR_TIMEOUT_MS) { over++; }
            if (g > worst) { worst = g; }
            if (g_tap.held[i] > 0U) {
                mid_frame++;
                if (g > worst_mid) { worst_mid = g; }
                /* The abort needs the residue to sit unchanged across two
                 * consecutive ticks, so the deadline is measured from the
                 * previous look, not this one. */
                if (g >= OSDP_PD_INTERCHAR_TIMEOUT_MS) { fatal++; }
            }
        }
        fprintf(stderr, "\nRX inter-delivery gaps (%zu reads):\n", g_tap.n_gaps);
        for (size_t b = 0; b < 9U; b++) {
            if (bucket[b] == 0) { continue; }
            if (b == 0) {
                fprintf(stderr, "    <   1 ms : %zu\n", bucket[0]);
            } else if (b == 8U) {
                fprintf(stderr, "  >= 100 ms : %zu\n", bucket[8]);
            } else {
                fprintf(stderr, "  >=%4u ms : %zu\n",
                        (unsigned)edge[b - 1], bucket[b]);
            }
        }
        fprintf(stderr,
                "  worst %u ms; %zu gap(s) >= the %u ms inter-character "
                "timeout\n",
                (unsigned)worst, over, (unsigned)OSDP_PD_INTERCHAR_TIMEOUT_MS);
        fprintf(stderr,
                "  mid-frame (decoder holding a partial frame): %zu gap(s), "
                "worst %u ms, %zu >= the timeout\n",
                mid_frame, (unsigned)worst_mid, fatal);
        fprintf(stderr,
                "  spec-5.8 aborts: %zu, discarding %zu byte(s) of "
                "partially-received frames\n",
                aborts, aborted_bytes);
        if (g_tap.n_abort_gaps > 0U) {
            /* Insertion sort — a few dozen entries at most. */
            for (size_t i = 1; i < g_tap.n_abort_gaps; i++) {
                const uint32_t v = g_tap.abort_gaps[i];
                size_t j = i;
                while (j > 0U && g_tap.abort_gaps[j - 1U] > v) {
                    g_tap.abort_gaps[j] = g_tap.abort_gaps[j - 1U];
                    j--;
                }
                g_tap.abort_gaps[j] = v;
            }
            fprintf(stderr,
                    "  quiet interval that caused each abort: min %u ms, "
                    "median %u ms, max %u ms (n=%zu)\n",
                    (unsigned)g_tap.abort_gaps[0],
                    (unsigned)g_tap.abort_gaps[g_tap.n_abort_gaps / 2U],
                    (unsigned)g_tap.abort_gaps[g_tap.n_abort_gaps - 1U],
                    g_tap.n_abort_gaps);
            fprintf(stderr, "  all: ");
            for (size_t i = 0; i < g_tap.n_abort_gaps; i++) {
                fprintf(stderr, "%s%u", i ? " " : "",
                        (unsigned)g_tap.abort_gaps[i]);
            }
            fputc('\n', stderr);
        }
    }

    serial_close(serial);
    return 0;
}
