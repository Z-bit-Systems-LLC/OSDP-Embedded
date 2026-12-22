// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* Win32 serial-port adapter for osdp-pd-mock.
 *
 * Uses the classic "polling" timeout configuration so ReadFile() never
 * blocks: ReadIntervalTimeout = MAXDWORD with both totals zeroed
 * causes ReadFile to return immediately with whatever bytes were
 * already in the driver's queue (zero is a valid result). That matches
 * the osdp_pd_transport_t contract (read returns 0 on idle, never
 * negative).
 *
 * For COM ports beyond COM9, callers should pass "\\\\.\\COM23" — the
 * UNC-prefixed form that Win32 requires for two-digit COMs. We accept
 * either form; the user's CLI value is forwarded verbatim. */

#include "serial.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

struct serial_ctx {
    HANDLE handle;

    /* Spec 5.7 idle-line guard: the line rate, and the performance-counter
     * time of the last read that returned bytes (0 until one has). */
    unsigned int  baud;
    LARGE_INTEGER last_rx;

    /* Driver-reported line errors. A frame that fails its CRC has either been
     * corrupted on the wire (framing / parity) or lost bytes because this
     * process did not drain the driver's receive queue fast enough (RXOVER) —
     * two very different bugs that look identical from the OSDP layer, which
     * only ever sees "bad check". */
    unsigned long rx_over;
    unsigned long overrun;
    unsigned long framing;
    unsigned long parity;
    unsigned long brk;
};

/* ---- Transport callbacks --------------------------------------------- */

static int win_read(void *user, uint8_t *buf, size_t cap)
{
    serial_ctx_t *ctx = (serial_ctx_t *)user;
    if (ctx == NULL || ctx->handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    /* Ask the driver whether anything went wrong since the last read. This
     * also clears the error state, which ReadFile needs before it will
     * deliver further bytes after a hard error. */
    DWORD    errors = 0;
    COMSTAT  stat;
    (void)memset(&stat, 0, sizeof(stat));
    if (ClearCommError(ctx->handle, &errors, &stat) && errors != 0) {
        if (errors & CE_RXOVER)   { ctx->rx_over++; }
        if (errors & CE_OVERRUN)  { ctx->overrun++; }
        if (errors & CE_FRAME)    { ctx->framing++; }
        if (errors & CE_RXPARITY) { ctx->parity++; }
        if (errors & CE_BREAK)    { ctx->brk++; }
        fprintf(stderr,
                "*** serial error 0x%lX:%s%s%s%s%s queued=%lu"
                "  totals rxover=%lu overrun=%lu frame=%lu parity=%lu break=%lu\n",
                (unsigned long)errors,
                (errors & CE_RXOVER)   ? " RXOVER"  : "",
                (errors & CE_OVERRUN)  ? " OVERRUN" : "",
                (errors & CE_FRAME)    ? " FRAME"   : "",
                (errors & CE_RXPARITY) ? " PARITY"  : "",
                (errors & CE_BREAK)    ? " BREAK"   : "",
                (unsigned long)stat.cbInQue,
                ctx->rx_over, ctx->overrun, ctx->framing,
                ctx->parity, ctx->brk);
    }

    DWORD got = 0;
    /* SetCommTimeouts has been configured so this returns immediately
     * with whatever's available (0 if nothing). */
    if (!ReadFile(ctx->handle, buf, (DWORD)cap, &got, NULL)) {
        return 0;
    }
    if (got > 0) {
        (void)QueryPerformanceCounter(&ctx->last_rx);
    }
    return (int)got;
}

/* Spec 5.7: "The transmitting device shall guarantee an equivalent of two
 * UTF-8 characters idle time before it may access the communication
 * channel", so an RS-485 converter can sense the line has gone idle and turn
 * around. The state machine replies in the same tick that completes the
 * command, which on a fast host is microseconds after its last byte — inside
 * the 2.08 ms that two 8-N-1 characters take at 9600 baud. OSDP.Net's PD,
 * replying a median 71 us after each command, saw a Mercury panel retransmit
 * about a quarter of them.
 *
 * The wait is measured from the last read that returned bytes. Those bytes
 * reached the driver no later than that read, so the line has been idle at
 * least this long by the time the reply starts — USB latency on either side
 * only adds to it. A write long after the last byte (the next command of a
 * polling cycle) does not wait at all, and nor does a frame's second
 * write(), since nothing has been received in between.
 *
 * Sleep() is too coarse for a 2 ms wait — it overshoots to the 15.6 ms timer
 * tick — so this yields in a loop on the performance counter. The longest it
 * can run is two characters at the lowest rate the tool is opened at. */
#define SERIAL_IDLE_BITS 20U   /* 2 characters x 10 bits (8-N-1) */

static void wait_for_idle_line(const serial_ctx_t *ctx)
{
    if (ctx->last_rx.QuadPart == 0 || ctx->baud == 0U) {
        return;
    }
    LARGE_INTEGER freq;
    if (!QueryPerformanceFrequency(&freq)) {
        return;
    }
    const LONGLONG deadline = ctx->last_rx.QuadPart +
        (freq.QuadPart * SERIAL_IDLE_BITS) / (LONGLONG)ctx->baud;
    LARGE_INTEGER now;
    for (;;) {
        (void)QueryPerformanceCounter(&now);
        if (now.QuadPart >= deadline) {
            return;
        }
        (void)SwitchToThread();
    }
}

static int win_write(void *user, const uint8_t *buf, size_t len)
{
    serial_ctx_t *ctx = (serial_ctx_t *)user;
    if (ctx == NULL || ctx->handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    wait_for_idle_line(ctx);
    DWORD written = 0;
    if (!WriteFile(ctx->handle, buf, (DWORD)len, &written, NULL)) {
        return 0;
    }
    return (int)written;
}

static uint32_t win_now_ms(void *user)
{
    (void)user;
    /* GetTickCount64 is monotonic on Win32 and unaffected by the
     * system clock. Cast to 32-bit; the PD's wraparound handling uses
     * unsigned subtraction. */
    return (uint32_t)GetTickCount64();
}

/* ---- Public API ------------------------------------------------------ */

serial_ctx_t *serial_open(const char *port_name,
                          unsigned int baud,
                          osdp_pd_transport_t *transport,
                          char *errbuf, size_t errbuf_cap)
{
    if (port_name == NULL || transport == NULL) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "internal: bad arguments");
        return NULL;
    }

    HANDLE h = CreateFileA(port_name,
                           GENERIC_READ | GENERIC_WRITE,
                           0,             /* exclusive               */
                           NULL,
                           OPEN_EXISTING,
                           0,             /* synchronous handle      */
                           NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (errbuf && errbuf_cap) {
            snprintf(errbuf, errbuf_cap,
                     "CreateFile('%s') failed: %lu",
                     port_name, (unsigned long)GetLastError());
        }
        return NULL;
    }

    DCB dcb;
    (void)memset(&dcb, 0, sizeof(dcb));
    dcb.DCBlength = sizeof(dcb);
    if (!GetCommState(h, &dcb)) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "GetCommState: %lu",
                                           (unsigned long)GetLastError());
        CloseHandle(h);
        return NULL;
    }
    dcb.BaudRate    = baud;
    dcb.ByteSize    = 8;
    dcb.Parity      = NOPARITY;
    dcb.StopBits    = ONESTOPBIT;
    dcb.fBinary     = TRUE;
    dcb.fParity     = FALSE;
    dcb.fOutxCtsFlow= FALSE;
    dcb.fOutxDsrFlow= FALSE;
    dcb.fDtrControl = DTR_CONTROL_DISABLE;
    dcb.fRtsControl = RTS_CONTROL_DISABLE;
    if (!SetCommState(h, &dcb)) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "SetCommState: %lu",
                                           (unsigned long)GetLastError());
        CloseHandle(h);
        return NULL;
    }

    /* Polling-mode timeouts: ReadFile returns immediately. */
    COMMTIMEOUTS to;
    (void)memset(&to, 0, sizeof(to));
    to.ReadIntervalTimeout         = MAXDWORD;
    to.ReadTotalTimeoutMultiplier  = 0;
    to.ReadTotalTimeoutConstant    = 0;
    to.WriteTotalTimeoutMultiplier = 0;
    to.WriteTotalTimeoutConstant   = 100;
    if (!SetCommTimeouts(h, &to)) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "SetCommTimeouts: %lu",
                                           (unsigned long)GetLastError());
        CloseHandle(h);
        return NULL;
    }
    (void)PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

    serial_ctx_t *ctx = (serial_ctx_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "out of memory");
        CloseHandle(h);
        return NULL;
    }
    ctx->handle = h;
    ctx->baud   = baud;

    transport->read   = win_read;
    transport->write  = win_write;
    transport->now_ms = win_now_ms;
    transport->user   = ctx;
    return ctx;
}

bool serial_baud_supported(unsigned int baud)
{
    /* Win32 drivers accept arbitrary rates via DCB.BaudRate; gate only
     * on a nonzero value. */
    return baud != 0U;
}

bool serial_set_baud(serial_ctx_t *ctx, unsigned int baud,
                     char *errbuf, size_t errbuf_cap)
{
    if (ctx == NULL || ctx->handle == INVALID_HANDLE_VALUE) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "internal: port not open");
        return false;
    }
    /* The osdp_COM reply MUST be fully on the wire at the OLD baud before we
     * switch — otherwise its tail bytes clock out at the new rate and the ACU
     * sees a mangled reply (spec 6.13: settings take effect only after the
     * response completes).
     *
     * Read the current (old) baud first so we can time the drain against it. */
    DCB dcb;
    (void)memset(&dcb, 0, sizeof(dcb));
    dcb.DCBlength = sizeof(dcb);
    if (!GetCommState(ctx->handle, &dcb)) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "GetCommState: %lu",
                                           (unsigned long)GetLastError());
        return false;
    }
    const DWORD old_baud = (dcb.BaudRate != 0) ? dcb.BaudRate : 9600U;

    /* Step 1: empty the driver's software output queue. */
    for (unsigned i = 0; i < 2000U; ++i) {
        DWORD   errs = 0;
        COMSTAT st;
        if (!ClearCommError(ctx->handle, &errs, &st)) {
            break;  /* can't query — fall through */
        }
        if (st.cbOutQue == 0) {
            break;  /* driver queue drained */
        }
        Sleep(1);
    }
    /* Step 2: push the driver buffer toward the device. */
    (void)FlushFileBuffers(ctx->handle);

    /* Step 3: wait out the physical transmission. On a USB adapter (FTDI et
     * al.) cbOutQue and FlushFileBuffers report "done" while bytes are still
     * in the chip's hardware FIFO, plus the USB latency-timer delay (~16 ms
     * default). Neither is observable from here, so sleep for the time a
     * worst-case OSDP frame takes at the OLD baud, plus a USB-latency margin.
     * ~64 bytes * 10 bits/byte gives ample headroom over the ~13-byte
     * osdp_COM frame; the whole thing only runs on the rare COMSET. */
    const DWORD frame_ms = (64UL * 10UL * 1000UL) / old_baud; /* e.g. 66 ms @ 9600 */
    Sleep(frame_ms + 40UL /* USB latency + safety margin */);

    dcb.BaudRate = baud;
    if (!SetCommState(ctx->handle, &dcb)) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "SetCommState: %lu",
                                           (unsigned long)GetLastError());
        return false;
    }
    ctx->baud = baud;   /* the idle guard follows the new rate */
    return true;
}

void serial_close(serial_ctx_t *ctx)
{
    if (ctx == NULL) return;
    if (ctx->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx->handle);
    }
    free(ctx);
}

/* Sleep(2) does not sleep for 2 ms. Windows rounds a sleep up to the system
 * timer quantum, 15.6 ms by default, so the PD loop actually looks at the
 * serial port about every 15.6 ms.
 *
 * OSDP_PD_MOCK_SLEEP=hires swaps in a high-resolution waitable timer
 * (Win10 1803+) that honours the 2 ms, without timeBeginPeriod's process-wide
 * side effects. It is opt-in and NOT the default, which is counter-intuitive
 * enough to be worth recording: polling faster makes the spec-5.8
 * inter-character abort fire MORE often, not less. A USB-serial adapter
 * delivers received bytes in clumps spaced by its latency timer (16 ms on
 * FTDI), so a fast loop just collects more consecutive empty reads inside one
 * delivery interval, and the deadline expires between two clumps. On the OSDP 3
 * pairing benchmark, switching this on took 38400 baud from 2/2 passing to
 * 0/2 against the spec's 20 ms. */
void serial_sleep_ms(unsigned int ms)
{
    static HANDLE timer  = NULL;
    static int    inited = 0;

    if (!inited) {
        inited = 1;
        const char *mode = getenv("OSDP_PD_MOCK_SLEEP");
        if (mode != NULL && strcmp(mode, "hires") == 0) {
            timer = CreateWaitableTimerExW(
                NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS);
        }
    }

    if (timer != NULL) {
        LARGE_INTEGER due;
        /* Negative = relative, in 100 ns units. */
        due.QuadPart = -(LONGLONG)ms * 10000;
        if (SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE)) {
            WaitForSingleObject(timer, INFINITE);
            return;
        }
    }
    Sleep((DWORD)ms);
}
