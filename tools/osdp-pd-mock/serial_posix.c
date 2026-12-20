// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

/* POSIX serial-port adapter for osdp-pd-mock.
 *
 * Linux + macOS + BSD. Opens the device with O_NONBLOCK so read()
 * returns -1/EAGAIN when no bytes are available; we translate that
 * into the 0-byte return the osdp_pd transport expects. The terminal
 * is configured with cfmakeraw + speed via cfsetispeed/cfsetospeed
 * for the standard baud rates (B9600, B19200, ...). Non-standard
 * rates aren't currently supported because they're inconsistent
 * across platforms; fall back to the closest standard rate.
 *
 * Linux supports custom baud via ioctl(TIOCSSERIAL) or termios2;
 * macOS uses ioctl(IOSSIOSPEED). If we ever need non-standard rates
 * we can add per-platform branches here.
 *
 * Built with strict -std=c11, so glibc hides BSD/POSIX symbols
 * (cfmakeraw, CRTSCTS, clock_gettime/CLOCK_MONOTONIC, nanosleep) by
 * default. _DEFAULT_SOURCE re-exposes them; it must be defined before
 * any system header is included. */
#define _DEFAULT_SOURCE 1

#include "serial.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

struct serial_ctx {
    int fd;

    /* Spec 5.7 idle-line guard: the line rate, and the CLOCK_MONOTONIC time
     * in nanoseconds of the last read that returned bytes (0 until one has). */
    unsigned int baud;
    uint64_t     last_rx_ns;
};

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000U + (uint64_t)ts.tv_nsec;
}

/* ---- Transport callbacks --------------------------------------------- */

static int posix_read(void *user, uint8_t *buf, size_t cap)
{
    serial_ctx_t *ctx = (serial_ctx_t *)user;
    if (ctx == NULL || ctx->fd < 0) return 0;
    ssize_t n = read(ctx->fd, buf, cap);
    if (n < 0) {
        /* EAGAIN/EWOULDBLOCK on non-blocking idle is the normal case;
         * any other error we treat as "nothing to read this tick". */
        return 0;
    }
    if (n > 0) {
        ctx->last_rx_ns = monotonic_ns();
    }
    return (int)n;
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
 * write(), since nothing has been received in between. */
#define SERIAL_IDLE_BITS 20U   /* 2 characters x 10 bits (8-N-1) */

static void wait_for_idle_line(const serial_ctx_t *ctx)
{
    if (ctx->last_rx_ns == 0U || ctx->baud == 0U) {
        return;
    }
    const uint64_t deadline = ctx->last_rx_ns +
        (uint64_t)SERIAL_IDLE_BITS * 1000000000U / ctx->baud;
    for (;;) {
        const uint64_t now = monotonic_ns();
        if (now >= deadline) {
            return;
        }
        const uint64_t left = deadline - now;
        struct timespec ts;
        ts.tv_sec  = (time_t)(left / 1000000000U);
        ts.tv_nsec = (long)(left % 1000000000U);
        (void)nanosleep(&ts, NULL);
    }
}

static int posix_write(void *user, const uint8_t *buf, size_t len)
{
    serial_ctx_t *ctx = (serial_ctx_t *)user;
    if (ctx == NULL || ctx->fd < 0) return 0;
    wait_for_idle_line(ctx);
    /* O_NONBLOCK means write() can return short. The PD treats a
     * short write as a transmission error; for a serial terminal at
     * 9600 bps with frames under 256 bytes we don't expect to hit
     * that in practice, but loop just in case. */
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(ctx->fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* Drain time — just yield once and retry. */
                struct timespec ts = { 0, 1000000 /* 1ms */ };
                (void)nanosleep(&ts, NULL);
                continue;
            }
            break;
        }
        total += (size_t)n;
    }
    return (int)total;
}

static uint32_t posix_now_ms(void *user)
{
    (void)user;
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000U +
                      (uint64_t)ts.tv_nsec / 1000000U);
}

/* ---- Baud-rate translation ------------------------------------------- */

static speed_t baud_to_speed(unsigned int baud)
{
    switch (baud) {
    case 1200:    return B1200;
    case 2400:    return B2400;
    case 4800:    return B4800;
    case 9600:    return B9600;
    case 19200:   return B19200;
    case 38400:   return B38400;
    case 57600:   return B57600;
    case 115200:  return B115200;
    case 230400:  return B230400;
    default:      return B0;
    }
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
    speed_t speed = baud_to_speed(baud);
    if (speed == B0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "unsupported baud %u", baud);
        return NULL;
    }

    int fd = open(port_name, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "open('%s'): %s",
                                           port_name, strerror(errno));
        return NULL;
    }

    struct termios tio;
    if (tcgetattr(fd, &tio) != 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "tcgetattr: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    cfmakeraw(&tio);
    cfsetispeed(&tio, speed);
    cfsetospeed(&tio, speed);
    tio.c_cflag |= (CLOCAL | CREAD);
    tio.c_cflag &= (tcflag_t)~CRTSCTS;
    tio.c_cflag &= (tcflag_t)~PARENB;
    tio.c_cflag &= (tcflag_t)~CSTOPB;
    tio.c_cflag &= (tcflag_t)~CSIZE;
    tio.c_cflag |= CS8;
    tio.c_cc[VMIN]  = 0;
    tio.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "tcsetattr: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    (void)tcflush(fd, TCIOFLUSH);

    serial_ctx_t *ctx = (serial_ctx_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap, "out of memory");
        close(fd);
        return NULL;
    }
    ctx->fd   = fd;
    ctx->baud = baud;

    transport->read   = posix_read;
    transport->write  = posix_write;
    transport->now_ms = posix_now_ms;
    transport->user   = ctx;
    return ctx;
}

bool serial_baud_supported(unsigned int baud)
{
    return baud_to_speed(baud) != B0;
}

bool serial_set_baud(serial_ctx_t *ctx, unsigned int baud,
                     char *errbuf, size_t errbuf_cap)
{
    if (ctx == NULL || ctx->fd < 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "internal: port not open");
        return false;
    }
    speed_t speed = baud_to_speed(baud);
    if (speed == B0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "unsupported baud %u", baud);
        return false;
    }
    /* Block until the in-flight osdp_COM reply has drained, so the ACU
     * receives it at the OLD rate before we switch. */
    (void)tcdrain(ctx->fd);

    struct termios tio;
    if (tcgetattr(ctx->fd, &tio) != 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "tcgetattr: %s", strerror(errno));
        return false;
    }
    cfsetispeed(&tio, speed);
    cfsetospeed(&tio, speed);
    /* TCSADRAIN: apply once output already flushed (belt and braces with
     * the tcdrain above). */
    if (tcsetattr(ctx->fd, TCSADRAIN, &tio) != 0) {
        if (errbuf && errbuf_cap) snprintf(errbuf, errbuf_cap,
                                           "tcsetattr: %s", strerror(errno));
        return false;
    }
    ctx->baud = baud;   /* the idle guard follows the new rate */
    return true;
}

void serial_close(serial_ctx_t *ctx)
{
    if (ctx == NULL) return;
    if (ctx->fd >= 0) close(ctx->fd);
    free(ctx);
}

void serial_sleep_ms(unsigned int ms)
{
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}
