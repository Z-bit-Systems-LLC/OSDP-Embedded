# Using the OSDP-Embedded PD library

This guide explains how to build an OSDP **Peripheral Device** (PD) — a
reader, I/O board, or other access-control endpoint on top of the
`osdp::pd` layer. It is the role-specific state machine that sits on top
of the framing/codec core: it turns an inbound byte stream into decoded
commands, drives the Secure Channel handshake, and frames your replies
back onto the wire.

The public API lives in [`pd/include/osdp/osdp_pd.h`](../pd/include/osdp/osdp_pd.h).
A complete, working reference application is
[`tools/osdp-pd-mock/main.c`](../tools/osdp-pd-mock/main.c) — read it
alongside this guide.

**Contents**

- [Design constraints you inherit](#design-constraints-you-inherit)
- [Getting started](#getting-started) — the fast path to a running PD
- Function-by-function reference:
  - [`osdp_pd_init`](#osdp_pd_init--create-a-pd)
  - [`osdp_pd_set_transport`](#osdp_pd_set_transport--the-io-hal)
  - [`osdp_pd_set_command_handler`](#osdp_pd_set_command_handler--your-device-logic)
  - [Reporting events on POLL](#reporting-events-on-poll--keep-queued-replies-fresh) — freshness of queued replies
  - [`osdp_pd_tick`](#osdp_pd_tick--pump-the-state-machine)
  - [`osdp_pd_is_online`](#osdp_pd_is_online--connection-state)
  - [LED observation](#led-observation--osdp_pd_set_led_handler--osdp_pd_led_color)
  - [Buzzer observation](#buzzer-observation--osdp_pd_set_buzzer_handler--osdp_pd_buzzer_sounding)
  - [Communication configuration](#communication-configuration--osdp_pd_set_comset_handler)
  - [File transfer](#file-transfer--osdp_pd_set_file_receiver)
  - [Secure Channel](#secure-channel--osdp_pd_set_sc_)
  - [Key rotation with `osdp_KEYSET`](#key-rotation-with-osdp_keyset)
- [Several PDs on one line](#several-pds-on-one-line) — one UART shared by several PDs
- [Reference tables](#reference-tables)
- [Try it without hardware](#try-it-without-hardware)

---

## Design constraints you inherit

The PD layer keeps the core's freestanding contract, and these shape how
you use it:

- **No memory allocation, no globals, no I/O of its own.** You own every
  buffer. The `osdp_pd_t` context is a plain struct you place wherever
  you like (static storage, stack, a larger device struct).
- **Non-blocking and cooperative.** Nothing inside the library sleeps or
  blocks. You call `osdp_pd_tick()` from your main loop; it reads
  whatever bytes are available right now, processes any complete frames,
  and returns.
- **Reentrant.** No hidden shared state. Multiple PD instances in one
  binary are fine, each with its own context and transport. They can even
  share one serial line: see
  [Several PDs on one line](#several-pds-on-one-line).
- **You supply transport and crypto.** The library never touches a UART,
  socket, or AES engine directly — it calls callbacks you provide.

---

## Sizing the PD — `OSDP_PD_BUF_LEN` and `osdp_pd_set_buffers`

`osdp_pd_t` is about **4.4 KB** at the defaults. Two build-time constants
account for nearly all of it, and both are `#ifndef`-guarded so you can
override them from your build without touching the headers:

| Constant                 | Default | What it sizes                                                                                   |
| ------------------------ | ------- | ----------------------------------------------------------------------------------------------- |
| `OSDP_PD_BUF_LEN`        | 512     | four regions: the outbound frame, the Secure Channel plaintext scratch, and the two retransmit caches |
| `OSDP_STREAM_BUFFER_LEN` | 1440    | inbound wire-level reassembly                                                                     |

```cmake
target_compile_definitions(my_pd_firmware PRIVATE
    OSDP_PD_BUF_LEN=256          # 4 x 256 instead of 4 x 512
    OSDP_STREAM_BUFFER_LEN=300)  # only if you control both ends of the bus
```

Two things to know before you shrink either.

**`OSDP_PD_BUF_LEN` is also what you should advertise.** PDCAP function code
10 ("Receive BufferSize", spec B.11) tells the ACU how large a message it may
send you, and the ACU acts on it — spec §6 bounds `osdp_LED` record counts by
it. Deriving the advertised number from the same constant that sizes the
buffers is how you keep the two from drifting:

```c
static const osdp_pdcap_record_t caps[] = {
    /* ... */
    { .function_code    = 10,                                  /* Receive BufferSize */
      .compliance_level = (uint8_t)(OSDP_PD_BUF_LEN & 0xFFU),  /* LSB */
      .num_objects      = (uint8_t)(OSDP_PD_BUF_LEN >> 8) },   /* MSB */
};
```

(Function code 10 is the one PDCAP record whose two trailing bytes are not a
compliance level and an object count — spec B.11 uses them as the LSB and MSB
of a 16-bit size.)

**`OSDP_STREAM_BUFFER_LEN` is not the same question.** It is wire-level
buffering, and the decoder resyncs through frames addressed to *other*
devices on the bus, not just yours. Shrinking it below the largest frame any
device on that bus sends costs you resync speed, not just your own messages.
Leave it at the spec maximum unless you control every device on the wire.

### Rebinding at run time

If one PD in your system needs a different footprint from the rest, or the
storage has to live in a particular memory region, bind it instead of moving
the constant:

```c
static uint8_t big_tx[1440];

osdp_pd_t pd;
osdp_pd_init(&pd, 0x05);

const osdp_pd_buffers_t bufs = { .tx = big_tx, .tx_cap = sizeof(big_tx) };
if (osdp_pd_set_buffers(&pd, &bufs) != OSDP_OK) { /* too small */ }
```

- A **NULL** member leaves that region on its current binding, so the call
  above enlarges only the TX path.
- The buffers are **borrowed, not copied** — they must outlive the PD and
  must not overlap each other.
- An undersized region returns `OSDP_ERR_BUFFER_TOO_SMALL` and applies
  *nothing*, so a rejected call leaves the PD exactly as it was.
- Call it before the first `osdp_pd_tick()` where you can. Rebinding a
  retransmit cache mid-session clears it, which costs one repeat command
  processed fresh rather than replayed — correct, just not free.

A PD that never calls this uses its embedded arrays and behaves exactly as
if the API didn't exist.

### How much fits in one reply — `osdp_pd_max_reply_payload`

When a response is too big for one packet you have to split it across polls,
and that means knowing the per-packet budget. Don't compute it: framing
overhead is a marking byte, a 5-byte header, possibly a security block, the
code byte, possibly a 4- or 16-byte MAC, and 1 or 2 integrity bytes — and
under SC1 the payload is then padded up to an AES block with *always at least
one* pad byte, so a 16-byte payload costs 32.

```c
const size_t budget = osdp_pd_max_reply_payload(&pd);
```

It resolves against live state — the currently bound TX capacity and which
channel is actually established — so the number drops on its own the moment
Secure Channel comes up:

| PD state (512-byte TX bound) | `osdp_pd_max_reply_payload` |
| ---------------------------- | ---------------------------- |
| clear text                   | largest, framing overhead only |
| SC1 established              | smaller — security block, 4-byte MAC, and CBC padding |

Returns 0 for a NULL PD or a TX buffer too small for any reply at all — a
usable answer, not an error.

One caveat: this is *your* limit. If the ACU has sent `osdp_ACURXSIZE`, its
declared size is a separate ceiling on top, and the real budget is the
smaller of the two.

The core primitives underneath are available too, if you are sizing something
other than a PD reply — `osdp_frame_max_payload` for plain framing and
`osdp_sc_max_payload` for Secure Channel. Each takes a frame *shape* (header
fields only, payload ignored).

---

## Getting started

This section gets you from nothing to a PD that stays online and answers
the ACU's poll. The later sections then cover each API call in depth.

### 1. Link the right targets

A PD application links three CMake targets:

```cmake
target_link_libraries(my_pd_app PRIVATE
    osdp::core       # framing, stream decoder, CRC, checksum
    osdp::messages   # the command/reply codecs you reference
    osdp::pd)        # PD-side state machine + transport HAL
```

Linker garbage collection (already configured by the project's CMake)
drops every codec your application never calls, so advertising
`osdp::messages` doesn't bloat your binary. You do **not** link
`osdp::dispatch` — that's for Monitors that bulk-decode every message
type; a PD only reacts to commands aimed at its own address.

### 2. Write a minimal command handler

The handler is where your device logic lives. A PD that merely stays
online only needs to acknowledge the poll:

```c
#include "osdp/osdp_pd.h"
#include "osdp/osdp_commands.h"
#include "osdp/osdp_replies.h"

static osdp_status_t handler(void *user, uint8_t code,
                             const uint8_t *payload, size_t len,
                             osdp_pd_reply_t *reply)
{
    switch (code) {
    case OSDP_CMD_POLL:                 /* the ACU's heartbeat */
        reply->code = OSDP_REPLY_ACK;
        reply->payload = NULL;
        reply->payload_len = 0;
        return OSDP_OK;
    default:
        return OSDP_ERR_NOT_SUPPORTED;  /* → NAK 0x03 */
    }
}
```

That `default` is the honest answer for a command this PD really does not
implement. `osdp_LED` and `osdp_BUZ` are the exception: the PD decodes and
applies them itself before your reply is settled, so they ACK from here
rather than being called unknown — see
[the return-value table](#osdp_pd_set_command_handler--your-device-logic).

### 3. Wire up and run the tick loop

```c
osdp_pd_t pd;
osdp_pd_init(&pd, /* address */ 0x00);
osdp_pd_set_transport(&pd, &my_transport);     /* see osdp_pd_set_transport */
osdp_pd_set_command_handler(&pd, handler, NULL);

for (;;) {
    osdp_pd_tick(&pd);
    /* cooperative yield: sleep a couple ms, wfi, schedule other work … */
}
```

The one piece you must provide for real I/O is the transport — three
non-blocking callbacks over your UART/socket. That's the next section.

Want to see it end-to-end before writing any of it? `tools/osdp-pd-mock`
*is* this library running as a live PD on a serial port — jump to
[Try it without hardware](#try-it-without-hardware).

---

## `osdp_pd_init` — create a PD

```c
void osdp_pd_init(osdp_pd_t *pd, uint8_t address);
```

Zeroes the entire context, masks `address` to 7 bits (`0x00`–`0x7E`), and
initializes the inbound stream decoder. Call it first, before any other
PD function. Everything optional (Secure Channel, LED/buzzer observation)
stays dormant until you opt in.

The PD answers its own `address` **and** the broadcast address `0x7F`, and
treats the two alike (spec 5.9 Table 1), except that a reply to `0x7F` goes out
at `0xFF`. It ignores frames addressed elsewhere and frames flowing the wrong
direction (replies). `osdp_pd_t` is a plain value type — place it in static
storage, on the stack, or inside a larger device struct; multiple independent
PDs in one binary are fine, on separate lines or
[sharing one](#several-pds-on-one-line).

---

## `osdp_pd_set_transport` — the I/O HAL

```c
void osdp_pd_set_transport(osdp_pd_t *pd, const osdp_pd_transport_t *transport);
```

You implement three callbacks and bind them. The vtable is copied into
the context, so a stack-local `osdp_pd_transport_t` is fine.

```c
typedef struct osdp_pd_transport {
    int  (*read)(void *user, uint8_t *buf, size_t cap);
    int  (*write)(void *user, const uint8_t *buf, size_t len);
    uint32_t (*now_ms)(void *user);   /* optional */
    void *user;
} osdp_pd_transport_t;
```

- **`read`** — non-blocking. Copy up to `cap` bytes of whatever has
  arrived into `buf`, return the count. Return `0` when nothing is
  available (do **not** block waiting for data). Negative returns are
  reserved; return `0` on idle.
- **`write`** — push `len` bytes out. May briefly block to enqueue into a
  UART driver, but must not stall indefinitely. Return the number of
  bytes accepted; a short write is treated as a transmission error and the
  reply is dropped.
- **`now_ms`** — a monotonic millisecond clock. **Optional but
  recommended.** If `NULL`:
  - the online/offline timeout (spec 5.7) is disabled — the PD becomes
    "online" after its first successful reply and stays so forever;
  - time-driven LED flashing and buzzer pattern edges don't advance
    (command-driven colour changes still resolve).
  32-bit wraparound (~49.7 days) is handled internally via unsigned
  subtraction, so a 32-bit clock is sufficient.

`user` is threaded back into every callback unchanged — point it at your
UART handle, socket, or device struct.

> **RS-485 note:** the library writes the whole reply in one `write()`
> call. If your transceiver needs driver-enable (DE/RE) toggling, do it
> inside `write` around the byte push (assert DE, send, wait for the last
> byte to clear the shift register, deassert).

### Wait for the line to go idle before replying (spec 5.7)

Spec 5.7: *"The transmitting device shall guarantee an equivalent of two
UTF-8 characters idle time before it may access the communication
channel."* An RS-485 signal converter or multiplexer uses that gap to notice
the ACU has stopped driving the line and to turn around. Start sooner and
the first bytes of the reply can be lost while the converter is still
facing the other way. The ACU then sees a reply with a bad check
character, or no reply at all, and retransmits.

The PD builds and writes its reply in the same `osdp_pd_tick` that
completes the command. On a microcontroller that is microseconds after the
command's last byte, well inside the required gap. Two characters at 8-N-1
are 20 bit-times:

| Baud   | Idle time |
| ------ | --------- |
| 9600   | 2.08 ms   |
| 19200  | 1.04 ms   |
| 38400  | 521 µs    |
| 57600  | 347 µs    |
| 115200 | 174 µs    |

The library cannot provide this wait. It has no I/O and cannot sleep, and
its only clock is the millisecond `now_ms`. So **`write` must not start
transmitting until 20 bit-times have passed since the last byte was
received.** The usual way is to note a timestamp from a microsecond timer
(or the UART's own idle-line interrupt) whenever `read` returns bytes, and
have `write` wait out whatever is left of the gap. A reply that already
follows a long processing delay then doesn't wait at all. Use the current
baud, which changes after an accepted `osdp_COMSET`.

This is not a theoretical concern. OSDP.Net's PD was replying a median
71 µs after each command, and a Mercury panel retransmitted about a quarter
of the commands it sent it. With the gap waited out, plus an unrelated fix
for a PD that discarded inbound bytes before replying, retransmissions fell
from 27% to 3.5%.

Every tool here that transmits does this. The serial adapters of
`tools/osdp-pd-mock` and `tools/osdp-acu-mock` (`serial_win.c`,
`serial_posix.c`) time the wait from the last read that returned bytes;
`tools/osdp-mcp` waits the same 20 bit-times before every write.

---

## `osdp_pd_set_command_handler` — your device logic

```c
void osdp_pd_set_command_handler(osdp_pd_t *pd, osdp_pd_command_cb cb, void *user);
```

Binds the callback the PD invokes for each accepted command. Pass
`cb = NULL` to detach (every command then NAKs with code `0x03`). The
PD validates each inbound frame (CRC/checksum, address, length, and —
under Secure Channel — the MAC and decryption) *before* calling you, so
the handler only ever sees clean, plaintext commands. A frame that fails
its CRC/checksum but is addressed to this PD (or `0x7F`) is answered `NAK 0x01`
(`OSDP_NAK_BAD_CHECK`) automatically — the ACU retransmits with the same
sequence number — while bad-check frames for other addresses are dropped
silently. During a Secure Channel session the NAK instead goes out
unencrypted on sequence number 0 and the PD ends the session (spec D.6),
so the ACU re-handshakes and then resends the command; your handler never
saw the damaged one:

```c
osdp_status_t handler(void *user,
                      uint8_t cmd_code,
                      const uint8_t *payload, size_t payload_len,
                      osdp_pd_reply_t *reply);
```

Fill in `*reply` and return one of three policies:

| Return value             | Wire result                                            |
| ------------------------ | ------------------------------------------------------ |
| `OSDP_OK`                | The PD frames and transmits the reply you filled in.   |
| `OSDP_ERR_NOT_SUPPORTED` | The PD sends `NAK` with code `0x03` (Unknown Command) — except for `osdp_LED` / `osdp_BUZ`, see below. |
| `OSDP_ERR_BAD_PAYLOAD` / `OSDP_ERR_BAD_LENGTH` | `NAK` with code `0x02` (Bad Length / format). |
| `OSDP_ERR_INVALID_ARG`   | `NAK` with code `0x09` (Unable to Process Record). |
| `OSDP_ERR_BUSY`          | The PD sends `osdp_BUSY`. |
| any other `osdp_status_t`| Treated as an internal error; the command is dropped silently (no reply). |

`osdp_LED` and `osdp_BUZ` are the exception to the `NOT_SUPPORTED` row.
The PD has already decoded and applied them by the time your reply is
settled, so it will not tell the ACU a command it just carried out was
unknown: `OSDP_ERR_NOT_SUPPORTED` there is read as "no opinion" and the
default ACK stands. This is what lets the naive `switch` handler above be
correct — you get working LEDs and an honest wire without listing 0x69 and
0x6A. To refuse one deliberately, return a status from a different row, or
set `reply->code` yourself and return `OSDP_OK`.

The ACK is earned per command, not per command code — it means the PD
actually applied what it was sent. When it could not, it says which way it
failed:

| The PD… | Unhandled `osdp_LED` / `osdp_BUZ` answers |
| --- | --- |
| decoded and applied every record | `ACK` |
| could not decode the payload | `NAK 0x02` (bad length / format) |
| has no room left in its LED / buzzer bank | `NAK 0x09` (unable to process record) |

The last row is a sizing problem, not a protocol one: raise
`OSDP_PD_MAX_LEDS` / `OSDP_PD_MAX_BUZZERS` to match your reader. See
[LED observation](#led-observation--osdp_pd_set_led_handler--osdp_pd_led_color).

The reply is a code plus an optional payload buffer:

```c
typedef struct osdp_pd_reply {
    uint8_t        code;          /* an OSDP_REPLY_* value              */
    const uint8_t *payload;       /* body bytes (may be NULL)           */
    size_t         payload_len;   /* 0 for ACK and other empty replies  */
} osdp_pd_reply_t;
```

The payload buffer must stay valid only until the handler returns — the PD
copies it into its own TX scratch before transmitting. The usual pattern
is a scratch buffer inside your own application-state struct (pointed to
by `user`), sized at most `OSDP_PD_BUF_LEN`. Pointing the reply back at the
payload the handler was given is also fine; the PD never frames a reply over
the buffer the command arrived in.

### Replies that carry data

For commands that demand a structured reply (ID, capabilities, status
requests), use the matching `osdp::messages` builder to encode the body
into your scratch buffer, then point the reply at it:

```c
case OSDP_CMD_ID: {                     /* osdp_ID → osdp_PDID */
    size_t built = 0;
    if (osdp_pdid_build(&app->pdid, app->scratch,
                        sizeof(app->scratch), &built) != OSDP_OK)
        return OSDP_ERR_BAD_PAYLOAD;
    reply->code        = OSDP_REPLY_PDID;
    reply->payload     = app->scratch;
    reply->payload_len = built;
    return OSDP_OK;
}
```

> **Status requests need real reports, not an ACK.** `osdp_LSTAT`,
> `osdp_ISTAT`, `osdp_OSTAT`, and `osdp_RSTAT` must be answered with
> `LSTATR`/`ISTATR`/`OSTATR`/`RSTATR` respectively (spec 7.6–7.9). ACKing
> them is a conformance bug. See the mock's handler for the report
> builders and how the report length derives from the capabilities you
> advertise.

### Commands the framework handles around you

A few commands have framework behaviour layered on top of your handler —
you still just ACK them, and the PD does the right thing on the wire:

- **`osdp_LED` / `osdp_BUZ`** — the PD transparently decodes these into
  its internal reader-state banks (see the LED/buzzer sections)
  *regardless* of what your handler replies. You do not have to answer
  them: an unhandled one ACKs (and a malformed one NAKs 0x02) instead of
  claiming the code is unknown. See
  [the handler's return values](#osdp_pd_set_command_handler--your-device-logic).
- **`osdp_KEYSET`** — ACK it and the PD rotates the stored Secure Channel
  Base Key for you; NAK it (or leave it unhandled) and nothing rotates.
  The rotation happens in RAM only — persisting the new key across a reboot
  is your job. See [Key rotation with `osdp_KEYSET`](#key-rotation-with-osdp_keyset)
  for the full contract, the exact NAK codes, and the persistence pattern.
- **`osdp_COMSET`** — handled entirely by the PD: it builds the mandated
  `osdp_COM` reply and switches its own address for you. It never reaches
  your command handler. Register an
  [`osdp_pd_set_comset_handler`](#communication-configuration--osdp_pd_set_comset_handler)
  hook to veto/clamp the requested values and to enact the baud change on
  your transport.
- **`osdp_FILETRANSFER`** — handled entirely by the PD: it reassembles the
  file into a buffer you provide and builds every `osdp_FTSTAT` reply. It
  never reaches your command handler. Register an
  [`osdp_pd_set_file_receiver`](#file-transfer--osdp_pd_set_file_receiver)
  to supply the buffer and evaluate the bytes.

### Sequencing & retransmits are automatic

You don't manage sequence numbers. The PD echoes the inbound SQN,
address, and integrity mode into every reply (spec 5.9), and it detects
retransmits the spec-correct way: a frame **byte-identical** to the
previously accepted command replays the cached reply *without*
re-invoking your handler. (SQN-only matching is insufficient because OSDP
cycles 1→2→3→1.) So your handler is effectively "called once per
genuinely new command" — side effects won't double-fire on a retransmit.

A command that arrives out of sequence is answered `NAK 0x04`
(`OSDP_NAK_UNEXPECTED_SEQUENCE`) and never reaches your handler. In sequence
means SQN 0 (the ACU restarting), the last command's SQN, or the next one after
it. The usual cause of a gap is a command the PD never received: the ACU gave up
on it and moved on. The PD then carries on from the refused SQN, so an ACU that
keeps counting loses one command and an ACU that restarts at SQN 0 is accepted
at once. At start-up, and after going offline, the PD accepts any SQN.

---

## Reporting events on POLL — keep queued replies fresh

OSDP is strictly master-slave: a PD **never** transmits spontaneously. So
anything the device wants to tell the ACU — a card was presented (`RAW`),
a key was pressed (`KEYPAD`), tamper/power changed (`LSTATR`) — has to
wait for the next `OSDP_CMD_POLL` and be returned *in place of* the usual
`ACK`.

The library has a queue for exactly this. Bind caller-owned storage once, and
enqueue from wherever the card read or keypress is actually detected:

```c
static uint8_t event_queue[512];
osdp_pd_set_event_queue(&pd, event_queue, sizeof(event_queue));

/* ... in your card-reader ISR or polling loop ... */
uint8_t body[16];
size_t  len = 0;
osdp_raw_build(&card, body, sizeof(body), &len);
if (osdp_pd_enqueue_event(&pd, OSDP_REPLY_RAW, body, len)
        == OSDP_ERR_BUFFER_TOO_SMALL) {
    /* Queue full. Only you know whether this read mattered. */
}
```

The PD answers the next `osdp_POLL` with the head of the queue instead of
calling your command handler; an empty queue falls through to `cmd_cb`
unchanged, so adding this does not disturb an existing handler. Records are
FIFO, and `osdp_pd_event_pending` tells you whether anything is waiting.

You can still do it by hand in your POLL handler if you prefer — the queue is
opt-in — but the library version already implements the discard rule below.

### Stale events must be discarded, not replayed

A point-in-time report is only meaningful right after it happens. A real
reader reports a card on the *very next* poll (sub-second) or the read is
gone — it never buffers a credential for minutes. If your queue lets
entries live forever, an ACU that stopped polling and reconnected later
would receive a **stale** card-read and could grant access for a
credential presented minutes ago — a replay risk.

The library queue implements the spec's own version of this rule: per spec
7.11/7.12 "unreported data is deleted in case of, or during, a communication
loss", so the whole queue is discarded on the offline transition. An ACU that
stopped polling and reconnected never receives what was queued before the
outage.

That covers the outage case but not a *slow* link. If your deployment needs a
tighter bound, stamp each event with the time it was enqueued and **drop it
once it ages past a short freshness window** before calling
`osdp_pd_enqueue_event` (the reference MCP PD uses a 2 s TTL, matching its
"actively polling" definition), or call `osdp_pd_clear_events` yourself when
you decide what is queued has gone stale.

### Exception: status reports reflect current state

`osdp_LSTATR`, `osdp_OSTATR`, and `osdp_ISTATR` are **not** transient
events and are exempt from the freshness rule. They answer the ACU's
explicit status *queries* (`osdp_LSTAT` / `osdp_OSTAT` / `osdp_ISTAT`) with
the device's *current* local, output, and input state — there is no such
thing as a "stale" current state, so you always report live values rather
than aging a queued snapshot.

The one moment a status report is naturally "queued" is **power-up**: a
power-cycle condition is surfaced through the local status report at
initialization (the first poll after the PD comes up), then reflects
steady state thereafter. Don't apply the credential-style TTL to it —
losing the power-on indication to an expiry timer would hide a genuine
device-state change.

Because those four are queries about current state, they get their own
mechanism — providers, not the queue. See the next section.

---

## Sanity-check your PDCAP — `osdp_pd_check_pdcap`

PDCAP is a set of promises, and the ACU acts on them: told the PD accepts
1440-byte messages, it will send them. Over-advertising doesn't fail loudly —
the PD drops frames the ACU believes were delivered, and you see it weeks
later as unexplained retries.

Call this once at start-up with the same records your handler returns for
`osdp_CAP`:

```c
size_t bad = 0;
osdp_status_t s = osdp_pd_check_pdcap(&pd, my_caps, my_cap_count, &bad);
if (s != OSDP_OK) {
    log("PDCAP record %zu (function code %u) is inconsistent: %d",
        bad, my_caps[bad].function_code, (int)s);
}
```

It only checks the three records describing the *library's* limits — how many
inputs your device has is your business, not something it can know:

| Record | Flagged when |
| --- | --- |
| fn 9 Communication Security | claims AES128 but no crypto vtable and key are bound → `OSDP_ERR_NOT_SUPPORTED` |
| fn 10 Receive BufferSize | exceeds the stream buffer, or — with SC configured — implies a plaintext larger than your bound `rx_plain` → `OSDP_ERR_BUFFER_TOO_SMALL` |
| fn 11 Largest Combined Message Size | non-zero, while multi-part messages are unimplemented → `OSDP_ERR_NOT_SUPPORTED` |

The second half of the fn 10 check is the one worth knowing about: a message
that fits the wire can still be too large to *decrypt*, because SC plaintext
lands in `rx_plain`. The frame arrives cleanly and then fails to unwrap, which
looks like a MAC failure and isn't.

**Watch the encoding.** Function codes 10 and 11 carry a 16-bit size as
LSB-then-MSB across the two bytes named "compliance level" and "number of"
everywhere else in Annex B. Filling them in as their names suggest is exactly
the mistake this checker catches:

```c
size_record(10, 512)  /* -> compliance_level = 0x00, num_objects = 0x02 */
```

Purely advisory: it changes no wire behaviour, nothing calls it for you, and a
PD that never calls it doesn't link it.

---

## Status reports — `osdp_pd_set_status_provider`

`osdp_LSTAT` / `osdp_ISTAT` / `osdp_OSTAT` / `osdp_RSTAT` ask the PD to report
device state. The reply layout is fixed by the spec, so the library builds it;
you supply only the values:

```c
static void my_local(void *user, uint8_t *tamper, uint8_t *power)
{
    app_t *app = user;
    *tamper = app->tamper_open ? OSDP_LSTATR_TAMPER : OSDP_LSTATR_NORMAL;
    *power  = app->on_battery  ? OSDP_LSTATR_POWER_FAILURE
                               : OSDP_LSTATR_NORMAL;
}

static size_t my_inputs(void *user, uint8_t *out, size_t cap)
{
    app_t *app = user;
    size_t n = (app->input_count < cap) ? app->input_count : cap;
    for (size_t i = 0; i < n; i++) {
        out[i] = app->inputs[i] ? OSDP_ISTATR_ACTIVE : OSDP_ISTATR_INACTIVE;
    }
    return n;                       /* how many you actually wrote */
}

static const osdp_pd_status_provider_t provider = {
    .local  = my_local,
    .inputs = my_inputs,
    /* .outputs and .readers left NULL — see below */
};
osdp_pd_set_status_provider(&pd, &provider, app);
```

Three things worth knowing:

- **Members are independent.** A NULL member leaves that one command falling
  through to your `cmd_cb`. Above, `osdp_LSTAT` and `osdp_ISTAT` are answered
  by the library while `osdp_OSTAT` and `osdp_RSTAT` still reach your handler.
  With no provider bound at all, nothing changes — this is purely additive.
- **`cap` is `OSDP_PD_REPLY_SCRATCH_LEN`** (64 by default, overridable). Write
  at most that many and return the count; a return larger than `cap` is
  clamped rather than trusted, so an off-by-one in your provider cannot make
  the PD read past the buffer it handed you.
- **Returning 0 is legal** — a PD with no inputs genuinely has nothing to
  report, and an empty `osdp_ISTATR` is the correct answer.

---

## Saying "not yet" — `OSDP_ERR_BUSY`

When a command is valid but the answer is not available within the ACU's
200 ms reply window, return `OSDP_ERR_BUSY` and the PD sends `osdp_BUSY`
(spec 7.19). The ACU repeats the command unchanged until it gets something
else:

```c
case OSDP_CMD_MFG:
    if (!app->measurement_ready) {
        return OSDP_ERR_BUSY;       /* ask me again shortly */
    }
    ...
```

The library handles the three awkward parts for you: the reply goes out at
sequence 0, in the clear even during an established Secure Channel (without
disturbing the MAC chain), and is not cached as the retransmit answer — so the
repeat gets processed fresh rather than replayed.

Use `osdp_ACK` instead when the data will simply arrive on a later poll: the
spec's rule is that `osdp_BUSY` is for when a *specific non-ACK response* is
required and cannot be produced in time.

---

## Abort, receive size, and keep-active

Three more commands the library handles for you:

- **`osdp_ABORT`** cancels any in-flight file transfer before your optional
  `osdp_pd_set_abort_handler` hook runs. Return non-OK from the hook if you
  genuinely cannot stop — a firmware write past the point of no return — and
  the PD sends NAK 0x03 as the spec directs.
- **`osdp_ACURXSIZE`** is stored for you; read it with
  `osdp_pd_acu_rx_size(&pd)`. This is the **ACU's** limit on what it can
  receive, so the real budget for a reply is the smaller of it and
  `osdp_pd_max_reply_payload(&pd)`, which is yours.
- **`osdp_KEEPACTIVE`** needs `osdp_pd_set_keepactive_handler`. Without one
  the PD NAKs 0x03 rather than ACK a reader extension it cannot perform.

---

## Manufacturer-specific messages — `osdp_MFG` → `osdp_MFGREP`

Not intercepted, deliberately: the content is yours to define. Decode the
request, check the vendor code is actually yours, and build the reply body:

```c
case OSDP_CMD_MFG: {
    osdp_mfg_cmd_t req;
    if (osdp_mfg_decode(payload, payload_len, &req) != OSDP_OK) {
        return OSDP_ERR_BAD_PAYLOAD;              /* -> NAK 0x02 */
    }
    if (memcmp(req.vendor_code, MY_VENDOR, 3) != 0) {
        return OSDP_ERR_INVALID_ARG;              /* -> NAK 0x09 */
    }
    osdp_mfgrep_t rep = { .data = answer, .data_len = sizeof(answer) };
    memcpy(rep.vendor_code, MY_VENDOR, 3);
    size_t built = 0;
    if (osdp_mfgrep_build(&rep, app->scratch, sizeof(app->scratch),
                          &built) != OSDP_OK) {
        return OSDP_ERR_INVALID_ARG;
    }
    reply->code        = OSDP_REPLY_MFGREP;
    reply->payload     = app->scratch;
    reply->payload_len = built;
    return OSDP_OK;
}
```

`osdp_MFGREP` may also be sent unprompted as a poll response — enqueue it with
`osdp_pd_enqueue_event` like any other event.

### When the vendor data doesn't fit one frame

Use the spec's standard multi-part format (5.10). A fragmented `osdp_MFG`
payload is:

```
vendor_code[3] || MpSizeTotal,MpOffset,MpFragmentSize[6] || fragment bytes
```

The vendor code sits *outside* the fragmentation and repeats on every
fragment, so you can refuse a transfer that isn't yours at the **first**
fragment instead of reassembling someone else's message to find out.

Bind a reassembly buffer and the library handles the sequencing:

```c
static uint8_t mfg_buf[2048];

static osdp_status_t on_mfg(void *user, const uint8_t *vendor_code,
                            const uint8_t *data, size_t data_len,
                            osdp_pd_reply_t *reply)
{
    /* Called once, with the whole vendor message and no Mp headers. */
    return handle_my_vendor_message(data, data_len) ? OSDP_OK
                                                    : OSDP_ERR_INVALID_ARG;
}

osdp_pd_set_mfg_receiver(&pd, mfg_buf, sizeof(mfg_buf), on_mfg, app);
```

Intermediate fragments are ACKed; your callback fires once, on the last one.
Gaps, a changed total, or a continuation with nothing in progress are answered
`NAK 0x09` — which spec 5.10.2 says aborts the ACU's sequence — and the
reassembler resets so a restart at offset 0 works. An early-termination marker
(the ACU giving up) discards the partial message and ACKs. `osdp_ABORT`
terminates a transfer too.

**One thing you must know:** nothing on the wire distinguishes a 6-byte
multi-part header from six bytes of ordinary vendor data. Table 27 defines no
multi-part fields for `osdp_MFG`, so this cannot be auto-detected. **Binding
the receiver is your declaration that your vendor protocol uses the standard
format.** Leave it unbound and payloads stay opaque, reaching your command
handler exactly as before — so adding this never changes an existing PD's
behaviour by accident.

If you advertise PDCAP function code 11 (Largest Combined Message Size), bind
a buffer at least that large; `osdp_pd_check_pdcap` will tell you if you
haven't.

---

## `osdp_pd_tick` — pump the state machine

```c
void osdp_pd_tick(osdp_pd_t *pd);
```

Call this repeatedly from your main loop. Each call: checks the offline
timeout, drains available bytes via `transport.read`, processes every
complete frame addressed to this PD or the broadcast, dispatches to your
handler, transmits replies via `transport.write`, and re-resolves the
LED/buzzer banks so time-driven changes reach their callbacks. It is
idempotent, non-blocking, and a no-op if no transport `read` is bound.

Because it never blocks, you control the cadence — yield, sleep a couple
of milliseconds, or `wfi` between ticks. At 9600 baud a byte is ~1 ms, so
a 1–2 ms loop interval keeps latency low without busy-spinning.

---

## `osdp_pd_is_online` — connection state

```c
bool osdp_pd_is_online(const osdp_pd_t *pd);
```

Per spec 5.7 a PD considers itself **offline** after
`OSDP_PD_OFFLINE_TIMEOUT_MS` (8 s) with no successfully transmitted reply.

```c
if (osdp_pd_is_online(&pd)) { /* drive a "linked" indicator, etc. */ }
```

A freshly-initialized PD is offline; it flips online on the first
successful reply and back offline if the ACU goes quiet past the timeout
(at which point the sequence cache is cleared so a reconnect starts
clean). This tracking requires the `now_ms` clock; without it the PD is
simply "online once it has replied."

---

## LED observation — `osdp_pd_set_led_handler` / `osdp_pd_led_color`

```c
void    osdp_pd_set_led_handler(osdp_pd_t *pd, osdp_pd_led_cb cb, void *user);
uint8_t osdp_pd_led_color(const osdp_pd_t *pd, uint8_t reader_no, uint8_t led_no);
```

When the ACU drives a reader's LED you usually want to *act* on it (light
a physical LED) rather than parse the `osdp_LED` (0x69) command yourself.
The PD folds every inbound LED command into internal resolver banks and
hands you an already-resolved view. The command still flows to your
handler, but you do not have to answer it: an `osdp_LED` your handler
leaves unhandled ACKs on the wire, because the PD has already carried it
out (a malformed one NAKs 0x02). Binding the callback below binds the
callback, not the reply — if your handler NAKs by some route other than
`OSDP_ERR_NOT_SUPPORTED`, that NAK is what the ACU sees while the callback
still fires.

Consume it with a change callback, by polling, or both:

```c
/* Callback: fires on every displayed-colour change — a new command, a
 * temporary-override timer expiring, and each flash on/off edge.
 * color: osdp_led_color_t, 0x00 black/off .. 0x07 white. */
static void on_led(void *user, uint8_t reader, uint8_t led, uint8_t color) {
    set_physical_led(reader, led, color);
}
osdp_pd_set_led_handler(&pd, on_led, &app);

/* …or poll the current resolved colour whenever you like: */
uint8_t c = osdp_pd_led_color(&pd, /*reader*/0, /*led*/0);
```

- Time-driven transitions (override-timer expiry, flash edges) are
  detected inside `osdp_pd_tick()`, so they only fire if your transport
  supplies `now_ms`. Command-driven changes fire immediately regardless.
- `osdp_pd_led_color` returns `OSDP_LED_BLACK` for an LED no command has
  ever addressed.
- The bank holds `OSDP_PD_MAX_LEDS` (8) distinct `(reader, led)` pairs, and
  `OSDP_PD_MAX_BUZZERS` (4) buzzers. Both are `#ifndef`-guarded — override
  them with `-D` or CMake `target_compile_definitions` to match your reader,
  the same way you size `OSDP_PD_BUF_LEN`.
- **Size the bank to your hardware.** An `osdp_LED` naming more distinct
  LEDs than the bank holds is answered `NAK 0x09` (unable to process
  record), and nothing is applied — not even the records that would have
  fit, so the ACU never has to guess which half happened. An untracked LED
  is one whose callback never fires, so the physical light never moves;
  ACKing it would promise the ACU something the hardware will not do. This
  applies only where the PD is the one acting — if your handler answers
  `osdp_LED` itself and returns `OSDP_OK`, your reply stands.
- The bank bounds *tracked LEDs*, not command length. An `osdp_LED` may
  carry any number of records, and records naming an already-tracked LED
  cost no capacity — a 20-record command driving 2 LEDs is fine on any PD.
- Registering a handler reports changes from that point on; it does not
  replay current colours. The callback **must not** re-enter the PD API.

---

## Buzzer observation — `osdp_pd_set_buzzer_handler` / `osdp_pd_buzzer_sounding`

```c
void osdp_pd_set_buzzer_handler(osdp_pd_t *pd, osdp_pd_buzzer_cb cb, void *user);
bool osdp_pd_buzzer_sounding(const osdp_pd_t *pd, uint8_t reader_no);
```

The buzzer mirror works exactly like the LED one, for inbound `osdp_BUZ`
(0x6A) commands. The PD resolves the command's on/off/count pattern over
time so you don't have to.

```c
/* Fires when the buzzer starts, on each beep/silence edge, and once more
 * when the pattern completes (a final sounding=false).
 * tone: 0x01 off / 0x02 default tone. */
static void on_buz(void *user, uint8_t reader, bool sounding, uint8_t tone) {
    set_beeper(reader, sounding);
}
osdp_pd_set_buzzer_handler(&pd, on_buz, &app);

bool beeping = osdp_pd_buzzer_sounding(&pd, /*reader*/0);
```

- Pattern edges are time-driven, so they need `now_ms`; the initial start
  fires immediately regardless.
- The bank holds `OSDP_PD_MAX_BUZZERS` (4) readers (one buzzer each);
  beyond that, commands are ACKed but untracked.
- Callbacks **must not** re-enter the PD API.

---

## Communication configuration — `osdp_pd_set_comset_handler`

```c
void osdp_pd_set_comset_handler(osdp_pd_t *pd,
                                osdp_pd_comset_cb         decide,
                                osdp_pd_comset_applied_cb applied,
                                void *user);
```

`osdp_COMSET` (0x6E) asks the PD to adopt a new address and/or baud rate.
The PD owns its 7-bit address (it filters inbound frames on it and stamps
it into every reply), so — like `osdp_KEYSET` — the library handles COMSET
itself instead of routing it to your command handler: it builds the
mandated `osdp_COM` (0x54) reply and switches `pd->address` for you. Per
spec 6.13 the change takes effect **only after the reply has been sent** at
the old parameters.

Two optional hooks bracket that exchange:

```c
/* decide: runs BEFORE osdp_COM is built. eff_* start as the requested
 * values; overwrite them if you can't comply (spec 6.13 — report what you
 * WILL use). Leave them alone to accept. */
static void on_comset_decide(void *user, uint8_t req_addr, uint32_t req_baud,
                             uint8_t *eff_addr, uint32_t *eff_baud) {
    if (!baud_supported(req_baud)) *eff_baud = current_baud();  /* keep old */
}

/* applied: runs AFTER osdp_COM has been sent and the PD adopted the new
 * address. Reconfigure your UART to `baud` and persist (address, baud) to
 * non-volatile storage here — doing it earlier would corrupt the reply. */
static void on_comset_applied(void *user, uint8_t address, uint32_t baud) {
    uart_set_baud(baud);
    nvm_store_comms(address, baud);
}

osdp_pd_set_comset_handler(&pd, on_comset_decide, on_comset_applied, &app);
```

- Both callbacks are optional (pass `NULL`). With no `decide` handler the
  PD accepts the requested values verbatim; with no `applied` handler the
  address still switches but you get no signal to change the baud — supply
  one whenever the baud can actually change.
- The **address** change is automatic; the `applied` hook only needs to
  *persist* it. The **baud** change is yours to enact — the core has no
  UART.
- **Drain TX before you change the baud.** The library has already called
  your transport's `write()` for the `osdp_COM` reply by the time `applied`
  fires, but `write()` returning does **not** mean the bytes have physically
  left the wire — most drivers return once the data is queued. If you switch
  the line rate while the tail of the reply is still in a FIFO, the ACU sees
  a corrupted `osdp_COM` and never follows you to the new rate. Block until
  the reply has actually drained first: `tcdrain(fd)` on POSIX; on Windows
  `FlushFileBuffers` **plus** a wait, since USB adapters (FTDI etc.) hold
  bytes in a chip FIFO past `FlushFileBuffers`/`cbOutQue` and add USB
  latency — waiting out one worst-case frame time at the *old* baud (plus a
  small margin) is the reliable guard. See `tools/osdp-pd-mock/serial_*.c`
  for a working implementation on both platforms.
- An effective address above 0x7E is rejected (the current address is
  kept). A malformed COMSET (payload ≠ 5 bytes) is NAK'd 0x02 and neither
  hook fires.
- Callbacks **must not** re-enter the PD API.

---

## File transfer — `osdp_pd_set_file_receiver`

`osdp_FILETRANSFER` (0x7C) streams a file — a firmware image, a config blob —
from the ACU to the PD as a sequence of fragments at increasing offsets, each
answered with an `osdp_FTSTAT` (0x7A) status. The PD **owns the whole
exchange**: it decodes each fragment, enforces the offset rules, tracks the
running position, and builds every `osdp_FTSTAT`. Your only job is to evaluate
(and store) the bytes, through one per-fragment callback.

### Two modes — pick by what the target can afford

The exact same callback runs in either mode; the choice is only about **who
holds the file**:

| | **Reassembly** — `osdp_pd_set_file_receiver` | **Streaming** — `osdp_pd_set_file_stream` |
| --- | --- | --- |
| Buffer | You supply one, sized for the whole file | None |
| RAM cost | Whole file | One fragment (~128 B–1.5 KB) |
| Size ceiling | `total_size` must fit the buffer (else abort `-1`) | No ceiling |
| Callback reads | `info->data` (the complete file, on the final fragment) | `info->fragment` (this fragment only; `info->data` is `NULL`) |
| **Use when…** | You must **validate the whole file before acting** (verify a signature/CRC over the complete image) or parse a small structured blob (biomatch template, display data) | You're doing **firmware update on a RAM-constrained MCU** — persist each fragment to a flash staging area as it arrives; RAM use is independent of file size |

Rule of thumb: **small blob you want in one piece → reassembly; large image you
stream to flash → streaming.** If you'd end up copying fragments into your own
buffer in streaming mode anyway, use reassembly and let the core do it.

**Reassembly** — the core hands you the complete file to validate then commit:

```c
/* A caller-owned reassembly buffer, sized for the largest file you expect. */
static uint8_t g_file_buf[64 * 1024];

static osdp_status_t on_file(void *user, const osdp_pd_file_info_t *info)
{
    if (info->offset == 0 && info->fragment_len >= 4 &&
        memcmp(info->fragment, "FWUP", 4) != 0) {
        return OSDP_ERR_BAD_PAYLOAD;   /* wrong file → FtStatusDetail -3 */
    }
    if (info->complete) {
        if (!signature_ok(info->data, info->received)) {  /* whole-file check */
            return OSDP_ERR_BAD_PAYLOAD;
        }
        flash_image(info->data, info->received);          /* commit the file */
    }
    return OSDP_OK;   /* proceed (0) mid-file; processed (1) when complete */
}

osdp_pd_set_file_receiver(&pd, g_file_buf, sizeof(g_file_buf), on_file, NULL);
```

**Streaming** — the core hands you each fragment; you persist it as it comes,
holding no more than one fragment in RAM:

```c
static osdp_status_t on_chunk(void *user, const osdp_pd_file_info_t *info)
{
    /* info->data is NULL here — read info->fragment / fragment_len. */
    flash_write(info->offset, info->fragment, info->fragment_len);
    if (info->complete) {
        flash_finalize();   /* whole image is now on flash */
    }
    return OSDP_OK;
}

osdp_pd_set_file_stream(&pd, on_chunk, NULL);   /* no buffer */
```

### What the core does for you in both modes

- **The callback fires once per accepted fragment**, so you can validate
  *incrementally* — check a header the moment `offset == 0` arrives, hash as
  bytes stream in — and reject mid-transfer. The return value maps to the
  reported status:

  | return | `FtStatusDetail` | meaning |
  | --- | --- | --- |
  | `OSDP_OK` (mid-file) | `0` | ok to proceed |
  | `OSDP_OK` (final fragment) | `1` | file processed |
  | `OSDP_ERR_BAD_PAYLOAD` | `-3` | malformed — transfer aborts |
  | `OSDP_ERR_NOT_SUPPORTED` | `-2` | unrecognized — transfer aborts |
  | anything else | `-1` | abort |

- **Offset invariants are enforced for you** (both modes). The first fragment
  must be at offset 0; offsets must be contiguous and monotonic; the type/size
  must not change mid-stream. Any violation aborts (`-1`) and resets, so the
  ACU can restart at offset 0. A byte-identical retransmit of the previous
  fragment replays the cached FTSTAT (spec 5.9) *before* the callback runs — a
  lost reply never corrupts the running offset or re-delivers a fragment.
- `info->received` is the cumulative contiguous byte count in both modes — use
  it for "N of `total_size`" progress.
- **No receiver registered → NAK 0x03** (the PD advertises no file-transfer
  support). An undecodable frame (payload shorter than the 11-byte header) →
  NAK 0x02.
- Under Secure Channel the `osdp_FTSTAT` reply is data-bearing, so it wraps as
  SCS_18 automatically — nothing extra to do.
- Not yet implemented (the callback is synchronous, so you don't need them):
  the "finishing" (`FtStatusDetail = 3`) idle-fragment protocol and
  `FtUpdateMsgMax` throttling — the PD always reports `update_msg_max = 0`.
- The callback **must not** re-enter the PD API.

---

## Secure Channel — `osdp_pd_set_sc_*`

```c
void osdp_pd_set_sc_crypto(osdp_pd_t *pd, const osdp_sc_crypto_t *crypto);
void osdp_pd_set_sc_scbk  (osdp_pd_t *pd, const uint8_t scbk[OSDP_SC_KEY_LEN]);
void osdp_pd_set_sc_scbk_d(osdp_pd_t *pd, const uint8_t scbk_d[OSDP_SC_KEY_LEN]);
void osdp_pd_set_sc_cuid  (osdp_pd_t *pd, const uint8_t cuid[OSDP_SC_CUID_LEN]);
void osdp_pd_clear_sc_scbk  (osdp_pd_t *pd);
void osdp_pd_clear_sc_scbk_d(osdp_pd_t *pd);
bool osdp_pd_sc_established(const osdp_pd_t *pd);
```

Secure Channel is entirely opt-in. Leave it unconfigured and the PD NAKs
any SCB-bearing frame with code `0x05` (`OSDP_NAK_UNSUPPORTED_SCB`).
Configure it and the PD drives the full SCS_11..14 handshake and then
transparently unwraps SCS_15..18 operational traffic — your command
handler keeps seeing plaintext command codes and payloads either way, and
your replies get wrapped automatically (encrypted SCS_18 when they carry a
payload, MAC-only SCS_16 when empty).

### Supply the crypto

Because the core never vendors crypto, you fill an AES-128 + RNG vtable
([`osdp_sc_crypto_t`](../core/include/osdp/osdp_sc_crypto.h)):

```c
typedef struct osdp_sc_crypto {
    osdp_status_t (*aes128_ecb_encrypt)(void*, const uint8_t key[16],
                                        const uint8_t in[16], uint8_t out[16]);
    osdp_status_t (*aes128_ecb_decrypt)(void*, const uint8_t key[16],
                                        const uint8_t in[16], uint8_t out[16]);
    osdp_status_t (*rand_bytes)(void*, uint8_t *out, size_t len);
    void *user;
} osdp_sc_crypto_t;
```

Back it with whatever your platform has: a hardware AES peripheral
(STM32 CRYP, nRF CryptoCell, ESP32), or a software library (mbedTLS,
BearSSL) plus a real CSPRNG (`BCryptGenRandom`, `/dev/urandom`, a hardware
RNG). The PD needs all three: `encrypt` and `decrypt` (it receives
encrypted SCS_17 payloads) and `rand_bytes` (it generates the 8-byte
RND.B).

For wolfCrypt there is a ready-made binding in
[`ports/wolfcrypt`](../ports/wolfcrypt/osdp_sc_wolfcrypt.h):
`osdp_sc_wolfcrypt_aes128()` fills in the two AES members, and
`osdp_sc_wolfcrypt_rng()` adds wolfCrypt's DRBG as `rand_bytes`. The DRBG is a
separate call, so you can use your own RNG instead. Use one
`osdp_sc_wolfcrypt_t` context per PD. The
[wolfCrypt port guide](wolfssl-osp/README.md) covers the wolfSSL build flags.

wolfSSL has its own license, GPLv3 or commercial from wolfSSL Inc., separate
from OSDP-Embedded's. A commercial OSDP-Embedded license does not cover it: a
closed-source product using this port needs a wolfSSL commercial license too.

### Configure keys and identity

Bind the crypto, the cUID, and at least one key before the first inbound
`CHLNG`:

```c
osdp_pd_set_sc_crypto(&pd, my_crypto);          /* AES + RNG vtable          */
osdp_pd_set_sc_cuid  (&pd, cuid);               /* first 8 bytes of the PDID */
if (have_scbk)
    osdp_pd_set_sc_scbk  (&pd, my_scbk);            /* operational key       */
else
    osdp_pd_set_sc_scbk_d(&pd, OSDP_SCBK_DEFAULT);  /* install/dev key       */
```

- The **cUID** is the first 8 bytes of the PDID byte stream (vendor[3] +
  model + version + serial[0..2], spec D.4.3). Build the PDID with
  `osdp_pdid_build` and copy the leading 8 bytes — the mock's
  `cuid_from_pdid` helper does exactly this.
- **SCBK-D** (`OSDP_SCBK_DEFAULT`, the well-known default install key) is
  used when the ACU requests the SCBK-D key selector — first-time keying
  and development. **SCBK** is the per-installation operational key.
- **A PD with an SCBK refuses SCBK-D**, even if you set both. SCBK-D is
  printed in the spec, so a PD that went on accepting it would let anyone on
  the line open a session and replace its key. Spec D.7 calls this leaving
  installation mode. An ACU that asks for SCBK-D gets `NAK 0x05`.
- **For a factory reset**, erase the stored key and call
  `osdp_pd_clear_sc_scbk()`, then set SCBK-D if you didn't before.
  `osdp_pd_clear_sc_scbk_d()` forgets SCBK-D, for a PD that should not offer
  it at all. Neither ends a session that is already up.

> **Releases up to v1.0.1 kept accepting SCBK-D after the PD had a key**, as
> long as SCBK-D was set too. After a KEYSET, that lasted until the PD
> restarted; in an application that sets both keys at startup, it never ended.
> If you can't upgrade, call `osdp_pd_set_sc_scbk_d` only when no SCBK is
> stored, and restart the PD after its first KEYSET.

### Observe the session

The handshake runs invisibly below your handler. Poll
`osdp_pd_sc_established()` to react to the session coming up or being torn
down (the mock prints a banner on the transition):

```c
bool sc_up = osdp_pd_sc_established(&pd);
```

> Clear-text traffic is policed for you once secure operation is expected.
> **During an established session, any clear-text (unsecured) command tears
> the session down and is answered `NAK 0x06` (`OSDP_NAK_ENCRYPTION_REQUIRED`)
> in the clear** — interleaving unsecured packets inside a Secure Channel is
> a protocol violation. The ACU then re-discovers the PD and re-handshakes.
> **Before** a session exists, a PD keyed for full security (you set an
> operational SCBK, not just SCBK-D) refuses restricted clear commands the
> same way; only the discovery/config allowlist — `osdp_ID`, `osdp_CAP`,
> `osdp_COMSET` — is answered in the clear so the ACU can find the PD and
> bring SC up. The SCB-bearing handshake (`osdp_CHLNG`/`osdp_SCRYPT`) is
> exempt, so a re-handshake still works mid-session. A PD with no operational
> key (clear-only or install-only) stays permissive. You don't manage any of
> this; `osdp_pd_sc_established()` simply flips to `false` when a session is
> torn down this way.
>
> A command that arrives with a bad CRC or checksum ends the session too.
> Spec D.6 gives a PD in a session two options: ignore the damaged command,
> or answer an unencrypted `NAK 0x01` on sequence number 0, which ends the
> session. This PD answers, so the ACU learns at once instead of waiting
> out a reply timeout. A damaged `osdp_CHLNG` or `osdp_SCRYPT`, with no
> session yet, is NAK'd on its own sequence number and the handshake in
> progress is kept.
>
> So does a command that arrives intact but fails authentication (its MAC does
> not verify). The PD answers an unencrypted `NAK 0x06` on sequence number 0,
> as D.6 asks, and the ACU re-handshakes. Your handler never sees the command.

---

## Key rotation with `osdp_KEYSET`

The ACU rotates a PD's Secure Channel Base Key (SCBK) by sending
`osdp_KEYSET` (0x75) — almost always **inside** an established Secure
Channel, so the new key never crosses the wire in the clear. The library
performs the rotation for you, but two things are yours to own: **ACKing
the command** and **persisting the key**.

### What the library does

The PD first checks that an `osdp_KEYSET` carries a well-formed 16-byte SCBK
(`key_type` = `OSDP_KEYSET_KEY_TYPE_SCBK`, `key_length` = 16), and only then
calls your command handler. If the handler ACKs it, the PD overwrites the
stored key in `pd.sc.scbk` *before* it transmits the ACK. The **live
SC session keeps running untouched**: the session keys, SQN counters, and
`established` flag are all left alone. The rotated key matters only for the
*next* handshake, which the ACU initiates whenever it chooses — typically
right away: it drops the session and re-runs SCS_11..14 requesting the SCBK
key selector.

A PD's first key also takes it out of installation mode. From that ACK on it
refuses handshakes on SCBK-D, and refuses clear-text commands other than
`osdp_ID`, `osdp_CAP` and `osdp_COMSET`. See
[Configure keys and identity](#configure-keys-and-identity).

> **Observed on the wire.** A KEYSET arrives as an encrypted **SCS_17**
> frame; the PD answers **ACK under SCS_16** (MAC-only — an empty reply is
> never encrypted, per spec D.1.4); the ACU then immediately re-handshakes
> with **key selector 1 (SCBK)** and the session re-establishes on the new
> key. The re-handshake only succeeds because the PD actually stored the
> key the KEYSET carried — which is the proof the rotation took effect.

If your handler does **not** ACK the KEYSET (it returns an error, sets
`reply->code` to something else, or no handler is bound), **nothing rotates**.
A PD that wants to support re-keying must therefore handle `OSDP_CMD_KEYSET`
and return `OSDP_OK`.

> **v0.1.28 to v1.0.1 got this wrong.** They rotated the key even when the
> handler refused it, leaving the PD on the new key and the ACU on the old one.
> They also called the handler before checking the key.

### Rejections leave the stored key intact

If the PD can't use the key, it answers **`NAK 0x09`
(`OSDP_NAK_RECORD_INVALID`)** without calling your handler, and the stored
SCBK is **never overwritten**.
Every malformed-but-recognized KEYSET maps to 0x09 — the spec's "Unable to
process command record" (Table 47) — because the PD *does* implement
KEYSET; 0x03 "Unknown Command Code" is reserved for command codes the PD
doesn't implement at all. The cases that reject:

| Payload problem                                                                       |
| ------------------------------------------------------------------------------------- |
| Envelope malformed — truncated, or the `key_length` field disagrees with the trailing bytes |
| `key_type` is not SCBK (`0x01`)                                                        |
| The key is not exactly 16 bytes                                                        |

### Persisting the new key is your job

The library keeps its "no I/O of its own" contract: it rotates the key in
RAM and never writes it anywhere. On its own, a rotated key is therefore
lost on the next power cycle, and the PD falls back to whatever key you set
at boot. To make the rotation survive a reboot, **persist it yourself.**

There is no rotation callback or accessor — the supported hook is the
command handler, which sees the KEYSET payload *before* the library applies
it. Decode and store it there, then reload it at boot with
`osdp_pd_set_sc_scbk`:

```c
case OSDP_CMD_KEYSET: {
    osdp_keyset_cmd_t ks;                 /* the PD has already checked type and length */
    if (osdp_keyset_decode(payload, len, &ks) != OSDP_OK ||
        !secure_store_scbk(ks.key_data)) {
        return OSDP_ERR_INVALID_ARG;      /* NAK 0x09; the PD keeps its old key */
    }
    reply->code = OSDP_REPLY_ACK;         /* library rotates pd.sc.scbk after this returns OK */
    reply->payload = NULL; reply->payload_len = 0;
    return OSDP_OK;
}
```

If the key can't be saved, refuse the command as shown, so the ACU doesn't
move to a key the PD will have forgotten after a power cycle. At startup, load
the persisted key back *before* the first `CHLNG`:

```c
uint8_t scbk[OSDP_SC_KEY_LEN];
if (secure_load_scbk(scbk))                          /* a key was rotated before */
    osdp_pd_set_sc_scbk(&pd, scbk);
else
    osdp_pd_set_sc_scbk_d(&pd, OSDP_SCBK_DEFAULT);   /* still on the install key */
```

> **Store the key in a secure element, not plaintext flash.** The SCBK is
> the root of the Secure Channel's confidentiality and authenticity — an
> attacker who reads it can impersonate the ACU or decrypt traffic. Best
> practice is to hold it in a secure element / secure key store (ATECC608,
> SE050, an MCU's protected key slots, a TPM) where the key can be written
> and used for AES **without ever being read back** into general-purpose
> memory. If you have no secure element, at minimum use a read-protected /
> OTP region and lock the debug interface — and never log the key or place
> it in a world-readable filesystem.

---

## Several PDs on one line

One device can answer as several PDs on one RS-485 line. A door controller might
give each of its readers its own address, or a test rig might simulate a line full
of readers. Each `osdp_pd_t` is independent, so the library needs no special mode.
What you write is a small bus layer that shares one UART between the PDs.

### Every PD must see every byte

`osdp_pd_tick` pulls its input through `transport.read` and keeps calling it until
it returns 0. If each PD read the UART itself, whichever PD ticked first would take
the bytes and the others would see fragments. So the bus layer reads the UART once
per pass and hands the same bytes to every PD:

```
                     ┌──► PD 0x10 ──┐
UART RX ──► rx[] ────┼──► PD 0x11 ──┼──► UART TX
                     └──► PD 0x12 ──┘
```

Each PD decodes the whole stream and acts only on frames carrying its own address
or the broadcast address 0x7F. The addressed PD replies and the others stay
silent. A damaged frame works the same way: only the PD whose address it carries
answers `NAK 0x01`.

Writes need no arbitration. The ACU sends a command to one PD and waits for the
reply, or for its timeout, before sending the next, so only one PD at a time has
anything to send.

### The bus layer

```c
#include <string.h>
#include "osdp/osdp_pd.h"

#define PD_COUNT 4

/* Your per-PD application state. */
typedef struct {
    uint8_t slot;      /* fixed index: key anything you persist on this */
    uint8_t address;   /* current address: COMSET can change it */
} door_t;

/* One PD's view of the shared line. */
typedef struct {
    my_uart_t     *uart;     /* shared by every PD on the line   */
    const uint8_t *rx;       /* bytes the bus read this pass ... */
    size_t         pending;  /* ... that this PD has not taken   */
} pd_port_t;

static int port_read(void *user, uint8_t *buf, size_t cap)
{
    pd_port_t   *p = user;
    const size_t n = p->pending < cap ? p->pending : cap;
    memcpy(buf, p->rx, n);
    p->rx      += n;
    p->pending -= n;
    return (int)n;
}

static int port_write(void *user, const uint8_t *buf, size_t len)
{
    pd_port_t *p = user;
    return uart_write(p->uart, buf, len);   /* DE/RE handling goes here */
}

static uint32_t port_now_ms(void *user)
{
    (void)user;
    return millis();
}

static osdp_pd_t pds[PD_COUNT];
static pd_port_t ports[PD_COUNT];
static door_t    doors[PD_COUNT];

void bus_init(my_uart_t *uart)
{
    for (size_t i = 0; i < PD_COUNT; i++) {
        ports[i].uart    = uart;
        doors[i].slot    = (uint8_t)i;
        doors[i].address = (uint8_t)(0x10 + i);   /* unique on the line */

        const osdp_pd_transport_t t = {
            .read = port_read, .write = port_write,
            .now_ms = port_now_ms, .user = &ports[i],
        };
        osdp_pd_init(&pds[i], doors[i].address);
        osdp_pd_set_transport(&pds[i], &t);
        osdp_pd_set_command_handler(&pds[i], handler, &doors[i]);
        osdp_pd_set_comset_handler(&pds[i], on_comset_decide,
                                   on_comset_applied, &doors[i]);
        /* ...plus this PD's own PDID, PDCAP, keys and event queue */
    }
}

void bus_run(my_uart_t *uart)
{
    for (;;) {
        uint8_t      rx[256];
        const size_t n = uart_read(uart, rx, sizeof rx);   /* 0 if idle */

        for (size_t i = 0; i < PD_COUNT; i++) {
            ports[i].rx      = rx;
            ports[i].pending = n;
            osdp_pd_tick(&pds[i]);   /* takes all n bytes */
        }
        /* yield, as for a single PD */
    }
}
```

`my_uart_t`, `uart_read`, `uart_write` and `millis` stand for your platform's
UART and clock. The COMSET hooks are under
[Settings the line shares](#settings-the-line-shares).

- **Tick every PD on every pass**, including passes that read nothing. Timeouts,
  online tracking and LED and buzzer timing all advance inside `osdp_pd_tick`.
- **No copies and no per-PD queues.** Each PD reads the same `rx` array during its
  own tick and has taken all of it by the time the tick returns. That holds as long
  as `rx` is no larger than `OSDP_STREAM_BUFFER_LEN` (1440 bytes), the most one
  tick reads; a few hundred bytes is plenty.
- **One handler can serve every PD.** The `user` pointer bound with each PD tells
  the handler which PD it is answering for.
- **RS-485 echo is harmless.** If your transceiver leaves its receiver on while
  transmitting, each reply comes back in the next read. Every PD ignores it, since
  a reply travels the wrong direction for a PD.

### Give each PD its own identity and state

To the ACU these are separate devices, so nothing that identifies a PD or holds its
state can be shared:

- **Address.** Unique on the line. Two PDs on one address both answer, and their
  replies collide.
- **PDID.** Give each PD its own serial number, and make sure the low three bytes
  differ. The cUID is the first 8 bytes of the PDID (spec 7.4), and those include
  only the low three bytes of the serial number. The PD sends its cUID in every
  Secure Channel handshake, and an ACU that derives keys from a master key
  (spec D.4.2, deprecated but still deployed) gives two PDs with the same cUID the
  same SCBK.
- **Keys.** Each PD has its own SCBK, and `osdp_KEYSET` rotates one PD's key at a
  time. Persist keys per PD under your own slot number, not the address, because
  `osdp_COMSET` can change the address.
- **Crypto.** `osdp_pd_set_sc_crypto` copies the vtable into the PD, so one set of
  stateless AES and RNG functions can serve every PD. A binding that keeps state in
  its `user` context, such as the wolfCrypt port, needs one context per PD.
- **Buffers.** Everything you bind belongs to one PD: regions passed to
  `osdp_pd_set_buffers`, event queue storage, and file-transfer and `osdp_MFG`
  reassembly buffers. Never give two PDs the same storage.
- **Memory.** Each `osdp_pd_t` is about 4.4 KB at the defaults, most of it the
  stream buffer and the four `OSDP_PD_BUF_LEN` regions. Every PD decodes all the
  traffic on the line, so leave `OSDP_STREAM_BUFFER_LEN` at its default (see
  [Sizing the PD](#sizing-the-pd--osdp_pd_buf_len-and-osdp_pd_set_buffers)).

### Settings the line shares

**Baud rate.** One UART runs at one rate for every PD on it. If a COMSET sent to
one PD changed the UART's rate, every other PD would move with it and the ACU would
lose them. Pin the rate in the COMSET `decide` hook: `osdp_COM` then reports the
rate the PD will actually use (spec 6.13), so the ACU can see the change did not
happen. The line rate becomes a setting for the whole device, made outside OSDP.

**Address.** The library switches a PD's address on COMSET, but it cannot see the
other PDs. Refuse an address another PD already holds in the same hook:

```c
static uint32_t line_baud = 9600;   /* the UART's rate, shared by every PD */

static bool address_in_use(uint8_t addr, const door_t *self)
{
    for (size_t i = 0; i < PD_COUNT; i++) {
        if (&doors[i] != self && doors[i].address == addr) {
            return true;
        }
    }
    return false;
}

static void on_comset_decide(void *user, uint8_t req_addr, uint32_t req_baud,
                             uint8_t *eff_addr, uint32_t *eff_baud)
{
    door_t *door = user;
    (void)req_baud;
    if (address_in_use(req_addr, door)) {
        *eff_addr = door->address;   /* refused: keep the current address */
    }
    *eff_baud = line_baud;           /* one UART, one rate */
}

static void on_comset_applied(void *user, uint8_t address, uint32_t baud)
{
    door_t *door = user;
    (void)baud;                      /* still line_baud: decide pinned it */
    door->address = address;
    nvm_store_address(door->slot, address);
}
```

**Broadcast address 0x7F.** Every PD accepts 0x7F and answers it, so one broadcast
command draws one reply from each PD. The spec limits 0x7F to configurations with a
single PD on the line (spec 5.4 and 5.9). No PD setting turns it off, so set
addresses another way, such as a local setting or a COMSET sent to each PD's known
address, and tell installers not to use 0x7F with this device.

### Timing

Every PD must start its reply within REPLY_DELAY, at most 200 ms and typically
under 3 ms (spec 5.7). The addressed PD replies during the pass that completes its
command, so what counts is the length of one pass: a tick per PD plus whatever your
handlers do. Decoding everyone's traffic costs little. A handler that blocks holds
up every PD on the line, so for slow work return `OSDP_ERR_BUSY` (see
[Saying "not yet"](#saying-not-yet--osdp_err_busy)).

### Threads

Run every PD from one thread or task, in one loop as above. The library allows PDs
on separate threads, since they share nothing, but then the bus layer needs a queue
per PD filled by a reader thread and a lock around the UART write. One loop needs
neither. Never tick one PD from two threads.

### Rust

The crate works the same way: give each `Pd` a `Transport` that reads from its own
inbox, and fill every inbox from one UART read. See
[Several PDs on one line](../rust/osdp/README.md#several-pds-on-one-line) in the
crate README.

### Testing your bus layer

`osdp-pd-mock` runs one PD per process, and two processes cannot both read every
byte from one serial port, so the mock cannot stand in for a multi-PD device. Test
the bus layer in-process instead: put a simulated UART under it, build commands
with `osdp_frame_build`, and decode what comes out with the stream decoder
(`osdp_stream_feed` / `osdp_stream_next`). Cases worth covering:

- A command to each address is answered once, by that PD.
- A command to an address no PD holds gets no reply.
- A command with a damaged CRC gets `NAK 0x01` from the addressed PD only.
- A frame that arrives one byte per pass is still answered.
- Two frames in one read are both answered.
- A COMSET asking for another PD's address is refused, and the baud stays pinned.

---

## Reference tables

### Common command codes (ACU → PD)

| Code             | Value | Expected reply            |
| ---------------- | ----- | ------------------------- |
| `OSDP_CMD_POLL`  | 0x60  | `ACK`, or a queued event (see [freshness](#reporting-events-on-poll--keep-queued-replies-fresh)) |
| `OSDP_CMD_ID`    | 0x61  | `PDID`                    |
| `OSDP_CMD_CAP`   | 0x62  | `PDCAP`                   |
| `OSDP_CMD_LSTAT` | 0x64  | `LSTATR`                  |
| `OSDP_CMD_ISTAT` | 0x65  | `ISTATR`                  |
| `OSDP_CMD_OSTAT` | 0x66  | `OSTATR`                  |
| `OSDP_CMD_RSTAT` | 0x67  | `RSTATR`                  |
| `OSDP_CMD_OUT`   | 0x68  | `ACK` / `OSTATR`          |
| `OSDP_CMD_LED`   | 0x69  | `ACK` (observed)          |
| `OSDP_CMD_BUZ`   | 0x6A  | `ACK` (observed)          |
| `OSDP_CMD_TEXT`  | 0x6B  | `ACK`                     |
| `OSDP_CMD_COMSET`| 0x6E  | `COM`                     |
| `OSDP_CMD_KEYSET`| 0x75  | `ACK` (rotates SCBK)      |
| `OSDP_CMD_CHLNG` | 0x76  | `CCRYPT` (SC, internal)   |
| `OSDP_CMD_SCRYPT`| 0x77  | `RMAC_I` (SC, internal)   |

### Common reply codes (PD → ACU)

`OSDP_REPLY_ACK` 0x40, `NAK` 0x41, `PDID` 0x45, `PDCAP` 0x46,
`LSTATR` 0x48, `ISTATR` 0x49, `OSTATR` 0x4A, `RSTATR` 0x4B,
`RAW` 0x50, `KEYPAD` 0x53, `COM` 0x54, `BUSY` 0x79,
`CCRYPT` 0x76, `RMAC_I` 0x78.

### NAK error codes

| Macro                          | Value | Meaning                                |
| ------------------------------ | ----- | -------------------------------------- |
| `OSDP_NAK_NO_ERROR`            | 0x00  | No error                               |
| `OSDP_NAK_BAD_CHECK`           | 0x01  | Bad checksum/CRC                       |
| `OSDP_NAK_CMD_LENGTH`          | 0x02  | Bad command length                     |
| `OSDP_NAK_UNKNOWN_CMD`         | 0x03  | Unknown command code (the default NAK) |
| `OSDP_NAK_UNEXPECTED_SEQUENCE` | 0x04  | Command out of sequence (sent for you) |
| `OSDP_NAK_UNSUPPORTED_SCB`     | 0x05  | SCB unsupported (SC not configured)    |
| `OSDP_NAK_ENCRYPTION_REQUIRED` | 0x06  | Encryption required                    |
| `OSDP_NAK_RECORD_INVALID`      | 0x09  | Bad record (e.g. malformed KEYSET)     |

### Status codes (`osdp_status_t`)

`OSDP_OK` is the only success. Errors: `OSDP_ERR_INVALID_ARG`,
`OSDP_ERR_BUFFER_TOO_SMALL`, `OSDP_ERR_TRUNCATED`, `OSDP_ERR_BAD_SOM`,
`OSDP_ERR_BAD_LENGTH`, `OSDP_ERR_BAD_CTRL`, `OSDP_ERR_BAD_CRC`,
`OSDP_ERR_BAD_CHECKSUM`, `OSDP_ERR_BAD_PAYLOAD`, `OSDP_ERR_NOT_SUPPORTED`.

---

## Try it without hardware

`tools/osdp-pd-mock` runs this exact library as a live PD on a serial
port, so you can wire it to an external ACU (OSDP.Net's ACUConsole, a
hardware controller) and watch the exchange:

```
osdp-pd-mock --port COM5 --address 0x00 --baud 9600 -v
osdp-pd-mock --port /dev/ttyUSB0 --sc=scbkd -vv     # with Secure Channel
```

It's the most complete usage example in the tree — identity/capability
configuration, every baseline reply builder, the LED/buzzer mirrors, and
the Secure Channel setup all in one file.
