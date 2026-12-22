// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

//! Library-level test that exercises the default handler against a
//! real ACU through an in-process loopback transport. Bypasses MCP
//! and serial so it can run in CI without any hardware.
//!
//! Validates: POLL → ACK, ID → PDID (with the default PDID), and
//! CAP → PDCAP. These are the three flows that turn a freshly-
//! configured osdp-mcp PD into a functional peer for an ACU's
//! capability exchange.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use osdp_embedded::acu::{Acu, ReplyEvent, ReplyHandler};
use osdp_embedded::messages::{
    BuzCmd, Keypad, Led, LedRecord, Pdcap, PdcapRecord, Pdid, Raw, OSDP_CMD_BUZ, OSDP_CMD_CAP,
    OSDP_CMD_ID, OSDP_CMD_LED, OSDP_CMD_POLL, OSDP_REPLY_ACK, OSDP_REPLY_KEYPAD, OSDP_REPLY_LSTATR,
    OSDP_REPLY_PDCAP, OSDP_REPLY_PDID, OSDP_REPLY_RAW,
};
use osdp_embedded::pd::{LedColor, Pd, PdcapTemplate};
use osdp_embedded::Transport;
use osdp_mcp::overrides::OverrideReply;
use osdp_mcp::reader_state::{self, ReaderBuzzerHandler, ReaderLedHandler};

// Pull the handler + log + overrides + events from osdp-mcp's lib.
use osdp_mcp::events;
use osdp_mcp::handler;
use osdp_mcp::log::{Direction, EffectiveFilter, LogInner};
use osdp_mcp::overrides;
use osdp_mcp::reply_drop::{DropCounter, ReplyDropper};
use std::sync::Arc as StdArc;

#[derive(Default)]
struct Wire {
    a2p: Vec<u8>,
    p2a: Vec<u8>,
}
type SharedWire = Rc<RefCell<Wire>>;

struct WireAdapter<const PD: bool> {
    wire: SharedWire,
}

impl<const PD: bool> Transport for WireAdapter<PD> {
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut w = self.wire.borrow_mut();
        let src = if PD { &mut w.a2p } else { &mut w.p2a };
        let n = src.len().min(buf.len());
        buf[..n].copy_from_slice(&src[..n]);
        src.drain(..n);
        n
    }
    fn write(&mut self, buf: &[u8]) -> usize {
        let mut w = self.wire.borrow_mut();
        let dst = if PD { &mut w.p2a } else { &mut w.a2p };
        dst.extend_from_slice(buf);
        buf.len()
    }
    fn now_ms(&mut self) -> Option<u32> {
        None
    }
}

#[derive(Default)]
struct Captured {
    log: Vec<(u8, u8, u8, Vec<u8>)>,
}
struct ReplyCapture {
    inner: Rc<RefCell<Captured>>,
}
impl ReplyHandler for ReplyCapture {
    fn on_reply(&mut self, e: &ReplyEvent<'_>) {
        self.inner.borrow_mut().log.push((
            e.pd_address,
            e.cmd_code,
            e.reply_code,
            e.payload.to_vec(),
        ));
    }
}

fn cycle(pd: &mut Pd, acu: &mut Acu, n: usize) {
    for _ in 0..n {
        pd.tick();
        acu.tick();
    }
}

/// A handler built with `with_pdid` serves the `osdp_ID` reply from the
/// shared PDID, and an edit to that shared value shows up in the very
/// next reply — the mechanism behind the `pd_set_pdid` tool.
#[test]
fn pdid_edit_reflected_in_next_id_reply() {
    let wire = Rc::new(RefCell::new(Wire::default()));

    let stats = Arc::new(Mutex::new(handler::PdStats::default()));
    let log = StdArc::new(LogInner::new(16));
    let ovmap = overrides::new_map();
    let evq = events::new_queue();

    // Shared PDID, owned here and by the handler — exactly how the actor
    // wires it so `pd_set_pdid` can mutate a live PD's identity.
    let shared_pdid = Arc::new(Mutex::new(handler::default_pdid()));

    let mut pd = Pd::new(0x10);
    pd.set_transport(WireAdapter::<true> {
        wire: Rc::clone(&wire),
    });
    pd.set_command_handler(handler::DefaultHandler::with_pdid(
        Arc::clone(&shared_pdid),
        Arc::clone(&stats),
        StdArc::clone(&log),
        StdArc::clone(&ovmap),
        StdArc::clone(&evq),
        0x10,
    ));

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    // First ID → default identity.
    acu.send_command(0x10, OSDP_CMD_ID, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);
    {
        let cap = captured.borrow();
        let (_, _, reply, payload) = cap.log.last().expect("an ID reply");
        assert_eq!(*reply, OSDP_REPLY_PDID);
        assert_eq!(Pdid::decode(payload).unwrap(), handler::default_pdid());
    }

    // Edit the shared identity, then poll ID again.
    let edited = Pdid {
        vendor_code: [0xAC, 0x4E, 0x01],
        model: 7,
        version: 3,
        serial: 0x1234_5678,
        firmware_major: 2,
        firmware_minor: 5,
        firmware_build: 9,
    };
    *shared_pdid.lock().unwrap() = edited;

    acu.send_command(0x10, OSDP_CMD_ID, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);
    {
        let cap = captured.borrow();
        let (_, _, reply, payload) = cap.log.last().expect("a second ID reply");
        assert_eq!(*reply, OSDP_REPLY_PDID);
        assert_eq!(
            Pdid::decode(payload).unwrap(),
            edited,
            "the edited PDID should appear in the next ID reply"
        );
    }
}

/// `osdp_CAP` is answered directly by the C library once a capability set
/// is bound via `Pd::set_pdcap` — the handler is never invoked for it. An
/// edit via `set_pdcap` shows up in the very next reply, and the three
/// library-computed records (fn 8/9/10) are present alongside whatever
/// was bound. This is the mechanism behind the `pd_set_capability` /
/// `pd_reset_pdcap` tools.
#[test]
fn pdcap_edit_reflected_in_next_cap_reply() {
    let wire = Rc::new(RefCell::new(Wire::default()));

    let stats = Arc::new(Mutex::new(handler::PdStats::default()));
    let log = StdArc::new(LogInner::new(16));
    let ovmap = overrides::new_map();
    let evq = events::new_queue();

    let mut pd = Pd::new(0x10);
    pd.set_transport(WireAdapter::<true> {
        wire: Rc::clone(&wire),
    });
    pd.set_command_handler(handler::DefaultHandler::with_pdid(
        Arc::new(Mutex::new(handler::default_pdid())),
        Arc::clone(&stats),
        StdArc::clone(&log),
        StdArc::clone(&ovmap),
        StdArc::clone(&evq),
        0x10,
    ));

    // Bind a default capability set directly on the PD. fn 11's 0xFFFF
    // placeholder needs a bound multi-part receiver, which this test
    // doesn't exercise, so zero it — same fix-up `pd_actor`'s own default
    // applies.
    let mut default_records = Pd::pdcap_template(PdcapTemplate::SecureReader);
    for r in &mut default_records {
        if r.function_code == 11 {
            r.compliance_level = 0;
            r.num_objects = 0;
        }
    }
    pd.set_pdcap(&default_records)
        .expect("default pdcap should validate");

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    // First CAP → the bound capability set, exactly as `pd.pdcap()` reports
    // it (device records plus the four library-computed ones).
    acu.send_command(0x10, OSDP_CMD_CAP, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);
    {
        let cap = captured.borrow();
        let (_, _, reply, payload) = cap.log.last().expect("a CAP reply");
        assert_eq!(*reply, OSDP_REPLY_PDCAP);
        let decoded = Pdcap::decode(payload).unwrap();
        assert_eq!(decoded.records, pd.pdcap());
    }

    // Edit the bound capability set to a single, distinctive device
    // record, then poll CAP again.
    let edited = vec![PdcapRecord {
        function_code: 4,
        compliance_level: 6,
        num_objects: 3,
    }];
    pd.set_pdcap(&edited).expect("edited pdcap should validate");

    acu.send_command(0x10, OSDP_CMD_CAP, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);
    {
        let cap = captured.borrow();
        let (_, _, reply, payload) = cap.log.last().expect("a second CAP reply");
        assert_eq!(*reply, OSDP_REPLY_PDCAP);
        let decoded = Pdcap::decode(payload).unwrap();
        assert_eq!(
            decoded.records,
            pd.pdcap(),
            "the edited PDCAP should appear in the next CAP reply"
        );
        assert!(
            decoded
                .records
                .iter()
                .any(|r| r.function_code == 4 && r.compliance_level == 6 && r.num_objects == 3),
            "the edited record itself should be present"
        );
    }
}

#[test]
fn default_handler_handles_baseline() {
    let wire = Rc::new(RefCell::new(Wire::default()));

    let stats = Arc::new(Mutex::new(handler::PdStats::default()));
    let log = StdArc::new(LogInner::new(64));
    let ovmap = overrides::new_map();
    let evq = events::new_queue();
    let mut pd = Pd::new(0x10);
    pd.set_transport(WireAdapter::<true> {
        wire: Rc::clone(&wire),
    });
    pd.set_command_handler(handler::DefaultHandler::new(
        Arc::clone(&stats),
        StdArc::clone(&log),
        StdArc::clone(&ovmap),
        StdArc::clone(&evq),
        0x10,
    ));
    // osdp_CAP is answered directly from here, never reaching the handler
    // above — same as pd_actor::open_pd always binding one.
    let mut default_records = Pd::pdcap_template(PdcapTemplate::SecureReader);
    for r in &mut default_records {
        if r.function_code == 11 {
            r.compliance_level = 0;
            r.num_objects = 0;
        }
    }
    pd.set_pdcap(&default_records)
        .expect("default pdcap should validate");

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    // POLL → ACK
    acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
    cycle(&mut pd, &mut acu, 4);

    // ID → PDID (with default PDID payload — 12 bytes)
    acu.send_command(0x10, OSDP_CMD_ID, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);

    // CAP → PDCAP
    acu.send_command(0x10, OSDP_CMD_CAP, &[0x00]).unwrap();
    cycle(&mut pd, &mut acu, 4);

    let cap = captured.borrow();
    assert_eq!(cap.log.len(), 3, "expected 3 replies, got {:?}", cap.log);

    // POLL → ACK
    let (addr, cmd, reply, payload) = &cap.log[0];
    assert_eq!((*addr, *cmd, *reply), (0x10, OSDP_CMD_POLL, OSDP_REPLY_ACK));
    assert!(payload.is_empty());

    // ID → PDID — decode and confirm it matches default_pdid().
    let (_, cmd, reply, payload) = &cap.log[1];
    assert_eq!((*cmd, *reply), (OSDP_CMD_ID, OSDP_REPLY_PDID));
    let pdid = Pdid::decode(payload).expect("decode default PDID");
    assert_eq!(pdid, handler::default_pdid());

    // CAP → PDCAP — decode and confirm it matches what was bound.
    let (_, cmd, reply, payload) = &cap.log[2];
    assert_eq!((*cmd, *reply), (OSDP_CMD_CAP, OSDP_REPLY_PDCAP));
    let pdcap = Pdcap::decode(payload).expect("decode default PDCAP");
    assert_eq!(pdcap.records, pd.pdcap());
    drop(cap);

    // Stats are stamped by the handler, which osdp_CAP no longer reaches
    // (library-answered, same as osdp_COMSET already was) — so they still
    // show the last command that DID reach it, osdp_ID.
    let s = stats.lock().unwrap();
    assert_eq!(s.last_cmd_code, Some(OSDP_CMD_ID));
    assert_eq!(s.last_reply_code, Some(OSDP_REPLY_PDID));
    drop(s);

    // ---- Log captured the one round trip that reached the handler ----
    // POLL/ACK go to the heartbeat counter (push-filtered, no ring slot).
    // osdp_CAP is answered directly by the C library (same as osdp_COMSET
    // already was) and never reaches DefaultHandler::handle, so it never
    // reaches self.log.push either — only ID/PDID shows up as an entry.
    let page = log.snapshot(0, 100, EffectiveFilter::Exclude(vec![]));
    let codes: Vec<(Direction, u8)> = page.entries.iter().map(|e| (e.direction, e.code)).collect();
    assert_eq!(
        codes,
        vec![
            (Direction::Cmd, OSDP_CMD_ID),
            (Direction::Reply, OSDP_REPLY_PDID),
        ]
    );
    // The heartbeat IS visible — just aggregated. The suppression
    // report carries POLL/ACK counts from the push counter.
    assert!(
        page.suppressed.total >= 2,
        "expected POLL/ACK in suppressed counter, got {:?}",
        page.suppressed
    );
    drop(page);

    // ---- nak_next override: next POLL → NAK 0x03, then default ----
    // Reset reply capture so the assertions below are about new
    // events only.
    captured.borrow_mut().log.clear();
    overrides::nak_next(&ovmap, OSDP_CMD_POLL, 0x03);

    acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
    cycle(&mut pd, &mut acu, 4);
    acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
    cycle(&mut pd, &mut acu, 4);

    let cap = captured.borrow();
    assert_eq!(cap.log.len(), 2);
    use osdp_embedded::messages::OSDP_REPLY_NAK;
    let (_, cmd, reply, payload) = &cap.log[0];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_NAK));
    assert_eq!(payload, &vec![0x03], "NAK code in payload");
    // Second POLL falls back to the default ACK behavior.
    let (_, cmd, reply, payload) = &cap.log[1];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_ACK));
    assert!(payload.is_empty());
    drop(cap);

    // ---- Event injection: RAW / KEYPAD / LSTATR drain in FIFO ----
    captured.borrow_mut().log.clear();

    // 26-bit Wiegand card (the textbook example): 4 bytes carrying
    // the bit-packed data, format_code = 1.
    let raw_payload = {
        let raw = Raw {
            reader_no: 0,
            format_code: 1,
            bit_count: 26,
            bit_data: &[0xDE, 0xAD, 0xBE, 0xEF],
        };
        let mut buf = vec![0u8; 16];
        let n = raw.build(&mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    let kp_payload = {
        let kp = Keypad {
            reader_no: 0,
            digits: b"1234#",
        };
        let mut buf = vec![0u8; 16];
        let n = kp.build(&mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    events::enqueue(
        &evq,
        OverrideReply {
            code: OSDP_REPLY_RAW,
            payload: raw_payload.clone(),
        },
    );
    events::enqueue(
        &evq,
        OverrideReply {
            code: OSDP_REPLY_KEYPAD,
            payload: kp_payload.clone(),
        },
    );
    events::enqueue(
        &evq,
        OverrideReply {
            code: OSDP_REPLY_LSTATR,
            payload: vec![1, 0], // tamper=1, power=0
        },
    );

    // Three POLLs should drain the three events; a fourth gets ACK.
    for _ in 0..4 {
        acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
        cycle(&mut pd, &mut acu, 4);
    }

    let cap = captured.borrow();
    assert_eq!(
        cap.log.len(),
        4,
        "expected 4 POLL replies, got {:?}",
        cap.log
    );
    // POLL #1 → RAW
    let (_, cmd, reply, payload) = &cap.log[0];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_RAW));
    let raw_decoded = Raw::decode(payload).expect("decode RAW");
    assert_eq!(raw_decoded.bit_count, 26);
    assert_eq!(raw_decoded.format_code, 1);
    assert_eq!(raw_decoded.bit_data, &[0xDE, 0xAD, 0xBE, 0xEF][..]);

    // POLL #2 → KEYPAD
    let (_, cmd, reply, payload) = &cap.log[1];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_KEYPAD));
    let kp_decoded = Keypad::decode(payload).expect("decode KEYPAD");
    assert_eq!(kp_decoded.digits, b"1234#");

    // POLL #3 → LSTATR (tamper=1, power=0)
    let (_, cmd, reply, payload) = &cap.log[2];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_LSTATR));
    assert_eq!(payload, &vec![1, 0]);

    // POLL #4 → ACK (queue empty)
    let (_, cmd, reply, payload) = &cap.log[3];
    assert_eq!((*cmd, *reply), (OSDP_CMD_POLL, OSDP_REPLY_ACK));
    assert!(payload.is_empty());
}

/// `drop_next_n_replies` loses replies the way a bad line does: nothing is
/// sent, each lost reply uses up one of the N, and an ACU that repeats the
/// command gets the reply it missed once the count has run out.
///
/// The PD used to answer NAK 0x02 instead of staying silent.
#[test]
fn dropped_replies_are_silent_and_a_retry_recovers_them() {
    let wire = Rc::new(RefCell::new(Wire::default()));
    let log = StdArc::new(LogInner::new(16));
    let drops: DropCounter = StdArc::new(AtomicU32::new(0));

    let mut pd = Pd::new(0x10);
    pd.set_transport(ReplyDropper::new(
        WireAdapter::<true> {
            wire: Rc::clone(&wire),
        },
        StdArc::clone(&drops),
    ));
    pd.set_command_handler(handler::DefaultHandler::new(
        Arc::new(Mutex::new(handler::PdStats::default())),
        StdArc::clone(&log),
        overrides::new_map(),
        events::new_queue(),
        0x10,
    ));
    // osdp_CAP is answered by the C library, so its reply never passes
    // through the handler. It has to be droppable all the same.
    pd.set_pdcap(&[PdcapRecord {
        function_code: 4,
        compliance_level: 1,
        num_objects: 1,
    }])
    .expect("pdcap should validate");

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    // Past SQN 0, whose frames never count as a repeat.
    acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
    cycle(&mut pd, &mut acu, 2);
    assert_eq!(captured.borrow().log.len(), 1);

    for (cmd, expected) in [
        (OSDP_CMD_ID, OSDP_REPLY_PDID),
        (OSDP_CMD_CAP, OSDP_REPLY_PDCAP),
    ] {
        captured.borrow_mut().log.clear();
        drops.store(2, Ordering::Relaxed);
        acu.send_command(0x10, cmd, &[0x00]).unwrap();
        let frame = wire.borrow().a2p.clone();

        for left in [1, 0] {
            pd.tick();
            assert!(wire.borrow().p2a.is_empty(), "the reply reached the wire");
            assert_eq!(drops.load(Ordering::Relaxed), left);
            // The ACU heard nothing and repeats the identical frame.
            wire.borrow_mut().a2p.extend_from_slice(&frame);
        }

        cycle(&mut pd, &mut acu, 1);
        assert_eq!(captured.borrow().log.len(), 1);
        assert_eq!(captured.borrow().log[0].2, expected);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
    }

    // The command was carried out once, however often it was repeated.
    let page = log.snapshot(0, 100, EffectiveFilter::Exclude(vec![]));
    let ids = page
        .entries
        .iter()
        .filter(|e| e.direction == Direction::Cmd && e.code == OSDP_CMD_ID)
        .count();
    assert_eq!(ids, 1);
}

/// While its replies are being dropped a PD is not communicating, so it must
/// not report itself online on the strength of them.
#[test]
fn a_dropped_reply_does_not_make_the_pd_online() {
    let wire = Rc::new(RefCell::new(Wire::default()));
    let mut pd = Pd::new(0x10);
    pd.set_transport(ReplyDropper::new(
        WireAdapter::<true> {
            wire: Rc::clone(&wire),
        },
        StdArc::new(AtomicU32::new(1)),
    ));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.register_pd(0, 0x10).expect("register_pd");
    acu.send_command(0x10, OSDP_CMD_POLL, &[]).unwrap();
    let frame = wire.borrow().a2p.clone();

    pd.tick();
    assert!(!pd.is_online());

    wire.borrow_mut().a2p.extend_from_slice(&frame);
    pd.tick();
    assert!(pd.is_online());
}

/// An `osdp_LED` command from the ACU is decoded transparently by the PD
/// and folded into the shared `ReaderState` via the LED change callback —
/// the mechanism behind the `pd_reader_state` tool and the visual reader.
#[test]
fn led_command_updates_reader_state() {
    let wire = Rc::new(RefCell::new(Wire::default()));

    let stats = Arc::new(Mutex::new(handler::PdStats::default()));
    let log = StdArc::new(LogInner::new(16));
    let ovmap = overrides::new_map();
    let evq = events::new_queue();

    // Shared reader state, owned here and by the LED handler — exactly how
    // the actor wires it so `pd_reader_state` can read a live PD's LEDs.
    let reader_state = reader_state::new_shared();

    let mut pd = Pd::new(0x10);
    pd.set_transport(WireAdapter::<true> {
        wire: Rc::clone(&wire),
    });
    // DefaultHandler ACKs LED; the PD tracks the colour regardless.
    pd.set_command_handler(handler::DefaultHandler::new(
        Arc::clone(&stats),
        StdArc::clone(&log),
        StdArc::clone(&ovmap),
        StdArc::clone(&evq),
        0x10,
    ));
    pd.set_led_handler(ReaderLedHandler::new(Arc::clone(&reader_state)));

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    // Reader starts blank.
    assert!(reader_state.lock().unwrap().snapshot().leds.is_empty());

    // ACU drives reader 0, LED 0 steady green.
    let led = Led {
        records: vec![LedRecord {
            reader_no: 0,
            led_no: 0,
            perm_control_code: 1, // SET
            perm_on_color: LedColor::Green.as_u8(),
            perm_off_color: LedColor::Green.as_u8(),
            ..Default::default()
        }],
    };
    let mut buf = [0u8; 32];
    let n = led.build(&mut buf).expect("LED build");
    acu.send_command(0x10, OSDP_CMD_LED, &buf[..n])
        .expect("send LED");
    cycle(&mut pd, &mut acu, 4);

    // PD ACK'd, and the reader state reflects green on (0, 0).
    {
        let cap = captured.borrow();
        let (_, cmd, reply, _) = cap.log.last().expect("an LED reply");
        assert_eq!((*cmd, *reply), (OSDP_CMD_LED, OSDP_REPLY_ACK));
    }
    let snap = reader_state.lock().unwrap().snapshot();
    assert_eq!(snap.leds.len(), 1);
    assert_eq!(snap.leds[0].reader_no, 0);
    assert_eq!(snap.leds[0].led_no, 0);
    assert_eq!(snap.leds[0].color, LedColor::Green.as_u8());
    assert_eq!(snap.leds[0].color_name, "green");
}

/// An `osdp_BUZ` command from the ACU is decoded by the PD and its sounding
/// state folded into the shared `ReaderState` via the buzzer change
/// callback — the mechanism behind the buzzer row of `pd_reader_state` and
/// the page's beep.
#[test]
fn buzzer_command_updates_reader_state() {
    let wire = Rc::new(RefCell::new(Wire::default()));

    let stats = Arc::new(Mutex::new(handler::PdStats::default()));
    let log = StdArc::new(LogInner::new(16));
    let ovmap = overrides::new_map();
    let evq = events::new_queue();
    let reader_state = reader_state::new_shared();

    let mut pd = Pd::new(0x10);
    pd.set_transport(WireAdapter::<true> {
        wire: Rc::clone(&wire),
    });
    pd.set_command_handler(handler::DefaultHandler::new(
        Arc::clone(&stats),
        StdArc::clone(&log),
        StdArc::clone(&ovmap),
        StdArc::clone(&evq),
        0x10,
    ));
    pd.set_buzzer_handler(ReaderBuzzerHandler::new(Arc::clone(&reader_state)));

    let captured = Rc::new(RefCell::new(Captured::default()));
    let mut acu = Acu::new(1);
    acu.set_transport(WireAdapter::<false> {
        wire: Rc::clone(&wire),
    });
    acu.set_reply_handler(ReplyCapture {
        inner: Rc::clone(&captured),
    });
    acu.register_pd(0, 0x10).expect("register_pd");

    assert!(reader_state.lock().unwrap().snapshot().buzzers.is_empty());

    // A beep on reader 0 (default tone). With no now_ms clock the PD
    // resolves it at time 0 — inside the first on phase — so the reader
    // state shows it sounding.
    let buz = BuzCmd {
        reader_no: 0,
        tone_code: 0x02,
        on_time_100ms: 2,
        off_time_100ms: 2,
        count: 3,
    };
    let mut buf = [0u8; 8];
    let n = buz.build(&mut buf).expect("BUZ build");
    acu.send_command(0x10, OSDP_CMD_BUZ, &buf[..n])
        .expect("send BUZ");
    cycle(&mut pd, &mut acu, 4);

    {
        let cap = captured.borrow();
        let (_, cmd, reply, _) = cap.log.last().expect("a BUZ reply");
        assert_eq!((*cmd, *reply), (OSDP_CMD_BUZ, OSDP_REPLY_ACK));
    }
    let snap = reader_state.lock().unwrap().snapshot();
    assert_eq!(snap.buzzers.len(), 1);
    assert_eq!(snap.buzzers[0].reader_no, 0);
    assert!(snap.buzzers[0].sounding);
    assert_eq!(snap.buzzers[0].tone, 0x02);
}
