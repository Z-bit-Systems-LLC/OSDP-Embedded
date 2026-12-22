// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

//! Single-threaded actor that owns the [`osdp_embedded::pd::Pd`] and
//! its serial port.
//!
//! `Pd` is `!Send` by design (see `rust/osdp/src/lib.rs`). The MCP
//! tool handlers run on a Tokio reactor and are `Send + Sync` —
//! incompatible. We bridge that gap by pinning the PD to a dedicated
//! `std::thread`, exchanging commands with the async side via an
//! unbounded mpsc channel and one-shot reply channels.
//!
//! The actor thread runs forever (until the process exits). Inside
//! it, a PD is *optionally* configured — `pd_configure` starts one,
//! `pd_stop` tears it down. The thread loop ticks the current PD (if
//! any) and drains pending commands once per cycle.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use osdp_embedded::messages::{PdcapRecord, Pdid, OSDP_LSTATR_NORMAL, OSDP_REPLY_LSTATR};
use osdp_embedded::pd::{Pd, PdcapProblem, PdcapTemplate, StatusProviders};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::crypto::{BoxedSc, CryptoFactory};
use crate::events::{self, EventQueue};
use crate::handler::{DefaultHandler, PdStats, SharedKeyRotation, SharedPdid};
use crate::log::{EffectiveFilter, LogInner, LogPage, LogSummary, DEFAULT_CAPACITY};
use crate::overrides::{self, OverrideMap, OverrideReply};
use crate::reader_state::{
    self, ConnectionView, ReaderBuzzerHandler, ReaderLedHandler, ReaderStateView, SharedReaderState,
};
use crate::reply_drop::{DropCounter, ReplyDropper};
use crate::serial_transport::{SerialHealth, SerialTransport};
use crate::status::{DeviceStatus, SharedStatus};
use crate::wire::{WirePage, WireTrace, DEFAULT_WIRE_CAPACITY};

/// How long after the most recent inbound command the link still
/// counts as "actively polled". OSDP ACUs poll on a sub-second
/// cadence, so a 2 s window catches a stalled poll loop promptly
/// while tolerating a slow ACU. Independent of the C library's
/// (reply-based) ~8 s online window — see [`PdStatus::actively_polling`].
const POLLING_WINDOW_MS: u32 = 2_000;

/// First delay before the actor retries opening a port that died under
/// it. The very first reconnect attempt fires immediately (the device
/// may already be back); this only governs the wait after a *failed*
/// attempt.
const RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Ceiling on the reconnect backoff. Long enough that a device that
/// stays gone doesn't spin the actor, short enough that recovery is
/// prompt once it returns.
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Exponential backoff step for reconnect retries: double, capped at
/// [`RECONNECT_MAX_BACKOFF`]. Pulled out as a pure function so the
/// schedule is unit-testable.
fn next_backoff(cur: Duration) -> Duration {
    (cur * 2).min(RECONNECT_MAX_BACKOFF)
}

/// A pending serial reconnect, armed only when a *running* PD's port
/// latches a fatal I/O error. An explicit `pd_stop` / `pd_configure` /
/// `pd_start` clears it, so the actor never fights an operator who
/// deliberately changed the PD's lifecycle.
struct Reconnect {
    /// Earliest instant the next `open_pd` retry may run.
    next_attempt: Instant,
    /// Current backoff, grown by [`next_backoff`] after each failure.
    backoff: Duration,
}

/// Configured Secure Channel posture of a running PD — the answer to
/// "is this link clear text, install-keyed, or operationally keyed?".
/// Reflects how the PD was configured (which key it will handshake
/// with), independent of whether a handshake has actually completed
/// yet (that's [`PdStatus::sc_established`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScMode {
    /// No Secure Channel — the link is clear text. The PD NAKs any
    /// SCB-bearing frame.
    #[default]
    None,
    /// Install mode: the PD accepts handshakes with the spec's
    /// well-known default key (SCBK-D, D.4). First-time keying / dev.
    Install,
    /// Operational mode: the PD uses a per-installation 16-byte SCBK.
    Scbk,
    /// OSDP 3: the PD uses a per-installation 32-byte AES-256 SCBK
    /// (AES-256-GCM / KMAC256 channel).
    Scbk2,
}

impl ScMode {
    fn from_cfg(sc: &Option<ScConfig>) -> Self {
        match sc {
            None => ScMode::None,
            Some(ScConfig::Scbkd) => ScMode::Install,
            Some(ScConfig::Scbk(_)) => ScMode::Scbk,
            Some(ScConfig::Scbk2(_)) => ScMode::Scbk2,
        }
    }
}

/// Snapshot of the PD's current state, returned by `pd_status`.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct PdStatus {
    /// True when a PD is configured and ticking.
    pub running: bool,
    /// Serial port name the PD is bound to, e.g. "COM5".
    pub port: Option<String>,
    pub baud: Option<u32>,
    /// 7-bit PD address (0x00..0x7E). 0x7F (broadcast) is always
    /// accepted in addition to this one.
    pub address: Option<u8>,
    /// True iff the PD has sent at least one reply within the last
    /// 8 seconds (`osdp_pd_is_online`). Reply-based: if replies are
    /// being dropped (`drop_next_n_replies`) this trends false even
    /// while the ACU keeps polling — compare `actively_polling`.
    pub is_online: bool,
    /// True iff the ACU is actively polling: a command (POLL or any
    /// other) arrived within the last [`POLLING_WINDOW_MS`]. Unlike
    /// `is_online` this is command-based, so it stays true through a
    /// reply-drop fault while `is_online` decays.
    pub actively_polling: bool,
    /// Configured Secure Channel posture — clear text (`none`),
    /// install-keyed (`install`, SCBK-D), or operationally keyed
    /// (`scbk`). Answers "which key is this PD using" regardless of
    /// handshake state.
    pub sc_mode: ScMode,
    /// True iff the SCS_11..14 handshake has completed and the PD is
    /// handling SCS_15..18 operational traffic. With `sc_mode` this
    /// separates "keyed for SC" from "SC actually up right now".
    pub sc_established: bool,
    /// Most recent command code accepted from the ACU, ms since the
    /// PD epoch (32-bit wrap is fine).
    pub last_command_at_ms: Option<u32>,
    /// When the handler last answered a command. A reply lost to
    /// `drop_next_n_replies` counts here, though it was never sent.
    pub last_reply_at_ms: Option<u32>,
    /// Most recent command and reply codes (for quick debugging
    /// without pulling the full log).
    pub last_cmd_code: Option<u8>,
    pub last_reply_code: Option<u8>,
    /// How many PD-initiated events are queued for the next POLLs
    /// (RAW / KEYPAD / LSTATR from inject_* tools).
    pub event_queue_depth: u32,
    /// How many upcoming replies will be lost before they reach the
    /// wire (set via `drop_next_n_replies`).
    pub drop_remaining: u32,
}

impl PdStatus {
    fn idle() -> Self {
        Self {
            running: false,
            port: None,
            baud: None,
            address: None,
            is_online: false,
            actively_polling: false,
            sc_mode: ScMode::None,
            sc_established: false,
            last_command_at_ms: None,
            last_reply_at_ms: None,
            last_cmd_code: None,
            last_reply_code: None,
            event_queue_depth: 0,
            drop_remaining: 0,
        }
    }
}

/// Secure Channel configuration for a freshly-configured PD.
///
/// `None` means "no SC" — the PD will NAK any SCB-bearing frame
/// with code 0x05 (matches the C library's behavior when the
/// crypto vtable + keys are absent).
#[derive(Debug, Clone)]
pub enum ScConfig {
    /// Use the well-known install-time SCBK-D from the spec. The
    /// PD will accept handshakes initiated with the SCBK-D selector.
    Scbkd,
    /// Use a per-installation SCBK (custom 16-byte key). PD will
    /// accept handshakes with the SCBK selector.
    Scbk([u8; 16]),
    /// OSDP 3: per-installation 32-byte AES-256 SCBK. The PD accepts
    /// SCS_21..28 (AES-256-GCM) handshakes. Requires the
    /// `crypto-rustcrypto` backend (OSDP 3 needs GCM + KMAC).
    Scbk2([u8; 32]),
}

/// Messages the MCP side sends to the actor. Every variant carries a
/// `oneshot::Sender` so the caller can await the result.
enum Cmd {
    Configure {
        port: String,
        baud: u32,
        address: u8,
        sc: Option<ScConfig>,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    Stop {
        reply: oneshot::Sender<()>,
    },
    /// Bring the PD back up using the configuration remembered from the
    /// last `Configure` (which survives a `Stop`). Errors if the PD has
    /// never been configured this process, or if it is already running.
    Start {
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    Status {
        reply: oneshot::Sender<PdStatus>,
    },
    /// Tear down and rebuild the current PD with the same parameters
    /// (port, baud, address, SC config). The serial port briefly
    /// closes and reopens; the ACU sees the PD reset its SC state
    /// and SQN, which trips the spec D.1.4 / 5.9 session-loss path.
    /// Errors if no PD is currently configured.
    ForceSessionLoss {
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    /// Snapshot the capability set currently bound (independent of whether
    /// a PD is running — see `remembered_pdcap` in `actor_loop`).
    GetPdcap {
        reply: oneshot::Sender<Vec<PdcapRecord>>,
    },
    /// Validate then bind a new capability set. Applied to the running PD
    /// immediately (if any) via `Pd::set_pdcap`, and remembered so a later
    /// `pd_configure` / `pd_start` / reconnect picks it up too. On failure
    /// nothing changes — same all-or-nothing contract as `Pd::set_pdcap`.
    SetPdcap {
        records: Vec<PdcapRecord>,
        reply: oneshot::Sender<core::result::Result<(), PdcapProblem>>,
    },
}

/// Handle the MCP service holds. Clone-able, Send + Sync — multiple
/// concurrent tool calls all funnel into one actor.
#[derive(Clone)]
pub struct PdHandle {
    tx: mpsc::UnboundedSender<Cmd>,
    /// Shared with the handler so reads (`get_log`, `wait_for_command`,
    /// `clear_log`) can bypass the actor channel for minimal latency.
    log: Arc<LogInner>,
    /// Shared with the serial transport. Captures raw TX/RX bytes +
    /// microsecond timestamps for `get_wire_trace`; bypasses the actor
    /// channel just like `log`.
    wire: Arc<WireTrace>,
    /// Shared with the handler. Writers (the override-related tools)
    /// modify it directly; the handler reads + consumes script steps
    /// inside `take_for`.
    overrides: OverrideMap,
    /// PD-initiated events queued for the next POLL (RAW / KEYPAD /
    /// LSTATR). The handler drains one per POLL when the override
    /// table misses; the inject_* tools enqueue.
    events: EventQueue,
    /// Atomic count of upcoming replies to lose. `drop_next_n_replies`
    /// writes this; the PD's transport ([`ReplyDropper`]) decrements
    /// once per dropped reply.
    drop_remaining: DropCounter,
    /// The PD identity reported in `osdp_PDID`. Shared with the handler
    /// so `get_pdid` / `set_pdid` can read and mutate it live. Created
    /// once at spawn, so edits persist across `configure` / `stop`.
    pdid: SharedPdid,
    /// Observed reader output state (LED colours), updated on the actor
    /// thread by the PD's LED change callback and read by the
    /// `pd_reader_state` tool. Created once at spawn; cleared whenever a
    /// PD is (re)opened so a fresh reader starts blank.
    reader_state: SharedReaderState,
    /// Monitored conditions behind osdp_LSTAT / ISTAT / OSTAT / RSTAT,
    /// bound into the PD as status providers. Created once at spawn so an
    /// injected tamper survives `configure` / `stop` the way the PDID edits
    /// do (the PDCAP capability set survives the same way, but as
    /// `remembered_pdcap` inside `actor_loop` — it goes through
    /// `Cmd::GetPdcap` / `Cmd::SetPdcap` since it must run on the actor
    /// thread to reach the real `osdp_pd_t`, not a plain shared handle).
    status: SharedStatus,
    /// Kept alive so we can `join` on shutdown (currently unused;
    /// reserved for graceful stop in later milestones).
    _join: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl PdHandle {
    /// Spawn the actor thread with the given crypto factory. The
    /// factory is invoked once per `pd_configure` that enables SC,
    /// so each PD has its own fresh `ScCrypto` instance (and RNG
    /// state, if the backend keeps any).
    ///
    /// `startup` carries the operator's `OSDP_MCP_*` values (if any).
    /// It seeds the actor's remembered config so `pd_start` can bring
    /// the PD up from the startup posture even before — and regardless
    /// of whether — the boot-time auto-start ran.
    pub fn spawn(crypto_factory: CryptoFactory, startup: Option<StartupConfig>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let log = Arc::new(LogInner::new(DEFAULT_CAPACITY));
        let wire = Arc::new(WireTrace::new(DEFAULT_WIRE_CAPACITY));
        let overrides = overrides::new_map();
        let events = events::new_queue();
        let drop_remaining: DropCounter = Arc::new(AtomicU32::new(0));
        let pdid: SharedPdid = Arc::new(Mutex::new(crate::handler::default_pdid()));
        let reader_state = reader_state::new_shared();
        let status = crate::status::shared();
        // Hand-off cell for a KEYSET-rotated SCBK: the handler (on the
        // actor thread) writes it, the actor loop folds it into the
        // remembered SC config so a rebuild survives the rotation.
        let key_rotation: SharedKeyRotation = Arc::new(Mutex::new(None));
        let log_for_thread = Arc::clone(&log);
        let wire_for_thread = Arc::clone(&wire);
        let overrides_for_thread = Arc::clone(&overrides);
        let events_for_thread = Arc::clone(&events);
        let drop_for_thread = Arc::clone(&drop_remaining);
        let pdid_for_thread = Arc::clone(&pdid);
        let reader_state_for_thread = Arc::clone(&reader_state);
        let key_rotation_for_thread = Arc::clone(&key_rotation);
        let status_for_thread = Arc::clone(&status);
        let join = thread::Builder::new()
            .name("osdp-mcp-pd".into())
            .spawn(move || {
                actor_loop(
                    rx,
                    log_for_thread,
                    wire_for_thread,
                    overrides_for_thread,
                    events_for_thread,
                    drop_for_thread,
                    pdid_for_thread,
                    reader_state_for_thread,
                    key_rotation_for_thread,
                    status_for_thread,
                    crypto_factory,
                    startup,
                )
            })
            .expect("spawn PD actor thread");
        Self {
            tx,
            log,
            wire,
            overrides,
            events,
            drop_remaining,
            pdid,
            reader_state,
            status,
            _join: Arc::new(Mutex::new(Some(join))),
        }
    }

    pub async fn configure(
        &self,
        port: String,
        baud: u32,
        address: u8,
        sc: Option<ScConfig>,
    ) -> anyhow::Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Configure {
                port,
                baud,
                address,
                sc,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))?
    }

    pub async fn stop(&self) -> anyhow::Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Stop { reply })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))?;
        Ok(())
    }

    /// Restart the PD from the configuration remembered at the last
    /// `configure`. The remembered config survives a `stop`, so this is
    /// how you bring a stopped PD back without re-supplying port/baud/
    /// address/SCBK. Errors if nothing was ever configured, or if the
    /// PD is already running.
    pub async fn start(&self) -> anyhow::Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Start { reply })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))?
    }

    pub async fn status(&self) -> anyhow::Result<PdStatus> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Status { reply })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))
    }

    /// Read up to `limit` log entries with `seq >= since_seq`,
    /// filtered through `filter`. Goes straight to the shared log
    /// — no actor round-trip.
    pub fn get_log(&self, since_seq: u64, limit: usize, filter: EffectiveFilter) -> LogPage {
        self.log.snapshot(since_seq, limit, filter)
    }

    /// Per-(direction, code) summary of the whole current ring.
    /// Cheap probe: returns counts only, never payloads. Useful for
    /// "what's in the log?" without paging through it.
    pub fn get_log_summary(&self) -> LogSummary {
        self.log.summary()
    }

    /// Drop every entry currently in the log. `next_seq` is
    /// preserved so any outstanding cursor stays meaningful.
    pub fn clear_log(&self) {
        self.log.clear();
    }

    /// Read up to `limit` raw wire chunks (TX/RX bytes + µs
    /// timestamps) with `seq >= since_seq`. Straight to the shared
    /// trace — no actor round-trip.
    pub fn get_wire_trace(&self, since_seq: u64, limit: usize) -> WirePage {
        self.wire.snapshot(since_seq, limit)
    }

    /// Drop every captured wire chunk. `next_seq` is preserved.
    /// Clear → reproduce → snapshot gives a clean capture window.
    pub fn clear_wire_trace(&self) {
        self.wire.clear();
    }

    /// Install a static reply override for `cmd_code` — every
    /// matching command gets the same canned reply until cleared or
    /// replaced.
    pub fn set_reply_for(&self, cmd_code: u8, reply: OverrideReply) {
        overrides::set_static(&self.overrides, cmd_code, reply);
    }

    /// Install a scripted sequence of replies for `cmd_code`.
    /// `cycle=true` loops forever; `cycle=false` falls back to the
    /// default handler once exhausted.
    pub fn set_reply_script(&self, cmd_code: u8, steps: Vec<OverrideReply>, cycle: bool) {
        overrides::set_script(&self.overrides, cmd_code, steps, cycle);
    }

    /// One-shot: make the next command with `cmd_code` reply with
    /// NAK `nak_code`, then resume default behavior.
    pub fn nak_next(&self, cmd_code: u8, nak_code: u8) {
        overrides::nak_next(&self.overrides, cmd_code, nak_code);
    }

    /// Drop every installed override.
    pub fn clear_overrides(&self) {
        overrides::clear(&self.overrides);
    }

    /// Snapshot the PD identity currently reported in `osdp_PDID`.
    /// Reads the shared value directly — no actor round-trip — so it
    /// works whether or not a PD is running. A poisoned lock falls back
    /// to the default identity.
    pub fn get_pdid(&self) -> Pdid {
        self.pdid
            .lock()
            .map(|g| *g)
            .unwrap_or_else(|_| crate::handler::default_pdid())
    }

    /// Replace the PD identity reported in `osdp_PDID`. Takes effect on
    /// the next `osdp_ID` command. The new identity also feeds the SC
    /// cUID the *next* handshake derives — an established session keeps
    /// its current cUID until it re-handshakes. Persists across
    /// `configure` / `stop`.
    pub fn set_pdid(&self, pdid: Pdid) {
        if let Ok(mut g) = self.pdid.lock() {
            *g = pdid;
        }
    }

    /// Snapshot the capability set currently reported in `osdp_PDCAP`,
    /// INCLUDING the three records the C library computes for itself (fn
    /// 8/9/10) — this is what actually goes out on the wire. Works
    /// whether or not a PD is running (reads `remembered_pdcap` in that
    /// case). Requires an actor round-trip: unlike PDID, the real bound
    /// values live inside the C `osdp_pd_t`, which only the actor thread
    /// may touch.
    pub async fn get_pdcap(&self) -> Vec<PdcapRecord> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Cmd::GetPdcap { reply }).is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Validate then bind a new capability set (rejecting the four
    /// reserved function codes — see `osdp_embedded::pd::Pd::set_pdcap`).
    /// Applied to the running PD immediately if one exists; always
    /// remembered so `configure` / `start` / a serial reconnect picks it up
    /// too. On failure nothing changes.
    pub async fn set_pdcap(
        &self,
        records: Vec<PdcapRecord>,
    ) -> anyhow::Result<core::result::Result<(), PdcapProblem>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::SetPdcap { records, reply })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))
    }

    /// Queue a pre-baked reply to be emitted on the next POLL
    /// (after the override table misses). FIFO ordering — multiple
    /// inject_* calls drain across consecutive POLLs.
    pub fn enqueue_event(&self, ev: OverrideReply) {
        events::enqueue(&self.events, ev);
    }

    /// Current event-queue depth (how many POLLs it would take to
    /// drain). Exposed in `pd_status`.
    pub fn event_queue_depth(&self) -> usize {
        events::len(&self.events)
    }

    /// Record a tamper / power condition **and** queue the matching
    /// `osdp_LSTATR` event.
    ///
    /// Both halves are needed and they are not the same thing (spec 7.6):
    /// the queued event announces the *transition* on the next `osdp_POLL`,
    /// while the stored condition is what an `osdp_LSTAT` *query* is
    /// answered from. Queueing alone — what this used to do — meant the PD
    /// reported a tamper once and then denied it ever after.
    pub fn set_local_status(&self, tamper: u8, power: u8) {
        crate::status::set_local(&self.status, tamper, power);
        self.enqueue_event(OverrideReply {
            code: OSDP_REPLY_LSTATR,
            payload: vec![tamper, power],
        });
    }

    /// Snapshot the monitored conditions the four status queries report.
    /// A poisoned lock yields the nominal default rather than failing.
    pub fn device_status(&self) -> DeviceStatus {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| DeviceStatus::default())
    }

    /// Snapshot the reader's observed output state (LED colours). Reads
    /// the shared state directly — no actor round-trip. A poisoned lock
    /// yields an empty snapshot rather than failing.
    pub fn reader_state(&self) -> ReaderStateView {
        self.reader_state
            .lock()
            .map(|s| s.snapshot())
            .unwrap_or_else(|_| ReaderStateView::default())
    }

    /// Subscribe to reader-state changes — one snapshot per LED change —
    /// for the `/api/events` SSE stream. The broadcast channel lives inside
    /// the shared `ReaderState` and survives PD reconfigure, so a client
    /// stays subscribed across `pd_stop` / `pd_configure`.
    pub fn subscribe_reader(&self) -> broadcast::Receiver<ReaderStateView> {
        match self.reader_state.lock() {
            Ok(s) => s.subscribe(),
            Err(poisoned) => poisoned.into_inner().subscribe(),
        }
    }

    /// Drop every queued event. Subsequent POLLs go straight to
    /// override-or-ACK.
    pub fn clear_events(&self) {
        events::clear(&self.events);
    }

    /// Lose the PD's next `n` replies on their way to the wire, as a
    /// bad line would. The PD still carries the commands out, and the
    /// log still shows each command and the reply it was given; only
    /// the wire trace shows that nothing was sent. An ACU that repeats
    /// a command gets its reply once the count has run out. Tests the
    /// ACU's retry and offline-detection paths. Replaces whatever is
    /// left of an earlier count; 0 cancels it.
    pub fn drop_next_n_replies(&self, n: u32) {
        self.drop_remaining.store(n, Ordering::Relaxed);
    }

    /// Tear down and rebuild the current PD with the same parameters.
    /// Forces the ACU into session-loss detection — the rebuilt PD
    /// starts with a fresh SQN and (if SC was configured) loses its
    /// SC session state.
    pub async fn force_session_loss(&self) -> anyhow::Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::ForceSessionLoss { reply })
            .map_err(|_| anyhow::anyhow!("PD actor is gone"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("PD actor dropped the reply"))?
    }

    /// Wait up to `timeout_ms` for a command with `cmd_code` to
    /// arrive (entries with `seq > since_seq`). Returns the matching
    /// entry on success, an error string on timeout.
    pub async fn wait_for_command(
        &self,
        cmd_code: u8,
        timeout_ms: u32,
        since_seq: u64,
    ) -> Result<crate::log::LogEntry, String> {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);

        loop {
            // Register interest BEFORE checking — closes the window
            // where a notify could fire between the check and the
            // await and get missed.
            let notified = self.log.notify.notified();
            if let Some(entry) = self.log.find_command_at_or_after(since_seq, cmd_code) {
                return Ok(entry);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "timeout: no cmd 0x{:02X} arrived within {} ms",
                    cmd_code, timeout_ms
                ));
            }
            // notify_waiters may have already fired — that's OK,
            // `notified` was registered before the check above, so
            // the next iteration will see the new entry.
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return Err(format!(
                    "timeout: no cmd 0x{:02X} arrived within {} ms",
                    cmd_code, timeout_ms
                ));
            }
        }
    }
}

/// The parameters of the most recent [`Cmd::Configure`], retained by
/// the actor across a [`Cmd::Stop`] so [`Cmd::Start`] can bring the PD
/// back up without the caller re-supplying them — notably the SCBK,
/// which `pd_status` deliberately never exposes. Captured when a
/// configure is requested (before the serial port is opened), so a
/// `start` retries the exact same request even if the first attempt
/// failed to open the port.
#[derive(Clone)]
struct RememberedConfig {
    port: String,
    baud: u32,
    address: u8,
    sc: Option<ScConfig>,
}

/// The operator's `OSDP_MCP_*` startup values, handed to [`PdHandle::spawn`]
/// and used to seed the actor's remembered config before any interactive
/// `pd_configure` runs. This makes `pd_start` able to bring the PD up from
/// the startup posture out of the box — independent of whether the boot-time
/// auto-start succeeded — and gives it a baseline to fall back to even after
/// an interactive reconfigure.
#[derive(Clone)]
pub struct StartupConfig {
    pub port: String,
    pub baud: u32,
    pub address: u8,
    pub sc: Option<ScConfig>,
}

/// Runtime state held by the actor thread itself.
struct Slot {
    pd: Pd,
    port: String,
    baud: u32,
    address: u8,
    /// Last SC config we were asked for. Replayed by
    /// `ForceSessionLoss` so the rebuilt PD comes up with the same
    /// SC posture as the original.
    sc: Option<ScConfig>,
    /// Last connection view published to the reader UI, so the tick loop
    /// pushes an update only on a real change — SC establish/drop/re-key or
    /// the ACU starting/stopping polling (the C library exposes no callback
    /// for these, so we poll each tick).
    last_conn: ConnectionView,
    stats: Arc<Mutex<PdStats>>,
    /// PD-local clock zero. Shares the same wall-clock basis as the
    /// handler's `last_command_at_ms` stamps (both anchored at
    /// `open_pd`), so `status` can age the last command to decide
    /// `actively_polling`.
    epoch: Instant,
    /// Health latch for this slot's serial port. The tick loop polls it
    /// each cycle; once it trips (fatal I/O error → device gone) the
    /// slot is torn down and the port reopened. Cloned from the
    /// transport before it was moved into the (`!Send`) PD.
    health: Arc<SerialHealth>,
}

#[allow(clippy::too_many_arguments)]
fn actor_loop(
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    log: Arc<LogInner>,
    wire: Arc<WireTrace>,
    overrides: OverrideMap,
    events: EventQueue,
    drop_remaining: DropCounter,
    pdid: SharedPdid,
    reader_state: SharedReaderState,
    key_rotation: SharedKeyRotation,
    status: SharedStatus,
    crypto_factory: CryptoFactory,
    startup: Option<StartupConfig>,
) {
    let mut slot: Option<Slot> = None;
    // A pending serial reconnect, armed only when a running PD's port
    // dies under it (fatal I/O error). Kept separate from `slot` so an
    // explicit stop/configure/start can cancel it — auto-recovery must
    // never resurrect a PD the operator deliberately stopped.
    let mut reconnect: Option<Reconnect> = None;
    // Survives `Stop` so `Start` can rebuild the PD from it. Seeded
    // from the operator's `OSDP_MCP_*` startup values so `pd_start`
    // has the startup posture as a baseline from the very first tick.
    let mut last_config: Option<RememberedConfig> = startup.map(|s| RememberedConfig {
        port: s.port,
        baud: s.baud,
        address: s.address,
        sc: s.sc,
    });
    // The capability set reported in `osdp_PDCAP`. Lives here (not a
    // shared handle like `pdid`) because the values that matter — what
    // actually goes out on the wire — are the ones bound into the real
    // `osdp_pd_t` via `Pd::set_pdcap`, which only this thread may touch;
    // `Cmd::GetPdcap` / `Cmd::SetPdcap` are the round-trip. Survives
    // `Stop` / a serial reconnect the same way `last_config` does, and
    // every `open_pd` rebinds it onto the freshly constructed `Pd`.
    let mut remembered_pdcap: Vec<PdcapRecord> = Pd::pdcap_template(PdcapTemplate::SecureReader);
    // Tick the PD ~1000 times/sec. OSDP timing tolerances are loose
    // (ms-scale) so this is plenty; sleeping yields the CPU.
    let tick_period = Duration::from_millis(1);

    loop {
        // Drain everything queued before ticking. try_recv on a tokio
        // channel works from a non-async context.
        loop {
            match rx.try_recv() {
                Ok(cmd) => handle_cmd(
                    cmd,
                    &mut slot,
                    &mut last_config,
                    &mut remembered_pdcap,
                    &mut reconnect,
                    &log,
                    &wire,
                    &overrides,
                    &events,
                    &drop_remaining,
                    &pdid,
                    &reader_state,
                    &key_rotation,
                    &status,
                    &crypto_factory,
                ),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // Service shut down — exit cleanly.
                    return;
                }
            }
        }

        if let Some(s) = slot.as_mut() {
            s.pd.tick();
            // Fold a KEYSET-rotated SCBK (captured by the handler during
            // the tick above) into the remembered SC config, so a later
            // rebuild — Power Cycle (force_session_loss) or stop/start —
            // comes back up with the rotated key instead of reverting to
            // the one it was configured with and breaking Secure Channel.
            // Both `s.sc` (replayed by force_session_loss) and
            // `last_config` (replayed by Start) must move together.
            // Guarded on `s.sc.is_some()`: a KEYSET must not turn a PD that
            // was configured without Secure Channel into a secure one.
            if let Some(rotated) = key_rotation.lock().ok().and_then(|mut c| c.take()) {
                if s.sc.is_some() {
                    s.sc = Some(rotated.clone());
                    if let Some(cfg) = last_config.as_mut() {
                        cfg.sc = Some(rotated);
                    }
                    tracing::info!(
                        "osdp_KEYSET accepted: SCBK rotated; remembered SC config is now \
                         operational (survives Power Cycle / stop-start)"
                    );
                }
            }
            // Refresh the reader UI's connection view (configured +
            // operational posture, polling) and publish only on a change.
            // The C library has no callback for SC establish/drop or the
            // ACU's poll cadence, so we recompute each tick and diff.
            let view = connection_view(s);
            if view != s.last_conn {
                s.last_conn = view;
                if let Ok(mut rs) = reader_state.lock() {
                    rs.set_connection(view);
                }
            }
        }

        // Serial-port health: the transport latches a fatal I/O error
        // (device unplugged, tty node destroyed/re-enumerated). When a
        // running PD's port dies, tear the PD down and arm the
        // auto-reconnect so the link recovers on its own once the device
        // reappears — the failure mode that previously wedged the PD
        // offline until a manual `systemctl restart`.
        if slot.as_ref().is_some_and(|s| s.health.is_failed()) {
            let port = slot.as_ref().map(|s| s.port.clone()).unwrap_or_default();
            tracing::warn!(
                port = %port,
                "serial port I/O error (device gone?); tearing down PD, will reconnect"
            );
            slot = None;
            // No PD on the wire right now — clear the reader's badge.
            if let Ok(mut rs) = reader_state.lock() {
                rs.set_connection(ConnectionView::default());
            }
            // First retry is immediate; subsequent ones back off.
            reconnect = Some(Reconnect {
                next_attempt: Instant::now(),
                backoff: RECONNECT_INITIAL_BACKOFF,
            });
        }

        // Drive a pending reconnect. Only ever armed by the health
        // failure above (an explicit stop/configure/start clears it),
        // so this never resurrects a PD the operator stopped.
        if slot.is_none() {
            if let Some(rc) = reconnect.as_mut() {
                if Instant::now() >= rc.next_attempt {
                    match last_config.as_ref() {
                        // Nothing to rebuild from — give up quietly.
                        None => reconnect = None,
                        Some(cfg) => match open_pd(
                            &cfg.port,
                            cfg.baud,
                            cfg.address,
                            Arc::clone(&log),
                            Arc::clone(&wire),
                            Arc::clone(&overrides),
                            Arc::clone(&events),
                            Arc::clone(&drop_remaining),
                            Arc::clone(&pdid),
                            &remembered_pdcap,
                            Arc::clone(&reader_state),
                            Arc::clone(&key_rotation),
                            Arc::clone(&status),
                            cfg.sc.clone(),
                            &crypto_factory,
                        ) {
                            Ok(s) => {
                                tracing::info!(
                                    port = %cfg.port,
                                    "serial port reopened; PD reconnected"
                                );
                                slot = Some(s);
                                reconnect = None;
                            }
                            Err(e) => {
                                let backoff = next_backoff(rc.backoff);
                                rc.backoff = backoff;
                                rc.next_attempt = Instant::now() + backoff;
                                tracing::warn!(
                                    error = %e,
                                    port = %cfg.port,
                                    backoff_ms = backoff.as_millis() as u64,
                                    "serial reconnect attempt failed; backing off"
                                );
                            }
                        },
                    }
                }
            }
        }

        thread::sleep(tick_period);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_cmd(
    cmd: Cmd,
    slot: &mut Option<Slot>,
    last_config: &mut Option<RememberedConfig>,
    remembered_pdcap: &mut Vec<PdcapRecord>,
    reconnect: &mut Option<Reconnect>,
    log: &Arc<LogInner>,
    wire: &Arc<WireTrace>,
    overrides: &OverrideMap,
    events: &EventQueue,
    drop_remaining: &DropCounter,
    pdid: &SharedPdid,
    reader_state: &SharedReaderState,
    key_rotation: &SharedKeyRotation,
    status: &SharedStatus,
    crypto_factory: &CryptoFactory,
) {
    match cmd {
        Cmd::Configure {
            port,
            baud,
            address,
            sc,
            reply,
        } => {
            // An explicit (re)configure supersedes any in-flight
            // auto-reconnect from a previous port failure.
            *reconnect = None;
            // Remember the request before doing anything, so a later
            // `Start` (or a retry) replays these exact parameters even
            // if the open below fails.
            *last_config = Some(RememberedConfig {
                port: port.clone(),
                baud,
                address,
                sc: sc.clone(),
            });
            // Tear down any existing PD first; one slot per actor.
            *slot = None;
            let result = open_pd(
                &port,
                baud,
                address,
                Arc::clone(log),
                Arc::clone(wire),
                Arc::clone(overrides),
                Arc::clone(events),
                Arc::clone(drop_remaining),
                Arc::clone(pdid),
                remembered_pdcap,
                Arc::clone(reader_state),
                Arc::clone(key_rotation),
                Arc::clone(status),
                sc,
                crypto_factory,
            )
            .map(|s| {
                *slot = Some(s);
            });
            let _ = reply.send(result);
        }
        Cmd::Stop { reply } => {
            // An explicit stop cancels any pending auto-reconnect — the
            // operator wants the PD down and it must stay down.
            *reconnect = None;
            // Drop the running PD but keep `last_config` so `Start` can
            // bring it back.
            *slot = None;
            // No PD is running now — clear the reader's connection badge.
            if let Ok(mut rs) = reader_state.lock() {
                rs.set_connection(ConnectionView::default());
            }
            let _ = reply.send(());
        }
        Cmd::Start { reply } => {
            // An explicit start takes over from any auto-reconnect.
            *reconnect = None;
            let result = if slot.is_some() {
                Err(anyhow::anyhow!(
                    "PD is already running; stop it first or use pd_configure to reconfigure"
                ))
            } else {
                match last_config.as_ref() {
                    None => Err(anyhow::anyhow!(
                        "no remembered configuration; call pd_configure first"
                    )),
                    Some(cfg) => open_pd(
                        &cfg.port,
                        cfg.baud,
                        cfg.address,
                        Arc::clone(log),
                        Arc::clone(wire),
                        Arc::clone(overrides),
                        Arc::clone(events),
                        Arc::clone(drop_remaining),
                        Arc::clone(pdid),
                        remembered_pdcap,
                        Arc::clone(reader_state),
                        Arc::clone(key_rotation),
                        Arc::clone(status),
                        cfg.sc.clone(),
                        crypto_factory,
                    )
                    .map(|s| {
                        *slot = Some(s);
                    }),
                }
            };
            let _ = reply.send(result);
        }
        Cmd::ForceSessionLoss { reply } => {
            // A deliberate rebuild supersedes any pending auto-reconnect.
            *reconnect = None;
            let result = match slot.take() {
                None => Err(anyhow::anyhow!("no PD configured; nothing to force-reset")),
                Some(old) => {
                    // Replay the original configure with the same
                    // port/baud/address/sc. The serial port briefly
                    // closes and reopens; the ACU's next exchange
                    // sees a fresh-boot PD.
                    tracing::info!(
                        port = %old.port,
                        address = format!("0x{:02X}", old.address),
                        "force_session_loss: rebuilding PD"
                    );
                    // Capture what we need to rebuild, then DROP the old PD
                    // before reopening. serialport sets TIOCEXCL on Unix, so
                    // the old handle holds the port exclusively — reopening
                    // the same device while `old` is still alive fails with
                    // EBUSY, leaving the PD torn down. Dropping `old` first
                    // releases the fd (matching Cmd::Configure, which does
                    // `*slot = None` before open_pd).
                    let (port, baud, address, sc) =
                        (old.port.clone(), old.baud, old.address, old.sc.clone());
                    drop(old);
                    let r = open_pd(
                        &port,
                        baud,
                        address,
                        Arc::clone(log),
                        Arc::clone(wire),
                        Arc::clone(overrides),
                        Arc::clone(events),
                        Arc::clone(drop_remaining),
                        Arc::clone(pdid),
                        remembered_pdcap,
                        Arc::clone(reader_state),
                        Arc::clone(key_rotation),
                        Arc::clone(status),
                        sc,
                        crypto_factory,
                    );
                    match r {
                        Ok(s) => {
                            *slot = Some(s);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            let _ = reply.send(result);
        }
        Cmd::GetPdcap { reply } => {
            // The running PD's bound records (which include the four
            // library-computed ones) when there is one; otherwise the
            // remembered set a future `open_pd` will bind.
            let current = match slot.as_ref() {
                Some(s) => s.pd.pdcap(),
                None => remembered_pdcap.clone(),
            };
            let _ = reply.send(current);
        }
        Cmd::SetPdcap { records, reply } => {
            // Validate against the running PD if there is one — this both
            // checks AND applies atomically. With no PD running there is
            // nothing live to apply to, so validate against a throwaway
            // instance instead; the real application happens the next time
            // `open_pd` runs. That throwaway needs the same multi-part
            // receiver `open_pd` always binds — otherwise a fn 11 value
            // inherited from `remembered_pdcap` (the default's 0xFFFF, or
            // anything else non-zero) would fail here for a reason that
            // has nothing to do with the edit actually being made.
            let result = match slot.as_mut() {
                Some(s) => s.pd.set_pdcap(&records),
                None => {
                    let mut scratch = Pd::new(0);
                    scratch.set_mfg_receiver(0xFFFF, crate::handler::DefaultMfgReceiver);
                    scratch.set_pdcap(&records)
                }
            };
            if result.is_ok() {
                *remembered_pdcap = records;
            }
            let _ = reply.send(result);
        }
        Cmd::Status { reply } => {
            // Event queue depth + drop counter are independent of
            // whether a PD is running — agent-side state that the
            // handler reads when a PD is later configured.
            let queue_depth = events::len(events) as u32;
            let drops = drop_remaining.load(Ordering::Relaxed);
            let status = match slot.as_ref() {
                None => PdStatus {
                    event_queue_depth: queue_depth,
                    drop_remaining: drops,
                    ..PdStatus::idle()
                },
                Some(s) => {
                    let stats = s.stats.lock().map(|g| g.clone()).unwrap_or_default();
                    // Age the most recent command against the shared
                    // PD clock. wrapping_sub keeps us safe across the
                    // u32-ms wrap and any sub-ms epoch skew.
                    let now_ms = s.epoch.elapsed().as_millis() as u32;
                    let actively_polling = stats
                        .last_command_at_ms
                        .is_some_and(|t| now_ms.wrapping_sub(t) <= POLLING_WINDOW_MS);
                    PdStatus {
                        running: true,
                        port: Some(s.port.clone()),
                        baud: Some(s.baud),
                        address: Some(s.address),
                        is_online: s.pd.is_online(),
                        actively_polling,
                        sc_mode: ScMode::from_cfg(&s.sc),
                        sc_established: s.pd.sc_established() || s.pd.osdp3_established(),
                        last_command_at_ms: stats.last_command_at_ms,
                        last_reply_at_ms: stats.last_reply_at_ms,
                        last_cmd_code: stats.last_cmd_code,
                        last_reply_code: stats.last_reply_code,
                        event_queue_depth: queue_depth,
                        drop_remaining: drops,
                    }
                }
            };
            let _ = reply.send(status);
        }
    }
}

// Internal fan-in helper; takes one arg per shared resource it
// needs to wire into the freshly-minted Pd. Could be folded into a
// builder struct but every arg is distinct, so a plain function is
// clearer despite the count.
#[allow(clippy::too_many_arguments)]
/// Copy one array-valued status report into the library's reply scratch,
/// returning how many bytes were written.
///
/// Truncating to `out.len()` keeps this honest if the reported object count
/// ever outgrows `OSDP_PD_REPLY_SCRATCH_LEN` — the library clamps an
/// over-reporting provider anyway, but silently handing back a length larger
/// than what was written would be a bug on this side of the boundary.
fn copy_statuses(
    status: &SharedStatus,
    out: &mut [u8],
    pick: impl Fn(&DeviceStatus) -> &Vec<u8>,
) -> usize {
    let Ok(s) = status.lock() else {
        // Poisoned lock: report nothing rather than failing the reply. An
        // empty report is legal (a PD with no objects has nothing to say).
        return 0;
    };
    let src = pick(&s);
    let n = src.len().min(out.len());
    out[..n].copy_from_slice(&src[..n]);
    n
}

#[allow(clippy::too_many_arguments)]
fn open_pd(
    port: &str,
    baud: u32,
    address: u8,
    log: Arc<LogInner>,
    wire: Arc<WireTrace>,
    overrides: OverrideMap,
    events: EventQueue,
    drop_remaining: DropCounter,
    pdid: SharedPdid,
    pdcap: &[PdcapRecord],
    reader_state: SharedReaderState,
    key_rotation: SharedKeyRotation,
    status: SharedStatus,
    sc: Option<ScConfig>,
    crypto_factory: &CryptoFactory,
) -> anyhow::Result<Slot> {
    let transport = SerialTransport::open(port, baud, wire)?;
    // Grab the port's health latch before the transport is moved into
    // the PD, so the actor tick loop can detect a fatal I/O error and
    // reopen the port.
    let health = transport.health();
    // Grab a handle to the port's baud control too (before the move), so the
    // COMSET handler can retune the live rate.
    let baud_ctl = transport.baud_control();
    // A freshly-opened PD hasn't rotated its key yet; drop any pending
    // rotation left over from a previous PD so it can't leak across a
    // reconfigure onto a different SC posture.
    if let Ok(mut c) = key_rotation.lock() {
        *c = None;
    }
    let stats = Arc::new(Mutex::new(PdStats::default()));
    // Anchor the PD-local clock before the handler is built so the
    // Slot and the handler's `last_command_at_ms` stamps share a zero
    // (the handler mints its own Instant a few µs later, which only
    // makes its stamps marginally smaller than `epoch.elapsed()` —
    // never larger, so no underflow in the `actively_polling` math).
    let epoch = Instant::now();

    // Snapshot the shared PDID for the cUID derivation below. The
    // handler keeps the shared handle so later `set_pdid` edits show up
    // in the `osdp_ID` reply; the cUID, by contrast, is fixed for the
    // life of this PD instance (a real device's cUID doesn't change
    // without a reboot — re-handshake by reconfiguring to pick up an
    // edited identity).
    let pdid_snapshot = pdid
        .lock()
        .map(|g| *g)
        .unwrap_or_else(|_| crate::handler::default_pdid());

    let mut pd = Pd::new(address);
    pd.set_transport(ReplyDropper::new(transport, drop_remaining));
    pd.set_command_handler(
        DefaultHandler::with_pdid(
            pdid,
            Arc::clone(&stats),
            log,
            overrides,
            Arc::clone(&events),
            address,
        )
        .with_key_rotation(key_rotation)
        .with_status(Arc::clone(&status)),
    );

    // Multi-part osdp_MFG (spec 5.10) reassembly: bound at the wire-max
    // capacity so the default PDCAP's fn 11 ("Largest Combined Message")
    // claim of 0xFFFF is honest. Must happen BEFORE set_pdcap below —
    // fn 11's validation checks whether a receiver is already bound.
    pd.set_mfg_receiver(0xFFFF, crate::handler::DefaultMfgReceiver);

    // osdp_CAP: answered directly from here, never reaching the command
    // handler above. Should always succeed — `pdcap` was already validated
    // (either as the built-in default, or by a prior `pd_set_capability` /
    // `pd_reset_pdcap`) — but if it somehow doesn't, osdp_CAP degrades to
    // NAK 0x03 rather than silently reporting nothing.
    if let Err(e) = pd.set_pdcap(pdcap) {
        tracing::error!(
            index = e.index,
            error = ?e.error,
            "osdp_CAP: failed to bind capability set; osdp_CAP will NAK 0x03 \
             until this is fixed"
        );
    }

    // A freshly-opened PD starts with no LED state; clear any colours the
    // previous PD left in the snapshot, then bind the change callback so
    // the PD's transparent osdp_LED decoding flows into the reader state.
    // Publish the initial connection view: configured mode is known now,
    // but a just-opened PD has no SC session (operational = clear text) and
    // hasn't seen a poll yet. The tick loop upgrades both as they change.
    let initial_conn = ConnectionView {
        running: true,
        configured: ScMode::from_cfg(&sc),
        operational: ScMode::None,
        polling: false,
    };
    if let Ok(mut rs) = reader_state.lock() {
        rs.clear();
        rs.set_connection(initial_conn);
    }
    pd.set_led_handler(ReaderLedHandler::new(Arc::clone(&reader_state)));
    pd.set_buzzer_handler(ReaderBuzzerHandler::new(reader_state));

    // osdp_COMSET is handled by the C library (reply + address switch); this
    // handler accepts the requested address+baud and retunes the serial port
    // to the new rate once the osdp_COM reply has drained (see
    // DefaultComsetHandler docs).
    pd.set_comset_handler(crate::handler::DefaultComsetHandler::new(baud_ctl));

    // osdp_FILETRANSFER: streaming mode — the C library hands each fragment to
    // the receiver (which logs + accepts) and replies osdp_FTSTAT, with no
    // buffer and no file-size ceiling.
    pd.set_file_stream(crate::handler::DefaultFileReceiver);

    // osdp_LSTAT / ISTAT / OSTAT / RSTAT: the library builds the four *STATR
    // replies, we supply the values from the shared status block. All four are
    // bound because the PDCAP we advertise claims one input, one output and
    // one reader — leaving any of them unbound would NAK 0x03 a query about a
    // capability this PD just claimed to have. Each closure takes the lock for
    // the duration of one reply; a poisoned lock reports nominal rather than
    // failing the reply, matching how the PDID/PDCAP snapshots degrade.
    {
        let local = Arc::clone(&status);
        let inputs = Arc::clone(&status);
        let outputs = Arc::clone(&status);
        let readers = Arc::clone(&status);
        pd.set_status_providers(
            StatusProviders::new()
                .local(move || {
                    local
                        .lock()
                        .map(|s| (s.tamper, s.power))
                        .unwrap_or((OSDP_LSTATR_NORMAL, OSDP_LSTATR_NORMAL))
                })
                .inputs(move |out| copy_statuses(&inputs, out, |s| &s.inputs))
                .outputs(move |out| copy_statuses(&outputs, out, |s| &s.outputs))
                .readers(move |out| copy_statuses(&readers, out, |s| &s.readers)),
        );
    }

    // Bind Secure Channel material if requested. The crypto factory
    // mints a fresh provider per PD so the AES + RNG state is
    // independent across configures. The cUID is derived from the
    // PDID we report (spec D.4.3 — first 8 bytes of the PDID byte
    // stream: vendor[3] + model + version + serial[0..2]).
    let mut sc_mode_label = "none";
    if let Some(cfg) = sc.as_ref() {
        let cuid = derive_cuid_from_pdid(&pdid_snapshot);
        match cfg {
            ScConfig::Scbkd => {
                pd.set_sc_crypto(BoxedSc(crypto_factory()));
                pd.set_sc_cuid(&cuid);
                pd.set_sc_scbk_d(osdp_embedded::sc::scbk_default());
                sc_mode_label = "scbkd";
            }
            ScConfig::Scbk(key) => {
                pd.set_sc_crypto(BoxedSc(crypto_factory()));
                pd.set_sc_cuid(&cuid);
                pd.set_sc_scbk(key);
                sc_mode_label = "scbk";
            }
            // OSDP 3: AES-256-GCM / KMAC256. Only the rustcrypto
            // backend carries the GCM + KMAC primitives, so gate on it.
            ScConfig::Scbk2(_key) => {
                #[cfg(feature = "crypto-rustcrypto")]
                {
                    pd.set_osdp3_crypto(crate::crypto::rustcrypto::RustCryptoOsdp3Backend::new());
                    pd.set_osdp3_cuid(&cuid);
                    pd.set_osdp3_scbk(_key);
                    sc_mode_label = "scbk2";
                }
                #[cfg(not(feature = "crypto-rustcrypto"))]
                {
                    anyhow::bail!(
                        "sc_mode=scbk2 (OSDP 3) requires the crypto-rustcrypto \
                         backend; rebuild with `--features crypto-rustcrypto`"
                    );
                }
            }
        }
    }

    // A freshly-powered reader announces itself: queue a power-up Local
    // Status Report (osdp_LSTATR) so the ACU sees an LSTATR — power bit
    // set — on its first POLL after the PD (re)initialises. This fires on
    // every open_pd: the first pd_configure/pd_start, and the rebuild
    // behind force_session_loss / the UI "Power Cycle" trigger (a real
    // power cycle goes through this same path). It is a status report, so
    // events::enqueue marks it non-staleable — it waits for the next POLL
    // however long that takes, rather than expiring like a card-read.
    events::enqueue(
        &events,
        OverrideReply {
            code: OSDP_REPLY_LSTATR,
            payload: vec![0, 1], // tamper=0 (normal), power=1 (power event)
        },
    );

    tracing::info!(
        port,
        baud,
        address = format!("0x{:02X}", address),
        sc = sc_mode_label,
        "PD configured"
    );
    Ok(Slot {
        pd,
        port: port.to_string(),
        baud,
        address,
        sc,
        last_conn: initial_conn,
        stats,
        epoch,
        health,
    })
}

/// The Secure Channel posture actually in force on the wire, derived from
/// the live session rather than the configuration: with no established
/// session the link is clear text (`None`) even when the PD is configured
/// for install or operational SC; an established session reports the key it
/// handshaked with (SCBK-D → install, operational SCBK → secure). This is
/// what the reader badge shows, and it's why a KEYSET flips install→secure
/// the moment the ACU re-handshakes with the rotated key.
fn effective_sc_mode(pd: &Pd) -> ScMode {
    // OSDP 3 runs on its own session; if it's up, the wire is OSDP 3 keyed.
    if pd.osdp3_established() {
        return ScMode::Scbk2;
    }
    match pd.sc_operational() {
        None => ScMode::None,
        Some(false) => ScMode::Install,
        Some(true) => ScMode::Scbk,
    }
}

/// Build the reader UI's connection view from a live slot: the configured
/// posture, the operational (live-on-the-wire) posture, and whether the ACU
/// is actively polling (a command within [`POLLING_WINDOW_MS`], same test
/// as `pd_status`). Cheap enough to call every tick.
fn connection_view(s: &Slot) -> ConnectionView {
    let now_ms = s.epoch.elapsed().as_millis() as u32;
    let polling = s
        .stats
        .lock()
        .ok()
        .and_then(|g| g.last_command_at_ms)
        .is_some_and(|t| now_ms.wrapping_sub(t) <= POLLING_WINDOW_MS);
    ConnectionView {
        running: true,
        configured: ScMode::from_cfg(&s.sc),
        operational: effective_sc_mode(&s.pd),
        polling,
    }
}

/// Build the 8-byte cUID from a PDID. Spec D.4.3:
/// `vendor[0..3] + model + version + serial[0..2]` (the first two
/// bytes of serial in transmission order — little-endian on the wire).
fn derive_cuid_from_pdid(p: &Pdid) -> [u8; 8] {
    let serial_le = p.serial.to_le_bytes();
    [
        p.vendor_code[0],
        p.vendor_code[1],
        p.vendor_code[2],
        p.model,
        p.version,
        serial_le[0],
        serial_le[1],
        // Spec D.4.3 takes the first 8 bytes of the PDID byte stream.
        // After vendor[3] + model + version we have 2 bytes of serial
        // left to fill 8. Pad the 8th byte with serial[2] for
        // continuity with the wire layout.
        serial_le[2],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_backoff_doubles_then_saturates() {
        // Starts at the initial delay and doubles each failure.
        let mut b = RECONNECT_INITIAL_BACKOFF;
        assert_eq!(b, Duration::from_millis(250));
        b = next_backoff(b);
        assert_eq!(b, Duration::from_millis(500));
        b = next_backoff(b);
        assert_eq!(b, Duration::from_secs(1));
        b = next_backoff(b);
        assert_eq!(b, Duration::from_secs(2));
        b = next_backoff(b);
        assert_eq!(b, Duration::from_secs(4));
        // Next double would be 8s but the cap holds it at 5s...
        b = next_backoff(b);
        assert_eq!(b, RECONNECT_MAX_BACKOFF);
        // ...and it stays capped no matter how long the device is gone.
        b = next_backoff(b);
        assert_eq!(b, RECONNECT_MAX_BACKOFF);
    }
}
