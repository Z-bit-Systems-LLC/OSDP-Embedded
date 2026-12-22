// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

//! Fault injection behind the `drop_next_n_replies` tool: lose the PD's next
//! N replies on their way to the wire.
//!
//! This sits at the transport rather than in the command handler so that it
//! behaves like a reply the line lost. The PD has carried the command out and
//! kept its reply, so an ACU that repeats the command gets that reply once the
//! count has run out. A handler that declines to answer is different: the PD
//! then has nothing to repeat and ignores every retry. It also covers the
//! replies no handler sees, such as `osdp_PDCAP`, `osdp_COM` and the Secure
//! Channel handshake.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use osdp_embedded::Transport;

/// How many upcoming replies to lose. Shared with `PdHandle`, so
/// `drop_next_n_replies` can write it while the PD's transport counts down.
pub type DropCounter = Arc<AtomicU32>;

/// A transport that loses the first `remaining` frames written to it.
pub struct ReplyDropper<T> {
    inner: T,
    remaining: DropCounter,
}

impl<T: Transport> ReplyDropper<T> {
    pub fn new(inner: T, remaining: DropCounter) -> Self {
        Self { inner, remaining }
    }

    /// Consume one pending drop, if any, and report whether there was one. A
    /// hand-rolled CAS loop rather than `fetch_update`, which newer toolchains
    /// deprecate in favour of `try_update` — a name too new for the
    /// workspace's 1.70 MSRV.
    fn take_drop_credit(&self) -> bool {
        let mut n = self.remaining.load(Ordering::Relaxed);
        while n > 0 {
            match self.remaining.compare_exchange_weak(
                n,
                n - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => n = actual,
            }
        }
        false
    }
}

impl<T: Transport> Transport for ReplyDropper<T> {
    fn read(&mut self, buf: &mut [u8]) -> usize {
        self.inner.read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> usize {
        // 0 tells the PD that nothing reached the wire. It gives up on the
        // frame, so this costs one drop per reply, and does not count itself
        // as having communicated, so `is_online` decays as it would for real.
        if self.take_drop_credit() {
            return 0;
        }
        self.inner.write(buf)
    }

    fn now_ms(&mut self) -> Option<u32> {
        self.inner.now_ms()
    }
}
