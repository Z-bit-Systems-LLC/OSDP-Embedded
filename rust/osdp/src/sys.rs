// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

//! Raw FFI bindings to the OSDP-Embedded C library (private module).
//!
//! Every name here mirrors a name in one of the C public headers under
//! `core/include/osdp/`, `pd/include/osdp/`, or `acu/include/osdp/`. No
//! ergonomics, no policy: pointer-and-length APIs, `*mut c_void` user
//! pointers, raw `extern "C" fn` callbacks, structs as the C side
//! defines them.
//!
//! Consumers don't access this module directly - they go through the
//! safe wrappers in `osdp_embedded::pd`, `::acu`, `::frame`, etc. This
//! module exists as the in-crate FFI seam.
//!
//! ## Feature gating
//!
//! - The shared FFI (framing, codecs, dispatch, SC primitives, crc16,
//!   checksum) is always compiled.
//! - PD bindings (`osdp_pd_t` and friends) live in [`pd_ffi`] and are
//!   re-exported under the `pd` feature; the matching .c files in
//!   `pd/src/` only compile when the feature is on.
//! - ACU bindings live in [`acu_ffi`] under the `acu` feature.
//!
//! ## ABI assumptions
//!
//! - The C library is compiled with the same toolchain `cargo` selects
//!   for the active target (the build script uses the `cc` crate).
//! - C `_Bool` and Rust `bool` agree on a 1-byte representation. This is
//!   true for all targets we care about (gcc/clang/MSVC on x86_64,
//!   ARMv7-M, ARMv7-A, ARMv8-M).
//! - `size_t` matches `usize` and `int` matches `core::ffi::c_int`.

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// FFI bindings exist for the entire C public surface; not every item
// is referenced by the safe wrappers above. Silencing dead-code is
// preferable to dropping bindings that consumers might reach via
// `crate::sys::*` in custom unsafe code or that we'll wrap in a
// future module.
#![allow(dead_code)]

use core::ffi::{c_char, c_int, c_void};

// ====================================================================
// osdp_types.h
// ====================================================================

/// Mirror of the C `osdp_status_t` enum. Values defined as associated
/// constants on a transparent `i32` newtype — using `#[repr(C)] enum`
/// directly would invoke UB if the C side ever returned a value Rust
/// hadn't enumerated.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct osdp_status_t(pub c_int);

impl osdp_status_t {
    pub const OSDP_OK: Self = Self(0);
    pub const OSDP_ERR_INVALID_ARG: Self = Self(1);
    pub const OSDP_ERR_BUFFER_TOO_SMALL: Self = Self(2);
    pub const OSDP_ERR_TRUNCATED: Self = Self(3);
    pub const OSDP_ERR_BAD_SOM: Self = Self(4);
    pub const OSDP_ERR_BAD_LENGTH: Self = Self(5);
    pub const OSDP_ERR_BAD_CTRL: Self = Self(6);
    pub const OSDP_ERR_BAD_CRC: Self = Self(7);
    pub const OSDP_ERR_BAD_CHECKSUM: Self = Self(8);
    pub const OSDP_ERR_BAD_PAYLOAD: Self = Self(9);
    pub const OSDP_ERR_NOT_SUPPORTED: Self = Self(10);
    /// Not ready; the PD emits osdp_BUSY and the ACU repeats the command.
    pub const OSDP_ERR_BUSY: Self = Self(11);
}

// ====================================================================
// osdp_crc.h / osdp_checksum.h
// ====================================================================

pub const OSDP_CRC16_INIT: u16 = 0x1D0F;

extern "C" {
    pub fn osdp_crc16(data: *const u8, len: usize) -> u16;
    pub fn osdp_crc16_update(crc: u16, data: *const u8, len: usize) -> u16;
    pub fn osdp_checksum(data: *const u8, len: usize) -> u8;
}

// ====================================================================
// osdp_frame.h
// ====================================================================

pub const OSDP_SOM: u8 = 0x53;
/// Configuration / unaddressed PD address (spec 5.9 Note 2). A PD assigned
/// this address accepts and responds to every frame. `OSDP_BROADCAST_ADDR`
/// is the broadcast-context alias for the same value.
pub const OSDP_CONFIG_ADDR: u8 = 0x7F;
pub const OSDP_BROADCAST_ADDR: u8 = OSDP_CONFIG_ADDR;
pub const OSDP_REPLY_FLAG: u8 = 0x80;
pub const OSDP_ADDR_MASK: u8 = 0x7F;

pub const OSDP_CTRL_SQN_MASK: u8 = 0x03;
pub const OSDP_CTRL_USE_CRC: u8 = 0x04;
pub const OSDP_CTRL_SCB: u8 = 0x08;
pub const OSDP_CTRL_RESERVED: u8 = 0xF0;

pub const OSDP_FRAME_HEADER_LEN: usize = 5;
pub const OSDP_FRAME_MIN_LEN_CKSUM: usize = 7;
pub const OSDP_FRAME_MIN_LEN_CRC: usize = 8;
pub const OSDP_FRAME_MAX_LEN: usize = 1440;
/// Spec 5.7 marking byte (0xFF) and how many `osdp_frame_build`
/// prepends ahead of the SOM. Excluded from the LEN field and
/// integrity; stripped on receive by the stream decoder.
pub const OSDP_FRAME_MARK: u8 = 0xFF;
pub const OSDP_FRAME_MARK_LEN: usize = 1;

pub const OSDP_SCB_MIN_LEN: u8 = 2;

// SCB types
pub const OSDP_SCS_11: u8 = 0x11;
pub const OSDP_SCS_12: u8 = 0x12;
pub const OSDP_SCS_13: u8 = 0x13;
pub const OSDP_SCS_14: u8 = 0x14;
pub const OSDP_SCS_15: u8 = 0x15;
pub const OSDP_SCS_16: u8 = 0x16;
pub const OSDP_SCS_17: u8 = 0x17;
pub const OSDP_SCS_18: u8 = 0x18;

pub const OSDP_FRAME_MAC_LEN: usize = 4;

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct osdp_integrity_t(pub c_int);

impl osdp_integrity_t {
    pub const OSDP_INTEGRITY_CHECKSUM: Self = Self(0);
    pub const OSDP_INTEGRITY_CRC: Self = Self(1);
}

#[repr(C)]
pub struct osdp_frame_t {
    pub address: u8,
    pub reply: bool,
    pub sequence: u8,
    pub integrity: osdp_integrity_t,
    pub has_scb: bool,

    pub scb_length: u8,
    pub scb_type: u8,
    pub scb_data: *const u8,
    pub scb_data_len: usize,

    pub code: u8,
    pub payload: *const u8,
    pub payload_len: usize,

    pub mac: *const u8,
    pub mac_len: usize,

    pub raw: *const u8,
    pub raw_len: usize,
}

extern "C" {
    pub fn osdp_frame_decode(buf: *const u8, len: usize, out: *mut osdp_frame_t) -> osdp_status_t;

    pub fn osdp_frame_build(
        in_: *const osdp_frame_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    /// Where `osdp_frame_build` will place the payload — lets a caller stage
    /// bytes directly in the output buffer instead of a scratch array.
    pub fn osdp_frame_payload_offset(
        in_: *const osdp_frame_t,
        out_offset: *mut usize,
    ) -> osdp_status_t;

    /// Largest payload that fits in `buf_cap` for a frame of this shape.
    /// The per-fragment budget when splitting a message across packets.
    pub fn osdp_frame_max_payload(
        shape: *const osdp_frame_t,
        buf_cap: usize,
        out_max_payload: *mut usize,
    ) -> osdp_status_t;
}

// ====================================================================
// osdp_stream.h
// ====================================================================

pub const OSDP_STREAM_BUFFER_LEN: usize = OSDP_FRAME_MAX_LEN;

#[repr(C)]
pub struct osdp_stream_t {
    pub buffer: [u8; OSDP_STREAM_BUFFER_LEN],
    pub fill: usize,
    pub pending_consume: usize,
}

extern "C" {
    pub fn osdp_stream_init(s: *mut osdp_stream_t);
    pub fn osdp_stream_reset(s: *mut osdp_stream_t);
    pub fn osdp_stream_feed(s: *mut osdp_stream_t, data: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_stream_next(s: *mut osdp_stream_t, out: *mut osdp_frame_t) -> osdp_status_t;
}

// ====================================================================
// osdp_commands.h
// ====================================================================

pub const OSDP_CMD_POLL: u8 = 0x60;
pub const OSDP_CMD_ID: u8 = 0x61;
pub const OSDP_CMD_CAP: u8 = 0x62;
pub const OSDP_CMD_LSTAT: u8 = 0x64;
pub const OSDP_CMD_ISTAT: u8 = 0x65;
pub const OSDP_CMD_OSTAT: u8 = 0x66;
pub const OSDP_CMD_RSTAT: u8 = 0x67;
pub const OSDP_CMD_OUT: u8 = 0x68;
pub const OSDP_CMD_LED: u8 = 0x69;
pub const OSDP_CMD_BUZ: u8 = 0x6A;
pub const OSDP_CMD_TEXT: u8 = 0x6B;
pub const OSDP_CMD_COMSET: u8 = 0x6E;
pub const OSDP_CMD_BIOREAD: u8 = 0x73;
pub const OSDP_CMD_BIOMATCH: u8 = 0x74;
pub const OSDP_CMD_KEYSET: u8 = 0x75;
pub const OSDP_CMD_CHLNG: u8 = 0x76;
pub const OSDP_CMD_SCRYPT: u8 = 0x77;
pub const OSDP_CMD_ACURXSIZE: u8 = 0x7B;
pub const OSDP_CMD_FILETRANSFER: u8 = 0x7C;
pub const OSDP_CMD_MFG: u8 = 0x80;
pub const OSDP_CMD_XWR: u8 = 0xA1;
pub const OSDP_CMD_ABORT: u8 = 0xA2;
pub const OSDP_CMD_PIVDATA: u8 = 0xA3;
pub const OSDP_CMD_GENAUTH: u8 = 0xA4;
pub const OSDP_CMD_CRAUTH: u8 = 0xA5;
pub const OSDP_CMD_KEEPACTIVE: u8 = 0xA7;

#[repr(C)]
pub struct osdp_id_cmd_t {
    pub id_type: u8,
}

#[repr(C)]
pub struct osdp_cap_cmd_t {
    pub reply_type: u8,
}

pub const OSDP_OUT_RECORD_BYTES: usize = 4;

#[repr(C)]
pub struct osdp_out_record_t {
    pub output_no: u8,
    pub control_code: u8,
    pub timer_100ms: u16,
}

pub const OSDP_LED_RECORD_BYTES: usize = 14;

#[repr(C)]
pub struct osdp_led_record_t {
    pub reader_no: u8,
    pub led_no: u8,
    pub temp_control_code: u8,
    pub temp_on_time: u8,
    pub temp_off_time: u8,
    pub temp_on_color: u8,
    pub temp_off_color: u8,
    pub temp_timer_100ms: u16,
    pub perm_control_code: u8,
    pub perm_on_time: u8,
    pub perm_off_time: u8,
    pub perm_on_color: u8,
    pub perm_off_color: u8,
}

pub const OSDP_BUZ_PAYLOAD_BYTES: usize = 5;

#[repr(C)]
pub struct osdp_buz_cmd_t {
    pub reader_no: u8,
    pub tone_code: u8,
    pub on_time_100ms: u8,
    pub off_time_100ms: u8,
    pub count: u8,
}

pub const OSDP_TEXT_HEADER_BYTES: usize = 6;

pub const OSDP_TEXT_PERM_NO_WRAP: u8 = 0x01;
pub const OSDP_TEXT_PERM_WRAP: u8 = 0x02;
pub const OSDP_TEXT_TEMP_NO_WRAP: u8 = 0x03;
pub const OSDP_TEXT_TEMP_WRAP: u8 = 0x04;

#[repr(C)]
pub struct osdp_text_cmd_t {
    pub reader_no: u8,
    pub text_command: u8,
    pub temp_text_time_s: u8,
    pub row: u8,
    pub column: u8,
    pub text_length: u8,
    pub text: *const u8,
    pub text_len: usize,
}

pub const OSDP_COMSET_PAYLOAD_BYTES: usize = 5;

#[repr(C)]
pub struct osdp_comset_cmd_t {
    pub address: u8,
    pub baud_rate: u32,
}

pub const OSDP_MFG_VENDOR_CODE_BYTES: usize = 3;
pub const OSDP_MFG_HEADER_BYTES: usize = OSDP_MFG_VENDOR_CODE_BYTES;

#[repr(C)]
pub struct osdp_mfg_cmd_t {
    pub vendor_code: [u8; OSDP_MFG_VENDOR_CODE_BYTES],
    pub data: *const u8,
    pub data_len: usize,
}

#[repr(C)]
pub struct osdp_acurxsize_cmd_t {
    /// ACURX_BUFSIZE — 16-bit little-endian on the wire.
    pub max_size: u16,
}

#[repr(C)]
pub struct osdp_keepactive_cmd_t {
    /// Milliseconds, 16-bit little-endian on the wire. 0 cancels.
    pub time_ms: u16,
}

extern "C" {
    pub fn osdp_poll_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_poll_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;

    pub fn osdp_id_decode(payload: *const u8, len: usize, out: *mut osdp_id_cmd_t)
        -> osdp_status_t;
    pub fn osdp_id_build(
        in_: *const osdp_id_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_cap_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_cap_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_cap_build(
        in_: *const osdp_cap_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_out_decode(
        payload: *const u8,
        len: usize,
        records: *mut osdp_out_record_t,
        records_cap: usize,
        records_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_out_build(
        records: *const osdp_out_record_t,
        record_count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_led_decode(
        payload: *const u8,
        len: usize,
        records: *mut osdp_led_record_t,
        records_cap: usize,
        records_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_led_build(
        records: *const osdp_led_record_t,
        record_count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_buz_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_buz_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_buz_build(
        in_: *const osdp_buz_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_text_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_text_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_text_build(
        in_: *const osdp_text_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_comset_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_comset_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_comset_build(
        in_: *const osdp_comset_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_keyset_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_keyset_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_keyset_build(
        in_: *const osdp_keyset_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_filetransfer_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_filetransfer_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_filetransfer_build(
        in_: *const osdp_filetransfer_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    // Status-report requests and osdp_ABORT — all four carry an empty
    // payload, so decode only validates the length and build only emits it.
    pub fn osdp_lstat_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_lstat_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;
    pub fn osdp_istat_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_istat_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;
    pub fn osdp_ostat_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_ostat_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;
    pub fn osdp_rstat_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_rstat_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;
    pub fn osdp_abort_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_abort_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;

    pub fn osdp_acurxsize_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_acurxsize_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_acurxsize_build(
        in_: *const osdp_acurxsize_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_keepactive_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_keepactive_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_keepactive_build(
        in_: *const osdp_keepactive_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_mfg_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_mfg_cmd_t,
    ) -> osdp_status_t;
    pub fn osdp_mfg_build(
        in_: *const osdp_mfg_cmd_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;
}

pub const OSDP_KEYSET_HEADER_BYTES: usize = 2;

#[repr(C)]
pub struct osdp_keyset_cmd_t {
    pub key_type: u8,
    pub key_length: u8,
    pub key_data: *const u8,
    pub key_data_len: usize,
}

pub const OSDP_FILETRANSFER_HEADER_BYTES: usize = 11;

// FtType values (spec Table 34).
pub const OSDP_FT_TYPE_OPAQUE: u8 = 0x01;
pub const OSDP_FT_TYPE_BIOMATCH: u8 = 0x02;
pub const OSDP_FT_TYPE_DISPLAY: u8 = 0x03;

#[repr(C)]
pub struct osdp_filetransfer_cmd_t {
    pub ft_type: u8,
    pub total_size: u32,
    pub offset: u32,
    pub fragment_size: u16,
    pub data: *const u8,
    pub data_len: usize,
}

// ====================================================================
// osdp_led_state.h
// ====================================================================

// osdp_led_color_t values (spec Table 18).
pub const OSDP_LED_BLACK: u8 = 0x00;
pub const OSDP_LED_RED: u8 = 0x01;
pub const OSDP_LED_GREEN: u8 = 0x02;
pub const OSDP_LED_AMBER: u8 = 0x03;
pub const OSDP_LED_BLUE: u8 = 0x04;
pub const OSDP_LED_MAGENTA: u8 = 0x05;
pub const OSDP_LED_CYAN: u8 = 0x06;
pub const OSDP_LED_WHITE: u8 = 0x07;

// Control codes (spec Tables 16/17).
pub const OSDP_LED_TEMP_NOP: u8 = 0x00;
pub const OSDP_LED_TEMP_CANCEL: u8 = 0x01;
pub const OSDP_LED_TEMP_SET: u8 = 0x02;
pub const OSDP_LED_PERM_NOP: u8 = 0x00;
pub const OSDP_LED_PERM_SET: u8 = 0x01;

/// Mirror of C `osdp_led_flash_t` (4 bytes, align 1).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct osdp_led_flash_t {
    pub on_color: u8,
    pub off_color: u8,
    pub on_time_100ms: u8,
    pub off_time_100ms: u8,
}

/// Mirror of C `osdp_led_t` (single physical LED resolver). Embedded by
/// the PD and ACU LED-bank slots, so its layout must match the C struct
/// exactly.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct osdp_led_t {
    pub permanent: osdp_led_flash_t,
    pub temporary: osdp_led_flash_t,
    pub temp_active: bool,
    pub temp_started_ms: u32,
    pub temp_duration_ms: u32,
}

extern "C" {
    pub fn osdp_led_init(led: *mut osdp_led_t);
    pub fn osdp_led_apply(led: *mut osdp_led_t, rec: *const osdp_led_record_t, now_ms: u32);
    pub fn osdp_led_color(led: *const osdp_led_t, now_ms: u32) -> u8;
}

// ====================================================================
// osdp_buz_state.h
// ====================================================================

// osdp_BUZ tone_code values.
pub const OSDP_BUZ_TONE_OFF: u8 = 0x01;
pub const OSDP_BUZ_TONE_DEFAULT: u8 = 0x02;

/// Mirror of C `osdp_buz_t` (single reader buzzer resolver, 12 bytes,
/// align 4). Embedded by the PD/ACU buzzer-bank slots, so its layout must
/// match the C struct exactly.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct osdp_buz_t {
    pub tone: u8,
    pub on_time_100ms: u8,
    pub off_time_100ms: u8,
    pub count: u8,
    pub started_ms: u32,
    pub active: bool,
}

extern "C" {
    pub fn osdp_buz_init(buz: *mut osdp_buz_t);
    pub fn osdp_buz_apply(buz: *mut osdp_buz_t, cmd: *const osdp_buz_cmd_t, now_ms: u32);
    pub fn osdp_buz_sounding(buz: *const osdp_buz_t, now_ms: u32) -> bool;
}

// ====================================================================
// osdp_replies.h
// ====================================================================

pub const OSDP_REPLY_ACK: u8 = 0x40;
pub const OSDP_REPLY_NAK: u8 = 0x41;
pub const OSDP_REPLY_PDID: u8 = 0x45;
pub const OSDP_REPLY_PDCAP: u8 = 0x46;
pub const OSDP_REPLY_LSTATR: u8 = 0x48;
pub const OSDP_REPLY_ISTATR: u8 = 0x49;
pub const OSDP_REPLY_OSTATR: u8 = 0x4A;
pub const OSDP_REPLY_RSTATR: u8 = 0x4B;
pub const OSDP_REPLY_RAW: u8 = 0x50;
pub const OSDP_REPLY_FMT: u8 = 0x51;
pub const OSDP_REPLY_KEYPAD: u8 = 0x53;
pub const OSDP_REPLY_COM: u8 = 0x54;
pub const OSDP_REPLY_BIOREADR: u8 = 0x57;
pub const OSDP_REPLY_BIOMATCHR: u8 = 0x58;
pub const OSDP_REPLY_CCRYPT: u8 = 0x76;
pub const OSDP_REPLY_RMAC_I: u8 = 0x78;
pub const OSDP_REPLY_BUSY: u8 = 0x79;
pub const OSDP_REPLY_FTSTAT: u8 = 0x7A;
pub const OSDP_REPLY_PIVDATAR: u8 = 0x80;
pub const OSDP_REPLY_GENAUTHR: u8 = 0x81;
pub const OSDP_REPLY_CRAUTHR: u8 = 0x82;
pub const OSDP_REPLY_MFGSTATR: u8 = 0x83;
pub const OSDP_REPLY_MFGERRR: u8 = 0x84;
pub const OSDP_REPLY_MFGREP: u8 = 0x90;
pub const OSDP_REPLY_XRD: u8 = 0xB1;

/* Status bytes carried by the four *STATR reports (osdp_replies.h). Note
 * OSDP_LSTATR_TAMPER and _POWER_FAILURE are both 0x01 — which one 0x01
 * means depends on which of the two osdp_LSTATR bytes it sits in. */
pub const OSDP_LSTATR_NORMAL: u8 = 0x00;
pub const OSDP_LSTATR_TAMPER: u8 = 0x01;
pub const OSDP_LSTATR_POWER_FAILURE: u8 = 0x01;

pub const OSDP_ISTATR_INACTIVE: u8 = 0x00;
pub const OSDP_ISTATR_ACTIVE: u8 = 0x01;
pub const OSDP_ISTATR_SHORT: u8 = 0x02;
pub const OSDP_ISTATR_OPEN: u8 = 0x03;
pub const OSDP_ISTATR_FAULT: u8 = 0x04;
pub const OSDP_ISTATR_UNKNOWN: u8 = 0x05;

pub const OSDP_OSTATR_INACTIVE: u8 = 0x00;
pub const OSDP_OSTATR_ACTIVE: u8 = 0x01;

pub const OSDP_RSTATR_NORMAL: u8 = 0x00;
pub const OSDP_RSTATR_NOT_CONNECTED: u8 = 0x01;
pub const OSDP_RSTATR_TAMPER: u8 = 0x02;

pub const OSDP_NAK_NO_ERROR: u8 = 0x00;
pub const OSDP_NAK_BAD_CHECK: u8 = 0x01;
pub const OSDP_NAK_CMD_LENGTH: u8 = 0x02;
pub const OSDP_NAK_UNKNOWN_CMD: u8 = 0x03;
pub const OSDP_NAK_UNEXPECTED_SEQUENCE: u8 = 0x04;
pub const OSDP_NAK_UNSUPPORTED_SCB: u8 = 0x05;
pub const OSDP_NAK_ENCRYPTION_REQUIRED: u8 = 0x06;
pub const OSDP_NAK_BIO_TYPE_UNSUPPORTED: u8 = 0x07;
pub const OSDP_NAK_BIO_FORMAT_UNSUPPORTED: u8 = 0x08;
pub const OSDP_NAK_RECORD_INVALID: u8 = 0x09;

#[repr(C)]
pub struct osdp_nak_t {
    pub error_code: u8,
    pub details: *const u8,
    pub details_len: usize,
}

pub const OSDP_PDID_PAYLOAD_BYTES: usize = 12;

#[repr(C)]
pub struct osdp_pdid_t {
    pub vendor_code: [u8; 3],
    pub model: u8,
    pub version: u8,
    pub serial: u32,
    pub firmware_major: u8,
    pub firmware_minor: u8,
    pub firmware_build: u8,
}

pub const OSDP_PDCAP_RECORD_BYTES: usize = 3;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct osdp_pdcap_record_t {
    pub function_code: u8,
    pub compliance_level: u8,
    pub num_objects: u8,
}

pub const OSDP_RAW_HEADER_BYTES: usize = 4;

#[repr(C)]
pub struct osdp_raw_t {
    pub reader_no: u8,
    pub format_code: u8,
    pub bit_count: u16,
    pub bit_data: *const u8,
    pub bit_data_len: usize,
}

pub const OSDP_KEYPAD_HEADER_BYTES: usize = 2;

#[repr(C)]
pub struct osdp_keypad_t {
    pub reader_no: u8,
    pub digit_count: u8,
    pub digits: *const u8,
    pub digits_len: usize,
}

pub const OSDP_COM_PAYLOAD_BYTES: usize = 5;

#[repr(C)]
pub struct osdp_com_t {
    pub address: u8,
    pub baud_rate: u32,
}

pub const OSDP_FTSTAT_PAYLOAD_BYTES: usize = 7;

// FtStatusDetail values (spec Table 68); signed.
pub const OSDP_FTSTAT_MALFORMED: i16 = -3;
pub const OSDP_FTSTAT_UNRECOGNIZED: i16 = -2;
pub const OSDP_FTSTAT_ABORT: i16 = -1;
pub const OSDP_FTSTAT_OK: i16 = 0;
pub const OSDP_FTSTAT_PROCESSED: i16 = 1;
pub const OSDP_FTSTAT_REBOOTING: i16 = 2;
pub const OSDP_FTSTAT_FINISHING: i16 = 3;

// FtAction control-flag bits (spec Table 68).
pub const OSDP_FTSTAT_ACTION_INTERLEAVE_OK: u8 = 0x01;
pub const OSDP_FTSTAT_ACTION_LEAVE_SC: u8 = 0x02;
pub const OSDP_FTSTAT_ACTION_POLL_AVAIL: u8 = 0x04;

#[repr(C)]
pub struct osdp_ftstat_t {
    pub action: u8,
    pub delay_ms: u16,
    pub status_detail: i16,
    pub update_msg_max: u16,
}

pub const OSDP_LSTATR_PAYLOAD_BYTES: usize = 2;

#[repr(C)]
pub struct osdp_lstatr_t {
    pub tamper: u8,
    pub power: u8,
}

pub const OSDP_FMT_HEADER_BYTES: usize = 3;
pub const OSDP_FMT_DIR_FORWARD: u8 = 0x01;
pub const OSDP_FMT_DIR_REVERSE: u8 = 0x02;

#[repr(C)]
pub struct osdp_fmt_t {
    pub reader_no: u8,
    pub direction: u8,
    pub char_count: u8,
    pub chars: *const u8,
    pub chars_len: usize,
}

pub const OSDP_MFGREP_VENDOR_CODE_BYTES: usize = 3;
pub const OSDP_MFGREP_HEADER_BYTES: usize = OSDP_MFGREP_VENDOR_CODE_BYTES;

#[repr(C)]
pub struct osdp_mfgrep_t {
    pub vendor_code: [u8; OSDP_MFGREP_VENDOR_CODE_BYTES],
    pub data: *const u8,
    pub data_len: usize,
}

pub const OSDP_MFGSTATR_PAYLOAD_BYTES: usize = 1;
pub const OSDP_MFGERRR_PAYLOAD_BYTES: usize = 1;

#[repr(C)]
pub struct osdp_mfgstatr_t {
    pub data: u8,
}

#[repr(C)]
pub struct osdp_mfgerrr_t {
    pub data: u8,
}

extern "C" {
    pub fn osdp_ack_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_ack_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;

    pub fn osdp_nak_decode(payload: *const u8, len: usize, out: *mut osdp_nak_t) -> osdp_status_t;
    pub fn osdp_nak_build(
        in_: *const osdp_nak_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_pdid_decode(payload: *const u8, len: usize, out: *mut osdp_pdid_t)
        -> osdp_status_t;
    pub fn osdp_pdid_build(
        in_: *const osdp_pdid_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_pdcap_decode(
        payload: *const u8,
        len: usize,
        records: *mut osdp_pdcap_record_t,
        records_cap: usize,
        records_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_pdcap_build(
        records: *const osdp_pdcap_record_t,
        record_count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;
    /// Pure function of the three bytes (spec Annex B), independent of any
    /// osdp_pd_t. OSDP_OK if conformant, else OSDP_ERR_INVALID_ARG.
    pub fn osdp_pdcap_validate_record(record: *const osdp_pdcap_record_t) -> osdp_status_t;

    pub fn osdp_raw_decode(payload: *const u8, len: usize, out: *mut osdp_raw_t) -> osdp_status_t;
    pub fn osdp_raw_build(
        in_: *const osdp_raw_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_keypad_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_keypad_t,
    ) -> osdp_status_t;
    pub fn osdp_keypad_build(
        in_: *const osdp_keypad_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_com_decode(payload: *const u8, len: usize, out: *mut osdp_com_t) -> osdp_status_t;
    pub fn osdp_com_build(
        in_: *const osdp_com_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_ftstat_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_ftstat_t,
    ) -> osdp_status_t;
    pub fn osdp_ftstat_build(
        in_: *const osdp_ftstat_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_lstatr_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_lstatr_t,
    ) -> osdp_status_t;
    pub fn osdp_lstatr_build(
        in_: *const osdp_lstatr_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    // The three array-valued reports share one shape: decode fills a
    // caller-owned status array, build takes one.
    pub fn osdp_istatr_decode(
        payload: *const u8,
        len: usize,
        statuses: *mut u8,
        statuses_cap: usize,
        statuses_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_istatr_build(
        statuses: *const u8,
        count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_ostatr_decode(
        payload: *const u8,
        len: usize,
        statuses: *mut u8,
        statuses_cap: usize,
        statuses_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_ostatr_build(
        statuses: *const u8,
        count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_rstatr_decode(
        payload: *const u8,
        len: usize,
        statuses: *mut u8,
        statuses_cap: usize,
        statuses_written: *mut usize,
    ) -> osdp_status_t;
    pub fn osdp_rstatr_build(
        statuses: *const u8,
        count: usize,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_busy_decode(payload: *const u8, len: usize) -> osdp_status_t;
    pub fn osdp_busy_build(buf: *mut u8, buf_cap: usize, written: *mut usize) -> osdp_status_t;

    pub fn osdp_fmt_decode(payload: *const u8, len: usize, out: *mut osdp_fmt_t) -> osdp_status_t;
    pub fn osdp_fmt_build(
        in_: *const osdp_fmt_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_mfgrep_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_mfgrep_t,
    ) -> osdp_status_t;
    pub fn osdp_mfgrep_build(
        in_: *const osdp_mfgrep_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_mfgstatr_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_mfgstatr_t,
    ) -> osdp_status_t;
    pub fn osdp_mfgstatr_build(
        in_: *const osdp_mfgstatr_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_mfgerrr_decode(
        payload: *const u8,
        len: usize,
        out: *mut osdp_mfgerrr_t,
    ) -> osdp_status_t;
    pub fn osdp_mfgerrr_build(
        in_: *const osdp_mfgerrr_t,
        buf: *mut u8,
        buf_cap: usize,
        written: *mut usize,
    ) -> osdp_status_t;
}

// ====================================================================
// osdp_dispatch.h
// ====================================================================

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct osdp_message_kind_t(pub c_int);

impl osdp_message_kind_t {
    pub const UNKNOWN_COMMAND: Self = Self(0);
    pub const UNKNOWN_REPLY: Self = Self(1);
    pub const CMD_POLL: Self = Self(2);
    pub const CMD_ID: Self = Self(3);
    pub const CMD_CAP: Self = Self(4);
    // Other values exist (LSTAT..KEEPACTIVE for commands, ACK..XRD for
    // replies). Consumers that need to inspect specific message kinds
    // should compare against the integer value returned by the C side.
}

extern "C" {
    pub fn osdp_dispatch_classify(frame: *const osdp_frame_t) -> osdp_message_kind_t;
    pub fn osdp_dispatch_name(kind: osdp_message_kind_t) -> *const c_char;
}

// ====================================================================
// osdp_sc_crypto.h
// ====================================================================

pub const OSDP_AES_BLOCK_LEN: usize = 16;
pub const OSDP_AES_KEY_LEN: usize = 16;

pub type osdp_sc_aes_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        key: *const u8, // [u8; OSDP_AES_KEY_LEN]
        in_: *const u8, // [u8; OSDP_AES_BLOCK_LEN]
        out: *mut u8,   // [u8; OSDP_AES_BLOCK_LEN]
    ) -> osdp_status_t,
>;

pub type osdp_sc_rand_cb =
    Option<unsafe extern "C" fn(user: *mut c_void, out: *mut u8, len: usize) -> osdp_status_t>;

#[repr(C)]
pub struct osdp_sc_crypto_t {
    pub aes128_ecb_encrypt: osdp_sc_aes_cb,
    pub aes128_ecb_decrypt: osdp_sc_aes_cb,
    pub rand_bytes: osdp_sc_rand_cb,
    pub user: *mut c_void,
}

// ====================================================================
// osdp_sc.h
// ====================================================================

pub const OSDP_SC_KEY_LEN: usize = 16;
pub const OSDP_SC_RND_LEN: usize = 8;
pub const OSDP_SC_CUID_LEN: usize = 8;
pub const OSDP_SC_CRYPTOGRAM_LEN: usize = 16;
pub const OSDP_SC_MAC_LEN: usize = 16;
pub const OSDP_SC_MAC_TRUNCATED: usize = 4;

extern "C" {
    pub static OSDP_SCBK_DEFAULT: [u8; OSDP_SC_KEY_LEN];
}

#[repr(C)]
pub struct osdp_sc_session_keys_t {
    pub s_enc: [u8; OSDP_SC_KEY_LEN],
    pub s_mac1: [u8; OSDP_SC_KEY_LEN],
    pub s_mac2: [u8; OSDP_SC_KEY_LEN],
}

#[repr(C)]
pub struct osdp_sc_session_t {
    pub keys: osdp_sc_session_keys_t,
    pub last_outbound_mac: [u8; OSDP_SC_MAC_LEN],
    pub last_inbound_mac: [u8; OSDP_SC_MAC_LEN],
    pub established: bool,
}

extern "C" {
    pub fn osdp_sc_session_init(session: *mut osdp_sc_session_t);

    pub fn osdp_sc_derive_session_keys(
        crypto: *const osdp_sc_crypto_t,
        scbk: *const u8,  // [u8; OSDP_SC_KEY_LEN]
        rnd_a: *const u8, // [u8; OSDP_SC_RND_LEN]
        out: *mut osdp_sc_session_keys_t,
    ) -> osdp_status_t;

    pub fn osdp_sc_client_cryptogram(
        crypto: *const osdp_sc_crypto_t,
        s_enc: *const u8,
        rnd_a: *const u8,
        rnd_b: *const u8,
        out: *mut u8, // [u8; OSDP_SC_CRYPTOGRAM_LEN]
    ) -> osdp_status_t;

    pub fn osdp_sc_server_cryptogram(
        crypto: *const osdp_sc_crypto_t,
        s_enc: *const u8,
        rnd_a: *const u8,
        rnd_b: *const u8,
        out: *mut u8,
    ) -> osdp_status_t;

    pub fn osdp_sc_initial_rmac(
        crypto: *const osdp_sc_crypto_t,
        s_mac1: *const u8,
        s_mac2: *const u8,
        server_cryptogram: *const u8,
        out: *mut u8, // [u8; OSDP_SC_MAC_LEN]
    ) -> osdp_status_t;

    pub fn osdp_sc_compute_mac(
        crypto: *const osdp_sc_crypto_t,
        s_mac1: *const u8,
        s_mac2: *const u8,
        icv: *const u8,
        msg: *const u8,
        len: usize,
        out: *mut u8,
    ) -> osdp_status_t;

    pub fn osdp_sc_cbc_encrypt(
        crypto: *const osdp_sc_crypto_t,
        key: *const u8,
        iv: *const u8,
        plaintext: *const u8,
        len: usize,
        ciphertext: *mut u8,
    ) -> osdp_status_t;

    pub fn osdp_sc_cbc_decrypt(
        crypto: *const osdp_sc_crypto_t,
        key: *const u8,
        iv: *const u8,
        ciphertext: *const u8,
        len: usize,
        plaintext: *mut u8,
    ) -> osdp_status_t;

    pub fn osdp_sc_encrypt_payload(
        crypto: *const osdp_sc_crypto_t,
        s_enc: *const u8,
        last_inbound_mac: *const u8,
        plaintext: *const u8,
        plaintext_len: usize,
        ciphertext: *mut u8,
        ciphertext_cap: usize,
        ciphertext_len: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_sc_decrypt_payload(
        crypto: *const osdp_sc_crypto_t,
        s_enc: *const u8,
        last_outbound_mac: *const u8,
        ciphertext: *const u8,
        ciphertext_len: usize,
        plaintext: *mut u8,
        plaintext_cap: usize,
        plaintext_len: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_sc_wrap_frame(
        crypto: *const osdp_sc_crypto_t,
        session: *mut osdp_sc_session_t,
        plain_template: *const osdp_frame_t,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> osdp_status_t;

    /// Per-fragment budget under OSDP 2: the plain-framing answer less spec
    /// D.4.5 padding, which always claims at least one byte.
    pub fn osdp_sc_max_payload(
        shape: *const osdp_frame_t,
        buf_cap: usize,
        out_max_payload: *mut usize,
    ) -> osdp_status_t;

    pub fn osdp_sc_unwrap_frame(
        crypto: *const osdp_sc_crypto_t,
        session: *mut osdp_sc_session_t,
        frame: *const osdp_frame_t,
        plaintext_out: *mut u8,
        plain_cap: usize,
        plain_len: *mut usize,
    ) -> osdp_status_t;
}

// ====================================================================
// osdp3_crypto.h / osdp3.h  (OSDP 3)
// ====================================================================

pub const OSDP_AES256_KEY_LEN: usize = 32;
pub const OSDP3_KEY_LEN: usize = 32;
pub const OSDP3_RND_LEN: usize = 16;
pub const OSDP3_CUID_LEN: usize = 8;
pub const OSDP3_CRYPTOGRAM_LEN: usize = 32;
pub const OSDP3_NONCE_LEN: usize = 12;
pub const OSDP3_TAG_LEN: usize = 16;

pub type osdp3_kmac_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        key: *const u8,
        key_len: usize,
        data: *const u8,
        data_len: usize,
        out: *mut u8,
        out_len: usize,
    ) -> osdp_status_t,
>;

pub type osdp3_gcm_encrypt_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
        ct: *mut u8,
        tag: *mut u8,
    ) -> osdp_status_t,
>;

pub type osdp3_gcm_decrypt_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
        tag: *const u8,
        pt: *mut u8,
    ) -> osdp_status_t,
>;

pub type osdp3_ecb_cb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        key: *const u8,
        in_: *const u8,
        out: *mut u8,
    ) -> osdp_status_t,
>;

#[repr(C)]
pub struct osdp3_crypto_t {
    pub kmac256: osdp3_kmac_cb,
    pub aes256_gcm_encrypt: osdp3_gcm_encrypt_cb,
    pub aes256_gcm_decrypt: osdp3_gcm_decrypt_cb,
    pub aes256_ecb_encrypt: osdp3_ecb_cb,
    pub rand_bytes: osdp_sc_rand_cb,
    pub user: *mut c_void,
}

#[repr(C)]
pub struct osdp3_session_keys_t {
    pub s_enc: [u8; OSDP3_KEY_LEN],
    pub s_nonce: [u8; OSDP3_KEY_LEN],
}

#[repr(C)]
pub struct osdp3_session_t {
    pub keys: osdp3_session_keys_t,
    pub cuid: [u8; OSDP3_CUID_LEN],
    pub counter: u32,
    pub established: bool,
}

extern "C" {
    pub fn osdp3_session_init(session: *mut osdp3_session_t);
}

// ====================================================================
// osdp_pd.h - feature-gated to `pd`
// ====================================================================

#[cfg(feature = "pd")]
pub use pd_ffi::*;

#[cfg(feature = "pd")]
mod pd_ffi {
    use super::*;

    /* Must track OSDP_PD_BUF_LEN in pd/include/osdp/osdp_pd.h. It sizes every
     * working buffer embedded in osdp_pd_t, so a build that overrides the C
     * constant must override this mirror to match — pd_layout_tests catches a
     * mismatch, but only at run time. */
    pub const OSDP_PD_BUF_LEN: usize = 512;
    /* Must track OSDP_PD_REPLY_SCRATCH_LEN in pd/include/osdp/osdp_pd.h —
     * osdp_pd_t below mirrors the C layout field for field, so a mismatch
     * silently shifts every field after tx_buf. */
    pub const OSDP_PD_REPLY_SCRATCH_LEN: usize = 64;
    pub const OSDP_PD_OFFLINE_TIMEOUT_MS: u32 = 8000;
    /* What osdp_pd_acu_rx_size reports before any osdp_ACURXSIZE arrives
     * (spec 6.26). Must track OSDP_PD_DEFAULT_ACU_RX_SIZE in osdp_pd.h. */
    pub const OSDP_PD_DEFAULT_ACU_RX_SIZE: u16 = 128;
    pub const OSDP_PD_MAX_LEDS: usize = 8;
    pub const OSDP_PD_MAX_BUZZERS: usize = 4;
    /* Must track OSDP_PD_MAX_PDCAP_RECORDS in pd/include/osdp/osdp_pd.h —
     * sizes the pdcap_records array embedded in osdp_pd_t below. */
    pub const OSDP_PD_MAX_PDCAP_RECORDS: usize = 13;
    /* Must track OSDP_PDCAP_RESERVED_COUNT in pd/include/osdp/osdp_pd.h —
     * how many more records osdp_pd_get_pdcap returns than were bound. */
    pub const OSDP_PDCAP_RESERVED_COUNT: usize = 3;

    /// Mirror of the C `osdp_pd_pdcap_template_t` enum — same newtype
    /// pattern as `osdp_status_t` (see its doc comment): a `#[repr(C)] enum`
    /// would be UB if the C side ever returned a value Rust hadn't
    /// enumerated.
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct osdp_pd_pdcap_template_t(pub c_int);

    impl osdp_pd_pdcap_template_t {
        pub const OSDP_PDCAP_TEMPLATE_SECURE_READER: Self = Self(0);
    }

    pub type osdp_pd_read_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, buf: *mut u8, cap: usize) -> c_int>;
    pub type osdp_pd_write_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, buf: *const u8, len: usize) -> c_int>;
    pub type osdp_pd_now_ms_cb = Option<unsafe extern "C" fn(user: *mut c_void) -> u32>;

    #[repr(C)]
    pub struct osdp_pd_transport_t {
        pub read: osdp_pd_read_cb,
        pub write: osdp_pd_write_cb,
        pub now_ms: osdp_pd_now_ms_cb,
        pub user: *mut c_void,
    }

    #[repr(C)]
    pub struct osdp_pd_reply_t {
        pub code: u8,
        pub payload: *const u8,
        pub payload_len: usize,
    }

    pub type osdp_pd_command_cb = Option<
        unsafe extern "C" fn(
            user: *mut c_void,
            cmd_code: u8,
            payload: *const u8,
            payload_len: usize,
            reply: *mut osdp_pd_reply_t,
        ) -> osdp_status_t,
    >;

    pub type osdp_pd_led_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, reader_no: u8, led_no: u8, color: u8)>;

    /// Mirror of C `osdp_pd_led_slot_t` (24 bytes, align 4).
    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct osdp_pd_led_slot_t {
        pub used: bool,
        pub reader_no: u8,
        pub led_no: u8,
        pub last_color: u8,
        pub state: osdp_led_t,
    }

    pub type osdp_pd_buzzer_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, reader_no: u8, sounding: bool, tone: u8)>;

    pub type osdp_pd_comset_cb = Option<
        unsafe extern "C" fn(
            user: *mut c_void,
            req_address: u8,
            req_baud: u32,
            eff_address: *mut u8,
            eff_baud: *mut u32,
        ),
    >;

    pub type osdp_pd_comset_applied_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, address: u8, baud: u32)>;

    /// Mirror of C `osdp_pd_file_info_t` — a snapshot of an accepted
    /// osdp_FILETRANSFER fragment passed to the evaluation callback.
    #[repr(C)]
    pub struct osdp_pd_file_info_t {
        pub ft_type: u8,
        pub total_size: u32,
        pub offset: u32,
        pub fragment: *const u8,
        pub fragment_len: usize,
        pub data: *const u8,
        pub received: u32,
        pub complete: bool,
    }

    pub type osdp_pd_file_cb = Option<
        unsafe extern "C" fn(user: *mut c_void, info: *const osdp_pd_file_info_t) -> osdp_status_t,
    >;

    /// Mirror of C `osdp_pd_buz_slot_t` (16 bytes, align 4).
    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct osdp_pd_buz_slot_t {
        pub used: bool,
        pub reader_no: u8,
        pub last_sounding: bool,
        pub state: osdp_buz_t,
    }

    #[repr(C)]
    pub struct osdp_pd_sc_t {
        pub crypto: osdp_sc_crypto_t,
        pub crypto_set: bool,
        pub scbk: [u8; OSDP_SC_KEY_LEN],
        pub scbk_set: bool,
        pub scbk_d: [u8; OSDP_SC_KEY_LEN],
        pub scbk_d_set: bool,
        pub cuid: [u8; OSDP_SC_CUID_LEN],
        pub cuid_set: bool,
        pub session: osdp_sc_session_t,
        pub got_chlng: bool,
        pub rnd_a: [u8; OSDP_SC_RND_LEN],
        pub rnd_b: [u8; OSDP_SC_RND_LEN],
        pub key_selector: u8,
    }

    #[repr(C)]
    pub struct osdp_pd_osdp3_t {
        pub crypto: osdp3_crypto_t,
        pub crypto_set: bool,
        pub scbk: [u8; OSDP3_KEY_LEN],
        pub scbk_set: bool,
        pub cuid: [u8; OSDP3_CUID_LEN],
        pub cuid_set: bool,
        pub session: osdp3_session_t,
        pub got_chlng: bool,
        pub rnd_a: [u8; OSDP3_RND_LEN],
        pub rnd_b: [u8; OSDP3_RND_LEN],
    }

    /// Status providers for osdp_LSTAT / ISTAT / OSTAT / RSTAT. A NULL member
    /// leaves that command falling through to the command handler.
    #[repr(C)]
    pub struct osdp_pd_status_provider_t {
        pub local: Option<unsafe extern "C" fn(*mut c_void, *mut u8, *mut u8)>,
        pub inputs: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> usize>,
        pub outputs: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> usize>,
        pub readers: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> usize>,
    }

    pub type osdp_pd_abort_cb = Option<unsafe extern "C" fn(user: *mut c_void) -> osdp_status_t>;
    pub type osdp_pd_acurxsize_cb = Option<unsafe extern "C" fn(user: *mut c_void, max_size: u16)>;
    pub type osdp_pd_keepactive_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, time_ms: u16) -> osdp_status_t>;

    /// Mirror of osdp_mp_reasm_t (core/include/osdp/osdp_multipart.h) —
    /// embedded in osdp_pd_t for multi-part osdp_MFG reassembly.
    #[repr(C)]
    pub struct osdp_mp_reasm_t {
        pub buf: *mut u8,
        pub cap: usize,
        pub total: u16,
        pub received: u16,
        pub active: bool,
    }

    pub type osdp_pd_mfg_cb = Option<
        unsafe extern "C" fn(
            user: *mut c_void,
            vendor_code: *const u8,
            data: *const u8,
            data_len: usize,
            reply: *mut osdp_pd_reply_t,
        ) -> osdp_status_t,
    >;

    /// Caller-owned working storage for the PD's four scratch regions. A NULL
    /// member means "leave that region on its current binding", so a caller
    /// can enlarge only the TX path. Mirrors `osdp_pd_buffers_t` in
    /// `pd/include/osdp/osdp_pd.h`.
    #[repr(C)]
    pub struct osdp_pd_buffers_t {
        pub tx: *mut u8,
        pub tx_cap: usize,
        pub rx_plain: *mut u8,
        pub rx_plain_cap: usize,
        pub rpl_cache: *mut u8,
        pub rpl_cache_cap: usize,
        pub cmd_cache: *mut u8,
        pub cmd_cache_cap: usize,
    }

    #[repr(C)]
    pub struct osdp_pd_t {
        pub address: u8,
        pub rx: osdp_stream_t,
        pub transport: osdp_pd_transport_t,
        pub cmd_cb: osdp_pd_command_cb,
        pub cmd_user: *mut c_void,
        pub tx_buf: [u8; OSDP_PD_BUF_LEN],
        pub reply_scratch: [u8; OSDP_PD_REPLY_SCRATCH_LEN],
        pub rx_plain_buf: [u8; OSDP_PD_BUF_LEN],

        pub last_reply: [u8; OSDP_PD_BUF_LEN],
        pub last_reply_len: usize,
        pub last_cmd: [u8; OSDP_PD_BUF_LEN],
        pub last_cmd_len: usize,
        pub last_seq: u8,
        pub have_last: bool,

        /* Active bindings for the four working regions. osdp_pd_init points
         * these at the embedded arrays above; osdp_pd_set_buffers re-points
         * them at caller-owned storage. */
        pub tx: *mut u8,
        pub tx_cap: usize,
        pub rx_plain: *mut u8,
        pub rx_plain_cap: usize,
        pub rpl_cache: *mut u8,
        pub rpl_cache_cap: usize,
        pub cmd_cache: *mut u8,
        pub cmd_cache_cap: usize,

        pub online: bool,
        pub last_comm_ms: u32,

        /* Inter-character timeout tracking (spec 5.8). */
        pub rx_partial_len: usize,
        pub rx_partial_ms: u32,

        pub sc: osdp_pd_sc_t,

        pub osdp3: osdp_pd_osdp3_t,

        pub leds: [osdp_pd_led_slot_t; OSDP_PD_MAX_LEDS],
        pub led_cb: osdp_pd_led_cb,
        pub led_user: *mut c_void,

        pub buzzers: [osdp_pd_buz_slot_t; OSDP_PD_MAX_BUZZERS],
        pub buzzer_cb: osdp_pd_buzzer_cb,
        pub buzzer_user: *mut c_void,

        pub comset_cb: osdp_pd_comset_cb,
        pub comset_applied_cb: osdp_pd_comset_applied_cb,
        pub comset_user: *mut c_void,
        pub comset_pending: bool,
        pub comset_new_address: u8,
        pub comset_new_baud: u32,

        pub file_buf: *mut u8,
        pub file_cap: usize,
        pub file_cb: osdp_pd_file_cb,
        pub file_user: *mut c_void,
        pub ft_active: bool,
        pub ft_type: u8,
        pub ft_total: u32,
        pub ft_received: u32,

        // Opt-in OSDP 3 asymmetric-pairing driver (osdp::pd_pair). Opaque here;
        // Rust does not expose pairing yet (that is a later phase), so this is
        /* Status providers for osdp_LSTAT / ISTAT / OSTAT / RSTAT. */
        pub status: osdp_pd_status_provider_t,
        pub status_user: *mut c_void,

        /* osdp_PDCAP records bound via osdp_pd_set_pdcap. Copied in, not
         * borrowed — pdcap_count == 0 (osdp_pd_init's default) leaves
         * osdp_CAP falling through to the command handler. */
        pub pdcap_records: [osdp_pdcap_record_t; OSDP_PD_MAX_PDCAP_RECORDS],
        pub pdcap_count: usize,

        /* Poll-response event queue (caller-owned storage). */
        pub event_buf: *mut u8,
        pub event_cap: usize,
        pub event_len: usize,

        /* osdp_ACURXSIZE: the peer's declared receive capacity. */
        pub acu_rx_size: u16,
        pub acurxsize_cb: osdp_pd_acurxsize_cb,
        pub acurxsize_user: *mut c_void,

        /* osdp_ABORT / osdp_KEEPACTIVE hooks. */
        pub abort_cb: osdp_pd_abort_cb,
        pub abort_user: *mut c_void,
        pub keepactive_cb: osdp_pd_keepactive_cb,
        pub keepactive_user: *mut c_void,

        /* Multi-part osdp_MFG reassembly (spec 5.10). */
        pub mfg_reasm: osdp_mp_reasm_t,
        pub mfg_cb: osdp_pd_mfg_cb,
        pub mfg_user: *mut c_void,
        pub mfg_vendor: [u8; 3],

        /* Cleared for the current tick when the reply must not be cached
         * as the spec-5.9 retransmit answer (osdp_BUSY only). */
        pub reply_cacheable: bool,

        // always null in Rust-driven PDs. Mirrors the trailing `void *pair`
        // field added to osdp_pd_t — required so the struct size matches the C
        // side even though the pairing API is not bound.
        pub pair: *mut c_void,
    }

    extern "C" {
        pub fn osdp_pd_init(pd: *mut osdp_pd_t, address: u8);
        pub fn osdp_pd_set_buffers(
            pd: *mut osdp_pd_t,
            bufs: *const osdp_pd_buffers_t,
        ) -> osdp_status_t;
        pub fn osdp_pd_set_transport(pd: *mut osdp_pd_t, transport: *const osdp_pd_transport_t);
        pub fn osdp_pd_set_command_handler(
            pd: *mut osdp_pd_t,
            cb: osdp_pd_command_cb,
            user: *mut c_void,
        );
        pub fn osdp_pd_tick(pd: *mut osdp_pd_t);
        pub fn osdp_pd_is_online(pd: *const osdp_pd_t) -> bool;
        /// Largest reply payload the PD can send right now, resolved against
        /// the bound TX capacity and whichever channel is established.
        pub fn osdp_pd_max_reply_payload(pd: *const osdp_pd_t) -> usize;

        pub fn osdp_pd_set_led_handler(pd: *mut osdp_pd_t, cb: osdp_pd_led_cb, user: *mut c_void);
        pub fn osdp_pd_led_color(pd: *const osdp_pd_t, reader_no: u8, led_no: u8) -> u8;

        pub fn osdp_pd_set_buzzer_handler(
            pd: *mut osdp_pd_t,
            cb: osdp_pd_buzzer_cb,
            user: *mut c_void,
        );
        pub fn osdp_pd_buzzer_sounding(pd: *const osdp_pd_t, reader_no: u8) -> bool;

        pub fn osdp_pd_set_comset_handler(
            pd: *mut osdp_pd_t,
            decide: osdp_pd_comset_cb,
            applied: osdp_pd_comset_applied_cb,
            user: *mut c_void,
        );

        pub fn osdp_pd_set_file_receiver(
            pd: *mut osdp_pd_t,
            buf: *mut u8,
            cap: usize,
            cb: osdp_pd_file_cb,
            user: *mut c_void,
        );

        pub fn osdp_pd_set_file_stream(pd: *mut osdp_pd_t, cb: osdp_pd_file_cb, user: *mut c_void);

        /// The vtable is COPIED into the context, so `p` may be a stack
        /// temporary; `user` must outlive the binding. NULL `p` detaches.
        pub fn osdp_pd_set_status_provider(
            pd: *mut osdp_pd_t,
            p: *const osdp_pd_status_provider_t,
            user: *mut c_void,
        );

        pub fn osdp_pd_set_mfg_receiver(
            pd: *mut osdp_pd_t,
            buf: *mut u8,
            cap: usize,
            cb: osdp_pd_mfg_cb,
            user: *mut c_void,
        );

        /// Advisory: `bad_index` (when non-NULL) receives the index of the
        /// first offending record. Nothing calls this automatically.
        pub fn osdp_pd_check_pdcap(
            pd: *const osdp_pd_t,
            records: *const osdp_pdcap_record_t,
            count: usize,
            bad_index: *mut usize,
        ) -> osdp_status_t;

        /// Named, starting-point capability set, excluding the three
        /// reserved function codes (8, 9, 10) the library computes for
        /// itself.
        pub fn osdp_pd_pdcap_template(
            template: osdp_pd_pdcap_template_t,
            out: *mut osdp_pdcap_record_t,
            cap: usize,
            count: *mut usize,
        ) -> osdp_status_t;

        /// Validate then bind `records` so the library answers osdp_CAP
        /// directly; rejects the three reserved function codes and anything
        /// osdp_pdcap_validate_record / osdp_pd_check_pdcap objects to.
        /// `bad_index` (when non-NULL) receives the offending record's
        /// index. count=0 (records may be NULL) clears the binding.
        pub fn osdp_pd_set_pdcap(
            pd: *mut osdp_pd_t,
            records: *const osdp_pdcap_record_t,
            count: usize,
            bad_index: *mut usize,
        ) -> osdp_status_t;

        /// Snapshot of what osdp_CAP would answer right now: bound records
        /// plus the three reserved ones, recomputed fresh from `pd`'s
        /// current state. `*count` is 0 when nothing is bound.
        pub fn osdp_pd_get_pdcap(
            pd: *const osdp_pd_t,
            out: *mut osdp_pdcap_record_t,
            cap: usize,
            count: *mut usize,
        ) -> osdp_status_t;

        pub fn osdp_pd_set_event_queue(pd: *mut osdp_pd_t, buf: *mut u8, cap: usize);
        pub fn osdp_pd_enqueue_event(
            pd: *mut osdp_pd_t,
            reply_code: u8,
            payload: *const u8,
            len: usize,
        ) -> osdp_status_t;
        pub fn osdp_pd_event_pending(pd: *const osdp_pd_t) -> bool;
        pub fn osdp_pd_clear_events(pd: *mut osdp_pd_t);

        pub fn osdp_pd_set_abort_handler(
            pd: *mut osdp_pd_t,
            cb: osdp_pd_abort_cb,
            user: *mut c_void,
        );
        pub fn osdp_pd_set_acurxsize_handler(
            pd: *mut osdp_pd_t,
            cb: osdp_pd_acurxsize_cb,
            user: *mut c_void,
        );
        /// The PEER's declared limit — combine with `osdp_pd_max_reply_payload`
        /// (this PD's own limit) and honour the smaller.
        pub fn osdp_pd_acu_rx_size(pd: *const osdp_pd_t) -> u16;
        pub fn osdp_pd_set_keepactive_handler(
            pd: *mut osdp_pd_t,
            cb: osdp_pd_keepactive_cb,
            user: *mut c_void,
        );

        pub fn osdp_pd_set_sc_crypto(pd: *mut osdp_pd_t, crypto: *const osdp_sc_crypto_t);
        pub fn osdp_pd_set_sc_scbk(pd: *mut osdp_pd_t, scbk: *const u8);
        pub fn osdp_pd_set_sc_scbk_d(pd: *mut osdp_pd_t, scbk_d: *const u8);
        pub fn osdp_pd_set_sc_cuid(pd: *mut osdp_pd_t, cuid: *const u8);
        pub fn osdp_pd_sc_established(pd: *const osdp_pd_t) -> bool;

        pub fn osdp_pd_set_osdp3_crypto(pd: *mut osdp_pd_t, crypto: *const osdp3_crypto_t);
        pub fn osdp_pd_set_osdp3_scbk(pd: *mut osdp_pd_t, scbk: *const u8);
        pub fn osdp_pd_set_osdp3_cuid(pd: *mut osdp_pd_t, cuid: *const u8);
        pub fn osdp_pd_osdp3_established(pd: *const osdp_pd_t) -> bool;
    }
} // mod pd_ffi

// ====================================================================
// osdp_acu.h - feature-gated to `acu`
// ====================================================================

#[cfg(feature = "acu")]
pub use acu_ffi::*;

#[cfg(feature = "acu")]
mod acu_ffi {
    use super::*;

    pub const OSDP_ACU_REPLY_TIMEOUT_MS: u32 = 200;
    pub const OSDP_ACU_OFFLINE_TIMEOUT_MS: u32 = 8000;
    /* Must track OSDP_ACU_BUF_LEN in acu/include/osdp/osdp_acu.h, which
     * defaults to the spec 5.6 maximum. */
    pub const OSDP_ACU_BUF_LEN: usize = OSDP_FRAME_MAX_LEN;
    pub const OSDP_ACU_MAX_LEDS: usize = 16;
    pub const OSDP_ACU_MAX_BUZZERS: usize = 8;

    // The transport callback shape is identical between PD and ACU; rather
    // than aliasing `osdp_pd_read_cb` (which would create a hard cross-
    // feature dependency), we redeclare them here. They're ABI-identical
    // to the PD versions.
    pub type osdp_acu_read_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, buf: *mut u8, cap: usize) -> c_int>;
    pub type osdp_acu_write_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, buf: *const u8, len: usize) -> c_int>;
    pub type osdp_acu_now_ms_cb = Option<unsafe extern "C" fn(user: *mut c_void) -> u32>;

    #[repr(C)]
    pub struct osdp_acu_transport_t {
        pub read: osdp_acu_read_cb,
        pub write: osdp_acu_write_cb,
        pub now_ms: osdp_acu_now_ms_cb,
        pub user: *mut c_void,
    }

    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct osdp_acu_sc_phase_t(pub c_int);

    impl osdp_acu_sc_phase_t {
        pub const IDLE: Self = Self(0);
        pub const AWAITING_CCRYPT: Self = Self(1);
        pub const AWAITING_RMAC_I: Self = Self(2);
        pub const ESTABLISHED: Self = Self(3);
    }

    #[repr(C)]
    pub struct osdp_acu_pd_slot_t {
        pub in_use: bool,
        pub address: u8,
        pub next_seq: u8,
        pub waiting: bool,
        pub pending_seq: u8,
        pub pending_code: u8,
        pub pending_sent_ms: u32,
        pub online: bool,
        pub last_reply_ms: u32,

        pub scbk_set: bool,
        pub scbk: [u8; OSDP_SC_KEY_LEN],
        pub scbk_d_set: bool,
        pub scbk_d: [u8; OSDP_SC_KEY_LEN],

        pub sc_phase: osdp_acu_sc_phase_t,
        pub sc_key_selector: u8,
        pub sc_rnd_a: [u8; OSDP_SC_RND_LEN],
        pub sc_rnd_b: [u8; OSDP_SC_RND_LEN],
        pub sc_cuid: [u8; OSDP_SC_CUID_LEN],

        pub sc_session: osdp_sc_session_t,

        // OSDP 3 slot state (mirror of the C additions).
        pub osdp3_scbk_set: bool,
        pub osdp3_scbk: [u8; OSDP3_KEY_LEN],
        pub osdp3_phase: osdp_acu_sc_phase_t,
        pub osdp3_rnd_a: [u8; OSDP3_RND_LEN],
        pub osdp3_rnd_b: [u8; OSDP3_RND_LEN],
        pub osdp3_cuid: [u8; OSDP3_CUID_LEN],
        pub osdp3_session: osdp3_session_t,
        pub osdp3_resend_due: bool,
        pub osdp3_sent_tag: [u8; OSDP3_TAG_LEN],
    }

    #[repr(C)]
    pub struct osdp_acu_reply_event_t {
        pub pd_address: u8,
        pub cmd_code: u8,
        pub reply_code: u8,
        pub payload: *const u8,
        pub payload_len: usize,
    }

    #[repr(C)]
    pub struct osdp_acu_timeout_event_t {
        pub pd_address: u8,
        pub cmd_code: u8,
        pub cmd_seq: u8,
    }

    pub type osdp_acu_reply_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, event: *const osdp_acu_reply_event_t)>;
    pub type osdp_acu_timeout_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, event: *const osdp_acu_timeout_event_t)>;

    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct osdp_acu_sc_event_kind_t(pub c_int);

    impl osdp_acu_sc_event_kind_t {
        pub const ESTABLISHED: Self = Self(0);
        pub const HANDSHAKE_FAILED: Self = Self(1);
        pub const SESSION_LOST: Self = Self(2);
    }

    #[repr(C)]
    pub struct osdp_acu_sc_event_t {
        pub pd_address: u8,
        pub kind: osdp_acu_sc_event_kind_t,
    }

    pub type osdp_acu_sc_event_cb =
        Option<unsafe extern "C" fn(user: *mut c_void, event: *const osdp_acu_sc_event_t)>;

    pub type osdp_acu_led_cb = Option<
        unsafe extern "C" fn(
            user: *mut c_void,
            pd_address: u8,
            reader_no: u8,
            led_no: u8,
            color: u8,
        ),
    >;

    /// Mirror of C `osdp_acu_led_slot_t` (28 bytes, align 4 — the
    /// 5 leading bytes pad to the osdp_led_t alignment).
    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct osdp_acu_led_slot_t {
        pub used: bool,
        pub pd_address: u8,
        pub reader_no: u8,
        pub led_no: u8,
        pub last_color: u8,
        pub state: osdp_led_t,
    }

    pub type osdp_acu_buzzer_cb = Option<
        unsafe extern "C" fn(
            user: *mut c_void,
            pd_address: u8,
            reader_no: u8,
            sounding: bool,
            tone: u8,
        ),
    >;

    /// Mirror of C `osdp_acu_buz_slot_t` (16 bytes, align 4).
    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct osdp_acu_buz_slot_t {
        pub used: bool,
        pub pd_address: u8,
        pub reader_no: u8,
        pub last_sounding: bool,
        pub state: osdp_buz_t,
    }

    #[repr(C)]
    pub struct osdp_acu_t {
        pub transport: osdp_acu_transport_t,
        pub pds: *mut osdp_acu_pd_slot_t,
        pub pd_count: usize,
        pub reply_cb: osdp_acu_reply_cb,
        pub reply_user: *mut c_void,
        pub timeout_cb: osdp_acu_timeout_cb,
        pub timeout_user: *mut c_void,
        pub rx: osdp_stream_t,
        /* Inter-character timeout tracking (spec 5.8) — must sit between `rx`
         * and `tx_buf`, exactly as in osdp_acu.h. */
        pub rx_partial_len: usize,
        pub rx_partial_ms: u32,
        pub tx_buf: [u8; OSDP_ACU_BUF_LEN],
        pub integrity: osdp_integrity_t,
        pub sc_crypto: osdp_sc_crypto_t,
        pub sc_crypto_set: bool,
        pub osdp3_crypto: osdp3_crypto_t,
        pub osdp3_crypto_set: bool,
        pub sc_event_cb: osdp_acu_sc_event_cb,
        pub sc_event_user: *mut c_void,

        pub leds: [osdp_acu_led_slot_t; OSDP_ACU_MAX_LEDS],
        pub led_cb: osdp_acu_led_cb,
        pub led_user: *mut c_void,

        pub buzzers: [osdp_acu_buz_slot_t; OSDP_ACU_MAX_BUZZERS],
        pub buzzer_cb: osdp_acu_buzzer_cb,
        pub buzzer_user: *mut c_void,
    }

    extern "C" {
        pub fn osdp_acu_init(
            acu: *mut osdp_acu_t,
            pd_slots: *mut osdp_acu_pd_slot_t,
            pd_count: usize,
        );
        pub fn osdp_acu_set_transport(acu: *mut osdp_acu_t, transport: *const osdp_acu_transport_t);
        pub fn osdp_acu_set_reply_handler(
            acu: *mut osdp_acu_t,
            cb: osdp_acu_reply_cb,
            user: *mut c_void,
        );
        pub fn osdp_acu_set_timeout_handler(
            acu: *mut osdp_acu_t,
            cb: osdp_acu_timeout_cb,
            user: *mut c_void,
        );
        pub fn osdp_acu_set_integrity(acu: *mut osdp_acu_t, integrity: osdp_integrity_t);
        pub fn osdp_acu_register_pd(
            acu: *mut osdp_acu_t,
            slot_index: usize,
            pd_address: u8,
        ) -> osdp_status_t;
        pub fn osdp_acu_send_command(
            acu: *mut osdp_acu_t,
            pd_address: u8,
            cmd_code: u8,
            payload: *const u8,
            payload_len: usize,
        ) -> osdp_status_t;
        pub fn osdp_acu_tick(acu: *mut osdp_acu_t);
        pub fn osdp_acu_is_pd_online(acu: *const osdp_acu_t, pd_address: u8) -> bool;
        pub fn osdp_acu_is_pd_busy(acu: *const osdp_acu_t, pd_address: u8) -> bool;

        pub fn osdp_acu_set_sc_crypto(acu: *mut osdp_acu_t, crypto: *const osdp_sc_crypto_t);
        pub fn osdp_acu_set_pd_scbk(
            acu: *mut osdp_acu_t,
            pd_address: u8,
            scbk: *const u8,
        ) -> osdp_status_t;
        pub fn osdp_acu_set_pd_scbk_d(
            acu: *mut osdp_acu_t,
            pd_address: u8,
            scbk_d: *const u8,
        ) -> osdp_status_t;
        pub fn osdp_acu_set_sc_event_handler(
            acu: *mut osdp_acu_t,
            cb: osdp_acu_sc_event_cb,
            user: *mut c_void,
        );
        pub fn osdp_acu_start_sc_handshake(
            acu: *mut osdp_acu_t,
            pd_address: u8,
            use_default_key: bool,
        ) -> osdp_status_t;
        pub fn osdp_acu_is_pd_sc_established(acu: *const osdp_acu_t, pd_address: u8) -> bool;

        pub fn osdp_acu_set_osdp3_crypto(acu: *mut osdp_acu_t, crypto: *const osdp3_crypto_t);
        pub fn osdp_acu_set_pd_osdp3_scbk(
            acu: *mut osdp_acu_t,
            pd_address: u8,
            scbk: *const u8,
        ) -> osdp_status_t;
        pub fn osdp_acu_start_osdp3_handshake(
            acu: *mut osdp_acu_t,
            pd_address: u8,
        ) -> osdp_status_t;
        pub fn osdp_acu_is_pd_osdp3_established(acu: *const osdp_acu_t, pd_address: u8) -> bool;

        pub fn osdp_acu_set_led_handler(
            acu: *mut osdp_acu_t,
            cb: osdp_acu_led_cb,
            user: *mut c_void,
        );
        pub fn osdp_acu_led_color(
            acu: *const osdp_acu_t,
            pd_address: u8,
            reader_no: u8,
            led_no: u8,
        ) -> u8;

        pub fn osdp_acu_set_buzzer_handler(
            acu: *mut osdp_acu_t,
            cb: osdp_acu_buzzer_cb,
            user: *mut c_void,
        );
        pub fn osdp_acu_buzzer_sounding(
            acu: *const osdp_acu_t,
            pd_address: u8,
            reader_no: u8,
        ) -> bool;
    }
} // mod acu_ffi
