//! Sans-IO AES67 for Quanta apps. The Lambda PC engine and the Qubit IO
//! role use it.
//!
//! The crate does no I/O and reads no clock. It takes datagrams, media
//! times and samples as inputs, and returns datagrams, samples, text and
//! counters. The caller owns the sockets, the threads and PTP:
//!
//! - [`time`]: media time, sample rates, RTP timestamps on the media
//!   timeline (RFC 7273 `direct` media clock), and the AES67 packet times.
//! - [`rtp`]: the RTP fixed header (RFC 3550 section 5.1).
//! - [`pcm`]: L16 and L24 samples (RFC 3551 section 4.5.11, RFC 3190
//!   section 4).
//! - [`sdp`]: the AES67 subset of SDP (RFC 4566, RFC 7273 clock
//!   attributes).
//! - [`sap`]: SAP announcements (RFC 2974).
//! - [`receiver`]: one received stream: sequence and loss counters, and
//!   the receive buffer by media time.
//! - [`packetiser`]: one sent stream: blocks of frames to RTP L24 packets.
//!
//! # Clock (locked mode)
//!
//! The crate supports only the locked clock mode: the caller's media
//! timeline and the stream follow the same PTP grandmaster. Then the RTP
//! timestamp of the sample at media time m is (m + offset) mod 2^32,
//! where offset is the stream's `a=mediaclk:direct` value. No sample-rate
//! conversion is necessary.
//!
//! # Real time
//!
//! [`receiver::Receiver`] and [`packetiser::Packetiser`] allocate only in
//! `new`. Their other methods do not allocate, lock or do I/O, so a
//! real-time thread can call them for each packet and each block.
//!
//! The crate is `no_std` outside its tests, so the compiler keeps it
//! sans-IO: it has no sockets, threads, files, clocks or locks to use.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod packetiser;
pub mod pcm;
pub mod receiver;
pub mod rtp;
pub mod sap;
pub mod sdp;
pub mod time;
