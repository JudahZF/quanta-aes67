//! One received AES67 stream: RTP packets in, frames by media time out.
//!
//! The caller runs a [`Receiver`] once per block of B frames that starts
//! at media time c: a Tunnel host cycle (Tunnel 09 PROF-38) or an engine
//! block. It first gives the receiver the datagrams that came since the
//! last block ([`Receiver::receive`]), then reads the frames for media
//! times c to c + B − 1 ([`Receiver::present`]).
//!
//! # Latency
//!
//! The sample with RTP media time t comes out at media time t + D, where
//! D is the stream's declared latency: the AES67 link offset of this
//! receiver. In the locked clock mode every sample has a fixed delay of
//! exactly D, so the output is bit-exact and in phase with the sender. A
//! packet whose frames come after their output media time is late: those
//! frames are dropped and the caller plays zeros.
//!
//! D must cover the packet time (a sender sends a packet when its last
//! sample is complete), one block (the caller reads B frames at its
//! start) and the network and scheduling jitter: see [`minimum_latency`].

use alloc::vec;
use alloc::vec::Vec;

use crate::pcm::Encoding;
use crate::rtp::{MAX_PAYLOAD, RtpHeader};
use crate::sdp::StreamDescription;
use crate::time::{MediaTime, PacketTime, SampleRate, media_time};

/// A sequence step larger than this is a sender restart, not a loss
/// (RFC 3550 appendix A.1, `MAX_DROPOUT`).
const MAX_GAP: i16 = 3_000;

/// A sequence step back by up to this is a late packet, not a restart
/// (RFC 3550 appendix A.1, `MAX_MISORDER`).
const MAX_MISORDER: i16 = 100;

/// A slot that holds no frame.
const EMPTY: u64 = u64::MAX;

/// The smallest declared latency, in samples, for a stream with this
/// packet time, read in blocks of at most `block` frames: one packet and
/// one block. It has no margin for network or scheduling jitter; a
/// configuration adds that.
pub const fn minimum_latency(packet_time: PacketTime, rate: SampleRate, block: usize) -> u64 {
    (packet_time.frames(rate) + block) as u64
}

/// The counters of one received stream, from its start. Packet counts
/// count RTP packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxCounters {
    /// Packets with a valid header, payload type and length.
    pub received: u64,
    /// Packets missing from the sequence: gaps less packets that came
    /// later out of order.
    pub lost: u64,
    /// Packets that came after a packet with a later sequence number.
    pub reordered: u64,
    /// Packets with the sequence number of the packet before.
    pub duplicates: u64,
    /// Packets with frames whose output media time had passed. Those
    /// frames were dropped.
    pub late: u64,
    /// Packets too far before their output media time for the buffer.
    /// They were dropped. Many early or late packets mean that the
    /// sender is not on the caller's timeline (clock not locked, or a
    /// wrong `a=mediaclk` offset).
    pub early: u64,
    /// Datagrams that are not RTP, or have another payload type, or a
    /// payload that is not whole frames.
    pub invalid: u64,
    /// Frames that [`Receiver::present`] did not have, after the first
    /// packet. The caller plays zeros for them.
    pub missing: u64,
}

/// The receive state of one AES67 stream.
#[derive(Clone, Debug)]
pub struct Receiver {
    payload_type: u8,
    encoding: Encoding,
    channels: usize,
    offset: u32,
    latency: u64,
    /// Per slot: the media time of the frame that it holds, or [`EMPTY`].
    times: Vec<u64>,
    /// Per slot: one frame, `channels` samples.
    samples: Vec<i32>,
    /// The highest sequence number so far.
    highest: Option<u16>,
    /// Bit k set: sequence `highest − k` arrived. It covers
    /// [`MAX_MISORDER`], so a late packet takes back its loss only once.
    seen: u128,
    counters: RxCounters,
}

impl Receiver {
    /// A receiver for `stream` with declared latency `latency` samples,
    /// read in blocks of at most `block` frames. Allocates the buffer:
    /// `latency` plus two of the largest packets plus one block.
    ///
    /// # Panics
    ///
    /// When `stream` has 0 channels. [`StreamDescription::parse`] never
    /// gives 0.
    pub fn new(stream: &StreamDescription, latency: u64, block: usize) -> Self {
        let channels = usize::from(stream.channels);
        assert_ne!(channels, 0, "an AES67 stream has at least one channel");
        let largest = (MAX_PAYLOAD / (stream.encoding.bytes() * channels)).max(1) as u64;
        let slots = usize::try_from(latency + 2 * largest + block as u64).unwrap_or(usize::MAX);
        Self {
            payload_type: stream.payload_type,
            encoding: stream.encoding,
            channels,
            offset: stream.media_clock_offset,
            latency,
            times: vec![EMPTY; slots],
            samples: vec![0; slots * channels],
            highest: None,
            seen: 0,
            counters: RxCounters::default(),
        }
    }

    /// The declared latency D in samples.
    pub const fn latency(&self) -> u64 {
        self.latency
    }

    /// The counters from the start.
    pub const fn counters(&self) -> RxCounters {
        self.counters
    }

    fn capacity(&self) -> u64 {
        self.times.len() as u64
    }

    /// Takes one datagram in the block that starts at media time `now`.
    /// Puts its frames in the buffer by media time. Returns the margin of
    /// a valid packet: the samples between the output media time of its
    /// first frame and `now`. A negative margin is a late packet.
    pub fn receive(&mut self, datagram: &[u8], now: MediaTime) -> Option<i64> {
        let frame_bytes = self.encoding.bytes() * self.channels;
        let payload = match RtpHeader::parse(datagram) {
            Ok((header, payload))
                if header.payload_type == self.payload_type
                    && !payload.is_empty()
                    && payload.len() % frame_bytes == 0 =>
            {
                self.track(header.sequence);
                Some((header.timestamp, payload))
            }
            _ => None,
        };
        let Some((timestamp, payload)) = payload else {
            self.counters.invalid += 1;
            return None;
        };
        self.counters.received += 1;
        // The first source media time that this block presents.
        let read = now.0.checked_sub(self.latency)?;
        let start = media_time(timestamp, self.offset, MediaTime(read))?.0;
        let margin = start.wrapping_sub(read).cast_signed();
        let frames = (payload.len() / frame_bytes) as u64;
        if start + frames > read + self.capacity() {
            self.counters.early += 1;
            return Some(margin);
        }
        if start < read {
            self.counters.late += 1;
        }
        let capacity = self.capacity();
        for (time, frame) in (start..).zip(payload.chunks_exact(frame_bytes)) {
            if time < read {
                continue;
            }
            let slot = usize::try_from(time % capacity).unwrap_or_default();
            self.times[slot] = time;
            let samples = &mut self.samples[slot * self.channels..][..self.channels];
            for (sample, bytes) in samples
                .iter_mut()
                .zip(frame.chunks_exact(self.encoding.bytes()))
            {
                *sample = self.encoding.decode(bytes);
            }
        }
        Some(margin)
    }

    /// The frame for output media time `time`: the stream's frame at
    /// `time` − D, one sample per channel. `None` when the receiver does
    /// not have it: the caller plays zeros.
    pub fn present(&mut self, time: MediaTime) -> Option<&[i32]> {
        let source = time.0.checked_sub(self.latency)?;
        let slot = usize::try_from(source % self.capacity()).unwrap_or_default();
        if self.times[slot] != source {
            if self.highest.is_some() {
                self.counters.missing += 1;
            }
            return None;
        }
        Some(&self.samples[slot * self.channels..][..self.channels])
    }

    /// Forgets every buffered frame and the sequence, for example after a
    /// step of the caller's timeline. The counters stay.
    pub fn reset(&mut self) {
        self.times.fill(EMPTY);
        self.highest = None;
    }

    /// Counts losses, reorders and duplicates (RFC 3550 appendix A.1,
    /// simplified).
    fn track(&mut self, sequence: u16) {
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.seen = 1;
            return;
        };
        let step = sequence.wrapping_sub(highest).cast_signed();
        if step == 0 {
            self.counters.duplicates += 1;
        } else if (1..=MAX_GAP).contains(&step) {
            self.counters.lost += u64::from(step.unsigned_abs() - 1);
            self.seen = self
                .seen
                .checked_shl(u32::from(step.unsigned_abs()))
                .unwrap_or(0)
                | 1;
            self.highest = Some(sequence);
        } else if (-MAX_MISORDER..0).contains(&step) {
            let bit = 1 << step.unsigned_abs();
            if self.seen & bit == 0 {
                self.seen |= bit;
                self.counters.reordered += 1;
                self.counters.lost = self.counters.lost.saturating_sub(1);
            } else {
                self.counters.duplicates += 1;
            }
        } else {
            self.highest = Some(sequence);
            self.seen = 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, SocketAddrV4};

    use super::*;
    use crate::rtp::HEADER_LEN;
    use crate::sdp::Origin;
    use crate::time::rtp_timestamp;

    const OFFSET: u32 = 963_214_424;
    /// D: 2 ms at 48 kHz.
    const LATENCY: u64 = 96;
    /// The largest block: a Tunnel host cycle.
    const BLOCK: usize = 24;
    /// A block start, near a 32-bit wrap of the RTP timestamp.
    const NOW: u64 = (7 << 32) - 120;

    fn stream(encoding: Encoding) -> StreamDescription {
        StreamDescription {
            origin: Origin {
                username: "-".into(),
                session_id: 1,
                version: 1,
                address: Ipv4Addr::new(10, 0, 0, 1),
            },
            name: "peer".into(),
            destination: SocketAddrV4::new(Ipv4Addr::new(239, 69, 0, 1), 5004),
            ttl: 32,
            payload_type: 97,
            encoding,
            rate: 48_000,
            channels: 2,
            packet_time: PacketTime::Us125,
            reference: None,
            media_clock_offset: OFFSET,
        }
    }

    /// A packet of 6 frames from media time `start`: channel c of frame f
    /// holds `start + f` times (c + 1), as L24.
    fn packet(sequence: u16, start: u64) -> Vec<u8> {
        let mut out = vec![0; HEADER_LEN];
        let header = RtpHeader {
            marker: false,
            payload_type: 97,
            sequence,
            timestamp: rtp_timestamp(MediaTime(start), OFFSET),
            ssrc: 1,
        };
        header.write((&mut out[..HEADER_LEN]).try_into().unwrap());
        for frame in 0..6 {
            for channel in 1..=2 {
                let value = i32::try_from((start + frame) % 4_000_000).unwrap() * channel;
                out.extend_from_slice(&crate::pcm::encode_l24(value));
            }
        }
        out
    }

    fn expected(source: u64) -> [i32; 2] {
        let value = i32::try_from(source % 4_000_000).unwrap();
        [value, 2 * value]
    }

    /// Every frame comes out exactly D after its RTP media time, across
    /// a wrap of the RTP timestamp, with the media clock offset applied.
    #[test]
    fn presents_each_frame_d_after_its_timestamp() {
        let mut receiver = Receiver::new(&stream(Encoding::L24), LATENCY, BLOCK);
        let first = NOW - LATENCY;
        for (sequence, start) in (0..8).map(|k| (k, first + 6 * u64::from(k))) {
            assert_eq!(
                receiver.receive(&packet(sequence, start), MediaTime(NOW)),
                Some((start - first).cast_signed())
            );
        }
        for time in NOW..NOW + 48 {
            assert_eq!(
                receiver.present(MediaTime(time)),
                Some(&expected(time - LATENCY)[..]),
                "{time}"
            );
        }
        assert_eq!(receiver.present(MediaTime(NOW + 48)), None);
        let counters = receiver.counters();
        assert_eq!(
            (counters.received, counters.lost, counters.missing),
            (8, 0, 1)
        );
    }

    /// A late packet keeps only its frames that are still in time; a
    /// packet beyond the buffer is dropped; a gap counts lost; a
    /// reordered packet fills its gap and takes back its loss once; a
    /// repeat of the highest or of an older packet is a duplicate.
    #[test]
    fn late_early_lost_and_reordered() {
        let mut receiver = Receiver::new(&stream(Encoding::L24), LATENCY, BLOCK);
        let read = NOW - LATENCY;
        // Frames read - 3 .. read + 2: three late, three kept.
        assert_eq!(
            receiver.receive(&packet(10, read - 3), MediaTime(NOW)),
            Some(-3)
        );
        assert_eq!(receiver.present(MediaTime(NOW)), Some(&expected(read)[..]));
        assert_eq!(
            receiver.present(MediaTime(NOW + 2)),
            Some(&expected(read + 2)[..])
        );
        assert_eq!(receiver.present(MediaTime(NOW + 3)), None);
        // Far ahead: more than the buffer.
        let early = read + 10_000;
        assert_eq!(
            receiver.receive(&packet(11, early), MediaTime(NOW)),
            Some(10_000)
        );
        // 12 is lost, then 14 comes before 13.
        receiver.receive(&packet(14, read + 24), MediaTime(NOW));
        assert_eq!(receiver.counters().lost, 2);
        receiver.receive(&packet(13, read + 18), MediaTime(NOW));
        receiver.receive(&packet(14, read + 24), MediaTime(NOW));
        // A repeat of an older packet fills no gap.
        receiver.receive(&packet(13, read + 18), MediaTime(NOW));
        let counters = receiver.counters();
        assert_eq!(
            (
                counters.late,
                counters.early,
                counters.lost,
                counters.reordered,
                counters.duplicates
            ),
            (1, 1, 1, 1, 2)
        );
    }

    /// L16 frames become 24-bit samples; other payload types and partial
    /// frames are invalid.
    #[test]
    fn l16_and_invalid_packets() {
        let mut receiver = Receiver::new(&stream(Encoding::L16), LATENCY, BLOCK);
        let read = NOW - LATENCY;
        let mut l16 = packet(1, read)[..HEADER_LEN].to_vec();
        l16.extend_from_slice(&[0x12, 0x34, 0xFE, 0xDC].repeat(6));
        receiver.receive(&l16, MediaTime(NOW));
        assert_eq!(
            receiver.present(MediaTime(NOW + 5)),
            Some(&[0x12_3400, -0x12_400][..])
        );
        let mut other_type = l16.clone();
        other_type[1] = 96;
        receiver.receive(&other_type, MediaTime(NOW));
        receiver.receive(&l16[..l16.len() - 1], MediaTime(NOW));
        receiver.receive(&[0; 4], MediaTime(NOW));
        assert_eq!(receiver.counters().invalid, 3);
        assert_eq!(receiver.counters().received, 1);
    }

    #[test]
    fn minimum_latency_covers_one_packet_and_one_block() {
        assert_eq!(
            minimum_latency(PacketTime::Ms1, SampleRate::Hz48000, BLOCK),
            72
        );
        assert_eq!(
            minimum_latency(PacketTime::Us125, SampleRate::Hz96000, BLOCK),
            36
        );
    }
}
