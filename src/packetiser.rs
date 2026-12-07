//! One sent AES67 stream: blocks of frames in, RTP L24 packets out.
//!
//! The caller gives the packetiser the frames of each block: B frames
//! from media time c, for example a Tunnel host cycle (Tunnel 09 PROF-38
//! step 3) or an engine block. The packetiser collects them into packets
//! of one packet time P. Packet k holds the frames with media times k × P
//! to k × P + P − 1, and its RTP timestamp is the media time of its first
//! frame with media clock offset 0 (`a=mediaclk:direct=0`).
//!
//! # Latency
//!
//! A frame's RTP timestamp is the media time of the block that gives it
//! to the packetiser. The packet leaves when its last frame is given, so
//! at most P − 1 samples after its timestamp, plus the time that the host
//! takes to send. The AES67 receiver's link offset must cover that: the
//! caller declares P as its added latency.

use alloc::vec;
use alloc::vec::Vec;

use crate::pcm::encode_l24;
use crate::rtp::{HEADER_LEN, MAX_PAYLOAD, RtpHeader};
use crate::time::{MediaTime, PacketTime, SampleRate, rtp_timestamp};

/// The payload of one packet is larger than [`MAX_PAYLOAD`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{channels} channels of L24 at {packet_time} and {} Hz need {bytes} bytes per packet; the limit is {MAX_PAYLOAD}",
    rate.hz()
)]
pub struct PayloadTooLarge {
    /// The channels of the stream.
    pub channels: u16,
    /// The packet time of the stream.
    pub packet_time: PacketTime,
    /// The sample rate.
    pub rate: SampleRate,
    /// The payload bytes that one packet needs.
    pub bytes: usize,
}

/// Checks that one L24 packet of `channels` channels at `packet_time` and
/// `rate` fits [`MAX_PAYLOAD`].
///
/// # Errors
///
/// [`PayloadTooLarge`] when it does not.
pub fn check_payload(
    channels: u16,
    packet_time: PacketTime,
    rate: SampleRate,
) -> Result<(), PayloadTooLarge> {
    let bytes = 3 * usize::from(channels) * packet_time.frames(rate);
    if bytes <= MAX_PAYLOAD {
        Ok(())
    } else {
        Err(PayloadTooLarge {
            channels,
            packet_time,
            rate,
            bytes,
        })
    }
}

/// The counters of one sent stream, from its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxCounters {
    /// Packets sent.
    pub packets: u64,
    /// Frames of partial packets that a gap in the blocks cut off.
    pub dropped: u64,
}

/// The send state of one AES67 stream.
#[derive(Clone, Debug)]
pub struct Packetiser {
    channels: usize,
    packet_time: PacketTime,
    /// Frames per packet; 0 until [`Packetiser::start`].
    frames: usize,
    header: RtpHeader,
    /// The media time of the first frame of the packet being filled.
    first: u64,
    /// The frames in the packet being filled.
    filled: usize,
    /// The packet being filled: header, then payload.
    datagram: Vec<u8>,
    counters: TxCounters,
}

impl Packetiser {
    /// A packetiser for `channels` channels, with the RTP payload type,
    /// SSRC and first sequence number. Allocates the largest packet, so
    /// that the other methods do not allocate.
    ///
    /// # Panics
    ///
    /// When `channels` is 0.
    pub fn new(
        channels: u16,
        packet_time: PacketTime,
        payload_type: u8,
        ssrc: u32,
        sequence: u16,
    ) -> Self {
        assert_ne!(channels, 0, "an AES67 stream has at least one channel");
        let channels = usize::from(channels);
        let largest = 3 * channels * packet_time.frames(SampleRate::Hz96000);
        Self {
            channels,
            packet_time,
            frames: 0,
            header: RtpHeader {
                marker: true,
                payload_type,
                sequence,
                timestamp: 0,
                ssrc,
            },
            first: 0,
            filled: 0,
            datagram: vec![0; HEADER_LEN + largest],
            counters: TxCounters::default(),
        }
    }

    /// Starts sending at the sample rate `rate`.
    ///
    /// # Errors
    ///
    /// [`PayloadTooLarge`]: the packetiser stays stopped.
    pub fn start(&mut self, rate: SampleRate) -> Result<(), PayloadTooLarge> {
        self.frames = 0;
        check_payload(
            u16::try_from(self.channels).unwrap_or(u16::MAX),
            self.packet_time,
            rate,
        )?;
        self.frames = self.packet_time.frames(rate);
        self.reset();
        Ok(())
    }

    /// The counters from the start.
    pub const fn counters(&self) -> TxCounters {
        self.counters
    }

    /// Takes the frames of one block: `interleaved` holds whole frames,
    /// one sample per channel, from media time `time`. Calls `send` with
    /// each packet that they complete. Waits for the first packet
    /// boundary after a start or a gap.
    pub fn push(&mut self, time: MediaTime, interleaved: &[i32], mut send: impl FnMut(&[u8])) {
        if self.frames == 0 {
            return;
        }
        for (frame, time) in interleaved.chunks_exact(self.channels).zip(time.0..) {
            if self.filled > 0 && time != self.first + self.filled as u64 {
                self.counters.dropped += self.filled as u64;
                self.filled = 0;
            }
            if self.filled == 0 {
                if time % self.frames as u64 != 0 {
                    continue;
                }
                self.first = time;
            }
            let at = HEADER_LEN + 3 * self.channels * self.filled;
            let bytes = self.datagram[at..].chunks_exact_mut(3);
            for (sample, bytes) in frame.iter().zip(bytes) {
                bytes.copy_from_slice(&encode_l24(*sample));
            }
            self.filled += 1;
            if self.filled == self.frames {
                self.header.timestamp = rtp_timestamp(MediaTime(self.first), 0);
                let (header, _) = self
                    .datagram
                    .split_first_chunk_mut()
                    .unwrap_or_else(|| unreachable!());
                self.header.write(header);
                send(&self.datagram[..HEADER_LEN + 3 * self.channels * self.frames]);
                self.header.sequence = self.header.sequence.wrapping_add(1);
                self.header.marker = false;
                self.counters.packets += 1;
                self.filled = 0;
            }
        }
    }

    /// Drops the partial packet, for example after a step of the caller's
    /// timeline. The next packet has the marker bit: the start of a
    /// talkspurt (RFC 3551 section 4.1).
    pub fn reset(&mut self) {
        self.filled = 0;
        self.header.marker = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Frames of two channels from media time `start`: channel c of frame
    /// f holds (start + f) × 10 + c.
    fn frames(start: u64, count: u64) -> Vec<i32> {
        (start..start + count)
            .flat_map(|time| {
                [0, 1].map(|channel| i32::try_from(time * 10 % 4_000_000).unwrap() + channel)
            })
            .collect()
    }

    /// 125 µs at 48 kHz (6 frames) from 12-frame cycles. The first cycle
    /// starts mid-packet, so its first frames wait for a boundary.
    /// Each packet has consecutive sequence numbers, the media time of
    /// its first frame as timestamp, and its frames as L24.
    #[test]
    fn cycles_become_aligned_packets() {
        let mut packetiser = Packetiser::new(2, PacketTime::Us125, 97, 0xABCD, u16::MAX);
        packetiser.start(SampleRate::Hz48000).unwrap();
        let base = (1 << 32) - 7;
        let mut sent = Vec::new();
        for cycle in 0..3 {
            let time = base + 12 * cycle;
            packetiser.push(MediaTime(time), &frames(time, 12), |packet| {
                sent.push(packet.to_vec());
            });
        }
        // Multiples of 6 from 2^32 - 4, across the wrap of the timestamp.
        assert_eq!(sent.len(), 5);
        for (k, packet) in (0..).zip(&sent) {
            let (header, payload) = RtpHeader::parse(packet).unwrap();
            let first: u64 = (1 << 32) - 4 + 6 * k;
            assert_eq!(header.timestamp, rtp_timestamp(MediaTime(first), 0));
            assert_eq!(
                header.sequence,
                u16::MAX.wrapping_add(u16::try_from(k).unwrap())
            );
            assert_eq!(
                (header.payload_type, header.ssrc, header.marker),
                (97, 0xABCD, k == 0)
            );
            let samples: Vec<i32> = payload
                .chunks_exact(3)
                .map(|b| crate::pcm::Encoding::L24.decode(b))
                .collect();
            assert_eq!(samples, frames(first, 6));
        }
        assert_eq!(
            packetiser.counters(),
            TxCounters {
                packets: 5,
                dropped: 0
            }
        );
    }

    /// 1 ms (48 frames) from 24-frame cycles; a skipped cycle cuts the
    /// partial packet, and sending starts again at the next boundary.
    #[test]
    fn a_gap_drops_the_partial_packet() {
        let mut packetiser = Packetiser::new(2, PacketTime::Ms1, 97, 1, 0);
        packetiser.start(SampleRate::Hz48000).unwrap();
        let mut timestamps = Vec::new();
        for time in [480, 504, 528, 576, 600, 624] {
            packetiser.push(MediaTime(time), &frames(time, 24), |packet| {
                timestamps.push(RtpHeader::parse(packet).unwrap().0.timestamp);
            });
        }
        assert_eq!(timestamps, [480, 576]);
        assert_eq!(
            packetiser.counters(),
            TxCounters {
                packets: 2,
                dropped: 24
            }
        );
    }

    /// 8 channels at 1 ms fit at 48 kHz (1152 bytes) but not at 96 kHz
    /// (2304 bytes): the packetiser stays stopped and sends nothing.
    #[test]
    fn refuses_payloads_over_the_limit() {
        assert_eq!(
            check_payload(8, PacketTime::Ms1, SampleRate::Hz48000),
            Ok(())
        );
        let mut packetiser = Packetiser::new(8, PacketTime::Ms1, 97, 1, 0);
        let error = packetiser.start(SampleRate::Hz96000).unwrap_err();
        assert_eq!(error.bytes, 2304);
        let mut sent = 0;
        packetiser.push(MediaTime(0), &[0; 8 * 96], |_| sent += 1);
        assert_eq!(sent, 0);
    }
}
