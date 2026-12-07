//! Media time, sample rates, RTP timestamps on the media timeline, and
//! AES67 packet times.
//!
//! Media time m counts samples since the PTP epoch at the sample rate. An
//! AES67 stream with the RFC 7273 media clock `a=mediaclk:direct=<offset>`
//! on the same PTP timeline has RTP timestamp (m + offset) mod 2^32 for
//! the sample at m. The [`packetiser`](crate::packetiser) sends with
//! offset 0, so its RTP timestamps are the low 32 bits of the media time.
//!
//! Tunnel media time has the same definition (Tunnel 02-timing section
//! 2.2), so a Tunnel caller converts with `MediaTime(tunnel_time.0)`.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

/// A media time: samples since the PTP epoch at the sample rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MediaTime(pub u64);

/// A sample rate that the crate sends and receives at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SampleRate {
    /// 48 kHz: the AES67 mandatory rate.
    Hz48000,
    /// 96 kHz.
    Hz96000,
}

impl SampleRate {
    /// The rate in samples per second.
    pub const fn hz(self) -> u32 {
        match self {
            Self::Hz48000 => 48_000,
            Self::Hz96000 => 96_000,
        }
    }

    /// The rate of `hz` samples per second. `None` for other rates.
    pub const fn from_hz(hz: u32) -> Option<Self> {
        match hz {
            48_000 => Some(Self::Hz48000),
            96_000 => Some(Self::Hz96000),
            _ => None,
        }
    }
}

/// The RTP timestamp of the sample at media time `media`, for a stream
/// with media clock offset `offset`.
pub fn rtp_timestamp(media: MediaTime, offset: u32) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an RTP timestamp is the media time mod 2^32"
    )]
    let low = media.0 as u32;
    low.wrapping_add(offset)
}

/// The media time of RTP timestamp `timestamp`: of all the media times
/// with this timestamp, the one nearest to `near`. `None` when it is
/// outside the 64-bit range.
pub fn media_time(timestamp: u32, offset: u32, near: MediaTime) -> Option<MediaTime> {
    let distance = timestamp.wrapping_sub(rtp_timestamp(near, offset));
    #[expect(
        clippy::cast_possible_wrap,
        reason = "the signed distance mod 2^32 picks the nearest media time"
    )]
    let distance = i64::from(distance as i32);
    near.0.checked_add_signed(distance).map(MediaTime)
}

/// An AES67 packet time that the crate supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketTime {
    /// 1 ms: the AES67 mandatory packet time.
    Ms1,
    /// 125 µs.
    Us125,
}

impl PacketTime {
    /// The frames of one packet at `rate`: 48 or 96 for 1 ms, 6 or 12 for
    /// 125 µs.
    pub const fn frames(self, rate: SampleRate) -> usize {
        let per_second = match self {
            Self::Ms1 => 1_000,
            Self::Us125 => 8_000,
        };
        (rate.hz() / per_second) as usize
    }

    /// The packet time.
    pub const fn duration(self) -> Duration {
        match self {
            Self::Ms1 => Duration::from_millis(1),
            Self::Us125 => Duration::from_micros(125),
        }
    }

    /// The value of `a=ptime` (RFC 4566): milliseconds.
    pub const fn sdp_value(self) -> &'static str {
        match self {
            Self::Ms1 => "1",
            Self::Us125 => "0.125",
        }
    }

    /// Reads an `a=ptime` value. `0.12` is the value that some devices
    /// write for 125 µs.
    pub fn from_sdp(value: &str) -> Option<Self> {
        match value.trim() {
            "1" | "1.0" | "1.00" | "1.000" => Some(Self::Ms1),
            "0.125" | "0.12" => Some(Self::Us125),
            _ => None,
        }
    }
}

impl fmt::Display for PacketTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ms1 => "1ms",
            Self::Us125 => "125us",
        })
    }
}

/// The text of a packet time is not `1ms` or `125us`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("packet time {0:?} is not supported: use \"1ms\" or \"125us\"")]
pub struct PacketTimeError(pub String);

impl FromStr for PacketTime {
    type Err = PacketTimeError;

    /// Reads `1ms` or `125us` (also `125µs`), as configuration files
    /// write them.
    fn from_str(text: &str) -> Result<Self, PacketTimeError> {
        match text.trim() {
            "1ms" => Ok(Self::Ms1),
            "125us" | "125µs" => Ok(Self::Us125),
            other => Err(PacketTimeError(other.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Media time 85 920 000 000 000 at 48 kHz is PTP time
    /// (1 790 000 000 s, 0 ns), the example of Tunnel 02-timing section
    /// 2.3. With offset 0 its RTP timestamp is that value mod 2^32.
    #[test]
    fn rtp_timestamp_is_the_media_time_mod_2_32() {
        let media = MediaTime(85_920_000_000_000);
        assert_eq!(rtp_timestamp(media, 0), 0xCF14_4000);
        // A stream with a media clock offset.
        assert_eq!(
            rtp_timestamp(media, 963_214_424),
            0xCF14_4000_u32.wrapping_add(963_214_424)
        );
    }

    /// The nearest media time, across a 32-bit wrap in both directions,
    /// with an offset.
    #[test]
    fn media_time_unwraps_near_a_reference() {
        let near = MediaTime((5 << 32) + 10);
        for (distance, offset) in [(0_i64, 0), (-20, 7), (100, u32::MAX), (-(1 << 31), 3)] {
            let media = MediaTime(near.0.checked_add_signed(distance).unwrap());
            let timestamp = rtp_timestamp(media, offset);
            assert_eq!(
                media_time(timestamp, offset, near),
                Some(media),
                "{distance}"
            );
        }
        assert_eq!(media_time(u32::MAX, 0, MediaTime(0)), None);
    }

    #[test]
    fn packet_times() {
        assert_eq!(PacketTime::Ms1.frames(SampleRate::Hz48000), 48);
        assert_eq!(PacketTime::Ms1.frames(SampleRate::Hz96000), 96);
        assert_eq!(PacketTime::Us125.frames(SampleRate::Hz48000), 6);
        assert_eq!(PacketTime::Us125.frames(SampleRate::Hz96000), 12);
        assert_eq!(SampleRate::from_hz(96_000), Some(SampleRate::Hz96000));
        assert_eq!(SampleRate::from_hz(44_100), None);
        assert_eq!(PacketTime::from_sdp("0.12"), Some(PacketTime::Us125));
        assert_eq!(PacketTime::from_sdp("0.25"), None);
        assert_eq!("125us".parse(), Ok(PacketTime::Us125));
        assert!("2ms".parse::<PacketTime>().is_err());
    }
}
