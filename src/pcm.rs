//! Linear PCM payloads: L16 (RFC 3551 section 4.5.11) and L24 (RFC 3190
//! section 4). Samples are two's complement, most significant byte first,
//! and the channels of one sample instant are next to each other.
//!
//! The crate holds samples as `i32` values in the 24-bit range, as Tunnel
//! does (Tunnel 01 WIRE-12). An L16 sample becomes the 16 high bits of a
//! 24-bit sample, so L16 to 24 bits is exact.

use core::fmt;
use core::str::FromStr;

/// A linear PCM encoding of AES67.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// 16-bit samples.
    L16,
    /// 24-bit samples.
    L24,
}

impl Encoding {
    /// Bytes per sample: 2 or 3.
    pub const fn bytes(self) -> usize {
        match self {
            Self::L16 => 2,
            Self::L24 => 3,
        }
    }

    /// Reads one sample from the first [`Encoding::bytes`] bytes of
    /// `bytes` as a 24-bit value. Returns 0 when `bytes` is too short.
    pub fn decode(self, bytes: &[u8]) -> i32 {
        match (self, bytes) {
            (Self::L16, [high, low, ..]) => i32::from(i16::from_be_bytes([*high, *low])) << 8,
            // The arithmetic shift extends the sign of the top byte.
            (Self::L24, [high, middle, low, ..]) => {
                i32::from_be_bytes([*high, *middle, *low, 0]) >> 8
            }
            _ => 0,
        }
    }
}

/// Writes a 24-bit sample as three L24 bytes.
pub fn encode_l24(sample: i32) -> [u8; 3] {
    let [high, middle, low, _] = (sample << 8).to_be_bytes();
    [high, middle, low]
}

impl fmt::Display for Encoding {
    /// The SDP encoding name (RFC 4566 `a=rtpmap`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::L16 => "L16",
            Self::L24 => "L24",
        })
    }
}

impl FromStr for Encoding {
    type Err = ();

    /// Reads an SDP encoding name. Encoding names are not case sensitive
    /// (RFC 4855 section 3).
    fn from_str(name: &str) -> Result<Self, ()> {
        if name.eq_ignore_ascii_case("L16") {
            Ok(Self::L16)
        } else if name.eq_ignore_ascii_case("L24") {
            Ok(Self::L24)
        } else {
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limits and signs of both encodings, byte by byte.
    #[test]
    fn decodes_the_full_range() {
        let l24 = [
            ([0x7F, 0xFF, 0xFF], 8_388_607),
            ([0x80, 0x00, 0x00], -8_388_608),
            ([0xFF, 0xFF, 0xFF], -1),
            ([0x01, 0x02, 0x03], 0x01_0203),
        ];
        for (bytes, sample) in l24 {
            assert_eq!(Encoding::L24.decode(&bytes), sample, "{bytes:02x?}");
            assert_eq!(encode_l24(sample), bytes);
        }
        assert_eq!(Encoding::L16.decode(&[0x7F, 0xFF]), 0x7F_FF00);
        assert_eq!(Encoding::L16.decode(&[0x80, 0x00]), -8_388_608);
        assert_eq!(Encoding::L16.decode(&[0xFF, 0xFF]), -256);
        assert_eq!(Encoding::L24.decode(&[0x7F]), 0);
    }

    #[test]
    fn names() {
        assert_eq!("l24".parse(), Ok(Encoding::L24));
        assert_eq!("L16".parse(), Ok(Encoding::L16));
        assert_eq!("L20".parse::<Encoding>(), Err(()));
        assert_eq!(Encoding::L24.to_string(), "L24");
    }
}
