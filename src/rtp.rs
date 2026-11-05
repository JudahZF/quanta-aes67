//! The RTP fixed header (RFC 3550 section 5.1).
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |V=2|P|X|  CC   |M|     PT      |       sequence number         |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                           timestamp                           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |           synchronization source (SSRC) identifier            |
//! +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//! |            contributing source (CSRC) identifiers             |
//! |                             ....                              |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

/// The length of the fixed header, with no CSRC.
pub const HEADER_LEN: usize = 12;

/// The largest payload that the crate sends or accepts. With the RTP, UDP
/// and IPv4 headers, a packet fits a 1500-byte Ethernet MTU.
pub const MAX_PAYLOAD: usize = 1440;

/// The largest datagram that the crate sends or accepts. A received packet
/// can also carry CSRCs, a header extension and padding.
pub const MAX_DATAGRAM: usize = 1500;

/// The fields of an RTP header that the crate uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RtpHeader {
    /// The marker bit M.
    pub marker: bool,
    /// The payload type PT, 0 to 127.
    pub payload_type: u8,
    /// The sequence number.
    pub sequence: u16,
    /// The timestamp of the first sample.
    pub timestamp: u32,
    /// The synchronization source.
    pub ssrc: u32,
}

/// An RTP packet that the crate cannot read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RtpError {
    /// The datagram ends inside the header, a CSRC list or an extension.
    #[error("the datagram is shorter than its RTP header")]
    Truncated,
    /// The version is not 2.
    #[error("RTP version {0}, not 2")]
    Version(u8),
    /// The padding count is 0 or longer than the payload.
    #[error("the RTP padding count is not valid")]
    Padding,
}

impl RtpHeader {
    /// Reads the header of `datagram`, and returns it with the payload:
    /// the bytes after the CSRC list and the header extension, without the
    /// padding.
    ///
    /// # Errors
    ///
    /// [`RtpError`] when the datagram is not RTP version 2 or is too
    /// short for the lengths in its header.
    pub fn parse(datagram: &[u8]) -> Result<(Self, &[u8]), RtpError> {
        let fixed: &[u8; HEADER_LEN] = datagram.first_chunk().ok_or(RtpError::Truncated)?;
        let version = fixed[0] >> 6;
        if version != 2 {
            return Err(RtpError::Version(version));
        }
        let padding = fixed[0] & 0x20 != 0;
        let extension = fixed[0] & 0x10 != 0;
        let csrc_count = usize::from(fixed[0] & 0x0F);
        let header = Self {
            marker: fixed[1] & 0x80 != 0,
            payload_type: fixed[1] & 0x7F,
            sequence: u16::from_be_bytes([fixed[2], fixed[3]]),
            timestamp: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
            ssrc: u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]),
        };
        let mut start = HEADER_LEN + 4 * csrc_count;
        if extension {
            // 16-bit profile field, then the length in 32-bit words.
            let words = datagram
                .get(start + 2..start + 4)
                .ok_or(RtpError::Truncated)?;
            start += 4 + 4 * usize::from(u16::from_be_bytes([words[0], words[1]]));
        }
        let mut body = datagram.get(start..).ok_or(RtpError::Truncated)?;
        if padding {
            let count = usize::from(*body.last().ok_or(RtpError::Padding)?);
            if count == 0 || count > body.len() {
                return Err(RtpError::Padding);
            }
            body = &body[..body.len() - count];
        }
        Ok((header, body))
    }

    /// Writes the header with no padding, extension or CSRC.
    pub fn write(&self, out: &mut [u8; HEADER_LEN]) {
        out[0] = 2 << 6;
        out[1] = (u8::from(self.marker) << 7) | (self.payload_type & 0x7F);
        out[2..4].copy_from_slice(&self.sequence.to_be_bytes());
        out[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        out[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header built bit by bit from the RFC 3550 section 5.1 layout:
    /// V=2, P=0, X=0, CC=0, M=1, PT=97, sequence 0x1234, timestamp
    /// 0xDEADBEEF, SSRC 0x01020304.
    const PACKET: [u8; 14] = [
        0b1000_0000,
        0b1110_0001,
        0x12,
        0x34,
        0xDE,
        0xAD,
        0xBE,
        0xEF,
        0x01,
        0x02,
        0x03,
        0x04,
        0xAA,
        0xBB,
    ];

    const HEADER: RtpHeader = RtpHeader {
        marker: true,
        payload_type: 97,
        sequence: 0x1234,
        timestamp: 0xDEAD_BEEF,
        ssrc: 0x0102_0304,
    };

    #[test]
    fn reads_and_writes_the_fixed_header() {
        assert_eq!(RtpHeader::parse(&PACKET), Ok((HEADER, &PACKET[12..])));
        let mut out = [0; HEADER_LEN];
        HEADER.write(&mut out);
        assert_eq!(out, PACKET[..12]);
    }

    /// CC, X and P (RFC 3550 sections 5.1 and 5.3.1) move or shorten the
    /// payload: 1 CSRC, a 1-word extension, then 2 payload bytes and 2
    /// bytes of padding.
    #[test]
    fn skips_csrcs_extension_and_padding() {
        let mut packet = vec![0b1011_0001, 97, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
        packet.extend_from_slice(&[9, 9, 9, 9]); // CSRC
        packet.extend_from_slice(&[0xBE, 0xDE, 0, 1, 7, 7, 7, 7]); // extension
        packet.extend_from_slice(&[0x11, 0x22, 0, 2]); // payload, padding
        let (header, payload) = RtpHeader::parse(&packet).unwrap();
        assert_eq!((header.sequence, header.timestamp, header.ssrc), (1, 2, 3));
        assert_eq!(payload, &[0x11, 0x22]);
    }

    #[test]
    fn rejects_what_it_cannot_read() {
        assert_eq!(RtpHeader::parse(&PACKET[..11]), Err(RtpError::Truncated));
        let mut v1 = PACKET;
        v1[0] = 0b0100_0000;
        assert_eq!(RtpHeader::parse(&v1), Err(RtpError::Version(1)));
        let mut csrc = PACKET;
        csrc[0] |= 2;
        assert_eq!(RtpHeader::parse(&csrc), Err(RtpError::Truncated));
        let mut padding = PACKET;
        padding[0] |= 0x20;
        padding[13] = 3;
        assert_eq!(RtpHeader::parse(&padding), Err(RtpError::Padding));
    }
}
