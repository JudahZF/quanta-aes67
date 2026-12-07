//! SAP: the Session Announcement Protocol (RFC 2974), which AES67 devices
//! use to announce their stream descriptions.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | V=1 |A|R|T|E|C|   auth len    |         msg id hash           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! :                originating source (32 or 128 bits)            :
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                    optional authentication data               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                      optional payload type                    |
//! +                                         +-+- - - - - - - - - -+
//! |                                         |0|                   |
//! + - - - - - - - - - - - - - - - - - - - - +-+                   |
//! |                                                               |
//! :                            payload                            :
//! ```
//!
//! To announce a sent stream, write a [`SapMessage`] of kind
//! [`SapKind::Announce`] with the stream's SDP text and
//! [`message_hash`] of that text, to [`SAP_ADDRESS`] at each
//! [`ANNOUNCE_INTERVAL`] and when the text changes. To end it, write the
//! same message with [`SapKind::Delete`].

use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::time::Duration;

/// The SAP group and port for sessions in the administratively scoped
/// range 239.0.0.0/8 that AES67 uses (RFC 2974 section 3).
pub const SAP_ADDRESS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 255), 9875);

/// The interval between two announcements of one session. RFC 2974
/// section 3.1 sets at least 300 s for a 4 kbit/s budget; AES67 devices
/// announce more often so that receivers find streams quickly. 30 s is
/// what many of them use.
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(30);

/// The payload type of an SDP payload.
const SDP_TYPE: &[u8] = b"application/sdp";

/// Announce or delete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SapKind {
    /// The session exists (T = 0).
    Announce,
    /// The session ended (T = 1).
    Delete,
}

/// One SAP message with an SDP payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SapMessage<'a> {
    /// Announce or delete.
    pub kind: SapKind,
    /// The message ID hash. With the origin it identifies one version of
    /// one announcement.
    pub hash: u16,
    /// The originating source: the address of the announcing host.
    pub origin: Ipv4Addr,
    /// The session description.
    pub sdp: &'a str,
}

/// A SAP message that the crate cannot read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SapError {
    /// The datagram ends inside the header.
    #[error("the datagram is shorter than its SAP header")]
    Truncated,
    /// The version is not 1.
    #[error("SAP version {0}, not 1")]
    Version(u8),
    /// The origin is IPv6; the crate uses IPv4 only.
    #[error("the SAP origin is IPv6")]
    Ipv6,
    /// The payload is encrypted or compressed.
    #[error("the SAP payload is encrypted or compressed")]
    Encoded,
    /// The payload is not SDP, or not UTF-8.
    #[error("the SAP payload is not an SDP text")]
    NotSdp,
}

impl<'a> SapMessage<'a> {
    /// Reads a SAP datagram.
    ///
    /// # Errors
    ///
    /// [`SapError`] when it is not a SAP version 1 message with a plain
    /// SDP payload from an IPv4 origin.
    pub fn parse(datagram: &'a [u8]) -> Result<Self, SapError> {
        let [flags, auth_len, hash_high, hash_low, rest @ ..] = datagram else {
            return Err(SapError::Truncated);
        };
        let version = flags >> 5;
        if version != 1 {
            return Err(SapError::Version(version));
        }
        if flags & 0x10 != 0 {
            return Err(SapError::Ipv6);
        }
        if flags & 0x03 != 0 {
            return Err(SapError::Encoded);
        }
        let (origin, rest) = rest.split_first_chunk::<4>().ok_or(SapError::Truncated)?;
        let payload = rest
            .get(4 * usize::from(*auth_len)..)
            .ok_or(SapError::Truncated)?;
        // RFC 2974 section 5: with no payload type, the payload is SDP; it
        // then starts with "v=0".
        let payload = if payload.starts_with(b"v=0") {
            payload
        } else {
            let end = payload
                .iter()
                .position(|&byte| byte == 0)
                .ok_or(SapError::NotSdp)?;
            if &payload[..end] != SDP_TYPE {
                return Err(SapError::NotSdp);
            }
            &payload[end + 1..]
        };
        Ok(Self {
            kind: if flags & 0x04 == 0 {
                SapKind::Announce
            } else {
                SapKind::Delete
            },
            hash: u16::from_be_bytes([*hash_high, *hash_low]),
            origin: Ipv4Addr::from(*origin),
            sdp: core::str::from_utf8(payload).map_err(|_| SapError::NotSdp)?,
        })
    }

    /// Writes the message with no authentication data and with the
    /// payload type `application/sdp`.
    pub fn write(&self, out: &mut Vec<u8>) {
        let flags = match self.kind {
            SapKind::Announce => 0x20,
            SapKind::Delete => 0x24,
        };
        out.clear();
        out.extend_from_slice(&[flags, 0]);
        out.extend_from_slice(&self.hash.to_be_bytes());
        out.extend_from_slice(&self.origin.octets());
        out.extend_from_slice(SDP_TYPE);
        out.push(0);
        out.extend_from_slice(self.sdp.as_bytes());
    }
}

/// A message ID hash for `sdp`: FNV-1a over its bytes, folded to 16
/// bits. A changed description gets a different hash (RFC 2974 section
/// 5 requires a change), except for rare collisions.
pub fn message_hash(sdp: &str) -> u16 {
    let hash = sdp.bytes().fold(0x811C_9DC5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    let [a, b, c, d] = hash.to_be_bytes();
    u16::from_be_bytes([a ^ c, b ^ d])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\ns=x\r\n";

    /// An announcement built bit by bit from the RFC 2974 section 5
    /// layout: V=1, A=0, R=0, T=0, E=0, C=0, auth len 0, hash 0xBEEF,
    /// origin 192.0.2.5, payload type `application/sdp`.
    #[test]
    fn writes_and_reads_an_announcement() {
        let message = SapMessage {
            kind: SapKind::Announce,
            hash: 0xBEEF,
            origin: Ipv4Addr::new(192, 0, 2, 5),
            sdp: SDP,
        };
        let mut bytes = Vec::new();
        message.write(&mut bytes);
        let mut expected = vec![0b0010_0000, 0, 0xBE, 0xEF, 192, 0, 2, 5];
        expected.extend_from_slice(b"application/sdp\0v=0\r\ns=x\r\n");
        assert_eq!(bytes, expected);
        assert_eq!(SapMessage::parse(&bytes), Ok(message));

        let delete = SapMessage {
            kind: SapKind::Delete,
            ..message
        };
        delete.write(&mut bytes);
        assert_eq!(bytes[0], 0b0010_0100);
        assert_eq!(SapMessage::parse(&bytes), Ok(delete));
    }

    /// RFC 2974 section 5: authentication data (auth len in 32-bit words)
    /// is skipped, and a payload with no payload type is SDP.
    #[test]
    fn skips_authentication_and_reads_a_bare_payload() {
        let mut bytes = vec![0x20, 1, 0, 7, 10, 0, 0, 1, 0xA, 0xB, 0xC, 0xD];
        bytes.extend_from_slice(SDP.as_bytes());
        let message = SapMessage::parse(&bytes).unwrap();
        assert_eq!((message.hash, message.sdp), (7, SDP));
    }

    #[test]
    fn refusals() {
        let header = |flags: u8| {
            let mut bytes = vec![flags, 0, 0, 0, 10, 0, 0, 1];
            bytes.extend_from_slice(SDP.as_bytes());
            SapMessage::parse(&bytes).map(|_| ())
        };
        assert_eq!(header(0x00), Err(SapError::Version(0)));
        assert_eq!(header(0x30), Err(SapError::Ipv6));
        assert_eq!(header(0x22), Err(SapError::Encoded));
        assert_eq!(header(0x21), Err(SapError::Encoded));
        assert_eq!(SapMessage::parse(&[0x20, 0, 0]), Err(SapError::Truncated));
        let mut other = vec![0x20, 0, 0, 0, 10, 0, 0, 1];
        other.extend_from_slice(b"text/plain\0hello");
        assert_eq!(SapMessage::parse(&other), Err(SapError::NotSdp));
    }

    #[test]
    fn hash_changes_with_the_description() {
        assert_ne!(
            message_hash("v=0\r\no=- 1 1"),
            message_hash("v=0\r\no=- 1 2")
        );
    }
}
