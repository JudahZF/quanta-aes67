//! The AES67 subset of SDP (RFC 4566), with the RFC 7273 clock
//! attributes `a=ts-refclk` and `a=mediaclk`.
//!
//! A [`StreamDescription`] is one session with one audio stream: the form
//! that AES67 devices announce. [`StreamDescription::parse`] reads the
//! first `m=audio` section of a description and ignores other media
//! sections and attributes that the crate does not use. For a sent
//! stream, make a [`StreamDescription`] and write it with its
//! [`Display`](fmt::Display) implementation (`to_string`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::num::NonZeroU16;

use crate::pcm::Encoding;
use crate::time::PacketTime;

/// A PTP clock identity (EUI-64), as `a=ts-refclk` writes it:
/// `39-A7-94-FF-FE-07-CB-D0`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClockIdentity(pub [u8; 8]);

impl fmt::Display for ClockIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("-")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for ClockIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClockIdentity({self})")
    }
}

impl ClockIdentity {
    fn parse(text: &str) -> Option<Self> {
        let mut bytes = [0; 8];
        let mut parts = text.split('-');
        for byte in &mut bytes {
            let part = parts.next().filter(|part| part.len() == 2)?;
            *byte = u8::from_str_radix(part, 16).ok()?;
        }
        parts.next().is_none().then_some(Self(bytes))
    }
}

/// The PTP reference clock of `a=ts-refclk:ptp=IEEE1588-2008:<gm>:<domain>`
/// (RFC 7273 section 4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PtpReference {
    /// The grandmaster clock identity; `None` for `traceable`.
    pub grandmaster: Option<ClockIdentity>,
    /// The PTP domain.
    pub domain: u8,
}

impl PtpReference {
    /// Reads the value after `ptp=`. Accepts every IEEE 1588 version name.
    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.split(':');
        parts
            .next()
            .filter(|version| version.starts_with("IEEE1588-"))?;
        let grandmaster = match parts.next()? {
            "traceable" => None,
            identity => Some(ClockIdentity::parse(identity)?),
        };
        let domain = parts.next().map_or(Some(0), |domain| domain.parse().ok())?;
        parts.next().is_none().then_some(Self {
            grandmaster,
            domain,
        })
    }
}

/// The origin line `o=` (RFC 4566 section 5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The user name; `-` when there is none.
    pub username: String,
    /// The session ID.
    pub session_id: u64,
    /// The session version. It increases when the description changes.
    pub version: u64,
    /// The unicast address of the host that made the session.
    pub address: Ipv4Addr,
}

/// One AES67 audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamDescription {
    /// `o=`.
    pub origin: Origin,
    /// `s=`: the session name. Receivers find a stream by this name.
    pub name: String,
    /// The multicast group of `c=` and the port of `m=`.
    pub destination: SocketAddrV4,
    /// The TTL of `c=`.
    pub ttl: u8,
    /// The RTP payload type of `m=` and `a=rtpmap`.
    pub payload_type: u8,
    /// The encoding of `a=rtpmap`.
    pub encoding: Encoding,
    /// The clock rate of `a=rtpmap`: the sample rate.
    pub rate: u32,
    /// The channels of `a=rtpmap`; 1 when not given.
    pub channels: NonZeroU16,
    /// `a=ptime`.
    pub packet_time: PacketTime,
    /// `a=ts-refclk:ptp=...`, when it names a PTP clock.
    pub reference: Option<PtpReference>,
    /// The offset of `a=mediaclk:direct=<offset>`.
    pub media_clock_offset: u32,
}

/// A session description that the crate cannot use. Each error names the
/// line or the value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SdpError {
    /// A required line is missing.
    #[error("the session description has no {0} line")]
    Missing(&'static str),
    /// A line has a value that the crate cannot read.
    #[error("cannot read the SDP line {0:?}")]
    Line(String),
    /// The description has no `m=audio` section with RTP/AVP.
    #[error("the session description has no m=audio section with RTP/AVP")]
    NoAudio,
    /// The connection address is not an IPv4 multicast group.
    #[error("the connection address {0} is not IPv4 multicast")]
    NotMulticast(Ipv4Addr),
    /// The encoding is not L16 or L24.
    #[error("encoding {0:?} is not supported: only L16 and L24")]
    Encoding(String),
    /// The packet time is not 1 ms or 125 µs.
    #[error("packet time {0} ms is not supported: only 1 ms and 0.125 ms")]
    PacketTime(String),
}

impl StreamDescription {
    /// Reads the first audio stream of a session description. Lines end
    /// with CRLF or LF.
    ///
    /// # Errors
    ///
    /// [`SdpError`] when the description has no usable audio stream.
    pub fn parse(text: &str) -> Result<Self, SdpError> {
        let mut parsed = Parsed::default();
        // Media section: None before the first m=, Some(true) in the
        // chosen audio section, Some(false) in any other.
        let mut section: Option<bool> = None;
        for line in text
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.is_empty())
        {
            let (kind, value) = line
                .split_once('=')
                .filter(|(kind, _)| kind.len() == 1)
                .ok_or_else(|| SdpError::Line(line.into()))?;
            let bad = || SdpError::Line(line.into());
            match kind {
                "v" if value != "0" => return Err(bad()),
                "o" if section.is_none() => {
                    parsed.origin = Some(parse_origin(value).ok_or_else(bad)?);
                }
                "s" if section.is_none() => parsed.name = Some(value.into()),
                "m" => {
                    let audio = parsed.media.is_none() && value.starts_with("audio ");
                    if audio {
                        parsed.media = Some(parse_media(value).ok_or_else(bad)?);
                    }
                    section = Some(audio);
                }
                "c" if section != Some(false) => {
                    parsed.connection = Some(parse_connection(value).ok_or_else(bad)?);
                }
                "a" if section != Some(false) => parsed.attribute(value).ok_or_else(bad)?,
                _ => {}
            }
        }
        parsed.finish()
    }
}

/// The values of a description as [`StreamDescription::parse`] finds
/// them.
#[derive(Default)]
struct Parsed<'a> {
    origin: Option<Origin>,
    name: Option<String>,
    connection: Option<(Ipv4Addr, u8)>,
    /// The port and the first payload type of `m=audio`.
    media: Option<(u16, u8)>,
    /// Every `a=rtpmap`: payload type and value.
    rtpmaps: Vec<(u8, &'a str)>,
    packet_time: Option<&'a str>,
    reference: Option<PtpReference>,
    media_clock_offset: Option<u32>,
}

impl<'a> Parsed<'a> {
    /// Takes one `a=` value. `None` when a used attribute cannot be read.
    fn attribute(&mut self, value: &'a str) -> Option<()> {
        let (name, value) = value.split_once(':').unwrap_or((value, ""));
        match name {
            "rtpmap" => {
                let (payload_type, map) = value.split_once(' ')?;
                self.rtpmaps.push((payload_type.parse().ok()?, map.trim()));
            }
            "ptime" => self.packet_time = Some(value),
            "ts-refclk" => {
                // Other clock sources (ntp=, local) are not PTP references.
                if let Some(ptp) = value.strip_prefix("ptp=") {
                    self.reference = Some(PtpReference::parse(ptp)?);
                }
            }
            "mediaclk" => {
                let direct = value.strip_prefix("direct=")?;
                let offset = direct.split(' ').next()?;
                self.media_clock_offset = Some(offset.parse().ok()?);
            }
            _ => {}
        }
        Some(())
    }

    fn finish(self) -> Result<StreamDescription, SdpError> {
        let (port, payload_type) = self.media.ok_or(SdpError::NoAudio)?;
        let (group, ttl) = self.connection.ok_or(SdpError::Missing("c="))?;
        if !group.is_multicast() {
            return Err(SdpError::NotMulticast(group));
        }
        let map = self
            .rtpmaps
            .iter()
            .find(|(number, _)| *number == payload_type)
            .map(|(_, map)| *map)
            .ok_or(SdpError::Missing("a=rtpmap for the payload type"))?;
        let mut parts = map.split('/');
        let encoding_name = parts.next().unwrap_or_default();
        let encoding = encoding_name
            .parse()
            .map_err(|()| SdpError::Encoding(encoding_name.into()))?;
        let bad_map = || SdpError::Line(format!("a=rtpmap:{payload_type} {map}"));
        let rate = parts
            .next()
            .and_then(|rate| rate.parse().ok())
            .ok_or_else(bad_map)?;
        let channels = match parts.next() {
            Some(channels) => channels.parse().map_err(|_| bad_map())?,
            None => NonZeroU16::MIN,
        };
        let packet_time = self.packet_time.ok_or(SdpError::Missing("a=ptime"))?;
        let packet_time = PacketTime::from_sdp(packet_time)
            .ok_or_else(|| SdpError::PacketTime(packet_time.trim().into()))?;
        Ok(StreamDescription {
            origin: self.origin.ok_or(SdpError::Missing("o="))?,
            name: self.name.ok_or(SdpError::Missing("s="))?,
            destination: SocketAddrV4::new(group, port),
            ttl,
            payload_type,
            encoding,
            rate,
            channels,
            packet_time,
            reference: self.reference,
            media_clock_offset: self
                .media_clock_offset
                .ok_or(SdpError::Missing("a=mediaclk:direct"))?,
        })
    }
}

/// `<username> <sess-id> <sess-version> IN IP4 <unicast-address>`.
fn parse_origin(value: &str) -> Option<Origin> {
    let mut parts = value.split_whitespace();
    let origin = Origin {
        username: parts.next()?.into(),
        session_id: parts.next()?.parse().ok()?,
        version: parts.next()?.parse().ok()?,
        address: {
            (parts.next()? == "IN" && parts.next()? == "IP4").then_some(())?;
            parts.next()?.parse().ok()?
        },
    };
    parts.next().is_none().then_some(origin)
}

/// `IN IP4 <group>/<ttl>[/<count>]`. A count above 1 is not one stream.
fn parse_connection(value: &str) -> Option<(Ipv4Addr, u8)> {
    let address = value.strip_prefix("IN IP4 ")?.trim();
    let mut parts = address.split('/');
    let group: Ipv4Addr = parts.next()?.parse().ok()?;
    let ttl = match parts.next() {
        Some(ttl) => ttl.parse().ok()?,
        // A unicast address has no TTL; finish() rejects it.
        None if !group.is_multicast() => 0,
        None => return None,
    };
    match parts.next() {
        None | Some("1") => Some((group, ttl)),
        Some(_) => None,
    }
}

/// `audio <port> RTP/AVP <fmt> ...`: the port and the first format.
fn parse_media(value: &str) -> Option<(u16, u8)> {
    let mut parts = value.split_whitespace().skip(1);
    let port = parts.next()?.parse().ok()?;
    (parts.next()? == "RTP/AVP").then_some(())?;
    Some((port, parts.next()?.parse().ok()?))
}

impl fmt::Display for StreamDescription {
    /// Writes the description in the form of the AES67 example, with CRLF
    /// line ends (RFC 4566 section 5).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let origin = &self.origin;
        write!(
            f,
            "v=0\r\no={} {} {} IN IP4 {}\r\ns={}\r\nc=IN IP4 {}/{}\r\nt=0 0\r\n",
            origin.username,
            origin.session_id,
            origin.version,
            origin.address,
            self.name,
            self.destination.ip(),
            self.ttl,
        )?;
        write!(
            f,
            "m=audio {} RTP/AVP {}\r\na=rtpmap:{} {}/{}/{}\r\na=recvonly\r\na=ptime:{}\r\n",
            self.destination.port(),
            self.payload_type,
            self.payload_type,
            self.encoding,
            self.rate,
            self.channels,
            self.packet_time.sdp_value(),
        )?;
        if let Some(reference) = self.reference {
            f.write_str("a=ts-refclk:ptp=IEEE1588-2008:")?;
            match reference.grandmaster {
                Some(grandmaster) => write!(f, "{grandmaster}:{}\r\n", reference.domain)?,
                None => f.write_str("traceable\r\n")?,
            }
        }
        write!(f, "a=mediaclk:direct={}\r\n", self.media_clock_offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SDP example of the AES67 standard, as AES67 guides reproduce
    /// it, with LF line ends.
    const AES67_EXAMPLE: &str = "v=0
o=- 1311738121 1311738121 IN IP4 192.168.1.1
s=Stage left I/O
c=IN IP4 239.0.0.1/32
t=0 0
m=audio 5004 RTP/AVP 96
i=Channels 1-8
a=rtpmap:96 L24/48000/8
a=recvonly
a=ptime:1
a=ts-refclk:ptp=IEEE1588-2008:39-A7-94-FF-FE-07-CB-D0:0
a=mediaclk:direct=963214424
";

    fn example() -> StreamDescription {
        StreamDescription {
            origin: Origin {
                username: "-".into(),
                session_id: 1_311_738_121,
                version: 1_311_738_121,
                address: Ipv4Addr::new(192, 168, 1, 1),
            },
            name: "Stage left I/O".into(),
            destination: SocketAddrV4::new(Ipv4Addr::new(239, 0, 0, 1), 5004),
            ttl: 32,
            payload_type: 96,
            encoding: Encoding::L24,
            rate: 48_000,
            channels: NonZeroU16::new(8).unwrap(),
            packet_time: PacketTime::Ms1,
            reference: Some(PtpReference {
                grandmaster: Some(ClockIdentity([
                    0x39, 0xA7, 0x94, 0xFF, 0xFE, 0x07, 0xCB, 0xD0,
                ])),
                domain: 0,
            }),
            media_clock_offset: 963_214_424,
        }
    }

    #[test]
    fn reads_the_aes67_example() {
        assert_eq!(StreamDescription::parse(AES67_EXAMPLE), Ok(example()));
    }

    /// What the crate writes reads back the same. The text is the example
    /// without `i=`, with CRLF line ends.
    #[test]
    fn writes_what_it_reads() {
        let text = example().to_string();
        let mut expected = AES67_EXAMPLE.replace("i=Channels 1-8\n", "");
        expected = expected.replace('\n', "\r\n");
        assert_eq!(text, expected);
        assert_eq!(StreamDescription::parse(&text), Ok(example()));
    }

    /// The RFC 4566 section 5 example: its origin, name and connection
    /// read, `i=`, `u=`, `e=` and the video section are skipped, and the
    /// audio stream (static payload type 0, PCMU) is refused with a reason.
    #[test]
    fn refuses_the_rfc_4566_example_for_its_encoding() {
        let text = "v=0\r\no=jdoe 2890844526 2890842807 IN IP4 10.47.16.5\r\n\
            s=SDP Seminar\r\ni=A Seminar on the session description protocol\r\n\
            u=http://www.example.com/seminars/sdp.pdf\r\ne=j.doe@example.com (Jane Doe)\r\n\
            c=IN IP4 224.2.17.12/127\r\nt=2873397496 2873404696\r\na=recvonly\r\n\
            m=audio 49170 RTP/AVP 0\r\nm=video 51372 RTP/AVP 99\r\n\
            a=rtpmap:99 h263-1998/90000\r\n";
        assert_eq!(
            StreamDescription::parse(text),
            Err(SdpError::Missing("a=rtpmap for the payload type"))
        );
        let with_map = text.replace(
            "m=video",
            "a=rtpmap:0 PCMU/8000\r\na=ptime:1\r\na=mediaclk:direct=0\r\nm=video",
        );
        assert_eq!(
            StreamDescription::parse(&with_map),
            Err(SdpError::Encoding("PCMU".into()))
        );
    }

    /// Each refusal names its reason.
    #[test]
    fn refusals() {
        let cases = [
            (
                "a=ptime:1",
                "a=ptime:0.25",
                SdpError::PacketTime("0.25".into()),
            ),
            (
                "a=rtpmap:96 L24/48000/8",
                "a=rtpmap:96 L24/48000/0",
                SdpError::Line("a=rtpmap:96 L24/48000/0".into()),
            ),
            (
                "a=mediaclk:direct=963214424\n",
                "",
                SdpError::Missing("a=mediaclk:direct"),
            ),
            (
                "c=IN IP4 239.0.0.1/32",
                "c=IN IP4 192.168.1.9",
                SdpError::NotMulticast(Ipv4Addr::new(192, 168, 1, 9)),
            ),
            (
                "m=audio 5004 RTP/AVP 96",
                "m=video 5004 RTP/AVP 96",
                SdpError::NoAudio,
            ),
        ];
        for (from, to, error) in cases {
            let text = AES67_EXAMPLE.replace(from, to);
            assert_eq!(StreamDescription::parse(&text), Err(error), "{to}");
        }
    }

    /// RFC 7273 section 4.8: `traceable` instead of a grandmaster, and a
    /// version other than IEEE1588-2008.
    #[test]
    fn reads_ptp_reference_forms() {
        assert_eq!(
            PtpReference::parse("IEEE1588-2008:traceable"),
            Some(PtpReference {
                grandmaster: None,
                domain: 0
            })
        );
        assert_eq!(
            PtpReference::parse("IEEE1588-2019:00-1D-C1-FF-FE-12-34-56:84").map(|r| r.domain),
            Some(84)
        );
        assert_eq!(PtpReference::parse("IEEE1588-2008:00-1D-C1:0"), None);
    }
}
