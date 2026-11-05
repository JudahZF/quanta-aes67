# quanta-aes67

Sans-IO AES67 for Quanta apps. The Lambda PC engine and the Qubit IO role use it. The library is MIT OR Apache-2.0 licensed.

The code came from `qubit-io-core` (Qubit IO role, phase IO-1). It has no dependency on Tunnel, so Lambda can use it by git. Observer has an older copy in `observer-aes67`; merging that copy is later work.

## What it does

- Reads and writes the RTP fixed header (RFC 3550).
- Decodes L16 and L24 samples, and encodes L24 (RFC 3551, RFC 3190). Samples are `i32` values in the 24-bit range.
- Converts between media time and RTP timestamps with the RFC 7273 `a=mediaclk:direct` offset.
- Reads an AES67 SDP description into a `StreamDescription`, and writes one for a sent stream (RFC 4566, RFC 7273 `a=ts-refclk` and `a=mediaclk`).
- Reads and writes SAP announcements and deletions (RFC 2974).
- Receives one stream: sequence, loss, reorder and late counters, and a receive buffer by media time with a fixed delay D.
- Sends one stream: blocks of frames to RTP L24 packets at 1 ms or 125 µs.

## What it does not do

- **No I/O.** It opens no sockets, starts no threads, reads no files and reads no clock. The caller sends and receives every datagram.
- **No PTP.** The caller runs PTP and gives the media times. The crate supports only the locked clock mode: the caller's media timeline and the stream follow one PTP grandmaster.
- **No sample-rate conversion.** It sends at 48 or 96 kHz. A received SDP at another rate parses; the caller rejects it.
- No ST 2022-7, no NMOS, no RTSP or mDNS discovery, no unicast streams, no IPv6. SAP authentication, encryption and compression are not supported.

## Modules

| Module | Contents |
| --- | --- |
| `time` | `MediaTime`, `SampleRate` (48 and 96 kHz), `rtp_timestamp`, `media_time`, `PacketTime` (1 ms, 125 µs). |
| `rtp` | `RtpHeader::parse` and `write`, `HEADER_LEN`, `MAX_PAYLOAD` (1440 bytes), `MAX_DATAGRAM` (1500 bytes). |
| `pcm` | `Encoding` (L16, L24) with `decode`, and `encode_l24`. |
| `sdp` | `StreamDescription` with `parse` and `Display`, `Origin`, `PtpReference`, `ClockIdentity`, `SdpError`. |
| `sap` | `SapMessage` with `parse` and `write`, `SapKind`, `message_hash`, `SAP_ADDRESS`, `ANNOUNCE_INTERVAL`. |
| `receiver` | `Receiver` (`receive`, `present`, `reset`, `counters`), `RxCounters`, `minimum_latency`. |
| `packetiser` | `Packetiser` (`start`, `push`, `reset`, `counters`), `TxCounters`, `check_payload`. |

## Use

Receive a stream that SAP announces:

```rust,ignore
let message = SapMessage::parse(&datagram)?;            // on the SAP socket
let stream = StreamDescription::parse(message.sdp)?;    // channels, rate, group, refclk
let mut receiver = Receiver::new(&stream, latency, block); // allocates once
// Each block that starts at media time `now`:
receiver.receive(&rtp_datagram, now);                   // for each queued datagram
let frame = receiver.present(MediaTime(now.0 + k));     // None: play zeros
```

Send a stream:

```rust,ignore
let mut packetiser = Packetiser::new(channels, PacketTime::Ms1, 97, ssrc, sequence);
packetiser.start(SampleRate::Hz48000)?;
packetiser.push(now, &interleaved, |packet| socket_send(packet)); // each block
let sdp = StreamDescription { /* ..., media_clock_offset: 0 */ }.to_string();
SapMessage { kind: SapKind::Announce, hash: message_hash(&sdp), origin, sdp: &sdp }
    .write(&mut buffer);                                // send to SAP_ADDRESS
```

A Tunnel caller converts at the boundary: `MediaTime(tunnel_time.0)`, and the Tunnel system rate to `SampleRate`.

## Real-time rules

`Receiver::new` and `Packetiser::new` allocate. After that, `receive`, `present`, `start`, `push` and `reset` do not allocate, lock or do I/O. A real-time thread can call them for each packet and each block. `tests/no_alloc.rs` checks this with an allocation-checking allocator. SDP and SAP allocate: use them on a control thread.

## Build and test

Build only inside the dev shell (Rust 1.95). Nix flakes only see files that git tracks.

```sh
nix develop -c cargo test
nix develop -c cargo clippy --all-targets -- -D warnings
nix develop -c cargo fmt --check
```
