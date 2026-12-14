//! Real-time rule: after `new`, the packetiser and the receiver do not
//! allocate or free. A real-time thread calls them for each packet and
//! each block.

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;

use assert_no_alloc::{AllocDisabler, assert_no_alloc};
use quanta_aes67::packetiser::Packetiser;
use quanta_aes67::pcm::Encoding;
use quanta_aes67::receiver::{Receiver, minimum_latency};
use quanta_aes67::sdp::{Origin, StreamDescription};
use quanta_aes67::time::{MediaTime, PacketTime, SampleRate};

#[global_allocator]
static ALLOCATOR: AllocDisabler = AllocDisabler;

/// A block larger than a Tunnel host cycle, as an engine uses.
const BLOCK: usize = 64;
/// The most channels that fit a 1 ms packet at 96 kHz.
const CHANNELS: NonZeroU16 = NonZeroU16::new(5).unwrap();
const PAYLOAD_TYPE: u8 = 97;
/// A start near a 32-bit wrap of the RTP timestamp.
const START: u64 = (3 << 32) - 1_000;

fn stream(rate: SampleRate, packet_time: PacketTime) -> StreamDescription {
    StreamDescription {
        origin: Origin {
            username: "-".into(),
            session_id: 1,
            version: 1,
            address: Ipv4Addr::new(10, 0, 0, 1),
        },
        name: "loop".into(),
        destination: SocketAddrV4::new(Ipv4Addr::new(239, 69, 0, 1), 5004),
        ttl: 32,
        payload_type: PAYLOAD_TYPE,
        encoding: Encoding::L24,
        rate: rate.hz(),
        channels: CHANNELS,
        packet_time,
        reference: None,
        media_clock_offset: 0,
    }
}

/// Blocks go through the packetiser into the receiver and out by media
/// time, with an invalid datagram and both resets, at each rate and
/// packet time.
#[test]
fn packetiser_and_receiver_are_allocation_free() {
    for rate in [SampleRate::Hz48000, SampleRate::Hz96000] {
        for packet_time in [PacketTime::Ms1, PacketTime::Us125] {
            let latency = 2 * minimum_latency(packet_time, rate, BLOCK);
            let mut receiver = Receiver::new(&stream(rate, packet_time), latency, BLOCK);
            let mut packetiser = Packetiser::new(CHANNELS, packet_time, PAYLOAD_TYPE, 1, 0);
            let mut block = vec![0; BLOCK * usize::from(CHANNELS.get())];
            let mut sent = 0;
            let mut presented = 0;
            assert_no_alloc(|| {
                packetiser.start(rate).unwrap();
                for (k, now) in (0..100).zip((START..).step_by(BLOCK)) {
                    block.fill(k);
                    packetiser.push(MediaTime(now), &block, |packet| {
                        black_box(receiver.receive(packet, MediaTime(now)));
                        sent += 1;
                    });
                    for time in now..now + BLOCK as u64 {
                        presented += usize::from(receiver.present(MediaTime(time)).is_some());
                    }
                }
                black_box(receiver.receive(&[0; 4], MediaTime(START)));
                packetiser.reset();
                receiver.reset();
            });
            let counters = receiver.counters();
            assert_eq!(counters.received, sent, "{rate:?} {packet_time}");
            assert_eq!((counters.late, counters.early, counters.invalid), (0, 0, 1));
            assert!(presented > 0);
        }
    }
}
