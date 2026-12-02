//! A bare-metal WireGuard exchange that CI builds to track linked code size.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
use core::mem::MaybeUninit;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
#[cfg(target_os = "none")]
use core::ptr::{read_volatile, write_volatile};

#[cfg(target_os = "none")]
use cortex_m as _;
#[cfg(target_os = "none")]
use embedded_alloc::LlffHeap;
#[cfg(target_os = "none")]
use panic_semihosting as _;
use sanstun::{Committed, Event, Interface, Received, ReceivedMessage, Timestamp, TunnelConfig};
use zeroize::Zeroizing;

// A firmware would provide entropy, a clock, and an output. Volatile accesses model those
// boundaries so the linker measures the protocol code used by the example. This single-threaded
// demo does not install interrupts.
#[cfg(target_os = "none")]
static mut ALICE_SEED: [u8; 32] = [1; 32];
#[cfg(target_os = "none")]
static mut BOB_SEED: [u8; 32] = [2; 32];
#[cfg(target_os = "none")]
static mut CLOCK: i64 = 1_700_000_000;
#[cfg(target_os = "none")]
static mut OUTPUT: MaybeUninit<ExchangeOutput> = MaybeUninit::uninit();

#[cfg(target_os = "none")]
#[global_allocator]
static HEAP: LlffHeap = LlffHeap::empty();

// Values an application would forward to its packet, UDP, and timer drivers.
#[allow(dead_code)]
struct ExchangeOutput {
    packet: Option<([u8; 128], usize)>,
    event: Option<Event>,
    next_timeout: Option<Timestamp>,
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    unsafe {
        embedded_alloc::init!(HEAP, 64 * 1024);
    }
    let alice_seed = unsafe { read_volatile(&raw const ALICE_SEED) };
    let bob_seed = unsafe { read_volatile(&raw const BOB_SEED) };
    let now = Timestamp::constant(unsafe { read_volatile(&raw const CLOCK) }, 0);
    let result = exchange(alice_seed, bob_seed, now);
    unsafe { write_volatile(&raw mut OUTPUT, MaybeUninit::new(result)) };
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    let result = exchange([1; 32], [2; 32], Timestamp::constant(1_700_000_000, 0));
    assert!(result.packet.is_some());
}

fn exchange(alice_seed: [u8; 32], bob_seed: [u8; 32], now: Timestamp) -> ExchangeOutput {
    let address = SocketAddr::from(([192, 0, 2, 1], 51820));
    let mut alice = Interface::new(Zeroizing::new(alice_seed), now);
    let mut bob = Interface::new(Zeroizing::new(bob_seed), now);
    let mut a = alice
        .new_tunnel(bob.static_public(), TunnelConfig::default(), now)
        .unwrap();
    let mut b = bob
        .new_tunnel(alice.static_public(), TunnelConfig::default(), now)
        .unwrap();

    let initiation = a.initiate_handshake(now).unwrap();
    let response = match bob.receive(address, &initiation, now).unwrap() {
        Received::Message(ReceivedMessage::HandshakeInitiation(message)) => {
            b.handle_handshake_initiation(message, now).unwrap()
        }
        _ => panic!("expected handshake initiation"),
    };
    let keepalive = match alice.receive(address, &response, now).unwrap() {
        Received::Message(ReceivedMessage::HandshakeResponse(message)) => {
            a.handle_handshake_response(message, now).unwrap()
        }
        _ => panic!("expected handshake response"),
    };
    let _ = bob.receive(address, &keepalive, now);

    let packet = [0x45; 64];
    let mut buffer = [0; 128];
    let pending = a
        .begin_encapsulate(now)
        .unwrap()
        .finish(NonZeroUsize::MIN)
        .unwrap();
    let encrypted = pending
        .encrypt([(packet.as_slice(), buffer.as_mut_slice())])
        .next()
        .unwrap()
        .unwrap();
    let mut packet = None;
    if let Received::Message(ReceivedMessage::TransportData(message)) =
        bob.receive(address, &encrypted, now).unwrap()
    {
        let decrypted = b
            .begin_decapsulate(message, now)
            .unwrap()
            .finish()
            .decrypt([(&*encrypted, [0; 128])]);
        for committed in b.commit_decapsulate(decrypted, now).unwrap() {
            if let Ok(Committed::Data { buffer, len }) = committed {
                packet = Some((buffer, len));
            }
        }
    }

    a.handle_timeout(now);
    ExchangeOutput {
        packet,
        event: a.poll_event(),
        next_timeout: a.poll_timeout(),
    }
}
