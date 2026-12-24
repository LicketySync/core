// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A TEST TOOL: two machines on one LAN find each other by broadcast beacons,
//! connect and exchange a few bytes. On each machine, with another seed byte:
//!
//! ```text
//! cargo run -p licketysync-net --example lan -- <seed byte> [--seconds N]
//! ```
//!
//! It announces one fixed test folder with an identity made from a public
//! test seed, so anyone can answer it: it holds no real key and touches no
//! file. It listens on every IPv4 address of the machine, on the sync port
//! (`SYNC_PORT`, UDP and TCP), and prints one line per event. It exits 0 once it
//! has connected and exchanged bytes, 1 after N seconds (120 unless given)
//! without, or at once when it cannot start, as when another program holds the
//! sync port, and 2 for a wrong command line. A firewall must let in the sync
//! port and the beacon port (`BEACON_PORT`, UDP). On Linux and Windows.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    unused_crate_dependencies,
    reason = "the by-hand check prints what it sees; an example links every dev-dependency"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::time::Duration;

use futures::channel::mpsc;
use futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _};
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::PeerId;
use libp2p_swarm::{Stream, SwarmEvent};
use licketysync_keys::FolderId;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::lan::{Behaviour, Event, Parts};
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Swarm};
use licketysync_net::sync;
use licketysync_protocol::lan::{DialEnd, Dropped, Ports, SYNC_PORT, Standing, Transport};

/// The one folder this tool announces: a fixed test ID, never a real folder's.
const FOLDER: FolderId = FolderId(*b"licketysync lan example, no key!");
/// What the dialer sends, and the other side sends back.
const HELLO: &[u8; 16] = b"hello from a LAN";
/// How long it runs without being told otherwise.
const SECONDS: u64 = 120;

const DROPS: [Dropped; 11] = [
    Dropped::Stopped,
    Dropped::Datagram,
    Dropped::OwnAddress,
    Dropped::Source,
    Dropped::Form,
    Dropped::Copy,
    Dropped::Replay,
    Dropped::SourceRate,
    Dropped::TotalRate,
    Dropped::Own,
    Dropped::NoFolder,
];

/// The seed byte and the time to run, or `None` for a wrong command line.
fn arguments(args: &[String]) -> Option<(u8, Duration)> {
    let (seed, seconds) = match args {
        [seed] => (seed, SECONDS),
        [seed, option, seconds] if option == "--seconds" => (seed, seconds.parse().ok()?),
        _ => return None,
    };
    Some((seed.parse().ok()?, Duration::from_secs(seconds)))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    // argv[0], which the caller can set to anything, is skipped and decides
    // nothing.
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((seed, time)) = arguments(&args) else {
        eprintln!("usage: lan <seed byte, 0 to 255, another on each machine> [--seconds N]");
        return ExitCode::from(2);
    };
    println!("this is a test tool: public test keys, no real folder");
    let mut swarm = match start(seed) {
        Ok(swarm) => swarm,
        Err(why) => {
            eprintln!("failed: {why}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = tokio::time::timeout(time, run(&mut swarm)).await;
    if let Some(lan) = swarm.behaviour_mut().lan() {
        for reason in DROPS {
            let count = lan.dropped(reason);
            if count != 0 {
                println!("dropped, {reason:?}: {count}");
            }
        }
        println!("dropped, unreadable: {}", lan.unreadable());
    }
    if outcome.is_ok() {
        println!("done: connected and exchanged");
        ExitCode::SUCCESS
    } else {
        eprintln!("failed: no exchange within {time:?}");
        ExitCode::FAILURE
    }
}

/// The node of the test seed `seed`, listening, with LAN discovery on for
/// [`FOLDER`].
fn start(seed: u8) -> Result<Swarm, String> {
    let identity = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([seed; 32]));
    let mut swarm = node::build(&identity, &Limits::default()).map_err(|e| e.to_string())?;
    println!("peer ID: {}", swarm.local_peer_id());
    // A beacon names one port for all, so both are chosen before listening.
    let every = Multiaddr::from(IpAddr::from(Ipv4Addr::UNSPECIFIED));
    let port = SYNC_PORT;
    let quic = every.clone().with(Protocol::Udp(port));
    swarm
        .listen_on(quic.with(Protocol::QuicV1))
        .map_err(|e| format!("QUIC on port {port}: {e}"))?;
    swarm
        .listen_on(every.with(Protocol::Tcp(port)))
        .map_err(|e| format!("TCP on port {port}: {e}"))?;
    let ports = Ports::new(port, port).ok_or("no port")?;
    let random = Box::new(|out: &mut [u8]| {
        if let Err(e) = getrandom::fill(out) {
            eprintln!("failed: no randomness: {e}");
            std::process::exit(1);
        }
    });
    let system = Parts::system(random);
    let mut lan = Behaviour::new(identity.public_key(), ports, Vec::new(), system);
    lan.set_folders([FOLDER].into());
    if !swarm.behaviour_mut().enable_lan(lan) {
        return Err("LAN discovery is on already".to_owned());
    }
    Ok(swarm)
}

/// Runs the node until bytes went both ways on one stream.
async fn run(swarm: &mut Swarm) {
    let (tell, mut exchanged) = mpsc::unbounded();
    loop {
        let event = tokio::select! {
            peer = exchanged.next() => {
                if let Some(peer) = peer {
                    println!("exchanged {} bytes each way with {peer}", HELLO.len());
                    return;
                }
                continue;
            }
            event = swarm.select_next_some() => event,
        };
        match event {
            SwarmEvent::NewListenAddr { address, .. } => println!("listening: {address}"),
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } if endpoint.is_listener() => println!(
                "connected from {}: {peer_id}",
                endpoint.get_remote_address()
            ),
            SwarmEvent::ConnectionClosed { peer_id, .. } => println!("closed: {peer_id}"),
            SwarmEvent::IncomingConnectionError { error, .. } => {
                println!("refused an incoming connection: {error}");
            }
            SwarmEvent::Behaviour(node::Event::Lan(event)) => lan_event(swarm, event),
            SwarmEvent::Behaviour(node::Event::Sync(event)) => sync_event(event, &tell),
            _ => {}
        }
    }
}

fn name(transport: Transport) -> &'static str {
    match transport {
        Transport::Quic => "QUIC",
        Transport::Tcp => "TCP",
    }
}

fn lan_event(swarm: &mut Swarm, event: Event) {
    match event {
        Event::Started => println!("beacons: listening and announcing"),
        Event::Stopped => println!("beacons: stopped"),
        Event::Announced { interface } => println!("announced on interface {interface}"),
        Event::Heard { interface, source } => {
            println!("heard a beacon for the test folder from {source} on interface {interface}");
        }
        Event::Dialing {
            address,
            transport,
            port,
        } => println!(
            "dialing {address} port {port} over {}, its route checked",
            name(transport)
        ),
        Event::DialFailed {
            address,
            transport,
            why,
        } => println!("dial to {address} over {} failed: {why:?}", name(transport)),
        Event::Connected {
            connection,
            peer,
            address,
            transport,
            ..
        } => {
            println!(
                "connected to {address} over {}: {peer}, the peer the beacon's tag names",
                name(transport)
            );
            swarm.behaviour_mut().sync().open(peer, connection);
            if let Some(lan) = swarm.behaviour_mut().lan() {
                // This tool has no folder proof: the tag stands for it.
                lan.set_standing(&peer, FOLDER, Standing::Open);
                lan.dial_ended(connection, DialEnd::Opened);
            }
        }
        Event::Prove { .. } => {}
        Event::Trouble { what, error } => println!("trouble, {what:?}: {error}"),
    }
}

fn sync_event(event: sync::Event, tell: &mpsc::UnboundedSender<PeerId>) {
    let (peer, stream, opened) = match event {
        sync::Event::Opened { peer, stream, .. } => (peer, stream, true),
        sync::Event::Accepted { peer, stream, .. } => (peer, stream, false),
        sync::Event::OpenFailed { error, .. } => {
            println!("the stream did not open: {error}");
            return;
        }
    };
    let side = if opened { "opened" } else { "accepted" };
    println!("{side} a sync stream with {peer}");
    let tell = tell.clone();
    tokio::spawn(async move {
        match exchange(stream, opened).await {
            Ok(()) => {
                // Only fails once the tool is done.
                let _done = tell.unbounded_send(peer);
            }
            Err(e) => println!("the exchange with {peer} failed: {e}"),
        }
    });
}

/// The opener sends [`HELLO`] and reads it back; the other side returns what it
/// reads, and waits until the opener has closed the stream, having read it.
async fn exchange(mut stream: Stream, opened: bool) -> std::io::Result<()> {
    let mut got = [0; HELLO.len()];
    if opened {
        stream.write_all(HELLO).await?;
        stream.flush().await?;
        stream.read_exact(&mut got).await?;
        stream.close().await?;
    } else {
        stream.read_exact(&mut got).await?;
        stream.write_all(&got).await?;
        stream.flush().await?;
        // The opener may be gone as soon as it has read the bytes: any end
        // will do.
        let _end = stream.read(&mut [0]).await;
    }
    if &got == HELLO {
        Ok(())
    } else {
        Err(std::io::Error::other("other bytes came"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> Option<(u8, Duration)> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        arguments(&args)
    }

    #[test]
    fn a_seed_byte_and_a_time_are_read_and_nothing_else() {
        let seconds = Duration::from_secs;
        assert_eq!(parsed(&["7"]), Some((7, seconds(SECONDS))));
        assert_eq!(parsed(&["7", "--seconds", "5"]), Some((7, seconds(5))));
        for wrong in [
            &[][..],
            &["256"],
            &["x"],
            &["7", "5"],
            &["7", "--seconds"],
            &["7", "--seconds", "x"],
            &["7", "--minutes", "5"],
        ] {
            assert_eq!(parsed(wrong), None, "{wrong:?}");
        }
    }
}
