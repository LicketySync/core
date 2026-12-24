// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Items 2 to 5: Hello, the transcript, the device proof and the folder
//! proof.

use licketysync_keys::folder::FolderKey;
use licketysync_keys::{Role, Suite, Tier};
use prost::Message as _;
use serde_json::{Value, json};

use super::{check, ending, feed, h, key, scenario, seed};
use crate::channel::{Channel, ChannelError};
use crate::connection::{Config, Connection, Event, State, Tick};
use crate::frame::Frame;
use crate::hello::{TranscriptHash, transcript_hash};
use crate::limits::{DEVICE_SIGNATURE_LEN, MAX_PROOFS_PER_CONNECTION, PRE_HELLO_LIMIT};
use crate::messages::{DeviceProof, FolderProof, Hello, Message, ProofResult};
use crate::parse::Parse;
use crate::proof::{FolderCredential, HOLDS_KEY, NEEDS_KEY, seal_proof};
use crate::testkit::{Pair, Rng, device, fixed32, folder, s};

fn frame(m: &Message) -> Vec<u8> {
    m.to_frame().unwrap().encode()
}

fn hello_of(p: &Pair, a: bool) -> Vec<u8> {
    let side = if a { &p.a } else { &p.b };
    side.sent[0].1.clone()
}

/// The largest Hello major 1 sends: every list at its bound, every entry at
/// its longest, the widest varints.
fn largest_config(libp2p: [u8; 32]) -> Config {
    let mut c = Config::new(libp2p, Channel::Simulator);
    c.suites = vec![Suite::ONE];
    c.compressions = std::iter::once("none".to_string())
        .chain((1..32).map(|i| format!("c{i:0>19}")))
        .collect();
    c.hashes = std::iter::once("blake3".to_string())
        .chain((1..32).map(|i| format!("h{i:0>19}")))
        .collect();
    c.features = (0..32).map(|i| format!("f{i:0>31}")).collect();
    c.max_message_size = crate::limits::MAX_MESSAGE_SIZE;
    c.max_requests_in_flight = crate::limits::MAX_REQUESTS_IN_FLIGHT;
    c
}

/// The channels of 3.3 whose binding is the dialer's libp2p identity.
const NOISE: [&str; 4] = [
    "noise-websocket",
    "noise-webtransport",
    "noise-webrtc",
    "noise-circuit",
];

/// Item 3: `th` over `p`'s two Hellos under every kind, with a fixed exporter
/// value and, for the Noise kinds, A and then B as the dialer.
fn transcripts(p: &Pair) -> Vec<Value> {
    let a = p.a.conn.role() == Some(Role::A);
    let (first, second) = if a { (&p.a, &p.b) } else { (&p.b, &p.a) };
    let identity = |side: &crate::testkit::Side| -> [u8; 32] {
        let hello = side.conn.local_hello();
        hello.libp2p_identity.clone().try_into().unwrap()
    };
    let (ia, ib) = (identity(first), identity(second));
    let mut channels = vec![
        ("tls-exporter", fixed32(0xe0).to_vec()),
        ("tls-unbound", vec![]),
        ("quic-unbound", vec![]),
        ("simulator", vec![1; 32]),
    ];
    for kind in NOISE {
        channels.extend([(kind, ia.to_vec()), (kind, ib.to_vec())]);
    }
    let mut seen = std::collections::BTreeSet::new();
    channels
        .iter()
        .map(|(kind, binding)| {
            let channel = Channel::new(kind, binding).unwrap();
            let (ha, hb) = (&first.sent[0].1[4..], &second.sent[0].1[4..]);
            let th = transcript_hash(crate::PROTOCOL_ID, &channel, &ia, &ib, ha, hb);
            assert!(seen.insert(th.0), "{kind}: every channel has its own th");
            if channel == Channel::Simulator {
                assert_eq!(Some(&th), p.a.conn.transcript_hash());
            }
            json!({ "channel_kind": kind, "binding": h(binding), "transcript_hash": h(&th.0) })
        })
        .collect()
}

/// Item 3: each kind refuses a binding of any length but its own.
fn refused_bindings() -> Vec<Value> {
    let mut all = Vec::new();
    for kind in ["tls-exporter", "simulator"].iter().chain(&NOISE) {
        all.extend([0, 31, 33].map(|len| (*kind, len)));
    }
    all.extend([("tls-unbound", 32), ("quic-unbound", 32)]);
    all.iter()
        .map(|&(kind, len)| {
            let e = Channel::new(kind, &vec![1; len]).unwrap_err();
            assert_eq!(e, ChannelError::BindingLength(len), "{kind}");
            json!({ "channel_kind": kind, "binding_length": len, "error": format!("{e:?}") })
        })
        .collect()
}

/// Item 4: two sides whose transports report different channels, as when
/// someone in the middle joins two sessions, refuse each other's proofs.
fn channels_that_differ(p: &Pair) -> Vec<Value> {
    let identity = |side: &crate::testkit::Side| -> [u8; 32] {
        let hello = side.conn.local_hello();
        hello.libp2p_identity.clone().try_into().unwrap()
    };
    let (own_a, own_b) = (identity(&p.a), identity(&p.b));
    [
        (
            "bindings differ",
            Channel::TlsExporter([1; 32]),
            Channel::TlsExporter([2; 32]),
        ),
        ("kinds differ", Channel::TlsUnbound, Channel::QuicUnbound),
        (
            "kinds differ, one binding",
            Channel::NoiseWebSocket(own_a),
            Channel::NoiseWebTransport(own_a),
        ),
        (
            // The forger, whose identity is each side's peer's, dialled both:
            // each names the dialer its transport authenticated.
            "relayed between two listeners",
            Channel::NoiseWebTransport(own_b),
            Channel::NoiseWebTransport(own_a),
        ),
        (
            "relayed between two dialers",
            Channel::NoiseWebTransport(own_a),
            Channel::NoiseWebTransport(own_b),
        ),
    ]
    .into_iter()
    .map(|(name, on_a, on_b)| {
        let run = |a: Channel, b: Channel| {
            let mut q = Pair::with(
                0xa0,
                0xb0,
                &[key()],
                &[key()],
                |c| (c.channel, c.transport_identity) = (a, Some(own_b)),
                |c| (c.channel, c.transport_identity) = (b, Some(own_a)),
            );
            q.settle();
            q
        };
        for same in [on_a, on_b] {
            assert_eq!(run(same, same).a.conn.state(), State::Established, "{name}");
        }
        let q = run(on_a, on_b);
        assert!(
            q.a.conn.transcript_hash() != q.b.conn.transcript_hash(),
            "{name}"
        );
        let ends = [ending(&q.a), ending(&q.b)];
        assert!(
            ends.iter().any(|e| e["row"] == "DeviceProofRejected"),
            "{name}: {ends:?}"
        );
        assert!(
            ends.iter().all(|e| e["closed"] == "PROOF_REJECTED"),
            "{name}: {ends:?}"
        );
        json!({
            "name": name,
            "a": { "channel_kind": on_a.kind(), "binding": h(on_a.binding()), "end": ends[0] },
            "b": { "channel_kind": on_b.kind(), "binding": h(on_b.binding()), "end": ends[1] },
        })
    })
    .collect()
}

#[test]
fn vector_hello_transcript_and_device_proof() {
    let p = Pair::open();
    let (ha, hb) = (hello_of(&p, true), hello_of(&p, false));
    let ra = p.a.conn.role().unwrap();
    let th = *p.a.conn.transcript_hash().unwrap();
    assert_eq!(Some(&th), p.b.conn.transcript_hash());
    let proof_of = |side: &crate::testkit::Side| {
        side.sent
            .iter()
            .find(|(_, f)| f[4..6] == [0x80, 0x03])
            .unwrap()
            .1
            .clone()
    };
    let (pa, pb) = (proof_of(&p.a), proof_of(&p.b));
    seed("hello_check", "hello-a", &ha[6..]);
    seed("hello_check", "hello-b", &hb[6..]);
    // The same two devices with the other one created first: the roles
    // depend only on the keys.
    let q = Pair::new(0xb0, 0xa0, &[key()], &[key()]);
    let mut q = q;
    q.settle();
    assert_eq!(
        q.b.conn.role(),
        Some(ra),
        "device 0xa0 has the same role either way"
    );

    // The largest Hello.
    let (dk, libp2p) = device(0xa0);
    let (big, out) = Connection::new(
        &dk,
        largest_config(libp2p),
        &mut |b| b.fill(7),
        Tick::default(),
    )
    .unwrap();
    let largest = out.frames[0].clone();
    assert!(largest.len() - 4 <= PRE_HELLO_LIMIT as usize);
    // Section 2: a frame of 4 504 bytes, 4 508 with the length field.
    assert_eq!((largest.len() - 4, largest.len()), (4_504, 4_508));
    assert_eq!(big.state(), State::AwaitingHello);
    seed("hello_check", "largest", &largest[6..]);

    // A Hello that carries field 11, the removed `clock_days`: accepted,
    // the field skipped as unknown, its bytes in the transcript as sent.
    let mut with_clock = hb[6..].to_vec();
    with_clock.extend_from_slice(&[0x58, 0x80, 0x80, 0x80, 0x01]);
    let with_clock = Frame::new(0x8001, with_clock).unwrap().encode();
    let accepted = feed("first", &with_clock);
    assert_eq!(accepted, "accepted", "a Hello with field 11");
    seed("hello_check", "hello-with-clock-days", &with_clock[6..]);

    // Failing variants, each fed to a connection as the first frame.
    let base: Hello = Hello::parse(&hb[6..]).unwrap();
    let mut refused = Vec::new();
    let mut variant = |name: &str, change: &dyn Fn(&mut Hello), want: &str| {
        let mut v = base.clone();
        change(&mut v);
        let bytes = frame(&Message::Hello(Box::new(v)));
        let got = feed("first", &bytes);
        assert_eq!(got, want, "{name}");
        seed("hello_check", name, &bytes[6..]);
        refused.push(json!({ "name": name, "input": super::input(&bytes), "outcome": got }));
    };
    let pe = "close PROTOCOL_ERROR (Malformed)";
    for len in [1_953usize, 1_955, 34] {
        variant(
            &format!("device-key-{len}-bytes"),
            &|v| v.device_public_key.resize(len, 0),
            pe,
        );
    }
    variant(
        "missing-none",
        &|v| v.compressions = vec!["zstd".into()],
        pe,
    );
    variant("missing-blake3", &|v| v.hashes = vec!["sha3".into()], pe);
    variant(
        "limit-below-floor",
        &|v| v.max_message_size = (8 << 20) - 1,
        "close LIMIT_TOO_SMALL (LimitTooSmall)",
    );
    variant(
        "no-common-suite",
        &|v| v.suites = vec![2],
        "close NO_COMMON_SUITE (NoCommonSuite)",
    );
    variant("suite-0", &|v| v.suites = vec![0], pe);
    variant("suite-65536", &|v| v.suites = vec![65_536], pe);
    variant("17-suites", &|v| v.suites = (1..=17).collect(), pe);
    variant("duplicate-suites", &|v| v.suites = vec![1, 1], pe);
    variant("identity-31-bytes", &|v| v.libp2p_identity.truncate(31), pe);
    variant(
        "feature-grammar",
        &|v| v.features = vec!["Upper".into()],
        pe,
    );
    variant("nonce-31-bytes", &|v| v.nonce.truncate(31), pe);
    variant(
        "max-requests-in-flight-0",
        &|v| v.max_requests_in_flight = 0,
        pe,
    );
    let own = Hello::parse(&ha[6..]).unwrap();
    variant(
        "equal-device-keys",
        &|v| v.device_public_key = own.device_public_key.clone(),
        pe,
    );

    // The device proof: both roles from the scenario; a bad one, a short
    // one, a second one; HELLO_TIMEOUT.
    let mut proofs = Vec::new();
    let mut proof = |name: &str, state: &str, bytes: Vec<u8>, want: &str| {
        let got = feed(state, &bytes);
        assert_eq!(got, want, "{name}");
        proofs.push(
            json!({ "name": name, "state": state, "input": super::input(&bytes), "outcome": got }),
        );
    };
    proof(
        "does-not-verify",
        "before-device-proof",
        frame(&Message::DeviceProof(DeviceProof {
            signature: vec![7; DEVICE_SIGNATURE_LEN],
        })),
        "close PROOF_REJECTED (DeviceProofRejected)",
    );
    for len in [3_308usize, 3_310, 64] {
        let mut body = Vec::new();
        prost::encoding::bytes::encode(1, &vec![7u8; len], &mut body);
        proof(
            &format!("{len}-bytes"),
            "before-device-proof",
            Frame::new(0x8003, body).unwrap().encode(),
            pe,
        );
    }
    proof("second-device-proof", "established", pb.clone(), pe);
    proof("second-hello", "established", hb.clone(), pe);
    let mut t = Pair::new(0xa0, 0xb0, &[key()], &[key()]);
    t.b.auto = false;
    let hello = core::mem::take(&mut t.b.outbox);
    t.a.receive(t.now, &hello);
    t.b.outbox.clear();
    t.a.outbox.clear();
    t.advance(s(10));
    assert_eq!(ending(&t.a)["row"], "HelloTimeout");

    // By the right key for the other role: B's own proof, but over A's role.
    let mut wrong_role = Pair::new(0xa0, 0xb0, &[key()], &[key()]);
    wrong_role.b.auto = false;
    let hello = core::mem::take(&mut wrong_role.b.outbox);
    wrong_role.a.receive(wrong_role.now, &hello);
    let signature = wrong_role
        .b
        .key
        .sign_device_proof(wrong_role.a.conn.transcript_hash().unwrap().as_bytes(), ra)
        .unwrap();
    let other_role = frame(&Message::DeviceProof(DeviceProof {
        signature: signature.as_bytes().to_vec(),
    }));
    wrong_role.a.receive(wrong_role.now, &other_role);
    assert_eq!(ending(&wrong_role.a)["row"], "DeviceProofRejected");

    let value: Value = json!({
        "description": "protocol.md 8 items 2 to 4: the Hellos of devices a0 and b0 (device seeds a0.. and b0..; the role depends only on the keys), the largest Hello, a Hello that carries field 11 (the removed clock_days: accepted, the field skipped), refused variants fed as a first frame, the transcript hash (on the simulator's channel) and the one under every channel kind, the bindings refused for their length, the device proofs, the device-proof failures and the pairs whose channels differ.",
        "hello_a": h(&ha),
        "hello_b": h(&hb),
        "role_of_a": ra.as_u8(),
        "transcript_hash": h(th.as_bytes()),
        "device_proof_a": h(&pa),
        "device_proof_b": h(&pb),
        "largest_hello": h(&largest),
        "largest_hello_length_field": largest.len() - 4,
        "hello_with_field_11": { "input": super::input(&with_clock), "outcome": accepted },
        "refused_hellos": refused,
        "device_proofs": proofs,
        "device_proof_of_b_for_the_other_role": { "input": super::input(&other_role), "outcome": ending(&wrong_role.a) },
        "transcripts": transcripts(&p),
        "refused_bindings": refused_bindings(),
        "channels_that_differ": channels_that_differ(&p),
        "hello_timeout": scenario(&t, &["HelloTimeout"], json!("B's Hello arrives, its DeviceProof never")),
    });
    check("hello", &value);
}

/// The proofs `prover` sends `verifier` on a pair of the given tiers.
fn opened(prover: Tier, verifier: Tier) -> Pair {
    let k = |t: Tier| key().lowered(t).unwrap();
    let mut p = Pair::new(0xa0, 0xb0, &[k(prover)], &[k(verifier)]);
    p.settle();
    p.a.prove_all(p.now);
    p.settle();
    p
}

fn results(side: &crate::testkit::Side) -> Vec<u32> {
    side.sent
        .iter()
        .filter(|(_, f)| f[4..6] == [0x80, 0x05])
        .map(|(_, f)| ProofResult::parse(&f[6..]).unwrap().status)
        .collect()
}

#[test]
fn vector_folder_proof() {
    // The construction under the keys crate's inputs of keys.md 9 item 9:
    // the fixed folder and th = 70 71 .. 8f; the sealed payloads equal the
    // keys crate's committed ones.
    let th = TranscriptHash(fixed32(0x70));
    let keys_file: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../keys/tests/vectors/handshake.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let cred = FolderCredential::new(&key()).unwrap();
    let hk = key().handshake_keys();
    let mut sealed = Vec::new();
    for (r, role) in [Role::A, Role::B].into_iter().enumerate() {
        let said = [
            (Tier::Write, HOLDS_KEY),
            (Tier::Read, HOLDS_KEY),
            (Tier::Read, NEEDS_KEY),
            (Tier::Sealed, HOLDS_KEY),
            (Tier::Sealed, NEEDS_KEY),
        ];
        for (t, (tier, needs)) in said.into_iter().enumerate() {
            let at = r * said.len() + t;
            let n = 0x71 + u8::try_from(at).unwrap();
            let fill = &mut |b: &mut [u8]| b.fill(n);
            let proof = seal_proof(&hk, &th, role, tier, needs, fill).unwrap();
            let theirs = &keys_file["payloads"][at];
            assert_eq!(theirs["folder_key"], needs);
            assert_eq!(
                theirs["sealed"],
                h(&proof.sealed),
                "role {role:?} tier {tier:?}"
            );
            assert_eq!(theirs["nonce"], h(&proof.nonce));
            assert_eq!(cred.open(&th, role, &proof), Ok(tier));
            seed(
                "folder_proof",
                &format!(
                    "role{}-tier{}{}",
                    role.as_u8(),
                    tier.as_u8(),
                    if needs == NEEDS_KEY { "-needs-key" } else { "" }
                ),
                &proof.encode_to_vec(),
            );
            sealed.push(json!({ "role": role.as_u8(), "tier": tier.as_u8(), "folder_key": needs, "folder_proof": h(&proof.encode_to_vec()) }));
        }
    }
    assert_eq!(keys_file["hint_role_a"], h(&cred.hint(&th, Role::A)));
    assert_eq!(keys_file["hint_role_b"], h(&cred.hint(&th, Role::B)));

    // ACCEPTED between every pair of tiers, the reported tier recorded as sent.
    let mut accepted = Vec::new();
    for prover in Tier::ALL {
        for verifier in Tier::ALL {
            let p = opened(prover, verifier);
            assert!(p.b.saw(
                |e| matches!(e, Event::FolderOpened { peer_tier, .. } if *peer_tier == prover)
            ));
            assert!(p.a.saw(
                |e| matches!(e, Event::FolderOpened { peer_tier, .. } if *peer_tier == verifier)
            ));
            accepted.push(json!({
                "prover": prover.as_u8(), "verifier": verifier.as_u8(),
                "scenario": scenario(&p, &[], json!("both open; each records the tier the other reported")),
            }));
        }
    }

    // REJECTED for each failure of 3.5, the connection kept.
    let established = || {
        let mut p = Pair::new(0xa0, 0xb0, &[key()], &[key()]);
        p.b.auto = false;
        p.settle();
        p.b.outbox.clear();
        p
    };
    let mut rejected = Vec::new();
    let mut reject = |name: &str, p: &mut Pair, proof: FolderProof| {
        let bytes = frame(&Message::FolderProof(proof.clone()));
        p.a.receive(p.now, &bytes);
        assert_eq!(results(&p.a), vec![2], "{name}");
        assert_eq!(p.a.conn.state(), State::Established, "{name}");
        seed("folder_proof", name, &proof.encode_to_vec());
        rejected.push(json!({ "name": name, "input": super::input(&bytes), "proof_result": h(&p.a.sent.last().unwrap().1) }));
    };
    let mut p = established();
    let th = *p.a.conn.transcript_hash().unwrap();
    let role_b = p.b.conn.role().unwrap();
    let mut rng = Rng(3);
    let other = FolderCredential::new(&FolderKey::from(folder(0x20))).unwrap();
    reject(
        "hint-matches-no-folder",
        &mut p,
        other.prove(&th, role_b, &mut |b| rng.fill(b)).unwrap(),
    );
    let mut p = established();
    p.a.credentials.clear();
    p.a.conn.refresh_folders();
    reject(
        "folder-held-but-paused",
        &mut p,
        cred.prove(&th, role_b, &mut |b| rng.fill(b)).unwrap(),
    );
    let mut p = established();
    let mut bad_seal = cred.prove(&th, role_b, &mut |b| rng.fill(b)).unwrap();
    bad_seal.sealed[0] ^= 1;
    reject("seal-does-not-open", &mut p, bad_seal);
    for (name, payload) in [
        ("tier-0", &[0x20u8, 0, 0x28, 1][..]),
        ("tier-4", &[0x20, 4, 0x28, 1]),
        ("folder-key-absent", &[0x20, 3]),
        ("folder-key-3", &[0x20, 3, 0x28, 3]),
    ] {
        let mut p = established();
        let hint = hk.hint(&th.0, role_b);
        let (nonce, sealed) = hk
            .seal_proof(&th.0, role_b, payload, &mut |b: &mut [u8]| b.fill(9))
            .unwrap();
        reject(
            name,
            &mut p,
            FolderProof {
                hint: hint.to_vec(),
                sealed,
                nonce: nonce.to_vec(),
            },
        );
    }
    let mut p = established();
    let role_a = p.a.conn.role().unwrap();
    reject(
        "reflected",
        &mut p,
        cred.prove(&th, role_a, &mut |b| rng.fill(b)).unwrap(),
    );
    let mut p = established();
    reject(
        "replayed-from-another-connection",
        &mut p,
        cred.prove(&TranscriptHash([1; 32]), role_b, &mut |b| rng.fill(b))
            .unwrap(),
    );
    // A sealed key made of this folder's ID and the other
    // folder's access key.
    let w = folder(0x10);
    let o_payload = FolderKey::from(folder(0x20).sealed_key()).payload();
    let mut mixed = o_payload.to_vec();
    mixed[2..34].copy_from_slice(w.verifier().folder_id().as_bytes());
    let mut halves = FolderKey::from_payload(Tier::Sealed, &mixed).unwrap();
    halves
        .learn_verifying_key(w.verifier().verifying_key())
        .unwrap();
    let mut p = established();
    reject(
        "key-of-two-folders-halves",
        &mut p,
        FolderCredential::new(&halves)
            .unwrap()
            .prove(&th, role_b, &mut |b| rng.fill(b))
            .unwrap(),
    );
    // The open-folder bound: 65 folders, one REJECTED.
    let many: Vec<FolderKey> = (0..65u8)
        .map(|i| FolderKey::from(folder(0x40 + i)))
        .collect();
    let mut b65 = Pair::new(0xa0, 0xb0, &many, &many);
    b65.settle();
    b65.b.prove_all(b65.now);
    b65.settle();
    let statuses = results(&b65.a);
    assert_eq!(statuses.iter().filter(|s| **s == 2).count(), 1);
    assert_eq!(statuses.len(), 65);
    // The peer's Hello not listing the folder's suite cannot be reached while
    // suite 1 is the only one: a peer without it has no common suite.

    // Envelopes and results that close.
    let mut closing = Vec::new();
    let mut close = |name: &str, bytes: Vec<u8>| {
        let got = feed("established", &bytes);
        assert_eq!(got, "close PROTOCOL_ERROR (Malformed)", "{name}");
        seed("folder_proof", name, &bytes[6..]);
        closing.push(json!({ "name": name, "input": super::input(&bytes), "outcome": got }));
    };
    let good = cred.prove(&th, role_b, &mut |b| rng.fill(b)).unwrap();
    close(
        "nonce-23-bytes",
        frame(&Message::FolderProof(FolderProof {
            nonce: vec![0; 23],
            ..good.clone()
        })),
    );
    close(
        "sealed-15-bytes",
        frame(&Message::FolderProof(FolderProof {
            sealed: vec![0; 15],
            ..good.clone()
        })),
    );
    close(
        "sealed-1025-bytes",
        frame(&Message::FolderProof(FolderProof {
            sealed: vec![0; 1025],
            ..good.clone()
        })),
    );
    close(
        "stray-proof-result",
        frame(&Message::ProofResult(ProofResult {
            hint: vec![1; 32],
            status: 1,
        })),
    );
    let mut status3 = Vec::new();
    prost::encoding::bytes::encode(1, &vec![1u8; 32], &mut status3);
    prost::encoding::uint32::encode(2, &3, &mut status3);
    close(
        "proof-result-status-3",
        Frame::new(0x8005, status3).unwrap().encode(),
    );
    // A second proof with the same hint, and the 257th.
    let mut p = established();
    let proof = frame(&Message::FolderProof(
        cred.prove(&th, role_b, &mut |b| rng.fill(b)).unwrap(),
    ));
    p.a.receive(p.now, &proof);
    p.a.receive(p.now, &proof);
    assert_eq!(ending(&p.a)["closed"], "PROTOCOL_ERROR");
    let mut p = established();
    for i in 0..=MAX_PROOFS_PER_CONNECTION {
        let mut hint = [0u8; 32];
        hint[..8].copy_from_slice(&(i as u64).to_be_bytes());
        p.a.receive(
            p.now,
            &frame(&Message::FolderProof(FolderProof {
                hint: hint.to_vec(),
                ..good.clone()
            })),
        );
    }
    assert_eq!(results(&p.a).len(), MAX_PROOFS_PER_CONNECTION);
    assert_eq!(ending(&p.a)["closed"], "PROTOCOL_ERROR");
    // A second result for the same proof.
    let mut p = established();
    p.a.prove_all(p.now);
    let ours = FolderProof::parse(&p.a.sent.last().unwrap().1[6..]).unwrap();
    let answer = frame(&Message::ProofResult(ProofResult {
        hint: ours.hint,
        status: 2,
    }));
    p.a.receive(p.now, &answer);
    assert_eq!(p.a.conn.state(), State::Established);
    p.a.receive(p.now, &answer);
    assert_eq!(ending(&p.a)["closed"], "PROTOCOL_ERROR");
    // PROOF_TIMEOUT with nothing open.
    let mut t = Pair::new(0xa0, 0xb0, &[key()], &[FolderKey::from(folder(0x20))]);
    t.settle();
    t.a.prove_all(t.now);
    t.b.prove_all(t.now);
    t.settle();
    t.advance(s(31));
    assert_eq!(ending(&t.a)["row"], "ProofTimeout");

    let value: Value = json!({
        "description": "protocol.md 8 item 5: the folder proof for the keys crate's fixed folder and th = 70 71 .. 8f (equal to its handshake.json), ACCEPTED between holders of each tier, REJECTED for every failure of 3.5 with the connection kept (but step 5, the folder's suite missing from the peer's Hello, which no peer can reach while suite 1 is the only suite: a Hello without it has no suite in common and is closed NO_COMMON_SUITE), the envelopes and results that close, a second proof and a second result, and PROOF_TIMEOUT. The open-folder bound: of 65 folders proved, 64 open and one is REJECTED.",
        "sealed_payloads": sealed,
        "accepted": accepted,
        "rejected": rejected,
        "open_folder_bound_results": statuses,
        "closing": closing,
        "proof_timeout": scenario(&t, &["FolderProofRejected", "ProofTimeout"], json!("each holds a folder the other lacks")),
    });
    check("folder_proof", &value);
}
