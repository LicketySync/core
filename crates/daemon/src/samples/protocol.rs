// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What devices send each other (`protocol.md` 2 to 4), and what a folder's
//! records, chunks and keys are, wherever they are kept (`keys.md`).

use licketysync_keys::chunk::{cipher_hash, open_chunk, seal_chunk};
use licketysync_keys::handshake::Role;
use licketysync_keys::keystring::Link;
use licketysync_keys::suite::sizes;
use licketysync_keys::{FolderKey, FolderVerifier, RecordHash, Signature, Suite, Tier, WriterId};
use licketysync_protocol::hello::TranscriptHash;
use licketysync_protocol::messages::{
    ChunkReply, ChunkRequest, Close, DeviceProof, FolderKey as FolderKeyMessage, FolderProof,
    FolderStatus, Hello, IndexRecords, IndexRequest, ProofResult, ReconcileOutcome, ReconcileReply,
    ReconcileRequest, Status, Unsupported,
};
use licketysync_protocol::proof::FolderCredential;
use licketysync_protocol::record::{
    Applied, Chunk, CleanupDraft, CleanupSeal, Dot, Group, IndexDraft, Kind, Meta, Record, Vector,
};
use licketysync_protocol::{
    ChunkStatus, CloseReason, FrameDecoder, Message, MessageType, Parse as _, ProofStatus,
};
use serde_json::json;

use super::{bytes, device, folder, hex, rising, text, value};

const CONTENT: &[u8] = b"What the first chunk of the file holds.";

/// One message of each type. Every field has a value that is not its default,
/// and that no other field of the message has, unless the protocol says
/// which it must have.
fn message(message_type: MessageType) -> Message {
    let folder_id = vec![0xf0; 32];
    match message_type {
        MessageType::Hello => Message::Hello(Box::new(Hello {
            device_public_key: device().public().to_hello().to_vec(),
            suites: vec![1, 0xff01],
            compressions: vec!["none".into(), "zstd".into()],
            hashes: vec!["blake3".into()],
            features: vec!["sample-1".into(), "sample-2".into()],
            max_message_size: 5_000_000,
            max_requests_in_flight: 17,
            nonce: vec![0xa1; 32],
            libp2p_identity: vec![0xa2; 32],
        })),
        MessageType::Close => Message::Close(Close {
            reason: CloseReason::UpdateNeeded.as_u32(),
            detail: "sample".into(),
        }),
        MessageType::DeviceProof => Message::DeviceProof(DeviceProof {
            signature: vec![0xa3; 3_309],
        }),
        MessageType::FolderProof => Message::FolderProof(FolderProof {
            hint: vec![0xa4; 32],
            sealed: vec![0xa5; 20],
            nonce: vec![0xa6; 24],
        }),
        MessageType::ProofResult => Message::ProofResult(ProofResult {
            hint: vec![0xa7; 32],
            status: ProofStatus::Rejected.as_u32(),
        }),
        MessageType::FolderKey => Message::FolderKey(FolderKeyMessage {
            folder_id,
            folder_vk: vec![0xa8; 1_952],
        }),
        MessageType::IndexRequest => Message::IndexRequest(IndexRequest {
            folder_id,
            max_records: 500,
            request_id: 18,
            epoch: 0x0102_0304_0506_0708,
            since: 1_900,
        }),
        MessageType::IndexRecords => Message::IndexRecords(IndexRecords {
            folder_id,
            records: vec![
                with_one_signature(signed_index()),
                with_one_signature(signed_cleanup()),
            ],
            more: true,
            request_id: 19,
            epoch: 0x1112_1314_1516_1718,
            through: 2_000,
            reset: false,
        }),
        MessageType::ChunkRequest => Message::ChunkRequest(ChunkRequest {
            folder_id,
            cipher_hash: vec![0xab; 32],
        }),
        MessageType::ChunkReply => Message::ChunkReply(ChunkReply {
            folder_id,
            cipher_hash: vec![0xac; 32],
            status: ChunkStatus::Ok.as_u32(),
            data: vec![0xad; 46],
        }),
        MessageType::ReconcileRequest => Message::ReconcileRequest(ReconcileRequest {
            folder_id,
            request_id: 20,
            prefix: vec![3, 15],
            digest: vec![0xae; 32],
        }),
        MessageType::ReconcileReply => Message::ReconcileReply(ReconcileReply {
            folder_id,
            request_id: 21,
            outcome: ReconcileOutcome::Children.as_u32(),
            children: (0..16).map(|n| vec![0xb0 + n; 32]).collect(),
            epoch: 0x2122_2324_2526_2728,
            through: 2_100,
        }),
        MessageType::Status => Message::Status(Status {
            folders: vec![FolderStatus {
                folder_id,
                index_records: 2_200,
                bytes_needed: 2_300,
                paused: true,
                free_disk_bytes: 2_400,
                chunks_stored: 2_500,
                extra_versions: 2_600,
            }],
            device_name: "sample device".into(),
        }),
        MessageType::Unsupported => Message::Unsupported(Unsupported {
            message_type: 0x7ffe,
        }),
    }
}

#[test]
fn every_kept_message_reads_as_what_was_sent() {
    let all = MessageType::ALL.map(|kind| (kind.name().to_lowercase(), message(kind)));
    // Goes with none of the rest.
    let reset = Message::IndexRecords(IndexRecords {
        folder_id: vec![0xf0; 32],
        request_id: 22,
        epoch: 0x3132_3334_3536_3738,
        reset: true,
        ..IndexRecords::default()
    });
    for (name, sent) in all
        .into_iter()
        .chain([("indexrecords-reset".into(), reset)])
    {
        let file = format!("frame-{name}.json");
        let what = format!("The frame of a message {}", sent.message_type().name());
        let kept = bytes(&file, &what, || sent.to_frame().unwrap().encode());
        let frame = FrameDecoder::decode_one(&kept, u32::MAX).unwrap();
        assert_eq!(frame.type_number(), sent.message_type().as_u16(), "{name}");
        let read = Message::parse(sent.message_type(), frame.body()).unwrap();
        assert_eq!(read, sent, "{name}");
        assert_eq!(sent.to_frame().unwrap().encode(), kept, "{name}");
    }
}

/// What a connection is known by to its proofs.
const TRANSCRIPT: TranscriptHash = TranscriptHash([0x77; 32]);

#[test]
fn the_kept_device_proof_verifies() {
    let kept = bytes(
        "device-proof.json",
        "The signature by which a device proves its key to a connection",
        || {
            let signature = device().sign_device_proof(&TRANSCRIPT.0, Role::A);
            signature.unwrap().as_bytes().to_vec()
        },
    );
    let signature = Signature::from_slice(&kept).unwrap();
    let verify = |role| {
        let device = device();
        device
            .public()
            .verify_device_proof(&TRANSCRIPT.0, role, &signature)
    };
    assert_eq!(verify(Role::A), Ok(()));
    assert!(verify(Role::B).is_err());
}

#[test]
fn the_kept_folder_proof_opens() {
    let credential = FolderCredential::new(&folder().read_key().into());
    let kept = bytes(
        "folder-proof.json",
        "The body of a message FolderProof, by which a device proves a read key",
        || {
            let rng = &mut |out: &mut [u8]| out.fill(0x55);
            let proof = credential.prove(&TRANSCRIPT, Role::B, rng);
            Message::FolderProof(proof.unwrap()).encode_body()
        },
    );
    let proof = FolderProof::parse(&kept).unwrap();
    let opened = credential.open(&TRANSCRIPT, Role::B, &proof).unwrap();
    assert_eq!(opened.tier, Tier::Read);
    assert!(!opened.needs_key);
}

#[test]
fn the_kept_chunk_opens() {
    let keys = folder().chunk_keys();
    let sealed = seal_chunk(&keys, CONTENT).unwrap();
    let kept = bytes("chunk.json", "A chunk as it is stored and sent", || {
        sealed.stored.clone()
    });
    assert_eq!(cipher_hash(&kept), sealed.cipher_hash);
    let content = open_chunk(&keys, &kept, &sealed.plain_hash).unwrap();
    assert_eq!(content.as_slice(), CONTENT);
    assert_eq!(kept, sealed.stored, "the same content seals to other bytes");
}

/// The dot of `counter`, under the writer ID that is all `writer`.
const fn dot(writer: u8, counter: u64) -> Dot {
    Dot {
        writer: WriterId([writer; 32]),
        counter,
    }
}

fn index_draft() -> IndexDraft {
    let keys = folder().chunk_keys();
    let pieces = [CONTENT, b"And the second."];
    let sealed = pieces.map(|piece| seal_chunk(&keys, piece).unwrap());
    IndexDraft {
        meta: Meta {
            path: "Fotos/Ärger im Büro.jpg".into(),
            kind: Kind::File,
            size: pieces.concat().len() as u64,
            mtime_ns: -1_234_567_890,
            mode: 0o640,
            plain_hashes: sealed.iter().map(|chunk| chunk.plain_hash).collect(),
            written_at: 1_800_000_000_000_000,
            dot: dot(0xd1, 1_800_000_000_000_001),
            vector: Vector::from_sorted(vec![dot(0xd1, 41), dot(0xd2, 42)]).unwrap(),
            deleted: false,
            tree: false,
        },
        chunks: sealed
            .iter()
            .map(|chunk| Chunk {
                cipher_hash: chunk.cipher_hash,
                stored_len: chunk.stored.len().try_into().unwrap(),
            })
            .collect(),
        replaces: vec![RecordHash([0xe1; 32]), RecordHash([0xe2; 32])],
    }
}

fn signed_index() -> Vec<u8> {
    let folder = folder();
    let rng = &mut |out: &mut [u8]| out.fill(0x66);
    let signed = index_draft().sign(&folder, &folder.record_keys(), rng);
    signed.unwrap().to_bytes()
}

fn cleanup_draft() -> CleanupDraft {
    CleanupDraft {
        dot: dot(0xd3, 1_800_000_000_000_002),
        forget_before: 1_700_000_000_000_000,
        groups: vec![
            Group {
                because: Some(RecordHash([0xe3; 32])),
                forget: vec![RecordHash([0xe4; 32]), RecordHash([0xe5; 32])],
            },
            Group {
                because: None,
                forget: vec![RecordHash([0xe6; 32])],
            },
        ],
    }
}

fn signed_cleanup() -> Vec<u8> {
    let folder = folder();
    let rng = &mut |out: &mut [u8]| out.fill(0x67);
    let signed = cleanup_draft().sign(&folder, &folder.record_keys(), rng);
    signed.unwrap().to_bytes()
}

/// A signed record with another signature, in place of its own, which is
/// another each time. The signature comes last, and only a reader of the record
/// checks it.
fn with_one_signature(mut record: Vec<u8>) -> Vec<u8> {
    let signature = record.len() - sizes::ML_DSA_65_SIG;
    record[signature..].fill(0xa9);
    record
}

/// The record that `kept` holds, once a reader's checks have passed.
fn accepted(kept: &[u8], verifier: &FolderVerifier) -> Record {
    let record = Record::from_bytes(kept, verifier).unwrap();
    record.verify(verifier).unwrap();
    assert_eq!(record.signed().to_bytes(), kept);
    record
}

#[test]
fn the_kept_index_record_reads_as_what_was_signed() {
    let folder = folder();
    let draft = index_draft();
    let what = "A signed index record, as it is stored and sent";
    let kept = bytes("record-index.json", what, signed_index);
    let record = accepted(&kept, folder.verifier());
    assert_eq!(record.chunks(), draft.chunks);
    assert_eq!(record.replaces(), draft.replaces);
    let tag = folder.record_keys().path_tag(&draft.meta.path);
    assert_eq!(record.path_tag(), Some(tag));
    let Ok(Applied::Index(meta)) = record.open(&folder.record_keys()) else {
        panic!("the record does not open")
    };
    // Its hashes are compared in constant time and have no `==`; `Debug` hides
    // what is secret, so the fields are compared one by one.
    let fields = |meta: &Meta| {
        (
            (meta.path.clone(), meta.kind, meta.size, meta.mtime_ns),
            (meta.mode, meta.written_at, meta.dot, meta.vector.clone()),
            (meta.deleted, meta.tree),
            meta.plain_hashes.iter().map(|h| h.0).collect::<Vec<_>>(),
        )
    };
    assert_eq!(fields(&meta), fields(&draft.meta));
}

#[test]
fn the_kept_cleanup_reads_as_what_was_signed() {
    let folder = folder();
    let draft = cleanup_draft();
    let what = "A signed cleanup, as it is stored and sent";
    let kept = bytes("record-cleanup.json", what, signed_cleanup);
    let record = accepted(&kept, folder.verifier());
    assert_eq!(record.groups(), draft.groups);
    let Ok(Applied::Cleanup(seal)) = record.open(&folder.record_keys()) else {
        panic!("the cleanup does not open")
    };
    let signed = CleanupSeal {
        dot: draft.dot,
        forget_before: draft.forget_before,
    };
    assert_eq!(seal, signed);
}

/// The folder's three keys, the strongest first.
fn keys() -> [FolderKey; 3] {
    let key = folder();
    let (read, sealed) = (key.read_key(), key.sealed_key());
    [key.into(), read.into(), sealed.into()]
}

#[test]
fn the_kept_key_strings_are_the_folders_keys() {
    let strings = || {
        let strings = keys().map(|key| hex(key.to_key_string().as_bytes()));
        json!(strings)
    };
    let what = "The write, read and sealed key of one folder as text, in hexadecimal";
    let kept = value("key-strings.json", what, strings);
    assert_eq!(kept, strings());
    for (kept, key) in kept.as_array().unwrap().iter().zip(keys()) {
        let kept = String::from_utf8(super::unhex(kept)).unwrap();
        let read = FolderKey::from_key_string(&kept).unwrap();
        assert_eq!(read.tier(), key.tier());
        assert_eq!(read.suite(), Suite::FOLDER);
        assert_eq!(read.payload(), key.payload());
    }
}

fn link() -> Link {
    let [_, read, _] = keys();
    Link {
        key: read,
        addresses: vec![
            "/ip4/192.0.2.1/udp/17962/quic-v1".into(),
            "/ip6/2001:db8::1/tcp/17962".into(),
        ],
        cert_hash: Some(rising::<34>(0x12).to_vec()),
    }
}

fn is_the_link(read: &Link) {
    let link = link();
    assert_eq!(read.key.payload(), link.key.payload());
    assert_eq!(read.addresses, link.addresses);
    assert_eq!(read.cert_hash, link.cert_hash);
}

#[test]
fn the_kept_link_reads_as_what_was_shared() {
    let written = || link().to_text().unwrap().to_string();
    let kept = text("key-link.json", "A link that shares a read key", written);
    is_the_link(&Link::parse(&kept).unwrap());
    assert_eq!(kept, written());
}

#[test]
fn the_kept_key_file_reads_as_what_was_shared() {
    let written = || link().to_file().unwrap().to_string();
    let kept = text("key-file.json", "A key file (.lskey)", written);
    is_the_link(&Link::parse_file(&kept).unwrap());
    assert_eq!(kept, written());
}
