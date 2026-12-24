// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The test vectors of `keys.md` section 9 and `suites.md` section 4.4.
//!
//! Each `vector_*` test computes its vectors with this crate, checks what they
//! must show (round trips, refusals and their causes), and compares them with
//! the committed data file under `tests/vectors/` byte for byte: the file must
//! be exactly the pretty-printed JSON of what the test computes, so a change
//! of one bit in any output, or in the file, fails the test that names it.
//! Every `derive_key` label has its own test, named after the label; the
//! labels of the other modes are covered by the vectors that use them. To
//! regenerate the files after a reviewed change of format, run
//! `LICKETYSYNC_REGENERATE_VECTORS=1 cargo test -p licketysync-keys vector_`
//! and review the diff. Signatures are the deterministic variant's and
//! every random input is a fixed byte, so the files reproduce exactly
//! (`keys.md` 0.2 and section 9); [`checked`] verifies each under both ML-DSA
//! crates, and a hedged signature of the same body besides.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "test code: short key names mirror the spec's examples"
)]

use prost::Message as _;
use serde_json::{Value, json};

use crate::chunk::{self, MAX_STORED_LEN, cipher_hash, open_chunk, padme, seal_chunk};
use crate::device::{DeviceKey, DhtKey, Libp2pIdentity};
use crate::discovery;
use crate::folder::{FolderKey, WriteKey};
use crate::handshake::Role;
use crate::ids::{PathTag, RecordHash, SetDigest};
use crate::key_store::{self, StoreKey};
use crate::keystring::{HRP_READ, HRP_SEALED, HRP_WRITE, LINK_PREFIX, Link, bech32m_encode};
use crate::labels::{self, REGISTRY, derive_key, labelled_hash};
use crate::linking::{self, LinkCode};
use crate::records::{RecordType, SignedRecord};
use crate::sealed_meta::MAX_INDEX_SEALED_BYTES;
use crate::secret::{DeviceSeed, LinkSecret, WriteSecret};
use crate::sig::{Signature, Signing};
use crate::suite::{Suite, Tier};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/");

/// The fuzz targets' seed corpora (`fuzz/seeds/<target>/`).
const SEEDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/");

fn regenerating() -> bool {
    std::env::var_os("LICKETYSYNC_REGENERATE_VECTORS").is_some()
}

/// Writes a fuzz seed for `target` when regenerating.
fn seed(target: &str, name: &str, bytes: &[u8]) {
    if regenerating() {
        let dir = format!("{SEEDS}{target}");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(format!("{dir}/{name}"), bytes).unwrap();
    }
}

fn h(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn fixed32(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i).unwrap()))
}

fn dbg<T: core::fmt::Debug>(v: &T) -> Value {
    Value::String(format!("{v:?}"))
}

fn record(r: &SignedRecord) -> Value {
    json!({ "body": h(r.body()), "signature": h(r.signature().as_bytes()), "record_hash": h(&r.hash().0) })
}

fn file_text(generated: &Value) -> String {
    serde_json::to_string_pretty(generated).unwrap() + "\n"
}

/// Compares `generated` with the committed `name.json`, entry by entry for a
/// readable failure and then byte for byte, or writes it when regenerating.
fn check(name: &str, generated: &Value) {
    let path = format!("{DIR}{name}.json");
    if regenerating() {
        std::fs::write(&path, file_text(generated)).unwrap();
        return;
    }
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}; regenerate the vectors"));
    let committed: Value = serde_json::from_str(&text).unwrap();
    if let (Some(a), Some(b)) = (committed.as_object(), generated.as_object()) {
        for key in a.keys().chain(b.keys()) {
            assert_eq!(a.get(key), b.get(key), "{name}.json: entry {key:?} changed");
        }
    }
    assert_eq!(&committed, generated, "{name}.json changed");
    assert_eq!(
        text,
        file_text(generated),
        "{name}.json is not byte for byte"
    );
}

fn write_key(start: u8) -> WriteKey {
    WriteKey::from_secret(Suite::ONE, WriteSecret::from_bytes(fixed32(start)))
        .unwrap()
        .with_signing(Signing::Deterministic)
        .unwrap()
}

/// The vectors' folder: the write secret `00 01 .. 1f` plus `0x10`.
fn folder_key() -> WriteKey {
    write_key(0x10)
}

/// A second folder, for "another folder's key".
fn other_folder_key() -> WriteKey {
    write_key(0x20)
}

/// Section 9 item 1.
#[test]
fn vector_folder_derivations() {
    let w = folder_key();
    let dk = w.data_key();
    let r = FolderKey::from(w.read_key());
    let s = FolderKey::from(w.sealed_key());
    // One direction only: every tier derives the folder ID and the access key.
    for k in [&r, &s] {
        assert_eq!(k.folder_id(), w.verifier().folder_id());
        assert_eq!(
            crate::folder::tests::access_key_of(k),
            *dk.access_key().expose()
        );
    }
    check(
        "folder",
        &json!({
            "suite": 1,
            "write_secret": h(w.secret().expose()),
            "folder_signing_seed": h(&*derive_key(labels::FOLDER_ML_DSA_65, w.secret().expose())),
            "folder_vk": h(w.verifier().verifying_key()),
            "folder_id": h(&w.verifier().folder_id().0),
            "data_key": h(dk.expose()),
            "access_key": h(dk.access_key().expose()),
            "chunk_key": h(dk.chunk_key().expose()),
            "chunk_nonce_key": h(dk.chunk_nonce_key().expose()),
            "chunk_hash_key": h(dk.chunk_hash_key().expose()),
            "chunk_table_key": h(dk.chunk_table_key().expose()),
            "chunk_cut_key": h(dk.chunk_cut_key().expose()),
            "record_key": h(dk.record_key().expose()),
            "path_tag_key": h(dk.path_tag_key().expose()),
            "hint_key": h(dk.access_key().hint_key().expose()),
            "payload_key": h(dk.access_key().payload_key().expose()),
            "write_payload": h(&FolderKey::from(folder_key()).payload()),
            "read_payload": h(&r.payload()),
            "sealed_payload": h(&s.payload()),
            "stored_read_key": h(&r.to_stored()),
        }),
    );
}

/// Section 9 item 2.
#[test]
fn vector_key_string() {
    let w = FolderKey::from(folder_key());
    let r = w.lowered(Tier::Read).unwrap();
    let s = w.lowered(Tier::Sealed).unwrap();
    let strings: Vec<Value> = [&w, &r, &s]
        .iter()
        .map(|k| {
            let lower = k.to_key_string().to_string();
            let upper = k.to_qr_string().to_string();
            for text in [&lower, &upper] {
                let back = FolderKey::from_key_string(text).unwrap();
                assert_eq!(back.tier(), k.tier());
                assert_eq!(*back.payload(), *k.payload());
            }
            json!({ "tier": k.tier().as_u8(), "lower": lower, "upper": upper, "payload": h(&k.payload()) })
        })
        .collect();
    let enc = |hrp: &str, payload: &[u8]| {
        bech32m_encode(&bech32::Hrp::parse_unchecked(hrp), payload, false).to_string()
    };
    let read_payload = r.payload().to_vec();
    let write_payload = w.payload().to_vec();
    let read_string = r.to_key_string().to_string();
    let mut mixed = read_string.clone();
    let letter = 10 + read_string[10..].find(char::is_alphabetic).unwrap();
    mixed[letter..=letter].make_ascii_uppercase();
    let flip = |c: char| if c == 'q' { "p" } else { "q" };
    let mut flipped = read_string.clone();
    flipped.replace_range(20..21, flip(read_string.as_bytes()[20] as char));
    let mut padding: Vec<bech32::Fe32> = {
        use bech32::ByteIterExt as _;
        write_payload.iter().copied().bytes_to_fes().collect()
    };
    *padding.last_mut().unwrap() = bech32::Fe32::try_from(1u8).unwrap();
    let padding: String = {
        use bech32::Fe32IterExt as _;
        padding
            .into_iter()
            .with_checksum::<bech32::Bech32m>(&bech32::Hrp::parse_unchecked(HRP_WRITE))
            .chars()
            .collect()
    };
    let with_suite = |payload: &[u8], suite: u8| {
        let mut p = payload.to_vec();
        p[0] = 0;
        p[1] = suite;
        p
    };
    let rejected: Vec<Value> = [
        ("mixed case", mixed),
        ("one flipped character", flipped),
        (
            "prefix other than lsw, lsr and lss",
            enc("lsx", &read_payload),
        ),
        (
            "Bech32 (non-m) checksum",
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse_unchecked(HRP_READ), &read_payload)
                .unwrap(),
        ),
        ("write payload under lsr", enc(HRP_READ, &write_payload)),
        ("read payload under lsw", enc(HRP_WRITE, &read_payload)),
        (
            "read payload one byte short",
            enc(HRP_READ, &read_payload[..65]),
        ),
        (
            "read payload one byte long (118 characters, over the 116 a decoder takes)",
            enc(HRP_READ, &[&read_payload[..], &[0]].concat()),
        ),
        (
            "write payload one byte short",
            enc(HRP_WRITE, &write_payload[..33]),
        ),
        (
            "write payload one byte long",
            enc(HRP_WRITE, &[&write_payload[..], &[0]].concat()),
        ),
        ("payload of 1 byte", enc(HRP_SEALED, &[1])),
        ("non-zero padding bit", padding),
        ("suite 0", enc(HRP_READ, &with_suite(&read_payload, 0))),
        (
            "suite 2, not implemented",
            enc(HRP_WRITE, &with_suite(&write_payload, 2)),
        ),
        (
            "suite 2, not implemented, with a length other than suite 1's",
            enc(HRP_WRITE, &with_suite(&read_payload, 2)),
        ),
    ]
    .iter()
    .map(|(name, s)| {
        let e = FolderKey::from_key_string(s).unwrap_err();
        json!({ "name": name, "string": s, "error": dbg(&e), "message": e.to_string() })
    })
    .collect();
    // Both suite-2 strings are refused for their suite, whatever their length.
    for newer in rejected
        .iter()
        .filter(|r| r["name"].as_str().unwrap().starts_with("suite 2"))
    {
        assert_eq!(
            newer["message"],
            "this key needs a newer release of LicketySync"
        );
    }
    // The verification key a read or sealed holder is sent (section 1.4).
    let write = folder_key();
    let v = write.verifier();
    let (one, vk) = (Suite::ONE, v.verifying_key());
    assert_eq!(
        crate::FolderVerifier::check(one, v.folder_id(), vk).as_ref(),
        Ok(v)
    );
    let mut bit = *vk;
    bit[0] ^= 1;
    // Another suite number, in the key's own field and in the hash.
    let id_of = |label, suite: u8| crate::FolderId(labelled_hash(label, &[&[0, suite], vk]));
    let two = Suite::from_wire(2).unwrap();
    let refused: Vec<Value> = [
        ("one bit flipped", one, v.folder_id(), bit.to_vec()),
        ("one byte short", one, v.folder_id(), vk[..1951].to_vec()),
        ("one byte long", one, v.folder_id(), [&vk[..], &[0]].concat()),
        ("under suite 2", two, v.folder_id(), vk.to_vec()),
        (
            "against the ID it would have under suite 2",
            one,
            id_of(labels::HASH_ID_FOLDER, 2),
            vk.to_vec(),
        ),
        (
            "against the ID a device key's hash would give it",
            one,
            id_of(labels::HASH_ID_DEVICE, 1),
            vk.to_vec(),
        ),
    ]
    .iter()
    .map(|(name, suite, id, vk)| {
        let e = crate::FolderVerifier::check(*suite, *id, vk).unwrap_err();
        json!({ "name": name, "suite": suite.as_u16(), "folder_id": h(&id.0), "folder_vk": h(vk), "error": dbg(&e) })
    })
    .collect();
    check(
        "key_string",
        &json!({
            "write_secret": h(&fixed32(0x10)),
            "strings": strings,
            "rejected": rejected,
            "verification_key": { "folder_id": h(&v.folder_id().0), "folder_vk": h(vk), "refused": refused },
        }),
    );
}

/// Section 9 item 3.
#[test]
fn vector_words() {
    let w = folder_key();
    let text = w.to_words().unwrap().to_string();
    let words: Vec<&str> = text.split(' ').collect();
    assert_eq!(words.len(), 24);
    assert_eq!(text, text.to_lowercase(), "shown in lower case");
    let prefixes: Vec<&str> = words.iter().map(|w| &w[..w.len().min(4)]).collect();
    // Words in title, upper and lower case by turns (letter by letter
    // alternation would read to the spelling checker as typos).
    let mixed: String = words
        .iter()
        .enumerate()
        .map(|(i, w)| match i % 3 {
            0 => w[..1].to_ascii_uppercase() + &w[1..],
            1 => w.to_ascii_uppercase(),
            _ => (*w).to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    let spaced = format!(
        "  {}\t{}\n{}   {}\r\n{} ",
        words[..5].join(" "),
        words[5..10].join("\t"),
        words[10..15].join("  "),
        words[15..20].join("\n"),
        words[20..].join(" \t ")
    );
    let accepted: Vec<Value> = [
        ("upper case", text.to_uppercase()),
        ("mixed case", mixed),
        ("tabs, line breaks and repeated spaces", spaced),
        ("four-letter prefixes", prefixes.join(" ")),
    ]
    .iter()
    .map(|(name, entry)| {
        let back = WriteKey::from_words(entry).unwrap();
        assert!(bool::from(back.secret().ct_eq(w.secret())), "{name}");
        json!({ "name": name, "words": entry })
    })
    .collect();
    let list = bip39::Language::English.word_list();
    let last = list.iter().position(|w| *w == words[23]).unwrap();
    let mut bad_checksum = words.clone();
    bad_checksum[23] = list[(last + 1) % 2048];
    let mut twenty_five = words.clone();
    twenty_five.push(words[0]);
    let mut no_word = words.clone();
    no_word[5] = "notaword";
    // A three-letter prefix of a longer word that is not itself a word.
    let (at, three) = words
        .iter()
        .enumerate()
        .find_map(|(i, w)| {
            let p = &w[..3];
            (w.len() > 3 && !list.contains(&p)).then_some((i, p))
        })
        .unwrap();
    let mut short_prefix = words.clone();
    short_prefix[at] = three;
    let refused: Vec<Value> = [
        ("23 tokens", words[..23].join(" ")),
        ("25 tokens", twenty_five.join(" ")),
        ("a token in the alphabet that is no word", no_word.join(" ")),
        (
            "a three-letter prefix of a longer word",
            short_prefix.join(" "),
        ),
        ("24 valid words with a bad checksum", bad_checksum.join(" ")),
    ]
    .iter()
    .map(|(name, p)| {
        let e = WriteKey::from_words(p).unwrap_err();
        json!({ "name": name, "words": p, "error": dbg(&e), "message": e.to_string() })
    })
    .collect();
    assert_eq!(refused[0]["message"], "23 words; a write key has 24");
    assert_eq!(refused[1]["message"], "25 words; a write key has 24");
    check(
        "words",
        &json!({
            "write_secret": h(w.secret().expose()),
            "words": text,
            "accepted": accepted,
            "refused": refused,
        }),
    );
}

/// Base58btc, for the libp2p peer ID's text form.
fn base58(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u32> = Vec::new();
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in &mut digits {
            carry += *d << 8;
            *d = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut s = "1".repeat(zeros);
    s.extend(
        digits
            .iter()
            .rev()
            .map(|d| char::from(ALPHABET[usize::try_from(*d).unwrap()])),
    );
    s
}

fn device_seed(start: u8) -> DeviceSeed {
    DeviceSeed::from_bytes(fixed32(start))
}

fn device_key(start: u8) -> DeviceKey {
    DeviceKey::from_device_seed(&device_seed(start), Signing::Deterministic).unwrap()
}

/// A vector's signature, once both ML-DSA crates verify it over `label || 0x00
/// || body` and a hedged signature of the same body verifies too.
fn checked<'s>(
    pk: &[u8; 1952],
    label: labels::SigLabel,
    body: &[u8],
    signature: &'s Signature,
    hedged: &Signature,
) -> &'s [u8] {
    let message = [label.as_str().as_bytes(), &[0], body].concat();
    for sig in [signature, hedged] {
        crate::mldsa::tests::both_verify(pk, &message, sig.as_bytes());
    }
    signature.as_bytes()
}

/// Section 9 item 4. The peer ID is the identity multihash of the protobuf
/// encoding of the Ed25519 public key (libp2p peer-ids specification); the
/// `net` crate's `peer_id_of_the_keys_test_seed_is_the_keys_vector` checks
/// it against `libp2p-identity`.
#[test]
fn vector_device() {
    let seed = device_seed(0xa0);
    let device = device_key(0xa0);
    let hedged = DeviceKey::from_device_seed(&seed, Signing::Hedged).unwrap();
    let identity = Libp2pIdentity::from_device_seed(&seed);
    let dht = DhtKey::from_device_seed(&seed);
    let mut peer_id = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    peer_id.extend_from_slice(&identity.public_key());
    let text = base58(&peer_id);
    assert!(text.starts_with("12D3KooW"), "{text}");
    let item = b"bep44 test item";
    let th = fixed32(0x70);
    let proof_a = device.sign_device_proof(&th, Role::A).unwrap();
    let proof_b = device.sign_device_proof(&th, Role::B).unwrap();
    for (role, proof) in [(Role::A, &proof_a), (Role::B, &proof_b)] {
        assert_eq!(
            device.public().verify_device_proof(&th, role, proof),
            Ok(())
        );
        assert!(
            device
                .public()
                .verify_device_proof(&th, role.peer(), proof)
                .is_err()
        );
        checked(
            device.public().key_bytes(),
            labels::SIG_DEVICE_PROOF,
            &[&th[..], &[role.as_u8()]].concat(),
            proof,
            &hedged.sign_device_proof(&th, role).unwrap(),
        );
    }
    for (name, role, proof) in [
        ("role-a", Role::A, &proof_a),
        ("role-b", Role::B, &proof_b),
        ("the-other-role", Role::A, &proof_b),
    ] {
        let hello = device.public().to_hello();
        let input = [&hello[..], proof.as_bytes(), &th, &[role.as_u8()]].concat();
        crate::test_vectors::seed("device_proof_verify", name, &input);
    }
    check(
        "device",
        &json!({
            "device_seed": h(seed.expose()),
            "device_key_seed": h(&*derive_key(labels::KEY_DEVICE_ML_DSA_65, seed.expose())),
            "device_pk": h(device.public().key_bytes()),
            "hello_device_public_key": h(&device.public().to_hello()),
            "device_id": h(&device.device_id().0),
            "libp2p_identity_seed": h(&*identity.expose_seed()),
            "libp2p_identity_pk": h(&identity.public_key()),
            "libp2p_peer_id": h(&peer_id),
            "libp2p_peer_id_text": text,
            "dht_key_seed": h(&*derive_key(labels::KEY_DHT_BEP44, seed.expose())),
            "dht_pk": h(&dht.public_key()),
            "dht_signed_item": h(item),
            "dht_signature": h(&dht.sign_bep44(item)),
            "transcript_hash": h(&th),
            "device_proof_role_a": h(proof_a.as_bytes()),
            "device_proof_role_b": h(proof_b.as_bytes()),
        }),
    );
}

/// Section 9 item 5.
#[test]
fn vector_discovery() {
    let salt: [u8; 16] = core::array::from_fn(|i| 0x51 + u8::try_from(i).unwrap());
    let folder = folder_key().verifier().folder_id();
    let announcer = Libp2pIdentity::from_device_seed(&device_seed(0xa0)).public_key();
    let other = Libp2pIdentity::from_device_seed(&device_seed(0xb0)).public_key();
    let now = 1_800_000_000u64;
    let minute = discovery::unix_minute(now);
    let tag = discovery::peer_tag(&salt, &announcer);
    assert_ne!(
        discovery::peer_tag(&salt, &other),
        tag,
        "a peer tag that does not match the authenticated identity is refused"
    );
    assert!(
        discovery::minute_in_window(minute, minute + 5)
            && discovery::minute_in_window(minute, minute - 5)
    );
    assert!(
        !discovery::minute_in_window(minute, minute + 6)
            && !discovery::minute_in_window(minute, minute - 6)
    );
    // The 11 IDs a listener tries at that minute (section 9 item 5).
    let lan_id_at = |m: u64| discovery::lan_id(&salt, &folder, &tag, m);
    let tried: Vec<[u8; 16]> = (minute - 5..=minute + 5).map(lan_id_at).collect();
    assert_eq!(tried.len(), 11);
    for (m, found) in [(5, true), (6, false)] {
        assert_eq!(tried.contains(&lan_id_at(minute - m)), found);
        assert_eq!(tried.contains(&lan_id_at(minute + m)), found);
    }
    let day = discovery::unix_day(now);
    let ids = discovery::dht_lookup_ids(&folder, day);
    check(
        "discovery",
        &json!({
            "salt": h(&salt),
            "folder_id": h(&folder.0),
            "announcer_libp2p_pk": h(&announcer),
            "unix_seconds": now,
            "minute": minute,
            "peer_tag": h(&tag),
            "lan_id": h(&discovery::lan_id(&salt, &folder, &tag, minute)),
            "lan_ids_a_listener_tries": tried.iter().map(|id| h(id)).collect::<Vec<_>>(),
            "lan_ids_refused": { "minute_minus_6": h(&lan_id_at(minute - 6)), "minute_plus_6": h(&lan_id_at(minute + 6)) },
            "window": { "accepted": [minute - 5, minute + 5], "refused": [minute - 6, minute + 6] },
            "mismatched_identity": h(&other),
            "mismatched_peer_tag": h(&discovery::peer_tag(&salt, &other)),
            "day": day,
            "dht_id_yesterday": h(&ids[0]),
            "dht_id_today": h(&ids[1]),
            "dht_id_tomorrow": h(&ids[2]),
        }),
    );
}

/// The vectors' raw chunk: 300 bytes.
fn raw_chunk() -> Vec<u8> {
    (0..300u32)
        .map(|i| u8::try_from(i * 7 % 256).unwrap())
        .collect()
}

/// Section 9 item 6.
#[test]
fn vector_chunk() {
    let w = folder_key();
    let folder = w.verifier().folder_id();
    let keys = w.chunk_keys();
    let raw = raw_chunk();
    let sealed = seal_chunk(&keys, &raw).unwrap();
    let plain = sealed.plain_hash;
    assert!(bool::from(plain.ct_eq(&keys.plain_hash(&raw))));
    assert_eq!(
        &*open_chunk(&keys, &sealed.stored, &plain).unwrap(),
        &raw[..]
    );
    let mut bad_tag = sealed.stored.clone();
    *bad_tag.last_mut().unwrap() ^= 1;
    let forged = |pt: &[u8]| chunk::seal_plaintext_for_test(&keys, pt);
    let variants: Vec<(&str, Vec<u8>, chunk::PlainHash)> = vec![
        ("bad tag", bad_tag, plain),
        (
            "non-zero padding",
            forged(&[0, 0, 0, 0, 3, 1, 2, 3, 0, 1]),
            plain,
        ),
        (
            "payload length over L' - 5",
            forged(&[0, 0, 0, 0, 6, 1, 2, 3, 0, 0]),
            plain,
        ),
        ("empty payload", forged(&[0; 10]), plain),
        (
            "unsupported compression code",
            forged(&[2, 0, 0, 0, 3, 1, 2, 3, 0, 0]),
            plain,
        ),
        ("stored length not a Padme length", vec![0; 49], plain),
        (
            "bad plain hash",
            sealed.stored.clone(),
            keys.plain_hash(b"another chunk"),
        ),
    ];
    let mut corrupt: Vec<Value> = variants
        .iter()
        .map(|(name, stored, expected)| {
            json!({ "name": name, "stored": h(stored), "expected_plain_hash": h(&expected.0), "error": dbg(&open_chunk(&keys, stored, expected).err()) })
        })
        .collect();
    let over = vec![0u8; MAX_STORED_LEN + 1];
    corrupt.push(json!({ "name": "stored length over the bound", "stored_len": over.len(), "error": dbg(&open_chunk(&keys, &over, &plain).err()) }));
    // Compression 0 with a payload one byte over MAX_CHUNK_PLAINTEXT, in a
    // plaintext long enough to hold it. Its 4 325 416 stored bytes are given
    // by their plaintext's header, padded length, nonce and ciphertext hash
    // rather than in full: the plaintext is the header and zeros, the nonce is
    // the convergent one, so they rebuild exactly.
    let over_plaintext = chunk::over_the_bound_plaintext();
    let over_stored = forged(&over_plaintext);
    assert_eq!(over_stored.len(), MAX_STORED_LEN);
    corrupt.push(json!({
        "name": "compression 0 payload over MAX_CHUNK_PLAINTEXT",
        "plaintext_header": h(&over_plaintext[..chunk::HEADER_LEN]),
        "padded_length": over_plaintext.len(),
        "nonce": h(&over_stored[..24]),
        "stored_len": over_stored.len(),
        "stored_cipher_hash": h(&cipher_hash(&over_stored).0),
        "error": dbg(&open_chunk(&keys, &over_stored, &plain).err()),
    }));
    let other = other_folder_key();
    let other_keys = other.chunk_keys();
    let elsewhere = seal_chunk(&other_keys, &raw).unwrap();
    assert_ne!(elsewhere.stored, sealed.stored);
    check(
        "chunk",
        &json!({
            "write_secret": h(w.secret().expose()),
            "folder_id": h(&folder.0),
            "raw": h(&raw),
            "plain_hash": h(&plain.0),
            "padded_length": padme(305).unwrap(),
            "nonce": h(&sealed.stored[..24]),
            "stored": h(&sealed.stored),
            "cipher_hash": h(&sealed.cipher_hash.0),
            "corrupt": corrupt,
            "under_another_folder": {
                "write_secret": h(other.secret().expose()),
                "stored": h(&elsewhere.stored),
                "cipher_hash": h(&elsewhere.cipher_hash.0),
                "error_under_this_folder": dbg(&open_chunk(&keys, &elsewhere.stored, &plain).err()),
            },
        }),
    );
}

/// Section 9 item 6, the chunker (`keys.md` 3.2): every value computed by
/// the independent reference in `chunker::tests::reference` (BLAKE3, the
/// digests term by term, AES one block at a time, the rule as written), and
/// every cut also found by the chunker itself. Windows are named by their
/// bytes; inputs by how they are made: `SplitMix64` from seed 0 (little-endian
/// words) and zeros. Table entries and digests are given as hexadecimal
/// numbers, the block AES encrypts and its ciphertext as bytes.
#[test]
fn vector_chunker() {
    use crate::chunker::tests::reference::{Reference, splitmix};
    use crate::chunker::{CUT_BITS, MIN_CHUNK_LEN, WINDOW};
    const MAX: usize = chunk::MAX_CHUNK_PLAINTEXT;
    let ends_of = crate::chunker::tests::ends;
    let w = folder_key();
    let r = Reference::new(w.data_key().expose());
    let mut chunker = w.chunk_keys().chunker();
    let tables: Vec<Value> = [0u8, 127, 255]
        .iter()
        .map(|&i| json!({ "i": i, "t0": format!("{:016x}", r.table(0, i)), "t1": format!("{:016x}", r.table(1, i)) }))
        .collect();
    let window = |name: &str, bytes: &[u8]| {
        let [d0, d1] = r.digests(bytes);
        json!({
            "name": name,
            "bytes": h(bytes),
            "d0": format!("{d0:016x}"),
            "d1": format!("{d1:016x}"),
            "block": h(&r.block(bytes)),
            "c": h(&r.cipher(bytes)),
            "cut": r.decides(bytes, CUT_BITS),
        })
    };
    let counting: Vec<u8> = (0..64).collect();
    let mut oldest = counting.clone();
    oldest[0] = 0xff;
    let data = splitmix(0, 8 << 20);
    // Each window's decision, computed once and shared by the inputs that
    // are prefixes of `data`, whose windows are the same.
    let mut memo: Vec<Option<bool>> = vec![None; data.len()];
    let mut ends = |n: usize| {
        Reference::cuts_by(n, MIN_CHUNK_LEN, MAX, |k| {
            *memo[k].get_or_insert_with(|| r.decides(&data[k + 1 - WINDOW..=k], CUT_BITS))
        })
    };
    let full = ends(data.len());
    assert!(full.len() >= 3 && full[0] < MAX, "{full:?}");
    let first_cut = &data[full[0] - WINDOW..full[0]];
    let mut inputs = Vec::new();
    for (name, n) in [
        ("splitmix64 seed 0, 8 MiB", data.len()),
        ("its first 0 bytes", 0),
        ("its first byte", 1),
        ("its first MIN - 1 bytes", MIN_CHUNK_LEN - 1),
        ("its first MIN bytes", MIN_CHUNK_LEN),
        ("its first MAX bytes", MAX),
        ("its first MAX + 1 bytes", MAX + 1),
    ] {
        let want = ends(n);
        assert_eq!(ends_of(&mut chunker, &data[..n]), want, "{name}");
        inputs.push(json!({ "name": name, "len": n, "ends": want }));
    }
    let zeros = vec![0u8; 9 << 20];
    let zero_cuts = r.decides(&zeros[..WINDOW], CUT_BITS);
    let want = Reference::cuts_by(zeros.len(), MIN_CHUNK_LEN, MAX, |_| zero_cuts);
    assert_eq!(ends_of(&mut chunker, &zeros), want, "zeros");
    inputs.push(json!({ "name": "zeros, 9 MiB", "len": zeros.len(), "ends": want }));
    // A cut at a chunk's first evaluated position, k = MIN - 1: the window
    // that cuts, placed to end there.
    let name = "MIN - 64 zero bytes, the window that ends the first chunk of splitmix64 seed 0, then MIN zero bytes";
    let mut at_min = vec![0u8; MIN_CHUNK_LEN - WINDOW];
    at_min.extend_from_slice(first_cut);
    at_min.resize(2 * MIN_CHUNK_LEN, 0);
    let want = r.cuts(&at_min, MIN_CHUNK_LEN, MAX, CUT_BITS);
    assert_eq!(want.first(), Some(&MIN_CHUNK_LEN), "a cut at MIN - 1");
    assert_eq!(ends_of(&mut chunker, &at_min), want, "{name}");
    inputs.push(json!({ "name": name, "len": at_min.len(), "ends": want }));
    let other = other_folder_key();
    let r2 = Reference::new(other.data_key().expose());
    let elsewhere = r2.cuts(&data, MIN_CHUNK_LEN, MAX, CUT_BITS);
    assert_eq!(ends_of(&mut other.chunk_keys().chunker(), &data), elsewhere);
    assert!(
        full[..full.len() - 1]
            .iter()
            .all(|e| !elsewhere.contains(e)),
        "another folder's keys cut elsewhere"
    );
    // The fuzz target's seeds: three bytes of length, a byte choosing the
    // pieces and the length's scale (0: the full length), then the pattern
    // (fuzz/fuzz_targets/chunker.rs).
    seed("chunker", "zeros-8mib", &[0x80, 0x00, 0x01, 0]);
    let mut patterned = vec![0x80, 0x00, 0x00, 5];
    patterned.extend_from_slice(&data[..64]);
    seed("chunker", "pattern-8mib", &patterned);
    seed("chunker", "min-counter", &[0x08, 0x00, 0x00, 3, 0x5a]);
    seed("chunker", "short", &[0x00, 0x10, 0x00, 1, b'a', b'b', b'c']);
    check(
        "chunker",
        &json!({
            "write_secret": h(w.secret().expose()),
            "min": MIN_CHUNK_LEN,
            "max": MAX,
            "window": WINDOW,
            "cut_bits": CUT_BITS,
            "tables": tables,
            "windows": [
                window("64 zero bytes", &[0; 64]),
                window("the bytes 0 to 63", &counting),
                window("the bytes 0 to 63, the oldest changed to ff", &oldest),
                window("the window that ends the first chunk of splitmix64 seed 0", first_cut),
            ],
            "inputs": inputs,
            "under_another_folder": {
                "write_secret": h(other.secret().expose()),
                "input": "splitmix64 seed 0, 8 MiB",
                "ends": elsewhere,
            },
        }),
    );
}

/// An independent Padmé: the highest set bit and its bit length by loops,
/// rounding up by division.
fn padme_reference(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let mut e = 0u32;
    while (l >> (e + 1)) != 0 {
        e += 1;
    }
    let mut s = 0u32;
    while (e >> s) != 0 {
        s += 1;
    }
    let step = 1u64 << (e - s);
    l.div_ceil(step) * step
}

/// Section 9 item 7.
#[test]
fn vector_padme() {
    let examples: Vec<[u64; 2]> = [5u64, 9, 100, 1000, 65_537, 1_048_577]
        .iter()
        .map(|l| [*l, padme(*l).unwrap_or(0)])
        .collect();
    assert_eq!(
        examples.iter().map(|p| p[1]).collect::<Vec<_>>(),
        vec![5, 10, 104, 1024, 67_584, 1_081_344]
    );
    // SplitMix64, seeded: 1000 lengths spread over 1 byte to 2^40.
    let mut state = 0x6c69_636b_6574_7973u64;
    let mut next = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let random: Vec<[u64; 2]> = (0..1000)
        .map(|_| {
            let bits = next() % 40 + 1;
            let l = next() % (1u64 << bits) + 1;
            assert_eq!(padme(l), Some(padme_reference(l)), "padme({l})");
            [l, padme(l).unwrap_or(0)]
        })
        .collect();
    check("padme", &json!({ "examples": examples, "random": random }));
}

/// The index record of `protocol.md` 4.4, mirrored here for the vectors only;
/// the protocol crate owns the schema.
#[derive(Clone, PartialEq, prost::Message)]
struct IndexRecord {
    #[prost(uint32, tag = "1")]
    suite: u32,
    #[prost(uint32, tag = "2")]
    record_type: u32,
    #[prost(bytes = "vec", tag = "3")]
    folder_id: Vec<u8>,
    #[prost(message, repeated, tag = "12")]
    chunks: Vec<ChunkRef>,
    #[prost(bytes = "vec", tag = "13")]
    sealed: Vec<u8>,
    #[prost(bytes = "vec", tag = "15")]
    path_tag: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "17")]
    replaces: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ChunkRef {
    #[prost(bytes = "vec", tag = "1")]
    cipher_hash: Vec<u8>,
    #[prost(uint32, tag = "2")]
    stored_len: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SealedMeta {
    #[prost(string, tag = "1")]
    path: String,
    #[prost(uint32, tag = "2")]
    kind: u32,
    #[prost(uint64, tag = "3")]
    size: u64,
    #[prost(int64, tag = "4")]
    mtime_ns: i64,
    #[prost(uint32, tag = "5")]
    mode: u32,
    #[prost(bytes = "vec", repeated, tag = "6")]
    plain_hashes: Vec<Vec<u8>>,
    #[prost(uint64, tag = "7")]
    written_at: u64,
    #[prost(bytes = "vec", tag = "8")]
    device_id: Vec<u8>,
    #[prost(uint64, tag = "9")]
    counter: u64,
    #[prost(message, repeated, tag = "10")]
    vector: Vec<VectorEntry>,
    #[prost(bool, tag = "11")]
    deleted: bool,
    #[prost(bool, tag = "12")]
    tree: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct VectorEntry {
    #[prost(bytes = "vec", tag = "1")]
    device_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    counter: u64,
}

/// The cleanup record of `protocol.md` 4.4, mirrored for the vectors only.
#[derive(Clone, PartialEq, prost::Message)]
struct CleanupRecord {
    #[prost(uint32, tag = "1")]
    suite: u32,
    #[prost(uint32, tag = "2")]
    record_type: u32,
    #[prost(bytes = "vec", tag = "3")]
    folder_id: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    groups: Vec<CleanupGroup>,
    #[prost(bytes = "vec", tag = "5")]
    sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct CleanupGroup {
    #[prost(bytes = "vec", tag = "1")]
    because: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    forget: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct CleanupMeta {
    #[prost(bytes = "vec", tag = "1")]
    device_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    counter: u64,
    #[prost(uint64, tag = "3")]
    forget_before: u64,
}

/// `be32(len) || meta || zeros` to `total` bytes: a plaintext sealed by hand
/// for the reader's rejections.
fn padded_plain(meta: &[u8], total: usize) -> Vec<u8> {
    let mut plain = u32::try_from(meta.len()).unwrap().to_be_bytes().to_vec();
    plain.extend_from_slice(meta);
    plain.resize(total, 0);
    plain
}

/// Section 9 item 8.
#[test]
fn vector_index_record() {
    let w = folder_key();
    let v = w.verifier();
    let folder = v.folder_id();
    let keys = w.record_keys();
    let device = device_key(0xa0).device_id();
    // The vector's two devices, ascending by device ID (keys.md 5.2 rule 5).
    let mut writers = [device_key(0xb0).device_id(), device_key(0xc0).device_id()];
    writers.sort();
    let chunk = seal_chunk(&w.chunk_keys(), &raw_chunk()).unwrap();
    let path = "docs/report.txt";
    let tag = keys.path_tag(path);
    let counter = 1_800_000_000_000_000u64;
    let meta_of = |mtime_ns: i64| SealedMeta {
        path: path.into(),
        kind: 1,
        size: 300,
        mtime_ns,
        mode: 0o644,
        plain_hashes: vec![chunk.plain_hash.0.to_vec()],
        written_at: 1_800_000_000,
        device_id: device.0.to_vec(),
        counter,
        vector: vec![
            VectorEntry {
                device_id: writers[0].0.to_vec(),
                counter: counter - 2_000_000,
            },
            VectorEntry {
                device_id: writers[1].0.to_vec(),
                counter: counter - 1_000_000,
            },
        ],
        deleted: false,
        tree: false,
    };
    // Two names, written ascending (keys.md 5.2 rule 5).
    let mut replaces = vec![fixed32(0x90).to_vec(), fixed32(0x30).to_vec()];
    replaces.sort();
    let body_of = |sealed: Vec<u8>| IndexRecord {
        suite: 1,
        record_type: 16,
        folder_id: folder.0.to_vec(),
        chunks: vec![ChunkRef {
            cipher_hash: chunk.cipher_hash.0.to_vec(),
            stored_len: u32::try_from(chunk.stored.len()).unwrap(),
        }],
        sealed,
        path_tag: tag.0.to_vec(),
        replaces: replaces.clone(),
    };
    let meta = meta_of(1_800_000_000_000_000_000).encode_to_vec();
    let nonce = [0x5au8; 24];
    let sealed = keys
        .seal_index_meta(&tag, &meta, &mut |b| b.copy_from_slice(&nonce))
        .unwrap();
    assert!(
        meta.len() + 4 <= 256,
        "a record whose vector names two devices fills 256"
    );
    assert_eq!(sealed.len(), 296);
    let body = body_of(sealed.clone()).encode_to_vec();
    let r = w.sign_index_record(body.clone()).unwrap();
    assert_eq!(v.verify_record(&r), Ok(()));
    assert_eq!(SignedRecord::from_bytes(&r.to_bytes()), Ok(r.clone()));
    // Opened with the 64-byte aad rebuilt from the record's clear fields.
    let parsed = IndexRecord::decode(r.body()).unwrap();
    let opened = keys
        .open_index_meta(
            &PathTag::from_slice(&parsed.path_tag).unwrap(),
            &parsed.sealed,
        )
        .unwrap();
    assert_eq!(*opened, meta);
    assert_eq!(
        keys.path_tag(&SealedMeta::decode(&opened[..]).unwrap().path),
        tag
    );
    let other = other_folder_key();
    let elsewhere = keys.with_folder_id_for_test(other.verifier().folder_id());
    let moved = json!({
        "to_another_path_tag": dbg(&keys.open_index_meta(&keys.path_tag("docs/other.txt"), &sealed).err()),
        "to_another_folder_id": dbg(&elsewhere.open_index_meta(&tag, &sealed).err()),
        "under_another_folders_keys": dbg(&other.record_keys().open_index_meta(&tag, &sealed).err()),
        "into_a_cleanup": dbg(&keys.open_cleanup_meta(&sealed).err()),
    });
    // A cleanup of two groups: one because the record above, naming two
    // fingerprints, and one with because empty, naming one.
    let cleanup_meta = CleanupMeta {
        device_id: device.0.to_vec(),
        counter: counter + 1,
        forget_before: counter - 40_000_000_000_000,
    }
    .encode_to_vec();
    let cleanup_nonce = [0x5cu8; 24];
    let cleanup_sealed = keys
        .seal_cleanup_meta(&cleanup_meta, &mut |b| b.copy_from_slice(&cleanup_nonce))
        .unwrap();
    assert_eq!(cleanup_sealed.len(), 296);
    let cleanup_body = CleanupRecord {
        suite: 1,
        record_type: 17,
        folder_id: folder.0.to_vec(),
        groups: vec![
            CleanupGroup {
                because: r.hash().0.to_vec(),
                forget: vec![fixed32(0x11).to_vec(), fixed32(0x22).to_vec()],
            },
            CleanupGroup {
                because: Vec::new(),
                forget: vec![fixed32(0x33).to_vec()],
            },
        ],
        sealed: cleanup_sealed.clone(),
    }
    .encode_to_vec();
    let c = w.sign_cleanup_record(cleanup_body.clone()).unwrap();
    assert_eq!(c.record_type(), RecordType::Cleanup);
    assert_eq!(v.verify_record(&c), Ok(()));
    assert_eq!(SignedRecord::from_bytes(&c.to_bytes()), Ok(c.clone()));
    let c_opened = keys
        .open_cleanup_meta(&CleanupRecord::decode(c.body()).unwrap().sealed)
        .unwrap();
    assert_eq!(*c_opened, cleanup_meta);
    // A cleanup with no group, which carries only a watermark.
    let watermark_meta = CleanupMeta {
        device_id: device.0.to_vec(),
        counter: counter + 2,
        forget_before: counter - 30_000_000_000_000,
    }
    .encode_to_vec();
    let watermark_sealed = keys
        .seal_cleanup_meta(&watermark_meta, &mut |b| b.fill(0x5d))
        .unwrap();
    let watermark_body = CleanupRecord {
        suite: 1,
        record_type: 17,
        folder_id: folder.0.to_vec(),
        groups: Vec::new(),
        sealed: watermark_sealed.clone(),
    }
    .encode_to_vec();
    let watermark = w.sign_cleanup_record(watermark_body).unwrap();
    assert_eq!(v.verify_record(&watermark), Ok(()));
    assert_eq!(
        *keys.open_cleanup_meta(&watermark_sealed).unwrap(),
        watermark_meta
    );
    let hedged = FolderKey::from(folder_key())
        .with_signing(Signing::Hedged)
        .unwrap();
    let hedged = hedged.write_key().unwrap();
    checked(
        v.verifying_key(),
        labels::SIG_INDEX,
        r.body(),
        r.signature(),
        hedged.sign_index_record(body.clone()).unwrap().signature(),
    );
    for cleanup in [&c, &watermark] {
        let twin = hedged.sign_cleanup_record(cleanup.body().to_vec()).unwrap();
        checked(
            v.verifying_key(),
            labels::SIG_CLEANUP,
            cleanup.body(),
            cleanup.signature(),
            twin.signature(),
        );
    }
    // The same body signed under sig/index, which only a test can do: the
    // signing functions refuse a body of another type.
    let c_as_index =
        crate::records::signed_under_for_test(&w, labels::SIG_INDEX, cleanup_body).unwrap();
    // A seal whose padding is not zero, sealed by hand.
    let mut spoiled = padded_plain(&meta, crate::sealed_meta::bucket(meta.len()).unwrap());
    *spoiled.last_mut().unwrap() = 1;
    let bad_padding = keys.seal_index_plain_for_test(&tag, &nonce, &spoiled);
    assert_eq!(
        keys.open_index_meta(&tag, &bad_padding),
        Err(crate::sealed_meta::MetaError::Padding)
    );
    // 300 bytes of metadata padded to 512 (the least bucket), to 400 (no
    // bucket: malformed by length) and to 1 024 (past the least bucket: a
    // writer fault).
    let meta300: Vec<u8> = (0..300u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let padding_cases: Vec<Value> = [512usize, 400, 1024]
        .iter()
        .map(|&total| {
            let sealed =
                keys.seal_index_plain_for_test(&tag, &nonce, &padded_plain(&meta300, total));
            let result = keys.open_index_meta(&tag, &sealed);
            json!({
                "padded_to": total,
                "sealed_len": sealed.len(),
                "sealed_cipher_hash": h(&cipher_hash(&sealed).0),
                "opens": result.as_ref().is_ok_and(|m| **m == meta300[..]),
                "error": dbg(&result.err()),
            })
        })
        .collect();
    // Seeds for the sealed-metadata fuzz target, which opens every input as
    // an index record's sealed part at this path tag and as a cleanup's.
    seed("sealed_meta_open", "index-sealed", &sealed);
    seed("sealed_meta_open", "cleanup-sealed", &cleanup_sealed);
    seed("sealed_meta_open", "index-non-zero-padding", &bad_padding);
    for (total, name) in [
        (512, "300-in-512"),
        (400, "300-in-400"),
        (1024, "300-in-1024"),
    ] {
        let bytes = keys.seal_index_plain_for_test(&tag, &nonce, &padded_plain(&meta300, total));
        seed("sealed_meta_open", &format!("index-{name}"), &bytes);
    }
    // Sealed parts of 295, 297 and 2^21 + 41 bytes: malformed by length.
    let lengths = json!({
        "295": dbg(&keys.open_index_meta(&tag, &[0u8; 295]).err()),
        "297": dbg(&keys.open_index_meta(&tag, &[0u8; 297]).err()),
        "2097193": dbg(&keys.open_index_meta(&tag, &vec![0u8; MAX_INDEX_SEALED_BYTES + 1]).err()),
    });
    // One bit flipped inside a bytes field (the path tag), so that the body
    // still parses, then a signature by another folder's key.
    let mut flipped_bytes = r.to_bytes();
    let at = flipped_bytes
        .windows(32)
        .position(|win| win == tag.0)
        .unwrap();
    flipped_bytes[at + 5] ^= 0x01;
    let flipped = SignedRecord::from_bytes(&flipped_bytes).unwrap();
    assert!(IndexRecord::decode(flipped.body()).is_ok());
    assert_ne!(flipped.body(), r.body());
    let by_other = other.sign_index_record(body.clone()).unwrap();
    // Two records with one dot (another mtime, a fresh nonce): both verify.
    let meta2 = meta_of(1_800_000_000_500_000_000).encode_to_vec();
    let sealed2 = keys
        .seal_index_meta(&tag, &meta2, &mut |b| b.fill(0x5b))
        .unwrap();
    let r2 = w
        .sign_index_record(body_of(sealed2).encode_to_vec())
        .unwrap();
    assert_eq!(v.verify_record(&r2), Ok(()));
    assert_ne!(r2.hash(), r.hash());
    let mut by_hash = [r.hash(), r2.hash()];
    by_hash.sort();
    // The set digests (protocol.md 4.5).
    let three = [
        RecordHash(fixed32(0x01)),
        RecordHash(fixed32(0x41)),
        RecordHash(fixed32(0x81)),
    ];
    let sixteen: [SetDigest; 16] =
        core::array::from_fn(|i| SetDigest(fixed32(u8::try_from(i * 16).unwrap())));
    check(
        "index_record",
        &json!({
            "write_secret": h(w.secret().expose()),
            "folder_id": h(&folder.0),
            "device_id": h(&device.0),
            "vector_devices": writers.iter().map(|d| h(&d.0)).collect::<Vec<_>>(),
            "path": path,
            "path_tag": h(&tag.0),
            "sealed_meta": h(&meta),
            "seal_nonce": h(&nonce),
            "aad": h(&[&folder.0[..], &tag.0[..]].concat()),
            "sealed": h(&sealed),
            "record": record(&r),
            "envelope": h(&r.to_bytes()),
            "opened_meta": h(&opened),
            "moved_seal": moved,
            "cleanup": {
                "cleanup_meta": h(&cleanup_meta),
                "seal_nonce": h(&cleanup_nonce),
                "aad": h(&folder.0),
                "sealed": h(&cleanup_sealed),
                "record": record(&c),
                "envelope": h(&c.to_bytes()),
                "verifies": v.verify_record(&c).is_ok(),
                "signed_under_sig_index": { "record": record(&c_as_index), "error": dbg(&v.verify_record(&c_as_index).err()) },
            },
            "cleanup_with_only_a_watermark": {
                "cleanup_meta": h(&watermark_meta),
                "seal_nonce": h(&[0x5d; 24]),
                "sealed": h(&watermark_sealed),
                "record": record(&watermark),
                "verifies": v.verify_record(&watermark).is_ok(),
            },
            "non_zero_padding": { "sealed": h(&bad_padding), "error": dbg(&keys.open_index_meta(&tag, &bad_padding).err()) },
            "metadata_of_300_bytes": { "meta": h(&meta300), "cases": padding_cases },
            "sealed_lengths": lengths,
            "bit_flipped_in_the_path_tag": { "record": record(&flipped), "error": dbg(&v.verify_record(&flipped).err()) },
            "signed_by_another_folder": { "record": record(&by_other), "error": dbg(&v.verify_record(&by_other).err()) },
            "two_records_with_one_dot": {
                "record": record(&r2),
                "verifies": v.verify_record(&r2).is_ok(),
                "record_hashes_ascending": by_hash.iter().map(|h2| h(&h2.0)).collect::<Vec<_>>(),
            },
            "set_digests": {
                "empty_subtree": h(&SetDigest::leaf(&[]).0),
                "leaf_of_three": {
                    "record_hashes": three.iter().map(|x| h(&x.0)).collect::<Vec<_>>(),
                    "digest": h(&SetDigest::leaf(&three).0),
                },
                "node_over_sixteen": {
                    "children": sixteen.iter().map(|x| h(&x.0)).collect::<Vec<_>>(),
                    "digest": h(&SetDigest::node(&sixteen).0),
                },
            },
        }),
    );
}

/// Section 9 item 13 (shared with `protocol.md` section 8 items 7 and 12): the
/// file IDs of `docs`, `docs/notes`, `docs/notes/a.txt` and `Docs`, and of
/// an accented name spelled with a composed and with a decomposed accent, all
/// different, for the fixed folder and under another folder's keys.
#[test]
fn vector_path_tags() {
    let paths = [
        "docs",
        "docs/notes",
        "docs/notes/a.txt",
        "Docs",
        "docs/not\u{e9}s",
        "docs/note\u{301}s",
    ];
    let tags_of = |k: &WriteKey| -> Vec<PathTag> {
        let keys = k.record_keys();
        paths.iter().map(|p| keys.path_tag(p)).collect()
    };
    let here = tags_of(&folder_key());
    let there = tags_of(&other_folder_key());
    let all: std::collections::BTreeSet<PathTag> = here.iter().chain(&there).copied().collect();
    assert_eq!(
        all.len(),
        2 * paths.len(),
        "every tag differs from every other"
    );
    let rows = |tags: &[PathTag]| -> Vec<Value> {
        paths
            .iter()
            .zip(tags)
            .map(|(p, t)| json!({ "path": p, "path_utf8": h(p.as_bytes()), "path_tag": h(&t.0) }))
            .collect()
    };
    check(
        "path_tag",
        &json!({
            "write_secret": h(folder_key().secret().expose()),
            "path_tag_key": h(folder_key().data_key().path_tag_key().expose()),
            "tags": rows(&here),
            "under_another_folder": {
                "write_secret": h(other_folder_key().secret().expose()),
                "tags": rows(&there),
            },
        }),
    );
}

/// `ProofPayload` of `protocol.md` 4.3, mirrored here for the vectors only:
/// the tier the prover reports, and whether it holds the folder's verification
/// key (1) or needs it (2).
#[derive(Clone, PartialEq, prost::Message)]
struct ProofPayload {
    #[prost(uint32, tag = "4")]
    tier: u32,
    #[prost(uint32, tag = "5")]
    folder_key: u32,
}

/// Section 9 item 9, shared with the protocol crate's vectors: for a fixed
/// transcript hash (the protocol crate's vectors build it from fixed Hellos
/// and feed it here) and the fixed folder, the hints for both roles, the proof
/// key, and the sealed payload for each reported tier, with each `folder_key`
/// value an honest holder sends, in both roles under fixed nonces, opened again; the same payload failing under another `th` and
/// under the other role's hint; and a sealed key made of two folders' halves.
#[test]
fn vector_handshake() {
    let th = fixed32(0x70);
    let other_th = fixed32(0x71);
    let w = folder_key();
    let keys = [
        FolderKey::from(folder_key()),
        FolderKey::from(w.read_key()),
        FolderKey::from(w.sealed_key()),
    ];
    let hs = keys[2].handshake_keys();
    for k in &keys {
        let other = k.handshake_keys();
        assert_eq!(other.hint(&th, Role::A), hs.hint(&th, Role::A));
        assert_eq!(other.proof_key(&th).expose(), hs.proof_key(&th).expose());
    }
    let proof_key = hs.proof_key(&th);
    let mut payloads = Vec::new();
    for (r, role) in [Role::A, Role::B].into_iter().enumerate() {
        let hint = hs.hint(&th, role);
        let said = [
            (Tier::Write, 1),
            (Tier::Read, 1),
            (Tier::Read, 2),
            (Tier::Sealed, 1),
            (Tier::Sealed, 2),
        ];
        for (t, (tier, folder_key)) in said.into_iter().enumerate() {
            let payload = ProofPayload {
                tier: tier.to_wire(),
                folder_key,
            }
            .encode_to_vec();
            // A fixed nonce, through the production sealing path: the
            // closure stands in for the caller's randomness.
            let fixed = 0x71 + u8::try_from(r * said.len() + t).unwrap();
            let (nonce, sealed) = hs
                .seal_proof(&th, role, &payload, &mut |b| b.fill(fixed))
                .unwrap();
            assert_eq!(nonce, [fixed; 24]);
            assert_eq!(
                sealed,
                crate::aead::xchacha_seal(proof_key.expose(), &nonce, &hint, &payload).unwrap()
            );
            // Opened again by any tier; refused under another th or the other
            // role's hint.
            for k in &keys {
                let opened = k
                    .handshake_keys()
                    .open_proof(&th, role, &nonce, &sealed)
                    .unwrap();
                assert_eq!(opened.as_slice(), payload.as_slice());
            }
            let under_other_th = hs.open_proof(&other_th, role, &nonce, &sealed);
            let under_other_role = hs.open_proof(&th, role.peer(), &nonce, &sealed);
            payloads.push(json!({
                "role": role.as_u8(),
                "reported_tier": tier.as_u8(),
                "folder_key": folder_key,
                "payload": h(&payload),
                "nonce": h(&nonce),
                "sealed": h(&sealed),
                "under_another_th": dbg(&under_other_th.err()),
                "under_the_other_roles_hint": dbg(&under_other_role.err()),
            }));
        }
    }
    let other = other_folder_key();
    let mixed = crate::handshake::tests::mixed_sealed_key(&w, &other);
    let mixed_hint = mixed.handshake_keys().hint(&th, Role::A);
    let other_hint = FolderKey::from(other_folder_key())
        .handshake_keys()
        .hint(&th, Role::A);
    assert_ne!(mixed_hint, hs.hint(&th, Role::A));
    assert_ne!(mixed_hint, other_hint);
    let ak = w.data_key().access_key();
    check(
        "handshake",
        &json!({
            "transcript_hash": h(&th),
            "other_transcript_hash": h(&other_th),
            "write_secret": h(w.secret().expose()),
            "folder_id": h(&w.verifier().folder_id().0),
            "access_key": h(ak.expose()),
            "hint_key": h(ak.hint_key().expose()),
            "payload_key": h(ak.payload_key().expose()),
            "hint_role_a": h(&hs.hint(&th, Role::A)),
            "hint_role_b": h(&hs.hint(&th, Role::B)),
            "proof_key": h(proof_key.expose()),
            "payloads": payloads,
            "sealed_key_of_two_folders": {
                "folder_id_of": h(&w.verifier().folder_id().0),
                "access_key_of": h(&other.verifier().folder_id().0),
                "hint_role_a": h(&mixed_hint),
                "matches_this_folder": mixed_hint == hs.hint(&th, Role::A),
                "matches_the_other_folder": mixed_hint == other_hint,
            },
        }),
    );
}

/// Section 9 item 11 (phase 1).
#[test]
fn vector_link() {
    let w = FolderKey::from(folder_key());
    let link = Link {
        key: w.lowered(Tier::Read).unwrap(),
        addresses: vec![
            "/ip4/192.0.2.7/udp/4001/quic-v1".into(),
            "/ip4/192.0.2.7/tcp/4001".into(),
        ],
        cert_hash: Some(vec![0x12, 0x20, 0xaa, 0xbb]),
    };
    let text = link.to_text().unwrap().to_string();
    let file = link.to_file().unwrap().to_string();
    let back = Link::parse_file(&file).unwrap();
    assert_eq!(back.addresses, link.addresses);
    assert_eq!(*back.key.payload(), *link.key.payload());
    let in_query = format!(
        "{}k={}",
        LINK_PREFIX.replace('#', "?"),
        link.key.to_key_string().as_str()
    );
    check(
        "link",
        &json!({
            "key_string": link.key.to_key_string().as_str(),
            "link": text,
            "lskey_file": file,
            "key_string_in_the_query": { "link": in_query, "error": dbg(&Link::parse(&in_query).err()) },
        }),
    );
}

/// Section 9 item 12 (phase 5).
#[test]
fn vector_linking() {
    let device = device_key(0xa0).device_id();
    let secret = LinkSecret::from_bytes(fixed32(0xd0));
    let code = LinkCode {
        device_id: device,
        secret: LinkSecret::from_bytes(fixed32(0xd0)),
    };
    let lower = code.to_text(false).to_string();
    let back = LinkCode::parse(&lower).unwrap();
    assert_eq!(back.device_id, device);
    let key = linking::link_confirm_key(&secret);
    let th = fixed32(0x70);
    check(
        "linking",
        &json!({
            "device_id": h(&device.0),
            "link_secret": h(secret.expose()),
            "link_code": lower,
            "link_code_upper": code.to_text(true).as_str(),
            "beacon_id": h(&linking::link_beacon_id(&secret)),
            "transcript_hash": h(&th),
            "link_proof_a": h(&linking::link_proof(&key, &th, Role::A)),
            "link_proof_b": h(&linking::link_proof(&key, &th, Role::B)),
            "link_seal_key_a": h(&*linking::link_seal_key(&secret, &th, Role::A)),
            "link_seal_key_b": h(&*linking::link_seal_key(&secret, &th, Role::B)),
        }),
    );
}

/// The key store's cryptography (section 9 item 14). The keys from the
/// passphrase are OpenSSL's, `argon2id.json`.
#[test]
fn vector_key_store() {
    let key = StoreKey::from_bytes(zeroize::Zeroizing::new(fixed32(0x40)));
    let head = b"head";
    let contents = b"contents";
    let sealed = key.seal(&mut |out| out.fill(0x5a), head, contents).unwrap();
    assert_eq!(key.open(head, &sealed).unwrap().as_slice(), contents);
    check(
        "key_store",
        &json!({
            "store_key": h(key.expose()),
            "head": h(head),
            "contents": h(contents),
            "sealed": h(&sealed),
            "checksum": h(&key_store::checksum(&sealed)),
        }),
    );
}

const LABEL_INPUT: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// The `derive_key` vector of one label (section 9 item 10): the labels of
/// the other modes are covered by the vectors of what they compute.
fn label_value(label: labels::DeriveLabel) -> Value {
    json!({ "input": h(&LABEL_INPUT), "output": h(&*derive_key(label, &LABEL_INPUT)) })
}

macro_rules! label_vectors {
    ($($test:ident: $label:ident;)*) => {
        fn label_entries() -> Vec<(&'static str, Value)> {
            vec![$((labels::$label.as_str(), label_value(labels::$label))),*]
        }
        $(
            #[test]
            fn $test() {
                check_label(labels::$label.as_str(), &label_value(labels::$label));
            }
        )*
    };
}

label_vectors! {
    vector_derive_key_folder_ml_dsa_65: FOLDER_ML_DSA_65;
    vector_derive_key_folder_data_key: FOLDER_DATA_KEY;
    vector_derive_key_data_access_key: DATA_ACCESS_KEY;
    vector_derive_key_data_chunk_key: DATA_CHUNK_KEY;
    vector_derive_key_data_chunk_nonce_key: DATA_CHUNK_NONCE_KEY;
    vector_derive_key_data_chunk_hash_key: DATA_CHUNK_HASH_KEY;
    vector_derive_key_data_chunk_table_key: DATA_CHUNK_TABLE_KEY;
    vector_derive_key_data_chunk_cut_key: DATA_CHUNK_CUT_KEY;
    vector_derive_key_data_record_key: DATA_RECORD_KEY;
    vector_derive_key_data_path_tag_key: DATA_PATH_TAG_KEY;
    vector_derive_key_handshake_hint_key: HANDSHAKE_HINT_KEY;
    vector_derive_key_handshake_payload_key: HANDSHAKE_PAYLOAD_KEY;
    vector_derive_key_device_ml_dsa_65: KEY_DEVICE_ML_DSA_65;
    vector_derive_key_libp2p_identity: KEY_LIBP2P_IDENTITY;
    vector_derive_key_dht_bep44: KEY_DHT_BEP44;
    vector_derive_key_key_store: KEY_KEY_STORE;
    vector_derive_key_link_discovery: LINK_DISCOVERY;
    vector_derive_key_link_confirm: LINK_CONFIRM;
    vector_derive_key_link_seal: LINK_SEAL;
}

fn check_label(label: &str, generated: &Value) {
    if regenerating() {
        return;
    }
    let text = std::fs::read_to_string(format!("{DIR}labels.json")).unwrap();
    let committed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        committed.get(label),
        Some(generated),
        "the vector of {label} changed"
    );
}

/// The labels file holds exactly one vector per registered `derive_key` label.
#[test]
fn vector_labels_file() {
    let entries = label_entries();
    let mut file = serde_json::Map::new();
    for (label, value) in &entries {
        assert!(
            file.insert((*label).to_string(), value.clone()).is_none(),
            "{label} twice"
        );
    }
    let registered: std::collections::BTreeSet<&str> = REGISTRY
        .iter()
        .filter(|e| e.mode == labels::Mode::DeriveKey)
        .map(|e| e.label)
        .collect();
    let covered: std::collections::BTreeSet<&str> = entries.iter().map(|(l, _)| *l).collect();
    assert_eq!(
        registered, covered,
        "every registered derive_key label has a vector, and only those"
    );
    assert_eq!(entries.len(), 19);
    check("labels", &Value::Object(file));
}
