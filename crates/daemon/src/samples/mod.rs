// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Kept samples: one file of every format that LicketySync stores or sends,
//! written once by the program and read by every later build, and the list of
//! every number and name in those formats (`numbers.txt`). They are in
//! `crates/daemon/tests/vectors/`, since this crate is above all that has a
//! format.
//!
//! The test vectors say how each value is computed, and are written again
//! with every reviewed change. These say what an earlier build left on a disk
//! or sent, so nothing writes one again: with `LICKETYSYNC_WRITE_SAMPLES=1`
//! the tests write the files that are missing and leave the others as they
//! are. `CONTRIBUTING.md`, "Changing a format", says when a sample may be
//! replaced, and how.
//!
//! Every key here is a public test key.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    reason = "test code"
)]

mod engine;
// What some samples need is built on some systems alone; a format is the same
// on all.
#[cfg(target_os = "linux")]
mod lan;
#[cfg(unix)]
mod numbers;
mod protocol;
#[cfg(target_os = "linux")]
mod service;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use licketysync_keys::device::DeviceKey;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{Signing, Suite, WriteKey, WriteSecret};
use serde_json::{Value, json};

/// Set, it lets the tests write the files that are missing.
const WRITE: &str = "LICKETYSYNC_WRITE_SAMPLES";

/// Every file. One that a build no longer reads is still a format that an
/// earlier build wrote: it goes only as `CONTRIBUTING.md` says.
const ALL: [&str; 45] = [
    "beacon.json",
    "chunk.json",
    "data-dir-off.json",
    "data-dir-on.json",
    "device-proof.json",
    "engine-read.db",
    "engine-read.json",
    "engine-sealed.db",
    "engine-sealed.json",
    "engine-signed.db",
    "engine-signed.json",
    "engine-write.db",
    "engine-write.json",
    "folder-marker.json",
    "folder-proof.json",
    "frame-chunkreply.json",
    "frame-chunkrequest.json",
    "frame-close.json",
    "frame-deviceproof.json",
    "frame-folderkey.json",
    "frame-folderproof.json",
    "frame-hello.json",
    "frame-indexrecords-reset.json",
    "frame-indexrecords.json",
    "frame-indexrequest.json",
    "frame-proofresult.json",
    "frame-reconcilereply.json",
    "frame-reconcilerequest.json",
    "frame-status.json",
    "frame-unsupported.json",
    "held-file.json",
    "ignore-file.json",
    "key-file.json",
    "key-link.json",
    "key-store-passphrase.json",
    "key-store-platform.json",
    "key-strings.json",
    "mdns.json",
    "numbers.txt",
    "record-cleanup.json",
    "record-index.json",
    "service-folder.json",
    "service-mark.json",
    "service-settings.json",
    "settings-file.json",
];

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

/// What the sample `name` holds. `make` writes one where there is none and
/// that was asked for.
fn file(name: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    assert!(ALL.contains(&name), "{name} is not listed");
    let path = directory().join(name);
    if !path.exists() && std::env::var_os(WRITE).is_some() {
        let written = make();
        // Never over another: `create_new` fails if one is there.
        let mut new = fs::File::create_new(&path).unwrap();
        new.write_all(&written).unwrap();
    }
    // Shown when the test fails.
    println!(
        "{name} is a kept sample. If it no longer reads as it did, see CONTRIBUTING.md, \"Changing a format\"."
    );
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{name}: {e}. A new format's sample is written with {WRITE}=1 (CONTRIBUTING.md, \
             \"Changing a format\")"
        )
    })
}

/// A sample in JSON: `what` it is, the version that wrote it, and its value.
fn value(name: &str, what: &str, make: impl FnOnce() -> Value) -> Value {
    let bytes = file(name, || {
        let sample = json!({
            "what": what,
            "written_by": format!("test version {}", Suite::TEST_VERSION),
            "sample": make(),
        });
        let mut text = serde_json::to_string_pretty(&sample).unwrap();
        text.push('\n');
        text.into_bytes()
    });
    let mut sample: Value = serde_json::from_slice(&bytes).unwrap();
    sample["sample"].take()
}

/// A sample of bytes, in hexadecimal.
fn bytes(name: &str, what: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    unhex(&value(name, what, || hex(&make()).into()))
}

/// A sample of text.
fn text(name: &str, what: &str, make: impl FnOnce() -> String) -> String {
    let text = value(name, what, || make().into());
    text.as_str().unwrap().to_owned()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    })
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
    let digits = (0..text.len()).step_by(2);
    digits
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// `first`, and each byte one more than the one before.
fn rising<const N: usize>(first: u8) -> [u8; N] {
    std::array::from_fn(|at| first.wrapping_add(u8::try_from(at).unwrap()))
}

/// The folder of the test vectors, write secret `10 11 .. 2f`.
fn folder() -> WriteKey {
    WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes(rising(0x10))).unwrap()
}

fn device() -> DeviceKey {
    DeviceKey::from_device_seed(&DeviceSeed::from_bytes(rising(0x40)), Signing::default()).unwrap()
}

/// A file that no test here names, and one that is gone.
#[test]
fn every_sample_is_there_and_no_other() {
    if std::env::var_os(WRITE).is_some() {
        return;
    }
    let entries = fs::read_dir(directory()).unwrap();
    let mut found: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    assert_eq!(found, ALL);
}
