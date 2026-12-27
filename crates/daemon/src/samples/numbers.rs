// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The list of every number and name in the formats, `numbers.txt`. The
//! fields of the messages and of the signed records, the constants of single
//! files and what lays out a stored row are read from the source.

use std::fmt::{Debug, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use licketysync_api::settings::{SettingId, SettingLevel};
use licketysync_keys::handshake::Role;
use licketysync_keys::labels::REGISTRY;
use licketysync_keys::{Suite, Tier};
use licketysync_protocol::messages::ReconcileOutcome;
use licketysync_protocol::record::Kind;
use licketysync_protocol::{ChunkStatus, CloseReason, MessageType, ProofStatus};

use super::{WRITE, file};

/// The constants, by what they are: the file they are in, and the name there.
const CONSTANTS: &[(&str, &str, &str)] = &[
    ("protocol", "protocol/src/lib.rs", "PROTOCOL_ID"),
    ("sync port", "protocol/src/limits.rs", "SYNC_PORT"),
    ("beacon port", "protocol/src/limits.rs", "BEACON_PORT"),
    ("mDNS port", "protocol/src/lan/mdns.rs", "MDNS_PORT"),
    (
        "mDNS group, IPv4",
        "protocol/src/lan/mdns.rs",
        "MDNS_GROUP_V4",
    ),
    (
        "mDNS group, IPv6",
        "protocol/src/lan/mdns.rs",
        "MDNS_GROUP_V6",
    ),
    ("mDNS service", "protocol/src/lan/dns.rs", "SERVICE"),
    (
        "no compression",
        "protocol/src/features.rs",
        "COMPRESSION_NONE",
    ),
    (
        "index record type",
        "keys/src/records.rs",
        "INDEX_RECORD_TYPE",
    ),
    (
        "cleanup record type",
        "keys/src/records.rs",
        "CLEANUP_RECORD_TYPE",
    ),
    ("hash", "protocol/src/features.rs", "HASH_BLAKE3"),
    (
        "holds the folder's verification key",
        "protocol/src/proof.rs",
        "HOLDS_KEY",
    ),
    (
        "needs the folder's verification key",
        "protocol/src/proof.rs",
        "NEEDS_KEY",
    ),
    ("write key prefix", "keys/src/keystring.rs", "HRP_WRITE"),
    ("read key prefix", "keys/src/keystring.rs", "HRP_READ"),
    ("sealed key prefix", "keys/src/keystring.rs", "HRP_SEALED"),
    ("link prefix", "keys/src/keystring.rs", "LINK_PREFIX"),
    ("store table", "daemon/src/store.rs", "SCHEMA"),
    ("store application", "daemon/src/store.rs", "APPLICATION_ID"),
    ("store format", "daemon/src/store.rs", "FORMAT"),
    ("engine records", "engine/src/store.rs", "RECORDS"),
    ("engine arrivals", "engine/src/store.rs", "ARRIVALS"),
    (
        "engine base-only records",
        "engine/src/store.rs",
        "BASE_ONLY",
    ),
    ("engine slots", "engine/src/store.rs", "SLOTS"),
    ("engine numbers", "engine/src/store.rs", "META"),
    ("engine peers", "engine/src/store.rs", "PEERS"),
    ("engine chunks", "engine/src/store.rs", "CHUNKS"),
    ("engine held chunks", "engine/src/store.rs", "HELD"),
    ("engine chunks to free", "engine/src/store.rs", "FREES"),
    ("engine file entries", "engine/src/store.rs", "ENTRIES"),
    ("engine lost versions", "engine/src/store.rs", "LOST"),
    ("engine losses", "engine/src/store.rs", "LOSSES"),
    ("engine new versions", "engine/src/store.rs", "CAME"),
    ("engine large changes", "engine/src/store.rs", "LARGE"),
    ("engine time that ran", "engine/src/store.rs", "RAN"),
    ("engine trust", "engine/src/store.rs", "TRUST"),
    ("engine dropped rows", "engine/src/store.rs", "DROPPED"),
    ("engine marker tags", "engine/src/store.rs", "TAGS"),
    (
        "engine verification keys",
        "engine/src/store.rs",
        "VERIFYING",
    ),
    ("engine probe", "engine/src/store.rs", "PROBE"),
    ("file entry format", "engine/src/entries.rs", "FORMAT"),
    ("file entry states", "engine/src/entries.rs", "STATES"),
    ("engine stopped", "engine/src/entries.rs", "STOPPED"),
    ("engine runs", "engine/src/entries.rs", "RUNS"),
    ("engine waited", "engine/src/entries.rs", "WAITED"),
    ("service store", "daemon/src/registry.rs", "STORE"),
    ("service settings", "daemon/src/registry.rs", "SETTINGS"),
    ("service folders", "daemon/src/registry.rs", "FOLDER"),
    ("key store", "daemon/src/keystore/files.rs", "NAME"),
    ("key store magic", "daemon/src/keystore/format.rs", "MAGIC"),
    (
        "key store version",
        "daemon/src/keystore/format.rs",
        "VERSION",
    ),
    (
        "attribute of the platform's keys",
        "daemon/src/keystore/secret_service.rs",
        "APPLICATION",
    ),
    (
        "attribute with a key's ID",
        "daemon/src/keystore/secret_service.rs",
        "STORE",
    ),
    ("settings file", "daemon/src/settings/file.rs", "NAME"),
    (
        "data directory record",
        "daemon/src/autostart/record.rs",
        "NAME",
    ),
    (
        "data directory record, off",
        "daemon/src/autostart/record.rs",
        "OFF",
    ),
    ("systemd unit", "daemon/src/autostart/entry.rs", "UNIT"),
    (
        "desktop entry",
        "daemon/src/autostart/entry.rs",
        "DESKTOP_ENTRY",
    ),
    (
        "systemd unit's first line",
        "daemon/src/autostart/entry.rs",
        "MARK",
    ),
    ("hidden directory", "fs/src/name.rs", "HIDDEN_DIR"),
    ("marker", "fs/src/resolver/marker.rs", "FILE"),
    ("unfinished files", "fs/src/writer.rs", "TMP"),
    ("held files", "fs/src/writer.rs", "HELD"),
    ("archive", "fs/src/writer.rs", "ARCHIVE"),
    ("held file's note", "fs/src/writer.rs", "NOTE"),
    ("held file that is done", "fs/src/writer.rs", "DONE"),
    (
        "archived file without a name",
        "fs/src/writer/archive.rs",
        "PLAIN",
    ),
    ("ignore file", "engine/src/ignore.rs", "FILE_NAME"),
];

/// The files whose every public constant is a number of a format: a limit that
/// both ends keep, a length or a cost.
const NUMBERS: &[&str] = &[
    "protocol/src/limits.rs",
    "keys/src/chunk.rs",
    "keys/src/chunker.rs",
    "keys/src/key_store.rs",
    "keys/src/sealed_meta.rs",
    "keys/src/suite.rs",
];

/// What says how something is laid out, as its source: a sample can hold the
/// same bytes for a reader that takes them for something else, and does not
/// name a field that came after it. By what it is, its file and how it begins.
const LAYOUTS: &[(&str, &str, &str)] = &[
    ("engine numbers", "engine/src/store.rs", "fn encode_meta("),
    ("engine peer", "engine/src/store.rs", "fn encode_peer("),
    ("engine slot", "engine/src/store.rs", "fn slot_key("),
    ("engine changes", "engine/src/store.rs", "fn stage_changes("),
    ("engine marker tags", "engine/src/familiar.rs", "fn encode("),
    (
        "engine loss, start",
        "engine/src/losses/rows.rs",
        "fn head(",
    ),
    (
        "engine loss, twice",
        "engine/src/losses/rows.rs",
        "fn twice(",
    ),
    (
        "engine loss, time",
        "engine/src/losses/rows.rs",
        "fn put_moment(",
    ),
    (
        "engine loss",
        "engine/src/losses/rows.rs",
        "fn encode_loss(",
    ),
    (
        "engine loss, flags",
        "engine/src/losses/rows.rs",
        "mod flag ",
    ),
    (
        "engine new version",
        "engine/src/losses/rows.rs",
        "fn encode_arrival(",
    ),
    (
        "engine new version, flags",
        "engine/src/losses/rows.rs",
        "mod came ",
    ),
    (
        "engine large change",
        "engine/src/losses/rows.rs",
        "fn encode_change(",
    ),
    (
        "engine time that ran",
        "engine/src/losses/rows.rs",
        "fn encode_kept(",
    ),
    (
        "engine file entry, trust",
        "engine/src/entries.rs",
        "fn encode(",
    ),
    (
        "held file's names",
        "fs/src/writer/held.rs",
        "fn held_names(",
    ),
    (
        "held file's note, text",
        "fs/src/writer/held.rs",
        "fn write(",
    ),
    (
        "held file's note, directory",
        "fs/src/writer/held.rs",
        "fn which(",
    ),
    ("kinds of channel", "protocol/src/channel.rs", "fn kind("),
    (
        "words of the settings file",
        "daemon/src/settings/text.rs",
        "fn as_str(",
    ),
    (
        "service settings",
        "daemon/src/settings/kept.rs",
        "struct Kept ",
    ),
    (
        "service settings, file",
        "daemon/src/settings/kept.rs",
        "struct KeptFile ",
    ),
    (
        "service settings, saved",
        "daemon/src/settings/kept.rs",
        "struct Before ",
    ),
    (
        "service settings, edit",
        "daemon/src/settings/kept.rs",
        "struct Edited ",
    ),
    (
        "service settings, book",
        "daemon/src/settings.rs",
        "struct Book ",
    ),
    ("service folder", "daemon/src/registry.rs", "struct Record "),
    (
        "service folder, book",
        "daemon/src/settings.rs",
        "struct FolderBook ",
    ),
    (
        "service folder, brake",
        "api/src/folders.rs",
        "struct Brake ",
    ),
];

fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn source(path: &str) -> String {
    let text = fs::read_to_string(crates().join(path));
    text.unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

/// The constant `name` in `source` as it is written there, on one line.
fn constant(source: &str, name: &str) -> Option<String> {
    let mut found = source.split("const ").skip(1).filter_map(|rest| {
        let value = rest.strip_prefix(name)?.strip_prefix(": ")?;
        let (_, value) = value.split_once(" =")?;
        let value = value.trim_start();
        // A block ends with its bracket in the first column.
        let end = if value.starts_with('{') { "\n};" } else { ";" };
        let (value, _) = value.split_once(end)?;
        let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
        Some(if end == ";" { value } else { value + " }" })
    });
    let only = found.next()?;
    found.next().is_none().then_some(only)
}

/// Every constant of `source` that others can use, but for its tests' and
/// times: how long a device waits is no format.
fn constants(source: &str) -> Vec<String> {
    let source = source.split("\nmod tests {").next().unwrap();
    let lines = source.lines().filter_map(|line| {
        let (public, rest) = line.trim().split_once("const ")?;
        let (name, kind) = rest.split_once(": ")?;
        let is_one = public.starts_with("pub")
            && !name.contains(['(', ' '])
            && !kind.starts_with("Duration ");
        is_one.then(|| {
            let value = constant(source, name).unwrap_or_else(|| panic!("two of {name}"));
            format!("{name}: {value}")
        })
    });
    lines.collect()
}

/// Every item of `source` that begins with `head`, whole, without its comments
/// and on one line.
fn items(source: &str, head: &str) -> Vec<String> {
    let mut lines = source.lines();
    let mut found = Vec::new();
    while let Some(line) = lines.next() {
        if !line.contains(head) || line.trim().starts_with("//") {
            continue;
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        let end = format!("{indent}}}");
        let rest = lines.by_ref().take_while(|line| **line != *end);
        let code = std::iter::once(line).chain(rest).map(str::trim);
        let code: Vec<_> = code.filter(|line| !line.starts_with("//")).collect();
        found.push(code.join(" ") + " }");
    }
    found
}

/// Every file of Rust beneath `dir` that is in a crate's `src`, by its path
/// from `crates/`.
fn sources() -> Vec<String> {
    let mut found = Vec::new();
    let mut dirs: Vec<String> = fs::read_dir(crates())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap() + "/src")
        .filter(|dir| crates().join(dir).is_dir())
        .collect();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(crates().join(&dir)).unwrap() {
            let entry = entry.unwrap();
            let path = format!("{dir}/{}", entry.file_name().to_str().unwrap());
            if entry.file_type().unwrap().is_dir() {
                dirs.push(path);
            } else if Path::new(&path).extension().is_some_and(|end| end == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The fields of the Protocol Buffers messages in `source`, each with its
/// message, number and type.
fn fields(source: &str) -> Vec<String> {
    // What prost reads in an attribute, wherever its lines are broken.
    let attribute = concat!("#[pro", "st(");
    let mut message = "";
    let mut kind: Option<String> = None;
    let mut fields = Vec::new();
    let mut lines = source.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix(attribute) {
            let mut whole = rest.to_owned();
            while !whole.ends_with(")]") {
                whole.push_str(lines.next().unwrap());
            }
            assert_eq!(kind, None, "a field with two attributes in {message}");
            kind = Some(whole.trim_end_matches(")]").to_owned());
        } else if let Some((_, rest)) = line.split_once("struct ") {
            message = rest.split([' ', '{', '(']).next().unwrap();
        } else if let Some(kind) = kind.take_if(|_| line.contains(": ")) {
            let name = line.rsplit_once(": ").unwrap().0;
            let name = name.rsplit(' ').next().unwrap();
            fields.push(format!("{message}.{name}: {kind}"));
        }
    }
    assert_eq!(kind, None, "a field without a name in {message}");
    fields
}

/// A part of the list.
fn part(list: &mut String, title: &str, lines: impl IntoIterator<Item = String>) {
    writeln!(list, "\n[{title}]").unwrap();
    for line in lines {
        writeln!(list, "{line}").unwrap();
    }
}

/// The numbers that `read` knows, up to 255.
fn known<T: Debug>(read: impl Fn(u32) -> Option<T>) -> impl Iterator<Item = String> {
    (0..=255).filter_map(move |n| read(n).map(|value| format!("{n} {value:?}")))
}

fn list() -> String {
    let mut list = String::from(
        "Every number and name in what LicketySync stores and sends. A test compares\n\
         this with the program (crates/daemon/src/samples/numbers.rs).\n",
    );
    let l = &mut list;
    let suites = [Suite::ONE, Suite::FOLDER];
    part(
        l,
        "suites",
        suites.map(|suite| format!("{:#06x}", suite.as_u16())),
    );
    let types = MessageType::ALL.iter();
    let types = types.map(|kind| format!("{:#06x} {kind:?}", kind.as_u16()));
    part(l, "message types", types);
    for path in sources() {
        let fields = fields(&source(&path));
        // The vectors encode what must be refused.
        if !fields.is_empty() && !path.contains("test_vectors") {
            part(l, &format!("fields in {path}"), fields);
        }
    }
    let reason = |n| match CloseReason::from_u32(n) {
        CloseReason::Other(_) => None,
        reason => Some(reason),
    };
    part(l, "close reasons", known(reason));
    part(l, "proof results", known(ProofStatus::from_u32));
    part(l, "chunk replies", known(ChunkStatus::from_u32));
    part(l, "reconcile replies", known(ReconcileOutcome::from_u32));
    part(l, "record kinds", known(Kind::from_wire));
    let tiers = Tier::ALL.iter();
    part(
        l,
        "tiers",
        tiers.map(|tier| format!("{} {tier:?}", tier.as_u8())),
    );
    let roles = [Role::A, Role::B];
    part(
        l,
        "roles",
        roles.map(|role| format!("{} {role:?}", role.as_u8())),
    );
    let labels = REGISTRY.iter();
    part(
        l,
        "labels",
        labels.map(|e| format!("{} ({:?} of {})", e.label, e.mode, e.input)),
    );
    let ids = SettingId::ALL.iter().map(|id| id.as_str().to_owned());
    part(l, "settings", ids);
    let levels = SettingLevel::ALL.iter();
    part(
        l,
        "levels of a setting",
        levels.map(|level| level.as_str().to_owned()),
    );
    let constants = CONSTANTS.iter().map(|(what, path, name)| {
        let value = constant(&source(path), name);
        let value = value.unwrap_or_else(|| panic!("no one constant {name} in {path}"));
        format!("{what}: {value}")
    });
    part(l, "constants", constants);
    for path in NUMBERS {
        part(
            l,
            &format!("numbers in {path}"),
            self::constants(&source(path)),
        );
    }
    let layouts = LAYOUTS.iter().flat_map(|(what, path, head)| {
        let items = items(&source(path), head);
        assert!(!items.is_empty(), "no {head} in {path}");
        items.into_iter().map(move |item| format!("{what}: {item}"))
    });
    part(l, "layouts", layouts);
    list
}

/// The lines of the list, each with its section.
fn lines(list: &str) -> Vec<String> {
    let mut section = "";
    let lines = list.lines().filter(|line| !line.is_empty());
    let lines = lines.map(|line| {
        if line.starts_with('[') {
            section = line;
        }
        format!("{section} {line}")
    });
    lines.collect()
}

#[test]
fn every_number_and_name_is_the_kept_one() {
    let now = list();
    let kept = String::from_utf8(file("numbers.txt", || now.clone().into_bytes())).unwrap();
    let only = |a: &str, b: &str, mark: char| {
        let (a, b) = (lines(a), lines(b));
        let only = a.iter().filter(|line| !b.contains(line));
        only.fold(String::new(), |all, line| all + &format!("{mark} {line}\n"))
    };
    let mut changes = only(&kept, &now, '-') + &only(&now, &kept, '+');
    if changes.is_empty() {
        changes = "only their order\n".to_owned();
    }
    assert!(
        kept == now,
        "the numbers and names in the formats changed:\n{changes}\
         If that is meant, delete numbers.txt and write it again with {WRITE}=1 \
         (CONTRIBUTING.md, \"Changing a format\")."
    );
}

/// The list would miss what these overlook.
#[test]
fn the_source_is_read_whichever_way_it_is_laid_out() {
    let text = format!(
        "pub struct One {{\n    /// Doc: a field.\n    {0}bytes = \"vec\", tag = \"1\")]\n    \
         pub first: Vec<u8>,\n    {0}\n        uint32,\n        tag = \"2\"\n    )]\n    \
         #[allow(x)]\n    second: u32,\n}}\n",
        concat!("#[pro", "st(")
    );
    assert_eq!(
        fields(&text),
        [
            "One.first: bytes = \"vec\", tag = \"1\"",
            "One.second: uint32,tag = \"2\"",
        ]
    );
    let text = "const A: u8 = 1;\npub(crate) const B: &[u8] =\n    b\"b\";\nconst C: u8 = {\n    \
                let c = 1;\n    c\n};\nconst D: u8 = 1;\n  const D: u8 = 2;\n";
    assert_eq!(constant(text, "A").as_deref(), Some("1"));
    assert_eq!(constant(text, "B").as_deref(), Some("b\"b\""));
    assert_eq!(constant(text, "C").as_deref(), Some("{ let c = 1; c }"));
    assert_eq!(constant(text, "D"), None);
    assert_eq!(constant(text, "E"), None);
    let text = "pub const A: u8 = 1;\nconst B: u8 = 2;\n    pub(crate) const C: [u8; 2] = [3, 4];\n\
                pub const G: Duration = H;\n\
                pub const fn d(e: u8) -> u8 {\n}\nmod tests {\n    pub const F: u8 = 5;\n}\n";
    assert_eq!(constants(text), ["A: 1", "C: [3, 4]"]);
    let text =
        "// fn a(\n  fn a() {\n    if b {\n      // No.\n      c\n    }\n  }\nfn a() {\n  d\n}\n";
    assert_eq!(
        items(text, "fn a("),
        ["fn a() { if b { c } }", "fn a() { d }"]
    );
}
