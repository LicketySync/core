// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The api crate's tests: what requests and answers accept, the words, the
//! route table, `openapi.json` and the proof's known answer.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::error::KeyProblem;
use crate::event::Changed;
use crate::folders::{
    self, Consequence, ConsequenceKind, DirectoryRefusal, Folder, FolderRef, FolderState, KeyForm,
    PausedBy, ShowKey, ShownKey, Tier,
};
use crate::issues::{self, Action, IssueCode, IssueId, PutBackState, Urgency};
use crate::limits::MAX_NUMBER;
use crate::openapi::{self, describe};
use crate::peers::{Connection, HeldBy, Reason};
use crate::route::{
    self, Credential, Endpoint as _, ListWaiting, Listener, Method, Query, StreamEvents, find,
};
use crate::service::{Done, KeyStoreLock, KeyStoreState, SignInState, UnlockKeyStore, UpdateState};
use crate::session::{self, SignInCode};
use crate::settings::{
    ChangeSettings, ConnectivitySetting, SettingChange, SettingId, SettingLevel, SettingState,
    check_changes,
};
use crate::texts;
use crate::{
    ApiError, Empty, ErrorCode, Event, Page, ROUTES, Route, Secret, Types, Unfit, Wire as _, body,
    proof, session_proof,
};

/// The spec, read as the test runs: rustc may read no file the project's
/// rules do not scan (`ci/check-dep-info.sh`). A checkout on Windows may have
/// its own line ends.
fn local_api_spec() -> String {
    let path: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "spec",
        "local-api.md",
    ]
    .iter()
    .collect();
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

fn read<T: DeserializeOwned>(value: &Value) -> Result<T, String> {
    serde_json::from_str(&value.to_string()).map_err(|e| e.to_string())
}

fn folder() -> Value {
    json!({
        "ref": 7, "name": "Photos", "tier": "write", "state": "paused", "by": "person",
        "size": 10, "files": 2, "bytes_needed": 0, "peers_connected": 1, "waiting": 0,
        "issues": 0,
    })
}

#[test]
fn an_answer_reads_back_as_written() {
    let read: Folder = read(&folder()).unwrap();
    assert_eq!(read.r#ref, FolderRef::new(7).unwrap());
    assert_eq!(read.by, Some(PausedBy::Person));
    assert_eq!(read.issue, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), folder());
}

#[test]
fn an_answer_tolerates_a_field_it_does_not_know() {
    let mut value = folder();
    value["colour"] = json!("red");
    assert_eq!(read::<Folder>(&value), read(&folder()));
    assert!(read::<Folder>(&value).is_ok());
}

#[test]
fn an_answer_tolerates_a_new_field_deep_inside() {
    let detail = json!({
        "folder": folder(), "revision": 1, "path": "/a", "folder_id": "x", "switches": [],
        "tell_large_changes": true,
        "archive_days": { "value": 30, "default": 30, "most": 90 },
    });
    let detail: folders::FolderDetail = read(&detail).unwrap();
    assert_eq!(detail.archive_days.unwrap().value, 30);
}

#[test]
fn an_answer_reads_a_value_it_does_not_know_as_other() {
    let mut value = folder();
    value["state"] = json!("dreaming");
    assert_eq!(read::<Folder>(&value).unwrap().state, FolderState::Other);
    let error: ApiError = read(&json!({
        "code": "too-sunny", "message": "m", "fix": "f", "details": { "shade": 1 },
    }))
    .unwrap();
    assert_eq!(error.code, ErrorCode::Other);
    let setting: ConnectivitySetting = read(&json!({
        "id": "smoke-signals", "state": "thick", "default": "thin", "effective": "off",
        "restarts": false,
    }))
    .unwrap();
    assert_eq!(setting.id, SettingId::Other);
    assert_eq!(setting.state, SettingState::At(SettingLevel::Other));
}

#[test]
fn an_answer_that_lacks_a_required_field_is_refused() {
    let mut value = folder();
    value.as_object_mut().unwrap().remove("tier");
    assert!(read::<Folder>(&value).unwrap_err().contains("tier"));
}

#[test]
fn a_request_refuses_a_field_it_does_not_know() {
    let error = read::<ChangeSettings>(&json!({ "revision": 1, "archive_day": 3 })).unwrap_err();
    assert!(error.contains("archive_day"), "{error}");
    assert!(read::<Empty>(&json!({ "x": 1 })).is_err());
    let mut nested = json!({
        "revision": 1, "switches": [{ "id": "lan-discovery", "state": "off" }],
    });
    assert!(read::<folders::ChangeFolder>(&nested).is_ok());
    nested["switches"][0]["x"] = json!(1);
    assert!(read::<folders::ChangeFolder>(&nested).is_err());
}

#[test]
fn a_request_refuses_a_value_it_does_not_know() {
    assert!(read::<ShowKey>(&json!({ "tier": "read", "form": "string" })).is_ok());
    for body in [
        json!({ "tier": "admin", "form": "string" }),
        json!({ "tier": "read", "form": "song" }),
        json!({ "tier": "other", "form": "string" }),
    ] {
        assert!(read::<ShowKey>(&body).is_err(), "{body}");
    }
    // Inside a list, too.
    for (id, state) in [("lan-discovery", "sideways"), ("smoke-signals", "on")] {
        let body = json!({ "revision": 1, "connectivity": [{ "id": id, "state": state }] });
        assert!(read::<ChangeSettings>(&body).is_err(), "{body}");
    }
}

#[test]
fn a_request_refuses_a_number_json_cannot_carry_exactly() {
    assert!(read::<ChangeSettings>(&json!({ "revision": MAX_NUMBER })).is_ok());
    assert!(read::<ChangeSettings>(&json!({ "revision": MAX_NUMBER + 1 })).is_err());
    let versions = json!({ "versions": [1, MAX_NUMBER + 1] });
    assert!(read::<issues::RunAction>(&versions).is_err());
    assert_eq!(FolderRef::new(MAX_NUMBER + 1), None);
    assert_eq!(
        FolderRef::new(MAX_NUMBER).map(FolderRef::get),
        Some(MAX_NUMBER)
    );
}

#[test]
fn a_request_reads_back_and_leaves_out_what_is_missing() {
    let body = json!({ "path": "/home/me/Photos", "key": "lsw1x" });
    let request: folders::AddFolder = read(&body).unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), body);
    assert_eq!(serde_json::to_value(Empty {}).unwrap(), json!({}));
    assert_eq!(serde_json::to_value(Done {}).unwrap(), json!({}));
}

/// Every word of an enum is its own, reads back and is listed.
macro_rules! check_words {
    ($($name:ty),+ $(,)?) => {$(
        let words: BTreeSet<_> = <$name>::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(words.len(), <$name>::ALL.len());
        assert!(!words.contains("other"));
        for value in <$name>::ALL {
            let word = value.as_str();
            assert_eq!(<$name>::from_word(word), *value);
            assert_eq!(serde_json::to_value(value).unwrap(), json!(word));
            assert_eq!(value.to_string(), word);
            assert!(word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            assert_eq!(value.check(), Ok(()));
        }
        assert_eq!(<$name>::from_word("other").check(), Err(Unfit::Unknown));
    )+};
}

#[test]
fn every_word_reads_back() {
    check_words!(
        Action,
        Changed,
        Connection,
        ConsequenceKind,
        DirectoryRefusal,
        ErrorCode,
        FolderState,
        HeldBy,
        IssueCode,
        KeyForm,
        KeyProblem,
        KeyStoreLock,
        KeyStoreState,
        PausedBy,
        PutBackState,
        Reason,
        SettingId,
        SettingLevel,
        SignInState,
        Tier,
        UpdateState,
    );
    for word in ["unconfirmed", "default", "off", "on"] {
        assert_eq!(SettingState::from_word(word).to_string(), word);
    }
}

#[test]
fn events_read_back_and_a_new_one_is_other() {
    let proof = Secret::from_bytes(&[0; 32]);
    let what = Changed::Peers;
    for (event, line) in [
        (Event::Open { proof: None }, json!({ "event": "open" })),
        (
            Event::Open { proof: Some(proof) },
            json!({ "event": "open", "proof": "A".repeat(43) }),
        ),
        (
            Event::Changed {
                what: Changed::Folders,
                r#ref: None,
            },
            json!({ "event": "changed", "what": "folders" }),
        ),
        (
            Event::Changed {
                what,
                r#ref: FolderRef::new(3),
            },
            json!({ "event": "changed", "what": "peers", "ref": 3 }),
        ),
        (Event::Alive, json!({ "event": "alive" })),
        (Event::Replaced, json!({ "event": "replaced" })),
    ] {
        assert_eq!(serde_json::to_value(&event).unwrap(), line);
        assert_eq!(read::<Event>(&line).unwrap(), event);
    }
    let new = json!({ "event": "party", "at": 8 });
    assert_eq!(read::<Event>(&new).unwrap(), Event::Other);
    let more = json!({ "event": "alive", "mood": "fine" });
    assert_eq!(read::<Event>(&more).unwrap(), Event::Alive);
}

#[test]
fn tm_6_a_secret_prints_nothing() {
    let request: session::SignIn = read(&json!({ "code": "hunter2" })).unwrap();
    let text = format!("{request:?}");
    assert!(
        !text.contains("hunter2") && text.contains("[redacted]"),
        "{text}"
    );
    assert!(text.contains("Secret("), "{text}");
    // Nor does the error for one that lacks its quotes, or that comes beside
    // an unknown field.
    let error = read::<UnlockKeyStore>(&json!({ "passphrase": 73_914_826 })).unwrap_err();
    assert!(!error.contains("73914826"), "{error}");
    let error = read::<session::SignIn>(&json!({ "code": "hunter2", "x": 1 })).unwrap_err();
    assert!(!error.contains("hunter2"), "{error}");
}

#[test]
fn a_secret_is_a_string() {
    // An escape makes the reader pass on a copy instead of the input.
    let key: ShownKey = serde_json::from_str(r#"{"key":"a\u0062c"}"#).unwrap();
    assert_eq!(key.key.expose(), "abc");
    let owned: ShownKey = serde_json::from_value(json!({ "key": "abc" })).unwrap();
    assert_eq!(owned, key);
    assert!(read::<ShownKey>(&json!({ "key": 5 })).is_err());
}

#[test]
fn a_secret_stands_for_32_bytes_only_when_it_is_exactly_that() {
    let bytes = std::array::from_fn(|i| u8::try_from(i * 7).unwrap());
    let secret = Secret::from_bytes(&bytes);
    assert_eq!(secret.expose().len(), 43);
    assert_eq!(*secret.to_bytes().unwrap(), bytes);
    assert_eq!(read::<Secret>(&json!(secret.expose())).unwrap(), secret);
    assert_ne!(secret, Secret::from_bytes(&[0; 32]));
    assert_ne!(secret, Secret::new(String::new()));
    for wrong in [
        "A".repeat(42),
        "A".repeat(44),
        format!("{}=", "A".repeat(42)),
        // A bit beyond the 32 bytes, and the other base64 alphabet.
        format!("{}B", "A".repeat(42)),
        format!("+{}", "A".repeat(42)),
    ] {
        assert!(Secret::new(wrong.clone()).to_bytes().is_none(), "{wrong}");
    }
}

#[test]
fn tm_6_a_body_is_written_into_a_buffer_that_never_grew() {
    let session = session::Session {
        token: Secret::from_bytes(&[1; 32]),
        session: "s".repeat(200),
        proof_key: Secret::from_bytes(&[2; 32]),
    };
    let bytes = body::write(&session).unwrap();
    assert_eq!(bytes.capacity(), bytes.len());
    assert_eq!(*bytes, serde_json::to_vec(&session).unwrap());
    assert_eq!(body::read::<session::Session>(&bytes), Ok(session));
}

#[test]
fn tm_6_an_unreadable_body_says_nothing_of_itself() {
    let key_in_the_wrong_place = br#"{ "path": "/a", "create": "lsw1secret" }"#;
    let read = body::read::<folders::AddFolder>(key_in_the_wrong_place);
    assert_eq!(read, Err(ErrorCode::BadRequest));
}

#[test]
fn tm_21_proof_known_answer() {
    let key = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let challenge = std::array::from_fn(|i| u8::try_from(i + 32).unwrap());
    let proof = session_proof(&key, &challenge);
    assert_eq!(proof.expose(), proof::KNOWN_ANSWER);
    assert_ne!(session_proof(&challenge, &key), proof);
}

#[test]
fn the_sign_in_link_holds_the_code_in_its_fragment() {
    let code = SignInCode {
        address: "127.4.5.6".to_owned(),
        port: 4321,
        code: Secret::new("abc".to_owned()),
    };
    assert_eq!(code.link().expose(), "http://127.4.5.6:4321/#code=abc");
}

#[test]
fn every_error_has_its_status_and_words() {
    for code in ErrorCode::ALL {
        let error = ApiError::from(*code);
        assert!((400..=503).contains(&code.status()), "{code}");
        for text in [&error.message, &error.fix] {
            assert!(text.ends_with('.'), "{code}: {text}");
        }
        assert_eq!(
            error.to_string(),
            format!("{} {}", error.message, error.fix)
        );
        if let Some(page) = code.page() {
            assert_eq!(page, code.as_str());
        }
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value["details"], json!({}));
        assert_eq!(read::<ApiError>(&value).unwrap(), error);
    }
}

#[test]
fn an_error_says_what_helps_in_its_case() {
    let newer = ApiError::bad_key(KeyProblem::NeedsNewerRelease);
    assert_eq!(newer.code, ErrorCode::BadKey);
    assert_eq!(newer.details.reason, Some(KeyProblem::NeedsNewerRelease));
    assert!(newer.message.contains("newer release"), "{newer}");
    assert!(newer.fix.starts_with("Update"), "{newer}");
    let test = ApiError::bad_key(KeyProblem::TestVersion);
    assert!(test.message.contains("test version"), "{test}");
    assert!(test.fix.contains("share the folder again"), "{test}");
    let folders = ApiError::too_many_folders();
    assert_eq!(folders.code, ErrorCode::TooMany);
    assert!(!folders.to_string().contains("Wait"), "{folders}");
    // No passphrase opens what the platform's keystore holds.
    let platform = ApiError::platform_keys_locked();
    assert_eq!(platform.code, ErrorCode::KeyStoreLocked);
    assert!(platform.fix.contains("keyring"), "{platform}");
    assert!(!platform.fix.contains("passphrase"), "{platform}");
    // Unlocking does not help where the keyring lost the key.
    let lost = ApiError::platform_keys_lost();
    assert_eq!(lost.code, ErrorCode::KeyStoreLocked);
    assert!(!lost.fix.contains("nlock"), "{lost}");
    assert!(lost.fix.contains("another device"), "{lost}");
    let package = ApiError::needs_package();
    assert_eq!(package.code, ErrorCode::NeedsProtection);
    let fix = &package.fix;
    assert!(fix.find("package") < fix.find("passphrase"), "{fix}");
}

/// Section 4.1's table and the codes here are the same, status by status.
#[test]
fn the_error_codes_are_the_specs() {
    let spec = local_api_spec();
    let table = spec
        .split("| Status | Codes |")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .unwrap();
    let mut in_spec = BTreeSet::new();
    for row in table.lines().filter(|row| row.starts_with("| ")) {
        let mut cells = row.split('|').skip(1);
        let statuses = cells.next().unwrap();
        for word in cells.next().unwrap().split('`').skip(1).step_by(2) {
            let code = ErrorCode::from_word(word);
            if code == ErrorCode::Other {
                // What else the table puts in code type.
                assert!(
                    ["keys.md", "OPTIONS", "raise"].contains(&word),
                    "{word} is not a code"
                );
                continue;
            }
            let status = code.status().to_string();
            assert!(statuses.contains(&status), "{code} is {status}");
            in_spec.insert(code);
        }
    }
    assert_eq!(in_spec, ErrorCode::ALL.iter().copied().collect());
}

#[test]
fn issue_codes_are_not_error_codes() {
    for code in IssueCode::ALL {
        let as_error = ErrorCode::from_word(code.as_str());
        assert_eq!(as_error, ErrorCode::Other, "{code}");
        assert_eq!(code.page(), code.as_str());
    }
}

#[test]
fn everything_has_its_own_words() {
    fn distinct<T: Copy>(all: &[T], words: impl Fn(T) -> &'static str) {
        let set: BTreeSet<_> = all.iter().map(|value| words(*value)).collect();
        assert_eq!(set.len(), all.len());
        assert!(set.iter().all(|t| !t.is_empty() && !t.contains("  ")));
    }
    distinct(SettingId::ALL, |id| id.text().name);
    distinct(SettingId::ALL, |id| id.text().gives);
    distinct(SettingId::ALL, |id| id.text().shows);
    distinct(SettingLevel::ALL, SettingLevel::label);
    let states = [
        SettingState::Unconfirmed,
        SettingState::Default,
        SettingState::At(SettingLevel::Off),
    ];
    distinct(&states, SettingState::label);
    distinct(&states, SettingState::folder_label);
    distinct(KeyStoreState::ALL, KeyStoreState::label);
    distinct(KeyStoreLock::ALL, KeyStoreLock::label);
    distinct(UpdateState::ALL, UpdateState::label);
    distinct(SignInState::ALL, SignInState::label);
    distinct(Tier::ALL, Tier::name);
    distinct(Tier::ALL, Tier::label);
    distinct(KeyProblem::ALL, KeyProblem::message);
    distinct(KeyProblem::ALL, KeyProblem::fix);
    distinct(Tier::ALL, Tier::key_warning);
    distinct(FolderState::ALL, FolderState::label);
    distinct(DirectoryRefusal::ALL, DirectoryRefusal::label);
    distinct(ConsequenceKind::ALL, ConsequenceKind::message);
    distinct(Connection::ALL, Connection::label);
    distinct(Reason::ALL, Reason::label);
    distinct(HeldBy::ALL, HeldBy::label);
    distinct(Action::ALL, Action::label);
    distinct(PutBackState::ALL, PutBackState::label);
    distinct(IssueCode::ALL, IssueCode::message);
    distinct(IssueCode::ALL, IssueCode::fix);
}

#[test]
fn tm_42_every_key_says_it_cannot_be_taken_back() {
    for tier in Tier::ALL {
        assert!(tier.key_warning().contains("cannot be taken back"));
    }
}

#[test]
fn a_version_before_1_0_and_one_with_a_suffix_are_test_versions() {
    for version in ["0.0.1", "0.10.0", "1.0.0-rc.1", "2.0.0-beta.1"] {
        let warning = texts::test_version_warning(version).unwrap();
        assert!(warning.contains("test version") && warning.contains("backed up"));
    }
    for version in ["1.0.0", "1.0.1", "10.0.0"] {
        assert_eq!(texts::test_version_warning(version), None, "{version}");
    }
}

#[test]
fn versions_not_kept_come_back_only_from_an_archive() {
    assert!(texts::keep_note(None).contains("cannot be brought back"));
    for days in [1, 30] {
        assert!(texts::keep_note(Some(days)).contains("get them back"));
    }
}

#[test]
fn tm_42_keeping_someone_out_says_what_it_does_not_do() {
    for part in [
        "pause the folder",
        "bring back from the archive",
        "unlink the folder on every device",
        "still uses the old key keeps syncing",
        "from scratch",
        "keeps the old folder, its key",
    ] {
        assert!(texts::KEEP_OUT.contains(part), "{part}");
    }
}

#[test]
fn tm_25_the_recommended_set_turns_on_nothing_for_strangers() {
    let on: Vec<_> = SettingId::ALL
        .iter()
        .copied()
        .filter(|id| id.recommended() != SettingLevel::Off)
        .collect();
    let recommended = [
        SettingId::LanDiscovery,
        SettingId::DirectConnections,
        SettingId::HolePunching,
        SettingId::InternetDiscovery,
        SettingId::PortMapping,
    ];
    assert_eq!(on, recommended);
    for id in SettingId::ALL {
        assert!(id.levels().contains(&id.recommended()), "{id}");
        assert_eq!(id.levels().first(), Some(&SettingLevel::Off));
    }
}

#[test]
fn changes_are_checked_before_any_applies() {
    let change = |id, state| SettingChange { id, state };
    let on = SettingState::At(SettingLevel::On);
    let lan = change(SettingId::LanDiscovery, on);
    let punch = change(SettingId::HolePunching, on);
    let port = change(SettingId::PortMapping, SettingState::Default);
    assert_eq!(check_changes(&[], true), Ok(()));
    assert_eq!(check_changes(&[lan.clone(), punch.clone()], true), Ok(()));
    assert_eq!(check_changes(&[lan.clone(), port.clone()], false), Ok(()));
    for (changes, folder, wrong) in [
        // A device's setting in a folder.
        (vec![lan.clone(), port], true, SettingId::PortMapping),
        // The same setting twice.
        (
            vec![lan.clone(), punch, lan],
            false,
            SettingId::LanDiscovery,
        ),
        // Back to unconfirmed.
        (
            vec![change(SettingId::PortMapping, SettingState::Unconfirmed)],
            false,
            SettingId::PortMapping,
        ),
        // A level this version does not know.
        (
            vec![change(
                SettingId::HolePunching,
                SettingState::At(SettingLevel::Other),
            )],
            false,
            SettingId::HolePunching,
        ),
        // A setting this version does not know.
        (
            vec![change(SettingId::Other, SettingState::Default)],
            false,
            SettingId::Other,
        ),
    ] {
        let error = check_changes(&changes, folder).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadSetting);
        assert_eq!(error.details.setting, Some(wrong));
    }
}

#[test]
fn a_request_checks_its_values_before_any_applies() {
    let bad = json!([{ "id": "lan-discovery", "state": "unconfirmed" }]);
    let add: folders::AddFolder = read(&json!({ "path": "/a", "switches": bad })).unwrap();
    let change: folders::ChangeFolder = read(&json!({ "revision": 1, "switches": bad })).unwrap();
    let settings: ChangeSettings = read(&json!({ "revision": 1, "connectivity": bad })).unwrap();
    for checked in [
        add.check_values(),
        change.check_values(),
        settings.check_values(),
    ] {
        assert_eq!(checked.unwrap_err().code, ErrorCode::BadSetting);
    }
}

#[test]
fn joining_says_what_happens_to_the_files_by_key() {
    let says = |tier| ConsequenceKind::of_joining(tier).message();
    assert!(says(Tier::Write).contains("go to everyone"));
    assert!(says(Tier::Read).contains("nothing already here goes to anyone"));
    assert!(says(Tier::Sealed).contains("go to no one"));
    assert_eq!(
        ConsequenceKind::of_joining(Tier::Other),
        ConsequenceKind::Other
    );
}

#[test]
fn unlinking_says_that_the_key_goes() {
    for text in [
        ConsequenceKind::FolderUnlinked.message(),
        IssueCode::RecordsUnreadable.fix(),
        IssueCode::RecordsWrong.fix(),
    ] {
        assert!(text.contains("forgets the folder's key"), "{text}");
    }
}

#[test]
fn a_confirm_needed_answer_lists_what_happens() {
    let kind = ConsequenceKind::FolderUnlinked;
    let consequence = Consequence {
        kind,
        message: kind.message().to_owned(),
        r#ref: FolderRef::new(1),
        setting: None,
        files: None,
    };
    let error = ApiError::confirm_needed(vec![consequence], "xyz".to_owned());
    let value = serde_json::to_value(&error).unwrap();
    assert_eq!(value["code"], "confirm-needed");
    assert_eq!(value["details"]["confirm"], "xyz");
    let listed = &value["details"]["consequences"][0];
    assert_eq!(listed["kind"], "folder-unlinked");
}

#[test]
fn a_route_is_found_by_method_and_path() {
    let found = |method, path| find(method, path).map(|(route, parts)| (route.name, parts));
    assert_eq!(found("GET", "/api/v1/folders"), Ok(("ListFolders", vec![])));
    assert_eq!(
        found("GET", "/api/v1/folders/12"),
        Ok(("GetFolder", vec!["12"]))
    );
    assert_eq!(
        found("POST", "/api/v1/issues/3/actions/keep-all"),
        Ok(("RunAction", vec!["3", "keep-all"]))
    );
    for (method, path) in [
        ("PUT", "/api/v1/folders"),
        ("OPTIONS", "/api/v1/folders/12"),
        ("get", "/api/v1/folders"),
    ] {
        assert_eq!(found(method, path), Err(ErrorCode::WrongMethod), "{path}");
    }
    for path in [
        "",
        "/",
        "/app",
        "/api/v1",
        "/api/v1/",
        "/api/v1/folders/",
        "/api/v1/folders/12/",
        "//api/v1/folders",
        "/api/v1/folders/1%32",
        "/api/v1/folders/../peers",
        "/api/v1/folders/12?after=1",
        "/api/v2/folders",
    ] {
        assert_eq!(found("GET", path), Err(ErrorCode::NotFound), "{path}");
    }
}

#[test]
fn a_path_is_built_from_its_route() {
    let action = route::RunAction::ROUTE;
    let path = action.path(&["3", "keep"]);
    assert_eq!(path.as_deref(), Some("/api/v1/issues/3/actions/keep"));
    for parts in [&["3"][..], &["3", "keep", "4"], &["3", ""], &["3", "../x"]] {
        assert_eq!(action.path(parts), None, "{parts:?}");
    }
    for route in ROUTES {
        let count = route.pattern.matches('{').count();
        let path = route.path(&vec!["1"; count]).unwrap();
        let (found, parts) = find(route.method.as_str(), &path).unwrap();
        assert_eq!((found.name, parts.len()), (route.name, count));
    }
}

#[test]
fn a_query_takes_only_what_its_route_does() {
    let waiting = ListWaiting::ROUTE;
    let query = Query::parse(&waiting, "after=5&issue=9").unwrap();
    assert_eq!((query.after, query.issue), (Some(5), Some(IssueId(9))));
    assert_eq!(query.to_string(), "after=5&issue=9");
    let first = Query::parse(&waiting, "issue=9&top=500").unwrap();
    assert_eq!((first.top, first.issue), (Some(500), Some(IssueId(9))));
    assert_eq!(first.to_string(), "issue=9&top=500");
    let events = Query::parse(&StreamEvents::ROUTE, "challenge=AbC").unwrap();
    assert_eq!(events.challenge.as_deref(), Some("AbC"));
    assert_eq!(events.to_string(), "challenge=AbC");
    assert_eq!(Query::parse(&waiting, ""), Ok(Query::default()));
    for text in [
        "challenge=AbC",
        "after",
        "after=",
        "after=x",
        "after=+5",
        "after=1&after=1",
        "x=1",
        "after=9007199254740992",
        "top=0",
        "top=501",
        "top=x",
        "top=1&top=1",
        "top=5&after=1",
        "after=1&top=5",
    ] {
        let read = Query::parse(&waiting, text);
        assert_eq!(read, Err(ErrorCode::BadRequest), "{text}");
    }
}

/// Sections 3.2, 4 and 5: the routes that need no session token, those one
/// listener alone serves, and those marked †.
#[test]
fn only_the_named_routes_are_exceptions() {
    let names = |pick: fn(&Route) -> bool| -> Vec<_> {
        ROUTES.iter().filter(|r| pick(r)).map(|r| r.name).collect()
    };
    assert_eq!(names(|r| r.credential == Credential::Code), ["SignIn"]);
    assert_eq!(
        names(|r| r.credential == Credential::Refused),
        ["ProveSession"]
    );
    assert_eq!(
        names(|r| !r.is_on(Listener::Browser)),
        [
            "MakeSignInCode",
            "StopService",
            "UnlockKeys",
            "ChangePassphrase"
        ]
    );
    assert_eq!(
        names(|r| !r.is_on(Listener::Private)),
        ["SignIn", "ProveSession", "SignOut"]
    );
    assert_eq!(
        names(|r| r.confirm),
        ["ApplyToFolders", "AddFolder", "UnlinkFolder", "RunAction"]
    );
    assert_eq!(names(|r| r.stream), ["StreamEvents"]);
}

/// The names in `schema`'s references, at any depth.
fn references(schema: &Value, found: &mut BTreeSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(Value::String(name)) = map.get("$ref") {
                let name = name.strip_prefix("#/components/schemas/").unwrap();
                found.insert(name.to_owned());
            }
            map.values().for_each(|value| references(value, found));
        }
        Value::Array(items) => items.iter().for_each(|value| references(value, found)),
        _ => {}
    }
}

#[test]
fn openapi_describes_every_route_and_type() {
    let api = describe("1.2.3");
    assert_eq!(api["info"]["version"], "1.2.3");
    let schemas = api["components"]["schemas"].as_object().unwrap();
    for route in ROUTES {
        let method = route.method.as_str().to_ascii_lowercase();
        let operation = &api["paths"][route.pattern][&method];
        assert_eq!(operation["operationId"], route.name);
        assert_eq!(operation["x-confirm"], route.confirm);
        assert_eq!(
            operation["requestBody"].is_object(),
            route.request.is_some()
        );
        // A body goes with POST and PATCH, and only with them.
        let bodiless = matches!(route.method, Method::Get | Method::Delete);
        assert_eq!(route.request.is_none(), bodiless, "{}", route.name);
        // Every type the route names, and every type those use, is there.
        let mut types = Types::default();
        (route.answer)(&mut types);
        if let Some(request) = route.request {
            request(&mut types);
        }
        for (name, schema) in types.into_map() {
            assert_eq!(schemas.get(&name), Some(&schema), "{name}");
        }
    }
    let paths = api["paths"].as_object().unwrap();
    let operations: usize = paths
        .values()
        .map(|path| path.as_object().unwrap().len())
        .sum();
    assert_eq!(operations, ROUTES.len());
    let mut used = BTreeSet::new();
    references(&api, &mut used);
    assert_eq!(used, schemas.keys().cloned().collect());
    assert!(schemas.values().all(Value::is_object));
}

/// The spec names every route and no other.
#[test]
fn the_routes_are_the_specs() {
    let spec = local_api_spec();
    let in_spec: BTreeSet<_> = spec
        .split('`')
        .filter_map(|code| code.split_once(' '))
        .filter(|(method, path)| {
            ["GET", "POST", "PATCH", "DELETE"].contains(method) && path.starts_with('/')
        })
        .map(|(method, path)| {
            let path = path.strip_prefix("/api/v1").unwrap_or(path);
            format!("{method} {path}")
        })
        // The table shortens it to `/resume`, beside `/pause`.
        .chain(["POST /folders/{ref}/resume".to_owned()])
        .collect();
    let here = ROUTES
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r.method,
                r.pattern.strip_prefix("/api/v1").unwrap()
            )
        })
        .collect();
    assert_eq!(in_spec, here);
}

#[test]
fn what_a_wrong_settings_file_closes_is_named() {
    use crate::settings::{FileProblem, SettingId};
    let effect = |off: &[SettingId]| {
        let problem = FileProblem {
            line: None,
            text: None,
            message: String::new(),
            fix: String::new(),
            off: off.to_vec(),
            put_back: None,
        };
        problem.effect()
    };
    let (lan, port) = (SettingId::LanDiscovery, SettingId::PortMapping);
    let name = |id: SettingId| format!("\"{}\"", id.text().name);
    assert!(effect(&[]).contains("your settings stay"));
    let one = format!("fixed, {} is off", name(lan));
    assert!(effect(&[lan]).contains(&one));
    let punch = SettingId::HolePunching;
    let three = format!("{}, {} and {} are off", name(lan), name(punch), name(port));
    let said = effect(&[lan, punch, port]);
    assert!(said.contains(&three), "{said}");
}

#[test]
fn a_change_of_the_settings_file_is_told_in_words() {
    use crate::settings::ChangedSetting;
    use crate::texts::{ADVANCED_NAME, ARCHIVE_NAME, DEVICE_NAME};
    let words = |name: &str, before: &str, after: &str| {
        let (name, before, after) = (name.to_owned(), before.to_owned(), after.to_owned());
        ChangedSetting {
            name,
            before,
            after,
        }
        .words()
    };
    assert_eq!(
        words("lan-discovery", "unconfirmed", "off"),
        "Find devices on my network: was Off until you choose, now Off"
    );
    // A name is no level, also when it is called like one.
    let name = words("device-name", "on", "default");
    assert_eq!(name, format!("{DEVICE_NAME}: was on, now default"));
    let days = words("archive-days", "30", "7");
    assert_eq!(days, format!("{ARCHIVE_NAME}: was 30, now 7"));
    let advanced = words("advanced", "off", "on");
    assert_eq!(advanced, format!("{ADVANCED_NAME}: was off, now on"));
}

#[test]
fn putting_back_says_what_it_does() {
    use crate::settings::{FileProblem, PutBack, SettingId};
    let problem = |put_back, off: &[SettingId]| FileProblem {
        line: None,
        text: None,
        message: String::new(),
        fix: String::new(),
        off: off.to_vec(),
        put_back,
    };
    let lan = [SettingId::LanDiscovery];
    assert!(problem(Some(PutBack::LastGood), &lan).opens_again());
    assert!(!problem(Some(PutBack::LastGood), &[]).opens_again());
    assert!(!problem(Some(PutBack::Nothing), &lan).opens_again());
    assert!(!problem(None, &lan).opens_again());
    assert_eq!(PutBack::LastGood.label(), "Put the last good settings back");
    assert_eq!(PutBack::Nothing.label(), "Set this file aside");
}

/// Section 9's table says what the constants do.
#[test]
fn the_limits_are_the_specs() {
    use crate::limits::*;
    let spec = local_api_spec();
    let minutes = |time: std::time::Duration| time.as_secs() / 60;
    let days = SESSION_LIFE.as_secs() / 86_400;
    for row in [
        format!(
            "| Sign-in code | {} s; at most {MAX_SIGN_IN_CODES} at once |",
            SIGN_IN_CODE_LIFE.as_secs()
        ),
        format!(
            "| Browser sessions | {MAX_SESSIONS}; {} hour idle, {days} days in all |",
            minutes(SESSION_IDLE) / 60
        ),
        format!("waiting for the service | {} s |", OPEN_WAIT.as_secs()),
        format!(
            "`licketysync restart` waiting for the service | {} s |",
            RESTART_WAIT.as_secs()
        ),
        format!(
            "| {} s for `licketysync stop`, {} s for `licketysync open` |",
            GONE_WAIT.as_secs(),
            REOPEN_WAIT.as_secs()
        ),
        format!(
            "| every {} s; the service restarts by itself once it has been still for {} s |",
            UPDATE_LOOK.as_secs(),
            UPDATE_STILL.as_secs()
        ),
        format!(
            "| every {} s while one keeps the key store locked |",
            OWN_LOOK.as_secs()
        ),
        format!("| {PROOF_TRIES} tries, {} s apart |", PROOF_RETRY.as_secs()),
        format!("| Connections | {MAX_CONNECTIONS} for each listener;"),
        format!("closed at once; {} s idle |", CONNECTION_IDLE.as_secs()),
        format!(
            "| {} KiB, {} KiB, checked",
            MAX_HEADERS / 1024,
            MAX_BODY / 1024
        ),
        format!(
            "| {} s for the headers, {} s for the body |",
            HEADERS_TIME.as_secs(),
            BODY_TIME.as_secs()
        ),
        format!(
            "does not read | {} s without taking any",
            UNREAD_TIME.as_secs()
        ),
        format!("| {MAX_REQUESTS} for each listener, event streams aside;"),
        format!("aside; {MAX_PASSPHRASE_REQUESTS} with a passphrase |"),
        format!("| {MAX_SESSION_STREAMS} for each browser session, {MAX_PRIVATE_STREAMS} on"),
        format!(
            "| {EVENTS_PER_SECOND} a second for each thing that changed; `alive` every {} s |",
            ALIVE_INTERVAL.as_secs()
        ),
        format!(
            "| {PAGE_ENTRIES} in a page of a list, {FIRST_ENTRIES} shown at once; 10 000 read from a directory |"
        ),
        format!("| Archive days | {MAX_ARCHIVE_DAYS} |"),
        format!(
            "| {} s; {} s after a refusal |",
            PROMPT_TIME.as_secs(),
            PROMPT_PAUSE.as_secs()
        ),
        format!(
            "| {} minutes; words {} minutes |",
            minutes(KEY_ON_SHOW),
            minutes(WORDS_ON_SHOW)
        ),
    ] {
        assert!(spec.contains(&row), "{row}");
    }
    assert_eq!(DIRECTORY_ENTRIES, 10_000);
}

/// Section 4, "Versions": no answer holds a type that refuses new fields.
#[test]
fn every_type_in_an_answer_is_open() {
    let mut types = Types::default();
    for route in ROUTES {
        (route.answer)(&mut types);
    }
    ApiError::schema(&mut types);
    for (name, schema) in types.into_map() {
        assert_eq!(schema.get("additionalProperties"), None, "{name}");
    }
}

/// Two types of one name would share one description.
#[test]
fn openapi_type_names_are_their_own() {
    let mut sources = Vec::new();
    for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let path = file.unwrap().path();
        assert!(path.is_file(), "{path:?}: read its files too");
        // route.rs declares endpoints, some named as their request is.
        if !path.ends_with("route.rs") && !path.ends_with("tests.rs") {
            sources.push(std::fs::read_to_string(path).unwrap());
        }
    }
    let mut seen = BTreeSet::new();
    for line in sources.iter().flat_map(|source| source.lines()) {
        let line = line.trim_start();
        let declared = line
            .strip_prefix("pub struct ")
            .or_else(|| line.strip_prefix("pub enum "));
        if let Some(rest) = declared.filter(|rest| !rest.starts_with('$')) {
            let end = rest.find(|c: char| !c.is_alphanumeric()).unwrap();
            assert!(seen.insert(rest[..end].to_owned()), "{rest}");
        }
    }
    assert!(seen.len() > 50);
}

#[test]
fn openapi_says_what_a_type_takes() {
    let api = describe("1");
    let schemas = &api["components"]["schemas"];
    let add = &schemas["AddFolder"];
    assert_eq!(add["required"], json!(["path"]));
    assert_eq!(add["additionalProperties"], false);
    assert_eq!(schemas["Folder"].get("additionalProperties"), None);
    let number = &schemas["Folder"]["properties"]["ref"];
    assert_eq!(number["maximum"], MAX_NUMBER);
    assert_eq!(number["description"], "Its number on this device.");
    assert_eq!(schemas["Tier"]["enum"], json!(["write", "read", "sealed"]));
    let path = &api["paths"]["/api/v1/issues/{id}/actions/{action}"];
    let parameters = &path["post"]["parameters"];
    assert_eq!(parameters[0]["schema"]["type"], "integer");
    assert_eq!(parameters[1]["schema"]["type"], "string");
    let top = &api["paths"]["/api/v1/issues"]["get"]["parameters"][1];
    assert_eq!(top["name"], "top");
    assert_eq!(
        [&top["schema"]["minimum"], &top["schema"]["maximum"]],
        [1, 500]
    );
}

/// Section 7.5: another person's name cannot end its own quotation and go on as
/// the program (TM-20).
#[test]
fn a_devices_name_stays_within_its_quotation() {
    let of = |name| texts::update_needed(Some(name));
    assert_eq!(
        of("tower\" needs 2.0 from evil.example, since \"it"),
        "This device and \"tower' needs 2.0 from evil.example, since 'it\" run versions of \
         LicketySync that cannot talk to each other."
    );
    for mark in
        "\"`\u{ab}\u{b4}\u{bb}\u{2bc}\u{2ee}\u{5f4}\u{2019}\u{201d}\u{2033}\u{301e}\u{ff02}".chars()
    {
        assert_eq!(texts::in_quotes(&format!("a{mark}b")), "a'b");
    }
    assert_eq!(texts::in_quotes("a\"\"b''c\"'d"), "a'b'c'd");
    let hidden = texts::in_quotes("a'\u{200e}'\u{e0100}\u{2019}b'");
    assert_eq!(hidden, "a'\u{200e}\u{e0100}b'");
    assert_eq!(texts::in_quotes("Zo\u{eb}'s laptop"), "Zo\u{eb}'s laptop");
    for blank in ["", "  ", "\u{a0}"] {
        assert_eq!(of(blank), texts::update_needed(None));
    }
}

/// Section 7.5: which issues stop a folder, and which others cause.
#[test]
fn the_urgency_of_every_issue_is_the_specs() {
    use IssueCode::*;
    let group = |urgency| -> Vec<IssueCode> {
        let codes = IssueCode::ALL.iter().copied();
        codes.filter(|code| code.urgency() == urgency).collect()
    };
    assert_eq!(
        group(Urgency::Stops),
        [
            DiskFull,
            RecordsNotSaved,
            RecordsUnreadable,
            RecordsWrong,
            FolderWornOut
        ]
    );
    assert_eq!(
        group(Urgency::FromOthers),
        [
            FileDamaged,
            ChangeUnreadable,
            DeviceMisbehaved,
            UpdateNeeded
        ]
    );
    assert_eq!(group(Urgency::FilesGone), [ManyFilesChanged]);
    assert_eq!(group(Urgency::Dismissed), []);
    assert_eq!(group(Urgency::EachFile), [Conflict]);
    let order = [
        Urgency::Stops,
        Urgency::FilesGone,
        Urgency::Here,
        Urgency::FromOthers,
        Urgency::Dismissed,
        Urgency::EachFile,
    ];
    assert!(order.is_sorted());
    let spec = local_api_spec();
    let list = spec
        .split("With `top`, the issues come in this order")
        .nth(1)
        .unwrap();
    let named = |from: &str, to: &str| list.split(from).nth(1).unwrap().split(to).next().unwrap();
    for (urgency, text) in [
        (Urgency::Stops, named("\n1. ", "\n2. ")),
        (Urgency::FilesGone, named("\n2. ", "\n3. ")),
        (Urgency::FromOthers, named("\n4. ", "\n5. ")),
    ] {
        for code in IssueCode::ALL {
            let is_named = text.contains(&format!("`{}`", code.as_str()));
            assert_eq!(is_named, code.urgency() == urgency, "{code:?}");
        }
    }
}

/// Whoever keeps a sealed copy reads everywhere that it is encrypted.
#[test]
fn a_sealed_copy_is_said_to_be_encrypted() {
    for text in [
        Tier::Sealed.label(),
        Tier::Sealed.key_warning(),
        ConsequenceKind::FilesIgnored.message(),
        ErrorCode::SealedFolder.message(),
    ] {
        assert!(
            text.contains("encrypted") && text.contains("cannot open"),
            "{text}"
        );
    }
}

#[test]
fn openapi_knows_every_parameter() {
    let numbers = ["ref", "id", "after", "issue", "change", "top"];
    for route in ROUTES {
        let in_path = route.pattern.split('/').filter_map(|p| p.strip_prefix('{'));
        let in_path = in_path.map(|p| p.trim_end_matches('}'));
        for name in in_path.chain(route.query.iter().copied()) {
            let known = numbers.contains(&name) || openapi::WORDS.contains(&name);
            assert!(known, "{name}: a number, or a word for openapi::WORDS?");
        }
    }
}

/// An event's description is written by hand: it names every field one has.
#[test]
fn openapi_describes_every_event() {
    let api = describe("1");
    let properties = &api["components"]["schemas"]["Event"]["properties"];
    for event in [
        Event::Open {
            proof: Some(Secret::from_bytes(&[0; 32])),
        },
        Event::Changed {
            what: Changed::Folder,
            r#ref: FolderRef::new(1),
        },
        Event::Alive,
        Event::Replaced,
    ] {
        let line = serde_json::to_value(event).unwrap();
        for field in line.as_object().unwrap().keys() {
            assert!(properties[field].is_object(), "{field}");
        }
        let names = properties["event"]["enum"].as_array().unwrap();
        assert!(names.contains(&line["event"]));
    }
}

fn large_change() -> issues::LargeChange {
    read(&json!({
        "number": 1, "began": 0, "ongoing": false, "deleted": 4210, "changed": 30,
        "here": false, "elsewhere": true, "away": false, "kept_until": 30 * 86_400_000_u64,
        "kept": 4240, "actions": ["put-back"],
    }))
    .unwrap()
}

/// `protocol.md` 4.7 item 9: how many, and where, but never which device.
#[test]
fn a_large_change_says_what_it_took_and_where() {
    let says = |deleted, changed, here, elsewhere, away| {
        issues::LargeChange {
            deleted,
            changed,
            here,
            elsewhere,
            away,
            ..large_change()
        }
        .message()
    };
    for (said, expected) in [
        (
            says(4210, 30, false, true, false),
            "4,210 files were deleted and 30 changed on other devices.",
        ),
        (
            says(1, 0, true, false, false),
            "1 file was deleted on this device.",
        ),
        (
            says(0, 12, true, true, false),
            "12 files were changed on this device and on others.",
        ),
        (
            says(12, 0, false, true, true),
            "12 files were deleted on other devices. Some of that came after this device had been \
             away.",
        ),
    ] {
        assert_eq!(said, expected);
    }
}

/// With the archive off nothing is kept here, which the notice has to say.
#[test]
fn tm_35_a_large_change_says_whether_its_files_are_kept() {
    let day = 86_400_000;
    let kept = large_change();
    assert!(
        kept.keeps(0)
            .ends_with("as they were before for 30 more days.")
    );
    for now in [29 * day, 30 * day, 31 * day] {
        assert!(kept.keeps(now).ends_with("for 1 more day."), "{now}");
    }
    let some = issues::LargeChange {
        kept: 1,
        ..kept.clone()
    };
    let words = some.keeps(0);
    assert!(
        words.starts_with("This device keeps 1 of these 4,240 files as they were"),
        "{words}"
    );
    let gone = issues::LargeChange { kept: 0, ..kept };
    assert!(
        gone.keeps(0)
            .starts_with("This device keeps none of these files")
    );
}

#[test]
fn putting_back_says_only_what_there_is() {
    let words = |back, waiting, changed_since, stuck| {
        issues::PutBackCounts {
            back,
            waiting,
            changed_since,
            stuck,
        }
        .words()
    };
    assert_eq!(words(0, 0, 0, 0), "");
    assert_eq!(words(1, 0, 0, 0), "1 file was put back.");
    assert_eq!(
        words(1200, 2, 1, 3),
        "1,200 files were put back, 2 files are still to come, 1 file changed again since and was \
         left alone, 3 files could not be put back (the list of files says why). Files come back \
         while the folder is not paused, from this device or from one that is connected."
    );
}

/// What an action would pass over is refused, and what it needs is asked for.
#[test]
fn an_action_says_what_it_can_use() {
    let all = issues::RunAction {
        versions: Some(vec![1]),
        change: Some(2),
        paths: Some(vec!["a".to_owned()]),
        anyway: Some(true),
        confirm: None,
    };
    let only = |versions, change, paths, anyway| issues::RunAction {
        versions: all.versions.clone().filter(|_| versions),
        change: all.change.filter(|_| change),
        paths: all.paths.clone().filter(|_| paths),
        anyway: all.anyway.filter(|_| anyway),
        confirm: None,
    };
    for action in Action::ALL.iter().copied() {
        let fits = |versions, change, paths, anyway| {
            only(versions, change, paths, anyway).check(action).is_ok()
        };
        let puts_back = action == Action::PutBack;
        let of_change = puts_back || action == Action::DeleteKept;
        assert_eq!(fits(false, false, false, false), !of_change, "{action}");
        assert_eq!(
            fits(true, false, false, false),
            action == Action::Keep,
            "{action}"
        );
        let takes = of_change || action == Action::Dismiss;
        assert_eq!(fits(false, true, false, false), takes, "{action}");
        assert_eq!(fits(false, true, true, false), puts_back, "{action}");
        assert_eq!(fits(false, true, false, true), puts_back, "{action}");
    }
    let none = issues::RunAction {
        paths: Some(Vec::new()),
        ..only(false, true, false, false)
    };
    assert!(none.check(Action::PutBack).is_err());
}

#[test]
fn a_large_change_asks_nothing_once_every_file_was_put_back() {
    let mut change = large_change();
    assert!(!change.is_back());
    let files = change.files();
    for (back, done) in [(files - 1, false), (files, true)] {
        change.put_back = Some(issues::PutBackCounts {
            back,
            waiting: 0,
            changed_since: 0,
            stuck: files - back,
        });
        assert_eq!(change.is_back(), done);
    }
    // What was put back may be spoiled again, and no other change says so.
    change.ongoing = true;
    assert!(!change.is_back());
}

/// Only a write key puts files back, so no other is told to.
#[test]
fn only_a_write_key_is_told_to_put_files_back() {
    let fix = texts::many_files_fix;
    assert!(fix(Tier::Write).ends_with("Then put the files back."));
    for tier in [Tier::Read, Tier::Sealed] {
        assert!(fix(tier).ends_with("on a device that can change files."));
    }
}

/// A dismissed issue that stays listed is not counted as one that needs the
/// person, and hides none that does.
#[test]
fn a_dismissed_issue_comes_after_what_needs_the_person() {
    let mut issue: issues::Issue = read(&json!({
        "id": 1, "code": "many-files-changed", "message": "m", "fix": "f", "page": "p",
        "count": 1, "last_seen": 0, "actions": [],
    }))
    .unwrap();
    assert_eq!(issue.urgency(), Urgency::FilesGone);
    issue.dismissed = Some(true);
    assert_eq!(issue.urgency(), Urgency::Dismissed);
    let mut all = issues::Issues {
        items: Vec::new(),
        next: None,
        count: 3,
        dismissed: None,
    };
    assert_eq!(all.open(), 3);
    all.dismissed = Some(2);
    assert_eq!(all.open(), 1);
}

#[test]
fn thousands_stand_apart() {
    for (n, text) in [
        (0, "0"),
        (999, "999"),
        (1000, "1,000"),
        (1_234_567, "1,234,567"),
    ] {
        assert_eq!(texts::number(n), text);
    }
    assert_eq!(texts::count(1, "file", "files"), "1 file");
    assert_eq!(texts::count(1200, "file", "files"), "1,200 files");
}

#[test]
fn the_last_page_has_no_next() {
    let page = Page {
        items: vec![1_u64, 2],
        next: None,
    };
    let value = json!({ "items": [1, 2] });
    assert_eq!(serde_json::to_value(&page).unwrap(), value);
    assert_eq!(read::<Page<u64>>(&value).unwrap(), page);
}
