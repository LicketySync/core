// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a look at the file puts in force, and a save that ends at any point.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::fs;
use std::os::unix::fs::PermissionsExt;

use licketysync_api::settings::{ChangeSettings, SettingId, SettingLevel, SettingState};
use licketysync_api::texts::ARCHIVE_OFF;
use serde_json::{Value, json};

use super::super::ARCHIVE_DAYS;
use super::*;
use crate::api::tests::TestDir;

const LAN: SettingId = SettingId::LanDiscovery;
const DIRECT: SettingId = SettingId::DirectConnections;
const HAS: Has = Has {
    connectivity: &[LAN, DIRECT],
    archive: false,
    large_changes: false,
};
const MORE: Has = Has {
    connectivity: &[LAN, DIRECT, SettingId::HolePunching],
    ..HAS
};

struct Rig {
    dir: TestDir,
    kept: Kept,
}

impl Rig {
    fn new() -> Self {
        let dir = TestDir::new();
        let kept = Kept::default().at(&dir.0, dir.0.join("settings.ini"));
        Self { dir, kept }
    }

    /// One whose setup is answered.
    fn answered() -> Self {
        let mut rig = Self::new();
        rig.save(json!({ "connectivity": [
            { "id": "lan-discovery", "state": "default" },
            { "id": "direct-connections", "state": "on" },
        ] }));
        assert!(rig.kept.book.is_answered());
        rig
    }

    fn change(&self, mut change: Value) -> Save {
        change["revision"] = json!(self.kept.book.revision);
        let change: ChangeSettings = serde_json::from_str(&change.to_string()).unwrap();
        let book = self.kept.book.changed(&change, &HAS).unwrap();
        self.kept.save(book, &HAS).unwrap()
    }

    fn save(&mut self, change: Value) {
        self.kept = self.change(change).kept;
        self.kept.write().unwrap();
    }

    fn text(&self) -> String {
        fs::read_to_string(self.kept.path()).unwrap()
    }

    fn put(&self, text: &str) {
        fs::write(self.kept.path(), text).unwrap();
        let own = PermissionsExt::from_mode(0o600);
        fs::set_permissions(self.kept.path(), own).unwrap();
    }

    /// Looks, as at a start: what is kept went through the store.
    fn look(&mut self) -> Option<Trouble> {
        self.look_with(&HAS)
    }

    fn shown(&mut self) -> Settings {
        let looked = self.kept.look(&HAS, || false);
        self.kept = looked.kept;
        self.kept.view(&looked.standing, &HAS, "tower")
    }

    /// What was changed in the file, as the person is told.
    fn edits(&mut self) -> Vec<(String, String, String)> {
        let changed = self.shown().file.unwrap().changed.into_iter();
        changed.map(|c| (c.name, c.before, c.after)).collect()
    }

    /// Puts something right in the place of a wrong file.
    fn put_back(&mut self, defaults: bool) {
        let save = self.kept.put_back(defaults, &HAS).unwrap();
        assert_eq!(save.step, Step::PutBack);
        self.kept = save.kept;
        self.kept.carry_out(save.step).unwrap();
    }

    fn aside(&self) -> String {
        fs::read_to_string(self.dir.0.join("settings.ini.wrong")).unwrap()
    }

    fn look_with(&mut self, has: &Has) -> Option<Trouble> {
        let bytes = serde_json::to_vec(&self.kept).unwrap();
        let kept: Kept = serde_json::from_slice(&bytes).unwrap();
        let kept = kept.at(&self.dir.0, PathBuf::from("/elsewhere/settings.ini"));
        let looked = kept.look(has, || false);
        self.kept = looked.kept;
        looked.standing.trouble
    }

    fn is_on(&self, id: SettingId) -> bool {
        self.kept.book.effective(id) != SettingLevel::Off
    }

    fn on(&self) -> (bool, bool) {
        (self.is_on(LAN), self.is_on(DIRECT))
    }
}

#[test]
fn a_saved_file_is_no_edit() {
    let mut rig = Rig::answered();
    let kept = rig.kept.clone();
    assert!(rig.text().contains("\nlan-discovery = default\n"));
    assert!(rig.text().contains("\ndirect-connections = on\n"));
    assert!(rig.look().is_none());
    assert_eq!(rig.kept, kept);
    assert_eq!(kept.file.before, None);
    // What changes nothing in the file leaves it alone.
    assert_eq!(rig.change(json!({ "advanced": false })).step, Step::Leave);
}

#[test]
fn an_edit_by_hand_counts_and_a_missing_line_is_asked_about_again() {
    let mut rig = Rig::answered();
    let revision = rig.kept.book.revision;
    rig.put("# mine\ndirect-connections = off\ndevice-name = desk\nadvanced = on\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
    let view = rig.kept.book.view(&HAS, "tower");
    assert_eq!(view.setup.ask, [LAN]);
    assert!(view.setup.answered && view.advanced.value);
    assert_eq!(view.device_name.value, "desk");
    assert_eq!(rig.kept.book.revision, revision + 1);
    // A comment is no change of the settings.
    rig.put("direct-connections = off\ndevice-name = desk\nadvanced = on\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.kept.book.revision, revision + 1);
    // Gone from the file is back at the default.
    rig.put("lan-discovery = on\ndirect-connections = on\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (true, true));
    let view = rig.kept.book.view(&HAS, "tower");
    assert_eq!(
        (view.device_name.value.as_str(), view.advanced.value),
        ("tower", false)
    );
}

#[test]
fn tm_25_a_wrong_file_opens_nothing_and_closes_what_it_says() {
    let mut rig = Rig::answered();
    let good = rig.text();
    rig.save(json!({ "connectivity": [{ "id": "direct-connections", "state": "off" }] }));
    let revision = rig.kept.book.revision;
    // One is opened, the other closed with a misspelled word.
    rig.put("lan-discovery = of\ndirect-connections = on\ndevice-name = desk\n");
    let trouble = rig.look().unwrap();
    assert!(matches!(trouble, Trouble::Mistake(Mistake { line: 1, .. })));
    assert_eq!(rig.on(), (false, false));
    let view = rig.kept.book.view(&HAS, "tower");
    assert_eq!(view.device_name.value, "tower");
    let refusal = rig.kept.refusal(&trouble);
    let path = rig.kept.path().display();
    let message =
        format!("Line 1 of settings.ini is not right, so nothing was changed. The file is {path}.");
    assert_eq!(
        (refusal.code, refusal.message),
        (ErrorCode::SettingsFile, message)
    );
    // The file is as the person left it, and mended it counts.
    assert!(rig.text().starts_with("lan-discovery = of\n"));
    let last = good.replace("connections = on", "connections = off");
    rig.put(&last);
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (true, false));
    assert_eq!(rig.kept.book.revision, revision);
}

#[test]
fn without_a_usable_file_the_last_good_settings_stay() {
    let mut rig = Rig::answered();
    let good = rig.text();
    fs::remove_file(rig.kept.path()).unwrap();
    assert!(matches!(rig.look(), Some(Trouble::Gone)));
    assert_eq!(rig.on(), (true, true));
    rig.put("lan-discovery = off\n");
    let open = PermissionsExt::from_mode(0o666);
    fs::set_permissions(rig.kept.path(), open).unwrap();
    assert!(matches!(
        rig.look(),
        Some(Trouble::Unusable(Unusable::Exposed))
    ));
    assert_eq!(rig.on(), (true, true));
    rig.put(&good);
    assert!(rig.look().is_none());
}

/// A person who misspelled `off` and then removed the file did not say on.
#[test]
fn tm_25_what_a_wrong_file_closed_opens_only_with_a_right_one() {
    let mut rig = Rig::answered();
    let good = rig.text();
    rig.put(&good.replace("lan-discovery = default", "lan-discovery = of"));
    assert!(rig.look().is_some());
    assert_eq!(rig.on(), (false, true));
    fs::remove_file(rig.kept.path()).unwrap();
    assert!(matches!(rig.look(), Some(Trouble::Gone)));
    assert_eq!(rig.on(), (false, true));
    // Nor with one that has another mistake.
    rig.put(&format!("{good}\nbogus\n"));
    assert!(rig.look().is_some());
    assert_eq!(rig.on(), (false, true));
    rig.put(&good);
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (true, true));
}

/// Where there never was a right file, the person is asked again.
#[test]
fn tm_25_what_a_wrong_file_closed_stays_off_in_a_moved_data_directory() {
    let mut rig = Rig::answered();
    let wrong = rig.text().replace("discovery = default", "discovery = of");
    rig.put(&wrong);
    assert!(rig.look().is_some());
    let revision = rig.kept.book.revision;
    // A right file that is there already does not say that it is on either.
    let other = TestDir::new();
    let place = other.0.join("settings.ini");
    let kept = rig.kept.clone().at(&other.0, place);
    let other = Rig { dir: other, kept };
    other.put("lan-discovery = default\ndirect-connections = on\n");
    let looked = other.kept.look(&HAS, || false);
    assert!(looked.standing.trouble.is_none());
    assert_eq!(looked.kept.book.view(&HAS, "tower").setup.ask, [LAN]);

    let moved = TestDir::new();
    let place = moved.0.join("settings.ini");
    rig.kept = rig.kept.clone().at(&moved.0, place);
    rig.dir = moved;
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, true));
    assert_eq!(rig.kept.book.view(&HAS, "tower").setup.ask, [LAN]);
    assert_eq!(rig.kept.book.revision, revision + 1);
    // Its first file is wrong, and goes.
    rig.put("direct-connections = of\n");
    assert!(rig.look().is_some());
    fs::remove_file(rig.kept.path()).unwrap();
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
    let view = rig.kept.book.view(&HAS, "tower");
    assert_eq!(view.setup.ask, [LAN, DIRECT]);
}

#[test]
fn a_file_changed_in_a_synced_folder_is_not_used() {
    let mut rig = Rig::answered();
    rig.save(json!({ "connectivity": [{ "id": "lan-discovery", "state": "off" }] }));
    // While it did not change, no folder's disk is asked.
    let looked = rig.kept.look(&HAS, || unreachable!());
    assert!(looked.standing.trouble.is_none());
    rig.put("lan-discovery = on\ndirect-connections = off\n");
    let looked = rig.kept.look(&HAS, || true);
    assert!(matches!(looked.standing.trouble, Some(Trouble::Shared)));
    assert_eq!(looked.kept.book, rig.kept.book);
}

/// Making the file private again, or unlinking the folder it was in, says
/// nothing about who wrote its lines.
#[test]
fn tm_25_a_file_others_could_change_answers_nothing_later() {
    for shared in [false, true] {
        let mut rig = Rig::answered();
        rig.save(json!({ "connectivity": [{ "id": "lan-discovery", "state": "off" }] }));
        let last = rig.text();
        let theirs = last.replace("discovery = off", "discovery = on");
        let refuse = |rig: &mut Rig| {
            rig.put(&theirs);
            if !shared {
                let open = PermissionsExt::from_mode(0o666);
                fs::set_permissions(rig.kept.path(), open).unwrap();
            }
            let looked = rig.kept.look(&HAS, || shared);
            assert!(looked.standing.trouble.is_some());
            rig.kept = looked.kept;
        };
        refuse(&mut rig);
        rig.put(&theirs);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (false, true));
        assert_eq!(rig.kept.book.view(&HAS, "tower").setup.ask, [LAN]);
        // An edit after that is the person's.
        rig.put(&last);
        assert!(rig.look().is_none());
        rig.put(&theirs);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (true, true));

        // So is one after the last right file was back.
        rig.put(&last);
        assert!(rig.look().is_none());
        refuse(&mut rig);
        rig.put(&last);
        assert!(rig.look().is_none());
        rig.put(&theirs);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (true, true));
    }
}

#[test]
fn tm_25_a_file_from_another_computer_answers_nothing() {
    let mut rig = Rig::new();
    rig.put("lan-discovery = on\ndirect-connections = default\ndevice-name = desk\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
    let view = rig.kept.book.view(&HAS, "tower");
    assert!(!view.setup.answered);
    assert_eq!(view.setup.ask, [LAN, DIRECT]);
    // Nor at the next start, nor after one answer of two.
    rig.save(json!({ "connectivity": [{ "id": "direct-connections", "state": "on" }] }));
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, true));
    assert!(
        rig.text()
            .starts_with("lan-discovery = on\ndirect-connections = on\n")
    );
    // An edit before the setup is answered takes an answer back at most.
    rig.put("lan-discovery = default\ndirect-connections = off\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
}

#[test]
fn tm_25_a_line_for_a_setting_a_later_release_adds_answers_nothing() {
    let mut rig = Rig::answered();
    rig.put(&format!("{}hole-punching = on\n", rig.text()));
    assert!(rig.look().is_none());
    assert!(rig.look_with(&MORE).is_none());
    assert!(!rig.is_on(SettingId::HolePunching));
    // Nor when another line changes.
    let text = rig.text().replace("connections = on", "connections = off");
    rig.put(&text);
    assert!(rig.look_with(&MORE).is_none());
    assert_eq!(rig.on(), (true, false));
    assert!(!rig.is_on(SettingId::HolePunching));
    // A line changed by hand does.
    rig.put(&text.replace("punching = on", "punching = default"));
    assert!(rig.look_with(&MORE).is_none());
    assert!(rig.is_on(SettingId::HolePunching));
}

#[test]
fn tm_25_a_default_that_allows_more_is_unconfirmed_until_asked() {
    let mut rig = Rig::answered();
    // As if an earlier release had recommended other things.
    let defaults = &mut rig.kept.book.defaults;
    defaults.insert(LAN, SettingLevel::Off);
    defaults.insert(DIRECT, SettingLevel::Off);
    assert!(rig.look().is_none());
    // The other one was chosen by itself.
    assert_eq!(rig.on(), (false, true));
    assert_eq!(rig.kept.book.view(&HAS, "tower").setup.ask, [LAN]);
    rig.save(json!({ "connectivity": [{ "id": "lan-discovery", "state": "default" }] }));
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (true, true));
    // One that allows less needs no answer.
    let id = SettingId::InternetDirectory;
    let book = &mut rig.kept.book;
    book.connectivity.insert(id, SettingState::Default);
    book.defaults.insert(id, SettingLevel::On);
    book.check_defaults();
    assert_eq!(book.state(id), SettingState::Default);
    assert_eq!(book.effective(id), SettingLevel::Off);
}

#[test]
fn tm_25_a_line_for_a_way_to_connect_that_no_release_has_opens_nothing() {
    for line in [
        "tor = on",
        "public-relays = on",
        "relaying = default",
        "coordinating = off",
    ] {
        let mut rig = Rig::answered();
        let text = format!("{}{line}\n", rig.text());
        rig.put(&text);
        assert!(rig.look().is_some(), "{line}");
        assert_eq!(rig.on(), (true, true), "{line}");
        // What the same file turns off is off at once.
        rig.put(&text.replace("connections = on", "connections = off"));
        assert!(rig.look().is_some(), "{line}");
        assert_eq!(rig.on(), (true, false), "{line}");
    }
}

#[test]
fn a_save_that_a_crash_cuts_short_is_finished() {
    let off = json!({ "connectivity": [{ "id": "lan-discovery", "state": "off" }] });
    // Before the file, and after it.
    for placed in [false, true] {
        let mut rig = Rig::answered();
        let old = rig.text();
        let revision = rig.kept.book.revision;
        rig.kept = rig.change(off.clone()).kept;
        if placed {
            rig.kept.clone().write().unwrap();
        }
        assert_eq!(rig.text() == old, !placed);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (false, true));
        assert!(rig.text().contains("\nlan-discovery = off\n"));
        assert_eq!(rig.kept.book.revision, revision + 1);
        // Once it is done, the old text is an edit like any other.
        rig.put(&old);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (true, true));
        assert_eq!(rig.text(), old);
    }
    // The very first file too.
    let mut rig = Rig::new();
    rig.kept = rig.change(off).kept;
    assert!(rig.look().is_none());
    assert!(rig.text().contains("\nlan-discovery = off\n"));
    // Once it is done, the old text is an edit like any other.
    let old = rig.text().replace("discovery = off", "discovery = on");
    assert_eq!(rig.kept.file.before, None);
    rig.put(&old);
    assert!(rig.look().is_none());
    assert_eq!(rig.text(), old);
}

fn direct_off() -> Value {
    json!({ "connectivity": [{ "id": "direct-connections", "state": "off" }] })
}

#[test]
fn an_edit_ends_a_save_that_was_cut_short() {
    let mut rig = Rig::answered();
    let old = rig.text();
    rig.kept = rig.change(direct_off()).kept;
    rig.put(&format!("# mine\n{old}"));
    assert!(rig.look().is_none());
    // So the text from before it is the person's from now on.
    rig.put(&old);
    assert!(rig.look().is_none());
    assert_eq!(rig.text(), old);
}

#[test]
fn a_save_that_was_cut_short_replaces_no_link() {
    let mut rig = Rig::answered();
    let old = rig.text();
    rig.kept = rig.change(direct_off()).kept;
    let target = rig.dir.0.join("ls.ini");
    fs::rename(rig.kept.path(), &target).unwrap();
    std::os::unix::fs::symlink(&target, rig.kept.path()).unwrap();
    assert!(rig.look().is_none());
    let place = fs::symlink_metadata(rig.kept.path()).unwrap();
    assert!(place.is_symlink());
    assert_eq!(rig.text(), old);
    assert_eq!(rig.on(), (true, false));
}

#[test]
fn a_save_that_cannot_be_finished_is_told_and_tried_again() {
    let mut rig = Rig::answered();
    let old = rig.text();
    rig.kept = rig.change(direct_off()).kept;
    let new = rig.dir.0.join("settings.ini.new");
    fs::create_dir(&new).unwrap();
    assert!(matches!(rig.look(), Some(Trouble::NotWritten)));
    assert_eq!(rig.text(), old);
    fs::remove_dir(&new).unwrap();
    assert!(rig.look().is_none());
    assert!(rig.text().contains("\ndirect-connections = off\n"));
}

/// The file is right again then, by the service's own hand.
#[test]
fn a_finished_save_opens_what_a_wrong_file_closed() {
    let mut rig = Rig::answered();
    let old = rig.text();
    rig.kept = rig.change(direct_off()).kept;
    rig.put(&old.replace("discovery = default", "discovery = of"));
    assert!(rig.look().is_some());
    assert_eq!(rig.on(), (false, false));
    rig.put(&old);
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (true, false));
}

/// No release has the archive yet, but one that does must not take a missing
/// line for no days at all.
#[test]
fn the_archive_days_are_in_the_file_only_where_there_is_an_archive() {
    const ARCHIVE: Has = Has {
        archive: true,
        ..HAS
    };
    let mut rig = Rig::answered();
    let mut book = rig.kept.book.clone();
    // At the default it needs no line.
    let save = rig.kept.save(book.clone(), &ARCHIVE).unwrap();
    assert_eq!(save.step, Step::Leave);
    book.archive_days = 7;
    rig.kept = rig.kept.save(book, &ARCHIVE).unwrap().kept;
    rig.kept.write().unwrap();
    assert!(rig.text().contains("\narchive-days = 7\n"));
    // Whoever edits the line reads what 0 does.
    assert!(rig.text().contains(ARCHIVE_OFF));
    let good = rig.text();
    // A release without one keeps the number.
    rig.put(&format!("{good}device-name = desk\n"));
    assert!(rig.look().is_none());
    assert_eq!(rig.kept.book.archive_days, 7);
    rig.put(&good.replace("archive-days = 7\n", ""));
    assert!(rig.look_with(&ARCHIVE).is_none());
    assert_eq!(rig.kept.book.archive_days, ARCHIVE_DAYS);
}

/// The file that the very first save was to make is there from elsewhere.
#[test]
fn tm_25_a_file_that_comes_while_the_first_save_is_cut_short_answers_nothing() {
    let mut rig = Rig::new();
    rig.kept = rig
        .change(json!({ "connectivity": [
            { "id": "lan-discovery", "state": "off" },
            { "id": "direct-connections", "state": "default" },
        ] }))
        .kept;
    rig.put("lan-discovery = on\ndirect-connections = on\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
    assert_eq!(rig.kept.book.view(&HAS, "tower").setup.ask, [LAN, DIRECT]);
}

/// Until the last save is sure to last, the text before it is not forgotten.
#[test]
fn no_save_is_written_over_one_that_may_not_last() {
    let mut rig = Rig::answered();
    let off = json!({ "connectivity": [{ "id": "lan-discovery", "state": "off" }] });
    rig.kept = rig.change(off).kept;
    rig.kept.clone().write().unwrap();
    let mut book = rig.kept.book.clone();
    assert_eq!(rig.kept.save(book.clone(), &HAS).unwrap().step, Step::Leave);
    book.advanced = true;
    let refused = rig.kept.save(book.clone(), &HAS).unwrap_err();
    assert_eq!(refused.code, ErrorCode::SettingsFile);
    // A look makes it last.
    assert!(rig.look().is_none());
    assert_eq!(rig.kept.save(book, &HAS).unwrap().step, Step::Edit);
}

#[test]
fn a_place_that_is_no_text_is_kept() {
    use std::os::unix::ffi::OsStrExt;
    for name in [&b"ol\xe9"[..], "ol\u{e9}".as_bytes()] {
        let place = Path::new("/etc").join(std::ffi::OsStr::from_bytes(name));
        let kept = Kept::default().at(&place, place.join("settings.ini"));
        let bytes = serde_json::to_vec(&kept).unwrap();
        assert_eq!(serde_json::from_slice::<Kept>(&bytes).unwrap(), kept);
    }
}

/// A person who adds a comment to the file from before a save that a crash
/// cut short answers nothing with its lines.
#[test]
fn tm_25_an_edit_after_a_save_cut_short_answers_only_with_its_own_lines() {
    let off = json!({ "connectivity": [
        { "id": "lan-discovery", "state": "off" },
        { "id": "direct-connections", "state": "off" },
    ] });
    let mut other = Rig::new();
    other.put("lan-discovery = on\ndirect-connections = on\n");
    assert!(other.look().is_none());
    for mut rig in [other, Rig::answered()] {
        let old = rig.text();
        let saved = rig.change(off.clone()).kept;
        rig.kept = saved.clone();
        rig.put(&format!("# mine\n{old}"));
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (false, false));
        let view = rig.kept.book.view(&HAS, "tower");
        assert_eq!(view.setup.ask, [LAN, DIRECT]);

        // A line that is as neither of them is one.
        rig.kept = saved;
        rig.put("lan-discovery = off\ndirect-connections = default\n");
        assert!(rig.look().is_none());
        let is_new = !old.contains("connections = default");
        assert_eq!(rig.on(), (false, is_new));
    }
}

#[test]
fn an_edit_during_a_save_is_not_overwritten() {
    let rig = Rig::answered();
    let mut save = rig.change(json!({ "advanced": true })).kept;
    rig.put("direct-connections = on\n");
    assert!(matches!(save.write(), Err(NotWritten::Changed)));
    assert_eq!(rig.text(), "direct-connections = on\n");
}

#[test]
fn a_copy_of_the_data_has_another_file() {
    let rig = Rig::answered();
    let copy = TestDir::new();
    let kept = rig.kept.clone().at(&copy.0, copy.0.join("settings.ini"));
    assert_eq!(kept.path(), copy.0.join("settings.ini"));
    // The settings stay, and no file is missed.
    let looked = kept.look(&HAS, || false);
    assert!(looked.standing.trouble.is_none());
    assert_eq!(looked.kept.book, rig.kept.book);
    // One that is there may be another computer's: it confirms, and answers
    // nothing.
    let text = "lan-discovery = default\ndirect-connections = default\n";
    let put = Rig { dir: copy, kept };
    put.put(text);
    let looked = put.kept.look(&HAS, || false);
    let book = &looked.kept.book;
    assert!(book.is_answered() && book.effective(LAN) == SettingLevel::On);
    assert_eq!(book.view(&HAS, "tower").setup.ask, [DIRECT]);
    let kept = put.kept.clone();
    // The first save writes all of them.
    let save = kept.save(kept.book.clone(), &HAS).unwrap();
    assert!(
        save.kept
            .file
            .text
            .unwrap()
            .contains("\nlan-discovery = default\n")
    );
}

#[test]
fn a_file_that_would_grow_too_large_is_refused() {
    let mut rig = Rig::answered();
    let text = rig.text();
    rig.put(&format!(
        "{text}#{}\n",
        "x".repeat(MAX_TEXT - text.len() - 2)
    ));
    assert!(rig.look().is_none());
    let mut book = rig.kept.book.clone();
    book.device_name = Some("desk".to_owned());
    let refused = rig.kept.save(book, &HAS).unwrap_err();
    assert_eq!(refused.code, ErrorCode::TooLarge);
}

fn edit(name: &str, before: &str, after: &str) -> (String, String, String) {
    (name.to_owned(), before.to_owned(), after.to_owned())
}

#[test]
fn an_edit_is_told_until_it_was_seen_or_changed_again() {
    let mut rig = Rig::answered();
    assert_eq!(rig.edits(), []);
    let good = rig.text();
    let off = good.replace("discovery = default", "discovery = off");
    rig.put(&format!("{off}device-name = desk\n"));
    let lan = edit("lan-discovery", "default", "off");
    let name = edit("device-name", "tower", "desk");
    assert_eq!(rig.edits(), [name.clone(), lan]);
    // Two edits are one change, and one that was taken back is none.
    let on = off.replace("discovery = off", "discovery = on");
    rig.put(&format!("{on}device-name = desk\n"));
    let lan = edit("lan-discovery", "default", "on");
    assert_eq!(rig.edits(), [name.clone(), lan]);
    rig.put(&format!("{good}device-name = desk\n"));
    assert_eq!(rig.edits(), std::slice::from_ref(&name));
    // It outlives the service, and a save of something else.
    assert!(rig.look().is_none());
    rig.save(json!({ "advanced": true }));
    assert_eq!(rig.edits(), [name]);
    // The person knows of a setting that they change themselves.
    rig.save(json!({ "device_name": "attic" }));
    assert_eq!(rig.edits(), []);
    rig.put(&off);
    assert_eq!(rig.edits().len(), 3);
    rig.kept.seen();
    assert_eq!(rig.edits(), []);
}

#[test]
fn before_the_setup_no_edit_is_told() {
    let mut rig = Rig::new();
    rig.put("lan-discovery = off\ndevice-name = desk\n");
    assert_eq!(rig.edits(), []);
    assert_eq!(rig.shown().device_name.value, "desk");
}

/// It is there to be confirmed, and confirms nothing.
#[test]
fn tm_25_what_the_file_says_of_an_unconfirmed_setting_is_only_shown() {
    let mut rig = Rig::new();
    let in_file = |settings: &Settings| -> Vec<_> {
        let all = settings.connectivity.iter();
        all.map(|setting| setting.in_file).collect()
    };
    rig.put("lan-discovery = on\n");
    let shown = rig.shown();
    let on = SettingState::At(SettingLevel::On);
    assert_eq!(in_file(&shown), [Some(on), None]);
    assert_eq!(rig.on(), (false, false));
    assert_eq!(shown.setup.ask, [LAN, DIRECT]);
    // A wrong file says nothing that could be confirmed.
    rig.put("lan-discovery = on\nbogus\n");
    assert_eq!(in_file(&rig.shown()), [None, None]);
    // Nor is there anything to confirm of a setting that is.
    let mut rig = Rig::answered();
    assert_eq!(in_file(&rig.shown()), [None, None]);
}

#[test]
fn a_problem_says_what_is_wrong_off_and_possible() {
    let mut rig = Rig::answered();
    let good = rig.text();
    let wrong = good.replace("discovery = default", "discovery = of");
    rig.put(&wrong);
    let file = rig.shown().file.unwrap();
    assert_eq!(file.path, rig.kept.path().display().to_string());
    assert!(!file.managed);
    let problem = file.problem.unwrap();
    let line = wrong.lines().position(|line| line.ends_with("= of"));
    assert_eq!(problem.line, line.map(|line| line as u64 + 1));
    assert_eq!(problem.text.as_deref(), Some("lan-discovery = of"));
    assert_eq!(problem.off, [LAN]);
    assert!(problem.message.starts_with("Line "), "{}", problem.message);
    assert!(problem.fix.contains("default"), "{}", problem.fix);
    assert_eq!(problem.put_back, Some(PutBack::LastGood));
    fs::remove_file(rig.kept.path()).unwrap();
    let problem = rig.shown().file.unwrap().problem.unwrap();
    assert_eq!((problem.line, problem.text), (None, None));
    assert_eq!(problem.put_back, Some(PutBack::LastGood));
    // What is no file at all is not the service's to move.
    fs::create_dir(rig.kept.path()).unwrap();
    let problem = rig.shown().file.unwrap().problem.unwrap();
    assert_eq!(problem.put_back, None);
}

/// What is wrong and what to do, in the answer that refuses a change too.
#[test]
fn every_trouble_has_its_own_words() {
    let rig = Rig::answered();
    let mistake = text::read(b"bogus", &HAS).unwrap_err().mistake;
    let unreadable = std::io::Error::other("bad disk");
    for (trouble, message, fix) in [
        (Trouble::Mistake(mistake), "Line 1", "name = value"),
        (Trouble::Gone, "gone", "Put the file back"),
        (Trouble::Shared, "synced folder", "unlink the folder"),
        (
            Trouble::Unusable(Unusable::NotAFile),
            "not a file",
            "Move away",
        ),
        (
            Trouble::Unusable(Unusable::TooLarge),
            "too large",
            "smaller",
        ),
        (
            Trouble::Unusable(Unusable::Exposed),
            "other users",
            "Keep other users out",
        ),
        (
            Trouble::Unusable(Unusable::NoDirectory("/open".into())),
            "/open",
            "Keep other users out",
        ),
        (
            Trouble::Unusable(Unusable::Io(unreadable)),
            "bad disk",
            "read the file",
        ),
        (Trouble::NotWritten, "cannot be written", "disk is not full"),
    ] {
        let refusal = rig.kept.refusal(&trouble);
        let problem = rig.kept.problem(&trouble, &Standing::default());
        assert!(problem.message.contains(message), "{}", problem.message);
        assert!(problem.fix.contains(fix), "{}", problem.fix);
        assert!(refusal.message.contains(message), "{}", refusal.message);
        assert!(refusal.fix.contains(fix), "{}", refusal.fix);
    }
}

/// A line that an earlier release passed over.
#[test]
fn what_no_level_is_called_is_not_offered() {
    let mut rig = Rig::answered();
    let text = rig.text();
    for (word, offered) in [("maybe", false), ("off", true)] {
        rig.put(&format!("{text}hole-punching = {word}\n"));
        assert!(rig.look().is_none());
        let looked = rig.kept.look(&MORE, || false);
        let shown = looked.kept.view(&looked.standing, &MORE, "tower");
        let punching = &shown.connectivity[2];
        assert_eq!(punching.state, SettingState::Unconfirmed);
        assert_eq!(punching.in_file.is_some(), offered, "{word}");
    }
}

#[test]
fn the_last_good_file_takes_a_wrong_ones_place() {
    let mut rig = Rig::answered();
    let good = rig.text();
    rig.put("lan-discovery = of\n");
    assert!(rig.look().is_some());
    assert_eq!(rig.on(), (false, false));
    rig.put_back(false);
    assert_eq!(rig.on(), (true, true));
    assert_eq!(
        (rig.text(), rig.aside()),
        (good, "lan-discovery = of\n".to_owned())
    );
    let kept = rig.kept.clone();
    assert!(rig.look().is_none());
    assert_eq!(rig.kept, kept);
    // One that is gone comes back too.
    fs::remove_file(rig.kept.path()).unwrap();
    assert!(rig.look().is_some());
    rig.put_back(false);
    assert!(rig.look().is_none());
}

#[test]
fn tm_25_defaults_take_a_wrong_files_place_and_answer_the_setup() {
    let mut rig = Rig::new();
    rig.put("lan-discovery = of\n");
    let problem = rig.shown().file.unwrap().problem.unwrap();
    assert_eq!(problem.put_back, Some(PutBack::Nothing));
    rig.put_back(true);
    assert!(rig.look().is_none());
    assert!(rig.kept.book.is_answered());
    assert_eq!(rig.on(), (true, true));
    assert!(rig.text().contains("\nlan-discovery = default\n"));
    assert_eq!(rig.aside(), "lan-discovery = of\n");
}

#[test]
fn the_defaults_take_what_they_change_off_the_list() {
    let mut rig = Rig::answered();
    let text = rig.text().replace("= default", "= off");
    rig.put(&format!("{text}device-name = den\n"));
    assert_eq!(rig.edits().len(), 2);
    rig.put("bogus\n");
    assert!(rig.look().is_some());
    rig.put_back(true);
    let names: Vec<_> = rig.edits().into_iter().map(|edit| edit.0).collect();
    assert_eq!(names, ["device-name"]);
}

#[test]
fn defaults_that_would_make_the_file_too_large_are_refused() {
    let mut rig = Rig::answered();
    let mut full = rig.text().replace("= default", "= off");
    full += "#";
    full += &"x".repeat(MAX_TEXT - full.len());
    rig.put(&full);
    assert!(rig.look().is_none());
    let refused = rig.kept.put_back(true, &HAS).unwrap_err();
    assert_eq!(refused.code, ErrorCode::TooLarge);
}

#[test]
fn tm_25_a_wrong_first_file_that_is_set_aside_answers_nothing() {
    let mut rig = Rig::new();
    rig.put("lan-discovery = of\n");
    assert!(rig.look().is_some());
    rig.put_back(false);
    assert!(!rig.kept.path().exists());
    assert_eq!(rig.aside(), "lan-discovery = of\n");
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, false));
    let view = rig.kept.book.view(&HAS, "tower");
    assert!(!view.setup.answered);
    assert_eq!(view.setup.ask, [LAN, DIRECT]);
}

/// Cut short after the file was moved, nothing is left to finish, so the next
/// save goes through.
#[test]
fn a_first_file_that_a_crash_left_aside_stops_no_save() {
    let mut rig = Rig::new();
    rig.put("lan-discovery = of\n");
    assert!(rig.look().is_some());
    rig.kept = rig.kept.put_back(false, &HAS).unwrap().kept;
    fs::remove_file(rig.kept.path()).unwrap();
    assert!(rig.look().is_none());
    rig.save(json!({ "advanced": true }));
    assert!(rig.look().is_none());
}

/// In a moved data directory a wrong file closes what was chosen; set aside,
/// it leaves that to the person.
#[test]
fn tm_25_what_a_wrong_file_closed_is_asked_about_once_it_is_set_aside() {
    let mut rig = Rig::answered();
    let moved = TestDir::new();
    let place = moved.0.join("settings.ini");
    rig.kept = rig.kept.clone().at(&moved.0, place);
    rig.dir = moved;
    rig.put("lan-discovery = of\ndirect-connections = on\n");
    assert!(rig.look().is_some());
    rig.put_back(false);
    assert!(rig.look().is_none());
    assert_eq!(rig.on(), (false, true));
    assert_eq!(rig.kept.book.view(&HAS, "tower").setup.ask, [LAN]);
}

/// The store has it first, then the wrong file goes, then the right one
/// comes.
#[test]
fn a_put_back_that_a_crash_cuts_short_loses_nothing() {
    for defaults in [false, true] {
        // Before the wrong file is moved: it is told of again.
        let mut rig = Rig::answered();
        rig.save(json!({ "connectivity": [{ "id": "direct-connections", "state": "off" }] }));
        let direct = defaults;
        rig.put("lan-discovery = of\n");
        assert!(rig.look().is_some());
        rig.kept = rig.kept.put_back(defaults, &HAS).unwrap().kept;
        let kept = rig.kept.clone();
        assert!(matches!(rig.look(), Some(Trouble::Mistake(_))));
        assert_eq!(rig.on(), (false, false));
        assert_eq!(rig.text(), "lan-discovery = of\n");
        rig.put_back(false);
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (true, direct));

        // Between the two: the next look writes the right one.
        rig.kept = kept;
        fs::remove_file(rig.kept.path()).unwrap();
        assert!(rig.look().is_none());
        assert_eq!(rig.on(), (true, direct));
        let text = rig.text();
        assert_eq!(text.contains("direct-connections = off"), !defaults);
        // After both: nothing is left to do.
        assert!(rig.look().is_none());
        assert_eq!(rig.text(), text);
    }
}

#[test]
fn a_name_that_is_the_computers_own_is_no_change() {
    let mut rig = Rig::answered();
    let text = rig.text();
    rig.put(&format!("{text}device-name = tower\n"));
    assert_eq!(rig.edits(), []);
}

/// A program keeps it, though it can not be read.
#[test]
fn a_link_to_nothing_is_managed() {
    let rig = Rig::answered();
    let path = rig.kept.path();
    fs::remove_file(path).unwrap();
    std::os::unix::fs::symlink(rig.dir.0.join("gone"), path).unwrap();
    let standing = rig.kept.look(&HAS, || false).standing;
    assert!(standing.trouble.is_some());
    assert!(standing.managed && !standing.replaceable);
}
