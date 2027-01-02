// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The text alone: which files are right, and that a change touches nothing
//! else.

#![allow(clippy::unwrap_used, reason = "test code")]

use proptest::prelude::*;

use super::*;

const ALL: Has = Has {
    connectivity: SettingId::ALL,
    archive: true,
    large_changes: true,
};
const LAN: Has = Has {
    connectivity: &[SettingId::LanDiscovery, SettingId::DirectConnections],
    archive: false,
    large_changes: false,
};
const OFF: SettingState = SettingState::At(SettingLevel::Off);
const ON: SettingState = SettingState::At(SettingLevel::On);

fn entry(name: Which, value: &str) -> Entry {
    Entry {
        name,
        value: value.to_owned(),
        default: false,
    }
}

#[test]
fn a_right_file_is_read_whole() {
    let text = "\u{feff}# a comment = here\r\n\r\n  ; another\r\n lan-discovery=on\r\n\
        hole-punching = off\r\ndirect-connections\t=\tdefault  \r\n\
        device-name =  Tom's = desk \r\narchive-days = 7\nadvanced = on";
    let values = read(text.as_bytes(), &ALL).unwrap();
    let connectivity = BTreeMap::from([
        (SettingId::LanDiscovery, ON),
        (SettingId::HolePunching, OFF),
        (SettingId::DirectConnections, SettingState::Default),
    ]);
    let expected = Values {
        connectivity,
        device_name: Some("Tom's = desk".to_owned()),
        archive_days: Some(7),
        advanced: Some(true),
    };
    assert_eq!(values, expected);
    assert_eq!(read(b"", &ALL).unwrap(), Values::default());
}

#[test]
fn any_mistake_makes_the_file_wrong_and_names_the_first_line() {
    for bad in [
        "lan-discovery",
        "[section]",
        "= on",
        "lan-discvery = on",
        "LAN-discovery = on",
        "other = on",
        "data-directory = ./data",
        "lan-discovery = yes",
        "lan-discovery = ",
        "lan-discovery = On",
        "lan-discovery = \"on\"",
        "lan-discovery = on # why",
        "lan-discovery = unconfirmed",
        "lan-discovery = other",
        "device-name = ",
        "device-name = a\u{7}b",
        "archive-days = 3651",
        "archive-days = -1",
        "archive-days = default",
        "advanced = true",
        "\u{feff}lan-discovery = on",
    ] {
        let text = format!("# first\n{bad}\nworse\n");
        assert_eq!(
            read(text.as_bytes(), &ALL).unwrap_err().mistake.line,
            2,
            "{bad}"
        );
    }
    let twice = "advanced = on\nport-mapping = off\nadvanced = on\n";
    assert_eq!(read(twice.as_bytes(), &ALL).unwrap_err().mistake.line, 3);
    let not_text = b"advanced = on\n# \xff\n";
    assert_eq!(read(not_text, &ALL).unwrap_err().mistake.line, 2);
}

#[test]
fn a_mistake_says_how_to_mend_it() {
    let why = |line: &str| read(line.as_bytes(), &ALL).unwrap_err().mistake.why;
    let lan = Which::Connectivity(SettingId::LanDiscovery);
    for (line, expected, fix) in [
        ("lan-discovery", Why::NoSetting, "name = value"),
        ("lan = on", Why::UnknownName, "no setting of that name"),
        (
            "port-mapping = on\nport-mapping = on",
            Why::Twice,
            "Remove one",
        ),
        ("lan-discovery = of", Why::Value(lan), "off, on or default."),
        ("device-name = ", Why::Value(Which::DeviceName), "1 to 64"),
        (
            "archive-days = x",
            Why::Value(Which::ArchiveDays),
            "0 to 3650",
        ),
        ("advanced = x", Why::Value(Which::Advanced), "on or off."),
    ] {
        assert_eq!(why(line), expected, "{line}");
        assert!(expected.fix().contains(fix), "{}", expected.fix());
    }
    let wrong = read(b"\xff = on", &ALL).unwrap_err();
    assert_eq!(wrong.mistake.why, Why::NotText);
}

#[test]
fn a_wrong_line_is_shown_cut_and_without_control_characters() {
    let shown = |line: &str| read(line.as_bytes(), &ALL).unwrap_err().mistake.text;
    assert_eq!(
        shown("  port-mapping = maybe\t\r").as_deref(),
        Some("port-mapping = maybe")
    );
    assert_eq!(
        shown("a\u{1b}[2Jb\u{85}c").as_deref(),
        Some("a\u{fffd}[2Jb\u{fffd}c")
    );
    let long = "é".repeat(100);
    assert_eq!(shown(&long), Some(long.clone()));
    assert_eq!(shown(&format!("{long}é")), Some(format!("{long}…")));
}

/// The one thing in the file that would be a secret.
#[test]
fn a_key_pasted_into_the_file_is_not_shown() {
    for line in [
        "lsw1qqqq",
        "key = LSR1QQQQ",
        "x lss1abc",
        "https://licketysync.app/join#k=abc",
        &format!("{} lsw1qqqq", "a".repeat(200)),
        "l\u{1}s\u{2}w 1qqqq",
        "abandon ability able about",
        "Zebra, zero, zone",
        "key = 22. zebra 23. zero 24. zone",
        "x\u{1}zebra\u{1}zero\u{1}zone",
        "zebra,zero,zoo",
        "absolute absolute zoo",
    ] {
        let mistake = read(line.as_bytes(), &ALL).unwrap_err().mistake;
        assert_eq!(mistake.text, None, "{line:?}");
        assert!(mistake.fix().contains("may hold a folder's key"));
    }
    for key in [
        "\u{feff}lsw1qpzry9x8gf2t",
        "lsw1qpzry9x8gf2t",
        "zebra zero zone",
        "lan-discovery = on",
    ] {
        let key: Vec<u8> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mistake = read(&key, &ALL).unwrap_err().mistake;
        assert_eq!((mistake.text, mistake.why), (None, Why::NotText));
    }
}

/// Or nobody would see what to correct.
#[test]
fn a_line_with_few_words_in_a_row_is_shown() {
    for line in [
        "lan discovery = on",
        "turn lan-discovery on now",
        "zoo zoo is zoo zoo",
        "zoo zoo absolutely zoo zoo",
        "device-name: my old = pc",
    ] {
        let mistake = read(line.as_bytes(), &ALL).unwrap_err().mistake;
        assert_eq!(mistake.text.as_deref(), Some(line));
        assert!(!mistake.fix().contains("key"));
    }
}

/// A misspelled `off` can never stand for on.
#[test]
fn tm_25_a_wrong_file_closes_what_it_does_not_clearly_leave_open() {
    let closed = |line: &str| {
        let text = format!("{line}\ndirect-connections = default\nmistake\n");
        let closed = read(text.as_bytes(), &LAN).unwrap_err().closed;
        assert!(!closed.contains(&SettingId::DirectConnections), "{line}");
        closed.contains(&SettingId::LanDiscovery)
    };
    assert!(!closed("lan-discovery = on"));
    assert!(!closed("lan-discovery = default"));
    for line in [
        "",
        "# lan-discovery = on",
        "lan-discovery = off",
        "lan-discovery = of",
        "lan-discvery = on",
        "lan-discovery on",
        "lan-discovery = on\nlan-discovery = off",
        "lan-discovery = off\nlan-discovery = on",
        "lan-discovery = on\nlan-discovery = on",
    ] {
        assert!(closed(line), "{line}");
    }
    let not_text = b"lan-discovery = on\xff\ndirect-connections = on\n";
    let wrong = read(not_text, &LAN).unwrap_err();
    assert_eq!(wrong.closed, BTreeSet::from([SettingId::LanDiscovery]));
}

/// A file from a later release, or an earlier one.
#[test]
fn a_setting_this_release_does_not_have_does_nothing() {
    let text = "port-mapping = whatever\narchive-days = many\nlan-discovery = off\n";
    let values = read(text.as_bytes(), &LAN).unwrap();
    let connectivity = BTreeMap::from([(SettingId::LanDiscovery, OFF)]);
    let expected = Values {
        connectivity,
        ..Values::default()
    };
    assert_eq!(values, expected);
    // Not even that may be there twice.
    assert_eq!(
        read(b"port-mapping = on\nport-mapping = on", &LAN)
            .unwrap_err()
            .mistake
            .line,
        2
    );
}

/// A line for a relay or for Tor that was taken and did nothing would look like
/// a choice that counts.
#[test]
fn a_way_to_connect_that_no_release_has_is_a_mistake() {
    for name in ["tor", "public-relays", "relaying", "coordinating"] {
        let wrong = read(format!("{name} = on").as_bytes(), &LAN).unwrap_err();
        assert_eq!(wrong.mistake.why, Why::UnknownName, "{name}");
    }
    for level in ["folder-peers", "connected-devices", "known-devices"] {
        let wrong = read(format!("hole-punching = {level}").as_bytes(), &ALL).unwrap_err();
        let punching = Which::Connectivity(SettingId::HolePunching);
        assert_eq!(wrong.mistake.why, Why::Value(punching), "{level}");
    }
}

#[test]
fn a_change_keeps_every_other_byte() {
    let text = "\u{feff} lan-discovery = on\r\n; mine\r\n\r\nadvanced=off \r\nport-mapping = x";
    let entries = [
        entry(Which::Connectivity(SettingId::LanDiscovery), "off"),
        entry(Which::DeviceName, "desk"),
        entry(Which::Advanced, "off"),
        Entry {
            default: true,
            ..entry(Which::ArchiveDays, "30")
        },
    ];
    let new = edited(Some(text), &entries);
    let expected = "\u{feff}lan-discovery = off\r\n; mine\r\n\r\nadvanced=off \r\nport-mapping = x\r\n\
        \r\n# This device's name\r\ndevice-name = desk\r\n";
    assert_eq!(new, expected);
    assert_eq!(edited(Some(&new), &entries), new);
}

#[test]
fn a_new_file_says_what_each_setting_is() {
    let entries = [
        entry(Which::Connectivity(SettingId::LanDiscovery), "default"),
        entry(Which::Connectivity(SettingId::HolePunching), "off"),
    ];
    let expected = format!(
        "{TOP}\n# Find devices on my network: off, on or default\nlan-discovery = default\n\n\
         # Connect through home routers: off, on or default\nhole-punching = off\n"
    );
    assert_eq!(edited(None, &entries), expected);
    // A line at its default is changed where it is there.
    let off = Entry {
        default: true,
        ..entry(Which::Advanced, "off")
    };
    assert_eq!(edited(Some("advanced = on"), &[off]), "advanced = off");
}

#[test]
fn what_lines_said_is_known_also_where_it_was_wrong() {
    let said = said("\u{feff}port-mapping = x\nnonsense\nadvanced = on\nlan-discovery = on\n");
    let expected = [
        (SettingId::LanDiscovery, "on"),
        (SettingId::PortMapping, "x"),
    ];
    assert_eq!(said, BTreeMap::from(expected));
}

fn state() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["on", "off", "default"])
}

fn some_line() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "[#;][ -~]{0,12}".prop_map(|text| text),
        "[ \t]{0,2}".prop_map(|text| text),
        Just("port-mapping = later".to_owned()),
    ]
}

proptest! {
    #[test]
    fn no_bytes_break_the_reader(text in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = read(&text, &ALL);
    }

    /// Whatever was in a right file, it says after a change what was asked.
    #[test]
    fn a_changed_file_reads_as_what_was_saved(
        before in prop::option::of((state(), some_line(), some_line(), any::<bool>())),
        lan in state(),
        name in "[^\\p{Cc}]{1,64}",
        advanced: bool,
    ) {
        let text = before.map(|(lan, first, last, crlf)| {
            let text = format!("{first}\nlan-discovery = {lan}\n{last}");
            if crlf { text.replace('\n', "\r\n") } else { text }
        });
        // The middle one could have been a second line for the port.
        prop_assume!(text.as_deref().is_none_or(|text| read(text.as_bytes(), &LAN).is_ok()));
        let Ok(name) = checked_name(&name) else { return Ok(()) };
        let on = if advanced { "on" } else { "off" };
        let new = edited(text.as_deref(), &[
            entry(Which::Connectivity(SettingId::LanDiscovery), lan),
            entry(Which::DeviceName, &name),
            Entry { default: !advanced, ..entry(Which::Advanced, on) },
        ]);
        let values = read(new.as_bytes(), &LAN).unwrap();
        prop_assert_eq!(
            values.connectivity.get(&SettingId::LanDiscovery).map(|state| state.as_str()),
            Some(lan)
        );
        prop_assert_eq!(values.device_name, Some(name));
        prop_assert_eq!(values.advanced.unwrap_or_default(), advanced);
    }
}
