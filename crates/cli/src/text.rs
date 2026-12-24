// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How things are written for a person.

use std::time::Duration;

/// Text as it may reach a terminal (TM-20): without control characters, which
/// could move the cursor, change the title or hide what follows, line breaks
/// among them; and without the marks that reverse the order of the text around
/// them. Everything the command line prints goes through here, a line at a
/// time, whoever wrote it.
pub(crate) fn plain(text: &str) -> String {
    text.chars().filter(|c| !is_unsafe(*c)).collect()
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Line and paragraph separators, then the bidirectional marks,
            // embeddings, overrides and isolates.
            '\u{2028}' | '\u{2029}' | '\u{061C}' | '\u{200E}' | '\u{200F}'
                | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// JSON with the same characters as escapes, which mean the same to whoever
/// parses it and nothing to a terminal. In JSON they can only be inside a
/// string, but for the line breaks and tabs between its parts, which go.
pub(crate) fn plain_json(json: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if matches!(c, '\n' | '\r' | '\t') {
            continue;
        }
        if is_unsafe(c) {
            // Every one of them is in the first plane, so one escape does.
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// A size in bytes, as file managers write it.
pub(crate) fn size(bytes: u64) -> String {
    let mut whole = bytes;
    let mut tenths = 0;
    let mut unit = "bytes";
    for next in ["kB", "MB", "GB", "TB", "PB"] {
        if whole < 1000 {
            break;
        }
        tenths = whole % 1000 / 100;
        whole /= 1000;
        unit = next;
    }
    match (unit, tenths) {
        ("bytes", _) if whole == 1 => "1 byte".to_owned(),
        ("bytes", _) => format!("{whole} bytes"),
        _ => format!("{whole}.{tenths} {unit}"),
    }
}

/// A number with its word: "1 file", "3 files".
pub(crate) fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// How long ago `then` was; both in milliseconds since 1970.
pub(crate) fn ago(now: u64, then: u64) -> String {
    match Duration::from_millis(now.saturating_sub(then)).as_secs() {
        0..60 => "just now".to_owned(),
        s @ 60..3600 => count(s / 60, "minute ago", "minutes ago"),
        s @ 3600..86_400 => count(s / 3600, "hour ago", "hours ago"),
        s => count(s / 86_400, "day ago", "days ago"),
    }
}

/// How long until `then`.
pub(crate) fn until(now: u64, then: u64) -> String {
    match Duration::from_millis(then.saturating_sub(now)).as_secs() {
        0..60 => "in a moment".to_owned(),
        s @ 60..3600 => format!("in {}", count(s / 60, "minute", "minutes")),
        s => format!("in {}", count(s / 3600, "hour", "hours")),
    }
}

/// Rows in columns that line up, the first row being the heading. Each cell is
/// made plain first, so that nothing in one shifts the others.
pub(crate) fn table(rows: &[Vec<String>]) -> Vec<String> {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| plain(cell)).collect())
        .collect();
    let mut widths: Vec<usize> = Vec::new();
    for row in &rows {
        widths.resize(widths.len().max(row.len()), 0);
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (cell, width) in row.iter().zip(&widths) {
                line.push_str(cell);
                let gap = width.saturating_sub(cell.chars().count()) + 2;
                line.extend(std::iter::repeat_n(' ', gap));
            }
            line.trim_end().to_owned()
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn tm_20_control_characters_are_stripped() {
        assert_eq!(plain("a\u{1b}[31mred\u{7}\r\n\tb"), "a[31mredb");
        assert_eq!(plain("\u{9b}2J\u{7f}\u{85}x"), "2Jx");
        assert_eq!(
            plain("photo\u{202e}gpj.exe\u{2066}\u{2028}"),
            "photogpj.exe"
        );
        let family = "👨\u{200d}👩\u{200d}👧 Fotos né 写真";
        assert_eq!(plain(family), family);
    }

    #[test]
    fn tm_20_json_keeps_its_meaning_without_control_characters() {
        let name = "a\u{1b}\u{9b}\u{7f}\u{202e}\n\"b";
        let json = serde_json::to_string_pretty(&serde_json::json!({ "name": name })).unwrap();
        let shown = plain_json(&json);
        assert_eq!(plain(&shown), shown);
        let read: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(read, serde_json::json!({ "name": name }));
    }

    #[test]
    fn sizes_and_times_read_as_people_write_them() {
        let sizes = [0, 1, 999, 1000, 1_550_000, 2_000_000_000].map(size);
        assert_eq!(
            sizes,
            [
                "0 bytes",
                "1 byte",
                "999 bytes",
                "1.0 kB",
                "1.5 MB",
                "2.0 GB"
            ]
        );
        assert_eq!(size(u64::MAX), "18446.7 PB");
        let minute = 60_000;
        let past = [0, minute, 5 * minute, 60 * minute, 49 * 60 * minute].map(|t| ago(t, 0));
        assert_eq!(
            past,
            [
                "just now",
                "1 minute ago",
                "5 minutes ago",
                "1 hour ago",
                "2 days ago"
            ]
        );
        assert_eq!(ago(0, 5), "just now");
        let future = [0, 2 * minute, 60 * minute].map(|t| until(0, t));
        assert_eq!(future, ["in a moment", "in 2 minutes", "in 1 hour"]);
    }

    #[test]
    fn a_table_lines_up_whatever_a_name_holds() {
        let rows = [
            vec!["NAME".to_owned(), "STATE".to_owned()],
            vec!["Pho\u{1b}\ntos".to_owned(), "Up to date".to_owned()],
        ];
        assert_eq!(table(&rows), ["NAME    STATE", "Photos  Up to date"]);
    }
}
