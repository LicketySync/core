// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Numbers and times as people read them.

/// A size: "0 bytes", "12.4 MB". Thousands, as file managers and shops count.
#[must_use]
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if bytes < 1000 {
        return count(bytes, "byte", "bytes");
    }
    // In tenths, with integers, so that nothing is rounded up to 1000.0.
    let mut tenths = bytes / 100;
    let mut unit = 0;
    while tenths >= 10_000 && unit + 1 < UNITS.len() {
        tenths /= 1000;
        unit += 1;
    }
    let name = UNITS.get(unit).copied().unwrap_or_default();
    let (whole, tenth) = (tenths / 10, tenths % 10);
    if whole >= 100 || tenth == 0 {
        format!("{} {name}", number(whole))
    } else {
        format!("{whole}.{tenth} {name}")
    }
}

/// A number with its thousands apart: "12,345".
#[must_use]
pub fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// The number a person typed, with or without the separators [`number`]
/// writes; `None` for anything else or above `max`.
#[must_use]
pub fn read_number(text: &str, max: u32) -> Option<u32> {
    let text = text.trim();
    let mut groups = text.split(',');
    let first = groups.next()?;
    let mut rest = groups.peekable();
    // "1,5" and "0,005" are not whole numbers in half the world.
    if rest.peek().is_some()
        && (first.starts_with('0')
            || !(1..=3).contains(&first.len())
            || !rest.all(|group| group.len() == 3))
    {
        return None;
    }
    let digits = text.replace(',', "");
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| *n <= max)
}

/// "1 file", "12 files".
#[must_use]
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", number(n), if n == 1 { one } else { many })
}

/// A count in the menu, where there is room for two digits.
#[must_use]
pub fn badge(n: u64) -> String {
    if n > 99 {
        "99+".to_owned()
    } else {
        n.to_string()
    }
}

/// How much of `total` is here when `needed` is still to come, in percent:
/// 100 only when nothing is.
#[must_use]
pub fn percent(total: u64, needed: u64) -> u64 {
    if needed == 0 {
        return 100;
    }
    let here = u128::from(total.saturating_sub(needed));
    let share = here * 100 / u128::from(total.max(1));
    u64::try_from(share).unwrap_or(99).min(99)
}

/// How long ago `then` was, both in milliseconds since 1970.
#[must_use]
pub fn ago(now: u64, then: u64) -> String {
    let minutes = now.saturating_sub(then) / 60_000;
    let (n, one, many) = match minutes {
        0 => return "just now".to_owned(),
        1..60 => (minutes, "minute", "minutes"),
        60..1440 => (minutes / 60, "hour", "hours"),
        _ => (minutes / 1440, "day", "days"),
    };
    format!("{} ago", count(n, one, many))
}

/// How long until `then`.
#[must_use]
pub fn until(now: u64, then: u64) -> String {
    match then.saturating_sub(now).div_ceil(60_000) {
        0 => "now".to_owned(),
        1 => "within a minute".to_owned(),
        n if n < 60 => format!("in {}", count(n, "minute", "minutes")),
        n => format!("in {}", count(n / 60, "hour", "hours")),
    }
}

/// Seconds as a clock: "1:05".
#[must_use]
pub fn clock(seconds: u64) -> String {
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_badge_has_room_for_two_digits() {
        assert_eq!([badge(1), badge(99), badge(100)], ["1", "99", "99+"]);
    }

    #[test]
    fn sizes_keep_one_decimal_below_a_hundred() {
        for (bytes, text) in [
            (0, "0 bytes"),
            (1, "1 byte"),
            (999, "999 bytes"),
            (1000, "1 KB"),
            (1550, "1.5 KB"),
            (999_999, "999 KB"),
            (12_400_000, "12.4 MB"),
            (340_600_000_000, "340 GB"),
            (2_000_000_000_000_000_000, "2,000 PB"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }

    #[test]
    fn thousands_stand_apart() {
        for (n, text) in [
            (0, "0"),
            (999, "999"),
            (1000, "1,000"),
            (1_234_567, "1,234,567"),
        ] {
            assert_eq!(number(n), text);
        }
    }

    #[test]
    fn a_hundred_percent_means_nothing_is_missing() {
        assert_eq!(percent(0, 0), 100);
        assert_eq!(percent(100, 36), 64);
        assert_eq!(percent(1_000_000, 1), 99);
        assert_eq!(percent(10, 20), 0);
        assert_eq!(percent(0, 5), 0);
    }

    #[test]
    fn times_are_told_in_one_unit() {
        const MINUTE: u64 = 60_000;
        for (minutes, text) in [
            (0, "just now"),
            (1, "1 minute ago"),
            (59, "59 minutes ago"),
            (60, "1 hour ago"),
            (1440, "1 day ago"),
            (4500, "3 days ago"),
        ] {
            assert_eq!(ago(minutes * MINUTE, 0), text);
        }
        assert_eq!(ago(0, 5), "just now", "a clock that went back");
        for (ms, text) in [
            (0, "now"),
            (1, "within a minute"),
            (MINUTE + 1, "in 2 minutes"),
            (120 * MINUTE, "in 2 hours"),
        ] {
            assert_eq!(until(0, ms), text);
        }
        assert_eq!(clock(65), "1:05");
    }

    #[test]
    fn a_typed_number_reads_with_and_without_separators() {
        assert_eq!(read_number(" 1,000 ", 36_500), Some(1000));
        assert_eq!(read_number("1000", 36_500), Some(1000));
        assert_eq!(read_number("1,000,000", 1_000_000), Some(1_000_000));
        for wrong in [
            "", "-1", "+1", "1.5", "ten", "36,501", "1,5", "1,0", "1,", ",100", "1000,000",
            "10,00", "0,005", "1,00a",
        ] {
            assert_eq!(read_number(wrong, 36_500), None, "{wrong}");
        }
    }
}
