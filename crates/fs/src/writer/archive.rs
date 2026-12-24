// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The names of archived files: a file's own name with the time it was
//! archived, in UTC, before its extension: `report.txt` becomes
//! `report~20261224-153012.txt`, and a second one of that second
//! `report~20261224-153012-2.txt`. The time a name carries is what the
//! retention counts from. And the move of a held file there.

use licketysync_protocol::limits::MAX_NAME_BYTES;

use super::held::Held;
use super::{ARCHIVE, MAX_TRIES, WriteError, Writer, no_free_name, taken};
use crate::name::{Name, NameError, NamePolicy};
use crate::resolver::{Create, Dir, Onto, ResolveError};

const DAY: i64 = 86_400;

/// 9999-12-31 23:59:59 UTC, the last second four digits of a year can name.
const LAST: i64 = 253_402_300_799;

/// The stem of a name whose own cannot be used.
pub(super) const PLAIN: &str = "file";

/// The archived name of `original` at `secs` seconds since 1970, the `nth`
/// of that name and second (from 1), as `policy` admits it. A stem too long
/// to leave room for the time is cut.
///
/// # Errors
/// The policy's refusal of a name of plain letters, which no policy makes.
pub(super) fn archived_name(
    original: &str,
    secs: i64,
    nth: u32,
    policy: NamePolicy,
) -> Result<Name, NameError> {
    let mut mark = format!("~{}", stamp(secs));
    if nth > 1 {
        mark = format!("{mark}-{nth}");
    }
    let (stem, extension) = split(original);
    let room = MAX_NAME_BYTES.saturating_sub(mark.len());
    // Cut rather than dropped: the time then always ends the stem, where
    // archived_at looks, whatever dots and times the name itself holds.
    let extension = prefix(extension, room / 2);
    let stem = prefix(stem, room.saturating_sub(extension.len()));
    policy
        .name(&format!("{stem}{mark}{extension}"))
        .or_else(|_| policy.name(&format!("{PLAIN}{mark}")))
}

/// When the file archived under `name` was archived, in seconds since 1970:
/// the time the archive put in it, `None` where there is none.
#[must_use]
pub fn archived_at(name: &str) -> Option<i64> {
    let (_, tail) = split(name).0.rsplit_once('~')?;
    let mut parts = tail.split('-');
    let (date, time, nth) = (parts.next()?, parts.next()?, parts.next());
    if parts.next().is_some() || nth.is_some_and(|n| digits(n, n.len().max(1)).is_none()) {
        return None;
    }
    let (date, time) = (digits(date, 8)?, digits(time, 6)?);
    let (year, month, day) = (date / 10_000, date / 100 % 100, date % 100);
    let (hour, minute, second) = (time / 10_000, time / 100 % 100, time % 100);
    let secs = days_from_civil(year, month, day) * DAY + hour * 3_600 + minute * 60 + second;
    // Only a time that reads back the same is one: not 31 February.
    (stamp(secs) == tail.get(..15)?).then_some(secs)
}

/// A name's stem and its extension, the last `.` with it; a name that only
/// starts with a `.` has no extension.
fn split(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    }
}

/// The longest prefix of `s` of at most `bytes` bytes, whole characters.
fn prefix(s: &str, bytes: usize) -> &str {
    let ends = s.char_indices().map(|(at, c)| at + c.len_utf8());
    let end = ends.take_while(|end| *end <= bytes).last();
    s.get(..end.unwrap_or(0)).unwrap_or_default()
}

/// `s` as a number, if it is `count` ASCII digits.
fn digits(s: &str, count: usize) -> Option<i64> {
    let all = s.len() == count && s.bytes().all(|b| b.is_ascii_digit());
    all.then(|| s.parse().ok()).flatten()
}

/// `YYYYMMDD-HHMMSS` in UTC; a time outside 1970 to 9999 as the nearer end.
fn stamp(secs: i64) -> String {
    let secs = secs.clamp(0, LAST);
    let (year, month, day) = civil_from_days(secs / DAY);
    let rest = secs % DAY;
    let (hour, minute, second) = (rest / 3_600, rest / 60 % 60, rest % 60);
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// The Gregorian date `days` days after 1970-01-01, not before it. Years
/// start on 1 March, so that a leap day is a year's last.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, doy - (153 * mp + 2) / 5 + 1)
}

/// The inverse of [`civil_from_days`], for years 0 to 9999.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// A directory of the archive, and its path there with a `/` at its end (the
/// top's is empty).
pub(super) type ArchiveDir = (Dir, String);

/// Where a file is in the archive, and whether that is on the disk.
pub(super) type Filed = (String, Result<(), ResolveError>);

impl Writer {
    /// The archive's directory for the file that was at `origin`, made when
    /// missing, and its path beneath the archive, with a `/` at its end. The
    /// archive's top where a file, or another user's directory, has the name
    /// of a directory on the way, or the file system does not take that name
    /// for one of its own, as Windows' short names.
    pub(super) fn archive_dir(&mut self, origin: &str) -> Result<ArchiveDir, WriteError> {
        let mut dir = self.own(ARCHIVE)?;
        let Some((on_the_way, _)) = origin.rsplit_once('/') else {
            return Ok((dir, String::new()));
        };
        for component in on_the_way.split('/') {
            let name = self.name(component)?;
            let found = match dir.child(&name, Create::No) {
                Err(ResolveError::NotFound) => {
                    let made = dir.child(&name, Create::Directories);
                    made.map(|there| (there, true))
                }
                found => found.map(|there| (there, false)),
            };
            dir = match found {
                Ok((there, made)) => {
                    self.flushed.first_use(&dir, component, &there, made)?;
                    there
                }
                Err(
                    ResolveError::NotADirectory
                    | ResolveError::Symlink
                    | ResolveError::Special
                    | ResolveError::Unstorable(_)
                    | ResolveError::HiddenNotPrivate,
                ) => return Ok((self.own(ARCHIVE)?, String::new())),
                Err(e) => return Err(e.into()),
            };
        }
        Ok((dir, format!("{on_the_way}/")))
    }

    /// Moves a held file to the archive, and returns its path there and
    /// whether that is on the disk.
    pub(super) fn archive(&mut self, held: &Held) -> Result<Filed, WriteError> {
        let made;
        let (dir, beneath) = if let Some(to) = &held.to {
            to
        } else {
            made = self.archive_dir(&held.origin)?;
            &made
        };
        held.flush()?;
        if self.numbered_at != held.at {
            self.numbered.clear();
            self.numbered_at = held.at;
        }
        let original = held.origin.rsplit('/').next().unwrap_or_default();
        let policy = self.root.policy();
        let mut refusal = no_free_name();
        // The plain name for one that the time makes too long for the file
        // system, whose limit may be lower than the policy's.
        for original in [original, PLAIN] {
            let first = archived_name(original, held.at, 1, policy)?;
            let first = format!("{beneath}{}", first.as_str());
            let last = self.numbered.get(&first).copied().unwrap_or(0);
            for nth in (last + 1)..=last.saturating_add(MAX_TRIES) {
                let name = archived_name(original, held.at, nth, policy)?;
                match held.dir.move_new(&held.file, dir, &name, Onto::Hidden) {
                    Ok(()) => {
                        // Without the flush a crash may leave it held: its
                        // note stays for that.
                        // Closed to others only here: a file that could not
                        // be moved may go back to its path as it was.
                        let flushed = dir.close(&name).and_then(|()| dir.sync());
                        if flushed.is_ok() {
                            held.forget();
                        }
                        if nth > 1 {
                            self.numbered.insert(first, nth);
                        }
                        return Ok((format!("{beneath}{}", name.as_str()), flushed));
                    }
                    Err(e) if taken(&e) => {}
                    Err(e @ ResolveError::Unstorable(_)) => {
                        refusal = e.into();
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Err(refusal)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    /// 2026-12-24 15:30:12 UTC.
    const AT: i64 = 1_798_126_212;

    fn named(original: &str, nth: u32) -> String {
        let name = archived_name(original, AT, nth, NamePolicy::Linux).unwrap();
        name.as_str().to_owned()
    }

    #[test]
    fn the_time_goes_before_the_extension() {
        assert_eq!(named("report.txt", 1), "report~20261224-153012.txt");
        assert_eq!(named("report.txt", 2), "report~20261224-153012-2.txt");
        assert_eq!(named("a.tar.gz", 1), "a.tar~20261224-153012.gz");
        assert_eq!(named("Makefile", 1), "Makefile~20261224-153012");
        assert_eq!(named(".profile", 1), ".profile~20261224-153012");
    }

    #[test]
    fn a_long_name_is_cut_on_a_character_and_keeps_its_time() {
        for original in [
            "a".repeat(255),
            format!("{}.txt", "é".repeat(125)),
            format!("x.{}", "é".repeat(126)),
            format!("{}.{}", "a".repeat(10), "b".repeat(240)),
        ] {
            for nth in [1, 2, 10_000] {
                let name = named(&original, nth);
                assert!(name.len() <= MAX_NAME_BYTES, "{name}");
                assert_eq!(archived_at(&name), Some(AT), "{name}");
            }
        }
        let cut = named(&format!("{}.txt", "é".repeat(125)), 1);
        assert_eq!((cut.len(), split(&cut).1), (254, ".txt"));
    }

    /// A person's own names can look like archived ones; the time read back,
    /// which the retention counts from, is never theirs.
    #[test]
    fn a_name_that_holds_a_time_gives_back_the_archives() {
        for original in [
            "b~20200101-000000".to_owned(),
            "b.x~20200101-000000".to_owned(),
            "b~20200101-000000.x".to_owned(),
            format!("~19700101-000000.{}", "x".repeat(238)),
            format!("a.b~19700101-000000.{}", "x".repeat(200)),
        ] {
            assert_eq!(archived_at(&named(&original, 1)), Some(AT), "{original}");
        }
    }

    proptest::proptest! {
        #[test]
        fn every_archived_name_gives_its_time_back(
            original in "([a-c.~ é-]|~19700101-000000|x{60}){1,8}",
            secs in 0..=LAST,
            nth in 1..=10_000_u32,
        ) {
            for policy in [NamePolicy::Linux, NamePolicy::Macos, NamePolicy::Windows] {
                let name = archived_name(&original, secs, nth, policy).unwrap();
                proptest::prop_assert!(name.as_str().len() <= MAX_NAME_BYTES);
                proptest::prop_assert_eq!(archived_at(name.as_str()), Some(secs));
            }
        }
    }

    #[test]
    fn a_name_the_policy_refuses_gets_a_plain_one() {
        // A device name, whatever follows its first dot.
        let name = archived_name("aux.x.txt", AT, 1, NamePolicy::Windows).unwrap();
        assert_eq!(name.as_str(), "file~20261224-153012");
    }

    #[test]
    fn a_name_gives_its_time_back() {
        for secs in [0, 951_782_400, 951_868_799, 1_709_164_800, AT, LAST] {
            let name = archived_name("a.b", secs, 1, NamePolicy::Linux).unwrap();
            assert_eq!(archived_at(name.as_str()), Some(secs), "{name:?}");
        }
        let dated = |secs| stamp(secs);
        assert_eq!(dated(951_782_400), "20000229-000000");
        assert_eq!(dated(-1), "19700101-000000");
        assert_eq!(dated(i64::MAX), "99991231-235959");
    }

    #[test]
    fn every_day_to_9999_converts_both_ways() {
        let mut last = (1969, 12, 31);
        for days in 0..=LAST / DAY {
            let date = civil_from_days(days);
            assert!(date > last, "{date:?} after {last:?}");
            assert_eq!(days_from_civil(date.0, date.1, date.2), days);
            last = date;
        }
        assert_eq!(last, (9999, 12, 31));
    }

    #[test]
    fn a_name_without_an_archive_time_has_none() {
        for name in [
            "report.txt",
            "report~.txt",
            "report~20261224.txt",
            "report~20261224-1530.txt",
            "report~20261224-153012-.txt",
            "report~20261224-153012-x.txt",
            "report~20261224-153012-2-3.txt",
            "report~20260231-000000.txt",
            "report~20261224-253012.txt",
            "report~+0261224-153012.txt",
            "~",
            "",
        ] {
            assert_eq!(archived_at(name), None, "{name}");
        }
    }
}
