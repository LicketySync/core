// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a walk of a folder found, in pages ([`Action::List`], item 13 of the
//! contract). The one place where a disk cuts them. No I/O.
//!
//! [`Action::List`]: super::Action::List

use core::fmt;

use super::{FileId, Found};

/// The most paths one [`Page`] goes on by.
pub const MAX_LISTED: u32 = 1024;

/// The most [misfits](Page::misfits) told of one walk.
pub const MAX_MISFITS: usize = 65_536;

/// Whether `paths`, in ascending order, has `path`.
fn has(paths: &[String], path: &str) -> bool {
    paths.binary_search_by(|p| p.as_str().cmp(path)).is_ok()
}

/// A part of what a walk found: every path there is after the path asked for,
/// up to and with [`through`](Page::through).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Page {
    /// What is there, in ascending order of the paths' bytes. The mode is
    /// `None`: a walk does not tell it.
    pub found: Vec<(String, Found)>,
    /// The paths at and beneath which something may be there that the walk could
    /// not see, ascending; the empty one stands for the whole folder. Each is on
    /// every page that a path beneath it could be on. One can be in `found` too:
    /// a directory listed only in part.
    pub hidden: Vec<String>,
    /// On the last page: the files and directories met whose names kept them
    /// from being listed, which may be ones that left a path. What is in such a
    /// directory is not told of at all.
    pub misfits: Vec<FileId>,
    /// Not all of those are told: there were more than [`MAX_MISFITS`], or the
    /// system did not say which file one is.
    pub misfits_left_out: bool,
    /// Where the page ends; `None`: with the walk.
    pub through: Option<String>,
}

impl Page {
    /// Whether the walk could not tell if something is at `path`, a path that
    /// this page reaches: when nothing was [found](Page::found) there, only
    /// `false` says that nothing was there.
    #[must_use]
    pub fn hides(&self, path: &str) -> bool {
        let is_hidden = |at: &str| has(&self.hidden, at);
        let mut above = path.match_indices('/').filter_map(|(at, _)| path.get(..at));
        is_hidden("") || is_hidden(path) || above.any(is_hidden)
    }
}

/// Prints no path (TM-6).
impl fmt::Debug for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("found", &self.found.len())
            .field("hidden", &self.hidden.len())
            .field("misfits", &self.misfits.len())
            .field("misfits_left_out", &self.misfits_left_out)
            .field("last", &self.through.is_none())
            .finish()
    }
}

/// What a finished walk found, kept while its pages are asked for: of each path
/// what the disk keeps of it, a `T`.
#[derive(Clone)]
pub struct Walk<T> {
    found: Vec<(String, T)>,
    hidden: Vec<String>,
    misfits: Vec<FileId>,
    misfits_left_out: bool,
}

/// Prints no path (TM-6).
impl<T> fmt::Debug for Walk<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Walk")
            .field("found", &self.found.len())
            .field("hidden", &self.hidden.len())
            .finish_non_exhaustive()
    }
}

impl<T> Walk<T> {
    /// A walk that found `found`, could not see into `hidden`, and met
    /// `misfits` (see [`Page`]; `None`: one without an ID), each in any order.
    #[must_use]
    pub fn new(
        mut found: Vec<(String, T)>,
        mut hidden: Vec<String>,
        misfits: Vec<Option<FileId>>,
    ) -> Self {
        found.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        hidden.sort_unstable();
        hidden.dedup();
        let met = misfits.len();
        let misfits: Vec<FileId> = misfits.into_iter().flatten().take(MAX_MISFITS).collect();
        let misfits_left_out = misfits.len() < met;
        Self {
            found,
            hidden,
            misfits,
            misfits_left_out,
        }
    }

    /// The page of at most `max` paths, and at least one, after `after`
    /// (`None`: the first). `tell` hears of each path found on it, and says what
    /// the engine is told.
    pub fn page(
        &self,
        after: Option<&str>,
        max: u32,
        mut tell: impl FnMut(&str, &T) -> Found,
    ) -> Page {
        let max = max.clamp(1, MAX_LISTED);
        let passed = |path: &str| after.is_some_and(|after| path <= after);
        let mut found = self
            .found
            .get(self.found.partition_point(|(path, _)| passed(path))..)
            .unwrap_or_default()
            .iter()
            .peekable();
        let first = self.hidden.partition_point(|path| passed(path));
        let mut hidden = self
            .hidden
            .get(first..)
            .unwrap_or_default()
            .iter()
            .peekable();
        let mut page = Page {
            hidden: self.reaching(after),
            ..Page::default()
        };
        let mut last = after;
        for _ in 0..max {
            let next = match (found.peek(), hidden.peek()) {
                (Some((f, _)), Some(h)) => f.min(h),
                (Some((f, _)), None) => f,
                (None, Some(h)) => *h,
                (None, None) => break,
            };
            if let Some((path, kept)) = found.next_if(|(path, _)| path == next) {
                page.found.push((path.clone(), tell(path, kept)));
            }
            page.hidden.extend(hidden.next_if_eq(&next).cloned());
            last = Some(next);
        }
        if found.peek().is_some() || hidden.peek().is_some() {
            page.through = last.map(str::to_owned);
        } else {
            page.misfits.clone_from(&self.misfits);
            page.misfits_left_out = self.misfits_left_out;
        }
        page
    }

    /// Those of `hidden` up to `after` that hide a path past it, ascending: at
    /// most one for each byte of it, and the whole folder.
    fn reaching(&self, after: Option<&str>) -> Vec<String> {
        let Some(after) = after else {
            return Vec::new();
        };
        // What `a` hides, `a/c` say, sorts past all that goes on with a byte up
        // to `/`, beneath `a` or not: `a-b`.
        let ends = after.bytes().enumerate();
        let ends = ends.filter(|(at, next)| *at == 0 || *next <= b'/');
        let ends = ends.map(|(at, _)| at).chain([after.len()]);
        ends.filter_map(|end| after.get(..end))
            .filter(|start| has(&self.hidden, start))
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use crate::disk::{FILE_ID_LEN, STAMP_LEN, Stamp};
    use licketysync_protocol::record::Kind;

    fn found(size: u64) -> Found {
        Found {
            kind: Kind::File,
            size,
            mtime_ns: 0,
            mode: None,
            stamp: Stamp([0; STAMP_LEN]),
            id: None,
        }
    }

    fn walk(found: &[&str], hidden: &[&str]) -> Walk<u64> {
        let found = found.iter().zip(0..).map(|(p, n)| ((*p).to_owned(), n));
        let hidden = hidden.iter().map(|p| (*p).to_owned()).collect();
        Walk::new(
            found.collect(),
            hidden,
            vec![Some(FileId([7; FILE_ID_LEN]))],
        )
    }

    /// Every page of `walk`, each with where it began.
    fn pages(walk: &Walk<u64>, max: u32) -> Vec<(Option<String>, Page)> {
        let mut pages = Vec::new();
        let mut after = None;
        loop {
            let page = walk.page(after.as_deref(), max, |_, n| found(*n));
            let through = page.through.clone();
            pages.push((after, page));
            if through.is_none() {
                return pages;
            }
            after = through;
        }
    }

    /// The members of `all` whose bits are set in `bits`.
    fn chosen<'a>(all: &[&'a str], bits: u32) -> Vec<&'a str> {
        let each = all.iter().enumerate();
        each.filter(|(n, _)| bits & (1 << n) != 0)
            .map(|(_, p)| *p)
            .collect()
    }

    /// Names around `/` in the order of bytes: `-` and `.` come before it, `0`
    /// after.
    const PATHS: [&str; 8] = ["a", "a-b", "a-b/c", "a.b", "a/b", "a/b/c", "a0", "b"];

    /// What the engine rests on: a path that no page found and no page hides
    /// was not there. Each path is judged by the one page that reaches it.
    #[test]
    fn the_pages_say_of_each_path_what_the_walk_does() {
        for bits in 0..1 << (2 * PATHS.len()) {
            // The other order, so that nothing is sorted by chance.
            let mut there = chosen(&PATHS, bits & 0xff);
            there.reverse();
            let hidden = chosen(&PATHS, bits >> 8);
            let walk = walk(&there, &hidden);
            for max in [1, 2, 5] {
                let pages = pages(&walk, max);
                for path in PATHS {
                    let mut on = pages.iter().filter(|(after, page)| {
                        after.as_deref().is_none_or(|after| path > after)
                            && page.through.as_deref().is_none_or(|end| path <= end)
                    });
                    let (_, page) = on.next().unwrap();
                    assert!(on.next().is_none());
                    let is_found = page.found.iter().any(|(p, _)| p == path);
                    assert_eq!(is_found, there.contains(&path), "{path} of {there:?}");
                    let is_hidden = hidden.iter().any(|h| {
                        path.strip_prefix(h)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    });
                    let case = format!("{path}, {there:?}, {hidden:?}, {max}");
                    assert_eq!(page.hides(path), is_hidden, "{case}");
                }
                let told = pages.iter().flat_map(|(_, page)| &page.found);
                assert_eq!(told.count(), there.len());
                for (_, page) in &pages {
                    assert!(page.found.is_sorted_by(|a, b| a.0 < b.0));
                    assert!(page.hidden.is_sorted_by(|a, b| a < b));
                }
            }
        }
    }

    #[test]
    fn a_page_holds_as_many_paths_as_asked_for_and_never_none_or_all() {
        let names: Vec<String> = (0..3_000).map(|n| format!("{n:04}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        // Those that cannot be seen count as well.
        let (there, hidden) = names.split_at(1_500);
        let walk = walk(there, hidden);
        for (max, held) in [(0, 1), (1, 1), (7, 7), (1_024, 1_024), (u32::MAX, 1_024)] {
            for after in [None, Some("1400"), Some("1600")] {
                let page = walk.page(after, max, |_, n| found(*n));
                // One told again is not counted: `1600/a` is past `1600`.
                let new = |path: &&String| after.is_none_or(|after| path.as_str() > after);
                let hidden = page.hidden.iter().filter(new).count();
                assert_eq!(page.found.len() + hidden, held, "{max}");
            }
        }
    }

    /// The bug it guards against: `a` hides `a/c`, and a page that ends at
    /// `a-b` has passed `a` but not `a/c`.
    #[test]
    fn what_is_hidden_is_told_again_past_a_name_that_begins_alike() {
        let pages = pages(&walk(&["a-b", "a.b", "a0", "b"], &["a"]), 1);
        let hidden = pages.iter().map(|(_, page)| page.hidden.len());
        assert_eq!(hidden.collect::<Vec<_>>(), [1, 1, 1, 1, 0]);
        // The whole folder is hidden on every page.
        let pages = self::pages(&walk(&["a", "b"], &[""]), 1);
        assert!(pages.len() > 1);
        assert!(pages.iter().all(|(_, page)| page.hides("x/y")));
    }

    #[test]
    fn misfits_come_with_the_last_page_and_no_more_than_fit() {
        let all = pages(&walk(&["a", "b"], &[]), 1);
        let told: Vec<_> = all.iter().map(|(_, p)| p.misfits.len()).collect();
        assert_eq!(told, [0, 1]);
        for (met, left_out) in [(MAX_MISFITS, false), (MAX_MISFITS + 1, true)] {
            let misfits = vec![Some(FileId([0; FILE_ID_LEN])); met];
            let page =
                Walk::<u64>::new(Vec::new(), Vec::new(), misfits).page(None, 1, |_, n| found(*n));
            assert_eq!(page.misfits.len(), MAX_MISFITS);
            assert_eq!(page.misfits_left_out, left_out);
        }
        let walk = Walk::<u64>::new(Vec::new(), Vec::new(), vec![None]);
        let page = walk.page(None, 1, |_, n| found(*n));
        assert!(page.misfits.is_empty() && page.misfits_left_out);
    }

    #[test]
    fn tm_6_no_debug_output_prints_a_path() {
        let walk = walk(&["secret"], &["secret2"]);
        let page = walk.page(None, 1, |_, n| found(*n));
        let text = format!("{walk:?} {page:?}");
        assert_eq!(text.matches("found: 1").count(), 2, "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
