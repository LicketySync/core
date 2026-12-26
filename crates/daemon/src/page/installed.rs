// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The page installed beside the program (`spec/local-api.md` §8): served only
//! when it is, byte for byte, the one this program was built with.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use licketysync_keys::labels::{HASH_PAGE, labelled_hash};
use rustix::fs::{Mode, OFlags};

use super::{Page, PageFile};

/// The directory beside the program that holds the page.
pub const PAGE_DIR: &str = "licketysync-page";

/// The digest of the page this program was built with, in lowercase hex; none
/// in a build without a page. `packaging/package.sh` sets it.
const DIGEST: Option<&str> = option_env!("LICKETYSYNC_PAGE_DIGEST");

const _: () = assert!(
    match DIGEST {
        Some(digest) => is_digest(digest),
        None => true,
    },
    "LICKETYSYNC_PAGE_DIGEST is not a digest: 64 lowercase hex digits"
);

#[cfg(feature = "stand-in")]
const _: () = assert!(
    DIGEST.is_none(),
    "a program with the page is one for people, so it has no stand-in"
);

/// One file of the page on the disk.
struct Source {
    /// Its name in the page's directory.
    name: &'static str,
    /// Where it is served.
    path: &'static str,
    content_type: &'static str,
    /// The most bytes it may have.
    limit: u64,
}

const fn source(
    name: &'static str,
    path: &'static str,
    content_type: &'static str,
    limit: u64,
) -> Source {
    Source {
        name,
        path,
        content_type,
        limit,
    }
}

const SCRIPT: &str = "text/javascript; charset=utf-8";
const MIB: u64 = 1 << 20;

/// Every file of the page, in the digest's order: what `ui/build.sh` builds.
const FILES: [Source; 6] = [
    source("index.html", "/", "text/html; charset=utf-8", MIB),
    source("assets/start.js", "/assets/start.js", SCRIPT, MIB),
    source("assets/ui.js", "/assets/ui.js", SCRIPT, MIB),
    source(
        "assets/ui_bg.wasm",
        "/assets/ui_bg.wasm",
        "application/wasm",
        16 * MIB,
    ),
    source(
        "assets/style.css",
        "/assets/style.css",
        "text/css; charset=utf-8",
        MIB,
    ),
    source(
        "assets/favicon.svg",
        "/assets/favicon.svg",
        "image/svg+xml",
        MIB,
    ),
];

/// Why the program has no page to show.
#[derive(Debug)]
pub enum NoPage {
    /// It was built without one.
    NotBuiltIn,
    /// The page's files cannot be read.
    Unreadable(io::Error),
    /// They are not the ones it was built with.
    Different,
}

impl fmt::Display for NoPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBuiltIn => f.write_str("This build of LicketySync has no web page."),
            Self::Unreadable(why) => write!(
                f,
                "LicketySync's web page cannot be read ({why}). Install LicketySync again."
            ),
            Self::Different => f.write_str(
                "LicketySync's web page is not the one made for this version. \
                 Install LicketySync again.",
            ),
        }
    }
}

impl std::error::Error for NoPage {}

impl Page {
    /// The page installed beside this program, read once, now.
    ///
    /// # Errors
    /// [`NoPage`]: there is none, or not the right one.
    pub fn installed() -> Result<Self, NoPage> {
        // Semgrep's community rule flags every current_exe(): whoever starts
        // a program can choose what it says. The digest decides what is
        // served, wherever the files are.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let program = std::env::current_exe().map_err(NoPage::Unreadable)?;
        beside(&program, DIGEST)
    }

    /// The page in `dir`, as it is.
    ///
    /// # Errors
    /// When a file is missing, too large or no regular file.
    #[cfg(feature = "stand-in")]
    pub fn read(dir: &Path) -> io::Result<Self> {
        read(dir)
    }
}

/// The digest of the page in `dir`, as `LICKETYSYNC_PAGE_DIGEST` takes it.
///
/// # Errors
/// When a file is missing, too large or no regular file.
pub fn digest_of(dir: &Path) -> io::Result<String> {
    Ok(digest(&read(dir)?))
}

/// The page beside `program`, if it has this digest.
fn beside(program: &Path, expected: Option<&str>) -> Result<Page, NoPage> {
    let expected = expected.ok_or(NoPage::NotBuiltIn)?;
    let page = read(&program.with_file_name(PAGE_DIR)).map_err(NoPage::Unreadable)?;
    // What was hashed is what is served: the files are not read again.
    if digest(&page) == expected {
        Ok(page)
    } else {
        Err(NoPage::Different)
    }
}

fn read(dir: &Path) -> io::Result<Page> {
    let file = |source: &Source| {
        let body = read_file(&dir.join(source.name), source.limit)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", source.name)))?;
        Ok(PageFile {
            path: source.path,
            content_type: source.content_type,
            body: body.into(),
        })
    };
    FILES
        .iter()
        .map(file)
        .collect::<io::Result<_>>()
        .map(Page::new)
}

/// A regular file's bytes, at most `limit` of them; a link is not one, and a
/// FIFO does not hold the service up.
pub(crate) fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(bytes)
}

/// `H(hash/page)` over `be64(length) || bytes` of each file's path and then of
/// what is in it, file by file (`keys.md` §10).
fn digest(page: &Page) -> String {
    let fields: Vec<&[u8]> = page
        .0
        .iter()
        .flat_map(|file| [file.path.as_bytes(), &file.body])
        .collect();
    let lengths: Vec<[u8; 8]> = fields
        .iter()
        .map(|field| u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes())
        .collect();
    let parts: Vec<&[u8]> = lengths
        .iter()
        .zip(&fields)
        .flat_map(|(length, field)| [length.as_slice(), field])
        .collect();
    crate::hex(&labelled_hash(HASH_PAGE, &parts))
}

/// Whether `text` is 64 lowercase hex digits.
const fn is_digest(text: &str) -> bool {
    let mut rest = text.as_bytes();
    if rest.len() != 64 {
        return false;
    }
    while let [first, others @ ..] = rest {
        if !matches!(first, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        rest = others;
    }
    true
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
