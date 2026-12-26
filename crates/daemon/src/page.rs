// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web page's own files (`spec/local-api.md` §8): `/` and `/assets/`, the
//! same for everyone.

use bytes::Bytes;

#[cfg(unix)]
mod installed;
#[cfg(target_os = "linux")]
pub(crate) use installed::read_file;
#[cfg(unix)]
pub use installed::{NoPage, PAGE_DIR, digest_of};

/// One file of the page.
#[derive(Clone, Debug)]
pub struct PageFile {
    /// Where it is served: `/`, or `/assets/` and one name.
    pub path: &'static str,
    /// Its `Content-Type`.
    pub content_type: &'static str,
    /// What is in it.
    pub body: Bytes,
}

/// The files of the page; none in a build without it.
#[derive(Clone, Debug, Default)]
pub struct Page(Vec<PageFile>);

impl Page {
    /// With these files.
    #[must_use]
    pub fn new(files: Vec<PageFile>) -> Self {
        Self(files)
    }

    /// The file served at `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&PageFile> {
        self.0.iter().find(|file| file.path == path)
    }

    /// Whether there is no page.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
