// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web page's own files (`spec/local-api.md` §8): `/` and `/assets/`, the
//! same for everyone.

use bytes::Bytes;

const SCRIPT: &str = "text/javascript; charset=utf-8";

/// Where each file of the page is served, and its `Content-Type`.
const FILES: [(&str, &str); 6] = [
    ("/", "text/html; charset=utf-8"),
    ("/assets/start.js", SCRIPT),
    ("/assets/ui.js", SCRIPT),
    ("/assets/ui_bg.wasm", "application/wasm"),
    ("/assets/style.css", "text/css; charset=utf-8"),
    ("/assets/favicon.svg", "image/svg+xml"),
];

/// One file of the page.
#[derive(Clone, Debug)]
pub struct PageFile {
    /// Where it is served: `/`, or `/assets/` and one name.
    pub path: &'static str,
    /// Its `Content-Type`.
    pub content_type: &'static str,
    /// What is in it.
    pub body: Bytes,
    /// Whether `body` is packed with gzip, which the browser is told.
    pub is_gzip: bool,
}

/// The files of the page; none in a build without it.
#[derive(Clone, Debug, Default)]
pub struct Page(Vec<PageFile>);

impl Page {
    /// With these files.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn new(files: Vec<PageFile>) -> Self {
        Self(files)
    }

    /// The page that a program carries: `index.html`, and from `assets/`
    /// `start.js`, `ui.js`, `ui_bg.wasm`, `style.css` and `favicon.svg`, in
    /// this order, each packed with gzip.
    #[must_use]
    pub fn built_in(files: [&'static [u8]; 6]) -> Self {
        Self::of(files.map(Bytes::from_static), true)
    }

    /// The page that `ui/build.sh` built in `dir`.
    ///
    /// # Errors
    /// When a file cannot be read.
    #[cfg(feature = "stand-in")]
    pub fn read(dir: &std::path::Path) -> std::io::Result<Self> {
        let mut files = [const { Bytes::new() }; 6];
        for (file, (served, _)) in files.iter_mut().zip(FILES) {
            let name = match served {
                "/" => "index.html",
                other => other.trim_start_matches('/'),
            };
            let why = |e: std::io::Error| std::io::Error::new(e.kind(), format!("{name}: {e}"));
            *file = std::fs::read(dir.join(name)).map_err(why)?.into();
        }
        Ok(Self::of(files, false))
    }

    fn of(files: [Bytes; 6], is_gzip: bool) -> Self {
        let files = FILES.into_iter().zip(files);
        let files = files.map(|((path, content_type), body)| PageFile {
            path,
            content_type,
            body,
            is_gzip,
        });
        Self(files.collect())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    /// `local-api.md` §8's list, in its order, with the types a browser wants.
    #[test]
    fn tm_21_page_in_the_program_is_the_files_the_spec_lists() {
        let page = Page::built_in([b"html", b"start", b"ui", b"wasm", b"css", b"svg"]);
        let files = page.0.iter().map(|file| {
            assert!(file.is_gzip, "{}", file.path);
            (file.path, file.content_type, &file.body[..])
        });
        let script = "text/javascript; charset=utf-8";
        let want: [(_, _, &[u8]); 6] = [
            ("/", "text/html; charset=utf-8", b"html"),
            ("/assets/start.js", script, b"start"),
            ("/assets/ui.js", script, b"ui"),
            ("/assets/ui_bg.wasm", "application/wasm", b"wasm"),
            ("/assets/style.css", "text/css; charset=utf-8", b"css"),
            ("/assets/favicon.svg", "image/svg+xml", b"svg"),
        ];
        assert_eq!(files.collect::<Vec<_>>(), want);
        assert!(page.get("/index.html").is_none());
    }

    #[cfg(all(target_os = "linux", feature = "stand-in"))]
    #[test]
    fn a_built_page_is_read_from_its_directory() {
        let dir = crate::api::tests::TestDir::new();
        std::fs::create_dir(dir.0.join("assets")).unwrap();
        for (path, name) in FILES.map(|(path, _)| match path {
            "/" => (path, "index.html"),
            other => (path, &other[1..]),
        }) {
            let why = Page::read(&dir.0).unwrap_err().to_string();
            assert!(why.starts_with(&format!("{name}: ")), "{why}");
            std::fs::write(dir.0.join(name), path).unwrap();
        }
        let page = Page::read(&dir.0).unwrap();
        for (path, _) in FILES {
            let file = page.get(path).unwrap();
            assert_eq!(file.body, path.as_bytes());
            assert!(!file.is_gzip);
        }
    }
}
