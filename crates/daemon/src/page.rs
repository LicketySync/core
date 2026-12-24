// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web page's own files (`spec/local-api.md` §3.2, item 4): `/` and
//! `/assets/`, the same for everyone.

use std::borrow::Cow;

/// One file of the page.
#[derive(Clone, Debug)]
pub struct PageFile {
    /// Where it is served: `/`, or `/assets/` and one name.
    pub path: Cow<'static, str>,
    /// Its `Content-Type`.
    pub content_type: &'static str,
    /// What is in it.
    pub body: Cow<'static, [u8]>,
}

/// The files of the page; none in a build without it.
#[derive(Clone, Debug, Default)]
pub struct Page(Vec<PageFile>);

impl Page {
    /// Takes the files; one anywhere else than [`PageFile::path`] allows is
    /// left out.
    #[must_use]
    pub fn new(mut files: Vec<PageFile>) -> Self {
        files.retain(|file| is_page_path(&file.path));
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

    /// The files of a built page in `dir`: `index.html`, and the rest beside
    /// it or in `assets/`. Read once, now.
    ///
    /// # Errors
    /// When a file cannot be read.
    #[cfg(feature = "stand-in")]
    pub fn read(dir: &std::path::Path) -> std::io::Result<Self> {
        let mut files = Vec::new();
        for place in [dir.to_path_buf(), dir.join("assets")] {
            if !place.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(place)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let Some(content_type) = content_type(&name) else {
                    continue;
                };
                files.push(PageFile {
                    path: if name == "index.html" {
                        Cow::Borrowed("/")
                    } else {
                        Cow::Owned(format!("/assets/{name}"))
                    },
                    content_type,
                    body: Cow::Owned(std::fs::read(entry.path())?),
                });
            }
        }
        Ok(Self::new(files))
    }
}

/// Whether the page may have a file at `path`.
fn is_page_path(path: &str) -> bool {
    path == "/"
        || path
            .strip_prefix("/assets/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

/// The type of a file the page may have, by its name's ending.
#[must_use]
pub fn content_type(name: &str) -> Option<&'static str> {
    Some(match name.rsplit_once('.')?.1 {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &'static str) -> PageFile {
        PageFile {
            path: Cow::Borrowed(path),
            content_type: "text/plain",
            body: Cow::Borrowed(b"x"),
        }
    }

    #[test]
    fn a_page_has_files_at_the_root_and_right_under_assets_alone() {
        let page = Page::new(
            [
                "/",
                "/assets/ui.js",
                "/assets/",
                "/assets/a/b",
                "/api/v1/x",
                "/x",
            ]
            .map(file)
            .to_vec(),
        );
        assert!(page.get("/").is_some() && page.get("/assets/ui.js").is_some());
        for path in ["/assets/", "/assets/a/b", "/api/v1/x", "/x"] {
            assert!(page.get(path).is_none(), "{path}");
        }
        assert!(!page.is_empty() && Page::default().is_empty());
    }

    #[test]
    fn a_page_file_has_the_type_its_name_says() {
        assert_eq!(content_type("ui_bg.wasm"), Some("application/wasm"));
        assert_eq!(content_type("notes.txt"), None);
        assert_eq!(content_type("js"), None);
    }
}
