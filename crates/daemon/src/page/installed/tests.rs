// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::path::PathBuf;

use super::*;
use crate::api::tests::TestDir;

/// A program with a small page beside it, and the page's digest.
struct Installed {
    dir: TestDir,
    digest: String,
}

impl Installed {
    fn new() -> Self {
        let dir = TestDir::new();
        std::fs::create_dir_all(dir.0.join(PAGE_DIR).join("assets")).unwrap();
        for file in &FILES {
            std::fs::write(dir.0.join(PAGE_DIR).join(file.name), file.name).unwrap();
        }
        let digest = digest_of(&dir.0.join(PAGE_DIR)).unwrap();
        Self { dir, digest }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.0.join(PAGE_DIR).join(name)
    }

    fn page(&self) -> Result<Page, NoPage> {
        beside(&self.dir.0.join("licketysync"), Some(&self.digest))
    }

    fn is_different(&self) -> bool {
        matches!(self.page(), Err(NoPage::Different))
    }

    /// Why the page cannot be read.
    fn unreadable(&self) -> String {
        match self.page() {
            Err(NoPage::Unreadable(why)) => why.to_string(),
            other => format!("{other:?}"),
        }
    }
}

#[test]
fn tm_21_page_beside_the_program_is_served_whole() {
    let installed = Installed::new();
    let page = installed.page().unwrap();
    assert!(!page.is_empty());
    for file in &FILES {
        let served = page.get(file.path).unwrap();
        assert_eq!(served.body, file.name.as_bytes());
        assert_eq!(served.content_type, file.content_type);
    }
    assert!(page.get("/index.html").is_none());
    // Something else beside them changes nothing, and is not served.
    std::fs::write(installed.file("assets/more.js"), "x").unwrap();
    assert!(installed.page().unwrap().get("/assets/more.js").is_none());
}

#[test]
fn tm_21_page_with_a_changed_byte_is_refused() {
    for file in &FILES {
        let installed = Installed::new();
        let mut body = std::fs::read(installed.file(file.name)).unwrap();
        *body.last_mut().unwrap() ^= 1;
        std::fs::write(installed.file(file.name), body).unwrap();
        assert!(installed.is_different(), "{}", file.name);
    }
}

#[test]
fn tm_21_page_with_a_missing_file_is_refused() {
    for file in &FILES {
        let installed = Installed::new();
        std::fs::remove_file(installed.file(file.name)).unwrap();
        let why = installed.unreadable();
        assert!(why.starts_with(file.name), "{why}");
    }
}

#[test]
fn tm_21_page_with_two_files_swapped_is_refused() {
    let installed = Installed::new();
    let [one, two, spare] = ["assets/ui.js", "assets/start.js", "spare"].map(|n| installed.file(n));
    std::fs::rename(&one, &spare).unwrap();
    std::fs::rename(&two, &one).unwrap();
    std::fs::rename(&spare, &two).unwrap();
    assert!(installed.is_different());
}

#[test]
fn tm_21_page_with_a_link_a_fifo_a_directory_or_a_large_file_is_refused() {
    let name = "assets/style.css";
    let installed = Installed::new();
    let file = installed.file(name);

    let elsewhere = installed.dir.0.join("elsewhere");
    std::fs::rename(&file, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
    assert!(installed.unreadable().starts_with(name));

    std::fs::remove_file(&file).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&file).status();
    assert!(made.unwrap().success());
    assert!(installed.unreadable().ends_with("not a regular file"));

    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert!(installed.unreadable().ends_with("not a regular file"));

    std::fs::remove_dir(&file).unwrap();
    let large = File::create(&file).unwrap();
    large.set_len(MIB).unwrap();
    assert!(installed.is_different(), "as large as it may be");
    large.set_len(MIB + 1).unwrap();
    assert!(installed.unreadable().ends_with("too large"));
}

#[test]
fn tm_21_page_needs_a_digest_in_the_program() {
    let installed = Installed::new();
    let program = installed.dir.0.join("licketysync");
    assert!(matches!(beside(&program, None), Err(NoPage::NotBuiltIn)));
}

/// `local-api.md` §8's list, in its order, which the digest depends on, with
/// the types a browser wants.
#[test]
fn the_files_are_those_the_spec_lists() {
    let listed = FILES.map(|file| (file.name, file.content_type, file.limit));
    let script = "text/javascript; charset=utf-8";
    let mib = 1_048_576;
    assert_eq!(
        listed,
        [
            ("index.html", "text/html; charset=utf-8", mib),
            ("assets/start.js", script, mib),
            ("assets/ui.js", script, mib),
            ("assets/ui_bg.wasm", "application/wasm", 16 * mib),
            ("assets/style.css", "text/css; charset=utf-8", mib),
            ("assets/favicon.svg", "image/svg+xml", mib),
        ]
    );
}

/// The digest against one made apart from this code, over the layout
/// that `keys.md` §10 gives: a change of label or layout fails here.
#[test]
fn the_digest_is_the_one_the_spec_describes() {
    let file = |path, body: &'static str| PageFile {
        path,
        content_type: "",
        body: body.into(),
    };
    let page = Page::new(vec![file("/", "<p>"), file("/assets/ui.js", "js")]);
    assert_eq!(
        digest(&page),
        "99c1c47b26a276bb9139bcdffdb0406601f1daeed7ad3f88df7abf707e8ef468"
    );
    // Where one field ends and the next begins counts.
    let page = |a, b| digest(&Page::new(vec![file("/", a), file("/", b)]));
    assert_ne!(page("ab", "c"), page("a", "bc"));
}

#[test]
fn a_digest_is_64_lowercase_hex_digits() {
    let good = "0123456789abcdef".repeat(4);
    assert!(is_digest(&good));
    let long = format!("{good}0");
    let [upper, other] = ['A', 'g'].map(|c| good.replacen('a', &c.to_string(), 1));
    for bad in ["", &good[1..], &long, &upper, &other] {
        assert!(!is_digest(bad), "{bad}");
    }
}
