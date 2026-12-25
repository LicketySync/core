// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the page's files must keep to: colours that can be read, and the
//! service's policy (`local-api.md` 3.3).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test code"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static STYLE: LazyLock<String> = LazyLock::new(|| read("static/style.css"));
static PAGE: LazyLock<String> = LazyLock::new(|| read("static/index.html"));

/// A file, from the directory of this crate.
fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

type Colours = BTreeMap<String, String>;

/// The `--name: #RRGGBB;` lines between `from` and the first closing brace
/// at `indent`.
fn colours(from: &str, indent: &str) -> Colours {
    let start = STYLE.find(from).unwrap();
    let block = &STYLE[start..];
    let end = block.find(&format!("\n{indent}}}")).unwrap();
    let pairs = block[..end].lines().filter_map(|line| {
        let (name, value) = line.trim().strip_prefix("--")?.split_once(": ")?;
        let value = value.strip_suffix(';')?;
        value
            .starts_with('#')
            .then(|| (name.to_owned(), value.to_owned()))
    });
    pairs.collect()
}

fn light() -> Colours {
    colours(":root {", "")
}

fn dark() -> Colours {
    let mut all = light();
    all.extend(colours("@media (prefers-color-scheme: dark)", "  "));
    all
}

fn luminance(colour: &str) -> f64 {
    let part = |at: usize| {
        let value = f64::from(u8::from_str_radix(&colour[at..at + 2], 16).unwrap()) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * part(1) + 0.7152 * part(3) + 0.0722 * part(5)
}

fn contrast(a: &str, b: &str) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn contrast_is_measured_as_wcag_does() {
    assert!((contrast("#000000", "#FFFFFF") - 21.0).abs() < 0.01);
    assert!((contrast("#777777", "#FFFFFF") - 4.48).abs() < 0.01);
}

#[test]
fn every_text_can_be_read_in_light_and_dark() {
    let grounds = [
        "bg",
        "bg-alt",
        "card",
        "mint-soft",
        "sun-soft",
        "coral-soft",
        "sky-soft",
    ];
    let mut pairs: Vec<(&str, &str, f64)> = Vec::new();
    for ground in grounds {
        for text in ["text", "muted", "link"] {
            pairs.push((text, ground, 4.5));
        }
        pairs.push(("focus", ground, 3.0));
        pairs.push(("ink", ground, 3.0));
    }
    for ground in ["bg", "bg-alt", "card", "coral-soft"] {
        pairs.push(("accent", ground, 4.5));
    }
    for ground in ["bg", "card"] {
        pairs.push(("busy", ground, 4.5));
        pairs.push(("edge", ground, 3.0));
    }
    pairs.push(("button-text", "button", 4.5));
    pairs.push(("bg", "text", 4.5));
    // The folder's face, whatever its colour.
    for folder in ["folder", "folder-paused", "folder-stopped"] {
        pairs.push(("button-text", folder, 4.5));
    }
    let mut bad = Vec::new();
    for (name, theme) in [("light", light()), ("dark", dark())] {
        for (text, ground, least) in &pairs {
            let ratio = contrast(&theme[*text], &theme[*ground]);
            if ratio < *least {
                bad.push(format!(
                    "{name}: {text} on {ground} is {ratio:.2}, not {least}"
                ));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn the_page_has_nothing_inline_and_loads_nothing_from_elsewhere() {
    assert!(!PAGE.contains("style="));
    assert!(!PAGE.contains("<style"));
    assert!(!PAGE.contains("//"), "an address");
    let script = PAGE.matches("<script").count();
    let with_source = PAGE
        .matches("<script type=\"module\" src=\"/assets/")
        .count();
    assert_eq!((script, with_source), (1, 1));
    assert!(!STYLE.contains("url("));
    assert!(!STYLE.contains("@import"));
}

fn sources(directory: &Path, into: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, into);
        } else {
            into.push(path);
        }
    }
}

#[test]
fn tm_20_no_view_writes_markup_or_styles_of_its_own() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 10);
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        let code = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        for line in code {
            for word in [
                "inner_html",
                "innerHTML",
                "style=",
                "style:",
                "_blank",
                "document.write",
            ] {
                assert!(!line.contains(word), "{}: {line}", file.display());
            }
        }
    }
}

#[test]
fn the_page_is_built_by_the_wasm_bindgen_that_the_pins_name() {
    let pins = read("../ci/pins.env");
    let pinned = pins
        .lines()
        .find_map(|line| line.strip_prefix("WASM_BINDGEN_CLI="))
        .unwrap()
        .trim_matches('"');
    let needs = format!("wasm-bindgen = \"={pinned}\"");
    assert!(read("Cargo.toml").contains(&needs), "{needs}");
    let holds = format!("name = \"wasm-bindgen\"\nversion = \"{pinned}\"");
    assert!(read("Cargo.lock").contains(&holds), "{holds}");
}
