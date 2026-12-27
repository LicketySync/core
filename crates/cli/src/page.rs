// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web page inside the program (`spec/local-api.md` §8).
//!
//! `packaging/package.sh` alone builds a program with it: with
//! `cfg(licketysync_page)`, and the directory of the packed files in
//! `LICKETYSYNC_PAGE`. Not a cargo feature, since the checks build with every
//! feature and without a page. Here and not in the service's crate, since
//! cargo hands a `cfg` to the program's own crate alone.

use licketysync_daemon::page::Page;

#[cfg(all(licketysync_page, feature = "stand-in"))]
compile_error!("a program with the page is one for people, so it has no stand-in");

/// The page this program was built with, if it was.
#[cfg(licketysync_page)]
pub(crate) fn built_in() -> Option<Page> {
    macro_rules! packed {
        ($name:literal) => {
            include_bytes!(concat!(env!("LICKETYSYNC_PAGE"), "/", $name, ".gz"))
        };
    }
    Some(Page::built_in([
        packed!("index.html"),
        packed!("assets/start.js"),
        packed!("assets/ui.js"),
        packed!("assets/ui_bg.wasm"),
        packed!("assets/style.css"),
        packed!("assets/favicon.svg"),
    ]))
}

/// The page this program was built with, if it was.
#[cfg(not(licketysync_page))]
pub(crate) fn built_in() -> Option<Page> {
    None
}
