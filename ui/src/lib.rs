// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LicketySync's web GUI: a page the service serves to this computer's
//! browser while someone is signed in (`spec/local-api.md`).
//!
//! - [`session`]: the session's life, without a browser; [`link`] runs it.
//! - [`browser`]: what the page asks of the browser.
//! - [`app`]: what the views share; [`parts`]: what they are made of.
//! - [`pages`]: the views themselves, [`view`] their addresses.
//! - [`draft`]: staged changes; [`mod@format`]: numbers and times in words.
//!
//! Text from elsewhere (names, paths) becomes text nodes and nothing else
//! (TM-20): no `inner_html` anywhere, and no `style` attribute, which the
//! service's policy forbids.

pub mod app;
pub mod browser;
pub mod draft;
pub mod format;
pub mod link;
pub mod pages;
pub mod parts;
pub mod session;
pub mod view;

/// Starts the page.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn start() {
    browser::watch_for_panics();
    leptos::mount::mount_to_body(pages::Page);
}
