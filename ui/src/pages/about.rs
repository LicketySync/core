// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What this program is: its version, its licence and where it comes from.
//! The addresses are text, not links: this page leads nowhere else.

use leptos::prelude::*;
use licketysync_api::texts::NO_SYNC_YET;

use crate::app::App;
use crate::parts::{Heading, Mood, TestVersionNote, Zippy};
use crate::view::View;

#[component]
pub fn About() -> impl IntoView {
    let app = App::get();
    // There is none before the device's keys are made.
    let device = move || app.service.with(|s| s.device_id.clone()).flatten();
    let advanced = move || app.settings.with(|s| s.advanced.value) == Some(true);
    view! {
        <Heading text="About LicketySync" back=(View::Settings, "Settings")/>
        <TestVersionNote/>
        <section class="card hero">
            <Zippy mood=Mood::Happy/>
            <div>
                <p>
                    "LicketySync keeps folders the same on your own devices and those of the people you share them with. Your devices talk to each other directly, without a server or an account. "
                    <strong>{NO_SYNC_YET}</strong>
                </p>
                <dl class="about">
                    <dt>"Version"</dt>
                    <dd>{env!("CARGO_PKG_VERSION")}</dd>
                    <Show when=move || advanced() && device().is_some()>
                        <dt>"Device ID"</dt>
                        <dd>
                            <code>{device}</code>
                        </dd>
                    </Show>
                    <dt>"Website"</dt>
                    <dd>"licketysync.com"</dd>
                    <dt>"Source code"</dt>
                    <dd>"github.com/licketysync"</dd>
                    <dt>"Licence"</dt>
                    <dd>
                        "Free and open source, under the Mozilla Public License 2.0"
                    </dd>
                </dl>
            </div>
        </section>
        <p>"LicketySync never looks for updates itself. If you installed it as a package, your system's updates can bring them. The website has the newest version."</p>
    }
}
