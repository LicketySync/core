// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Prints the digest of a built web page, for `LICKETYSYNC_PAGE_DIGEST`:
//! `cargo run -p licketysync-daemon --example page_digest -- DIR`.
//! `packaging/package.sh` runs it.

#![allow(clippy::print_stdout, unused_crate_dependencies)]

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // nosemgrep: rust.lang.security.args-os.args-os
    let dir = std::env::args_os().nth(1).ok_or("usage: page_digest DIR")?;
    println!("{}", licketysync_daemon::page::digest_of(dir.as_ref())?);
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    println!("The service does not run on this system yet.");
}
