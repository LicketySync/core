// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`System`] where Linux's inotify limits do not apply: no limit is
//! known, and no process holds a watch.

use std::io::{self, Read};

use super::{Setting, Sys, System};

impl Sys for System {
    fn limit(&self, _: Setting) -> Option<Vec<u8>> {
        None
    }

    fn processes(&self) -> io::Result<Vec<u32>> {
        Ok(Vec::new())
    }

    fn fdinfo(&self, _: u32, _: &mut dyn FnMut(io::Result<&mut dyn Read>)) -> io::Result<()> {
        Ok(())
    }
}
