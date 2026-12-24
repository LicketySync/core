// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The event stream (section 6).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::folders::FolderRef;
use crate::secret::Secret;
use crate::wire::{Types, Wire};

words! {
    /// What changed.
    pub enum Changed {
        /// A folder was added, removed or renamed.
        Folders = "folders",
        /// Anything else one folder shows.
        Folder = "folder",
        /// A folder's peers.
        Peers = "peers",
        /// A folder's waiting files.
        Waiting = "waiting",
        /// The issues.
        Issues = "issues",
        /// The settings.
        Settings = "settings",
        /// The service.
        Service = "service",
    }
}

/// One line of the event stream. It names what changed, not its new value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// The first line: the stream is registered.
    Open {
        /// The answer to the request's `challenge`, if it had one.
        #[serde(skip_serializing_if = "Option::is_none")]
        proof: Option<Secret>,
    },
    /// Something changed: read it again.
    Changed {
        /// What.
        what: Changed,
        /// The folder, for `folder`, `peers` and `waiting`.
        #[serde(skip_serializing_if = "Option::is_none")]
        r#ref: Option<FolderRef>,
    },
    /// The stream still works.
    Alive,
    /// The session opened another stream; this one ends.
    Replaced,
    /// An event this version does not know.
    #[serde(other)]
    Other,
}

impl Wire for Event {
    fn schema(types: &mut Types) -> Value {
        types.named("Event", |types| {
            json!({
                "type": "object",
                "description": "One line of the event stream. It names what changed, not its new value.",
                "properties": {
                    "event": { "type": "string", "enum": ["open", "changed", "alive", "replaced"] },
                    "proof": Secret::schema(types),
                    "what": Changed::schema(types),
                    "ref": FolderRef::schema(types),
                },
                "required": ["event"],
            })
        })
    }
}
