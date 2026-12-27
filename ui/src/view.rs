// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The page's views and their addresses. They live in the fragment and hold
//! no name, path or key (`local-api.md` 4): a folder's number means nothing
//! on another device.

use licketysync_api::folders::FolderRef;

/// A view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    /// The list of folders.
    #[default]
    Folders,
    /// Making a folder.
    Add,
    /// Joining a folder.
    Join,
    /// One folder.
    Folder(FolderRef),
    /// Sharing a folder.
    Share(FolderRef),
    /// What needs attention.
    Issues,
    /// The device's settings.
    Settings,
    /// The first-run setup.
    Setup,
    /// What this program is.
    About,
}

impl View {
    /// Reads the address's fragment; anything unknown is the list of folders.
    #[must_use]
    pub fn from_fragment(fragment: &str) -> Self {
        let path = fragment.trim_start_matches('#').trim_matches('/');
        let mut parts = path.split('/');
        let first = parts.next().unwrap_or_default();
        let folder = parts
            .next()
            .and_then(|n| n.parse().ok())
            .and_then(FolderRef::new);
        match (first, folder, parts.next(), parts.next()) {
            ("add", None, None, None) => Self::Add,
            ("join", None, None, None) => Self::Join,
            ("issues", None, None, None) => Self::Issues,
            ("settings", None, None, None) => Self::Settings,
            ("setup", None, None, None) => Self::Setup,
            ("about", None, None, None) => Self::About,
            ("folder", Some(folder), None, None) => Self::Folder(folder),
            ("folder", Some(folder), Some("share"), None) => Self::Share(folder),
            _ => Self::Folders,
        }
    }

    /// The address, `#` included.
    #[must_use]
    pub fn href(self) -> String {
        match self {
            Self::Folders => "#/".to_owned(),
            Self::Add => "#/add".to_owned(),
            Self::Join => "#/join".to_owned(),
            Self::Folder(folder) => format!("#/folder/{folder}"),
            Self::Share(folder) => format!("#/folder/{folder}/share"),
            Self::Issues => "#/issues".to_owned(),
            Self::Settings => "#/settings".to_owned(),
            Self::Setup => "#/setup".to_owned(),
            Self::About => "#/about".to_owned(),
        }
    }

    /// The browser's title for it. The browser keeps titles in its history,
    /// so none names a folder.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Folders => "Folders – LicketySync",
            Self::Add => "Add folder – LicketySync",
            Self::Join => "Join a folder – LicketySync",
            Self::Folder(_) => "Folder – LicketySync",
            Self::Share(_) => "Share – LicketySync",
            Self::Issues => "Issues – LicketySync",
            Self::Settings => "Settings – LicketySync",
            Self::Setup => "Setup – LicketySync",
            Self::About => "About – LicketySync",
        }
    }

    /// Whether `self` is `tab` or a view beneath it, for the menu.
    #[must_use]
    pub const fn is_under(self, tab: Self) -> bool {
        matches!(
            (tab, self),
            (Self::Issues, Self::Issues)
                | (Self::Settings, Self::Settings | Self::About)
                | (
                    Self::Folders,
                    Self::Folders | Self::Add | Self::Join | Self::Folder(_) | Self::Share(_)
                )
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "test code"
    )]

    use super::*;

    #[test]
    fn every_view_reads_back_from_its_address() {
        let folder = FolderRef::new(12).unwrap();
        for view in [
            View::Folders,
            View::Add,
            View::Join,
            View::Folder(folder),
            View::Share(folder),
            View::Issues,
            View::Settings,
            View::Setup,
            View::About,
        ] {
            assert_eq!(View::from_fragment(&view.href()), view);
        }
    }

    #[test]
    fn an_unknown_address_is_the_list_of_folders() {
        for fragment in [
            "",
            "#",
            "#code=x",
            "#/nothing",
            "#/folder",
            "#/folder/x",
            "#/folder/-1",
            "#/folder/9007199254740992",
            "#/folder/1/other",
            "#/folder/1/share/x",
            "#/add/1",
        ] {
            assert_eq!(View::from_fragment(fragment), View::Folders, "{fragment}");
        }
    }
}
