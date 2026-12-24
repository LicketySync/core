// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `POST /directories`: what a person chooses a folder's place from
//! (`spec/local-api.md` §7.3).

use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use licketysync_api::error::ErrorCode;
use licketysync_api::folders::{Directories, Directory, DirectoryRefusal};
use licketysync_api::limits::DIRECTORY_ENTRIES;
use licketysync_fs::listing::Listing;

use crate::places::{Rules, plain};
use crate::service::Answer;

/// The disks there are, as Linux tells a process.
const MOUNTS: &str = "/proc/self/mounts";

/// File systems on other computers. One that no longer answers holds up
/// whoever looks at it, for minutes or for good.
const NETWORK: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs"];
/// Where the system mounts what is its own.
const SYSTEM: &[&str] = &[
    "/boot",
    "/dev",
    "/efi",
    "/etc",
    "/nix",
    "/proc",
    "/run/user",
    "/snap",
    "/sys",
    "/usr",
    "/var",
];
/// Where some systems keep the person's all the same.
const PERSONS: &[&str] = &["/var/home", "/var/mnt"];

/// How many bytes of names and paths an answer may hold.
const MOST_TEXT: usize = 4 << 20;

/// Lists a directory's subdirectories.
///
/// # Errors
/// `bad-path`: the directory is none, is a link, cannot be read or is the
/// service's own; for a browser `needs-command-line`.
pub(crate) fn list(path: &Path, rules: &Rules) -> Answer<Directories> {
    let path = plain(path).ok_or(ErrorCode::BadPath)?;
    let text = path.to_str().ok_or(ErrorCode::BadPath)?;
    let listing = Listing::open(&path).map_err(|_| ErrorCode::BadPath)?;
    rules.check_listing(listing.as_fd())?;
    let found = listing.subdirectories(DIRECTORY_ENTRIES);
    let found = found.map_err(|_| ErrorCode::BadPath)?;
    // Every entry repeats the path.
    let mut left = MOST_TEXT;
    let fitting = found.entries.iter().take_while(|entry| {
        let size = text.len() + 2 * entry.name.len();
        let fits = size <= left;
        left = left.saturating_sub(size);
        fits
    });
    let entries: Vec<_> = fitting
        .map(|entry| {
            let below = path.join(&entry.name);
            let refused = if entry.link {
                Some(DirectoryRefusal::Link)
            } else if entry.opens && entry.name.to_str().is_some() {
                rules.refusal(&below)
            } else {
                // A name that is no text cannot be asked for either.
                Some(DirectoryRefusal::CannotOpen)
            };
            directory(&entry.name, &below, refused)
        })
        .collect();
    Ok(Directories {
        path: Some(text.to_owned()),
        parent: path.parent().map(|above| above.display().to_string()),
        cut: found.cut || entries.len() < found.entries.len(),
        entries,
    })
}

/// The places to start: the home directory, the disks and the whole computer.
pub(crate) fn starts(home: Option<&Path>, rules: &Rules) -> Directories {
    let mounts = std::fs::read(MOUNTS).unwrap_or_default();
    starts_among(home, disks(&String::from_utf8_lossy(&mounts)), rules)
}

fn starts_among(home: Option<&Path>, mut disks: Vec<Disk>, rules: &Rules) -> Directories {
    let root = Path::new("/");
    disks.retain(|disk| disk.path != root && Some(disk.path.as_path()) != home);
    disks.sort_unstable();
    disks.dedup_by(|a, b| a.path == b.path);
    let cut = disks.len() > DIRECTORY_ENTRIES;
    disks.truncate(DIRECTORY_ENTRIES);
    let look = |path: &Path| {
        let closed = || Listing::open(path).is_err();
        let refused = rules.refusal(path);
        refused.or_else(|| closed().then_some(DirectoryRefusal::CannotOpen))
    };
    let place = |path: &Path, refused| directory(path.as_os_str(), path, refused);
    let mut entries = Vec::new();
    entries.extend(home.map(|home| place(home, look(home))));
    entries.extend(disks.iter().map(|disk| {
        // Not looked at before the person picks it: one that is gone must not
        // take the others along.
        let refused = if disk.network { None } else { look(&disk.path) };
        place(&disk.path, refused)
    }));
    if home != Some(root) {
        entries.push(place(root, look(root)));
    }
    Directories {
        path: None,
        parent: None,
        entries,
        cut,
    }
}

fn directory(name: &OsStr, path: &Path, refused: Option<DirectoryRefusal>) -> Directory {
    Directory {
        name: name.to_string_lossy().into_owned(),
        path: path.display().to_string(),
        refused,
    }
}

/// A disk that may hold the person's files.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Disk {
    path: PathBuf,
    /// Whether another computer, or a program, stands behind it.
    network: bool,
}

/// The disks in `/proc/mounts`.
fn disks(mounts: &str) -> Vec<Disk> {
    let disk = |line: &str| {
        let mut words = line.split(' ');
        let (source, at, kind) = (words.next()?, words.next()?, words.next()?);
        let at = unescape(at);
        let network = NETWORK.contains(&kind) || kind.starts_with("fuse.");
        let is_disk = network || kind == "zfs" || source.starts_with("/dev/");
        let path = PathBuf::from(at);
        let within = |places: &[&str]| places.iter().any(|place| path.starts_with(place));
        // What a program mounts for itself is in a hidden directory.
        let hidden = path.to_string_lossy().contains("/.");
        let shown = is_disk && !hidden && (!within(SYSTEM) || within(PERSONS));
        shown.then_some(Disk { path, network })
    };
    mounts.lines().filter_map(disk).collect()
}

/// Undoes the kernel's `\040` for a space and its like.
fn unescape(text: &str) -> String {
    [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ]
    .iter()
    .fold(text.to_owned(), |text, (from, to)| text.replace(from, to))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    use licketysync_api::folders::FolderRef;

    use super::*;
    use crate::api::tests::TestDir;
    use crate::places::Places;

    fn found(answer: &Directories) -> Vec<(&str, Option<DirectoryRefusal>)> {
        let entries = answer.entries.iter();
        entries.map(|e| (e.name.as_str(), e.refused)).collect()
    }

    /// A test's directory without links.
    fn real(dir: &TestDir) -> PathBuf {
        let places = Places::new(dir.0.clone(), Some(dir.0.clone()), None);
        places.home().unwrap()
    }

    /// A person's home and the service's directory in it.
    fn places(dir: &TestDir) -> Places {
        for name in [
            "home/Photos/2026",
            "home/Music",
            "home/.ssh",
            "home/data/in",
            "home/link-to",
        ] {
            std::fs::create_dir_all(dir.0.join(name)).unwrap();
        }
        std::fs::write(dir.0.join("home/file"), "").unwrap();
        symlink(dir.0.join("home/Music"), dir.0.join("home/link")).unwrap();
        Places::new(dir.0.join("home/data"), Some(dir.0.join("home")), None)
    }

    #[test]
    fn each_directory_says_whether_it_can_be_chosen() {
        let dir = TestDir::new();
        let places = places(&dir);
        let home = dir.0.join("home");
        let music = home.join("Music");
        let folder = || [(FolderRef::new(7).unwrap(), music.as_path())];
        for browser in [false, true] {
            let rules = places.rules(browser, folder()).unwrap();
            let answer = list(&home, &rules).unwrap();
            let hidden = browser.then_some(DirectoryRefusal::NeedsCommandLine);
            assert_eq!(
                found(&answer),
                [
                    (".ssh", hidden),
                    ("Music", Some(DirectoryRefusal::InUse)),
                    ("Photos", None),
                    ("data", Some(DirectoryRefusal::OwnData)),
                    ("link", Some(DirectoryRefusal::Link)),
                    ("link-to", None),
                ]
            );
            assert_eq!(answer.path.as_deref(), home.to_str());
            assert_eq!(answer.parent.as_deref(), dir.0.to_str());
            assert!(!answer.cut);
            let photos = list(&home.join("Photos"), &rules).unwrap();
            assert_eq!(found(&photos), [("2026", None)]);
            let path = home.join("Photos/2026");
            assert_eq!(Some(photos.entries[0].path.as_str()), path.to_str());
        }
    }

    #[test]
    fn tm_21_a_browser_lists_nothing_where_it_can_choose_nothing() {
        let dir = TestDir::new();
        places(&dir);
        // The temporary directory may be behind a link, as on macOS.
        let base = &real(&dir);
        for name in [
            "home/.ssh/deep",
            "home/Photos/.hidden/in",
            "home/Library/Mail",
            "home/AppData/Local",
            "config/program",
        ] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        for (link, to) in [
            ("home/keys", "home/.ssh"),
            ("home/own", "home/data"),
            ("home/set", "config"),
            ("home/way", "home/Photos"),
        ] {
            symlink(base.join(to), base.join(link)).unwrap();
        }
        let places = Places::new(
            base.join("home/data"),
            Some(base.join("home")),
            Some(base.join("config")),
        );
        let (fine, bad) = (None, Some(ErrorCode::BadPath));
        let only_cli = Some(ErrorCode::NeedsCommandLine);
        for (place, by_browser, by_cli) in [
            // The way to every place.
            ("", fine, fine),
            ("home", fine, fine),
            ("home/Photos", fine, fine),
            ("home/way/2026", fine, fine),
            // Hidden, or in what is.
            ("home/.ssh", only_cli, fine),
            ("home/.ssh/deep", only_cli, fine),
            ("home/Photos/.hidden/in", only_cli, fine),
            // Settings, or in them.
            ("home/Library", only_cli, fine),
            ("home/Library/Mail", only_cli, fine),
            ("home/AppData/Local", only_cli, fine),
            ("config", only_cli, fine),
            ("config/program", only_cli, fine),
            // The service's own.
            ("home/data", bad, bad),
            ("home/data/in", bad, bad),
            // Each through a link above it.
            ("home/keys/deep", only_cli, fine),
            ("home/set/program", only_cli, fine),
            ("home/own/in", bad, bad),
        ] {
            let path = base.join(place);
            for (browser, expected) in [(true, by_browser), (false, by_cli)] {
                let rules = places.rules(browser, []).unwrap();
                let code = list(&path, &rules).err().map(|error| error.code);
                assert_eq!(code, expected, "{place:?}, browser: {browser}");
            }
        }
        for above in base.ancestors() {
            assert!(list(above, &places.rules(true, []).unwrap()).is_ok());
        }
        // Without a home directory nothing is known to be safe.
        let lost = Places::new(base.join("home/data"), None, None);
        let error = list(&base.join("home/Photos"), &lost.rules(true, []).unwrap());
        assert_eq!(error.unwrap_err().code, ErrorCode::NeedsCommandLine);
    }

    #[test]
    fn what_is_no_plain_directory_is_not_listed() {
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        let home = dir.0.join("home");
        for bad in ["link", "link/", "link/.", "file", "missing", "Photos/.."] {
            let error = list(&home.join(bad), &rules).unwrap_err();
            assert_eq!(error.code, ErrorCode::BadPath, "{bad}");
        }
        for bad in ["", "home", "../home"] {
            assert!(list(Path::new(bad), &rules).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_that_is_no_text_cannot_be_chosen() {
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        let photos = dir.0.join("home/Photos");
        // macOS refuses such a name.
        if std::fs::create_dir(photos.join(OsStr::from_bytes(b"\xff"))).is_err() {
            return;
        }
        let answer = list(&photos, &rules).unwrap();
        let refused = Some(DirectoryRefusal::CannotOpen);
        assert_eq!(found(&answer), [("2026", None), ("\u{fffd}", refused)]);
    }

    #[test]
    fn a_listing_with_too_much_text_is_cut() {
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        // Each entry's path is close to the longest there is.
        let mut deep = dir.0.join("home/Photos");
        while deep.as_os_str().len() < 3500 {
            deep.push("d".repeat(200));
        }
        std::fs::create_dir_all(&deep).unwrap();
        for number in 0..1300 {
            std::fs::create_dir(deep.join(number.to_string())).unwrap();
        }
        let answer = list(&deep, &rules).unwrap();
        assert!(answer.cut);
        let sizes = answer.entries.iter().map(|e| e.path.len() + e.name.len());
        let size: usize = sizes.sum();
        assert!(size <= MOST_TEXT + 1300, "{size}");
        assert!(size > MOST_TEXT / 2, "{size}");
    }

    #[test]
    fn the_disks_are_those_with_the_persons_files() {
        let mounts = "/dev/sda1 / ext4 rw 0 0\n\
             proc /proc proc rw 0 0\n\
             tmpfs /tmp tmpfs rw 0 0\n\
             /dev/sda2 /boot/efi vfat rw 0 0\n\
             /dev/loop1 /snap/app/1 squashfs ro 0 0\n\
             /dev/sdb1 /media/me/USB\\040disk vfat rw 0 0\n\
             /dev/sdb2 /media/me/a\\011b\\012c\\134d vfat rw 0 0\n\
             /dev/sdc1 /var/mnt/old ext4 rw 0 0\n\
             /dev/sdc2 /var/lib/thing ext4 rw 0 0\n\
             tank/home /tank zfs rw 0 0\n\
             nas:/a /srv/a nfs rw 0 0\n\
             nas:/b /srv/b nfs4 rw 0 0\n\
             //nas/c /srv/c cifs rw 0 0\n\
             me@host: /home/me/far fuse.sshfs rw 0 0\n\
             app /tmp/.mount_app fuse.app ro 0 0\n\
             gvfsd-fuse /run/user/1000/gvfs fuse.gvfsd-fuse rw 0 0\n\
             \n\
             odd\n";
        let found = disks(mounts);
        let found: Vec<_> = found
            .iter()
            .map(|disk| (disk.path.to_str().unwrap(), disk.network))
            .collect();
        assert_eq!(
            found,
            [
                ("/", false),
                ("/media/me/USB disk", false),
                ("/media/me/a\tb\nc\\d", false),
                ("/var/mnt/old", false),
                ("/tank", false),
                ("/srv/a", true),
                ("/srv/b", true),
                ("/srv/c", true),
                ("/home/me/far", true),
            ]
        );
    }

    fn disk(path: &Path, network: bool) -> Disk {
        let path = path.to_owned();
        Disk { path, network }
    }

    #[test]
    fn the_start_is_the_home_directory_the_disks_and_the_root() {
        let dir = TestDir::new();
        let places = places(&dir);
        let at = |name: &str| dir.0.join(name);
        std::fs::create_dir(at("USB disk")).unwrap();
        let home = at("home");
        let disks = vec![
            disk(&at("gone"), false),
            disk(&at("USB disk"), false),
            // Mounted twice.
            disk(&at("USB disk"), false),
            // A home directory with a disk of its own is there once.
            disk(&home, false),
            disk(Path::new("/"), false),
            // Not looked at, or it would be seen that it is not there.
            disk(&at("share"), true),
        ];
        let rules = places.rules(true, []).unwrap();
        let answer = starts_among(Some(&home), disks, &rules);
        let only_cli = Some(DirectoryRefusal::NeedsCommandLine);
        let expected = [
            (home.clone(), Some(DirectoryRefusal::OwnData)),
            (at("USB disk"), None),
            (at("gone"), Some(DirectoryRefusal::CannotOpen)),
            (at("share"), None),
            (PathBuf::from("/"), Some(DirectoryRefusal::OwnData)),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|(path, refused)| (path.to_str().unwrap(), *refused))
            .collect();
        assert_eq!(found(&answer), expected);
        assert_eq!((answer.path, answer.parent), (None, None));
        assert!(!answer.cut);

        // A service's directory elsewhere leaves the home directory to the
        // command line.
        let apart = Places::new(at("USB disk"), Some(home.clone()), None);
        let start = |home: Option<&Path>, browser| {
            let rules = apart.rules(browser, []).unwrap();
            starts_among(home, Vec::new(), &rules).entries
        };
        assert_eq!(start(Some(&home), true)[0].refused, only_cli);
        assert_eq!(start(Some(&home), false)[0].refused, None);
        assert_eq!(start(None, false).len(), 1);
        assert_eq!(start(Some(Path::new("/")), false).len(), 1);
    }

    #[test]
    fn too_many_disks_are_cut() {
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        for more in [0, 1] {
            let disks = 0..DIRECTORY_ENTRIES + more;
            let disks = disks.map(|number| disk(&dir.0.join(number.to_string()), true));
            let answer = starts_among(None, disks.collect(), &rules);
            assert_eq!(answer.cut, more == 1);
            assert_eq!(answer.entries.len(), DIRECTORY_ENTRIES + 1);
        }
    }

    #[test]
    fn a_disk_this_user_cannot_enter_is_not_called_the_services_own() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        let closed = dir.0.join("closed");
        std::fs::create_dir(&closed).unwrap();
        // No right, to read alone, to pass through alone.
        for mode in [0, 0o444, 0o111] {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(&closed, mode).unwrap();
            let answer = starts_among(None, vec![disk(&closed, false)], &rules);
            let refused = Some(DirectoryRefusal::CannotOpen);
            assert_eq!(answer.entries[0].refused, refused);
        }
        let own = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&closed, own).unwrap();
    }

    #[test]
    fn a_home_directory_that_is_a_link_is_offered_as_what_it_leads_to() {
        let dir = TestDir::new();
        places(&dir);
        let base = real(&dir);
        let link = base.join("me");
        symlink(base.join("home"), &link).unwrap();
        let places = Places::new(base.join("service"), Some(link), None);
        let rules = places.rules(true, []).unwrap();
        let answer = starts_among(places.home().as_deref(), Vec::new(), &rules);
        let home = &answer.entries[0].path;
        assert_eq!(Some(home.as_str()), base.join("home").to_str());
        assert!(list(Path::new(home), &rules).is_ok());
    }

    #[test]
    fn this_computer_has_a_place_to_start() {
        let dir = TestDir::new();
        let rules = places(&dir).rules(false, []).unwrap();
        let answer = starts(None, &rules);
        assert_eq!(answer.entries.last().unwrap().path, "/");
    }
}
