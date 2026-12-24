// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Who may use a file: self-relative security descriptors (`[MS-DTYP]`
//! 2.4.6), read and written as bytes. A file is private when only this user,
//! the system and the machine's administrators, who can take any file, may
//! use it.

use crate::layout::u32_at;

/// A security identifier: a user or a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid(Vec<u8>);

/// `S-1-5-18`, the system.
const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// `S-1-5-32-544`, the machine's administrators.
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
/// `S-1-3-0`: in a rule for what a directory will hold, whoever makes it.
const CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
/// `S-1-3-4`: whoever owns the file.
const OWNER_RIGHTS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];

impl Sid {
    /// The identifier at the start of `bytes`.
    #[must_use]
    pub fn at_start_of(bytes: &[u8]) -> Option<Self> {
        let &[1, count, ..] = bytes else {
            return None;
        };
        let length = 8 + 4 * usize::from(count);
        bytes.get(..length).map(|sid| Self(sid.to_vec()))
    }

    /// The system or the machine's administrators.
    fn is_the_machines(&self) -> bool {
        self.0 == SYSTEM || self.0 == ADMINISTRATORS
    }
}

const HEADER: usize = 20;
const OWNER_AT: usize = 4;
const DACL_AT: usize = 16;
const DACL_PRESENT: u16 = 0x4;
const DACL_PROTECTED: u16 = 0x1000;
const SELF_RELATIVE: u16 = 0x8000;

const ALLOW: u8 = 0;
const DENY: u8 = 1;
/// An entry's flags: files and directories made in this one take it, and it
/// is for them only.
const FILES_INHERIT: u8 = 0x1;
const DIRECTORIES_INHERIT: u8 = 0x2;
const NOT_PASSED_ON: u8 = 0x4;
const INHERIT_ONLY: u8 = 0x8;
/// Every right to a file (`FILE_ALL_ACCESS`).
const EVERY_RIGHT: u32 = 0x001f_01ff;

/// Whether `user`, the system or the administrators own the file whose
/// descriptor this is. False for a descriptor that cannot be read.
#[must_use]
pub fn owned_by(descriptor: &[u8], user: &Sid) -> bool {
    owner(descriptor).is_some_and(|owner| owner == *user || owner.is_the_machines())
}

fn owner(descriptor: &[u8]) -> Option<Sid> {
    let at = offset(descriptor, OWNER_AT)?;
    Sid::at_start_of(descriptor.get(at..)?)
}

/// Whether the file whose descriptor this is lets in no one but `user`, the
/// system and the administrators, whatever the directory above it comes to
/// say, and gives `user` every right to it and to whatever is made in it.
/// False for a descriptor that cannot be read, one without a list (which lets
/// everyone in) and one with an entry of a kind not known here.
#[must_use]
pub fn is_private(descriptor: &[u8], user: &Sid) -> bool {
    let protected = u16_at(descriptor, 2).is_some_and(|control| control & DACL_PROTECTED != 0);
    protected
        && entries(descriptor).is_some_and(|entries| {
            let passed_on = |e: &Entry| {
                let both = FILES_INHERIT | DIRECTORIES_INHERIT;
                e.flags & (both | NOT_PASSED_ON | INHERIT_ONLY) == both
            };
            entries
                .iter()
                .all(|e| e.kind == DENY || e.admits_only(user))
                && entries.iter().any(|e| {
                    e.kind == ALLOW
                        && e.sid == *user
                        && e.rights & EVERY_RIGHT == EVERY_RIGHT
                        && passed_on(e)
                })
                && !entries.iter().any(|e| e.kind == DENY && e.sid == *user)
        })
}

/// One entry of an access control list.
struct Entry {
    kind: u8,
    flags: u8,
    rights: u32,
    sid: Sid,
}

impl Entry {
    /// Whether it is an entry that lets in someone, and that is `user`, the
    /// system, the administrators or the file's owner, or, for what will be
    /// made in a directory, its maker.
    fn admits_only(&self, user: &Sid) -> bool {
        self.kind == ALLOW
            && (self.sid == *user
                || self.sid.is_the_machines()
                || self.sid.0 == OWNER_RIGHTS
                || (self.sid.0 == CREATOR_OWNER && self.flags & INHERIT_ONLY != 0))
    }
}

/// The entries of the descriptor's access control list; `None` when it has
/// none or cannot be read.
fn entries(descriptor: &[u8]) -> Option<Vec<Entry>> {
    if u16_at(descriptor, 2)? & DACL_PRESENT == 0 {
        return None;
    }
    let list = descriptor.get(offset(descriptor, DACL_AT)?..)?;
    let list = list.get(..usize::from(u16_at(list, 2)?))?;
    let mut rest = list.get(8..)?;
    (0..u16_at(list, 4)?)
        .map(|_| {
            let entry = rest.get(..usize::from(u16_at(rest, 2)?))?;
            rest = rest.get(entry.len()..)?;
            let kind = *entry.first()?;
            // Other kinds put other fields before the identifier.
            matches!(kind, ALLOW | DENY).then_some(())?;
            Some(Entry {
                kind,
                flags: *entry.get(1)?,
                rights: u32_at(entry, 4)?,
                sid: Sid::at_start_of(entry.get(8..)?)?,
            })
        })
        .collect()
}

/// A whole descriptor, made here: the only kind that is handed to the system,
/// which trusts the offsets in one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Private(Vec<u8>);

impl Private {
    /// Its bytes, self-relative.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A descriptor of a file `user` owns that only `user`, the system and the
/// administrators may use, whatever the directory above it says; when it is
/// `passed_on`, so is every file and directory made in it.
#[must_use]
pub fn private(user: &Sid, passed_on: bool) -> Private {
    let flags = if passed_on {
        FILES_INHERIT | DIRECTORIES_INHERIT
    } else {
        0
    };
    let entries: Vec<u8> = [&user.0[..], &SYSTEM, &ADMINISTRATORS]
        .into_iter()
        .flat_map(|sid| {
            let mut entry = vec![ALLOW, flags];
            entry.extend(length(8 + sid.len()));
            entry.extend(EVERY_RIGHT.to_le_bytes());
            entry.extend(sid);
            entry
        })
        .collect();
    let mut descriptor = vec![1, 0];
    descriptor.extend((SELF_RELATIVE | DACL_PRESENT | DACL_PROTECTED).to_le_bytes());
    let list_at = HEADER + user.0.len();
    for at in [length(HEADER), [0, 0], [0, 0], length(list_at)] {
        descriptor.extend(at);
        descriptor.extend([0, 0]);
    }
    descriptor.extend(&user.0);
    descriptor.extend([2, 0]);
    descriptor.extend(length(8 + entries.len()));
    descriptor.extend([3, 0, 0, 0]);
    descriptor.extend(entries);
    Private(descriptor)
}

/// A length as a descriptor writes it. Every one here is below 1100: an
/// identifier has at most 1028 bytes, and Windows' own at most 68.
fn length(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

/// The offset in the header at `at`; `None` where it is 0, for nothing.
fn offset(descriptor: &[u8], at: usize) -> Option<usize> {
    let offset = usize::try_from(u32_at(descriptor, at)?).ok()?;
    (offset != 0).then_some(offset)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    field.try_into().ok().map(u16::from_le_bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;

    const BOTH: u8 = FILES_INHERIT | DIRECTORIES_INHERIT;
    /// `S-1-1-0`, everyone.
    const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    /// `S-1-5-21-1-2-3-<last>`, a user.
    fn user(last: u8) -> Sid {
        let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for part in [21, 1, 2, 3, last] {
            sid.extend([part, 0, 0, 0]);
        }
        Sid::at_start_of(&sid).unwrap()
    }

    /// A descriptor with these entries: kind, flags, rights, identifier.
    fn with(owner: &[u8], entries: &[(u8, u8, u32, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (kind, flags, rights, sid) in entries {
            list.extend([*kind, *flags]);
            list.extend(length(8 + sid.len()));
            list.extend(rights.to_le_bytes());
            list.extend(*sid);
        }
        let mut descriptor = vec![1, 0, 4, 0x90, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        descriptor.extend(u32::try_from(20 + owner.len()).unwrap().to_le_bytes());
        descriptor.extend(owner);
        descriptor.extend([2, 0]);
        descriptor.extend(length(8 + list.len()));
        descriptor.extend([u8::try_from(entries.len()).unwrap(), 0, 0, 0]);
        descriptor.extend(list);
        descriptor
    }

    #[test]
    fn a_private_descriptor_is_its_users_and_private() {
        let me = user(9);
        let made = private(&me, true).0;
        assert!(owned_by(&made, &me));
        assert!(is_private(&made, &me));
        assert!(!owned_by(&made, &user(8)));
        assert!(!is_private(&made, &user(8)));
        // One not passed on is unfinished: what is made in it would not be
        // this user's alone.
        assert!(owned_by(&private(&me, false).0, &me));
        assert!(!is_private(&private(&me, false).0, &me));
    }

    #[test]
    fn anyone_else_let_in_makes_it_not_private() {
        let me = user(9);
        let mine = (ALLOW, BOTH, EVERY_RIGHT, &me.0[..]);
        assert!(is_private(&with(&me.0, &[mine]), &me));
        let other = user(8);
        for sid in [&EVERYONE[..], &other.0, &CREATOR_OWNER] {
            // Any right at all, for now or for what will be made in it.
            for flags in [0, BOTH] {
                let entry = (ALLOW, flags, 1, sid);
                assert!(!is_private(&with(&me.0, &[mine, entry]), &me));
                assert!(!is_private(&with(&me.0, &[entry, mine]), &me));
            }
        }
        let later = (ALLOW, BOTH | INHERIT_ONLY, 1, &EVERYONE[..]);
        assert!(!is_private(&with(&me.0, &[mine, later]), &me));
    }

    #[test]
    fn the_machines_own_and_the_maker_of_a_file_may_be_let_in() {
        let me = user(9);
        let entries = [
            (ALLOW, BOTH, EVERY_RIGHT, &me.0[..]),
            (ALLOW, BOTH, EVERY_RIGHT, &SYSTEM),
            (ALLOW, BOTH, EVERY_RIGHT, &ADMINISTRATORS),
            (ALLOW, 0, EVERY_RIGHT, &OWNER_RIGHTS),
            (ALLOW, BOTH | INHERIT_ONLY, EVERY_RIGHT, &CREATOR_OWNER),
            (DENY, 0, 1, &EVERYONE),
        ];
        assert!(is_private(&with(&me.0, &entries), &me));
        for owner in [&SYSTEM[..], &ADMINISTRATORS] {
            assert!(owned_by(&with(owner, &[]), &me));
        }
        assert!(!owned_by(&with(&EVERYONE, &[]), &me));
    }

    #[test]
    fn a_user_without_every_right_to_what_is_made_there_is_not_enough() {
        let me = user(9);
        for (flags, rights) in [
            (BOTH, EVERY_RIGHT - 1),
            (0, EVERY_RIGHT),
            (FILES_INHERIT, EVERY_RIGHT),
            (DIRECTORIES_INHERIT, EVERY_RIGHT),
            (BOTH | NOT_PASSED_ON, EVERY_RIGHT),
            (BOTH | INHERIT_ONLY, EVERY_RIGHT),
        ] {
            let entry = (ALLOW, flags, rights, &me.0[..]);
            assert!(!is_private(&with(&me.0, &[entry]), &me), "{flags} {rights}");
        }
        let denied = [
            (DENY, 0, 1, &me.0[..]),
            (ALLOW, BOTH, EVERY_RIGHT, &me.0[..]),
        ];
        assert!(!is_private(&with(&me.0, &denied), &me));
        assert!(!is_private(&with(&me.0, &[]), &me));
    }

    #[test]
    fn what_cannot_be_read_or_can_change_from_above_is_not_private() {
        let me = user(9);
        let whole = private(&me, true).0;
        for end in 0..whole.len() {
            assert!(!is_private(&whole[..end], &me), "{end}");
        }
        assert!(!owned_by(&whole[..HEADER + 4], &me));
        // No list, or none said to be there: everyone is let in.
        let mut none = whole.clone();
        none[DACL_AT..DACL_AT + 4].fill(0);
        assert!(!is_private(&none, &me));
        let mut absent = whole.clone();
        absent[2] = 0;
        assert!(!is_private(&absent, &me));
        // One that takes what the directory above it lets in, now or later.
        let mut unprotected = whole.clone();
        unprotected[3] &= !0x10;
        assert!(!is_private(&unprotected, &me));
        // An entry of another kind (5: for one property of an object).
        let mine = (ALLOW, BOTH, EVERY_RIGHT, &me.0[..]);
        let other = (5, 0, 1, &me.0[..]);
        assert!(!is_private(&with(&me.0, &[mine, other]), &me));
        // An offset past the end.
        let mut far = whole;
        far[OWNER_AT..OWNER_AT + 4].fill(0xff);
        assert!(!owned_by(&far, &me));
    }

    #[test]
    fn an_identifier_ends_where_it_says() {
        let me = user(9);
        let mut longer = me.0.clone();
        longer.push(7);
        assert_eq!(Sid::at_start_of(&longer), Some(me.clone()));
        assert_eq!(Sid::at_start_of(&me.0[..me.0.len() - 1]), None);
        assert_eq!(Sid::at_start_of(&[2, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(Sid::at_start_of(&[]), None);
    }
}
