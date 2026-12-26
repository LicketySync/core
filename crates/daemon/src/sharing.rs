// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a person gives or is given to share a folder: keys in their three
//! forms (`spec/keys.md` §6), and what joining does to the files already
//! there (§7.2).

use licketysync_api::Secret;
use licketysync_api::error::{ApiError, ErrorCode, KeyProblem};
use licketysync_api::folders::{Consequence, ConsequenceKind, KeyForm, Tier};
use licketysync_keys::folder::KeyError;
use licketysync_keys::keystring::{KeyStringError, LINK_PREFIX, Link, LinkError};
use licketysync_keys::words::WordsError;
use licketysync_keys::{FolderKey, Tier as KeyTier, WriteKey};

use crate::service::Answer;

/// Files are counted in a directory with at most this many entries.
pub(crate) const COUNTED: usize = 100_000;

/// A key's tier in the API's words.
pub(crate) fn tier_of(key: &FolderKey) -> Tier {
    shown_tier(key.tier())
}

/// The API's word for a tier.
pub(crate) const fn shown_tier(tier: KeyTier) -> Tier {
    match tier {
        KeyTier::Write => Tier::Write,
        KeyTier::Read => Tier::Read,
        KeyTier::Sealed => Tier::Sealed,
    }
}

/// The tier the API's word means.
///
/// # Errors
/// `bad-request` for a word of a later release.
pub(crate) fn tier_from(tier: Tier) -> Answer<KeyTier> {
    match tier {
        Tier::Write => Ok(KeyTier::Write),
        Tier::Read => Ok(KeyTier::Read),
        Tier::Sealed => Ok(KeyTier::Sealed),
        Tier::Other => Err(ErrorCode::BadRequest.into()),
    }
}

/// Writes the key of a tier no higher than `key`'s out, in this form.
///
/// # Errors
/// `key-not-held`; `bad-request` for a form that is not offered, or for words
/// of another tier than write.
pub(crate) fn write_out(key: &FolderKey, tier: KeyTier, form: KeyForm) -> Answer<Secret> {
    if !form.is_offered() {
        return Err(ErrorCode::BadRequest.into());
    }
    let key = key.lowered(tier).map_err(|_| ErrorCode::KeyNotHeld)?;
    let mut text = match form {
        KeyForm::String => key.to_key_string(),
        KeyForm::Words => {
            let key = key.write_key().ok_or(ErrorCode::BadRequest)?;
            key.to_words().map_err(|_| ErrorCode::Internal)?
        }
        KeyForm::Link => {
            let link = Link::bare(key).to_text();
            link.map_err(|_| ErrorCode::Internal)?
        }
        KeyForm::Other => return Err(ErrorCode::BadRequest.into()),
    };
    // The one copy, which is wiped when it is dropped.
    Ok(Secret::new(std::mem::take(&mut *text)))
}

/// Reads a key string, 24 words or a link.
///
/// # Errors
/// `bad-key`, saying why.
pub(crate) fn read_key(given: &Secret) -> Answer<Link> {
    let text = given.expose().trim();
    if text.contains("://") {
        return Link::parse(text).map_err(|e| match e {
            LinkError::Key(e) => bad_string(e),
            _ if !text.starts_with(LINK_PREFIX) => ApiError::bad_key(KeyProblem::WrongLink),
            _ => ApiError::bad_key(KeyProblem::Malformed),
        });
    }
    if text.contains(char::is_whitespace) {
        let key = WriteKey::from_words(text).map_err(|e| match e {
            WordsError::Key(e) => bad_material(&e),
            e if KeyForm::Words.is_offered() => bad_words(e),
            // Words are not spoken of where they are not taken.
            _ => ApiError::bad_key(KeyProblem::Malformed),
        })?;
        return Ok(Link::bare(key.into()));
    }
    let key = FolderKey::from_key_string(text).map_err(bad_string)?;
    Ok(Link::bare(key))
}

fn bad_string(e: KeyStringError) -> ApiError {
    match e {
        KeyStringError::Key(e) => bad_material(&e),
        _ => ApiError::bad_key(KeyProblem::Malformed),
    }
}

fn bad_material(e: &KeyError) -> ApiError {
    match e {
        KeyError::UnimplementedSuite(_) => ApiError::bad_key(KeyProblem::NeedsNewerRelease),
        KeyError::TestVersion(_) => ApiError::bad_key(KeyProblem::TestVersion),
        // It says nothing about the key.
        KeyError::Library => ErrorCode::Internal.into(),
        _ => ApiError::bad_key(KeyProblem::Malformed),
    }
}

fn bad_words(e: WordsError) -> ApiError {
    match e {
        WordsError::WordCount(words) => {
            let mut error = ApiError::bad_key(KeyProblem::WordCount);
            error.details.words = u64::try_from(words).ok();
            error
        }
        WordsError::UnknownWord { position } => {
            let mut error = ApiError::bad_key(KeyProblem::UnknownWord);
            error.details.word = u64::try_from(position).ok();
            error
        }
        WordsError::Checksum => ApiError::bad_key(KeyProblem::WordChecksum),
        WordsError::TooLong => ApiError::bad_key(KeyProblem::Malformed),
        WordsError::Entropy | WordsError::NotSuiteOne => ErrorCode::Internal.into(),
        WordsError::Key(e) => bad_material(&e),
    }
}

/// What making a folder over files does, or with `joining` joining one with a
/// key of that tier. `more` says that there may be more files than `files`.
pub(crate) fn files_there(joining: Option<Tier>, files: u64, more: bool) -> Consequence {
    let kind = joining.map_or(ConsequenceKind::FilesShared, ConsequenceKind::of_joining);
    let there = match (files, more) {
        (0, true) => "LicketySync cannot look at everything in this directory.".to_owned(),
        (1, false) => "There is 1 file in this directory already.".to_owned(),
        (_, false) => format!("There are {files} files in this directory already."),
        (_, true) => format!("There are at least {files} files in this directory already."),
    };
    let what = match kind {
        ConsequenceKind::FilesMerged => "What is there is merged with the folder's files.",
        ConsequenceKind::FilesKept => {
            "What is there stays this device's own where it differs from the folder's files."
        }
        ConsequenceKind::FilesIgnored => "What is there stays, and is left alone.",
        _ => "What is there becomes the new folder's.",
    };
    Consequence {
        kind,
        message: format!("{there} {what}"),
        r#ref: None,
        setting: None,
        files: (!more).then_some(files),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use licketysync_keys::words::WORD_COUNT;
    use licketysync_keys::{Suite, WriteSecret};

    use super::*;

    const _: () = assert!(WORD_COUNT == 24, "as the API's words say");

    fn key() -> WriteKey {
        WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes([7; 32])).unwrap()
    }

    fn read(text: &str) -> Answer<Link> {
        read_key(&Secret::new(text.to_owned()))
    }

    fn problem(text: &str) -> KeyProblem {
        let error = read(text).err().unwrap();
        assert_eq!(error.code, ErrorCode::BadKey);
        error.details.reason.unwrap()
    }

    #[test]
    fn a_key_is_read_in_each_of_its_forms() {
        let folder = FolderKey::from(key());
        let string = folder.to_key_string();
        let link = Link::bare(folder).to_text().unwrap();
        let address = "/ip4/192.0.2.7/udp/1/quic-v1";
        for text in [
            string.to_string(),
            string.to_uppercase(),
            format!("  {} \n", link.as_str()),
            format!("{}&a={address}", link.as_str()),
        ] {
            let read = read(&text).unwrap();
            assert_eq!(tier_of(&read.key), Tier::Write);
            assert_eq!(read.key.folder_id(), FolderKey::from(key()).folder_id());
            assert_eq!(!read.addresses.is_empty(), text.contains(address));
        }
        let sealed = FolderKey::from(key()).lowered(licketysync_keys::Tier::Sealed);
        let read = read(&sealed.unwrap().to_key_string()).unwrap();
        assert_eq!(tier_of(&read.key), Tier::Sealed);
    }

    fn in_words(text: &str) -> ApiError {
        bad_words(WriteKey::from_words(text).err().unwrap())
    }

    #[test]
    fn a_key_that_is_wrong_says_how() {
        let words = [&["abandon"; 23][..], &["art"]].concat();
        let string = FolderKey::from(key()).to_key_string();
        let mut other = string.to_string();
        let end = if other.pop() == Some('q') { 'p' } else { 'q' };
        other.push(end);
        assert_eq!(problem(""), KeyProblem::Malformed);
        assert_eq!(problem("hello"), KeyProblem::Malformed);
        assert_eq!(problem(&other), KeyProblem::Malformed);
        assert_eq!(
            problem(&format!(
                "{}k={}",
                LINK_PREFIX.replace("join", "elsewhere"),
                string.as_str()
            )),
            KeyProblem::WrongLink
        );
        assert_eq!(
            problem(&format!("{LINK_PREFIX}k={other}")),
            KeyProblem::Malformed
        );
        assert_eq!(problem(&format!("{LINK_PREFIX}x=1")), KeyProblem::Malformed);
        assert_eq!(problem(&"word ".repeat(2000)), KeyProblem::Malformed);

        // Words, where they are offered; elsewhere nothing speaks of them.
        let error = in_words("one two three");
        assert_eq!(error.details.reason, Some(KeyProblem::WordCount));
        assert_eq!(error.details.words, Some(3));
        let mut list = words.clone();
        list[4] = "licketysync";
        let error = in_words(&list.join(" "));
        assert_eq!(error.details.reason, Some(KeyProblem::UnknownWord));
        assert_eq!(error.details.word, Some(5));
        list[4] = "zoo";
        let error = in_words(&list.join(" "));
        assert_eq!(error.details.reason, Some(KeyProblem::WordChecksum));
        for text in ["one two three", &list.join(" ")] {
            assert_eq!(problem(text), KeyProblem::Malformed);
        }
    }

    #[test]
    fn a_key_of_a_later_suite_asks_for_an_update() {
        let newer = bad_material(&KeyError::UnimplementedSuite(2));
        assert_eq!(newer.details.reason, Some(KeyProblem::NeedsNewerRelease));
        let test = bad_material(&KeyError::TestVersion(0xffff));
        assert_eq!(test.details.reason, Some(KeyProblem::TestVersion));
        // What went wrong here says nothing about the key.
        assert_eq!(bad_material(&KeyError::Library).code, ErrorCode::Internal);
        assert_eq!(bad_words(WordsError::Entropy).code, ErrorCode::Internal);
    }

    /// `suites.md` 1.1: the keys crate and the API agree that a test version
    /// has no words, and good words are 1.0's.
    #[test]
    fn a_test_version_neither_shows_nor_reads_words() {
        assert_eq!(KeyForm::Words.is_offered(), key().to_words().is_ok());
        let shown = write_out(&key().into(), KeyTier::Write, KeyForm::Words);
        assert_eq!(shown.err().unwrap().code, ErrorCode::BadRequest);
        let good = [&["abandon"; 23][..], &["art"]].concat().join("\n");
        assert_eq!(problem(&good), KeyProblem::NeedsNewerRelease);
    }

    #[test]
    fn what_becomes_of_the_files_depends_on_the_key() {
        for (joining, kind, says) in [
            (None, ConsequenceKind::FilesShared, "becomes"),
            (Some(Tier::Write), ConsequenceKind::FilesMerged, "merged"),
            (Some(Tier::Read), ConsequenceKind::FilesKept, "device's own"),
            (Some(Tier::Sealed), ConsequenceKind::FilesIgnored, "alone"),
        ] {
            let consequence = files_there(joining, 37, false);
            assert_eq!(consequence.kind, kind);
            assert_eq!(consequence.files, Some(37));
            assert!(consequence.message.contains(says), "{consequence:?}");
            assert!(consequence.message.contains("37 files"));
        }
        assert!(files_there(None, 1, false).message.contains("1 file in"));
        // What is not known is not given as a number.
        for files in [0, 9] {
            assert_eq!(files_there(None, files, true).files, None);
        }
        assert!(files_there(None, 9, true).message.contains("at least 9"));
        assert!(files_there(None, 0, true).message.contains("cannot look"));
    }
}
