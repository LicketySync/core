// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Errors (section 4.1). No error repeats a key, code, token or passphrase.

use std::fmt;

use crate::folders::{Consequence, FolderRef};
use crate::settings::SettingId;

/// Declares the codes with everything a client is told of each, so that no
/// code can lack a status or its words.
macro_rules! error_codes {
    ($(
        $(#[doc = $doc:expr])*
        $variant:ident = $code:literal, $status:literal, $page:expr, $message:literal, $fix:literal;
    )+) => {
        words! {
            /// What went wrong with a request.
            pub enum ErrorCode {
                $($(#[doc = $doc])* $variant = $code,)+
            }
        }

        impl ErrorCode {
            /// The HTTP status it comes with.
            #[must_use]
            pub const fn status(self) -> u16 {
                match self {
                    $(Self::$variant => $status,)+
                    Self::Other => 500,
                }
            }

            /// What happened.
            #[must_use]
            pub const fn message(self) -> &'static str {
                match self {
                    $(Self::$variant => $message,)+
                    Self::Other => "Something went wrong.",
                }
            }

            /// What to do.
            #[must_use]
            pub const fn fix(self) -> &'static str {
                match self {
                    $(Self::$variant => $fix,)+
                    Self::Other => "Update LicketySync, then try again.",
                }
            }

            /// The Troubleshooting page that explains more, if there is one.
            #[must_use]
            pub const fn page(self) -> Option<&'static str> {
                match self {
                    $(Self::$variant => $page,)+
                    Self::Other => None,
                }
            }
        }
    };
}

error_codes! {
    /// The request does not fit the API.
    BadRequest = "bad-request", 400, None,
        "LicketySync did not understand the request.",
        "Update LicketySync, then try again.";
    /// The key, words or link is not one; `details.reason` says why.
    BadKey = "bad-key", 400, Some("bad-key"),
        "That is not a working folder key.",
        "Copy the whole key again from the device that has the folder.";
    /// The directory cannot be a folder.
    BadPath = "bad-path", 400, Some("bad-path"),
        "This place cannot be used for a folder.",
        "Choose another place.";
    /// A setting cannot have this value.
    BadSetting = "bad-setting", 400, None,
        "A setting cannot have that value, so nothing was changed.",
        "Check the values and apply them again.";
    /// A missing, wrong or expired token or code, or an unknown session.
    SignedOut = "signed-out", 401, Some("signed-out"),
        "You are signed out.",
        "Open LicketySync again from the application menu, or run \"licketysync open\".";
    /// The wrong Host, Origin or Sec-Fetch-Site.
    WrongOrigin = "wrong-origin", 403, None,
        "This request came from somewhere else than LicketySync's own page, so it was refused.",
        "Open LicketySync from the application menu, or run \"licketysync open\".";
    /// A route of the other listener.
    NotAllowedHere = "not-allowed-here", 403, None,
        "This cannot be done from here.",
        "Use the \"licketysync\" command in a terminal.";
    /// Only the command line may do this.
    NeedsCommandLine = "needs-command-line", 403, Some("needs-command-line"),
        "For your safety, this can only be done from the command line.",
        "Run the \"licketysync\" command in a terminal.";
    /// A write key needs a prompt or a passphrase, and there is neither.
    NeedsProtection = "needs-protection", 403, Some("needs-protection"),
        "This key gives full control of the folder, and this computer has no way yet to check that it is you who asks.",
        "Set a passphrase with \"licketysync key passphrase\", then try again.";
    /// The passphrase is wrong.
    WrongPassphrase = "wrong-passphrase", 403, None,
        "That passphrase is not right.",
        "Try again.";
    /// The prompt was refused or timed out.
    PromptRefused = "prompt-refused", 403, None,
        "The key was not shown, because the check that it is you was cancelled or took too long.",
        "Wait a few seconds, then try again.";
    /// There is no such thing.
    NotFound = "not-found", 404, None,
        "That is not here any more.",
        "Go back and look at the list again.";
    /// The address does not take this method.
    WrongMethod = "wrong-method", 405, None,
        "LicketySync did not understand the request.",
        "Update LicketySync, then try again.";
    /// The request took too long to arrive.
    TooSlow = "too-slow", 408, None,
        "The request took too long to arrive.",
        "Try again.";
    /// The body is too large; for the headers the status is
    /// [`HEADERS_TOO_LARGE`].
    TooLarge = "too-large", 413, None,
        "That is more than LicketySync takes at once.",
        "Try again with less.";
    /// The request must be confirmed; `details` says what it does.
    ConfirmNeeded = "confirm-needed", 409, None,
        "Please check what this will do.",
        "Confirm to go on. Nothing has changed yet.";
    /// The revision is no longer current.
    ChangedElsewhere = "changed-elsewhere", 409, None,
        "These settings were changed somewhere else in the meantime, so nothing was applied.",
        "Look at the current settings, then make your change again.";
    /// The settings file has a mistake, is gone or cannot be read; the
    /// message says which.
    SettingsFile = "settings-file", 409, None,
        "The file with your settings cannot be used, so nothing was changed.",
        "Put that right, or an empty file in its place to choose again. Then try again.";
    /// Another program keeps the settings file.
    SettingsManaged = "settings-managed", 409, None,
        "Your settings are in a file that LicketySync only reads, because it is a link or cannot be written.",
        "Change them in that file. Then choose \"Check again\" in the settings, or run \"licketysync settings reload\".";
    /// The first-run setup is not answered.
    SetupUnanswered = "setup-unanswered", 409, None,
        "LicketySync first needs to know how it may connect to your other devices.",
        "Answer the setup, then add the folder.";
    /// The directory is a folder already.
    PathInUse = "path-in-use", 409, Some("path-in-use"),
        "This place already belongs to another folder.",
        "Choose another place, or unlink the other folder first.";
    /// The key's folder is here already.
    FolderExists = "folder-exists", 409, None,
        "This folder is already on this device.",
        "Open it from the list of folders.";
    /// This device's key is of a lower tier.
    KeyNotHeld = "key-not-held", 409, None,
        "This device does not have that key.",
        "Ask someone who has it to share it with you.";
    /// The key is another folder's, or no higher.
    KeyNotHigher = "key-not-higher", 409, None,
        "This key does not allow more in this folder than the one you have.",
        "Check that it is the key of this folder.";
    /// There is no key store yet.
    KeyStoreMissing = "key-store-missing", 409, Some("key-store-missing"),
        "This computer has no safe place yet to keep folder keys.",
        "Set a passphrase with \"licketysync key passphrase\", then try again.";
    /// The key store needs its passphrase, or the keyring that has its key.
    KeyStoreLocked = "key-store-locked", 409, Some("key-store-locked"),
        "Your folder keys are locked.",
        "Run \"licketysync unlock\" in a terminal, and answer if you are asked for a passphrase.";
    /// The passphrase is set, but the keyring may still have the key it replaced.
    KeyringEntryLeft = "keyring-entry-left", 409, Some("keyring-entry-left"),
        "Your passphrase is set. But this computer's keyring did not confirm that the old key to your folder keys is deleted. That key still opens older copies of them, such as those in a backup.",
        "Open your keyring app and delete the entry \"LicketySync: opens your folder keys\" if it is there.";
    /// A sealed folder has no paths to give.
    SealedFolder = "sealed-folder", 409, None,
        "This device stores the folder's files encrypted and cannot open them, so it does not know the names of its files.",
        "Look on a device that can read the folder.";
    /// The issue does not offer this action.
    NotOffered = "not-offered", 409, None,
        "That cannot be done about this issue now.",
        "Look at the issue again to see what can be done.";
    /// The program in the service's place is missing or not safe to start;
    /// the message says which.
    CannotRestart = "cannot-restart", 409, None,
        "LicketySync cannot start the program that is installed now, so it was not stopped.",
        "Install LicketySync again, then try again.";
    /// The start at sign-in cannot be turned on or off; the message says why.
    CannotStartAtSignIn = "cannot-start-at-sign-in", 409, None,
        "What starts when you sign in could not be changed.",
        "Open LicketySync yourself after you sign in.";
    /// Another prompt is open.
    PromptOpen = "prompt-open", 409, None,
        "This computer is already asking whether it is you.",
        "Answer that question first.";
    /// A limit is reached.
    TooMany = "too-many", 429, None,
        "That is too much at once.",
        "Wait a moment, then try again.";
    /// A mistake in the service.
    Internal = "internal", 500, Some("internal"),
        "Something went wrong inside LicketySync.",
        "Try again. If it happens again, restart LicketySync.";
    /// The service's own data cannot be read or saved.
    StoreFailed = "store-failed", 500, Some("store-failed"),
        "LicketySync could not read or save its own data.",
        "Check that the disk is not full, then try again.";
    /// This system cannot do it.
    NotSupported = "not-supported", 501, Some("not-supported"),
        "LicketySync cannot do this on this computer yet.",
        "Use another device for it.";
    /// The web page is not installed, or is not this version's.
    NoPage = "no-page", 501, None,
        "LicketySync's web page is missing, or is not the one made for this version.",
        "Install LicketySync again, then restart this computer. Until then, use the \"licketysync\" command in a terminal.";
    /// The service is stopping.
    Stopping = "stopping", 503, None,
        "LicketySync is shutting down.",
        "Start it again, then try again.";
}

/// The status of `too-large` when it is the headers that are.
pub const HEADERS_TOO_LARGE: u16 = 431;

words! {
    /// Why a key was refused (`keys.md` 6.1 to 6.3).
    pub enum KeyProblem {
        /// Damaged, incomplete or no key at all.
        Malformed = "malformed",
        /// Made by a later version.
        NeedsNewerRelease = "needs-newer-release",
        /// Made by another test version, which this one shares no folders with.
        TestVersion = "test-version",
        /// Not 24 words; `words` says how many.
        WordCount = "word-count",
        /// A word that is not in the list; `word` says which.
        UnknownWord = "unknown-word",
        /// The words do not belong together.
        WordChecksum = "word-checksum",
        /// A link that is not LicketySync's.
        WrongLink = "wrong-link",
    }
}

answers! {
    /// An error.
    pub struct ApiError {
        /// The code, which does not change.
        pub code: ErrorCode,
        /// What happened, in words.
        pub message: String,
        /// What to do, in words.
        pub fix: String,
        /// The Troubleshooting page, if there is one.
        pub page: Option<String>,
        /// What the code's own words leave out.
        pub details: Box<Details>,
    }

    /// What an error adds to its code. Each field is for the codes it names.
    #[derive(Default)]
    pub struct Details {
        /// `bad-key`: why.
        pub reason: Option<KeyProblem>,
        /// `bad-key`: how many words there were.
        pub words: Option<u64>,
        /// `bad-key`: the first wrong word's place, from 1.
        pub word: Option<u64>,
        /// `bad-setting`: which setting.
        pub setting: Option<SettingId>,
        /// `folder-exists` and `path-in-use`: the folder.
        pub r#ref: Option<FolderRef>,
        /// `needs-command-line`: the command to run.
        pub command: Option<String>,
        /// `confirm-needed`: what the request will do.
        pub consequences: Option<Vec<Consequence>>,
        /// `confirm-needed`: what to add to the body to go on.
        pub confirm: Option<String>,
    }
}

impl ApiError {
    /// The code in its own words, with no details.
    #[must_use]
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            message: code.message().to_owned(),
            fix: code.fix().to_owned(),
            page: code.page().map(str::to_owned),
            details: Box::default(),
        }
    }

    /// The code with words of its case.
    #[must_use]
    pub fn in_words(code: ErrorCode, message: &str, fix: &str) -> Self {
        let mut error = Self::new(code);
        message.clone_into(&mut error.message);
        fix.clone_into(&mut error.fix);
        error
    }

    /// A `bad-key` answer in the words of its reason, which may add `words` or
    /// `word` to the details.
    #[must_use]
    pub fn bad_key(problem: KeyProblem) -> Self {
        let mut error = Self::new(ErrorCode::BadKey);
        problem.message().clone_into(&mut error.message);
        problem.fix().clone_into(&mut error.fix);
        error.details.reason = Some(problem);
        error
    }

    /// `too-many` for the limit on folders, where waiting does not help.
    #[must_use]
    pub fn too_many_folders() -> Self {
        let mut error = Self::new(ErrorCode::TooMany);
        "This device has as many folders as it can take.".clone_into(&mut error.message);
        "Unlink a folder you no longer need, then try again.".clone_into(&mut error.fix);
        error
    }

    /// `key-store-locked` when the computer's keyring holds the key and is
    /// locked itself.
    #[must_use]
    pub fn platform_keys_locked() -> Self {
        Self::in_words(
            ErrorCode::KeyStoreLocked,
            "Your folder keys are locked, because this computer's keyring, where it keeps your \
             passwords, is locked or not running.",
            "Run \"licketysync unlock\" in a terminal of your desktop, and the keyring asks you. \
             Or unlock the keyring in its own app.",
        )
    }

    /// `key-store-locked` when the keyring is open but has no key that fits.
    #[must_use]
    pub fn platform_keys_lost() -> Self {
        Self::in_words(
            ErrorCode::KeyStoreLocked,
            "This computer's keyring no longer has what opens your folder keys. That happens \
             when the keyring was reset, your files came from another computer, or the file \
             \"keys\" is a copy from before you set a passphrase.",
            "Restore the keyring from a backup. Or move the file \"keys\" out of LicketySync's \
             data folder, restart LicketySync, and add each folder again with its key from \
             another device.",
        )
    }

    /// `needs-protection` on Linux without the installed package (section 5).
    #[must_use]
    pub fn needs_package() -> Self {
        let mut error = Self::new(ErrorCode::NeedsProtection);
        "The better way: install LicketySync from its package for your system, so that this \
         computer can ask for your password. Or set a passphrase with \"licketysync key \
         passphrase\", then try again."
            .clone_into(&mut error.fix);
        error
    }

    /// A `confirm-needed` answer (section 4, "Confirming").
    #[must_use]
    pub fn confirm_needed(consequences: Vec<Consequence>, confirm: String) -> Self {
        let mut error = Self::new(ErrorCode::ConfirmNeeded);
        error.details.consequences = Some(consequences);
        error.details.confirm = Some(confirm);
        error
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.message, self.fix)
    }
}

impl std::error::Error for ApiError {}
