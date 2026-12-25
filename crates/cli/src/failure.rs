// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Why a command did not do what it was asked, and the exit code that says so.

use std::fmt;
use std::io;

use licketysync_api::{ApiError, ErrorCode, body};
use zeroize::Zeroizing;

/// The exit code of [`Failure::OtherRuns`].
pub(crate) const OTHER_RUNS: u8 = 4;

/// Why a command ended without doing its work.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Nothing answers where the service should be: exit code 3.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "the service does not run there yet")
    )]
    NotRunning,
    /// The service said no.
    Refused {
        /// Its error.
        error: Box<ApiError>,
        /// The same as it came, for `--json`.
        raw: Zeroizing<Vec<u8>>,
    },
    /// Something else, in words.
    Said(String),
    /// The terminal or the files of the service could not be used.
    Io(io::Error),
    /// The service's connection ended before the answer.
    Broken,
    /// The command did its work and found issues, which it has shown.
    Found,
    /// The service that `open` started ended because another one runs or
    /// starts: exit code 4, which only `open` sees.
    OtherRuns,
}

impl Failure {
    /// Whether the service was on its way out as this came.
    pub(crate) fn is_ending(&self) -> bool {
        match self {
            Self::Broken => true,
            Self::Refused { error, .. } => error.code == ErrorCode::Stopping,
            _ => false,
        }
    }

    /// The exit code. A command that cannot be understood never gets here:
    /// its exit code is 2.
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::NotRunning => 3,
            Self::OtherRuns => OTHER_RUNS,
            _ => 1,
        }
    }

    /// A failure in words.
    pub(crate) fn said(text: impl Into<String>) -> Self {
        Self::Said(text.into())
    }

    /// The error the service would answer.
    pub(crate) fn refused(code: ErrorCode) -> Self {
        let error = ApiError::new(code);
        let raw = body::write(&error).unwrap_or_default();
        let error = Box::new(error);
        Self::Refused { error, raw }
    }

    /// Whether whoever read what this program prints has gone, as `head` does
    /// after its last line. That is nothing to complain about.
    pub(crate) fn is_unheard(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::BrokenPipe)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Said(text) => f.write_str(text),
            Self::NotRunning => f.write_str(
                "LicketySync is not running. Start it with \"licketysync open\", \
                 or with \"licketysync serve\" on a computer without a screen.",
            ),
            Self::Refused { error, .. } => {
                f.write_str(&error.message)?;
                let details = &error.details;
                if let Some(words) = details.words {
                    write!(f, " You gave {words}.")?;
                }
                if let Some(word) = details.word {
                    write!(f, " It is word {word}.")?;
                }
                write!(f, " {}", error.fix)
            }
            Self::Io(error) => write!(f, "Something went wrong on this computer: {error}."),
            Self::Broken => f.write_str(
                "LicketySync stopped answering. Look whether it still runs, then try again.",
            ),
            Self::Found => Ok(()),
            Self::OtherRuns => f.write_str("LicketySync is already running."),
        }
    }
}
