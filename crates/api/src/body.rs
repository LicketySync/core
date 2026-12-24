// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bodies as bytes. The service, the command line and the page all read and
//! write them here, so that no secret stays behind in a buffer or an error
//! (section 4, "Logs"; TM-6).

use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::ErrorCode;

/// A body as JSON, in a buffer that is wiped on drop and was never moved: its
/// size is counted first, since a buffer that grows leaves copies behind.
///
/// # Errors
///
/// `internal`, when the type cannot be JSON, which none of the API's is.
pub fn write<T: Serialize + ?Sized>(body: &T) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    let mut size = Size(0);
    serde_json::to_writer(&mut size, body).map_err(|_| ErrorCode::Internal)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer(&mut *bytes, body).map_err(|_| ErrorCode::Internal)?;
    Ok(bytes)
}

/// Reads a body. The buffer it came in is the caller's to wipe.
///
/// # Errors
///
/// `bad-request`, and nothing of why: serde's own text repeats names and
/// values of the body, which may be a key in the wrong place.
pub fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ErrorCode> {
    serde_json::from_slice(bytes).map_err(|_| ErrorCode::BadRequest)
}

/// Counts what is written to it, and keeps none of it.
struct Size(usize);

impl io::Write for Size {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
