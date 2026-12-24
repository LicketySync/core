// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The calls themselves. Every handle comes from a borrow or an owner of
//! std's, so it is open for the call; every buffer is a live one of this
//! module's, passed with its own length.

#![allow(
    unsafe_code,
    reason = "a platform-FFI crate's calls (threat-model.md TM-7)"
)]

use std::ffi::{OsString, c_void};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_DELETE_PENDING, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES,
    ERROR_SHARING_VIOLATION, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
    RtlNtStatusToDosError, STATUS_DELETE_PENDING, STATUS_OPLOCK_BREAK_IN_PROGRESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity,
    TOKEN_QUERY, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_ID_INFO,
    FILE_INFO_BY_HANDLE_CLASS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE, FileAttributeTagInfo, FileBasicInfo,
    FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdInfo, FileStandardInfo,
    GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::layout::{Kind, NAME_AT, NAME_LENGTH_AT, Stat, is_one_name, listed};
use crate::security::{Private, Sid};

// What `layout` reads by offset is where Windows' declaration has it.
const _: () = assert!(offset_of!(FILE_FULL_DIR_INFO, FileNameLength) == NAME_LENGTH_AT);
const _: () = assert!(offset_of!(FILE_FULL_DIR_INFO, FileName) == NAME_AT);

/// What an open file is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// To look at it: what it is, not what it holds. Never refused because
    /// another program has it open.
    Look,
    /// To read it: a file's content.
    Read,
    /// To list it and open names in it: a directory, and nothing else.
    Enter,
    /// To read and write who may use it.
    Restrict,
}

impl Access {
    /// The rights it asks for, for std's `access_mode`.
    #[must_use]
    pub const fn rights(self) -> FILE_ACCESS_RIGHTS {
        SYNCHRONIZE
            | FILE_READ_ATTRIBUTES
            | match self {
                Self::Look => 0,
                Self::Read => FILE_GENERIC_READ,
                Self::Enter => FILE_GENERIC_READ | FILE_TRAVERSE,
                Self::Restrict => READ_CONTROL | WRITE_DAC,
            }
    }

    const fn options(self) -> NTCREATEFILE_CREATE_OPTIONS {
        match self {
            Self::Enter => FILE_DIRECTORY_FILE,
            Self::Look | Self::Read | Self::Restrict => 0,
        }
    }
}

/// Every other program may read, write, rename and remove what is open here,
/// as on Unix.
const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Opens `name`, one name in the directory `at`: never a path, and never
/// what a symbolic link or another reparse point stands for, but the link
/// itself. Where `at` was itself turned into a junction since it was opened,
/// the open is refused. It never waits for a program that was promised to
/// be asked first (an oplock): that is a sharing violation, and the program
/// has been asked by the time of the next attempt.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, or the system's refusal.
pub fn open(at: BorrowedHandle<'_>, name: &str, access: Access) -> io::Result<OwnedHandle> {
    if !is_one_name(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    call(at, name, access, FILE_OPEN, None)
}

/// Makes the directory `name` in the directory `at`, for `security`'s
/// user alone, or as `at` says, and opens it to enter.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, `AlreadyExists` when anything
/// has it, or the system's refusal.
pub fn create_dir(
    at: BorrowedHandle<'_>,
    name: &str,
    security: Option<&Private>,
) -> io::Result<OwnedHandle> {
    if !is_one_name(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    call(at, name, Access::Enter, FILE_CREATE, security)
}

/// Opens the file `file` once more, whatever its name leads to now, for
/// another `access`, or for a place of its own in a directory's listing, which
/// a duplicate of the handle would share.
///
/// # Errors
/// The system's refusal.
pub fn reopen(file: BorrowedHandle<'_>, access: Access) -> io::Result<OwnedHandle> {
    call(file, "", access, FILE_OPEN, None)
}

fn call(
    at: BorrowedHandle<'_>,
    name: &str,
    access: Access,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    security: Option<&Private>,
) -> io::Result<OwnedHandle> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(units.len() * size_of::<u16>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    // The system reads a descriptor's fields in place, so it must be aligned
    // as they are.
    let security = security.map(|s| aligned(s.as_bytes()));
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: size(size_of::<OBJECT_ATTRIBUTES>())?,
        RootDirectory: at.as_raw_handle(),
        ObjectName: &raw const object_name,
        // The flag refuses to go through a reparse point, `at` included, where
        // FILE_OPEN_REPARSE_POINT speaks of the last name alone. Windows 10
        // before 1607 does not know it, and refuses every call.
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.as_ref().map_or(ptr::null(), |s| s.as_ptr().cast()),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: `object`, the name and the descriptor it points to, `handle`
    // and `io` all outlive the call, which is synchronous; `at` is an open
    // handle; and the descriptor is one `security` wrote, whole.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access.rights(),
            &raw const object,
            &raw mut io,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE,
            disposition,
            access.options()
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_COMPLETE_IF_OPLOCKED,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(refusal(status));
    }
    // SAFETY: the call succeeded, so `handle` is an open handle that nothing
    // else owns.
    let file = unsafe { OwnedHandle::from_raw_handle(handle) };
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        // Open, but its first read would wait for the other program.
        return Err(io::Error::from_raw_os_error(
            ERROR_SHARING_VIOLATION.cast_signed(),
        ));
    }
    Ok(file)
}

/// What a refusal of the native interface means in std's terms.
fn refusal(status: NTSTATUS) -> io::Error {
    let code = if status == STATUS_DELETE_PENDING {
        // The table below calls it a denied access.
        ERROR_DELETE_PENDING
    } else {
        // SAFETY: a table look-up; every status is a valid argument.
        unsafe { RtlNtStatusToDosError(status) }
    };
    io::Error::from_raw_os_error(code.cast_signed())
}

/// `bytes`, aligned to eight bytes and padded to a multiple of them.
fn aligned(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(size_of::<u64>())
        .map(|chunk| {
            let mut word = [0; size_of::<u64>()];
            for (to, from) in word.iter_mut().zip(chunk) {
                *to = *from;
            }
            u64::from_ne_bytes(word)
        })
        .collect()
}

/// The bytes of `words`.
fn bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

fn size(n: usize) -> io::Result<u32> {
    u32::try_from(n).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// A type `GetFileInformationByHandleEx` fills in, and the class that asks
/// for it.
///
/// # Safety
/// `CLASS` must fill in this type, and every bit pattern must be a value of
/// it.
unsafe trait Info: Default {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS;
}
// SAFETY: the class and the type Windows documents for it, of integers only;
// likewise the three below.
unsafe impl Info for FILE_BASIC_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileBasicInfo;
}
// SAFETY: as above.
unsafe impl Info for FILE_STANDARD_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileStandardInfo;
}
// SAFETY: as above.
unsafe impl Info for FILE_ATTRIBUTE_TAG_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileAttributeTagInfo;
}
// SAFETY: as above.
unsafe impl Info for FILE_ID_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileIdInfo;
}

fn info<T: Info>(file: BorrowedHandle<'_>) -> io::Result<T> {
    let mut info = T::default();
    let length = size(size_of::<T>())?;
    // SAFETY: `file` is open, and `info` is a live `T`, which `Info` promises
    // this class fills in, of the length given.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            T::CLASS,
            (&raw mut info).cast::<c_void>(),
            length,
        )
    };
    done_or_error(done).map(|()| info)
}

fn done_or_error(done: i32) -> io::Result<()> {
    if done == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// What the open file `file` is.
///
/// # Errors
/// The system's refusal; a file system that gives its files no 128-bit
/// identity (FAT) refuses.
pub fn stat(file: BorrowedHandle<'_>) -> io::Result<Stat> {
    let basic: FILE_BASIC_INFO = info(file)?;
    let tag = if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        0
    } else {
        info::<FILE_ATTRIBUTE_TAG_INFO>(file)?.ReparseTag
    };
    let standard: FILE_STANDARD_INFO = info(file)?;
    let id: FILE_ID_INFO = info(file)?;
    Ok(Stat {
        kind: Kind::of(basic.FileAttributes, tag),
        volume: id.VolumeSerialNumber,
        id: u128::from_le_bytes(id.FileId.Identifier),
        size: u64::try_from(standard.EndOfFile)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        created: basic.CreationTime,
        written: basic.LastWriteTime,
        changed: basic.ChangeTime,
        links: standard.NumberOfLinks,
        removed: standard.DeletePending != 0,
    })
}

/// The next names in the listing of `dir`, a handle from [`reopen`], or, for
/// its `first` names, from the start; without `.` and `..`, so perhaps none.
/// `None` at the end. A name is UTF-8 unless it holds half a surrogate pair,
/// which is then not.
///
/// # Errors
/// The system's refusal.
pub fn names(dir: BorrowedHandle<'_>, first: bool) -> io::Result<Option<Vec<Vec<u8>>>> {
    // 64 KiB: a longer one is refused by some network file systems.
    let mut buffer = vec![0_u64; 64 * 1024 / size_of::<u64>()];
    let class = if first {
        FileFullDirectoryRestartInfo
    } else {
        FileFullDirectoryInfo
    };
    let length = size(size_of_val(buffer.as_slice()))?;
    // SAFETY: `dir` is open, and `buffer` is live, aligned as the entries
    // are, and of the length given; any bytes are values of `u64`.
    let done = unsafe {
        GetFileInformationByHandleEx(
            dir.as_raw_handle(),
            class,
            buffer.as_mut_ptr().cast(),
            length,
        )
    };
    if let Err(e) = done_or_error(done) {
        let code = e.raw_os_error().map(i32::cast_unsigned);
        // A directory that lists neither `.` nor `..` (a volume's root) says
        // that nothing was found when it is empty; a volume that went away may
        // say so too, but answers nothing else.
        let empty = first && code == Some(ERROR_FILE_NOT_FOUND) && stat(dir).is_ok();
        let end = code == Some(ERROR_NO_MORE_FILES) || empty;
        return if end { Ok(None) } else { Err(e) };
    }
    let names = listed(&bytes(&buffer)).ok_or(io::ErrorKind::InvalidData)?;
    Ok(Some(
        names
            .iter()
            .map(|name| OsString::from_wide(name).into_encoded_bytes())
            .filter(|name| name != b"." && name != b"..")
            .collect(),
    ))
}

/// The user this process runs as.
///
/// # Errors
/// The system's refusal.
pub fn user() -> io::Result<Sid> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: no arguments; the handle it gives is a constant that needs no
    // closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is this process, and `token` is live.
    let done = unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) };
    done_or_error(done)?;
    // SAFETY: the call succeeded, so `token` is an open handle that nothing
    // else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let filled = grown(|buffer, length, needed| {
        // SAFETY: `token` is open, and `grown` gives a live buffer of the
        // length it says, and a live place for the length needed.
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buffer, length, needed) }
    })?;
    // A TOKEN_USER: a pointer to an identifier in the same buffer, and its
    // attributes; the identifier follows them.
    let whole = bytes(&filled);
    let start = filled.as_ptr().addr();
    filled
        .first()
        .and_then(|&sid| usize::try_from(sid).ok()?.checked_sub(start))
        .and_then(|at| Sid::at_start_of(whole.get(at..)?))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// A buffer `fill` filled, grown to the length it asks for. `fill` is given
/// the buffer, its length in bytes and where to write the length needed.
fn grown(fill: impl Fn(*mut c_void, u32, *mut u32) -> i32) -> io::Result<Vec<u64>> {
    let mut buffer = vec![0_u64; 32];
    loop {
        let length = size(size_of_val(buffer.as_slice()))?;
        let mut needed = 0;
        let done = fill(buffer.as_mut_ptr().cast(), length, &raw mut needed);
        match done_or_error(done) {
            Ok(()) => return Ok(buffer),
            Err(e)
                if e.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
                    && needed > length =>
            {
                let words = usize::try_from(needed).map_err(|_| io::ErrorKind::InvalidData)?;
                buffer = vec![0; words.div_ceil(size_of::<u64>())];
            }
            Err(e) => return Err(e),
        }
    }
}

/// Who owns the open file `file` and who may use it: a self-relative security
/// descriptor, for [`crate::security`] to read. It needs a handle opened to
/// read, enter or restrict.
///
/// # Errors
/// The system's refusal.
pub fn descriptor(file: BorrowedHandle<'_>) -> io::Result<Vec<u8>> {
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let filled = grown(|buffer, length, needed| {
        // SAFETY: `file` is open, and `grown` gives a live buffer of the
        // length it says, and a live place for the length needed.
        unsafe { GetKernelObjectSecurity(file.as_raw_handle(), what, buffer, length, needed) }
    })?;
    Ok(bytes(&filled))
}

/// Lets no one but `security`'s user (and the system and administrators) use
/// the open file `file`, opened to restrict it, whatever the directory above
/// it says now or later. Its owner stays, and so does what is in it.
///
/// # Errors
/// The system's refusal.
pub fn restrict(file: BorrowedHandle<'_>, security: &Private) -> io::Result<()> {
    let mut security = aligned(security.as_bytes());
    let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: `file` is open, and `security` is live, aligned and a whole
    // descriptor of `security`'s, which the call only reads.
    let done = unsafe {
        SetKernelObjectSecurity(file.as_raw_handle(), what, security.as_mut_ptr().cast())
    };
    done_or_error(done)
}

#[cfg(test)]
mod tests;
