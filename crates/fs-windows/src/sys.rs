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
use std::os::windows::io::{
    AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle,
};
use std::ptr;
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_INFORMATION_CLASS,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_THROUGH,
    FileFsDeviceInformation, FileFullDirectoryInformation, FileRenameInformation,
    FileRenameInformationEx, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile, NtQueryDirectoryFile, NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    ERROR_DELETE_PENDING, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
    ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, ERROR_OPERATION_ABORTED,
    ERROR_SHARING_VIOLATION, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
    RtlNtStatusToDosError, STATUS_DELETE_PENDING, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
    STATUS_OPLOCK_BREAK_IN_PROGRESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    CreatePrivateObjectSecurityEx, DACL_SECURITY_INFORMATION, DestroyPrivateObjectSecurity,
    GENERIC_MAPPING, GetKernelObjectSecurity, GetSecurityDescriptorLength, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SEF_DACL_AUTO_INHERIT, SetKernelObjectSecurity, TOKEN_QUERY, TokenUser,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FULL_DIR_INFO, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
    FILE_INFO_BY_HANDLE_CLASS, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdInfo,
    FileStandardInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
    VOLUME_NAME_NONE, WRITE_DAC,
};
use windows_sys::Win32::System::IO::{CancelSynchronousIo, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::layout::{
    KEPT_ATTRIBUTES, Kind, NAME_AT, NAME_LENGTH_AT, READ_ONLY, RENAME_NAME_AT,
    RENAME_NAME_LENGTH_AT, RENAME_ROOT_AT, Stat, TO_BACK_UP, is_one_name, listed, opened_by,
    rename_to, same_but_for_case,
};
use crate::security::{Descriptor, Sid};

// What `layout` reads by offset is where Windows' declaration has it.
const _: () = assert!(offset_of!(FILE_FULL_DIR_INFO, FileNameLength) == NAME_LENGTH_AT);
const _: () = assert!(offset_of!(FILE_FULL_DIR_INFO, FileName) == NAME_AT);
// And what it writes.
const _: () = assert!(offset_of!(FILE_RENAME_INFORMATION, RootDirectory) == RENAME_ROOT_AT);
const _: () = assert!(offset_of!(FILE_RENAME_INFORMATION, FileNameLength) == RENAME_NAME_LENGTH_AT);
const _: () = assert!(offset_of!(FILE_RENAME_INFORMATION, FileName) == RENAME_NAME_AT);

/// What an open file is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// To look at it: what it is, not what it holds. Never refused because
    /// another program has it open.
    Look,
    /// To read it: a file's content.
    Read,
    /// To read it with no one writing to it: refused while any program has it
    /// open to write.
    ReadStill,
    /// To list it and open names in it: a directory, and nothing else.
    Enter,
    /// To read who may use it.
    Ask,
    /// To read and write who may use it.
    Restrict,
    /// To move or remove it, each on the disk once the call returns: the
    /// handle is one that writes through, which holds for a change of name
    /// too.
    Change,
    /// To wait until what was written to it is on the disk; for a directory,
    /// the names in it.
    Flush,
    /// To set its attributes.
    Mark,
    /// To write a file just made, and say what it is and who may use it. It has
    /// the right to remove it too, so that until it is closed no other program
    /// can open the file without letting others move and remove it.
    Write,
}

impl Access {
    /// The rights it asks for, for std's `access_mode`.
    #[must_use]
    pub const fn rights(self) -> FILE_ACCESS_RIGHTS {
        SYNCHRONIZE
            | FILE_READ_ATTRIBUTES
            | match self {
                Self::Look => 0,
                Self::Read | Self::ReadStill => FILE_GENERIC_READ,
                Self::Enter => FILE_GENERIC_READ | FILE_TRAVERSE,
                Self::Ask => READ_CONTROL,
                Self::Restrict => READ_CONTROL | WRITE_DAC,
                Self::Change => DELETE,
                Self::Flush => FILE_WRITE_DATA,
                Self::Mark => FILE_WRITE_ATTRIBUTES,
                Self::Write => FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC | DELETE,
            }
    }

    const fn options(self) -> NTCREATEFILE_CREATE_OPTIONS {
        match self {
            Self::Enter => FILE_DIRECTORY_FILE,
            Self::Write => FILE_NON_DIRECTORY_FILE,
            Self::Change => FILE_WRITE_THROUGH,
            Self::Look
            | Self::Read
            | Self::ReadStill
            | Self::Ask
            | Self::Restrict
            | Self::Flush
            | Self::Mark => 0,
        }
    }
}

/// Every other program may read, write, rename and remove what is open here,
/// as on Unix.
const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// No other program may write it while it is open here: for a file made here,
/// whomever its list lets in by then, and to know that no one does.
const SHARE_STILL: u32 = FILE_SHARE_READ | FILE_SHARE_DELETE;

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
    one_name(name)?;
    call(at, name, access, FILE_OPEN, None)
}

/// Makes the directory `name` in the directory `at`, for whom `security`
/// lets in, or as `at` says, and opens it to enter.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, `AlreadyExists` when anything
/// has it, or the system's refusal.
pub fn create_dir(
    at: BorrowedHandle<'_>,
    name: &str,
    security: Option<&Descriptor>,
) -> io::Result<OwnedHandle> {
    one_name(name)?;
    call(at, name, Access::Enter, FILE_CREATE, security)
}

/// Makes the file `name` in the directory `at`, for whom `security` lets in,
/// and opens it to write, which no one else may until it is closed.
///
/// # Errors
/// As [`create_dir`]'s.
pub fn create_file(
    at: BorrowedHandle<'_>,
    name: &str,
    security: &Descriptor,
) -> io::Result<OwnedHandle> {
    one_name(name)?;
    call(at, name, Access::Write, FILE_CREATE, Some(security)).map_err(|e| {
        // What the system says when a directory has the name.
        let refused = e.kind() == io::ErrorKind::PermissionDenied;
        if refused && open(at, name, Access::Look).is_ok() {
            io::ErrorKind::AlreadyExists.into()
        } else {
            e
        }
    })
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
    security: Option<&Descriptor>,
) -> io::Result<OwnedHandle> {
    let share = match access {
        Access::Write | Access::ReadStill => SHARE_STILL,
        _ => SHARE,
    };
    let options = access.options() | FILE_SYNCHRONOUS_IO_NONALERT;
    native_open(
        at,
        name,
        (access.rights(), share, options),
        disposition,
        security,
    )
}

/// Opens or makes `name` in `at`, or `at` itself once more for an empty name,
/// with the rights, the sharing and the options given.
fn native_open(
    at: BorrowedHandle<'_>,
    name: &str,
    (rights, share, options): (FILE_ACCESS_RIGHTS, u32, NTCREATEFILE_CREATE_OPTIONS),
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    security: Option<&Descriptor>,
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
    // handle; and a `Descriptor` is whole.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            rights,
            &raw const object,
            &raw mut io,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED,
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
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS && disposition != FILE_CREATE {
        // Open, but its first read would wait for the other program. One just
        // made has no other program, and an error would leave it behind.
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
        attributes: basic.FileAttributes & KEPT_ATTRIBUTES,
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

/// The user this process runs as, which it asks once.
///
/// # Errors
/// The system's refusal.
pub fn user() -> io::Result<Sid> {
    static USER: OnceLock<Sid> = OnceLock::new();
    if let Some(user) = USER.get() {
        return Ok(user.clone());
    }
    let user = ask_user()?;
    Ok(USER.get_or_init(|| user).clone())
}

fn ask_user() -> io::Result<Sid> {
    let token = token()?;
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

/// What this process may do, to ask about it.
fn token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: no arguments; the handle it gives is a constant that needs no
    // closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is this process, and `token` is live.
    let done = unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) };
    done_or_error(done)?;
    // SAFETY: the call succeeded, so `token` is an open handle that nothing
    // else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Refuses what is not one name: the system would read a path in it.
fn one_name(name: &str) -> io::Result<()> {
    if is_one_name(name) {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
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

/// Who owns the open file `file` and who may use it. It needs a handle opened
/// to read, enter, ask or restrict.
///
/// # Errors
/// The system's refusal.
pub fn descriptor(file: BorrowedHandle<'_>) -> io::Result<Descriptor> {
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let filled = grown(|buffer, length, needed| {
        // SAFETY: `file` is open, and `grown` gives a live buffer of the
        // length it says, and a live place for the length needed.
        unsafe { GetKernelObjectSecurity(file.as_raw_handle(), what, buffer, length, needed) }
    })?;
    // A network's server may have written it.
    Descriptor::whole(bytes(&filled)).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Lets those use the open file `file`, opened to restrict or write it, whom
/// `security` lets in, and no one else; where `security` is private, whatever
/// the directory above it says now or later. Its owner stays, and so does what
/// is in it.
///
/// # Errors
/// The system's refusal, and as [`rename`] when a program asked to be told first
/// and does not answer.
pub fn restrict(file: BorrowedHandle<'_>, security: &Descriptor) -> io::Result<()> {
    let what = DACL_SECURITY_INFORMATION
        | if security.is_protected() {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    let mut security = aligned(&security.to_give());
    let patience = patience(&[file]);
    let file = file.try_clone_to_owned()?;
    in_time(patience, move || {
        // SAFETY: `file` is open, and `security` is live, aligned and a whole
        // descriptor, which the call only reads.
        let done = unsafe {
            SetKernelObjectSecurity(file.as_raw_handle(), what, security.as_mut_ptr().cast())
        };
        done_or_error(done)
    })
}

/// Whom the system would let use a file, or a `directory`, made in the
/// directory that `above` describes, its entries marked as from there only if
/// the system would mark them.
///
/// # Errors
/// The system's refusal.
pub fn passed_on(above: &Descriptor, directory: bool) -> io::Result<Descriptor> {
    // Without `SEF_DACL_AUTO_INHERIT` the entries still come from `above`, since
    // no other descriptor is given: only their marks differ.
    let marks = if above.is_marked() {
        SEF_DACL_AUTO_INHERIT
    } else {
        0
    };
    let mut above = aligned(above.as_bytes());
    let token = token()?;
    let rights = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut made: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `above` is live, aligned and a whole descriptor, which the call
    // only reads; `token` is open; `rights` and `made` are live.
    let done = unsafe {
        CreatePrivateObjectSecurityEx(
            above.as_mut_ptr().cast(),
            ptr::null_mut(),
            &raw mut made,
            ptr::null(),
            i32::from(directory),
            marks,
            token.as_raw_handle(),
            &raw const rights,
        )
    };
    done_or_error(done)?;
    // SAFETY: `made` is a descriptor that the call above made.
    let length = unsafe { GetSecurityDescriptorLength(made) };
    let length = usize::try_from(length).unwrap_or(0);
    // SAFETY: it is one block, self-relative, of that length, and lives until
    // it is freed below.
    let whole = unsafe { std::slice::from_raw_parts(made.cast::<u8>(), length) }.to_vec();
    // SAFETY: `made` came from the call that this one frees after, and is not
    // used again.
    let freed = unsafe { DestroyPrivateObjectSecurity(&raw const made) };
    done_or_error(freed)?;
    Descriptor::whole(whole).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The least that a move, a removal or a change of who may use a file waits for
/// a program that asked to be told first (an oplock on the file's handles);
/// [`patience`] adds to it. One that means to get out of the way does so at once.
const PATIENCE: Duration = Duration::from_secs(1);

/// What a file's depth adds to [`PATIENCE`], for each directory above it. The
/// deeper it is, the longer the system takes, or a virus scanner within it: a move
/// to 2,047 directories down took 0.7 to 1.2 s on GitHub's machines. One that is
/// ended for that never succeeds, however often it is tried. Longer than four
/// times that would let a program that never answers stop a folder for too long.
const PATIENCE_A_LEVEL: Duration = Duration::from_millis(2);

/// How long a change of `files`, or a move from the first to the second, may take.
fn patience(files: &[BorrowedHandle<'_>]) -> Duration {
    let levels = |file: &BorrowedHandle<'_>| {
        // Where the system tells no path, there is no depth to add.
        let path = whereabouts(*file).unwrap_or_default();
        path.iter()
            .filter(|&&unit| unit == u16::from(b'\\'))
            .count()
    };
    let levels = u32::try_from(files.iter().map(levels).sum::<usize>()).unwrap_or(u32::MAX);
    PATIENCE.saturating_add(PATIENCE_A_LEVEL.saturating_mul(levels))
}

/// How long until a call that was told to end is told again.
const AGAIN: Duration = Duration::from_millis(20);

/// Does `call`, one call to the system, but ends it when it takes longer than
/// `patience`: anyone who may open a file could have it wait for good. That is a
/// sharing violation, as in [`open`]. It has a thread of its own, since ending a
/// thread's call would else end its next one if the first was done by then.
fn in_time(
    patience: Duration,
    call: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let (tell, told) = mpsc::sync_channel(1);
    let caller = thread::Builder::new().spawn(move || {
        // Nobody waits for it once the other end is gone.
        let _ = tell.send(call());
    })?;
    let mut wait = patience;
    let done = loop {
        match told.recv_timeout(wait) {
            Ok(done) => break done,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // SAFETY: `caller` is a thread's open handle. It makes no call
                // but the one to end; that there is none now is no harm.
                unsafe { CancelSynchronousIo(caller.as_raw_handle()) };
                wait = AGAIN;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err(io::Error::other("the call was not made"));
            }
        }
    };
    // It has nothing left to do.
    let _ = caller.join();
    done.map_err(|e| {
        if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED.cast_signed()) {
            io::Error::from_raw_os_error(ERROR_SHARING_VIOLATION.cast_signed())
        } else {
            e
        }
    })
}

/// Moves the open file or directory `file`, opened to change it, to `name` in
/// the directory `to`, never over anything there.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, `AlreadyExists` when anything
/// has it, or the system's refusal, as when another program has the file, or
/// anything in the directory, open and shares no removal, or asked to be told
/// first and does not answer within about a second, more for a deep path.
pub fn rename(file: BorrowedHandle<'_>, to: BorrowedHandle<'_>, name: &str) -> io::Result<()> {
    move_to(file, to, name, FileRenameInformation, 0)
}

/// Moves the open file `file`, opened to change it, to `name` in the directory
/// `to`, in one step over a file there. Whoever has that one open, and lets
/// others delete it, keeps it, and it can be marked read-only; on a file system
/// or a Windows that cannot do that, the move is refused for either.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, or the system's refusal, as
/// [`rename`]'s and when `name` is a directory.
pub fn rename_over(file: BorrowedHandle<'_>, to: BorrowedHandle<'_>, name: &str) -> io::Result<()> {
    let at_once = FILE_RENAME_REPLACE_IF_EXISTS
        | FILE_RENAME_POSIX_SEMANTICS
        | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
    match move_to(file, to, name, FileRenameInformationEx, at_once) {
        Err(e) if is_unsupported(&e) => rename_over_closed(file, to, name),
        moved => moved,
    }
}

/// [`rename_over`], as every Windows and file system can.
fn rename_over_closed(
    file: BorrowedHandle<'_>,
    to: BorrowedHandle<'_>,
    name: &str,
) -> io::Result<()> {
    // Its first field is a yes or no there, and this a yes.
    let replace = FILE_RENAME_REPLACE_IF_EXISTS;
    move_to(file, to, name, FileRenameInformation, replace)
}

/// Moves `file` to `name` in `to` as `flags` say, which `class` has.
fn move_to(
    file: BorrowedHandle<'_>,
    to: BorrowedHandle<'_>,
    name: &str,
    class: FILE_INFORMATION_CLASS,
    flags: u32,
) -> io::Result<()> {
    one_name(name)?;
    let patience = patience(&[file, to]);
    let (file, to) = (file.try_clone_to_owned()?, to.try_clone_to_owned()?);
    let whole = rename_to(to.as_raw_handle().expose_provenance(), name, flags)
        .ok_or(io::ErrorKind::InvalidFilename)?;
    let length = size(whole.len().max(size_of::<FILE_RENAME_INFORMATION>()))?;
    let mut buffer = aligned(&whole);
    buffer.resize(
        buffer
            .len()
            .max(size_of::<FILE_RENAME_INFORMATION>().div_ceil(8)),
        0,
    );
    in_time(patience, move || {
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: `file` is open and synchronous; `buffer` is live, aligned as a
        // FILE_RENAME_INFORMATION, and at least `length` long, and the length in
        // it ends the name within it; the handle in it, `to`, is open.
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &raw mut io,
                buffer.as_ptr().cast(),
                length,
                class,
            )
        };
        // Open until here.
        drop(to);
        if status < 0 {
            Err(refusal(status))
        } else {
            Ok(())
        }
    })
}

/// Removes the open file or empty directory `file`, opened to change it, also
/// one marked read-only. Its name is gone once `file` is closed, whoever else
/// has it open; on a file system that cannot do that, once all have closed it.
///
/// # Errors
/// The system's refusal, `DirectoryNotEmpty` among them, and as [`rename`] when a
/// program asked to be told first and does not answer.
pub fn remove(file: BorrowedHandle<'_>) -> io::Result<()> {
    let at_once = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    match set_in_time(file, at_once) {
        Err(e) if is_unsupported(&e) => remove_once_closed(file),
        removed => removed,
    }
}

/// [`remove`], as every Windows and file system can: a read-only file loses
/// that mark first, and gets it back for its other names.
fn remove_once_closed(file: BorrowedHandle<'_>) -> io::Result<()> {
    let attributes = stat(file)?.attributes;
    let marked = (attributes & READ_ONLY != 0)
        .then(|| reopen(file, Access::Mark))
        .transpose()?;
    let mark = |attributes: u32| {
        marked.as_ref().map_or(Ok(()), |file| {
            let basic = FILE_BASIC_INFO {
                FileAttributes: attributes,
                ..FILE_BASIC_INFO::default()
            };
            set(file.as_handle(), &basic)
        })
    };
    // None at all would mean to leave them.
    mark(attributes & !READ_ONLY | FILE_ATTRIBUTE_NORMAL)?;
    let removed = set_in_time(file, FILE_DISPOSITION_INFO { DeleteFile: 1 });
    let _ = mark(attributes);
    removed
}

/// Whether the error says that a call is not known, by an older Windows or by
/// a file system, mostly a network's.
#[must_use]
pub fn is_unsupported(e: &io::Error) -> bool {
    [
        ERROR_INVALID_PARAMETER,
        ERROR_INVALID_FUNCTION,
        ERROR_NOT_SUPPORTED,
    ]
    .map(|code| Some(code.cast_signed()))
    .contains(&e.raw_os_error())
}

/// Sets when the content of `file`, opened to write it, last changed, in steps
/// of 100 ns since 1601 (`None` leaves it), and those of `attributes` that a
/// file keeps ([`Stat::attributes`]), beside the one that says it is new to a
/// backup.
///
/// # Errors
/// The system's refusal.
pub fn describe(file: BorrowedHandle<'_>, written: Option<i64>, attributes: u32) -> io::Result<()> {
    let basic = FILE_BASIC_INFO {
        // A zero leaves a time as it is; one below it means something else.
        LastWriteTime: written.filter(|&steps| steps > 0).unwrap_or(0),
        FileAttributes: attributes & KEPT_ATTRIBUTES | TO_BACK_UP,
        ..FILE_BASIC_INFO::default()
    };
    set(file, &basic)
}

/// A type `SetFileInformationByHandle` reads, and the class that sets it.
///
/// # Safety
/// `CLASS` must read this type, and nothing it points to.
unsafe trait Setting {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS;
}
// SAFETY: the class and the type Windows documents for it, of integers only;
// likewise the two below.
unsafe impl Setting for FILE_BASIC_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileBasicInfo;
}
// SAFETY: as above.
unsafe impl Setting for FILE_DISPOSITION_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileDispositionInfo;
}
// SAFETY: as above.
unsafe impl Setting for FILE_DISPOSITION_INFO_EX {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileDispositionInfoEx;
}

/// [`set`], [in time](in_time).
fn set_in_time<T: Setting + Send + 'static>(file: BorrowedHandle<'_>, to: T) -> io::Result<()> {
    let patience = patience(&[file]);
    let file = file.try_clone_to_owned()?;
    in_time(patience, move || set(file.as_handle(), &to))
}

fn set<T: Setting>(file: BorrowedHandle<'_>, to: &T) -> io::Result<()> {
    let length = size(size_of::<T>())?;
    // SAFETY: `file` is open, and `to` is a live `T`, which `Setting` promises
    // this class reads, of the length given.
    let done = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            T::CLASS,
            ptr::from_ref(to).cast(),
            length,
        )
    };
    done_or_error(done)
}

/// Whether the directory `at` lists something as `name`, in any case. A name
/// also opens what it is the short name of (`PROGRA~1`), which is listed under
/// another.
///
/// # Errors
/// `InvalidInput` when `name` is not one name, or the system's refusal.
pub fn lists(at: BorrowedHandle<'_>, name: &str) -> io::Result<bool> {
    Ok(matching(at, name)?
        .iter()
        .any(|listed| same_but_for_case(&String::from_utf16_lossy(listed), name)))
}

/// The name, as [`names`] gives one, that the directory `at` lists what `name`
/// opens under: `name` itself, in the case it was made in, or the one it is the
/// short name of. `None` when it opens nothing.
///
/// # Errors
/// As [`lists`]'s.
pub fn listed_as(at: BorrowedHandle<'_>, name: &str) -> io::Result<Option<Vec<u8>>> {
    let listed = opened_by(matching(at, name)?, name);
    Ok(listed.map(|units| OsString::from_wide(&units).into_encoded_bytes()))
}

/// The names in the directory `at` that the system finds for `name`.
fn matching(at: BorrowedHandle<'_>, name: &str) -> io::Result<Vec<Vec<u16>>> {
    one_name(name)?;
    // The pattern stays with the handle, so it is one of its own.
    let dir = reopen(at, Access::Enter)?;
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(units.len() * size_of::<u16>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    let pattern = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let mut buffer = vec![0_u64; 4 * 1024 / size_of::<u64>()];
    let length = size(size_of_val(buffer.as_slice()))?;
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: `dir` is open and synchronous; `pattern` and the name it points
    // to, `io` and `buffer` are live, and the buffer is aligned as the entries
    // are and of the length given.
    let status = unsafe {
        NtQueryDirectoryFile(
            dir.as_raw_handle(),
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut io,
            buffer.as_mut_ptr().cast(),
            length,
            FileFullDirectoryInformation,
            0,
            &raw const pattern,
            1,
        )
    };
    if matches!(status, STATUS_NO_SUCH_FILE | STATUS_NO_MORE_FILES) {
        return Ok(Vec::new());
    }
    if status < 0 {
        return Err(refusal(status));
    }
    listed(&bytes(&buffer)).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Whether the disk of the directory `dir` reports every change to it: a disk
/// of this computer's, with NTFS or `ReFS`. A network's need not.
///
/// # Errors
/// The system's refusal.
pub fn reports_changes(dir: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    let mut io = IO_STATUS_BLOCK::default();
    let length = size(size_of::<FILE_FS_DEVICE_INFORMATION>())?;
    // SAFETY: `dir` is open and synchronous; `io` and `device` are live, and
    // the class fills in that type, two integers, of the length given.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            dir.as_raw_handle(),
            &raw mut io,
            (&raw mut device).cast(),
            length,
            FileFsDeviceInformation,
        )
    };
    if status < 0 {
        return Err(refusal(status));
    }
    if device.Characteristics & FILE_REMOTE_DEVICE != 0 {
        return Ok(false);
    }
    let mut name = [0_u16; 32];
    let units = size(name.len())?;
    // SAFETY: `dir` is open, `name` is live and of the length given, and what
    // is null is not asked for.
    let done = unsafe {
        GetVolumeInformationByHandleW(
            dir.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_mut_ptr(),
            units,
        )
    };
    done_or_error(done)?;
    let end = name.iter().position(|&unit| unit == 0);
    let name = String::from_utf16_lossy(name.get(..end.unwrap_or(0)).unwrap_or_default());
    Ok(matches!(name.as_str(), "NTFS" | "ReFS"))
}

/// Where on its volume the open file `file` is now: its path from the volume's
/// root, in UTF-16.
///
/// # Errors
/// The system's refusal, as for a file that was removed.
pub fn whereabouts(file: BorrowedHandle<'_>) -> io::Result<Vec<u16>> {
    let mut path = vec![0_u16; 512];
    loop {
        let units = size(path.len())?;
        // SAFETY: `file` is open, and `path` is live and of the length given.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                path.as_mut_ptr(),
                units,
                VOLUME_NAME_NONE | FILE_NAME_OPENED,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        // Without the zero at its end where it fits, with it where not.
        let length = usize::try_from(length).map_err(|_| io::ErrorKind::InvalidData)?;
        let fits = length < path.len();
        path.resize(length, 0);
        if fits {
            return Ok(path);
        }
    }
}

pub(crate) mod changes;

#[cfg(test)]
mod tests;
