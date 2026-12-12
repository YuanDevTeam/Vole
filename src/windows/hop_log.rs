use std::{
    fs::{File, OpenOptions},
    io::{self, Write as _},
    mem::size_of_val,
    os::windows::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
        io::AsRawHandle as _,
    },
    path::{Component, Path, Prefix},
};

use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
            GetFinalPathNameByHandleW, READ_CONTROL,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::Owned,
};

use super::{LOG_LOCK, MAX_LOG_BYTES};

const PREFIX: &[u8] = b"hy2 hop witness: ";
const FINAL_STATUS_BYTES: u64 = 128;

/// Only extend an existing Session Host diagnostic stream. Capacity failures
/// must not rotate or truncate the stream, or lead to a partial witness credit.
pub(crate) fn append_hop_receipt(local_folder: &Path, receipt: &[u8]) -> io::Result<()> {
    let _lock = LOG_LOCK
        .lock()
        .map_err(|_| io::Error::other("Windows session log lock poisoned"))?;
    let directory = local_folder.join("logs");
    let path = directory.join("windows-vpn-session.log");
    let open_directory = |path: &Path| {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        verify_path(&file, path)?;
        Ok::<_, io::Error>(file)
    };
    // These handles also deny deletion of the directories during the append.
    let _local = open_directory(local_folder)?;
    let logs = open_directory(&directory)?;
    let mut file = OpenOptions::new()
        .access_mode(FILE_APPEND_DATA.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&path)?;
    let metadata = file.metadata()?;
    verify_path(&file, &path)?;

    let mut identity = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the open file and writable output are live for this call.
    unsafe { GetFileInformationByHandle(handle(&file), &mut identity) }
        .map_err(io::Error::other)?;
    if !metadata.is_file() || identity.nNumberOfLinks != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    verify_owner(&logs, &file)?;

    let length = PREFIX.len().saturating_add(receipt.len()).saturating_add(1);
    if metadata
        .len()
        .saturating_add(length as u64)
        .saturating_add(FINAL_STATUS_BYTES)
        > MAX_LOG_BYTES
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut line = Vec::with_capacity(length);
    line.extend_from_slice(PREFIX);
    line.extend_from_slice(receipt);
    line.push(b'\n');
    file.write_all(&line)
}

fn handle(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

fn verify_path(file: &File, path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let mut expected = match prefix.kind() {
        Prefix::Disk(_) => r"\\?\".encode_utf16().collect::<Vec<_>>(),
        Prefix::VerbatimDisk(_) => Vec::new(),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    expected.extend(path.as_os_str().encode_wide());
    let mut actual = [0u16; 1024];
    // SAFETY: this only queries the live opened handle and writes to the buffer.
    let length =
        unsafe { GetFinalPathNameByHandleW(handle(file), &mut actual, FILE_NAME_NORMALIZED) }
            as usize;
    if length == 0 || length >= actual.len() || actual[..length] != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn verify_owner(directory: &File, file: &File) -> io::Result<()> {
    let mut token = HANDLE::default();
    // SAFETY: the process pseudo-handle remains valid and token is writable.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(io::Error::other)?;
    // SAFETY: OpenProcessToken returned a live owned handle.
    let token = unsafe { Owned::new(token) };
    let mut user = [0usize; 128];
    let mut length = 0;
    // SAFETY: user is aligned for TOKEN_USER and has the supplied capacity.
    unsafe {
        GetTokenInformation(
            *token,
            TokenUser,
            Some(user.as_mut_ptr().cast()),
            size_of_val(&user) as u32,
            &mut length,
        )
    }
    .map_err(io::Error::other)?;
    if length < std::mem::size_of::<TOKEN_USER>() as u32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the successful TokenUser query initialized the aligned buffer.
    let user = unsafe { &*user.as_ptr().cast::<TOKEN_USER>() };
    for target in [directory, file] {
        let mut owner = PSID::default();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle is live and all requested outputs are writable.
        unsafe {
            GetSecurityInfo(
                handle(target),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        }
        .ok()
        .map_err(io::Error::other)?;
        let same_owner = if owner.0.is_null() {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            // SAFETY: owner remains valid until the returned descriptor is freed.
            unsafe { EqualSid(owner, user.User.Sid) }.map_err(io::Error::other)
        };
        // SAFETY: GetSecurityInfo returned a LocalAlloc descriptor.
        let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
        same_owner?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn hy2_witness_log_only_extends_an_existing_owned_stream_with_room() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let logs = root.join("logs");
        let path = logs.join("windows-vpn-session.log");
        assert!(append_hop_receipt(&root, b"{}").is_err());
        assert!(!logs.exists());
        fs::create_dir(&logs).unwrap();
        assert!(append_hop_receipt(&root, b"{}").is_err());
        assert!(!path.exists());

        fs::write(&path, b"previous\n").unwrap();
        append_hop_receipt(&root, b"{}").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"previous\nhy2 hop witness: {}\n");

        let full = vec![b'x'; MAX_LOG_BYTES as usize];
        fs::write(&path, &full).unwrap();
        assert!(append_hop_receipt(&root, b"{}").is_err());
        assert_eq!(fs::read(&path).unwrap(), full);
        assert!(!logs.join("windows-vpn-session.previous.log").exists());
    }

    #[test]
    fn hy2_witness_log_refuses_a_hardlinked_stream() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let logs = root.join("logs");
        let source = root.join("unrelated");
        fs::create_dir(&logs).unwrap();
        fs::write(&source, b"unchanged").unwrap();
        fs::hard_link(&source, logs.join("windows-vpn-session.log")).unwrap();
        assert!(append_hop_receipt(&root, b"{}").is_err());
        assert_eq!(fs::read(source).unwrap(), b"unchanged");
    }
}
