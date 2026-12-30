//! New private objects receive their DACL at creation. Do not rewrite a legacy
//! directory or its contents, and never reopen a staging file by name to publish it.
use crate::{
    local_file::Location,
    tunnel::{current_user_sid, Security},
};
use anyhow::{anyhow, ensure, Result};
use std::{
    fs::File,
    io::Write,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::null_mut,
    sync::atomic::{AtomicU32, Ordering},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, IsValidAcl, ACE_HEADER,
        DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    },
    Storage::FileSystem::*,
};

fn descriptor(folder: bool) -> Result<Security> {
    let sid = current_user_sid()?;
    let flags = if folder { "OICI" } else { "" };
    Security::new(&format!(
        "D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{sid})"
    ))
}

// A protected DACL with three entries could still grant access to the wrong
// user. Compare entire allow entries, including masks, flags and full SIDs.
// Order is immaterial here because all three expected entries grant access.
fn entries(object: &Security) -> Result<[Vec<u8>; 3]> {
    let (mut present, mut defaulted) = (0, 0);
    let mut acl = null_mut();
    // SAFETY: the descriptor is owned by Security for this whole operation.
    ensure!(
        unsafe {
            GetSecurityDescriptorDacl(object.0, &mut present, &mut acl, &mut defaulted)
        } != 0
            && present != 0 && !acl.is_null()
            && unsafe { IsValidAcl(acl) } != 0
            && unsafe { (*acl).AceCount } == 3,
        "访问控制条目不完整"
    );
    let mut items: [Vec<u8>; 3] = Default::default();
    for (n, item) in items.iter_mut().enumerate() {
        let mut entry = null_mut();
        // SAFETY: IsValidAcl and GetAce validate the entry inside the live
        // descriptor. A standard access-allowed ACE with a SID fits in 256 B.
        ensure!(unsafe { GetAce(acl, n as u32, &mut entry) } != 0 && !entry.is_null());
        let len = unsafe { (*entry.cast::<ACE_HEADER>()).AceSize } as usize;
        ensure!((size_of::<ACE_HEADER>()..=256).contains(&len));
        *item = unsafe { std::slice::from_raw_parts(entry.cast::<u8>(), len) }.to_vec();
    }
    items.sort_unstable();
    Ok(items)
}

fn verify_new(file: &File, expected: &Security) -> Result<()> {
    let mut raw = null_mut();
    // SAFETY: the file handle is live. Wrap the returned descriptor once
    // and release it via LocalFree on all subsequent paths.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            null_mut(), null_mut(), null_mut(), null_mut(), &mut raw,
        )
    };
    ensure!(status == 0 && !raw.is_null(), "无法复核数据访问权限");
    let object = Security(raw);
    let (mut flags, mut revision) = (0, 0);
    ensure!(
        unsafe { GetSecurityDescriptorControl(object.0, &mut flags, &mut revision) } != 0
            && flags & SE_DACL_PROTECTED != 0
            && entries(&object)? == entries(expected)?,
        "文件系统未应用专用访问控制表"
    );
    Ok(())
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

// Validate and hold each ancestor and the final directory without following
// junctions. An existing directory is not an invitation to reset its ACL.
fn prepare(path: &Path, fresh: bool) -> Result<Location> {
    let target = Location::pin(path)?;
    let security = descriptor(true)?;
    // Keep all arguments alive until after GetLastError.
    let name = wide(target.path());
    let created = unsafe { CreateDirectoryW(name.as_ptr(), &security.attributes()) };
    if created == 0 {
        ensure!(
            !fresh && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS,
            "无法创建数据目录"
        );
    }
    let held = Location::pin_directory(target)?;
    if created != 0 {
        let dir = File::options()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(held.path())?;
        verify_new(&dir, &security)?;
    }
    Ok(held)
}

pub(crate) fn directory(path: &Path) -> Result<Location> {
    prepare(path, false)
}

// Both callers have already pinned the local ancestors. CREATE_NEW plus
// exclusive sharing prevents a pre-existing path or link from being truncated.
pub(crate) fn create_exclusive(path: &Path, rename: bool) -> Result<File> {
    let security = descriptor(false)?;
    let access = GENERIC_READ | GENERIC_WRITE | if rename { DELETE } else { 0 };
    let raw = unsafe {
        CreateFileW(
            wide(path).as_ptr(), access, 0, &security.attributes(), CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, null_mut(),
        )
    };
    ensure!(raw != INVALID_HANDLE_VALUE, "无法新建专用数据文件");
    // SAFETY: successful CreateFileW transfers ownership to File exactly once.
    let file = unsafe { File::from_raw_handle(raw) };
    verify_new(&file, &security)?;
    Ok(file)
}

fn publish(file: &File, target: &Path) -> Result<()> {
    let name = wide(target);
    let bytes = (name.len() - 1) * size_of::<u16>();
    let offset = offset_of!(FILE_RENAME_INFO, FileName);
    let len = (offset + bytes + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    // Allocate aligned storage for the variable length FILE_RENAME_INFO.
    let mut storage = vec![0usize; len.div_ceil(size_of::<usize>())];
    let base = storage.as_mut_ptr().cast::<u8>();
    let info = base.cast::<FILE_RENAME_INFO>();
    // SAFETY: len includes the fixed fields and the entire terminated UTF-16
    // name. RootDirectory is zero for an absolute path. FileNameLength is
    // specified in bytes, excluding the terminator. No handle is reopened.
    let ok = unsafe {
        (*info).Anonymous.ReplaceIfExists = 1;
        (*info).FileNameLength = bytes.try_into()?;
        std::ptr::copy_nonoverlapping(name.as_ptr(), base.add(offset).cast(), name.len());
        SetFileInformationByHandle(
            file.as_raw_handle(), FileRenameInfo, base.cast(), len.try_into()?,
        )
    };
    ensure!(ok != 0, "保存失败，旧文件已保留");
    Ok(())
}

pub(crate) fn replace(path: &Path, data: &[u8]) -> Result<()> {
    static SERIAL: AtomicU32 = AtomicU32::new(0);
    let target = Location::pin(path)?;
    let mut stage = target.path().as_os_str().to_owned();
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    stage.push(format!(".{}.{}.next", std::process::id(), serial));
    let mut file = create_exclusive(Path::new(&stage), true)?;
    let result = file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(anyhow::Error::from)
        .and_then(|_| publish(&file, target.path()));
    if result.is_err() {
        // Only a never-published CREATE_NEW staging handle is eligible for
        // rollback. Never reopen a name or touch the destination on failure.
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: file is still exclusively open with DELETE access. The
        // structure remains alive until the synchronous operation returns.
        let _ = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(), FileDispositionInfo,
                (&raw const disposition).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
    }
    result
}

// No path arguments or implicit profile location. Require a private test
// working directory and reserve a fresh child before writing synthetic bytes.
pub(crate) fn isolated_check() -> Result<()> {
    let here = std::env::current_dir()?;
    ensure!(
        ["TEMP", "TMP"].iter().all(|v| std::env::var_os(v).as_deref() == Some(here.as_os_str())),
        "请在独立的临时目录中运行"
    );
    let expected = descriptor(false)?;
    let reordered = Security::new(&format!(
        "D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)", current_user_sid()?
    ))?;
    let other = Security::new("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)")?;
    ensure!(entries(&expected)? == entries(&reordered)?);
    ensure!(entries(&expected)? != entries(&other)?);
    ensure!(entries(&expected)? != entries(&descriptor(true)?)?);
    let base = here.join("River-storage-check");
    let _base = prepare(&base, true)?;
    let _existing = directory(&base)?;
    let core = base.join("core");
    let _core = directory(&core)?;
    let path = base.join("synthetic.dat");
    for marker in [b"fixture-1", b"fixture-2"] {
        crate::platform::write_atomic(&path, marker).map_err(|_| anyhow!("保存检查失败"))?;
        ensure!(std::fs::read(&path)? == marker, "回读检查失败");
    }
    ensure!(create_exclusive(&path, false).is_err(), "禁止重复创建");
    ensure!(std::fs::read(&path)? == b"fixture-2");
    // Exercise the actual DPAPI save path in the newly reserved directory.
    // Leave an unrelated legacy .next sibling in place throughout both saves.
    let prior = base.join("library-017.dat.next");
    create_exclusive(&prior, false)?.write_all(b"preserve")?;
    let mut lib = crate::profiles::Library::default();
    for port in [17890, 17891] {
        lib.port = port;
        lib.save(&base)?;
        ensure!(crate::profiles::Library::open_desktop(&base)?.port == port);
        ensure!(std::fs::read(&prior)? == b"preserve");
    }
    ensure!(std::fs::read_dir(&base)?.count() == 4);
    Ok(())
}
