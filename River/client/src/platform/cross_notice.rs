//! A second launch may leave an identity hint alongside the existing Show event.
//! No bytes cross this pipe. Even a matching image is only a candidate for the
//! user's review. Only pinned file metadata is compared. No launch or switch.

use crate::{
    local_file::Input,
    tunnel::{current_user_sid, Security},
};
use std::{
    mem::size_of_val,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
    Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND, SECURITY_ANONYMOUS,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeInfo, GetNamedPipeServerProcessId,
            GetNamedPipeServerSessionId, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        },
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
            WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const LIFETIME: Duration = Duration::from_millis(2350);

fn name(sid: &str, session: u32) -> String {
    format!(r"\\.\pipe\River.LocalCopy.Notice.v1.{session}.{sid}")
}

fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0;
    (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session)
}

pub(crate) struct Offer {
    pipe: OwnedHandle,
    deadline: Instant,
}

/// Only the new, ordinary no-argument instance calls this, before signalling Show.
pub(crate) fn offer() -> Option<Offer> {
    if cfg!(any(test, feature = "preview")) {
        return None;
    }
    let sid = current_user_sid().ok()?;
    Offer::create(&name(&sid, session_of(std::process::id())?), &sid)
}

impl Offer {
    fn create(name: &str, sid: &str) -> Option<Self> {
        let deadline = Instant::now() + LIFETIME;
        let security = Security::new(&format!("D:P(A;;GA;;;{sid})")).ok()?;
        let attributes = security.attributes();
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        // Exactly one non-inheritable instance. No reconnect, no pending I/O.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                0,
                0,
                &attributes,
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(Self {
            pipe: unsafe { OwnedHandle::from_raw_handle(raw) },
            deadline,
        })
    }

    fn waiting(&self) -> bool {
        // A client can open immediately after creation, even before our first
        // poll. Keep the process alive while it queries our image. Once the
        // client closes, ERROR_NO_DATA (or any unexpected error) ends the offer.
        let ok = unsafe { ConnectNamedPipe(self.pipe.as_raw_handle(), null_mut()) };
        ok != 0
            || matches!(
                unsafe { GetLastError() },
                ERROR_PIPE_LISTENING | ERROR_PIPE_CONNECTED
            )
    }

    pub(crate) fn wait(self) {
        while Instant::now() < self.deadline && self.waiting() {
            let left = self.deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(left.min(Duration::from_millis(25)));
        }
    }
}

fn open(name: &str) -> Option<OwnedHandle> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // One local attempt only. A busy or absent pipe is an ordinary Show.
    // No write access and no impersonation of the desktop by the server.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    Some(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn same_user(process: HANDLE) -> Option<()> {
    // TOKEN_USER.User.Sid points into its aligned backing block. Keep both
    // blocks at fixed addresses until the comparison has completed.
    fn user(process: HANDLE) -> Option<Box<[usize; 128]>> {
        let mut raw = null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
            return None;
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut block = Box::new([0usize; 128]);
        let mut len = 0;
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                block.as_mut_ptr().cast(),
                size_of_val(&*block) as u32,
                &mut len,
            )
        };
        (ok != 0).then_some(block)
    }
    let ours = user(unsafe { GetCurrentProcess() })?;
    let theirs = user(process)?;
    let same = unsafe {
        EqualSid(
            (*ours.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            (*theirs.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        )
    };
    (same != 0).then_some(())
}

fn image(process: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len) } == 0
        || len == 0
        || len as usize >= buf.len()
    {
        return None;
    }
    String::from_utf16(&buf[..len as usize]).ok()
}

fn server_pid(pipe: HANDLE) -> Option<u32> {
    let mut pid = 0;
    (unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } != 0 && pid != 0).then_some(pid)
}

fn server_image(pipe: &OwnedHandle, session: u32) -> Option<String> {
    let pipe = pipe.as_raw_handle();
    let mut limit = 0;
    let mut server_session = 0;
    if unsafe { GetNamedPipeInfo(pipe, null_mut(), null_mut(), null_mut(), &mut limit) } == 0
        || limit != 1
        || unsafe { GetNamedPipeServerSessionId(pipe, &mut server_session) } == 0
        || server_session != session
    {
        return None;
    }
    let pid = server_pid(pipe)?;
    // SYNCHRONIZE allows a zero-time liveness check on this exact process.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if session_of(pid)? != session {
        return None;
    }
    same_user(process.as_raw_handle())?;
    let path = image(process.as_raw_handle())?;
    (server_pid(pipe)? == pid
        && unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == WAIT_TIMEOUT)
        .then_some(path)
}

fn river_path(image: &str) -> Option<&str> {
    let path = image.strip_prefix(r"\\?\").unwrap_or(image);
    let bytes = path.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic()
        || bytes.get(1..3)? != b":\\"
        || path.rsplit('\\').next()? != "River.exe"
        || path[3..].split('\\').any(|part| {
            part.is_empty()
                || part.ends_with([' ', '.'])
                || part.contains(['/', ':', '<', '>', '"', '|', '?', '*'])
                || part.chars().any(char::is_control)
        })
    {
        return None;
    }
    Some(path)
}

fn other_river<'a>(candidate: &'a str, ours: &str) -> Option<&'a str> {
    let path = river_path(candidate)?;
    (path.to_lowercase() != river_path(ours)?.to_lowercase()).then_some(path)
}

// Use the same volume and file index as release_update::cross. Input pins the
// local ancestors and rejects reparse points and hard links before comparison.
fn file_identity(input: &Input) -> Option<(u32, u32, u32)> {
    let handle = input.file().as_raw_handle();
    // SAFETY: both the pinned file and writable output live across the call.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    (unsafe { GetFileInformationByHandle(handle, &mut info) } != 0).then_some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn distinct_image(peer: &Input, ours: &Input) -> Option<PathBuf> {
    (file_identity(peer)? != file_identity(ours)?).then(|| peer.path().to_owned())
}

/// The old desktop calls this only while consuming Show, without polling.
pub(crate) fn take() -> Option<PathBuf> {
    if cfg!(any(test, feature = "preview")) {
        return None;
    }
    let session = session_of(std::process::id())?;
    let pipe = open(&name(&current_user_sid().ok()?, session))?;
    let candidate = server_image(&pipe, session)?;
    let ours = image(unsafe { GetCurrentProcess() })?;
    let path = other_river(&candidate, &ours)?;
    let peer = Input::open(Path::new(path)).ok()?;
    let current = Input::open(Path::new(&ours)).ok()?;
    distinct_image(&peer, &current)
}

/// The packaged offline check must never touch a real pipe or process.
pub(crate) fn offline_check() -> anyhow::Result<()> {
    let sid = "S-1-5-21-100";
    anyhow::ensure!(name(sid, 1) != name(sid, 2));
    anyhow::ensure!(name(sid, 1) != name("S-1-5-21-101", 1));
    anyhow::ensure!(LIFETIME <= Duration::from_millis(2500));
    let ours = r"C:\现有\River.exe";
    let other = r"D:\新目录\River.exe";
    anyhow::ensure!(other_river(other, ours) == Some(other));
    anyhow::ensure!(other_river(other, r"C:\现有\river.exe").is_none());
    for invalid in [
        ours,
        r"\\?\c:\现有\River.exe",
        r"D:\新目录\river.exe",
        r"D:\新目录\RIVER.EXE",
        r"\\server\share\River.exe",
        r"\\?\UNC\server\share\River.exe",
        r"\\.\pipe\River.exe",
        r"River.exe",
        r"D:River.exe",
        r"D:\..\River.exe",
        r"D:\fake:stream\River.exe",
        r"D:\River.exe.bak",
        r"D:\Other.exe",
    ] {
        anyhow::ensure!(other_river(invalid, ours).is_none());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_name(nonce: &str) -> String {
        assert!(nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        format!(r"\\.\pipe\RiverFix7-NoticeFixture-{nonce}")
    }

    #[test]
    fn offline_identity_filters() -> anyhow::Result<()> {
        offline_check()
    }

    #[test]
    fn isolated_notice_lifetime_and_identity() -> anyhow::Result<()> {
        let name = fixture_name(&crate::engine::random_secret()?);
        let sid = current_user_sid()?;
        let session = session_of(std::process::id()).unwrap();
        let offer = Offer::create(&name, &sid).unwrap();
        assert!(Offer::create(&name, &sid).is_none());
        let client = open(&name).unwrap();
        assert!(offer.waiting());
        assert!(open(&name).is_none());
        assert!(server_image(&client, session ^ 1).is_none());
        let ours = image(unsafe { GetCurrentProcess() }).unwrap();
        let candidate = server_image(&client, session).unwrap();
        assert_eq!(candidate, ours);
        assert!(other_river(&candidate, &ours).is_none());
        drop(client);
        assert!(!offer.waiting());
        offer.wait();
        assert!(open(&name).is_none());
        Ok(())
    }

    #[test]
    fn isolated_two_process_same_image() -> anyhow::Result<()> {
        use std::{env, os::windows::process::CommandExt, process::Command};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        // Both ends are this exact cargo test. The child can only probe a
        // random fixture name, never the desktop namespace or the normal CLI.
        const CHILD: &str = "RIVER_FIX7_NOTICE_TEST_NONCE";
        if let Ok(nonce) = env::var(CHILD) {
            let pipe = open(&fixture_name(&nonce)).unwrap();
            let session = session_of(std::process::id()).unwrap();
            let pid = server_pid(pipe.as_raw_handle()).unwrap();
            assert_ne!(pid, std::process::id());
            let server = server_image(&pipe, session).unwrap();
            let ours = image(unsafe { GetCurrentProcess() }).unwrap();
            assert_eq!(server.to_lowercase(), ours.to_lowercase());
            // Exercise the file check separately from the River.exe name gate
            // without copying or renaming the test executable.
            let alias = format!(r"\\?\{}", ours.strip_prefix(r"\\?\").unwrap_or(&ours));
            let peer = Input::open(Path::new(&server))?;
            let current = Input::open(Path::new(&alias))?;
            assert_eq!(file_identity(&peer), Some(file_identity(&current).unwrap()));
            assert!(distinct_image(&peer, &current).is_none());
            return Ok(());
        }

        let nonce = crate::engine::random_secret()?;
        let name = fixture_name(&nonce);
        let offer = Offer::create(&name, &current_user_sid()?).unwrap();
        let status = Command::new(env::current_exe()?)
            .args([
                "--exact",
                "platform::cross_notice::tests::isolated_two_process_same_image",
            ])
            .env(CHILD, nonce)
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        assert!(status.success());
        // Catch an unmatched test filter, which also returns exit code zero.
        assert!(!offer.waiting());
        Ok(())
    }

    #[test]
    fn isolated_legacy_show_timeout() -> anyhow::Result<()> {
        let name = fixture_name(&crate::engine::random_secret()?);
        let mut offer = Offer::create(&name, &current_user_sid()?).unwrap();
        let start = Instant::now();
        offer.deadline = start + Duration::from_millis(60);
        offer.wait();
        assert!(start.elapsed() >= Duration::from_millis(60));
        assert!(start.elapsed() < LIFETIME);
        assert!(open(&name).is_none());
        Ok(())
    }
}
