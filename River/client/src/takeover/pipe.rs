//! Clash Verge Rev 2.6.0's two local Mihomo controllers. No pipe enumeration,
//! service manager IPC, config reads, credentials, or caller-provided addresses.
#[cfg(test)]
mod fixture;
use anyhow::{anyhow, bail, ensure, Result};
use std::{
    mem::{size_of_val, zeroed},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CompareObjectHandles, GetLastError, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE,
        ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY, FILETIME, HANDLE,
        INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
    Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_ANONYMOUS,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{GetNamedPipeServerProcessId, GetNamedPipeServerSessionId},
        RemoteDesktop::ProcessIdToSessionId,
        SystemInformation::GetSystemTimeAsFileTime,
        Threading::{
            CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
            OpenProcessToken, QueryFullProcessImageNameW, ResetEvent, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
    UI::Shell::{
        SHGetFolderPathW, CSIDL_COMMON_APPDATA, CSIDL_FLAG_DONT_VERIFY, CSIDL_PROGRAM_FILES,
    },
};

const LIMIT: usize = 256 * 1024;
const IDENTITY: &str = "无法确认 Clash Verge 核心身份，请检查版本、安装位置和当前账户";
const DENIED: &str = "当前账户无权核验 Clash Verge 核心进程，已停止接管";
const CHANGED: &str = "Clash Verge 核心已退出或更换，请重新检查";
const MULTIPLE: &str = "检测到多个 Clash Verge 控制入口，无法确定目标";
const OFFLINE: &str = "未找到当前账户的 Clash Verge 控制入口";
const TIMEOUT: &str = "等待 Clash Verge 核心响应超时";
const TRANSFER: &str = "Clash Verge 核心通信中断，未自动重试";
const TOO_LARGE: &str = "Clash Verge 核心通信数据超过限制";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Service,
    Sidecar,
}

impl Mode {
    fn other(self) -> Self {
        match self {
            Self::Service => Self::Sidecar,
            Self::Sidecar => Self::Service,
        }
    }

    // service-ipc v2.8.2: core/{paths,structure}.rs and channel.rs.
    // Clash Verge Rev v2.6.0: utils/dirs.rs (sidecar_pipe_name).
    fn name(self, key: &str) -> Result<String> {
        ensure!(
            key.len() == 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            IDENTITY
        );
        let channel = match self {
            Self::Service => "production",
            Self::Sidecar => "sidecar-release",
        };
        Ok(format!(r"\\.\pipe\verge-mihomo-{channel}-{key}"))
    }

    fn open(self, key: &str) -> Result<Option<OwnedHandle>> {
        Self::open_local(&self.name(key)?)
    }

    // Private implementation. Production callers supply only the fixed,
    // validated per-user names above. Test fixtures use their own namespace.
    fn open_local(name: &str) -> Result<Option<OwnedHandle>> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA.
        // No FILE_CREATE_PIPE_INSTANCE. A busy pipe fails immediately, without
        // WaitNamedPipe, fallback, or replay. SECURITY_ANONYMOUS is zero.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                0x0010_0083,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return match unsafe { GetLastError() } {
                ERROR_FILE_NOT_FOUND => Ok(None),
                ERROR_ACCESS_DENIED => bail!("当前账户无权访问 Clash Verge 控制入口"),
                ERROR_PIPE_BUSY => bail!("Clash Verge 控制入口正忙，请稍后再试"),
                _ => bail!("无法打开 Clash Verge 控制入口"),
            };
        }
        Ok(Some(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    fn matches_image(self, root: &str, image: &str) -> bool {
        let drive = root.as_bytes();
        if drive.len() < 4 || !drive[0].is_ascii_alphabetic() || &drive[1..3] != b":\\" {
            return false;
        }
        let dir = match self {
            Self::Service => r"clash-verge-service\cores",
            Self::Sidecar => "Clash Verge",
        };
        ["verge-mihomo.exe", "verge-mihomo-alpha.exe"]
            .iter()
            .any(|file| image.eq_ignore_ascii_case(&format!(r"{root}\{dir}\{file}")))
    }

    fn matches_session(self, server: Option<u32>, ours: Option<u32>) -> bool {
        match self {
            Self::Service => server == Some(0),
            Self::Sidecar => matches!(server, Some(id) if id != 0 && ours == Some(id)),
        }
    }

    fn verify_image(self, process: HANDLE, pipe: &OwnedHandle) -> Result<()> {
        // Query the same pipe instance that supplied the server PID. A failed
        // lookup must never be confused with a service running in session zero.
        let mut session = 0;
        let known = unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut session) } != 0;
        let server = known.then_some(session);
        let folder = match self {
            Self::Service => {
                ensure!(self.matches_session(server, None), IDENTITY);
                CSIDL_COMMON_APPDATA
            }
            Self::Sidecar => {
                let mut ours = 0;
                let known = unsafe { ProcessIdToSessionId(std::process::id(), &mut ours) } != 0;
                ensure!(
                    self.matches_session(server, known.then_some(ours)),
                    IDENTITY
                );
                verify_user(process)?;
                CSIDL_PROGRAM_FILES
            }
        };
        // Compare the full kernel-reported Win32 image path. Do not open the
        // service's administrator-only cores directory or trust environment vars.
        let mut root = [0u16; 260];
        let hr = unsafe {
            SHGetFolderPathW(
                null_mut(),
                (folder | CSIDL_FLAG_DONT_VERIFY) as i32,
                null_mut(),
                0,
                root.as_mut_ptr(),
            )
        };
        ensure!(hr == 0, IDENTITY);
        let end = root
            .iter()
            .position(|&v| v == 0)
            .ok_or_else(|| anyhow!(IDENTITY))?;
        let root = String::from_utf16(&root[..end]).map_err(|_| anyhow!(IDENTITY))?;
        let mut image = vec![0u16; 32768];
        let mut len = image.len() as u32;
        ensure!(
            unsafe { QueryFullProcessImageNameW(process, 0, image.as_mut_ptr(), &mut len) } != 0
                && len > 0
                && (len as usize) < image.len(),
            IDENTITY
        );
        let image = String::from_utf16(&image[..len as usize]).map_err(|_| anyhow!(IDENTITY))?;
        ensure!(self.matches_image(&root, &image), IDENTITY);
        Ok(())
    }
}

fn verify_user(process: HANDLE) -> Result<()> {
    // TOKEN_USER contains a pointer into its backing allocation. Keep both
    // aligned buffers alive and at fixed addresses until EqualSid returns.
    fn user(handle: HANDLE) -> Result<Box<[usize; 128]>> {
        let mut raw = null_mut();
        if unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut raw) } == 0 {
            bail!(identity_error(unsafe { GetLastError() }));
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut block = Box::new([0usize; 128]);
        let mut length = 0;
        ensure!(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    block.as_mut_ptr().cast(),
                    size_of_val(&*block) as u32,
                    &mut length,
                )
            } != 0,
            IDENTITY
        );
        Ok(block)
    }
    let ours = user(unsafe { GetCurrentProcess() })?;
    let theirs = user(process)?;
    let same = unsafe {
        EqualSid(
            (*ours.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            (*theirs.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        )
    };
    ensure!(same != 0, IDENTITY);
    Ok(())
}

fn unique<T>(service: Option<T>, sidecar: Option<T>) -> Result<(Mode, T)> {
    match (service, sidecar) {
        (Some(pipe), None) => Ok((Mode::Service, pipe)),
        (None, Some(pipe)) => Ok((Mode::Sidecar, pipe)),
        (None, None) => bail!(OFFLINE),
        (Some(_), Some(_)) => bail!(MULTIPLE),
    }
}

fn server_pid(pipe: &OwnedHandle) -> Result<u32> {
    let mut pid = 0;
    ensure!(
        unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } != 0 && pid != 0,
        IDENTITY
    );
    Ok(pid)
}

fn ticks(t: FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

fn creation_time(process: HANDLE) -> Result<u64> {
    let mut created: FILETIME = unsafe { zeroed() };
    let (mut exited, mut kernel, mut user) = (created, created, created);
    ensure!(
        unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } != 0,
        IDENTITY
    );
    Ok(ticks(created))
}

fn identity_error(code: u32) -> &'static str {
    if code == ERROR_ACCESS_DENIED {
        DENIED
    } else {
        IDENTITY
    }
}

fn query_process(pid: u32) -> Result<OwnedHandle> {
    // A pipe ACL does not grant SYNCHRONIZE on the service process.
    // Only query the image, creation time, and exit status.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        bail!(identity_error(unsafe { GetLastError() }));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

pub(super) struct Peer {
    process: OwnedHandle,
    pid: u32,
    created: u64,
    mode: Mode,
    key: String,
    first: Option<OwnedHandle>,
}

impl Peer {
    pub(super) fn connect() -> Result<Self> {
        let sid = crate::tunnel::current_user_sid().map_err(|_| anyhow!(IDENTITY))?;
        let key = crate::core_pin::sha256(sid.as_bytes()).map_err(|_| anyhow!(IDENTITY))?;
        let mut before: FILETIME = unsafe { zeroed() };
        unsafe { GetSystemTimeAsFileTime(&mut before) };
        let (mode, first) = unique(Mode::Service.open(&key)?, Mode::Sidecar.open(&key)?)?;
        let pid = server_pid(&first)?;
        let process = query_process(pid)?;
        let raw = process.as_raw_handle();
        let created = creation_time(raw)?;
        // Reject a replacement born during the PID lookup. Keep this process
        // object pinned across every subsequent one-request connection.
        ensure!(created != 0 && created < ticks(before), IDENTITY);
        mode.verify_image(raw, &first)?;
        ensure!(server_pid(&first)? == pid, CHANGED);
        let peer = Self {
            process,
            pid,
            created,
            mode,
            key,
            first: Some(first),
        };
        peer.check_live()?;
        Ok(peer)
    }

    fn check_live(&self) -> Result<()> {
        // A PID or STILL_ACTIVE alone is insufficient. Compare each fresh
        // PID handle to the kernel object opened by the initial probe.
        let fresh = query_process(self.pid)?;
        let raw = fresh.as_raw_handle();
        let mut code = 0u32;
        ensure!(
            unsafe { CompareObjectHandles(raw, self.process.as_raw_handle()) } != 0
                && creation_time(raw)? == self.created
                && unsafe { GetExitCodeProcess(raw, &mut code) } != 0
                && code == STILL_ACTIVE as u32,
            CHANGED
        );
        Ok(())
    }

    pub(super) fn exchange(&mut self, request: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        ensure!(!request.is_empty(), TRANSFER);
        ensure!(request.len() <= LIMIT, TOO_LARGE);
        let deadline = deadline.min(Instant::now() + Duration::from_secs(8));
        ensure!(Instant::now() < deadline, TIMEOUT);
        self.check_live()?;
        let pipe = match self.first.take() {
            Some(pipe) => pipe,
            None => self.mode.open(&self.key)?.ok_or_else(|| anyhow!(CHANGED))?,
        };
        ensure!(self.mode.other().open(&self.key)?.is_none(), MULTIPLE);
        ensure!(server_pid(&pipe)? == self.pid, CHANGED);
        self.check_live()?;
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        ensure!(!event.is_null(), TRANSFER);
        let io = Exchange {
            pipe,
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            deadline,
        };
        ensure!(
            io.perform(Operation::Write(request))? == Some(request.len()),
            TRANSFER
        );
        let response = receive(|buf| io.perform(Operation::Read(buf)))?;
        self.check_live()?;
        ensure!(Instant::now() < deadline, TIMEOUT);
        Ok(response)
    }
}

enum Operation<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

struct Exchange {
    pipe: OwnedHandle,
    event: OwnedHandle,
    deadline: Instant,
}

fn millis(left: Duration) -> u32 {
    left.as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(u32::MAX - 1)) as u32
}

fn io_error(reading: bool, code: u32) -> Result<Option<usize>> {
    if reading && code == ERROR_BROKEN_PIPE {
        Ok(None)
    } else {
        bail!(TRANSFER)
    }
}

impl Exchange {
    // One operation at a time. A completed, short write is never replayed.
    fn perform(&self, operation: Operation<'_>) -> Result<Option<usize>> {
        let pipe = self.pipe.as_raw_handle();
        let event = self.event.as_raw_handle();
        let reading = matches!(operation, Operation::Read(_));
        let mut count = 0;
        let mut overlapped: OVERLAPPED = unsafe { zeroed() };
        overlapped.hEvent = event;
        let op = std::ptr::addr_of_mut!(overlapped);
        ensure!(unsafe { ResetEvent(event) } != 0, TRANSFER);
        ensure!(Instant::now() < self.deadline, TIMEOUT);
        // SAFETY: all handles, the original buffer and OVERLAPPED stay live
        // until completion. After IO_PENDING there is no early return before
        // reaping the operation, including if cancellation races completion.
        let started = unsafe {
            match operation {
                Operation::Read(buf) => {
                    ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, null_mut(), op)
                }
                Operation::Write(buf) => {
                    WriteFile(pipe, buf.as_ptr(), buf.len() as u32, null_mut(), op)
                }
            }
        };
        if started == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return io_error(reading, code);
            }
            let wait_ms = millis(self.deadline.saturating_duration_since(Instant::now()));
            let status = unsafe { WaitForSingleObject(event, wait_ms) };
            if status != WAIT_OBJECT_0 {
                unsafe {
                    CancelIoEx(pipe, op);
                    GetOverlappedResult(pipe, op, &mut count, 1);
                }
                if status == WAIT_TIMEOUT {
                    bail!(TIMEOUT);
                }
                bail!(CHANGED);
            }
        }
        // Collect bytes from the OVERLAPPED even on immediate success.
        if unsafe { GetOverlappedResult(pipe, op, &mut count, 1) } == 0 {
            return io_error(reading, unsafe { GetLastError() });
        }
        ensure!(Instant::now() < self.deadline, TIMEOUT);
        Ok(Some(count as usize))
    }
}

fn receive(mut read: impl FnMut(&mut [u8]) -> Result<Option<usize>>) -> Result<Vec<u8>> {
    let mut response = Vec::new();
    let mut block = [0u8; 8192];
    loop {
        // At the exact limit ask for one byte to distinguish EOF from truncation.
        let size = block.len().min(LIMIT + 1 - response.len());
        let Some(n) = read(&mut block[..size])? else {
            return Ok(response);
        };
        // A successful zero-byte read may be a zero-byte pipe message, not EOF.
        ensure!((1..=size).contains(&n), TRANSFER);
        ensure!(n <= LIMIT - response.len(), TOO_LARGE);
        response.extend_from_slice(&block[..n]);
    }
}

/// No SID lookup, process query, clock, pipe or filesystem access.
pub(super) fn self_check() -> Result<()> {
    ensure!(
        identity_error(ERROR_ACCESS_DENIED) == DENIED
            && identity_error(ERROR_FILE_NOT_FOUND) == IDENTITY
    );
    let key = "ab".repeat(32);
    ensure!(Mode::Service.name(&key)? == format!(r"\\.\pipe\verge-mihomo-production-{key}"));
    ensure!(Mode::Sidecar.name(&key)? == format!(r"\\.\pipe\verge-mihomo-sidecar-release-{key}"));
    ensure!(Mode::Service.name(&"z".repeat(64)).is_err());
    ensure!(Mode::Sidecar.name(&key[..63]).is_err());
    ensure!(unique(None::<()>, None).is_err() && unique(Some(()), Some(())).is_err());
    ensure!(unique(Some(()), None)?.0 == Mode::Service);
    ensure!(unique(None, Some(()))?.0 == Mode::Sidecar);
    ensure!(Mode::Service.matches_session(Some(0), None));
    ensure!(!Mode::Service.matches_session(None, None));
    ensure!(!Mode::Service.matches_session(Some(2), None));
    ensure!(Mode::Sidecar.matches_session(Some(2), Some(2)));
    ensure!(!Mode::Sidecar.matches_session(Some(0), Some(0)));
    ensure!(!Mode::Sidecar.matches_session(Some(2), Some(3)));
    ensure!(!Mode::Sidecar.matches_session(None, Some(2)));
    ensure!(!Mode::Sidecar.matches_session(Some(2), None));
    let service = r"C:\ProgramData\clash-verge-service\cores\verge-mihomo.exe";
    let sidecar = r"C:\Program Files\Clash Verge\verge-mihomo-alpha.EXE";
    ensure!(Mode::Service.matches_image(r"C:\ProgramData", service));
    ensure!(Mode::Sidecar.matches_image(r"C:\Program Files", sidecar));
    for image in [
        service,
        r"C:\Users\Public\Clash Verge\verge-mihomo.exe",
        r"C:\Program Files\Clash Verge\verge-mihomo.exe.bak",
        r"C:\Program Files\Clash Verge\..\verge-mihomo.exe",
        r"C:\Program Files\Clash Verge\mihomo.exe",
    ] {
        ensure!(!Mode::Sidecar.matches_image(r"C:\Program Files", image));
    }
    ensure!(millis(Duration::ZERO) == 0 && millis(Duration::from_nanos(1_000_001)) == 2);
    ensure!(io_error(true, ERROR_BROKEN_PIPE)?.is_none());
    ensure!(io_error(false, ERROR_BROKEN_PIPE).is_err());
    ensure!(io_error(true, windows_sys::Win32::Foundation::ERROR_NO_DATA).is_err());
    ensure!(receive(|_| Ok(Some(0))).is_err());
    fn simulated(mut left: usize, timeout: bool) -> Result<Vec<u8>> {
        receive(|buf| {
            if left == 0 {
                ensure!(!timeout, TIMEOUT);
                return Ok(None);
            }
            let n = left.min(buf.len()).min(4051);
            buf[..n].fill(42);
            left -= n;
            Ok(Some(n))
        })
    }
    let exact = simulated(LIMIT, false)?;
    ensure!(exact.len() == LIMIT && exact.iter().all(|&b| b == 42));
    ensure!(simulated(LIMIT + 1, false).is_err() && simulated(LIMIT, true).is_err());
    Ok(())
}
