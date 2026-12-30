//! Only the pinned, offline convert-ruleset entry point. Start suspended and
//! assign the child to a private job before allowing it to run. The output
//! path belongs to a fresh local, one-instance pipe, never a user file.
use super::{files::Input, Kind, LIMIT};
use anyhow::{anyhow, bail, ensure, Result};
use std::{
    ffi::{OsStr, OsString},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        ReadFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_INBOUND,
    },
    System::{
        JobObjects::*,
        Pipes::*,
        SystemInformation::GetSystemWindowsDirectoryW,
        Threading::*,
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};
const TIMEOUT: &str = "离线转换超时";
const IO_ERR: &str = "无法读取离线转换结果";
const INVALID: &str = "转换失败，请核对规则种类、文件完整性及资源限制";
pub fn unelevated() -> Result<()> {
    let mut raw = null_mut();
    // SAFETY: the token handle is an out parameter. No privileges are enabled.
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } != 0,
        "无法确认当前账户权限"
    );
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let mut used = 0;
    ensure!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut info).cast(),
                size,
                &mut used,
            )
        } != 0
            && size == used
            && info.TokenIsElevated == 0,
        "请用普通权限运行迁移助手"
    );
    Ok(())
}
fn wide(v: impl AsRef<OsStr>) -> Vec<u16> {
    v.as_ref().encode_wide().chain([0]).collect()
}
fn job() -> Result<OwnedHandle> {
    // SAFETY: all created handles in this module are non-inheritable.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    ensure!(!raw.is_null(), "无法建立转换进程限制");
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_JOB_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.JobMemoryLimit = 256 * 1024 * 1024;
    ensure!(
        unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        } != 0,
        "无法限制转换内存"
    );
    Ok(job)
}
fn pipe() -> Result<(OwnedHandle, String)> {
    let mut rand = [0u8; 24];
    ensure!(
        unsafe {
            BCryptGenRandom(
                null_mut(),
                rand.as_mut_ptr(),
                rand.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } >= 0,
        "无法创建随机标识"
    );
    let suffix: String = rand.iter().map(|v| format!("{v:02x}")).collect();
    let name = format!(r"\\.\pipe\River.Offline.MRS.{suffix}");
    let raw = unsafe {
        CreateNamedPipeW(
            wide(&name).as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            65536,
            0,
            null(),
        )
    };
    ensure!(raw != INVALID_HANDLE_VALUE, "无法建立离线输出通道");
    Ok((unsafe { OwnedHandle::from_raw_handle(raw) }, name))
}
fn env_block() -> Result<Vec<u16>> {
    let mut sys = [0u16; 32768];
    let n = unsafe { GetSystemWindowsDirectoryW(sys.as_mut_ptr(), sys.len() as u32) } as usize;
    ensure!(n > 0 && n < sys.len(), "无法定位 Windows 目录");
    let mut root = OsString::from("SystemRoot=");
    root.push(OsString::from_wide(&sys[..n]));
    let mut vars = wide("GOMAXPROCS=2\0GOMEMLIMIT=134217728B\0GOTRACEBACK=none");
    vars.extend(wide(root));
    vars.push(0);
    Ok(vars)
}
struct Runner {
    process: OwnedHandle,
    pid: u32,
    _job: OwnedHandle,
}
fn spawn(core: &Input, source: &Input, kind: Kind, target: &str) -> Result<Runner> {
    let mode = kind.as_str();
    let app = core.path();
    let src = source.path();
    let home = app.parent().ok_or_else(|| anyhow!("内核目录无效"))?;
    let job = job()?;
    let env = env_block()?;
    let mut info: STARTUPINFOW = unsafe { zeroed() };
    info.cb = size_of::<STARTUPINFOW>() as u32;
    let mut proc: PROCESS_INFORMATION = unsafe { zeroed() };
    // Both filesystem paths are normalized local files with no quotes or
    // trailing backslashes. Neither the program nor the verb is user supplied.
    let mut cmd = wide(format!(
        "\"{}\" convert-ruleset {mode} mrs \"{}\" \"{target}\"",
        app.display(),
        src.display()
    ));
    ensure!(cmd.len() < 32767, "文件路径过长");
    let ok = unsafe {
        CreateProcessW(
            wide(app).as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            wide(home).as_ptr(),
            &info,
            &mut proc,
        )
    };
    ensure!(ok != 0, "无法启动随包转换程序");
    // SAFETY: successful CreateProcessW returns two independently owned handles.
    let process = unsafe { OwnedHandle::from_raw_handle(proc.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(proc.hThread) };
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        // No child code ran. This is the newly created suspended process only.
        unsafe {
            TerminateProcess(process.as_raw_handle(), 2);
        }
        bail!("无法应用转换进程限制");
    }
    ensure!(
        unsafe { ResumeThread(thread.as_raw_handle()) } != u32::MAX,
        "无法运行转换程序"
    );
    Ok(Runner {
        process,
        pid: proc.dwProcessId,
        _job: job,
    })
}
fn millis(deadline: Instant) -> u32 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(12000) as u32
}
struct Channel<'a> {
    h: HANDLE,
    event: OwnedHandle,
    task: &'a Runner,
    deadline: Instant,
}
impl Channel<'_> {
    fn perform(&self, buf: Option<&mut [u8]>) -> Result<usize> {
        ensure!(millis(self.deadline) > 0, TIMEOUT);
        let mut op: OVERLAPPED = unsafe { zeroed() };
        op.hEvent = self.event.as_raw_handle();
        ensure!(unsafe { ResetEvent(op.hEvent) } != 0, IO_ERR);
        let mut count = 0;
        let connecting = buf.is_none();
        // SAFETY: the buffer and the OVERLAPPED are never dropped or moved
        // during pending I/O. Cancellation below always waits for completion.
        let ok = match buf {
            None => unsafe { ConnectNamedPipe(self.h, &mut op) },
            Some(v) => unsafe {
                ReadFile(self.h, v.as_mut_ptr(), v.len() as u32, &mut count, &mut op)
            },
        };
        if ok != 0 {
            return Ok(count as usize);
        }
        let error = unsafe { GetLastError() };
        if connecting && error == ERROR_PIPE_CONNECTED {
            return Ok(0);
        }
        if !connecting && (error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA) {
            return Ok(0);
        }
        ensure!(error == ERROR_IO_PENDING, IO_ERR);
        let waits = [op.hEvent, self.task.process.as_raw_handle()];
        let wait = unsafe {
            WaitForMultipleObjects(
                if connecting { 2 } else { 1 },
                waits.as_ptr(),
                0,
                millis(self.deadline),
            )
        };
        if wait != WAIT_OBJECT_0 {
            unsafe {
                CancelIoEx(self.h, &op);
                GetOverlappedResult(self.h, &op, &mut count, 1);
            }
            if wait == WAIT_TIMEOUT {
                bail!(TIMEOUT);
            }
            bail!(INVALID);
        }
        if unsafe { GetOverlappedResult(self.h, &op, &mut count, 1) } == 0 {
            let reason = unsafe { GetLastError() };
            if !connecting && (reason == ERROR_BROKEN_PIPE || reason == ERROR_NO_DATA) {
                return Ok(0);
            }
            bail!(IO_ERR);
        }
        Ok(count as usize)
    }
}
pub fn text(
    core: &Input,
    source: &Input,
    kind: Kind,
    cap: usize,
    deadline: Instant,
) -> Result<String> {
    ensure!(deadline > Instant::now(), TIMEOUT);
    let deadline = deadline.min(Instant::now() + Duration::from_secs(10));
    let (server, name) = pipe()?;
    let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    ensure!(!raw.is_null(), IO_ERR);
    let event = unsafe { OwnedHandle::from_raw_handle(raw) };
    let task = spawn(core, source, kind, &name)?;
    let handle = server.as_raw_handle();
    let io = Channel {
        h: handle,
        event,
        task: &task,
        deadline,
    };
    io.perform(None)?;
    let mut pid = 0;
    ensure!(
        unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } != 0 && pid == task.pid,
        "离线输出来源异常"
    );
    let mut out = Vec::new();
    let mut part = vec![0u8; 65536];
    loop {
        let n = io.perform(Some(&mut part))?;
        if n == 0 {
            break;
        }
        ensure!(
            n <= part.len() && out.len() + n <= cap.min(LIMIT),
            "转换后规则超过 8 MiB 上限"
        );
        out.extend_from_slice(&part[..n]);
    }
    let child = task.process.as_raw_handle();
    ensure!(
        unsafe { WaitForSingleObject(child, millis(deadline)) } == WAIT_OBJECT_0,
        TIMEOUT
    );
    let mut code = 0;
    ensure!(
        unsafe { GetExitCodeProcess(child, &mut code) } != 0 && code == 0 && !out.is_empty(),
        INVALID
    );
    String::from_utf8(out).map_err(|_| anyhow!(INVALID))
}
