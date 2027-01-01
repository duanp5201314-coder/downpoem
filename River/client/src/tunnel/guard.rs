//! Local, read-only adapter checks. No device operations or authorization changes.
//! An earlier TUN2 receipt is a hint only. It confers no authority.
use anyhow::{bail, ensure, Context, Result};
use std::{
    sync::atomic::{AtomicU16, AtomicU8, Ordering::SeqCst},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::*,
    System::Services::{SERVICE_QUERY_STATUS, SERVICE_STOPPED, SERVICE_STOP_PENDING},
};
use winreg::{
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE},
    RegKey,
};

const OWNER: &str = r"Software\RiverMihomo\TunGuard";
const NET: &str = r"{4D36E972-E325-11CE-BFC1-08002BE10318}";
pub(super) const ALIAS_LEFT: &str =
    "上次记录的 River 网卡还在接口列表中，未显示为已连接。请稍后检查 TUN 状态。";
pub(super) const ROW_LEFT: &str =
    "设备和连接记录均已消失，但接口列表中仍有未连接的 River。请稍后检查 TUN 状态。";
pub(super) const LINGER_ROW: &str =
    "上次服务退出未确认网卡释放（1109）。等待 120 秒后，设备和连接记录已清除，接口仍在。本轮未请求启动服务。";
pub(super) const LINGER_ALIAS: &str =
    "上次服务退出未确认网卡释放（1109）。等待 120 秒后，接口和设备或连接记录仍在。本轮未请求启动服务。";
pub(super) const LINGER_RECORD: &str =
    "上次服务退出未确认网卡释放（1109）。等待 120 秒后，设备或连接记录仍在。本轮未请求启动服务。";
pub(super) const EXIT_CHANGED: &str =
    "等待网卡释放时服务退出记录已变化。本轮未请求启动服务。";
pub(super) const LINK_LEFT: &str = "上次记录的 River 网卡仍有连接记录。请稍后检查 TUN 状态。";
pub(super) const DEVICE_LEFT: &str = "系统仍能找到上次的 River 网卡设备。请稍后检查 TUN 状态。";
pub(super) const GHOST_LEFT: &str =
    "系统仍保留上次 River 网卡的离线设备记录。请稍后检查 TUN 状态。";
pub(super) const ACTIVE: &str = "同名 River 网卡仍处于连接状态。已保留当前连接，未启动新会话。";
pub(super) const CHANGED: &str = "River 网卡身份与记录不符或已变化。已保留设备，请勿卸载网卡。";
pub(super) const OTHER: &str = "发现同名 River 网卡，缺少可核对的记录。已保留设备，请勿卸载网卡。";
pub(super) const BUSY: &str = "RiverTun 正在运行或启动中，已保留现有会话。";
pub(crate) const CHECK_FAILED: &str = "未能确认 River 网卡状态。";
pub(super) const CHECK_LATE: &str = "启动前最后一次核对超时。本轮未请求启动服务。";

#[derive(Debug)]
pub(crate) struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("已取消本次 TUN 启动。")
    }
}
impl std::error::Error for Cancelled {}

// The worker is the only producer of requests. The window may cancel a
// pending check; exiting the application closes the gate permanently.
#[derive(Default)]
pub(crate) struct LaunchCheck(AtomicU8, AtomicU16);
impl LaunchCheck {
    const IDLE: u8 = 0;
    const CHECKING: u8 = 1;
    const CANCELLED: u8 = 2;
    const CLOSED: u8 = 3;

    pub(crate) fn closed(&self) -> bool {
        self.0.load(SeqCst) == Self::CLOSED
    }

    // Progress is mirrored only into the desktop's separate, non-authoritative
    // copy. Cancellation always goes back to the process running preflight.
    pub(crate) fn display_sample(&self) -> (bool, u16) {
        (self.waiting(), self.1.load(SeqCst))
    }
    pub(crate) fn display_update(&self, checking: bool, sample: u16) {
        self.1.store(sample, SeqCst);
        if !self.closed() {
            self.0.store(if checking { Self::CHECKING } else { Self::IDLE }, SeqCst);
        }
    }
    pub(crate) fn waiting(&self) -> bool {
        self.0.load(SeqCst) == Self::CHECKING
    }
    // UI only. The deadline and the decision to submit belong to the worker.
    pub(crate) fn release_seconds(&self) -> Option<u8> {
        self.release_progress().map(|(seconds, _)| seconds)
    }

    // Publish one coherent sample, without retaining an alias, ID or error text.
    fn publish(&self, seconds: u8, state: Option<State>) {
        let kind = match state {
            Some(State::Pending(Residue::RowOnly)) => 1,
            Some(State::Pending(Residue::Alias)) => 2,
            Some(State::Pending(Residue::Device)) => 3,
            Some(State::Pending(Residue::Connection)) => 4,
            Some(State::Pending(Residue::Ghost)) => 5,
            Some(State::Clear) => 6,
            _ => 7,
        };
        self.1.store(u16::from_le_bytes([seconds, kind]), SeqCst);
    }

    pub(crate) fn release_progress(&self) -> Option<(u8, &'static str)> {
        let [seconds, kind] = self.1.load(SeqCst).to_le_bytes();
        if seconds == 0 || !self.waiting() {
            return None;
        }
        let reason = match kind {
            1 => "设备和连接记录已消失，Windows 仍列出旧接口",
            2 => "旧接口及设备或连接记录仍在",
            3 => "Windows 仍能找到上次的设备",
            4 => "上次的连接记录仍在",
            5 => "上次的离线设备记录仍在",
            6 => "首次检查已通过，正在复核",
            _ => "暂时读不到网卡状态，正在复查",
        };
        Some((seconds, reason))
    }
    pub(crate) fn cancel(&self) -> bool {
        self.0
            .compare_exchange(Self::CHECKING, Self::CANCELLED, SeqCst, SeqCst)
            .is_ok()
    }
    pub(crate) fn close(&self) {
        self.0.store(Self::CLOSED, SeqCst);
    }
    pub(super) fn checking(&self) -> Result<()> {
        ensure!(self.waiting(), Cancelled);
        Ok(())
    }
    pub(super) fn preflight(&self, check: impl FnOnce() -> Result<()>) -> Result<()> {
        ensure!(
            self.0
                .compare_exchange(Self::IDLE, Self::CHECKING, SeqCst, SeqCst)
                .is_ok(),
            Cancelled
        );
        let result = check();
        self.1.store(0, SeqCst);
        // This transition commits the request. A racing cancellation must
        // either suppress submission or see that it is already too late.
        let previous = self.0.try_update(SeqCst, SeqCst, |s| {
            (s != Self::CLOSED).then_some(Self::IDLE)
        });
        ensure!(previous == Ok(Self::CHECKING), Cancelled);
        result
    }
}
fn valid(g: &str) -> bool {
    g.len() == 38
        && g.bytes().enumerate().all(|(i, c)| match i {
            0 => c == b'{',
            37 => c == b'}',
            9 | 14 | 19 | 24 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
        && !g.eq_ignore_ascii_case("{00000000-0000-0000-0000-000000000000}")
}
fn instance(g: &str) -> String {
    format!(r"SWD\Wintun\{g}")
}
fn receipt() -> Result<Option<String>> {
    match RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(OWNER)
        .and_then(|key| key.get_value::<String, _>("LastStarted"))
    {
        Ok(g) if valid(&g) => Ok(Some(g)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => bail!(CHECK_FAILED),
    }
}
fn connection(g: &str) -> Result<Option<(String, String)>> {
    ensure!(valid(g), CHECK_FAILED);
    let path = format!(r"SYSTEM\CurrentControlSet\Control\Network\{NET}\{g}\Connection");
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => bail!(CHECK_FAILED),
    };
    Ok(Some((
        key.get_value("Name").context(CHECK_FAILED)?,
        key.get_value("PnpInstanceID").context(CHECK_FAILED)?,
    )))
}
#[derive(PartialEq, Debug, Clone, Copy)]
enum Pnp {
    Live,
    Ghost,
    Gone,
}
fn locate(id: &str, flag: u32) -> Result<Option<u32>> {
    let mut dev = 0;
    let name = super::wide(id);
    // The ID is derived from a canonical GUID and remains live for this call.
    match unsafe { CM_Locate_DevNodeW(&mut dev, name.as_ptr(), flag) } {
        CR_SUCCESS => Ok(Some(dev)),
        CR_NO_SUCH_DEVNODE => Ok(None),
        _ => bail!(CHECK_FAILED),
    }
}
fn pnp(g: &str) -> Result<Pnp> {
    ensure!(valid(g), CHECK_FAILED);
    let id = instance(g);
    if locate(&id, CM_LOCATE_DEVNODE_NORMAL)?.is_some() {
        return Ok(Pnp::Live);
    }
    let Some(node) = locate(&id, CM_LOCATE_DEVNODE_PHANTOM)? else {
        return Ok(Pnp::Gone);
    };
    let mut buf = [0u16; 64];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let mut kind = 0;
    // Only a SWD\Wintun node in the network device class qualifies.
    let code = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            node,
            CM_DRP_CLASSGUID,
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
        )
    };
    ensure!(
        code == CR_SUCCESS && kind == 1 && size as usize <= std::mem::size_of_val(&buf),
        CHECK_FAILED
    );
    let class =
        String::from_utf16_lossy(&buf[..buf.iter().position(|c| *c == 0).unwrap_or(buf.len())]);
    ensure!(class.eq_ignore_ascii_case(NET), CHECK_FAILED);
    Ok(if locate(&id, CM_LOCATE_DEVNODE_NORMAL)?.is_none() {
        Pnp::Ghost
    } else {
        Pnp::Live
    })
}
fn stopped() -> Result<bool> {
    match super::access::Sc::service(SERVICE_QUERY_STATUS)? {
        Some(s) => Ok(s.status()?.dwCurrentState == SERVICE_STOPPED),
        None => Ok(true),
    }
}
#[derive(Debug, PartialEq, Clone, Copy)]
enum State {
    Clear,
    Block,
    Active,
    Changed,
    Busy,
    // A matching receipt is only a reason to wait, never permission to start.
    Pending(Residue),
}
#[derive(Debug, PartialEq, Clone, Copy)]
enum Residue {
    Alias,
    RowOnly,
    Connection,
    Device,
    Ghost,
}
fn policy(
    g: &str,
    owner: Option<&str>,
    alias: Option<(&str, bool)>,
    link: Option<(&str, &str)>,
    meta: Option<&str>,
    dev: Pnp,
    idle: bool,
) -> State {
    if !idle {
        return State::Busy;
    }
    if !valid(g) || owner.is_none() {
        return State::Block;
    }
    if owner != Some(g)
        || meta.is_some_and(|m| m.eq_ignore_ascii_case(g))
        || alias.is_some_and(|(id, _)| !id.eq_ignore_ascii_case(g))
        || link.is_some_and(|(name, id)| name != "River" || !id.eq_ignore_ascii_case(&instance(g)))
    {
        return State::Changed;
    }
    if let Some((_, up)) = alias {
        return if up {
            State::Active
        } else if dev == Pnp::Gone && link.is_none() {
            State::Pending(Residue::RowOnly)
        } else {
            State::Pending(Residue::Alias)
        };
    }
    match dev {
        Pnp::Live => State::Pending(Residue::Device),
        Pnp::Ghost => State::Pending(Residue::Ghost),
        Pnp::Gone if link.is_some() => State::Pending(Residue::Connection),
        Pnp::Gone => State::Clear,
    }
}
fn snapshot() -> Result<State> {
    snapshot_for(receipt()?.as_deref())
}
fn snapshot_for(saved: Option<&str>) -> Result<State> {
    let alias = crate::engine::adapter_identity("River")?;
    let Some(g) = saved else {
        return Ok(match alias {
            None => State::Clear,
            Some((_, true)) => State::Active,
            Some(_) => State::Block,
        });
    };
    let link = connection(g)?;
    // With a recorded identity, name removal alone cannot prove PnP teardown.
    let meta = crate::engine::adapter_identity("Meta")?;
    Ok(policy(
        g,
        saved,
        alias.as_ref().map(|(a, b)| (a.as_str(), *b)),
        link.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
        meta.as_ref().map(|v| v.0.as_str()),
        pnp(g)?,
        stopped()?,
    ))
}
fn pinned_snapshot() -> Result<impl FnMut() -> Result<State>> {
    let saved = receipt()?;
    Ok(move || {
        let state = snapshot_for(saved.as_deref());
        // Losing or replacing the hint must not turn an earlier conflict into Clear.
        if receipt()? != saved {
            return Ok(State::Changed);
        }
        state
    })
}

// Only the first rollback probe after a confirmed start may wait for that
// service to exit. STOPPED still requires the caller's full takeover_check.
pub(super) fn takeover_wait_stopped(svc: &super::access::Sc, expected_pid: u32) -> Result<()> {
    takeover_wait_service(svc, RollbackWait::Connected(expected_pid))
}

// Only after this request's StartServiceW succeeded but its channel never
// opened. The host may still be waiting up to 15 s for the handshake.
pub(super) fn takeover_wait_unconnected(
    svc: &super::access::Sc,
    observed: Option<u32>,
) -> Result<()> {
    takeover_wait_service(svc, RollbackWait::Unconnected(observed))
}

enum RollbackWait {
    Connected(u32),
    Unconnected(Option<u32>),
}

fn takeover_wait_service(svc: &super::access::Sc, wait: RollbackWait) -> Result<()> {
    let started = std::time::Instant::now();
    takeover_stop_window(
        wait,
        || {
            let s = svc.status()?;
            Ok((s.dwCurrentState, s.dwProcessId))
        },
        || started.elapsed(),
        thread::sleep,
    )
}

fn takeover_stop_window(
    wait: RollbackWait,
    mut status: impl FnMut() -> Result<(u32, u32)>,
    elapsed: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
) -> Result<()> {
    use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};
    const STEP: Duration = Duration::from_millis(100);
    const TIMEOUT: &str = "等待 RiverTun 服务停止超时。";
    const CHANGED: &str = "RiverTun 服务进程已变化。";
    let (limit, mut expected) = match wait {
        RollbackWait::Connected(pid) => (Duration::from_secs(11), Some(pid)),
        RollbackWait::Unconnected(observed) => (Duration::from_secs(18), observed),
    };
    ensure!(expected != Some(0), "无法确认本次 RiverTun 服务进程。");
    let mut stopping = false;
    loop {
        ensure!(elapsed() <= limit, TIMEOUT);
        let (state, pid) = status().map_err(|_| anyhow::anyhow!("无法读取 RiverTun 服务状态。"))?;
        let spent = elapsed();
        ensure!(spent <= limit, TIMEOUT);
        // SCM does not define a PID for STOPPED and may clear it during
        // STOP_PENDING. Once shutdown begins, never follow a running service.
        match state {
            SERVICE_STOPPED => return Ok(()),
            // The PID may be undefined here. It is never used until a RUNNING sample.
            SERVICE_START_PENDING if !stopping && expected.is_none() => {}
            SERVICE_RUNNING if !stopping => ensure!(pid != 0, CHANGED),
            SERVICE_STOP_PENDING => stopping = true,
            _ => bail!("RiverTun 服务状态已变化。"),
        }
        // A zero STOP_PENDING PID cannot erase a previously observed identity.
        if state != SERVICE_START_PENDING && pid != 0 {
            match expected {
                Some(previous) => ensure!(pid == previous, CHANGED),
                None => expected = Some(pid),
            }
        }
        ensure!(spent <= limit - STEP, TIMEOUT);
        pause(STEP);
    }
}

// The caller owns the Meta and route checks. snapshot_for still rejects a
// Meta alias sharing the recorded River GUID, even when Meta is allowed up.
pub(super) fn takeover_check(svc: &super::access::Sc, wait_for_removal: bool) -> Result<()> {
    let started = std::time::Instant::now();
    takeover_window(
        wait_for_removal,
        || {
            let s = svc.status()?;
            Ok((s.dwCurrentState, s.dwWin32ExitCode, s.dwServiceSpecificExitCode))
        },
        receipt,
        snapshot_for,
        || started.elapsed(),
        thread::sleep,
    )
}

fn takeover_window(
    wait_for_removal: bool,
    mut status: impl FnMut() -> Result<(u32, u32, u32)>,
    mut owner: impl FnMut() -> Result<Option<String>>,
    mut probe: impl FnMut(Option<&str>) -> Result<State>,
    elapsed: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
) -> Result<()> {
    const STEP: Duration = Duration::from_millis(100);
    const LIMIT: Duration = Duration::from_secs(2);
    const ID_CHANGED: &str = "River 网卡身份已变化。";
    const STATUS_CHANGED: &str = "RiverTun 服务状态已变化。";
    const LATE: &str = "River 网卡检查超时。";
    let mut read_status = || status().map_err(|_| anyhow::anyhow!("无法读取 RiverTun 服务状态。"));
    let mut read_owner = || owner().map_err(|_| anyhow::anyhow!("无法读取 River 网卡记录。"));
    let initial = read_status()?;
    ensure!(initial.0 == SERVICE_STOPPED, "RiverTun 服务尚未停止。");
    // Pin absence too: a first run with no receipt must stay a first run.
    let saved = read_owner()?;
    ensure!(elapsed() <= LIMIT, LATE);
    let mut confirm = || -> Result<()> {
        ensure!(elapsed() <= LIMIT, LATE);
        ensure!(read_status()? == initial, STATUS_CHANGED);
        ensure!(read_owner()? == saved, ID_CHANGED);
        ensure!(elapsed() <= LIMIT, LATE);
        Ok(())
    };
    let mut clear = false;
    loop {
        let state = probe(saved.as_deref()).map_err(|_| anyhow::anyhow!(CHECK_FAILED))?;
        confirm()?;
        match state {
            State::Clear if clear => return Ok(()),
            State::Clear => clear = true,
            State::Pending(_) if wait_for_removal && elapsed() <= LIMIT - STEP => clear = false,
            State::Pending(_) => bail!("River 网卡尚未完全释放。"),
            State::Active => bail!("River 网卡仍在使用。"),
            State::Block => bail!("同名 River 网卡缺少可核对的记录。"),
            State::Changed => bail!(ID_CHANGED),
            State::Busy => bail!(STATUS_CHANGED),
        }
        // Never shorten the gap between clear samples near the deadline.
        ensure!(elapsed() <= LIMIT - STEP, LATE);
        pause(STEP);
        confirm()?;
    }
}

fn pending_hint(kind: Residue) -> &'static str {
    match kind {
        Residue::Alias => ALIAS_LEFT,
        Residue::RowOnly => ROW_LEFT,
        Residue::Connection => LINK_LEFT,
        Residue::Device => DEVICE_LEFT,
        Residue::Ghost => GHOST_LEFT,
    }
}

// A choice may only be offered after a verified, disconnected residue.
// Never infer eligibility from text or from a historical SCM exit code.
#[derive(Debug)]
pub(crate) struct ManualResidue(Residue);
impl std::fmt::Display for ManualResidue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(pending_hint(self.0))
    }
}
impl std::error::Error for ManualResidue {}

#[cfg(not(feature = "preview"))]
pub(crate) fn simulated_residue() -> anyhow::Error {
    anyhow::Error::new(ManualResidue(Residue::Alias))
}

fn ready(state: State) -> Result<()> {
    match state {
        State::Clear => Ok(()),
        State::Pending(kind) => bail!(pending_hint(kind)),
        State::Active => bail!(ACTIVE),
        State::Changed => bail!(CHANGED),
        State::Busy => bail!(BUSY),
        State::Block => bail!(OTHER),
    }
}
pub(crate) fn ensure_meta_free(meta: bool) -> Result<()> {
    ensure!(!meta, super::META_IN_USE);
    Ok(())
}
pub(crate) fn check_meta() -> Result<()> {
    ensure_meta_free(crate::engine::adapter_up("Meta")? == Some(true))
}
#[cfg(not(feature = "preview"))]
fn start_window(
    mut read: impl FnMut() -> Result<(bool, u32)>,
    adapter: impl FnMut() -> Result<State>,
    elapsed: impl Fn() -> Duration,
    mut pause: impl FnMut(),
) -> Result<()> {
    // The offline simulator can model states with no prior SCM exit code.
    service_window(
        Window::Watch,
        || read().map(|(meta, state)| (meta, (state, 0, 0))),
        adapter,
        elapsed,
        |_| pause(),
        &LaunchCheck::default(),
    )
}

fn release_error(status: (u32, u32, u32)) -> bool {
    status.0 == SERVICE_STOPPED
        && super::ServiceStage::decode(status.1, status.2) == Some(super::ServiceStage::Release)
}

// Only the cancellable, query-only desktop watch may wait for Windows to
// retire an adapter. A Start command never buys another long wait.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    Quick,
    Login,
    Watch,
    Final,
}

// The last SCM status is evidence for waiting only, never for ignoring a row.
// One deadline from the first STOPPED observation, including all read costs.
fn service_window(
    window: Window,
    mut read: impl FnMut() -> Result<(bool, (u32, u32, u32))>,
    mut adapter: impl FnMut() -> Result<State>,
    elapsed: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
    progress: &LaunchCheck,
) -> Result<()> {
    // The service can spend 9 s releasing the adapter and up to 1.2 s
    // confirming removal after child exit. Never queue behind a live session.
    const QUICK_LIMIT: Duration = Duration::from_secs(3);
    const STOP_LIMIT: Duration = Duration::from_secs(12);
    const RELEASE_LIMIT: Duration = Duration::from_secs(12);
    const PROBE_LIMIT: Duration = Duration::from_secs(2);
    const LINGER_LIMIT: Duration = Duration::from_secs(120);
    const STEP: Duration = Duration::from_millis(100);
    const SLOW_STEP: Duration = Duration::from_millis(500);
    let mut idle_since = None;
    let mut saw_residue = false;
    let mut extended = false;
    let mut initial_status = None;
    let mut unreadable_since = None;
    let mut clear = false;
    loop {
        let mut delay = STEP;
        let (meta, status) = read()?;
        ensure_meta_free(meta)?;
        match status.0 {
            SERVICE_STOP_PENDING => {
                ensure!(window != Window::Final, BUSY);
                ensure!(idle_since.is_none(), "RiverTun 状态已变化，已取消启动。");
                let limit = if window == Window::Quick { QUICK_LIMIT } else { STOP_LIMIT };
                let spent = elapsed();
                ensure!(
                    spent < limit,
                    "上次 RiverTun 仍在退出，本次没有启动。请稍后检查 TUN 状态。"
                );
                delay = delay.min(limit - spent);
            }
            SERVICE_STOPPED => {
                let observed = elapsed();
                ensure!(
                    idle_since.is_some() || observed <= STOP_LIMIT,
                    "上次 RiverTun 仍在退出，本次没有启动。请稍后检查 TUN 状态。"
                );
                // The final check includes opening its snapshot, all probes
                // and the terminal Meta/SCM read in a single short budget.
                let since = match window {
                    Window::Final => {
                        ensure!(observed <= PROBE_LIMIT, CHECK_LATE);
                        Duration::ZERO
                    }
                    // One manual budget, including STOP_PENDING and all probes.
                    Window::Quick => *idle_since.get_or_insert(Duration::ZERO),
                    _ => *idle_since.get_or_insert(observed),
                };
                let initial = *initial_status.get_or_insert(status);
                // Even two otherwise clean reads cannot span different
                // service exit records, including before any residue is seen.
                ensure!(initial == status, EXIT_CHANGED);
                let sample = adapter();
                let waited = elapsed().saturating_sub(since);
                if sample.is_ok() {
                    unreadable_since = None;
                } else {
                    let first = *unreadable_since.get_or_insert(waited);
                    ensure!(waited.saturating_sub(first) < PROBE_LIMIT, CHECK_FAILED);
                }
                let ok = match &sample {
                    Ok(State::Clear) => true,
                    Ok(State::Pending(kind)) => {
                        saw_residue = true;
                        // On login the IP row, device and connection records
                        // may retire in any order, even after a clean stop.
                        // Only pinned, disconnected leftovers reach Pending.
                        let clean = initial == (SERVICE_STOPPED, 0, 0);
                        let release = release_error(initial);
                        let eligible = match window {
                            Window::Login => clean || release,
                            Window::Watch => {
                                (*kind == Residue::RowOnly && clean)
                                    || (matches!(kind, Residue::RowOnly | Residue::Alias) && release)
                            }
                            Window::Quick | Window::Final => false,
                        };
                        if eligible && waited <= RELEASE_LIMIT {
                            extended = true;
                        }
                        false
                    }
                    Err(_) => false,
                    Ok(blocked) => return ready(*blocked),
                };
                // The adapter clock starts once. Flapping or read errors cannot
                // reset it, and a read error never counts as a clear sample.
                let limit = if window == Window::Final {
                    PROBE_LIMIT
                } else if window == Window::Quick {
                    QUICK_LIMIT
                } else if extended {
                    LINGER_LIMIT
                } else if saw_residue {
                    RELEASE_LIMIT
                } else {
                    PROBE_LIMIT
                };
                if ok && clear && waited <= limit {
                    // The adapter read spans several APIs. Its last SCM check
                    // sees only STOPPED, so recheck the complete tuple as well
                    // as Meta before returning to the cancellation gate.
                    let (meta, latest) = read()?;
                    ensure_meta_free(meta)?;
                    ensure!(latest.0 == SERVICE_STOPPED, BUSY);
                    ensure!(latest == initial, EXIT_CHANGED);
                    ensure!(elapsed().saturating_sub(since) <= limit, CHECK_LATE);
                    return Ok(());
                }
                if waited >= limit {
                    let last = sample.context(CHECK_FAILED)?;
                    if let (Window::Quick, State::Pending(kind)) = (window, last) {
                        bail!(ManualResidue(kind));
                    }
                    if extended && release_error(initial) {
                        match last {
                            State::Pending(Residue::RowOnly) => bail!(LINGER_ROW),
                            State::Pending(Residue::Alias) => bail!(LINGER_ALIAS),
                            State::Pending(_) => bail!(LINGER_RECORD),
                            _ => {}
                        }
                    }
                    ready(last)?;
                    bail!("River 网卡状态仍在变化，未启动 TUN。");
                }
                if extended || saw_residue {
                    let remaining = limit - waited;
                    let seconds = remaining.as_nanos().div_ceil(1_000_000_000) as u8;
                    progress.publish(seconds, sample.as_ref().ok().copied());
                    delay = delay.min(remaining);
                    // Reduce idle probing. Always reserve a distinct second
                    // observation, including when a row clears near expiry.
                    if extended && !ok && waited >= RELEASE_LIMIT && remaining > SLOW_STEP + STEP {
                        delay = SLOW_STEP;
                    }
                }
                clear = ok;
            }
            _ => bail!(BUSY),
        }
        pause(delay);
    }
}

// A desktop-side, read-only early check. It cannot request a service start.
// The owner will still independently check the current receipt, service and
// network state immediately before issuing its one authorized start.
pub(crate) fn watch_release(check: &LaunchCheck, manual: bool, background: bool) -> Result<()> {
    check.preflight(|| {
        check_meta()?;
        let svc = super::access::Sc::service(SERVICE_QUERY_STATUS)?.context(super::SERVICE_REQUIRED)?;
        if !manual {
            observe_service(&svc, check, Window::Login)
        } else if background {
            observe_service(&svc, check, Window::Watch)
        } else {
            observe_service(&svc, check, Window::Quick)
        }
    })
}

pub(super) fn before_service_start(svc: &super::access::Sc, check: &LaunchCheck) -> Result<()> {
    observe_service(svc, check, Window::Final)
}

fn observe_service(svc: &super::access::Sc, check: &LaunchCheck, window: Window) -> Result<()> {
    let start = std::time::Instant::now();
    service_window(
        window,
        || {
            check.checking()?;
            let meta = crate::engine::adapter_up("Meta")? == Some(true);
            let status = svc.status()?;
            Ok((
                meta,
                (
                    status.dwCurrentState,
                    status.dwWin32ExitCode,
                    status.dwServiceSpecificExitCode,
                ),
            ))
        },
        pinned_snapshot()?,
        || start.elapsed(),
        thread::sleep,
        check,
    )
}
// A positive owner receipt only confirms its cleanup attempt. During a
// committed shutdown, let Windows retire the same adapter within whatever
// is left of the desktop's budget. No write, start, stop or repair here.
pub(crate) fn observe_shutdown(until: std::time::Instant) {
    use std::time::Instant;
    if Instant::now() >= until { return; }
    let Ok(Some(saved)) = receipt() else { return; };
    let _ = observe_retirement(
        || {
            check_meta()?;
            if !stopped()? || receipt()?.as_ref() != Some(&saved) { return Ok(State::Changed); }
            let state = snapshot_for(Some(&saved))?;
            if receipt()?.as_ref() != Some(&saved) { return Ok(State::Changed); }
            Ok(state)
        },
        || until.saturating_duration_since(Instant::now()),
        thread::sleep,
    );
}

fn observe_retirement(
    mut sample: impl FnMut() -> Result<State>,
    left: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
) -> bool {
    const STEP: Duration = Duration::from_millis(125);
    let mut clear = false;
    while !left().is_zero() {
        match sample() {
            Ok(State::Clear) if clear => return !left().is_zero(),
            Ok(State::Clear) => clear = true,
            Ok(State::Pending(_)) => clear = false,
            _ => return false,
        }
        if left() <= STEP { break; }
        pause(STEP);
    }
    false
}

#[cfg(not(feature = "preview"))]
fn check_retirement() -> Result<()> {
    use std::cell::Cell;
    let pending = State::Pending(Residue::Alias);
    for (samples, ms, count, success) in [
        (vec![State::Clear, State::Clear], 1850, 2, true),
        (vec![pending, State::Clear, pending, State::Clear, State::Clear], 650, 5, true),
        (vec![pending; 20], 500, 4, false),
        (vec![State::Clear; 2], 125, 1, false),
        (vec![State::Clear; 2], 0, 0, false),
        (vec![State::Changed], 4000, 1, false),
        (vec![State::Active], 4000, 1, false),
        (vec![State::Busy], 4000, 1, false),
        (vec![State::Block], 4000, 1, false),
    ] {
        let left = Cell::new(Duration::from_millis(ms));
        let mut n = 0;
        let done = observe_retirement(
            || { let x = samples[n]; n += 1; Ok(x) },
            || left.get(), |d| left.set(left.get() - d),
        );
        ensure!(n == count && done == success);
    }
    ensure!(!observe_retirement(|| bail!(CHECK_FAILED), || Duration::from_secs(1), |_| panic!()));
    let left = Cell::new(Duration::from_millis(250));
    ensure!(!observe_retirement(
        || {
            if left.get().as_millis() == 125 { left.set(Duration::ZERO); }
            Ok(State::Clear)
        }, || left.get(), |d| left.set(left.get() - d),
    ));
    Ok(())
}

fn stable_release(mut read: impl FnMut() -> Result<State>, mut pause: impl FnMut()) -> Result<()> {
    // A connection can vanish before PnP publishes the final state. Require
    // two consecutive clean samples, not just a momentary missing alias.
    let mut clear = false;
    for i in 0..=40 {
        let current = read();
        let ok = matches!(current, Ok(State::Clear));
        if ok && clear {
            return Ok(());
        }
        if i == 40 {
            ready(current?)?;
            bail!("网卡状态仍在变化，请稍后复查。");
        }
        clear = ok;
        pause();
    }
    unreachable!()
}
pub(crate) fn after_stop() -> Result<()> {
    stable_release(
        || {
            ensure!(stopped()?, "RiverTun 服务仍在退出，请稍后重试。");
            snapshot()
        },
        || thread::sleep(Duration::from_millis(200)),
    )
}
fn retry_gate(
    mut check: impl FnMut() -> Result<(bool, bool, State)>,
    mut pause: impl FnMut(),
) -> Result<()> {
    let mut clear = false;
    for round in 0..=32 {
        let (meta, idle, state) = check()?;
        ensure!(!meta, "检测到其他 TUN，已保留现有连接。");
        if matches!(state, State::Active | State::Block | State::Changed) {
            return ready(state);
        }
        let ok = idle && state == State::Clear;
        if ok && clear {
            return Ok(());
        }
        clear = ok;
        if round < 32 {
            pause();
        }
    }
    bail!("尚未确认 RiverTun 和网卡均已释放。")
}
pub(super) fn before_retry(check: &LaunchCheck) -> Result<()> {
    let svc = super::access::Sc::service(SERVICE_QUERY_STATUS)?.context("TUN 服务不可用")?;
    let mut probe = pinned_snapshot()?;
    retry_gate(
        || {
            check.checking()?;
            Ok((
                crate::engine::adapter_up("Meta")? == Some(true),
                svc.status()?.dwCurrentState == SERVICE_STOPPED,
                probe()?,
            ))
        },
        || thread::sleep(Duration::from_millis(100)),
    )
}

fn describe(meta: bool, status: Option<(u32, u32, u32)>, adapter: Result<State>) -> (String, bool) {
    let mut lines = Vec::new();
    let mut attention = meta;
    let mut previous = None;
    if ensure_meta_free(meta).is_err() {
        lines.push(
            "启动前检查发现 Meta 正在使用。River 会在请求服务前阻止重复开启 TUN，保留当前连接。"
                .to_owned(),
        )
    }
    match status {
        Some((SERVICE_STOPPED, code, detail)) => {
            lines.push("RiverTun 已停止。".into());
            if code != 0 {
                // A historical 1109 alone says nothing about current occupancy.
                // Still flag every other exit failure and all present blockers.
                attention |= !release_error((SERVICE_STOPPED, code, detail));
                previous = Some(super::exit_description(code, detail));
            }
        }
        Some((SERVICE_STOP_PENDING, _, _)) => {
            attention = true;
            lines.push("RiverTun 正在退出。启动时会限时等待服务和网卡释放。".into())
        }
        Some(_) => {
            attention = true;
            lines.push("RiverTun 仍在运行或切换状态。".into())
        }
        None => {
            attention = true;
            lines.push(super::SERVICE_REQUIRED.into())
        }
    }
    // An active service can legitimately own its adapter. Only diagnose
    // pre-start adapter conflicts when the service itself is idle.
    if status.is_some_and(|(state, _, _)| state != SERVICE_STOPPED) {
        return (lines.concat(), attention);
    }
    match adapter.map_err(|_| anyhow::anyhow!(CHECK_FAILED)).and_then(ready) {
        Ok(()) => lines.push("本次未发现占用中的 River 网卡。".into()),
        Err(e) => {
            attention = true;
            lines.push(e.to_string());
        }
    }
    if let Some(exit) = previous {
        lines.push(format!("\n上次退出记录为 {exit}。"));
        if !attention {
            lines.push("旧记录本身不会阻止启动，启动时会重新核对。".into());
        }
    }
    (lines.concat(), attention)
}
pub(crate) fn report() -> Result<(String, bool)> {
    let s = super::access::Sc::service(SERVICE_QUERY_STATUS)?
        .map(|v| v.status())
        .transpose()?
        .map(|v| {
            (
                v.dwCurrentState,
                v.dwWin32ExitCode,
                v.dwServiceSpecificExitCode,
            )
        });
    let (mut report, attention) = describe(
        crate::engine::adapter_up("Meta")? == Some(true),
        s,
        snapshot(),
    );
    report.push_str(&format!(
        "\n便携版不更新服务或授权。随附内核预期 v{}，本次未核验服务内核版本和文件哈希。",
        crate::core_pin::EXPECTED_VERSION
    ));
    Ok((report, attention))
}

#[cfg(not(feature = "preview"))]
fn check_release_wait(row: State) -> Result<()> {
    use std::cell::Cell;
    let prior = (SERVICE_STOPPED, 1066, 1109);
    let gate = LaunchCheck::default();
    let clock = Cell::new(0u64);
    let now = || Duration::from_millis(clock.get());
    let advance = |d: Duration| clock.set(clock.get() + d.as_millis() as u64);
    // After a clean service stop, Windows may keep the same disconnected
    // interface and its device record for longer than 12 seconds at login.
    // Reproduce an old disconnected row persisting with a previous 1109.
    let manual = Window::Quick;
    let blocked = gate.preflight(|| service_window(
        manual, || Ok((false, prior)), || Ok(State::Pending(Residue::Alias)),
        now, advance, &gate,
    ));
    ensure!(blocked.is_err() && clock.get() == 3_000, "manual wait {}ms", clock.get());
    clock.set(0);
    ensure!(blocked.unwrap_err().is::<ManualResidue>() && !gate.waiting());
    for status in [prior, (SERVICE_STOPPED, 0, 0)] {
        for kind in [Residue::Alias, Residue::Device, Residue::Connection, Residue::Ghost, Residue::RowOnly] {
            for (until, end, pass) in [(0, 100, true), (2_900, 3_000, true), (3_000, 3_000, false), (13_000, 3_000, false)] {
                clock.set(0);
                let result = gate.preflight(|| service_window(
                    manual, || Ok((false, status)),
                    || Ok(if clock.get() < until { State::Pending(kind) } else { State::Clear }),
                    now, |d| {
                        if let Some(n) = gate.release_seconds() { assert!(n <= 3); }
                        advance(d);
                    }, &gate,
                ));
                ensure!(result.is_ok() == pass && clock.get() == end);
                if until > 3_000 {
                    let error = result.unwrap_err();
                    ensure!(error.is::<ManualResidue>() && error.to_string() == pending_hint(kind));
                }
                ensure!(gate.release_seconds().is_none() && !gate.waiting());
            }
        }
    }
    for (until, pass) in [(2_900, true), (3_000, false), (5_000, false)] {
        clock.set(0);
        let r = gate.preflight(|| service_window(
            manual, || Ok((false, if clock.get() < until { (SERVICE_STOP_PENDING, 0, 0) } else { prior })),
            || Ok(State::Clear), now, advance, &gate,
        ));
        ensure!(clock.get() == 3_000 && r.is_ok() == pass);
    }
    for state in [State::Active, State::Changed, State::Block, State::Busy] {
        clock.set(0);
        let err = gate.preflight(|| service_window(
            manual, || Ok((false, prior)),
            || Ok(if clock.get() < 900 { row } else { state }),
            now, advance, &gate,
        )).unwrap_err();
        ensure!(!err.is::<ManualResidue>() && clock.get() == 900);
    }
    for meta in [true, false] {
        clock.set(0);
        let err = gate.preflight(|| service_window(
            manual,
            || Ok(if clock.get() == 2_600 {
                if meta { (true, prior) } else { (false, (SERVICE_STOPPED, 0, 0)) }
            } else { (false, prior) }),
            || Ok(row), now, advance, &gate,
        )).unwrap_err();
        ensure!(err.to_string() == if meta { super::META_IN_USE } else { EXIT_CHANGED });
        ensure!(clock.get() == 2_600);
    }
    clock.set(0);
    let login = Window::Login;
    let normal = (SERVICE_STOPPED, 0, 0);
    let result = gate.preflight(|| service_window(
        login, || Ok((false, normal)),
        || Ok(if clock.get() < 13_000 { State::Pending(Residue::Alias) } else { State::Clear }),
        now, advance, &gate,
    ));
    ensure!(result.is_ok() && clock.get() == 13_100,
        "login: observed {:?} at {}ms, expected two clear samples by 13100ms",
        result.err().map(|e| e.to_string()), clock.get());
    clock.set(0);
    // Only verified leftovers are eligible. Count from the first STOPPED
    // observation, with no extra grace for a final single clear sample.
    for status in [normal, prior] {
        for kind in [Residue::Alias, Residue::Device, Residue::Connection, Residue::Ghost, Residue::RowOnly] {
            for (until, end, ok) in [(40_000, 40_100, true), (119_900, 120_000, true),
                                     (120_000, 120_000, false), (120_100, 120_000, false)] {
                clock.set(0);
                let result = gate.preflight(|| service_window(
                    login, || Ok((false, status)),
                    || Ok(if clock.get() < until { State::Pending(kind) } else { State::Clear }),
                    now, advance, &gate,
                ));
                ensure!(result.is_ok() == ok && clock.get() == end);
                ensure!(gate.release_seconds().is_none() && !gate.waiting());
            }
        }
    }
    for status in [(SERVICE_STOPPED, 0, 1109), (SERVICE_STOPPED, 1066, 1108)] {
        clock.set(0);
        let result = gate.preflight(|| service_window(
            login, || Ok((false, status)), || Ok(State::Pending(Residue::Alias)), now, advance, &gate,
        ));
        ensure!(result.unwrap_err().to_string() == ALIAS_LEFT && clock.get() == 12_000);
    }
    for (block, hint) in [(State::Active, ACTIVE), (State::Changed, CHANGED),
                          (State::Block, OTHER), (State::Busy, BUSY)] {
        clock.set(0);
        let result = gate.preflight(|| service_window(
            login, || Ok((false, normal)),
            || Ok(if clock.get() < 15_000 { State::Pending(Residue::Ghost) } else { block }),
            now, advance, &gate,
        ));
        ensure!(result.unwrap_err().to_string() == hint && clock.get() == 15_000);
    }
    for (meta, status, hint) in [(true, normal, super::META_IN_USE), (false, prior, EXIT_CHANGED),
                                (false, (SERVICE_STOP_PENDING, 0, 0), "RiverTun 状态已变化，已取消启动。")] {
        clock.set(0);
        let result = gate.preflight(|| service_window(
            login, || Ok(if clock.get() < 15_000 { (false, normal) } else { (meta, status) }),
            || Ok(State::Pending(Residue::Connection)), now, advance, &gate,
        ));
        ensure!(result.unwrap_err().to_string() == hint && clock.get() == 15_000);
    }
    clock.set(0);
    let cancel = LaunchCheck::default();
    let result = cancel.preflight(|| service_window(
        login, || { cancel.checking()?; Ok((false, normal)) },
        || Ok(State::Pending(Residue::Device)), now,
        |d| {
            advance(d);
            if clock.get() == 15_000 { assert!(cancel.cancel()); }
        }, &cancel,
    ));
    ensure!(result.unwrap_err().is::<Cancelled>() && clock.get() == 15_000);
    ensure!(cancel.release_seconds().is_none());
    // After the background watch, a returning alias cannot trap the
    // foreground in another 120 s wait. No request on one clean sample,
    // an overrun in the terminal query, a new owner or a cancellation.
    for (until, end, success) in [(0, 100, true), (1_900, 2_000, true),
                                  (2_000, 2_000, false), (14_500, 2_000, false)] {
        clock.set(0);
        let result = gate.preflight(|| service_window(
            Window::Final,
            || Ok((false, prior)),
            || Ok(if clock.get() < until { State::Pending(Residue::Alias) } else { State::Clear }),
            now,
            |d| {
                if let Some(sec) = gate.release_seconds() { assert!(sec <= 2); }
                advance(d);
            },
            &gate,
        ));
        ensure!(result.is_ok() == success && clock.get() == end);
        ensure!(!gate.waiting() && gate.release_progress().is_none());
    }
    for mode in 0..6 {
        clock.set(0);
        let reads = Cell::new(0);
        let result = gate.preflight(|| service_window(
            Window::Final,
            || {
                gate.checking()?;
                reads.set(reads.get() + 1);
                if mode == 0 { return Ok((false, (SERVICE_STOP_PENDING, 0, 0))); }
                if mode == 1 { clock.set(2_001); }
                if reads.get() == 3 {
                    match mode {
                        2 => clock.set(2_001),
                        3 => return Ok((true, prior)),
                        4 => return Ok((false, (SERVICE_STOPPED, 0, 0))),
                        5 => ensure!(gate.cancel()),
                        _ => unreachable!(),
                    }
                }
                Ok((false, prior))
            },
            || Ok(State::Clear), now, advance, &gate,
        )).unwrap_err();
        ensure!(reads.get() == if mode < 2 { 1 } else { 3 });
        if mode == 5 {
            ensure!(result.is::<Cancelled>());
        } else {
            ensure!(result.to_string() == match mode {
                0 => BUSY, 1 | 2 => CHECK_LATE, 3 => super::META_IN_USE, _ => EXIT_CHANGED,
            });
        }
    }
    clock.set(0);
    // A successful service exit does not authorize reusing a retiring alias.
    // It must clear twice even after the usual 12s and never imply a stale 1109.
    gate.preflight(|| service_window(
        Window::Watch,
        || Ok((false, (SERVICE_STOPPED, 0, 0))),
        || Ok(if clock.get() < 13_000 { row } else { State::Clear }),
        now,
        |d| { assert!(gate.release_seconds().is_some()); advance(d); },
        &gate,
    ))?;
    ensure!(clock.get() == 13_100 && gate.release_seconds().is_none());
    // A service could already have changed before we even saw an alias.
    for first in [State::Clear, State::Pending(Residue::Device)] {
        clock.set(0);
        let changed = gate.preflight(|| {
            service_window(
                Window::Watch,
                || {
                    let status = if clock.get() == 100 { (SERVICE_STOPPED, 0, 0) } else { prior };
                    Ok((false, status))
                },
                || Ok(if clock.get() < 200 { first } else { row }),
                now, advance, &gate,
            )
        });
        ensure!(changed.is_err_and(|e| e.to_string() == EXIT_CHANGED) && clock.get() == 100);
    }
    // The service and Meta can both change *inside* the last interface read.
    // Simulate the point at which the production caller would submit, never SCM.
    for (after, reason) in [
        ((false, (SERVICE_STOPPED, 0, 0)), EXIT_CHANGED),
        ((true, prior), super::META_IN_USE),
        ((false, (windows_sys::Win32::System::Services::SERVICE_RUNNING, 0, 0)), BUSY),
    ] {
        clock.set(0);
        let status = Cell::new((false, prior));
        let result = gate.preflight(|| {
            service_window(
                Window::Watch,
                || Ok(status.get()),
                || {
                    if clock.get() >= 100 {
                        status.set(after);
                    }
                    Ok(State::Clear)
                },
                now, advance, &gate,
            )
        });
        ensure!(
            result.is_err_and(|e| e.to_string() == reason),
            "Final adapter read must not hide a changed service or Meta state"
        );
    }
    // A late final read or cancellation after the second Clear must not commit.
    for cancel in [true, false] {
        clock.set(0);
        let reads = Cell::new(0);
        let result = gate.preflight(|| {
            service_window(
                Window::Watch,
                || {
                    reads.set(reads.get() + 1);
                    if reads.get() == 3 {
                        if cancel {
                            ensure!(gate.cancel());
                        } else {
                            clock.set(2_001);
                        }
                    }
                    Ok((false, prior))
                },
                || Ok(State::Clear), now, advance, &gate,
            )
        });
        ensure!(reads.get() == 3);
        let error = result.unwrap_err();
        ensure!(if cancel { error.is::<Cancelled>() } else { error.to_string() == CHECK_LATE });
    }
    // Once extended, the blocking reason can change without resetting the
    // deadline. A first Clear is not proof of release, and read errors never
    // count. These samples must be visible only while the request is pending.
    clock.set(0);
    let samples = [
        (Some(row), "旧接口"),
        (Some(State::Pending(Residue::Alias)), "设备或连接记录"),
        (Some(State::Pending(Residue::Connection)), "连接记录"),
        (Some(State::Pending(Residue::Device)), "上次的设备"),
        (Some(State::Pending(Residue::Ghost)), "离线设备"),
        (Some(State::Clear), "正在复核"),
        (None, "读不到"),
        (Some(State::Clear), "正在复核"),
        (Some(State::Clear), ""),
    ];
    let step = || clock.get() as usize / 100;
    gate.preflight(|| {
        service_window(
            Window::Watch,
            || Ok((false, prior)),
            || samples[step()].0.context("private-marker"),
            now,
            |d| {
                let (seconds, text) = gate.release_progress().unwrap();
                assert_eq!(seconds, 120);
                assert!(text.contains(samples[step()].1) && !text.contains("private-marker"));
                advance(d);
            },
            &gate,
        )
    })?;
    ensure!(clock.get() == 800 && gate.release_progress().is_none());
    // A prolonged query failure should not keep the entire two-minute wait alive.
    clock.set(0);
    let unreadable = gate.preflight(|| {
        service_window(
            Window::Watch,
            || Ok((false, prior)),
            || if clock.get() >= 15_000 { bail!("unreadable") } else { Ok(row) },
            now, advance, &gate,
        )
    });
    ensure!(clock.get() == 17_000 && unreadable.unwrap_err().to_string() == CHECK_FAILED);
    // Even a genuine previous exit error is never an instruction to wait
    // if the current observation is clean or belongs to another device.
    for (status, first, end, success) in [
        (prior, State::Clear, 100, true),
        (prior, State::Active, 0, false),
        (prior, State::Block, 0, false),
        (prior, State::Changed, 0, false),
        (prior, State::Pending(Residue::Device), 12_000, false),
        (prior, State::Pending(Residue::Connection), 12_000, false),
        (prior, State::Pending(Residue::Ghost), 12_000, false),
        ((SERVICE_STOPPED, 0, 0), row, 120_000, false),
        ((SERVICE_STOPPED, 0, 0), State::Pending(Residue::Alias), 12_000, false),
        ((SERVICE_STOPPED, 0, 1109), row, 12_000, false),
        ((SERVICE_STOPPED, 1066, 1108), row, 12_000, false),
    ] {
        clock.set(0);
        let result = gate.preflight(|| {
            service_window(Window::Watch, || Ok((false, status)), || Ok(first), now, advance, &gate)
        });
        ensure!(result.is_ok() == success && clock.get() == end);
        ensure!(gate.release_seconds().is_none());
    }
    for (clear_at, pass) in [(119_900, true), (120_000, false), (120_100, false)] {
        clock.set(0);
        let mut probes = 0;
        let r = gate.preflight(|| {
            service_window(
                Window::Watch,
                || Ok((false, prior)),
                || {
                    probes += 1;
                    Ok(if clock.get() < clear_at { row } else { State::Clear })
                },
                now,
                |d| {
                    let seconds = (120_000 - clock.get()).div_ceil(1000);
                    assert_eq!(gate.release_seconds(), Some(seconds as u8));
                    advance(d);
                },
                &gate,
            )
        });
        ensure!(r.is_ok() == pass && clock.get() == 120_000 && probes < 350);
        ensure!(gate.release_seconds().is_none() && !gate.waiting());
        if clear_at > 120_000 {
            ensure!(r.unwrap_err().to_string() == LINGER_ROW);
        }
    }
    // Activity, identity, concurrent starts, and the saved exit report are
    // checked on every probe. No sleep after a conflicting observation.
    for (meta, status, state, expected) in [
        (true, prior, row, super::META_IN_USE),
        (false, prior, State::Changed, CHANGED),
        (false, prior, State::Active, ACTIVE),
        (false, prior, State::Block, OTHER),
        (false, (SERVICE_STOPPED, 0, 0), State::Clear, EXIT_CHANGED),
        (false, (windows_sys::Win32::System::Services::SERVICE_RUNNING, 0, 0), row, BUSY),
    ] {
        clock.set(0);
        let error = gate.preflight(|| {
            service_window(
                Window::Watch,
                || Ok(if clock.get() < 30_000 { (false, prior) } else { (meta, status) }),
                || Ok(if clock.get() < 30_000 { row } else { state }),
                now, advance, &gate,
            )
        }).unwrap_err();
        ensure!(error.to_string() == expected && clock.get() == 30_000);
    }
    for close in [false, true] {
        clock.set(0);
        let cancel = LaunchCheck::default();
        let r = cancel.preflight(|| {
            service_window(
                Window::Watch,
                || { cancel.checking()?; Ok((false, prior)) },
                || Ok(row), now,
                |d| {
                    advance(d);
                    if clock.get() == 20_000 {
                        if close { cancel.close(); } else { assert!(cancel.cancel()); }
                    }
                },
                &cancel,
            )
        });
        ensure!(r.unwrap_err().is::<Cancelled>() && clock.get() == 20_000);
        ensure!(cancel.release_seconds().is_none());
        ensure!(cancel.preflight(|| Ok(())).is_ok() != close);
    }
    for (last, hint) in [
        (State::Pending(Residue::Alias), LINGER_ALIAS),
        (State::Pending(Residue::Ghost), LINGER_RECORD),
        (row, LINGER_ROW),
    ] {
        clock.set(0);
        let r = gate.preflight(|| {
            service_window(
                Window::Watch,
                || Ok((false, prior)),
                || Ok(if clock.get() < 15_000 { row } else { last }),
                now, advance, &gate,
            )
        });
        ensure!(clock.get() == 120_000 && r.unwrap_err().to_string() == hint);
        let issue = super::issue_summary(hint);
        ensure!(issue.hint == hint && issue.label.contains("上次退出 1109"));
        ensure!(issue.label.contains("本轮未请求服务") && issue.codes().is_empty());
        let unknown = super::issue_summary(&format!("{hint}private-marker"));
        ensure!(!unknown.hint.contains("private-marker") && unknown.codes().is_empty());
    }
    // No clean sample may survive a failed read or a reappearing record.
    clock.set(0);
    let mut tail = [
        Ok(State::Clear), Err(anyhow::anyhow!("read")), Ok(State::Clear),
        Ok(row), Ok(State::Clear), Ok(State::Clear),
    ].into_iter();
    gate.preflight(|| {
        service_window(
            Window::Watch,
            || Ok((false, prior)),
            || if clock.get() < 45_000 { Ok(row) } else { tail.next().unwrap() },
            now, advance, &gate,
        )
    })?;
    ensure!(tail.len() == 0);
    let (stale, blocked) = describe(false, Some(prior), Ok(row));
    let (clean, meta_blocked) = describe(true, Some(prior), Ok(State::Clear));
    ensure!(blocked && meta_blocked);
    let (recovered, warning) = describe(false, Some(prior), Ok(State::Clear));
    ensure!(!warning && recovered.contains("1109") && recovered.contains("重新核对"));
    ensure!(recovered.find("未发现占用").unwrap() < recovered.find("上次退出").unwrap());
    let (unknown, warning) = describe(false, Some(prior), Err(anyhow::anyhow!("private-marker")));
    ensure!(warning && unknown.contains(CHECK_FAILED) && !unknown.contains("private-marker"));
    ensure!(describe(false, Some((SERVICE_STOPPED, 1066, 1108)), Ok(State::Clear)).1);
    ensure!(stale.contains(ROW_LEFT) && stale.contains("上次退出记录"));
    ensure!(clean.contains("1109") && clean.contains("未发现占用") && clean.contains("阻止重复开启"));
    Ok(())
}

#[cfg(not(feature = "preview"))]
fn check_takeover_wait_unconnected() -> Result<()> {
    use std::cell::Cell;
    use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};

    const PID: u32 = 4207;
    let starting = (SERVICE_START_PENDING, 0);
    let running = (SERVICE_RUNNING, PID);
    let pending = (SERVICE_STOP_PENDING, PID);
    let stopping = (SERVICE_STOP_PENDING, 0);
    let stopped = (SERVICE_STOPPED, 0);
    ensure!(takeover_stop_window(
        RollbackWait::Unconnected(Some(0)), || panic!(), || Duration::ZERO, |_| panic!(),
    ).is_err());
    for (observed, samples, pass) in [
        (None, vec![stopped], true),
        (None, vec![starting, starting, stopped], true),
        (None, vec![starting, running, running, pending, stopping, stopped], true),
        (None, vec![starting, stopping, stopped], true),
        (None, vec![running, stopped], true),
        (None, vec![pending, stopped], true),
        (Some(PID), vec![running, pending, stopped], true),
        (Some(PID), vec![stopped], true),
        (Some(PID), vec![(SERVICE_RUNNING, PID + 1)], false),
        (Some(PID), vec![(SERVICE_STOP_PENDING, PID + 1)], false),
        (Some(PID), vec![starting], false),
        (None, vec![running, starting], false),
        (None, vec![(SERVICE_START_PENDING, PID + 1), running, stopped], true),
        (None, vec![starting, (SERVICE_RUNNING, 0)], false),
        (None, vec![running, (SERVICE_RUNNING, PID + 1)], false),
        (None, vec![running, (SERVICE_STOP_PENDING, PID + 1)], false),
        (None, vec![pending, stopping, (SERVICE_STOP_PENDING, PID + 1)], false),
        (None, vec![stopping, starting], false),
        (None, vec![stopping, running], false),
        (None, vec![(0, 0)], false),
    ] {
        let clock = Cell::new(Duration::ZERO);
        let mut n = 0;
        let result = takeover_stop_window(
            RollbackWait::Unconnected(observed),
            || {
                let sample = samples[n];
                n += 1;
                Ok(sample)
            },
            || clock.get(),
            |d| clock.set(clock.get() + d),
        );
        ensure!(result.is_ok() == pass && n == samples.len());
        ensure!(clock.get() == Duration::from_millis(100 * (n - 1) as u64));
    }
    // Startup, the host's handshake timeout and retirement share one deadline.
    for (stop_ms, pass) in [(15000u64, true), (18000, true), (18100, false)] {
        let clock = Cell::new(Duration::ZERO);
        let mut polls = 0;
        let result = takeover_stop_window(
            RollbackWait::Unconnected(None),
            || {
                polls += 1;
                let ms = clock.get().as_millis() as u64;
                Ok(if ms >= stop_ms { stopped } else if ms < 500 { starting }
                    else if ms < 15000 { running } else { pending })
            },
            || clock.get(),
            |d| clock.set(clock.get() + d),
        );
        ensure!(result.is_ok() == pass && polls == stop_ms.min(18000) / 100 + 1);
    }
    Ok(())
}

#[cfg(not(feature = "preview"))]
fn check_takeover_wait_stopped() -> Result<()> {
    use std::cell::Cell;
    use windows_sys::Win32::System::Services::{SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING};

    const PID: u32 = 4207;
    let running = (SERVICE_RUNNING, PID);
    let pending = (SERVICE_STOP_PENDING, PID);
    let stopped = (SERVICE_STOPPED, 0);
    ensure!(takeover_stop_window(
        RollbackWait::Connected(0), || panic!(), || Duration::ZERO, |_| panic!(),
    ).is_err());
    for (samples, pass) in [
        (vec![stopped], true),
        (vec![running, stopped], true),
        (vec![pending, pending, stopped], true),
        (vec![running, running, pending, (SERVICE_STOPPED, PID)], true),
        (vec![(SERVICE_STOP_PENDING, 0), stopped], true),
        (vec![running, (SERVICE_STOP_PENDING, 0), pending, stopped], true),
        (vec![pending, (SERVICE_STOPPED, PID + 1)], true),
        (vec![(SERVICE_RUNNING, 0)], false),
        (vec![(SERVICE_RUNNING, PID + 1)], false),
        (vec![running, (SERVICE_RUNNING, PID + 1)], false),
        (vec![running, (SERVICE_RUNNING, 0)], false),
        (vec![pending, (SERVICE_STOP_PENDING, PID + 1)], false),
        (vec![pending, running], false),
        (vec![(SERVICE_STOP_PENDING, 0), running], false),
        (vec![running, (SERVICE_START_PENDING, PID)], false),
        (vec![(SERVICE_PAUSED, PID)], false),
        (vec![(0, PID)], false),
    ] {
        let clock = Cell::new(Duration::ZERO);
        let mut n = 0;
        let result = takeover_stop_window(
            RollbackWait::Connected(PID),
            || {
                let sample = samples[n];
                n += 1;
                Ok(sample)
            },
            || clock.get(),
            |d| clock.set(clock.get() + d),
        );
        ensure!(result.is_ok() == pass && n == samples.len());
        ensure!(clock.get() == Duration::from_millis(100 * (n - 1) as u64));
    }
    // The deadline includes the terminal read. A service still stopping at
    // 11 s cannot get another poll, even if it would stop just afterwards.
    for (stop_ms, read_ms, pass) in [(11000, 0, true), (11000, 1, false), (11001, 0, false)] {
        let clock = Cell::new(Duration::ZERO);
        let mut polls = 0;
        let result = takeover_stop_window(
            RollbackWait::Connected(PID),
            || {
                polls += 1;
                if clock.get() < Duration::from_millis(stop_ms) {
                    return Ok(pending);
                }
                clock.set(clock.get() + Duration::from_millis(read_ms));
                Ok(stopped)
            },
            || clock.get(),
            |d| clock.set(clock.get() + d),
        );
        ensure!(result.is_ok() == pass && polls == 111);
    }
    let clock = Cell::new(Duration::ZERO);
    let error = takeover_stop_window(
        RollbackWait::Connected(PID),
        || if clock.get().is_zero() { Ok(running) } else { bail!("private-marker") },
        || clock.get(),
        |d| clock.set(clock.get() + d),
    ).unwrap_err();
    ensure!(clock.get() == Duration::from_millis(100));
    ensure!(error.chain().count() == 1 && !error.to_string().contains("private-marker"));
    Ok(())
}

#[cfg(not(feature = "preview"))]
fn check_takeover() -> Result<()> {
    use std::cell::Cell;
    use windows_sys::Win32::System::Services::SERVICE_RUNNING;
    const A: &str = "{87654321-2345-6789-1234-abcdeffedcba}";
    const B: &str = "{12345678-2345-6789-1234-abcdeffedcba}";
    let stopped = (SERVICE_STOPPED, 0, 0);
    let clear = State::Clear;
    let pending = State::Pending(Residue::Device);
    // Synthetic SCM, receipt, adapter and clock only. Conflicts are terminal
    // even when the next two observations would otherwise have been clear.
    for (wait, samples, count, pass) in [
        (false, vec![clear, clear], 2, true),
        (false, vec![pending, clear, clear], 1, false),
        (false, vec![clear, pending], 2, false),
        (true, vec![clear, pending, clear, clear], 4, true),
        (true, vec![pending; 21], 21, false),
        (true, vec![State::Changed, clear, clear], 1, false),
        (true, vec![State::Block, clear, clear], 1, false),
        (true, vec![State::Busy, clear, clear], 1, false),
        (true, vec![State::Active, clear, clear], 1, false),
    ] {
        let ms = Cell::new(0u64);
        let mut n = 0;
        let result = takeover_window(
            wait, || Ok(stopped), || Ok(Some(A.into())),
            |saved| {
                ensure!(saved == Some(A));
                let state = samples[n];
                n += 1;
                Ok(state)
            },
            || Duration::from_millis(ms.get()),
            |d| ms.set(ms.get() + d.as_millis() as u64),
        );
        ensure!(result.is_ok() == pass && n == count && ms.get() == 100 * (n - 1) as u64);
    }
    // A slow first read leaves either a whole 100 ms interval or no retry.
    for (first_ms, final_ms, pass) in [(1900, 2000, true), (1901, 1901, false)] {
        let ms = Cell::new(0u64);
        let result = takeover_window(
            false, || Ok(stopped), || Ok(None),
            |_| {
                if ms.get() == 0 {
                    ms.set(first_ms);
                }
                Ok(clear)
            },
            || Duration::from_millis(ms.get()),
            |d| ms.set(ms.get() + d.as_millis() as u64),
        );
        ensure!(result.is_ok() == pass && ms.get() == final_ms);
    }
    // A missing receipt may stay missing. Losing, acquiring or replacing one
    // during the last adapter read cannot produce a successful release.
    for (before, after) in [(None, None), (None, Some(A)), (Some(A), None), (Some(A), Some(B))] {
        let probes = Cell::new(0);
        let result = takeover_window(
            true, || Ok(stopped),
            || Ok((if probes.get() < 2 { before } else { after }).map(str::to_owned)),
            |saved| {
                ensure!(saved == before);
                probes.set(probes.get() + 1);
                Ok(clear)
            },
            || Duration::ZERO, |_| {},
        );
        ensure!(probes.get() == 2 && result.is_ok() == (before == after));
    }
    for changed in [
        None,
        Some((SERVICE_RUNNING, 0, 0)),
        Some((SERVICE_STOP_PENDING, 0, 0)),
        Some((SERVICE_STOPPED, 1066, 1)),
    ] {
        let probes = Cell::new(0);
        let result = takeover_window(
            true,
            || if probes.get() < 2 { Ok(stopped) } else { changed.context("private-marker") },
            || Ok(None),
            |_| { probes.set(probes.get() + 1); Ok(clear) },
            || Duration::ZERO, |_| {},
        );
        let error = result.unwrap_err();
        ensure!(probes.get() == 2 && error.chain().count() == 1);
        ensure!(!error.to_string().contains("private-marker"));
    }
    for state in [SERVICE_RUNNING, SERVICE_STOP_PENDING, 0] {
        ensure!(takeover_window(
            true, || Ok((state, 0, 0)), || panic!(), |_| panic!(),
            || Duration::ZERO, |_| panic!(),
        ).is_err());
    }
    for unreadable_owner in [true, false] {
        let error = takeover_window(
            true, || Ok(stopped),
            || if unreadable_owner { bail!("private-marker") } else { Ok(None) },
            |_| bail!("private-marker"), || Duration::ZERO, |_| panic!(),
        ).unwrap_err();
        ensure!(error.chain().count() == 1 && !error.to_string().contains("private-marker"));
    }
    Ok(())
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> Result<()> {
    check_retirement()?;
    check_takeover_wait_stopped()?;
    check_takeover_wait_unconnected()?;
    check_takeover()?;
    crate::engine::offline_lifecycle()?;
    use std::cell::Cell;
    use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};
    // No SCM calls here. A successful return is the sole permission to submit.
    let check = LaunchCheck::default();
    ensure!(!check.cancel() && !check.waiting());
    for cancel_ms in [0, 900, 9100, 12100] {
        let elapsed = Cell::new(0);
        let result = check.preflight(|| {
            start_window(
                || {
                    check.checking()?;
                    Ok((
                        false,
                        if elapsed.get() < 9000 {
                            SERVICE_STOP_PENDING
                        } else {
                            SERVICE_STOPPED
                        },
                    ))
                },
                || {
                    Ok(if elapsed.get() < 12200 {
                        State::Pending(Residue::Alias)
                    } else {
                        State::Clear
                    })
                },
                || Duration::from_millis(elapsed.get()),
                || {
                    if elapsed.get() == cancel_ms {
                        assert!(check.cancel());
                    }
                    elapsed.set(elapsed.get() + 100);
                },
            )
        });
        ensure!(result.unwrap_err().is::<Cancelled>() && elapsed.get() == cancel_ms + 100);
        ensure!(!check.waiting() && !check.cancel());
    }
    // Cancel at the last possible point, after the last read but before submission.
    ensure!(check
        .preflight(|| {
            ensure!(check.cancel());
            Ok(())
        })
        .unwrap_err()
        .is::<Cancelled>());
    check.preflight(|| check.checking())?;
    ensure!(!check.cancel());
    ensure!(check
        .preflight(|| {
            check.close();
            Ok(())
        })
        .unwrap_err()
        .is::<Cancelled>());
    ensure!(check
        .preflight(|| panic!("queued work after Quit"))
        .unwrap_err()
        .is::<Cancelled>());
    // A worker going away closes the gate before the queued Quit can run.
    let (worker, commands) = crate::worker::Worker::disconnected();
    let gate = worker.launch.clone();
    let aborted = gate.preflight(|| {
        std::thread::scope(|scope| scope.spawn(move || drop(worker)).join().unwrap());
        Ok(())
    });
    ensure!(aborted.unwrap_err().is::<Cancelled>());
    ensure!(matches!(
        commands.try_recv(),
        Ok(crate::worker::Command::Quit)
    ));
    ensure!(gate.preflight(|| panic!("worker has quit")).is_err());
    for stop_ms in [8980, 9000, 9050, 10200, 0, 11900, 12000] {
        let clock = Cell::new(0u64);
        let mut checks = 0;
        start_window(
            || {
                Ok((
                    false,
                    if clock.get() < stop_ms {
                        SERVICE_STOP_PENDING
                    } else {
                        SERVICE_STOPPED
                    },
                ))
            },
            || {
                checks += 1;
                Ok(State::Clear)
            },
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        )?;
        ensure!(checks == 2 && clock.get() == (stop_ms + 99) / 100 * 100 + 100);
    }
    for state in [SERVICE_RUNNING, SERVICE_START_PENDING] {
        ensure!(start_window(
            || Ok((false, state)),
            || panic!(),
            || Duration::ZERO,
            || panic!()
        )
        .is_err());
    }
    let clock = Cell::new(0u64);
    ensure!(
        start_window(
            || Ok((false, SERVICE_STOP_PENDING)),
            || panic!(),
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100)
        )
        .is_err()
            && clock.get() == 12000
    );
    for meta_at in [0, 4100, 9000, 9100] {
        clock.set(0);
        let mut reads = 0;
        let error = start_window(
            || {
                Ok((
                    clock.get() >= meta_at,
                    if clock.get() >= 9000 {
                        SERVICE_STOPPED
                    } else {
                        SERVICE_STOP_PENDING
                    },
                ))
            },
            || {
                reads += 1;
                Ok(State::Clear)
            },
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        )
        .unwrap_err();
        ensure!(error.to_string().contains("Meta") && clock.get() == meta_at && reads <= 1);
    }
    ensure!(start_window(
        || Err(anyhow::anyhow!("status")),
        || panic!(),
        || Duration::ZERO,
        || panic!()
    )
    .is_err());
    clock.set(0);
    let mut samples = [
        State::Clear,
        State::Pending(Residue::Device),
        State::Clear,
        State::Clear,
    ]
    .into_iter();
    start_window(
        || Ok((false, SERVICE_STOPPED)),
        || Ok(samples.next().unwrap()),
        || Duration::from_millis(clock.get()),
        || clock.set(clock.get() + 100),
    )?;
    ensure!(samples.next().is_none() && clock.get() == 300);
    for (blocked, ms, message) in [
        (State::Pending(Residue::Alias), 12000, ALIAS_LEFT),
        (State::Pending(Residue::Connection), 12000, LINK_LEFT),
        (State::Pending(Residue::Ghost), 12000, GHOST_LEFT),
        (State::Pending(Residue::Device), 12000, DEVICE_LEFT),
        (State::Block, 0, OTHER),
        (State::Changed, 0, CHANGED),
        (State::Active, 0, ACTIVE),
        (State::Busy, 0, BUSY),
    ] {
        clock.set(0);
        let error = start_window(
            || Ok((false, SERVICE_STOPPED)),
            || Ok(blocked),
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        )
        .unwrap_err();
        ensure!(clock.get() == ms && error.to_string() == message);
        let issue = super::issue_summary(message);
        ensure!(blocked == State::Busy || issue.hint == message);
        let (status, attention) = describe(false, Some((SERVICE_STOPPED, 0, 0)), Ok(blocked));
        ensure!(attention && status.contains(message));
        ensure!(!super::issue_summary(&format!("{message}private-marker"))
            .hint
            .contains("private-marker"));
    }
    // The last two samples must both be clean, even at the exact limit.
    for (clear_at, pass) in [(11900, true), (12000, false), (12100, false)] {
        clock.set(0);
        let result = start_window(
            || Ok((false, SERVICE_STOPPED)),
            || {
                Ok(if clock.get() >= clear_at {
                    State::Clear
                } else {
                    State::Pending(Residue::Connection)
                })
            },
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        );
        ensure!(result.is_ok() == pass && clock.get() == 12000);
    }
    // Another TUN or a change of identity must interrupt even an extended wait.
    for (meta, state, message) in [
        (true, State::Clear, super::META_IN_USE),
        (false, State::Changed, CHANGED),
        (false, State::Active, ACTIVE),
        (false, State::Block, OTHER),
    ] {
        clock.set(0);
        let err = start_window(
            || Ok((meta && clock.get() >= 3100, SERVICE_STOPPED)),
            || {
                Ok(if clock.get() < 3100 {
                    State::Pending(Residue::Alias)
                } else {
                    state
                })
            },
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        )
        .unwrap_err();
        ensure!(clock.get() == 3100 && err.to_string() == message);
    }
    clock.set(0);
    ensure!(
        start_window(
            || Ok((false, SERVICE_STOPPED)),
            || Err(anyhow::anyhow!("adapter")),
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100)
        )
        .is_err()
            && clock.get() == 2000
    );
    clock.set(0);
    let mut samples = [
        Ok(State::Clear),
        Err(anyhow::anyhow!("transition")),
        Ok(State::Clear),
        Ok(State::Clear),
    ]
    .into_iter();
    start_window(
        || Ok((false, SERVICE_STOPPED)),
        || samples.next().unwrap(),
        || Duration::from_millis(clock.get()),
        || clock.set(clock.get() + 100),
    )?;
    ensure!(samples.next().is_none() && clock.get() == 300);
    let mut restarting = [SERVICE_STOPPED, SERVICE_STOP_PENDING].into_iter();
    ensure!(start_window(
        || Ok((false, restarting.next().unwrap())),
        || Ok(State::Clear),
        || Duration::ZERO,
        || {}
    )
    .is_err());
    // Synthetic rows and injected clocks only. No registry, SCM or network reads.
    let g = "{87654321-2345-6789-1234-abcdeffedcba}";
    let other = "{98765432-1234-4567-aaaa-123456789012}";
    let id = instance(g);
    let link = Some(("River", id.as_str()));
    // A stopped service reported failure to confirm teardown. The real incident
    // did not record the release instant. Use 45 s as a synthetic delay.
    let replay = Cell::new(0u64);
    let stopped = (SERVICE_STOPPED, 1066, 1109);
    let lingering = policy(g, Some(g), Some((g, false)), None, None, Pnp::Gone, true);
    let replay_gate = LaunchCheck::default();
    let outcome = service_window(
        Window::Watch,
        || Ok((false, stopped)),
        || Ok(if replay.get() < 45_000 { lingering } else { State::Clear }),
        || Duration::from_millis(replay.get()),
        |step| replay.set(replay.get() + step.as_millis() as u64),
        &replay_gate,
    );
    ensure!(outcome.is_ok() && replay.get() == 45_100);
    ensure!(lingering == State::Pending(Residue::RowOnly));
    // Regression: 106 seconds remaining on a matching, down alias with
    // PnP/connection residue, not the distinct IP-Helper-row-only case.
    for conflict in [false, true] {
        let ticks = Cell::new(0u64);
        let saw_106 = Cell::new(false);
        let gate = LaunchCheck::default();
        let r = gate.preflight(|| service_window(
            Window::Watch,
            || Ok((conflict && ticks.get() >= 14_500, (SERVICE_STOPPED, 1066, 1109))),
            || Ok(if ticks.get() < 14_500 { State::Pending(Residue::Alias) } else { State::Clear }),
            || Duration::from_millis(ticks.get()),
            |d| {
                if ticks.get() == 14_000 {
                    saw_106.set(gate.release_progress().is_some_and(|(seconds, reason)|
                        seconds == 106 && reason.contains("旧接口及设备")));
                }
                ticks.set(ticks.get() + d.as_millis() as u64);
            },
            &gate,
        ));
        ensure!(saw_106.get());
        if conflict {
            ensure!(r.unwrap_err().to_string() == super::META_IN_USE && ticks.get() == 14_500);
        } else {
            r?;
            ensure!(ticks.get() == 14_600);
        }
    }
    check_release_wait(lingering)?;
    // A fast restart can see STOPPED before Windows drops all adapter records.
    // 8988 ms is a measured stop. The 3200 ms release lag is a synthetic input.
    for stop_ms in [0u64, 8988] {
        let stopped_at = stop_ms.div_ceil(100) * 100;
        for tail in [
            policy(g, Some(g), Some((g, false)), None, None, Pnp::Gone, true),
            policy(g, Some(g), None, link, None, Pnp::Gone, true),
            policy(g, Some(g), None, None, None, Pnp::Ghost, true),
            policy(g, Some(g), None, None, None, Pnp::Live, true),
        ] {
            clock.set(0);
            start_window(
                || {
                    Ok((
                        false,
                        if clock.get() < stop_ms {
                            SERVICE_STOP_PENDING
                        } else {
                            SERVICE_STOPPED
                        },
                    ))
                },
                || {
                    ensure!(clock.get() >= stopped_at);
                    Ok(if clock.get() < stopped_at + 3200 {
                        tail
                    } else {
                        State::Clear
                    })
                },
                || Duration::from_millis(clock.get()),
                || clock.set(clock.get() + 100),
            )
            .with_context(|| format!("restart stop={stop_ms} elapsed={}", clock.get()))?;
            ensure!(clock.get() == stopped_at + 3300);
        }
    }
    ensure!(policy(g, Some(g), None, None, None, Pnp::Gone, true) == State::Clear);
    ensure!(
        policy(g, Some(g), None, None, None, Pnp::Live, true) == State::Pending(Residue::Device)
    );
    ensure!(policy(g, Some(g), None, None, None, Pnp::Ghost, true) != State::Clear);
    ensure!(policy(g, Some(g), None, None, Some(g), Pnp::Gone, true) != State::Clear);
    let allowed = policy(g, Some(g), None, link, None, Pnp::Ghost, true);
    ensure!(allowed == State::Pending(Residue::Ghost) && ready(allowed).is_err());
    ensure!(
        policy(g, Some(g), None, link, None, Pnp::Live, true) == State::Pending(Residue::Device)
    );
    ensure!(
        policy(g, Some(g), None, link, None, Pnp::Gone, true)
            == State::Pending(Residue::Connection)
    );
    ensure!(
        policy(g, Some(g), Some((g, false)), link, None, Pnp::Gone, true)
            == State::Pending(Residue::Alias)
    );
    for bad in [
        policy(g, None, None, link, None, Pnp::Ghost, true),
        policy(g, Some(other), None, None, None, Pnp::Gone, true),
        policy(
            g,
            Some(g),
            None,
            Some(("River", &instance(other))),
            None,
            Pnp::Gone,
            true,
        ),
        policy(g, Some(g), Some((g, true)), link, None, Pnp::Ghost, true),
        policy(
            g,
            Some(g),
            Some((other, false)),
            link,
            None,
            Pnp::Ghost,
            true,
        ),
        policy(g, Some(g), None, link, Some(g), Pnp::Ghost, true),
        policy(
            g,
            Some(g),
            None,
            Some(("Meta", id.as_str())),
            None,
            Pnp::Ghost,
            true,
        ),
        policy(g, Some(g), None, link, None, Pnp::Ghost, false),
    ] {
        ensure!(matches!(
            bad,
            State::Block | State::Changed | State::Active | State::Busy
        ));
        ensure!(ready(bad).is_err());
        ensure!(start_window(
            || Ok((false, SERVICE_STOPPED)),
            || Ok(bad),
            || Duration::ZERO,
            || panic!()
        )
        .is_err());
    }
    let mut rows = [
        Err(anyhow::anyhow!("read")),
        Ok(State::Block),
        Ok(State::Clear),
    ]
    .into_iter();
    clock.set(0);
    ensure!(
        start_window(
            || Ok((false, SERVICE_STOPPED)),
            || rows.next().unwrap(),
            || Duration::from_millis(clock.get()),
            || clock.set(clock.get() + 100),
        )
        .is_err()
            && clock.get() == 100
            && rows.len() == 1
    );
    let mut rows = [State::Clear, State::Block, State::Clear, State::Clear].into_iter();
    stable_release(|| Ok(rows.next().unwrap()), || {})?;
    ensure!(rows.next().is_none());
    let mut i = 0;
    ensure!(stable_release(
        || {
            i += 1;
            Ok(if i == 41 { State::Clear } else { State::Block })
        },
        || {}
    )
    .is_err());
    let mut rows = [
        (true, State::Clear),
        (false, State::Clear),
        (true, allowed),
        (true, State::Clear),
        (true, State::Clear),
    ]
    .into_iter();
    retry_gate(
        || {
            let (idle, s) = rows.next().unwrap();
            Ok((false, idle, s))
        },
        || {},
    )?;
    ensure!(rows.next().is_none());
    let mut probes = 0;
    ensure!(
        retry_gate(
            || {
                probes += 1;
                Ok((probes == 2, true, State::Clear))
            },
            || {}
        )
        .is_err()
            && probes == 2
    );
    ensure!(retry_gate(|| Ok((false, true, State::Block)), || {}).is_err());
    ensure!(retry_gate(|| Err(anyhow::anyhow!("read")), || {}).is_err());
    let (msg, attention) = describe(true, Some((SERVICE_STOPPED, 1066, 1)), Ok(State::Clear));
    ensure!(
        attention
            && msg.contains("Meta")
            && msg.contains("上次")
            && msg.contains("1066")
            && !msg.contains("授权")
    );
    ensure!(!describe(false, Some((SERVICE_STOPPED, 0, 0)), Ok(State::Clear)).1);
    ensure!(describe(
        false,
        Some((SERVICE_STOP_PENDING, 1066, 1)),
        Ok(State::Clear)
    )
    .0
    .contains("正在退出"));
    ensure!(!describe(
        false,
        Some((SERVICE_STOP_PENDING, 1066, 1)),
        Ok(State::Clear)
    )
    .0
    .contains("1066"));
    let (missing, attention) = describe(false, None, Ok(State::Clear));
    ensure!(attention && missing.contains(super::SERVICE_REQUIRED));
    super::check_start_messages()
}
