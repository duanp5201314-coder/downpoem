//! Opt-in only for the local Windows login entry. No probes, credentials,
//! scheduled tasks, service changes or networking jobs in this module.
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Networking::WinSock::{NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityLevelHintInternetAccess},
    Foundation::FreeLibrary,
    System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
};

pub(crate) const FLAG: &str = "--login-tun";

pub(crate) fn requested(mut args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.next().as_deref() == Some(std::ffi::OsStr::new(FLAG)) && args.next().is_none()
}

fn ready(status: u32, level: i32) -> bool {
    status == 0 && level == NetworkConnectivityLevelHintInternetAccess
}

/// NCSI reports local-only and captive portal connectivity separately. This
/// reads the existing Windows hint, never contacting a server on River's behalf.
pub(crate) fn internet() -> Option<bool> {
    // Older Windows builds may lack the export. Resolve it only for opt-in
    // sessions, using a system DLL and the ABI of GetNetworkConnectivityHint.
    type Hint = unsafe extern "system" fn(*mut NL_NETWORK_CONNECTIVITY_HINT) -> u32;
    unsafe {
        let module = LoadLibraryExW(windows_sys::w!("iphlpapi.dll"),
            std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() { return None; }
        let result = GetProcAddress(module, b"GetNetworkConnectivityHint\0".as_ptr()).and_then(|proc| {
            let query: Hint = std::mem::transmute(proc);
            let mut hint: NL_NETWORK_CONNECTIVITY_HINT = std::mem::zeroed();
            let status = query(&mut hint);
            (status == 0).then(|| ready(status, hint.ConnectivityLevel))
        });
        FreeLibrary(module);
        result
    }
}

const INTERVAL: Duration = Duration::from_secs(2);
const STABLE: Duration = Duration::from_secs(8);
const MAX_GAP: Duration = Duration::from_secs(4);

use crate::tunnel::guard::LaunchCheck;
use std::sync::{Arc, mpsc};

struct Watch {
    gate: Arc<LaunchCheck>,
    result: mpsc::Receiver<anyhow::Result<()>>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.gate.close();
    }
}

pub(crate) struct Wait {
    pub(crate) manual: bool,
    pub(crate) background: bool,
    first_probe: Option<Instant>,
    watch: Option<Watch>,
    released: bool,
    last_status: Option<&'static str>,
    pub(crate) selected: usize,
    pub(crate) revision: u64,
    next: Instant,
    since: Option<Instant>,
    samples: u8,
    errors: u8,
}

impl Wait {
    pub(crate) fn new(selected: usize, revision: u64, now: Instant) -> Self {
        Self { manual: false, background: false, first_probe: None, watch: None, released: false, last_status: None, selected, revision, next: now + INTERVAL, since: None, samples: 0, errors: 0 }
    }

    pub(crate) fn failed(&self) -> bool { self.errors >= 15 }

    pub(crate) fn manual(selected: usize, revision: u64, now: Instant) -> Self {
        Self { manual: true, ..Self::new(selected, revision, now) }
    }

    // Run as soon as we have a positive sample, alongside the stability
    // interval. A long offline period must not exhaust the release deadline.
    pub(crate) fn needs_watch(&self) -> bool {
        (self.manual || self.since.is_some()) && self.watch.is_none() && !self.released
    }

    pub(crate) fn begin(&mut self, wake: crate::worker::Wake) -> anyhow::Result<()> {
        let gate = Arc::new(LaunchCheck::default());
        let worker = gate.clone();
        let manual = self.manual;
        let background = self.background;
        self.first_probe.get_or_insert_with(Instant::now);
        let (tx, result) = mpsc::channel();
        std::thread::Builder::new().name("River adapter check".into()).spawn(move || {
            let reply = crate::tunnel::guard::watch_release(&worker, manual, background);
            if tx.send(reply).is_ok() { wake.request_repaint(); }
        })?;
        self.watch = Some(Watch { gate, result });
        Ok(())
    }

    // Include stalled OS calls. One deadline per intent, even when losing
    // connectivity invalidates a previously clean result and requires a recheck.
    fn probe_budget(&self) -> Duration {
        Duration::from_secs(if self.manual && !self.background { 3 } else { 120 })
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        self.first_probe.is_some_and(|start| {
            now.saturating_duration_since(start) >= self.probe_budget() + Duration::from_millis(500)
        })
    }

    pub(crate) fn released(&mut self) -> anyhow::Result<bool> {
        if let Some(w) = &self.watch {
            match w.result.try_recv() {
                Ok(Ok(())) => {
                    self.watch = None;
                    // Never bank a clean result delivered while offline.
                    self.released = self.manual || self.since.is_some();
                }
                Ok(Err(e)) => return Err(e),
                Err(mpsc::TryRecvError::Disconnected) => anyhow::bail!(crate::tunnel::guard::CHECK_FAILED),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        Ok(self.released)
    }

    pub(crate) fn notice_changed(&mut self) -> bool {
        let state = self.status();
        self.last_status.replace(state) != Some(state)
    }

    pub(crate) fn login_progress(&self) -> Option<(u8, &'static str)> {
        let (seconds, hint) = self.watch.as_ref()?.gate.release_progress()?;
        let left = self.probe_budget().saturating_sub(self.first_probe?.elapsed());
        Some((seconds.min(left.as_millis().div_ceil(1000) as u8), hint))
    }

    pub(crate) fn status(&self) -> &'static str {
        if let Some(w) = &self.watch {
            if w.gate.release_progress().is_some() {
                return if self.manual && !self.background {
                    "正在快速复核旧网卡，约 3 秒后仍未释放将提供其他选项。"
                } else if self.manual {
                    "正在后台等旧网卡释放。复核通过后自动继续，也可取消或切换模式。"
                } else {
                    "登录自动 TUN · 正在等 Windows 释放旧网卡，尚未启动服务。复核通过后自动继续。"
                };
            }
            return "正在后台核对 TUN 服务和网卡。";
        }
        if self.manual { "正在准备 TUN。" } else { "登录自动 TUN · 正在等待互联网连接稳定" }
    }

    #[cfg(not(feature = "preview"))]
    pub(crate) fn simulate(&mut self) -> (mpsc::Sender<anyhow::Result<()>>, Arc<LaunchCheck>) {
        let gate = Arc::new(LaunchCheck::default());
        let (tx, result) = mpsc::channel();
        self.first_probe.get_or_insert_with(Instant::now);
        self.watch = Some(Watch { gate: gate.clone(), result });
        (tx, gate)
    }

    pub(crate) fn wait_ms(&self, now: Instant) -> u32 {
        if self.manual || self.watch.is_some() { return 250; }
        self.next.saturating_duration_since(now).as_millis().clamp(1, 2000) as u32
    }

    fn interrupted(&mut self) {
        self.since = None;
        self.samples = 0;
        self.released = false;
        // An in-flight read-only check keeps its pinned identity and original
        // deadline. A connectivity change must not restart an active wait.
    }

    pub(crate) fn ready_for_start(&mut self, now: Instant, online: impl FnOnce() -> Option<bool>) -> bool {
        // The watch can finish between ticks. Confirm connectivity again on
        // that edge, without counting an early read as another good sample.
        if self.released && now < self.next && self.samples >= 5
            && self.since.is_some_and(|s| now.saturating_duration_since(s) >= STABLE)
        {
            if self.connected(online()) { return true; }
            self.interrupted();
            self.next = now + INTERVAL;
            return false;
        }
        self.observe(now, online) && self.released
    }

    fn connected(&mut self, state: Option<bool>) -> bool {
        self.errors = if state.is_none() { self.errors.saturating_add(1) } else { 0 };
        state == Some(true)
    }

    /// Require five good samples spaced at least two seconds apart. A long gap
    /// (e.g. suspend/resume) cannot count as time continuously online.
    pub(crate) fn observe(&mut self, now: Instant, online: impl FnOnce() -> Option<bool>) -> bool {
        if now < self.next { return false; }
        let gap = now.duration_since(self.next) + INTERVAL;
        self.next = now + INTERVAL;
        if gap > MAX_GAP { self.interrupted(); }
        if !self.connected(online()) {
            self.interrupted();
            return false;
        }
        self.samples = if self.since.is_some() { self.samples.saturating_add(1) } else { 1 };
        let started = *self.since.get_or_insert(now);
        self.samples >= 5 && now.saturating_duration_since(started) >= STABLE
    }
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> anyhow::Result<()> {
    use anyhow::ensure;
    use windows_sys::Win32::Networking::WinSock::*;
    let parse = |a: &[&str]| requested(a.iter().map(std::ffi::OsString::from));
    ensure!(parse(&[FLAG]));
    let example = std::path::Path::new(r"C:\River 自用版\River.exe");
    ensure!(crate::platform::login_tun_command(example)
        == r#""C:\River 自用版\River.exe" --login-tun"#);
    use crate::platform::{matches_launch, validate_launch, autostart_command, login_tun_command};
    for silent in [true, false] {
        let cmd = autostart_command(example, silent);
        ensure!(matches_launch(example, &cmd, false) && !matches_launch(example, &cmd, true));
    }
    let login = login_tun_command(example);
    ensure!(matches_launch(example, &login, true) && !matches_launch(example, &login, false));
    ensure!(!matches_launch(example, &format!("{login} --silent"), true));
    ensure!(!matches_launch(example, &login.replace("自用版", "旧版"), true));
    ensure!(validate_launch(&"🦀".repeat(130)).is_ok());
    ensure!(validate_launch(&format!("{}x", "🦀".repeat(130))).is_err());
    for a in [&[][..], &["--silent"], &[FLAG, "--silent"], &["--silent", FLAG],
              &[FLAG, FLAG], &["--login-tun=true"], &["--trial-tun"], &["--updated"]] {
        ensure!(!parse(a));
    }
    for level in -1..=6 {
        ensure!(ready(0, level) == (level == NetworkConnectivityLevelHintInternetAccess));
        ensure!(!ready(1, level));
    }
    ensure!(!ready(0, NetworkConnectivityLevelHintConstrainedInternetAccess));
    let t = Instant::now();
    let at = |n| t + Duration::from_secs(n);
    // Cross-check every possible twelve-sample sequence with a count model.
    for bits in 0..4096u32 {
        let mut pending = Wait::new(1, 0, t);
        let mut consecutive = 0;
        for k in 0..12 {
            let now = at(k * 2 + 2);
            let online = bits & (1 << k) != 0;
            consecutive = if online { consecutive + 1 } else { 0 };
            ensure!(pending.observe(now, || Some(online)) == (consecutive >= 5), "trace {bits} sample {k}");
            ensure!(!pending.observe(now, || panic!("over-poll")));
        }
    }
    let mut pending = Wait::new(1, 0, t);
    ensure!(pending.wait_ms(t) == 2000 && pending.wait_ms(at(4)) == 1);
    for n in [2,4,6,8,300,302,304,306] {
        ensure!(!pending.observe(at(n), || Some(true)));
    }
    ensure!(pending.observe(at(308), || Some(true)));
    let mut errors = Wait::new(1, 0, t);
    for n in 1..=60 {
        ensure!(!errors.observe(at(n*2), || if n%15 == 0 { Some(false) } else { None }));
        ensure!(!errors.failed());
    }
    // A failed read at the release edge cancels the stable interval.
    // Count it once, even if it came between regular samples.
    let mut edge = Wait::new(1, 0, t);
    for n in [2,4,6,8,10] {
        ensure!(!edge.ready_for_start(at(n), || Some(true)));
    }
    edge.simulate().0.send(Ok(())).unwrap();
    ensure!(edge.released()?);
    ensure!(!edge.ready_for_start(at(11), || None));
    ensure!(!edge.released()?);
    ensure!(edge.errors == 1 && edge.since.is_none());
    for k in 1..=14 {
        ensure!(!edge.ready_for_start(at(11+2*k), || None));
        ensure!(edge.failed() == (k == 14));
    }
    let mut slow = Wait::new(1, 0, t);
    for n in [2,6,10,14] { ensure!(!slow.observe(at(n), || Some(true))); }
    ensure!(slow.observe(at(18), || Some(true)));
    // Offline, lost API hint and a suspend-sized gap invalidate an earlier
    // successful check. No command until a new clean result arrives.
    for interruption in [Some(false), None, Some(true)] {
        let mut w = Wait::new(1, 0, t);
        ensure!(!w.observe(at(2), || Some(true)));
        w.simulate().0.send(Ok(())).unwrap();
        ensure!(w.released()?);
        let next = if interruption == Some(true) {
            20 // suspend, no intermediate sample
        } else {
            ensure!(!w.ready_for_start(at(4), || interruption));
            ensure!(!w.released()?);
            6
        };
        for n in [0,2,4,6,8] {
            ensure!(!w.ready_for_start(at(next+n), || Some(true)) && w.needs_watch());
        }
        w.simulate().0.send(Ok(())).unwrap();
        ensure!(w.released()? && w.ready_for_start(at(next+9), || Some(true)));
    }
    let mut w = Wait::new(1, 0, t);
    ensure!(!w.observe(at(2), || Some(true)));
    let (tx, gate) = w.simulate();
    ensure!(!w.ready_for_start(at(4), || Some(false)) && !gate.closed());
    tx.send(Ok(())).unwrap();
    ensure!(!w.released()? && gate.closed());
    ensure!(!w.ready_for_start(at(6), || Some(true)) && w.needs_watch());
    crate::app::River::check_login_tun()
}
