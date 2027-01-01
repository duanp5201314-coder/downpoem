use crate::{
    api::{Group, Rule, Traffic},
    meter::{Counters, Source},
    platform::{Proxy, ProxyState},
    profiles,
    signal::Signal,
    tunnel::{
        guard::{Cancelled, LaunchCheck},
        Control, Life,
    },
};
use anyhow::{anyhow, ensure, Context, Result};

use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    System::Threading::GetCurrentThreadId,
    UI::WindowsAndMessaging::{PostThreadMessageW, WM_NULL},
};

/// The worker, downloads and tray outlive individual renderer instances.
/// No callback keeps a closed egui context alive.
#[derive(Clone)]
pub struct Wake {
    repaint: Arc<Mutex<Option<winit::event_loop::EventLoopProxy<()>>>>,
    thread_id: u32,
    host: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Wake {
    pub fn new() -> Self {
        Self {
            repaint: Arc::default(),
            thread_id: unsafe { GetCurrentThreadId() },
            host: None,
        }
    }

    pub fn bind(&self, target: Option<winit::event_loop::EventLoopProxy<()>>) {
        *self.repaint.lock().unwrap_or_else(|e| e.into_inner()) = target;
    }

    pub(crate) fn for_host(notify: impl Fn() + Send + Sync + 'static) -> Self {
        Self { host: Some(Arc::new(notify)), ..Self::new() }
    }
    pub fn request_repaint(&self) {
        if let Some(notify) = &self.host { notify(); return; }
        // New worker data needs one redraw. egui's request_repaint()
        // also schedules another pass. Leave that path for GUI-driven work,
        // including animation, pointer feedback and layout changes.
        let target = self
            .repaint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !target.is_some_and(|proxy| proxy.send_event(()).is_ok()) {
            // Wake the tray pump after an import, delay result, or unexpected exit.
            unsafe {
                PostThreadMessageW(self.thread_id, WM_NULL, 0, 0);
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Takeover {
        action: crate::takeover::Action,
        slot: usize,
        choices: crate::selections::Choices,
        exe: PathBuf,
        yaml: String,
        port: u16,
    },
    Start {
        slot: usize,
        choices: crate::selections::Choices,
        exe: PathBuf,
        yaml: String,
        port: u16,
        tun: bool,
        allow_lan: bool,
    },
    Reload {
        slot: usize,
        choices: crate::selections::Choices,
        exe: PathBuf,
        yaml: String,
        close_connections: bool,
        allow_lan: bool,
    },
    Restart {
        slot: usize,
        choices: crate::selections::Choices,
        exe: PathBuf,
        yaml: String,
        port: u16,
        allow_lan: bool,
    },
    Stop,
    ReadTunStatus(u64),
    Proxy(bool),
    ProxyPolicy {
        bypass: Option<String>,
        guard: bool,
        reapply: bool,
    },
    Mode(String),
    Refresh,
    Connections(u64, #[serde(skip)] std::sync::Weak<()>),
    CloseAllConnections,
    FlushCache {
        fakeip: bool,
        dns: bool,
    },
    LoadProviders,
    UpdateProvider {
        is_rule: bool,
        name: String,
    },
    Inspect(crate::activity::Inspection),
    TunLogSample,
    WebUiInfo,
    LoadRules,
    Select(String, String, bool),
    Delay {
        node: String,
        id: u64,
        url: String,
        timeout_ms: u32,
    },
    GroupDelay {
        group: String,
        id: u64,
        url: String,
        timeout_ms: u32,
    },
    Foreground(bool, u64),
    WatchGroups(bool),
    WatchTraffic(Source, u64),
    Quit,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Event {
    Takeover(crate::takeover::Status),
    Ready(String, String, bool),
    TunCaps(crate::tunnel::ServiceCaps),
    Memory(u64),
    WebUiInfo(u16, String),
    TunLogSample(Result<(Vec<(String, String, String)>, usize, bool, bool), String>),
    #[serde(skip)]
    WebChecks(Result<Vec<crate::diagnostics::WebResult>, String>),
    #[serde(skip)]
    ExitIp(Result<crate::diagnostics::ExitIpInfo, String>),
    #[serde(skip)]
    UnlockChecks(Result<Vec<crate::diagnostics::UnlockItem>, String>),
    Reloaded(String, Vec<Group>),
    ConnectionsClosed,
    CacheFlushed(#[serde(deserialize_with = "crate::worker_wire::cache_message")] crate::worker_wire::Label),
    ProxyGuarded,
    Providers(Result<(Vec<crate::api::ProviderInfo>, Vec<crate::api::ProviderInfo>), String>),
    ProviderUpdated(
        String,
        Result<(Vec<crate::api::ProviderInfo>, Vec<crate::api::ProviderInfo>), String>,
    ),
    GroupDelays(String, u64, Result<std::collections::BTreeMap<String, u64>, String>),
    StartFailed(bool, String),
    TunRetry,
    StartCancelled,
    Details(Option<String>, Option<String>),
    StartIncomplete(bool, bool),
    Stopped(ProxyState),
    TunStatus(u64, Option<(String, bool)>),
    Proxy(ProxyState),
    Mode(String),
    Groups(Vec<Group>),
    Remember(usize, String, String),
    SelectionSkipped(usize),
    #[serde(skip)]
    Checked(Option<crate::independence::Report>),
    #[serde(skip)]
    Catalog(Result<profiles::Catalog, String>),
    #[serde(skip)]
    Migrate(Result<Box<crate::migration::Plan>, String>),
    Rules(Vec<Rule>),
    Traffic(
        #[serde(with = "crate::worker_wire::traffic")] Traffic,
        #[serde(skip, default = "Instant::now")] Instant,
        u64,
    ),
    Interface(Option<Counters>, #[serde(skip, default = "Instant::now")] Instant, u64),
    TrafficError(String, u64),
    Connections(
        u64,
        #[serde(with = "crate::activity::wire::connections")]
        Result<crate::activity::Snapshot, &'static str>,
    ),
    Inspection(crate::activity::Outcome),
    Delay(String, u64, Option<u64>),
    Error(String),
    Done,
    #[serde(skip)]
    Imported(Result<crate::app::ImportResult, String>),
    #[serde(skip)]
    Automatic(usize, Result<profiles::Profile, String>),
    #[serde(skip)]
    Archive(Result<crate::archive::Outcome, String>),
    #[serde(skip)]
    Offline(Result<crate::extensions::ImportReview, String>),
    #[serde(skip)]
    LibraryPlan(Result<Box<crate::local_copy::Collection>, String>),
    #[serde(skip)]
    FileUpdate(crate::manual_update::Response),
    #[serde(skip)]
    Compiled(
        usize,
        bool,
        Result<(crate::enhance::Enhancement, String), String>,
    ),
}
struct Runtime {
    tun: bool,
    slot: usize,
    engine: Life,
    api: Control,
    port: u16,
    metadata: MissingInfo,
}
#[derive(Default)]
struct MissingInfo {
    version: bool,
    mode: bool,
    remaining: u8,
}
impl MissingInfo {
    fn pending(&self) -> bool {
        self.version || self.mode
    }

    // When shutdown races the first request, never queue a second one.
    fn poll_while_open(
        &mut self,
        launch: &LaunchCheck,
        version: impl Fn() -> Option<String>,
        mode: impl Fn() -> Option<String>,
    ) -> Option<Event> {
        self.poll(
            || if launch.closed() { None } else { version() },
            || if launch.closed() { None } else { mode() },
        )
    }
    fn poll(
        &mut self,
        mut version: impl FnMut() -> Option<String>,
        mut mode: impl FnMut() -> Option<String>,
    ) -> Option<Event> {
        if self.remaining == 0 || !self.pending() {
            return None;
        }
        self.remaining -= 1;
        let v = if self.version { version() } else { None };
        let m = if self.mode { mode() } else { None };
        self.version &= v.is_none();
        self.mode &= m.is_none();
        (v.is_some() || m.is_some()).then_some(Event::Details(v, m))
    }
}

// Engine::start (or the authenticated Ready frame) has already validated the
// core. Losing a metadata response must not tear down an otherwise live TUN.
fn startup_value<T>(value: Result<T>, loss: Option<&str>, stage: &str) -> Result<Option<T>> {
    if let Some(reason) = loss {
        return Err(anyhow!("读取{stage}时{reason}，未能完成启动。"));
    }
    Ok(value.ok())
}
fn failed_command(start: Option<bool>, message: String) -> Event {
    match start {
        Some(tun) => Event::StartFailed(tun, message),
        None => Event::Error(message),
    }
}

// Only a restart that actually dropped its previous child can use this path.
// The proxy lease checks ownership before restoring and retains a failed
// restore for the user. Report the stopped state before the startup error.
fn failed_replacement(message: String, restore: impl FnOnce() -> ProxyState) -> [Event; 2] {
    [Event::Stopped(restore()), Event::StartFailed(false, message)]
}
#[cfg(not(feature = "preview"))]
pub(crate) fn check_start_state() -> Result<()> {
    // Signal the existing worker, even while a request is queued. No real
    // task, wait handle, network operation or controller in this diagnostic.
    let gate = LaunchCheck::default();
    let (notify, queue) = mpsc::channel();
    let budget = std::cell::Cell::new(0);
    notify.send(Command::ReadTunStatus(79)).map_err(|_| anyhow!("queue"))?;
    request_end(&gate, &notify, None, END_BUDGET_MS, |ms| budget.set(ms));
    ensure!(gate.closed() && budget.get() == 1800);
    ensure!(matches!(queue.try_recv(), Ok(Command::ReadTunStatus(79))));
    ensure!(matches!(queue.try_recv(), Ok(Command::Quit)) && queue.try_recv().is_err());
    drop(queue);
    let disconnected = LaunchCheck::default();
    request_end(&disconnected, &notify, None, END_BUDGET_MS, |_| budget.set(0));
    ensure!(disconnected.closed() && budget.get() == 1800);
    let enhanced = LaunchCheck::default();
    let (stop_tx, stop_rx) = mpsc::channel();
    request_end(&enhanced, &stop_tx, None, 4000, |ms| budget.set(ms));
    ensure!(enhanced.closed() && budget.get() == 4000);
    ensure!(matches!(stop_rx.try_recv(), Ok(Command::Quit)) && stop_rx.try_recv().is_err());
    let during = LaunchCheck::default();
    let mut pending = MissingInfo { version: true, mode: true, remaining: 2 };
    let second = std::cell::Cell::new(0);
    let _ = pending.poll_while_open(
        &during,
        || { during.close(); Some("v".into()) },
        || { second.set(second.get() + 1); None },
    );
    ensure!(second.get() == 0 && pending.mode && !pending.version);
    let inactive = startup_value::<String>(
        Err(anyhow!("private-marker")),
        Some("等待回复超时"),
        "内核版本",
    )
    .unwrap_err()
    .to_string();
    ensure!(
        inactive.contains("内核版本")
            && inactive.contains("超时")
            && !inactive.contains("private-marker")
    );
    ensure!(startup_value(Ok("ok"), Some("断开"), "路由模式").is_err());
    ensure!(startup_value::<String>(Err(anyhow!("temporary")), None, "路由模式")?.is_none());
    ensure!(startup_value(Ok("ok"), None, "版本")? == Some("ok"));
    ensure!(stop_assessment(Ok(()), true).is_ok());
    ensure!(stop_assessment(Ok(()), false).is_err());
    for released in [true, false] {
        let note = stop_assessment(Err(anyhow!("等待回复超时")), released)
            .unwrap_err()
            .to_string();
        ensure!(note.contains("超时") && !note.contains("已收到"));
    }
    ensure!(matches!(failed_command(None, "".into()), Event::Error(_)));
    ensure!(matches!(
        failed_command(Some(true), "".into()),
        Event::StartFailed(true, _)
    ));
    ensure!(matches!(
        failed_command(Some(false), "".into()),
        Event::StartFailed(false, _)
    ));
    for state in [ProxyState::Off, ProxyState::RestorePending] {
        let events = failed_replacement("内核启动超时".into(), || state);
        ensure!(matches!(events, [Event::Stopped(s), Event::StartFailed(false, _)] if s == state));
    }
    let mut reads = MissingInfo {
        version: true,
        mode: true,
        remaining: 2,
    };
    ensure!(matches!(
        reads.poll(|| Some("v".into()), || None),
        Some(Event::Details(Some(_), None))
    ));
    ensure!(reads.pending() && !reads.version && reads.mode);
    let mut extra = 0;
    ensure!(reads
        .poll(
            || {
                extra += 1;
                None
            },
            || None
        )
        .is_none());
    ensure!(reads
        .poll(
            || None,
            || {
                extra += 1;
                None
            }
        )
        .is_none());
    ensure!(extra == 0 && reads.remaining == 0);
    Ok(())
}
impl Drop for Runtime {
    fn drop(&mut self) {
        crate::api::traffic_pool::forget();
    }
}
pub struct Worker {
    pub(crate) link: Option<crate::continuity::Link>,
    tx: Sender<Command>,
    pub(crate) launch: Arc<LaunchCheck>,
    notify: Option<Arc<Signal>>,
    pub rx: Receiver<Event>,
    pub events: Sender<Event>,
    task: Option<thread::JoinHandle<()>>,
}

// Shorter than the Windows end-session grace period. A busy worker or a
// delayed service must never extend this wait, join the UI or cause a kill.
pub(crate) const END_BUDGET_MS: u32 = 1800;
// True means that the owner finished attempting cleanup. It does not
// certify the external service, the system proxy or any adapter state.
pub(crate) type EndNotice = Box<dyn FnOnce(u32) -> bool>;

fn request_end(
    launch: &LaunchCheck,
    queue: &Sender<Command>,
    wake: Option<&Signal>,
    budget_ms: u32,
    wait: impl FnOnce(u32),
) {
    launch.close();
    if queue.send(Command::Quit).is_ok() {
        if let Some(signal) = wake {
            signal.set();
        }
        wait(budget_ms);
    }
}

impl Worker {
    pub(crate) fn link_lost(&self) -> bool {
        self.link.as_ref().is_some_and(crate::continuity::Link::lost)
    }
    pub(crate) fn end_notifier(&self) -> Option<EndNotice> {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        if let Some(link) = &self.link { return Some(link.session_notifier()); }
        // A duplicate of our own thread handle remains valid independently
        // of field drop order. It signals after proxy restore and Life::drop.
        let task = self.task.as_ref()?.as_handle().try_clone_to_owned().ok()?;
        let queue = self.tx.clone();
        let launch = self.launch.clone();
        let wake = self.notify.clone();
        Some(Box::new(move |budget_ms| {
            let mut finished = false;
            request_end(&launch, &queue, wake.as_deref(), budget_ms, |ms| {
                finished = matches!(crate::signal::wait(&[task.as_raw_handle()], ms), Ok(Some(0)));
            });
            finished
        }))
    }

    /// No proxy recovery, process launch, events or IO in the display diagnostic.
    #[cfg(not(feature = "preview"))]
    pub(crate) fn disconnected() -> (Self, Receiver<Command>) {
        let (tx, commands) = mpsc::channel();
        let (events, rx) = mpsc::channel();
        (
            Self {
                tx,
                notify: None,
                launch: Arc::default(),
                rx,
                events,
                task: None,
                link: None,
            },
            commands,
        )
    }
    pub fn new(dir: PathBuf, ctx: Wake) -> Self {
        Self::monitored(dir, ctx, ())
    }
    // Keep an owner-provided guard on the thread so an unexpected exit,
    // including unwind, cannot leave the owner serving stale snapshots.
    pub(crate) fn monitored(dir: PathBuf, ctx: Wake, guard: impl Send + 'static) -> Self {
        let (tx, commands) = mpsc::channel();
        let (ev, rx) = mpsc::channel();
        let events = ev.clone();
        let notify = Signal::new(false).ok().map(Arc::new);
        let event = notify.clone();
        let launch = Arc::<LaunchCheck>::default();
        let check = launch.clone();
        let task = thread::spawn(move || {
            let _guard = guard;
            run(dir, commands, ev, ctx, event, check)
        });
        Self {
            tx,
            launch,
            notify,
            rx,
            events,
            task: Some(task),
            link: None,
        }
    }
    pub fn send(&self, cmd: Command) -> bool {
        if let Some(link) = &self.link { return link.send(cmd); }
        if self.tx.send(cmd).is_err() {
            return false;
        }
        if let Some(signal) = self.notify.as_ref() {
            signal.set()
        }
        true
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(link) = self.link.take() { drop(link); return; }
        self.launch.close();
        let _ = self.send(Command::Quit);
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
// Called only by Command::Stop, after the existing proxy-restore veto.
// Keep the controller alive through its one stop request. Release the session
// before checking the final OS state, even if the reply was lost.
fn finish_user_stop(runtime: Option<Runtime>) -> Result<()> {
    let Some(mut core) = runtime else {
        return Ok(());
    };
    if !core.tun {
        return Ok(());
    }
    let confirmed = core.engine.stop_tun();
    drop(core);
    let settled = crate::tunnel::guard::after_stop().is_ok();
    stop_assessment(confirmed, settled)
}
fn stop_assessment(confirmed: Result<()>, settled: bool) -> Result<()> {
    match (confirmed, settled) {
        (Ok(()), true) => Ok(()),
        (Err(e), true) => Err(anyhow!(
            "TUN 停止未确认（{e}）。后续检查未发现占用，请留意网络状态。"
        )),
        (Ok(()), false) => Err(anyhow!(
            "已收到 TUN 停止确认，但尚未核实网卡释放。请稍后到设置中检查 TUN 状态。"
        )),
        (Err(e), false) => Err(anyhow!(
            "TUN 停止未确认（{e}）。网卡释放也未核实，稍后可在设置中检查 TUN 状态。"
        )),
    }
}

pub(crate) fn unexpected_exit(proxy: &mut Proxy, emit: impl Fn(Event), reason: &str) {
    let restored = proxy.disable();
    let state = proxy.state();
    emit(Event::Stopped(state));
    let message = match restored {
        Err(e) if state == ProxyState::RestorePending => {
            format!("{reason}。系统代理未能恢复。请在概览页点击「重试恢复」。{e}")
        }
        Err(e) => format!("{reason}。{e}"),
        Ok(()) => format!("{reason}，本次会话已结束。"),
    };
    emit(Event::Error(message));
}

// Drain the queue before waiting. SetEvent may coalesce signals for multiple
// queued commands; the queue, not the event count, is the source of truth.
fn next_command(
    rx: &Receiver<Command>,
    notify: Option<&Signal>,
    core: Option<&Runtime>,
    foreground: bool,
    last: Instant,
    guard_due: Option<Instant>,
) -> Result<Command, RecvTimeoutError> {
    use std::sync::mpsc::TryRecvError;
    let remaining = || Duration::from_secs(1).saturating_sub(last.elapsed());
    let Some(wake) = notify else {
        // If the OS ran out of handles, retain the previous liveness behavior.
        return if core.is_some() {
            let delay = fallback_delay(foreground, remaining());
            rx.recv_timeout(guard_due.map_or(delay, |due| {
                delay.min(due.saturating_duration_since(Instant::now()))
            }))
        } else {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };
    };
    loop {
        match rx.try_recv() {
            Ok(c) => return Ok(c),
            Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {}
        }
        let mut handles = [wake.raw(), std::ptr::null_mut()];
        let count = if let Some(c) = core {
            handles[1] = c.engine.wait_handle();
            2
        } else {
            1
        };
        let ms = guard_wait(
            wait_ms(core.is_some(), foreground, remaining()),
            guard_due,
            Instant::now(),
        );
        match crate::signal::wait(&handles[..count], ms) {
            Ok(Some(0)) => continue,
            Ok(_) => return Err(RecvTimeoutError::Timeout),
            Err(_) => return rx.recv_timeout(Duration::from_secs(1)),
        }
    }
}
// With no event handle, a hidden client must still check child liveness.
// Its last foreground refresh can be arbitrarily old. Never poll a stale deadline.
fn fallback_delay(foreground: bool, left: Duration) -> Duration {
    if foreground {
        left
    } else {
        Duration::from_secs(1)
    }
}

fn wait_ms(running: bool, foreground: bool, remaining: Duration) -> u32 {
    if running && foreground {
        remaining.as_nanos().div_ceil(1_000_000).min(1000) as u32
    } else {
        windows_sys::Win32::System::Threading::INFINITE
    }
}

const GUARD_PERIOD: Duration = Duration::from_secs(10);

// A hidden window has no rendering/traffic timer. Wake only for a live,
// opted-in lease, using the same monotonic deadline across all UI changes.
fn guard_wait(usual: u32, due: Option<Instant>, now: Instant) -> u32 {
    due.map_or(usual, |at| {
        at.saturating_duration_since(now)
            .as_nanos()
            .div_ceil(1_000_000)
            .min(usual as u128) as u32
    })
}

#[cfg(not(feature = "preview"))]
pub(crate) fn check_proxy_guard() -> Result<()> {
    let now = Instant::now();
    let due = Some(now + GUARD_PERIOD);
    let hidden = wait_ms(true, false, Duration::ZERO);
    ensure!(guard_wait(hidden, None, now) == u32::MAX);
    ensure!(guard_wait(hidden, due, now) == 10_000);
    ensure!(guard_wait(480, due, now) == 480);
    ensure!(guard_wait(480, due, now + Duration::from_millis(9800)) == 200);
    ensure!(guard_wait(hidden, due, now + GUARD_PERIOD - Duration::from_nanos(1)) == 1);
    ensure!(guard_wait(hidden, due, now + GUARD_PERIOD) == 0);
    crate::platform::guard::offline_check()
}

fn run(
    dir: PathBuf,
    rx: Receiver<Command>,
    tx: Sender<Event>,
    ctx: Wake,
    notify: Option<Arc<Signal>>,
    launch: Arc<LaunchCheck>,
) {
    let reported_proxy = std::cell::Cell::new(None);
    let emit = |event| {
        if let Event::Proxy(value) = &event {
            reported_proxy.set(Some(*value));
        }
        let _ = tx.send(event);
        ctx.request_repaint();
    };
    let mut proxy = Proxy::new(&dir);
    let mut proxy_bypass: Option<String> = None;
    let mut proxy_guard = false;
    let mut guard_due = None;
    let mut guard_error = false;
    if let Err(e) = proxy.recover() {
        emit(Event::Proxy(proxy.state()));
        emit(Event::Error(e));
    }
    use crate::takeover::{self, Status as TransferStatus};
    let mut pending_transfer: Option<takeover::Offer> = None;
    let mut running: Option<Runtime> = None;
    let mut last = Instant::now();
    let mut failures = 0;
    let mut tick = 0u32;
    let mut foreground = true;
    let mut watch_groups = true;
    let mut watch_traffic = Source::Core;
    let mut interface = crate::meter::Reader::default();
    let mut sample_epoch = 0;
    let mut groups_at: Option<Instant> = None;
    loop {
        if proxy_guard && running.as_ref().is_some_and(|core| proxy.can_guard(core.port)) {
            guard_due.get_or_insert_with(|| Instant::now() + GUARD_PERIOD);
        } else {
            guard_due = None;
            guard_error = false;
        }
        let next = next_command(&rx, notify.as_deref(), running.as_ref(), foreground, last, guard_due);
        // End-session can race any queued command. Do not start a second task
        // ahead of Quit, even if the event was already signalled.
        if launch.closed() {
            break;
        }
        match next {
            Ok(Command::Quit) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Command::ReadTunStatus(epoch)) => {
                // Diagnostics have a dedicated completion with no recurring work.
                let report = if foreground && running.is_none() && !cfg!(feature = "preview") {
                    crate::tunnel::guard::report().ok()
                } else {
                    None
                };
                emit(Event::TunStatus(epoch, report));
            }
            Ok(Command::WatchTraffic(requested, epoch)) => {
                sample_epoch = epoch;
                if requested != Source::Off
                    && requested != watch_traffic
                    && foreground
                    && running.is_some()
                {
                    last = Instant::now() - Duration::from_secs(1);
                }
                if requested != Source::Core {
                    crate::api::traffic_pool::forget();
                }
                failures = 0;
                watch_traffic = requested;
            }
            Ok(Command::WatchGroups(visible)) => {
                let refresh = visible && !watch_groups && foreground;
                watch_groups = visible;
                if refresh {
                    // An immediate visit is already a refresh. Do not issue a
                    // second group RPC just because the next tick is the tenth.
                    if let Some(core) = running.as_ref() {
                        match core.api.groups() {
                            Ok(groups) => {
                                groups_at = Some(Instant::now());
                                emit(Event::Groups(groups));
                            }
                            Err(e) => emit(Event::Error(e.to_string())),
                        }
                    }
                }
            }
            Ok(Command::ProxyPolicy {
                bypass,
                guard,
                reapply,
            }) => {
                proxy_bypass = bypass;
                proxy_guard = guard;
                if reapply && proxy.state() == ProxyState::On {
                    if let Some(core) = running.as_ref() {
                        let res = proxy.enable_with_bypass(core.port, proxy_bypass.clone());
                        emit(Event::Proxy(proxy.state()));
                        if let Err(e) = res {
                            emit(Event::Error(e));
                        }
                    }
                }
            }
            Ok(Command::Foreground(visible, epoch)) => {
                sample_epoch = epoch;
                if !visible {
                    pending_transfer = None;
                    crate::api::traffic_pool::forget();
                }
                foreground = visible;
                failures = 0;
                if visible && running.is_some() {
                    last = Instant::now() - Duration::from_secs(1);
                    tick = 9;
                    groups_at = None;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Command::Connections(ticket, owner)) => {
                // Scope every failure to this ticket, including failed preconditions.
                // A cancelled request still completes the serialized command.
                let active = running.as_mut().and_then(|core| {
                    if !foreground || !core.engine.alive() {
                        return None;
                    }
                    Some(&core.api)
                });
                let event = match active {
                    Some(Control::Local(api)) => {
                        crate::activity::snapshot(ticket, &owner, Some(api))
                    }
                    Some(Control::Service(_)) if active.is_some_and(|c| c.caps().diagnostics) => {
                        let api = active.unwrap();
                        crate::activity::snapshot_service(ticket, &owner, || {
                            api.service_connections()
                                .map_err(|_| "未能读取 TUN 服务连接快照，请确认 v2 授权状态。")
                        })
                    }
                    _ => crate::activity::snapshot(ticket, &owner, None),
                };
                if let Some(event) = event {
                    emit(event);
                }
                emit(Event::Done);
            }
            Ok(cmd) => {
                // A probe can never be promoted to a normal Start. A later,
                // explicit confirmation consumes the worker's one-use offer.
                let mut transfer = None;
                let cmd = match cmd {
                    Command::Takeover { action, slot, choices, exe, yaml, port } => {
                        let result = if !foreground || running.is_some() || proxy.state()!=ProxyState::Off {
                            pending_transfer = None;
                            Err(anyhow!("当前正在使用其他会话，已取消接管。"))
                        } else {
                            takeover::prepare(&mut pending_transfer, takeover::Request {
                                action, slot, exe: &exe, yaml: &yaml, port,
                            }, &launch)
                        };
                        match result {
                            Ok(Some(offer)) => {
                                transfer = Some(offer);
                                Command::Start { slot, choices, exe, yaml, port, tun:true, allow_lan:false }
                            }
                            Ok(None) => {
                                if let Some(offer) = pending_transfer.as_ref() {
                                    emit(Event::Takeover(TransferStatus::Eligible(offer.id())));
                                }
                                emit(Event::Done);
                                continue;
                            }
                            Err(e) => {
                                emit(Event::Takeover(TransferStatus::Blocked(e.to_string())));
                                emit(Event::Done);
                                continue;
                            }
                        }
                    }
                    other => {
                        pending_transfer = None;
                        other
                    }
                };
                let start = match &cmd {
                    Command::Start { tun, .. } => Some(*tun),
                    _ => None,
                };
                let mut replacement_started = false;
                let result = (|| -> Result<()> {
                    match cmd {
                        Command::Start {
                            slot,
                            choices,
                            exe,
                            yaml,
                            port,
                            tun,
                            allow_lan,
                        } => {
                            ensure!(running.is_none(), "内核已经在运行");
                            ensure!(!launch.closed(), Cancelled);
                            let core_dir = profiles::core_dir(&dir, &exe);
                            let (mut engine, api) = if let Some(tx) = &mut transfer {
                                emit(Event::Takeover(TransferStatus::Releasing));
                                tx.release(&launch)?;
                                emit(Event::Takeover(TransferStatus::Starting));
                                tx.start_tun(&exe, &yaml, &launch)?
                            } else {
                                Control::start_with_lan(
                                    &exe,
                                    &core_dir,
                                    &yaml,
                                    port,
                                    allow_lan,
                                    tun.then_some(launch.as_ref()),
                                    || emit(Event::TunRetry),
                                )?
                            };
                            ensure!(!launch.closed(), Cancelled);
                            let version =
                                startup_value(api.version(), engine.interruption(), "内核版本")?;
                            ensure!(!launch.closed(), Cancelled);
                            let mode =
                                startup_value(api.mode(), engine.interruption(), "路由模式")?;
                            ensure!(!launch.closed(), Cancelled);
                            let metadata = MissingInfo {
                                version: version.is_none(),
                                mode: mode.is_none(),
                                remaining: 2,
                            };
                            let missing = metadata.pending();
                            // Use the controller of this newly started core only. The
                            // profile is locked until Done. The YAML and grant stay intact.
                            // Fetch groups once on startup so both saved choices and tray
                            // quick-switch submenus reflect the live proxy topology.
                            let show_groups = watch_groups && foreground;
                            let initial = startup_value(api.groups(), engine.interruption(), "策略组")?;
                            ensure!(!launch.closed(), Cancelled);
                            let applied = initial
                                .as_ref()
                                .map(|groups| {
                                    choices.apply(groups, |g, n| !launch.closed() && api.select(g, n).is_ok())
                                })
                                .unwrap_or_default();
                            ensure!(!launch.closed(), Cancelled);
                            let groups = if applied.changed > 0 {
                                startup_value(
                                    api.groups(),
                                    engine.interruption(),
                                    "切换后的策略组",
                                )?
                            } else {
                                initial
                            };
                            ensure!(!launch.closed(), Cancelled);
                            if let Some(reason) = engine.interruption() {
                                return Err(anyhow!("恢复节点选择时{reason}，未能完成启动。"));
                            }
                            let caps = api.caps();
                            let initial_mem = if caps.memory { api.memory().ok() } else { None };
                            if let Some(tx) = &mut transfer {
                                emit(Event::Takeover(TransferStatus::Verifying));
                                tx.verify(&launch)?;
                                ensure!(engine.interruption().is_none() && !launch.closed(), Cancelled);
                                api.commit_takeover()?;
                            }
                            running = Some(Runtime {
                                tun,
                                slot,
                                engine,
                                api: api.clone(),
                                port,
                                metadata,
                            });
                            emit(Event::Ready(
                                version.unwrap_or_default(),
                                mode.unwrap_or_default(),
                                tun,
                            ));
                            if transfer.is_some() {
                                emit(Event::Takeover(TransferStatus::Connected));
                            }
                            if tun {
                                emit(Event::TunCaps(caps));
                            }
                            if let Some((inuse, _)) = initial_mem {
                                emit(Event::Memory(inuse));
                            }
                            failures = 0;
                            last = Instant::now();
                            tick = 0;
                            groups_at = None;
                            let groups_missing = groups.is_none();
                            if let Some(groups) = groups {
                                if show_groups {
                                    groups_at = Some(Instant::now());
                                }
                                emit(Event::Groups(groups));
                            }
                            if applied.skipped > 0 {
                                emit(Event::SelectionSkipped(applied.skipped));
                            }
                            if missing || groups_missing {
                                emit(Event::StartIncomplete(missing, groups_missing));
                            }
                        }
                        Command::Reload {
                            slot,
                            choices,
                            exe,
                            yaml,
                            close_connections,
                            allow_lan,
                        } => {
                            ensure!(!launch.closed(), Cancelled);
                            let core = running.as_mut().context("请先启动内核")?;
                            if core.tun {
                                ensure!(
                                    core.api.caps().reload,
                                    "当前 TUN 服务不支持热重载，请先停止 TUN 或升级至 v2 授权"
                                );
                                crate::tunnel::validate_service_profile(&yaml)?;
                                core.api.reload_tun(yaml)?;
                                if close_connections && core.api.caps().close_all {
                                    let _ = core.api.close_all_connections();
                                }
                            } else {
                                let (Life::Local(engine), Control::Local(local)) =
                                    (&core.engine, &core.api)
                                else {
                                    anyhow::bail!("本地代理会话不可用");
                                };
                                let verified = crate::bundle::verified_core(&exe)?;
                                let core_dir = profiles::core_dir(&dir, verified.path());
                                crate::profiles::prepare_geo(verified.path(), &core_dir)?;
                                let encoded = engine.prepare_reload_with(
                                    verified.path(),
                                    &core_dir,
                                    &yaml,
                                    allow_lan,
                                )?;
                                ensure!(!launch.closed(), Cancelled);
                                local.reload_config(&encoded)?;
                                if close_connections {
                                    let _ = local.close_all_connections();
                                }
                            }
                            ensure!(!launch.closed(), Cancelled);
                            let initial = core.api.groups()?;
                            let applied = choices.apply(&initial, |g, n| {
                                !launch.closed() && core.api.select(g, n).is_ok()
                            });
                            ensure!(!launch.closed(), Cancelled);
                            let groups = if applied.changed > 0 {
                                core.api.groups()?
                            } else {
                                initial
                            };
                            let mode = core.api.mode()?;
                            core.slot = slot;
                            core.metadata.mode = false;
                            groups_at = Some(Instant::now());
                            emit(Event::Reloaded(mode, groups));
                            if applied.skipped > 0 {
                                emit(Event::SelectionSkipped(applied.skipped));
                            }
                        }
                        Command::Restart {
                            slot,
                            choices,
                            exe,
                            yaml,
                            port,
                            allow_lan,
                        } => {
                            ensure!(!launch.closed(), Cancelled);
                            let previous = running.as_ref().context("原会话已结束，请重新启动内核。")?;
                            ensure!(!previous.tun, "TUN 模式暂不支持快捷重启，请先手动停止 TUN");
                            // Refuse invalid replacements while the previous child is
                            // still intact. The real launch verifies the file again.
                            crate::engine::validate(&yaml).context("新配置无效，已保留原内核。")?;
                            crate::bundle::verified_core(&exe).context("内核校验失败，已保留原内核。")?;
                            ensure!(!launch.closed(), Cancelled);
                            let prior_proxy = proxy.state();
                            ensure!(prior_proxy != ProxyState::RestorePending,
                                "系统代理恢复尚未完成，已保留原内核。请先重试恢复。");
                            let proxy_was_on = prior_proxy == ProxyState::On;
                            // Even for the same port, never leave a system proxy
                            // pointing at a socket after relinquishing ownership.
                            if let Err(e) = proxy.disable() {
                                emit(Event::Proxy(proxy.state()));
                                return Err(anyhow!(e));
                            }
                            emit(Event::Proxy(proxy.state()));
                            running = None;
                            replacement_started = true;
                            let core_dir = profiles::core_dir(&dir, &exe);
                            let (mut engine, api) = Control::start_with_lan(
                                &exe,
                                &core_dir,
                                &yaml,
                                port,
                                allow_lan,
                                None,
                                || {},
                            )?;
                            ensure!(!launch.closed(), Cancelled);
                            let version =
                                startup_value(api.version(), engine.interruption(), "内核版本")?;
                            ensure!(!launch.closed(), Cancelled);
                            let mode =
                                startup_value(api.mode(), engine.interruption(), "路由模式")?;
                            ensure!(!launch.closed(), Cancelled);
                            let metadata = MissingInfo {
                                version: version.is_none(),
                                mode: mode.is_none(),
                                remaining: 2,
                            };
                            let initial =
                                startup_value(api.groups(), engine.interruption(), "策略组")?;
                            ensure!(!launch.closed(), Cancelled);
                            let applied = initial
                                .as_ref()
                                .map(|groups| {
                                    choices.apply(groups, |g, n| {
                                        !launch.closed() && api.select(g, n).is_ok()
                                    })
                                })
                                .unwrap_or_default();
                            let groups = if applied.changed > 0 {
                                startup_value(
                                    api.groups(),
                                    engine.interruption(),
                                    "切换后的策略组",
                                )?
                            } else {
                                initial
                            };
                            ensure!(!launch.closed(), Cancelled);
                            if let Some(reason) = engine.interruption() {
                                return Err(anyhow!("恢复节点选择时{reason}，未能完成启动。"));
                            }
                            running = Some(Runtime {
                                tun: false,
                                slot,
                                engine,
                                api: api.clone(),
                                port,
                                metadata,
                            });
                            if proxy_was_on {
                                let res = proxy.enable_with_bypass(port, proxy_bypass.clone());
                                emit(Event::Proxy(proxy.state()));
                                if let Err(e) = res {
                                    emit(Event::Error(e));
                                }
                            }
                            emit(Event::Ready(
                                version.unwrap_or_default(),
                                mode.unwrap_or_default(),
                                false,
                            ));
                            failures = 0;
                            last = Instant::now();
                            tick = 0;
                            groups_at = None;
                            if let Some(groups) = groups {
                                groups_at = Some(Instant::now());
                                emit(Event::Groups(groups));
                            }
                            if applied.skipped > 0 {
                                emit(Event::SelectionSkipped(applied.skipped));
                            }
                        }
                        Command::Stop => {
                            if let Err(e) = proxy.disable() {
                                emit(Event::Proxy(proxy.state()));
                                if proxy.state() == ProxyState::RestorePending {
                                    return Err(anyhow!(e));
                                }
                                emit(Event::Error(e));
                            }
                            let status = finish_user_stop(running.take());
                            emit(Event::Stopped(proxy.state()));
                            status?;
                        }
                        Command::Proxy(on) => {
                            let result = if on {
                                let core = running.as_ref().context("请先启动内核")?;
                                proxy.enable_with_bypass(core.port, proxy_bypass.clone())
                            } else {
                                proxy.recover()
                            };
                            emit(Event::Proxy(proxy.state()));
                            result.map_err(anyhow::Error::msg)?;
                        }
                        cmd => {
                            ensure!(!launch.closed(), Cancelled);
                            let core = running.as_mut().context("请先启动内核")?;
                            if matches!(&cmd, Command::Inspect(_)) {
                                ensure!(foreground && core.engine.alive(), "当前会话已不可用");
                            }
                            let api = &core.api;
                            match cmd {
                                Command::Mode(mode) => {
                                    api.set_mode(&mode)?;
                                    ensure!(!launch.closed(), Cancelled);
                                    emit(Event::Mode(api.mode()?));
                                    core.metadata.mode = false;
                                }
                                Command::Refresh => {
                                    if core.metadata.version {
                                        if let Ok(v) = api.version() {
                                            core.metadata.version = false;
                                            emit(Event::Details(Some(v), None));
                                        }
                                    }
                                    ensure!(!launch.closed(), Cancelled);
                                    emit(Event::Groups(api.groups()?));
                                    ensure!(!launch.closed(), Cancelled);
                                    emit(Event::Mode(api.mode()?));
                                    core.metadata.mode = false;
                                }
                                Command::LoadRules => emit(Event::Rules(api.rules()?)),
                                Command::CloseAllConnections => {
                                    api.close_all_connections()?;
                                    emit(Event::ConnectionsClosed);
                                }
                                Command::FlushCache { fakeip, dns } => {
                                    api.flush_cache(fakeip, dns)?;
                                    emit(Event::CacheFlushed(match (fakeip, dns) {
                                        (true, true) => "已清理 Fake-IP 与 DNS 缓存。",
                                        (true, false) => "已清理 Fake-IP 缓存。",
                                        _ => "已清理 DNS 缓存。",
                                    }));
                                }
                                Command::WebUiInfo => {
                                    ensure!(!core.tun, "TUN 服务的控制密钥不对桌面端暴露");
                                    let Life::Local(engine) = &core.engine else {
                                        anyhow::bail!("仅普通代理模式支持查看本机控制地址");
                                    };
                                    emit(Event::WebUiInfo(engine.api_port, engine.secret.clone()));
                                }
                                Command::TunLogSample => {
                                    ensure!(
                                        core.tun && api.caps().diagnostics,
                                        "当前 TUN 授权未开放日志采样"
                                    );
                                    let res = api.service_log_sample().map_err(|e| e.to_string());
                                    emit(Event::TunLogSample(res));
                                }
                                Command::LoadProviders => {
                                    ensure!(!core.tun, "TUN 模式暂不支持管理提供者");
                                    let Control::Local(local) = api else {
                                        anyhow::bail!("按需服务暂不支持管理提供者");
                                    };
                                    let res = (|| -> Result<_> {
                                        Ok((local.proxy_providers()?, local.rule_providers()?))
                                    })()
                                    .map_err(|e| e.to_string());
                                    emit(Event::Providers(res));
                                }
                                Command::UpdateProvider { is_rule, name } => {
                                    ensure!(!core.tun, "TUN 模式暂不支持更新提供者");
                                    let Control::Local(local) = api else {
                                        anyhow::bail!("按需服务暂不支持更新提供者");
                                    };
                                    let local = local.clone();
                                    let result_tx = tx.clone();
                                    let wake = ctx.clone();
                                    if thread::Builder::new()
                                        .name("River provider update".into())
                                        .spawn(move || {
                                            let res = (|| -> Result<_> {
                                                if is_rule {
                                                    local.update_rule_provider(&name)?;
                                                } else {
                                                    local.update_proxy_provider(&name)?;
                                                }
                                                Ok((
                                                    local.proxy_providers()?,
                                                    local.rule_providers()?,
                                                ))
                                            })()
                                            .map_err(|e| e.to_string());
                                            let _ =
                                                result_tx.send(Event::ProviderUpdated(name, res));
                                            wake.request_repaint();
                                        })
                                        .is_err()
                                    {
                                        emit(Event::Error("无法启动提供者更新任务".into()));
                                    }
                                }
                                Command::Inspect(req) => {
                                    ensure!(!core.tun, "TUN 模式仅显示流量统计");
                                    let Control::Local(local) = api else {
                                        anyhow::bail!("按需服务只提供连接统计");
                                    };
                                    emit(Event::Inspection(req.run(local)?));
                                }
                                Command::Select(g, n, close_connections) => {
                                    api.select(&g, &n)?;
                                    if close_connections && api.caps().close_all {
                                        let _ = api.close_all_connections();
                                    }
                                    ensure!(!launch.closed(), Cancelled);
                                    let groups = api.groups()?;
                                    if core.slot != 0
                                        && crate::selections::Choices::confirmed(&groups, &g, &n)
                                    {
                                        emit(Event::Remember(core.slot, g, n));
                                    }
                                    emit(Event::Groups(groups));
                                }
                                Command::Delay {
                                    node,
                                    id,
                                    url,
                                    timeout_ms,
                                } => {
                                    let api = api.clone();
                                    let result_tx = tx.clone();
                                    let wake = ctx.clone();
                                    let target = node.clone();
                                    if thread::Builder::new()
                                        .name("River latency".into())
                                        .spawn(move || {
                                            let value = match &api {
                                                Control::Local(local) => {
                                                    local.delay_with(&node, &url, timeout_ms).ok()
                                                }
                                                Control::Service(_) => api.delay(&node).ok(),
                                            };
                                            let _ = result_tx.send(Event::Delay(node, id, value));
                                            wake.request_repaint();
                                        })
                                        .is_err()
                                    {
                                        emit(Event::Delay(target, id, None));
                                    }
                                }
                                Command::GroupDelay {
                                    group,
                                    id,
                                    url,
                                    timeout_ms,
                                } => {
                                    ensure!(!core.tun, "TUN 模式请使用逐节点批量测速");
                                    let Control::Local(local) = api else {
                                        anyhow::bail!("按需服务暂不支持整组并发测速");
                                    };
                                    let local = local.clone();
                                    let result_tx = tx.clone();
                                    let wake = ctx.clone();
                                    let target = group.clone();
                                    if thread::Builder::new()
                                        .name("River group latency".into())
                                        .spawn(move || {
                                            let res = local
                                                .group_delay(&group, &url, timeout_ms)
                                                .map_err(|e| e.to_string());
                                            let _ =
                                                result_tx.send(Event::GroupDelays(group, id, res));
                                            wake.request_repaint();
                                        })
                                        .is_err()
                                    {
                                        emit(Event::GroupDelays(
                                            target,
                                            id,
                                            Err("无法启动整组测速任务".into()),
                                        ));
                                    }
                                }
                                _ => unreachable!(),
                            }
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = result {
                    if running.is_none() {
                        crate::api::traffic_pool::forget();
                    }
                    if let Some(tx) = transfer {
                        // All temporary engines in the closure have dropped.
                        // Never infer release from an error message or StopAck.
                        emit(Event::Takeover(TransferStatus::Recovering));
                        let result = if running.is_none() { tx.rollback() }
                            else { takeover::Recovery::Uncertain };
                        emit(Event::Takeover(TransferStatus::Failed(result)));
                    } else if replacement_started && running.is_none() {
                        for event in failed_replacement(e.to_string(), || {
                            let _ = proxy.disable();
                            proxy.state()
                        }) {
                            emit(event);
                        }
                    } else if start == Some(true) && e.is::<Cancelled>() {
                        emit(Event::StartCancelled);
                    } else {
                        emit(failed_command(start, e.to_string()));
                    }
                }
                emit(Event::Done);
            }
        }
        if launch.closed() {
            break;
        }
        if let Some(core) = running.as_mut() {
            if let Some(reason) = core.engine.interruption() {
                running = None;
                unexpected_exit(&mut proxy, emit, reason);
                continue;
            }
            if proxy_guard && guard_due.is_some_and(|at| Instant::now() >= at) {
                let result = proxy.guard_check(core.port, || !launch.closed() && core.engine.alive());
                guard_due = Some(Instant::now() + GUARD_PERIOD);
                match &result {
                    Ok(true) => emit(Event::ProxyGuarded),
                    Err(e) if !guard_error => emit(Event::Error(format!("代理守卫核验未完成。{e}"))),
                    _ => {}
                }
                guard_error = result.is_err();
                let state = proxy.state();
                if reported_proxy.get() != Some(state) {
                    emit(Event::Proxy(state));
                }
                if launch.closed() {
                    break;
                }
            }
            // Child exit and connection loss are notifications even while parked.
            if !foreground || last.elapsed() < Duration::from_secs(1) {
                continue;
            }
            last = Instant::now();
            if core.metadata.pending() {
                let api = &core.api;
                if let Some(event) = core
                    .metadata
                    .poll_while_open(&launch, || api.version().ok(), || api.mode().ok())
                {
                    emit(event);
                }
                if !core.engine.alive() {
                    continue;
                }
            }
            if launch.closed() {
                break;
            }
            // The TUN home view needs no pipe request or /connections body.
            // A counter failure never silently switches the meaning of a rate.
            if watch_traffic == Source::Adapter && core.tun {
                emit(Event::Interface(
                    interface.read(),
                    Instant::now(),
                    sample_epoch,
                ));
            } else if watch_traffic == Source::Core {
                match core.api.traffic() {
                    Ok(t) => {
                        failures = 0;
                        emit(Event::Traffic(t, Instant::now(), sample_epoch));
                    }
                    Err(e) => {
                        failures += 1;
                        if failures == 3 {
                            emit(Event::TrafficError(e.to_string(), sample_epoch));
                        }
                    }
                }
            }
            if launch.closed() {
                break;
            }
            tick = tick.wrapping_add(1);
            if tick % 10 == 0 {
                // Keep checking system status even on pages without traffic.
                if watch_groups && groups_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                    if let Ok(groups) = core.api.groups() {
                        groups_at = Some(Instant::now());
                        emit(Event::Groups(groups));
                    }
                }
                if launch.closed() {
                    break;
                }
                if core.api.caps().memory {
                    if let Ok((inuse, _)) = core.api.memory() {
                        emit(Event::Memory(inuse));
                    }
                }
                let state = proxy.state();
                if reported_proxy.get() != Some(state) {
                    emit(Event::Proxy(state));
                }
            }
        }
    }
    if let Err(e) = proxy.disable() {
        emit(Event::Error(e));
    }
    drop(running);
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn idle_has_no_timer() {
        for (core, fg) in [(false, false), (false, true), (true, false)] {
            assert_eq!(wait_ms(core, fg, Duration::ZERO), u32::MAX);
        }
        assert_eq!(wait_ms(true, true, Duration::from_micros(1)), 1);
        assert_eq!(wait_ms(true, true, Duration::ZERO), 0);
    }
    #[test]
    fn background_without_event_never_spins_on_an_expired_refresh() {
        for ms in [0u64, 1, 999, 1000] {
            let left = Duration::from_millis(ms);
            assert_eq!(fallback_delay(false, left), Duration::from_secs(1));
            assert_eq!(fallback_delay(true, left), left);
        }
    }
    #[test]
    fn events_coalesce_without_dropping_commands() {
        let (tx, rx) = mpsc::channel();
        let wake = Signal::new(false).unwrap();
        tx.send(Command::Foreground(false, 1)).unwrap();
        tx.send(Command::Quit).unwrap();
        wake.set();
        assert!(matches!(
            next_command(&rx, Some(&wake), None, false, Instant::now(), None),
            Ok(Command::Foreground(false, 1))
        ));
        assert!(matches!(
            next_command(&rx, Some(&wake), None, false, Instant::now(), None),
            Ok(Command::Quit)
        ));
    }
}
