//! One explicitly confirmed client transition. No preference persistence,
//! startup hook, controller address from a profile, or service elevation.
mod flow;
mod http;
mod pipe;
mod routes;
#[cfg(not(feature = "preview"))]
mod tests;

use crate::tunnel::{guard::LaunchCheck, TakeoverAttempt};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub(crate) const VALID_FOR: Duration = Duration::from_secs(30);
const IO: Duration = Duration::from_millis(1400);
static SERIAL: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Action {
    Probe,
    Confirm(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Recovery {
    Untouched,
    AlreadyOn,
    Restored,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Status {
    Checking,
    Eligible(u64),
    Rechecking,
    Releasing,
    Starting,
    Verifying,
    Recovering,
    Blocked(String),
    Failed(Recovery),
    Connected,
}

pub(crate) struct Panel {
    pub(crate) slot: usize,
    pub(crate) revision: u64,
    pub(crate) at: Instant,
    pub(crate) status: Status,
}

trait Environment: http::Exchange {
    fn now(&self) -> Instant;
    fn pause(&mut self, delay: Duration);
    fn preflight(&self, yaml: &str, port: u16) -> Result<()>;
    fn released(&self, attempt: TakeoverAttempt) -> Result<()>;
    fn ready(&self, port: u16) -> Result<()>;
    fn running(&self, attempt: TakeoverAttempt) -> Result<()>;
    fn proxy_free(&self) -> bool;
    fn idle(&self) -> Result<()>;
    fn active(&self, alias: &str) -> Result<Option<u64>>;
    fn clear(&self, alias: &str, pinned: Option<u64>) -> Result<bool>;
    fn owners(&self) -> Result<Vec<u64>>;
    fn ending(&self) -> bool;
}

impl http::Exchange for pipe::Peer {
    fn exchange(&mut self, request: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        pipe::Peer::exchange(self, request, deadline)
    }
}
fn check_port(port: u16) -> Result<()> {
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    // Never send a test packet. Check both sockets with the same local
    // bind semantics as the service and release them before returning.
    let addr = (Ipv4Addr::LOCALHOST, port);
    let _tcp = TcpListener::bind(addr).context("River 混合端口的 TCP 监听不可用，请检查占用。")?;
    let _udp = UdpSocket::bind(addr).context("River 混合端口的 UDP 监听不可用，请检查占用。")?;
    Ok(())
}

impl Environment for pipe::Peer {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn pause(&mut self, delay: Duration) {
        std::thread::sleep(delay);
    }
    fn ending(&self) -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SHUTTINGDOWN};
        // SAFETY: this read-only system metric accepts no pointer.
        unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
    }
    fn preflight(&self, yaml: &str, port: u16) -> Result<()> {
        ensure!(
            crate::platform::takeover_proxy_free(),
            "请先确认系统代理和 PAC 已关闭，River 不会替你更改这些设置。"
        );
        crate::tunnel::takeover_preflight(yaml, port)?;
        check_port(port)
    }
    fn released(&self, attempt: TakeoverAttempt) -> Result<()> {
        ensure!(self.proxy_free());
        crate::tunnel::takeover_released(attempt)
    }
    fn ready(&self, port: u16) -> Result<()> {
        crate::tunnel::takeover_adapter_clear()?;
        check_port(port)?;
        self.idle()
    }
    fn running(&self, attempt: TakeoverAttempt) -> Result<()> {
        crate::tunnel::takeover_running(attempt)
    }
    fn proxy_free(&self) -> bool {
        crate::platform::takeover_proxy_free()
    }
    fn idle(&self) -> Result<()> {
        crate::tunnel::takeover_idle()?;
        ensure!(self.proxy_free());
        Ok(())
    }
    fn active(&self, alias: &str) -> Result<Option<u64>> {
        routes::active(alias)
    }
    fn clear(&self, alias: &str, pinned: Option<u64>) -> Result<bool> {
        routes::clear(alias, pinned)
    }
    fn owners(&self) -> Result<Vec<u64>> {
        routes::owners()
    }
}

// The worker holds this object, including the open peer process handle. Only
// the token crosses back to the desktop. No profile or credentials are cached.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Offered,
    Confirmed,
    Sent,
    Acknowledged,
    Disabled,
    Released,
    Verified,
    Conflict,
}

struct Transfer<P> {
    io: P,
    serial: u64,
    expires: Instant,
    slot: usize,
    digest: String,
    port: u16,
    original: http::Snapshot,
    disabled: Option<http::Snapshot>,
    attempt: TakeoverAttempt,
    old_luid: u64,
    underlay: Vec<u64>,
    phase: Phase,
    river_luid: Option<u64>,
    resolved: bool,
}
pub(crate) struct Offer(Transfer<pipe::Peer>);

pub(crate) struct Request<'a> {
    pub action: Action,
    pub slot: usize,
    pub exe: &'a Path,
    pub yaml: &'a str,
    pub port: u16,
}

pub(crate) fn prepare(
    pending: &mut Option<Offer>,
    req: Request<'_>,
    launch: &LaunchCheck,
) -> Result<Option<Offer>> {
    let previous = pending.take();
    ensure!(
        !cfg!(feature = "preview") && !launch.closed(),
        "当前会话不能接管。"
    );
    ensure!(
        req.slot != 0 && req.port != 0 && crate::bundle::bundled(req.exe),
        "请先选择已授权的配置，并恢复 River 随附内核。"
    );
    match req.action {
        Action::Probe => {
            drop(previous);
            let io = pipe::Peer::connect()?;
            let id = SERIAL.fetch_add(1, Ordering::Relaxed);
            let tx = Transfer::inspect(io, id, req.slot, req.yaml, req.port)?;
            ensure!(!launch.closed(), "会话已结束。");
            *pending = Some(Offer(tx));
            Ok(None)
        }
        Action::Confirm(id) => {
            let mut offer = previous.context("预检已失效，请重新检查。")?;
            offer.0.recheck(id, req.slot, req.yaml, req.port)?;
            ensure!(!launch.closed(), "会话已结束。");
            Ok(Some(offer))
        }
    }
}

impl Offer {
    pub(crate) fn id(&self) -> u64 {
        self.0.serial
    }
    pub(crate) fn release(&mut self, launch: &LaunchCheck) -> Result<()> {
        self.0.release(|| launch.closed())
    }
    pub(crate) fn start_tun(
        &mut self,
        exe: &Path,
        yaml: &str,
        launch: &LaunchCheck,
    ) -> Result<(crate::tunnel::Life, crate::tunnel::Control)> {
        let tx = &mut self.0;
        ensure!(
            tx.phase == Phase::Released
                && !tx.resolved
                && !tx.io.ending()
                && tx.io.proxy_free()
                && tx.digest == crate::core_pin::sha256(yaml.as_bytes())?,
            "启动条件已变化。"
        );
        crate::tunnel::Control::start_takeover(exe, yaml, tx.port, launch, &mut tx.attempt)
    }
    pub(crate) fn verify(&mut self, launch: &LaunchCheck) -> Result<()> {
        self.0.verify(|| launch.closed())
    }
    pub(crate) fn rollback(mut self) -> Recovery {
        self.0.rollback()
    }
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> Result<()> {
    http::offline_check()?;
    pipe::self_check()?;
    routes::offline_check()?;
    tests::run()
}
