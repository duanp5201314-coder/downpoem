//! Timing for one explicit takeover only. Normal starts and established
//! sessions retain their original per-request timeouts.
use anyhow::{ensure, Result};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const START_BUDGET: Duration = Duration::from_secs(15);
const STOP_REPLY: Duration = Duration::from_secs(2);

#[cfg(not(feature = "preview"))]
pub(super) fn check() -> Result<()> {
    let now = Instant::now();
    let at = |s| now + Duration::from_secs(s);
    let normal = Budget::new(false, now);
    ensure!(normal.pending().is_none() && normal.for_request(true, now).is_none());
    ensure!(normal.commit(now).is_err());

    let startup = Budget::new(true, now);
    ensure!(startup.pending() == Some(at(15)));
    ensure!(startup.for_request(false, at(14)) == Some(at(15)));
    ensure!(startup.for_request(true, at(15)) == Some(at(17)));
    ensure!(startup.commit(at(15)).is_err());
    ensure!(startup.pending().is_some());

    let good = Budget::new(true, now);
    good.commit(at(14))?;
    ensure!(good.for_request(false, at(99)).is_none());
    ensure!(good.for_request(true, at(99)).is_none() && good.commit(at(14)).is_err());

    let mut session = Attempt::Submitted;
    ensure!(!session.running(super::SERVICE_RUNNING, 42));
    session.observe(42)?;
    session.observe(42)?;
    ensure!(session == Attempt::Observed(42) && !session.running(super::SERVICE_RUNNING, 42));
    ensure!(session.observe(7).is_err() && session == Attempt::Changed);
    let pinned = Attempt::Connected(42);
    ensure!(pinned.running(super::SERVICE_RUNNING, 42));
    ensure!(!pinned.running(super::SERVICE_RUNNING, 0));
    ensure!(!pinned.running(super::SERVICE_RUNNING, 43));
    ensure!(!pinned.running(super::SERVICE_STOP_PENDING, 42));
    ensure!(!pinned.running(super::SERVICE_STOPPED, 42));
    Ok(())
}

// A successful SCM submission is not a proven service identity, and the
// service may still be accepting its private channel after a caller timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attempt {
    Idle,
    Submitted,
    Observed(u32),
    Connected(u32),
    Changed,
}
impl Attempt {
    pub(super) fn observe(&mut self, pid: u32) -> Result<()> {
        if pid == 0 || !(*self == Self::Submitted || *self == Self::Observed(pid)) {
            *self = Self::Changed;
            anyhow::bail!("RiverTun 服务进程已变化。");
        }
        *self = Self::Observed(pid);
        Ok(())
    }

    pub(super) fn running(self, state: u32, pid: u32) -> bool {
        state == super::SERVICE_RUNNING && pid != 0 && self == Self::Connected(pid)
    }
}

pub(super) struct Budget {
    end: Option<Instant>,
    committed: OnceLock<()>,
}

impl Budget {
    pub(super) fn new(takeover: bool, now: Instant) -> Self {
        Self {
            end: takeover.then(|| now + START_BUDGET),
            committed: OnceLock::new(),
        }
    }

    pub(super) fn pending(&self) -> Option<Instant> {
        self.end.filter(|_| self.committed.get().is_none())
    }

    pub(super) fn for_request(&self, stopping: bool, now: Instant) -> Option<Instant> {
        // Give a failed trial one short graceful shutdown attempt even
        // when the launch time ran out. The caller still checks SCM.
        self.pending()
            .map(|end| if stopping { now + STOP_REPLY } else { end })
    }

    pub(super) fn commit(&self, now: Instant) -> Result<()> {
        ensure!(
            self.pending().is_some_and(|end| now < end) && self.committed.set(()).is_ok(),
            "接管启动已超时或已结束。"
        );
        Ok(())
    }
}
