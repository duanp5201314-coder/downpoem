//! No network, sockets, IPC, SCM, timers or user preferences. The real HTTP
//! encoder/decoder and transfer logic run against scripted, in-memory observations.
use super::*;
use anyhow::{bail, ensure};
use std::cell::Cell;

struct Fake {
    now: Instant,
    enabled: bool,
    meta: Option<u64>,
    river: Option<u64>,
    extra_route: bool,
    settings: u16,
    wrong_peer: bool,
    blocked: bool,
    rejected: bool,
    drains: u8,
    reappears: bool,
    shutdown: bool,
    drop_reply: bool,
    no_restore: bool,
    drift_at: Option<bool>,
    changed: bool,
    reroute_on_restore: bool,
    lost_get: bool,
    lose_first_read: bool,
    default_tun: bool,
    make_busy_after: Option<u8>,
    system_proxy: bool,
    service_wait: Cell<Option<TakeoverAttempt>>,
    live_pid: Option<u32>,
    occupied: bool,
    writes: Vec<bool>,
}
impl Fake {
    fn live() -> Self {
        Self {
            now: Instant::now(),
            enabled: true,
            meta: Some(7),
            river: None,
            extra_route: false,
            settings: 7897,
            wrong_peer: false,
            blocked: false,
            rejected: false,
            drains: 0,
            reappears: false,
            shutdown: false,
            drop_reply: false,
            no_restore: false,
            drift_at: None,
            changed: false,
            reroute_on_restore: false,
            lost_get: false,
            lose_first_read: false,
            default_tun: false,
            make_busy_after: None,
            system_proxy: false,
            service_wait: Cell::new(None),
            live_pid: Some(41),
            occupied: false,
            writes: vec![],
        }
    }
    fn probe(self) -> Result<Transfer<Self>> {
        Transfer::inspect(self, 11, 2, "sample", 17890)
    }
}
impl http::Exchange for Fake {
    fn exchange(&mut self, bytes: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        ensure!(
            deadline > self.now && !self.wrong_peer,
            "private://never-print"
        );
        let request = std::str::from_utf8(bytes)?;
        if request.starts_with("GET /configs HTTP/1.1\r\n") {
            if std::mem::take(&mut self.lost_get) {
                bail!("transient read");
            }
            if let Some(left) = self.make_busy_after.as_mut() {
                if *left == 0 {
                    self.blocked = true;
                } else {
                    *left -= 1;
                }
            }
            // Default active listener injects Meta and a GSO size. Its
            // inactive settings can legitimately contain an empty device.
            let device = if self.default_tun && !self.enabled {
                ""
            } else {
                "Meta"
            };
            let opt = if self.enabled || !self.default_tun {
                r#","gso-max-size":65536"#
            } else {
                ""
            };
            let body = format!(
                r#"{{"mode":"{}","mixed-port":{},"tun":{{"enable":{},"device":"{device}","file-descriptor":0,"auto-route":true{opt}}}}}"#,
                if self.changed { "global" } else { "rule" },
                self.settings,
                self.enabled
            );
            return Ok(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).into_bytes());
        }
        ensure!(request.starts_with("PATCH /configs HTTP/1.1\r\n"));
        let target = !self.enabled;
        ensure!(request.ends_with(&format!(r#"{{"tun":{{"enable":{target}}}}}"#)));
        self.writes.push(target);
        if self.rejected {
            return Ok(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec());
        }
        self.enabled = target;
        if self.drift_at == Some(target) {
            self.changed = true;
        }
        if target && self.reroute_on_restore {
            self.extra_route = true;
        }
        if !target && self.lose_first_read {
            self.lost_get = true;
        }
        if target {
            if !self.no_restore {
                self.meta = Some(9);
            }
        } else if self.drains == 0 {
            self.meta = None;
        }
        if self.drop_reply {
            bail!("private://lost-response");
        }
        Ok(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())
    }
}
impl Environment for Fake {
    fn now(&self) -> Instant {
        self.now
    }
    fn pause(&mut self, delay: Duration) {
        self.now += delay;
        if !self.enabled {
            if self.drains > 0 {
                self.drains -= 1;
                if self.drains == 0 {
                    self.meta = None;
                }
            } else if self.reappears {
                self.meta = Some(7);
            }
        }
    }
    fn preflight(&self, _: &str, _: u16) -> Result<()> {
        ensure!(!self.blocked);
        Ok(())
    }
    fn released(&self, attempt: TakeoverAttempt) -> Result<()> {
        if attempt != TakeoverAttempt::Idle {
            ensure!(self.service_wait.replace(Some(attempt)).is_none());
        }
        self.idle()
    }
    fn ready(&self, _: u16) -> Result<()> {
        ensure!(!self.occupied);
        self.idle()
    }
    fn running(&self, attempt: TakeoverAttempt) -> Result<()> {
        ensure!(self
            .live_pid
            .is_some_and(|id| attempt == TakeoverAttempt::Connected(id)));
        Ok(())
    }
    fn idle(&self) -> Result<()> {
        ensure!(!self.blocked && self.river.is_none() && self.proxy_free());
        Ok(())
    }
    fn proxy_free(&self) -> bool {
        !self.system_proxy
    }
    fn active(&self, alias: &str) -> Result<Option<u64>> {
        Ok(if alias == "Meta" {
            self.meta
        } else {
            self.river
        })
    }
    fn clear(&self, alias: &str, _: Option<u64>) -> Result<bool> {
        Ok(self.active(alias)?.is_none())
    }
    fn owners(&self) -> Result<Vec<u64>> {
        let mut v = vec![1];
        v.extend(self.meta);
        v.extend(self.river);
        if self.extra_route {
            v.push(33);
        }
        Ok(v)
    }
    fn ending(&self) -> bool {
        self.shutdown
    }
}

fn confirmed() -> Result<Transfer<Fake>> {
    let mut tx = Fake::live().probe()?;
    tx.recheck(11, 2, "sample", 17890)?;
    tx.release(|| false)?;
    tx.attempt = TakeoverAttempt::Connected(41);
    Ok(tx)
}

pub(super) fn run() -> Result<()> {
    use Recovery::*;
    // No consent, stale profile, expired token, changed instance/config,
    // active River or permissions failure must never reach the first PATCH.
    for n in 0..11 {
        let mut tx = Fake::live().probe()?;
        match n {
            0 => tx.io.now += VALID_FOR,
            1 => tx.io.settings += 1,
            2 => tx.io.wrong_peer = true,
            3 => tx.io.blocked = true,
            4 => tx.io.river = Some(19),
            5 => tx.io.meta = Some(12),
            6 => tx.io.shutdown = true,
            7 => tx.io.extra_route = true,
            _ => {}
        }
        ensure!(tx
            .recheck(
                if n == 8 { 7 } else { 11 },
                2,
                if n == 9 { "edited" } else { "sample" },
                if n == 10 { 19000 } else { 17890 }
            )
            .is_err());
        ensure!(tx.io.writes.is_empty());
    }
    let mut no_consent = Fake::live().probe()?;
    ensure!(no_consent.release(|| false).is_err() && no_consent.io.writes.is_empty());
    let mut cancelled = Fake::live().probe()?;
    cancelled.recheck(11, 2, "sample", 17890)?;
    ensure!(cancelled.release(|| true).is_err() && cancelled.io.writes.is_empty());
    let mut good = confirmed()?;
    good.io.river = Some(22);
    good.verify(|| false)?;
    ensure!(good.io.writes == [false]);
    ensure!(good.verify(|| false).is_err() && good.release(|| false).is_err());
    ensure!(good.io.writes == [false]);
    // Multiple native startup attempts belong to one transaction. Revert
    // only once, after the session is gone and the old peer is still pinned.
    let mut failed = confirmed()?;
    ensure!(failed.rollback() == Restored && failed.io.writes == [false, true]);
    ensure!(failed.rollback() != Restored && failed.io.writes == [false, true]);
    for n in 0..8 {
        let mut tx = confirmed()?;
        match n {
            0 => tx.io.wrong_peer = true,
            1 => tx.io.river = Some(22),
            2 => tx.io.blocked = true,
            3 => tx.io.settings += 1,
            4 => tx.io.shutdown = true,
            5 => tx.io.extra_route = true,
            6 => tx.io.meta = Some(7),
            _ => {
                tx.io.meta = Some(7);
                tx.io.enabled = true;
            }
        }
        ensure!(tx.rollback() != Restored && tx.io.writes == [false]);
    }
    let mut stalled = confirmed()?;
    stalled.io.no_restore = true;
    ensure!(stalled.rollback() == Uncertain && stalled.io.writes == [false, true]);
    for n in 0..4 {
        let mut tx = Fake::live().probe()?;
        tx.recheck(11, 2, "sample", 17890)?;
        match n {
            0 => tx.io.drop_reply = true,
            1 => tx.io.rejected = true,
            2 => tx.io.drains = 255,
            _ => tx.io.reappears = true,
        }
        ensure!(tx.release(|| false).is_err());
        ensure!(tx.rollback() != Restored && tx.io.writes == [false]);
    }
    let mut canceled = Fake::live().probe()?;
    canceled.recheck(11, 2, "sample", 17890)?;
    let calls = Cell::new(0);
    ensure!(canceled
        .release(|| {
            calls.set(calls.get() + 1);
            calls.get() > 1
        })
        .is_err());
    ensure!(canceled.rollback() == Restored && canceled.io.writes == [false, true]);
    let mut drift = confirmed()?;
    drift.io.river = Some(22);
    drift.io.enabled = true;
    ensure!(drift.verify(|| false).is_err());
    // Caches never authorize a write if another client reconfigured the
    // peer or the interface after the final foreground confirmation.
    for n in 0..4 {
        let mut tx = Fake::live().probe()?;
        tx.recheck(11, 2, "sample", 17890)?;
        match n {
            0 => tx.io.changed = true,
            1 => tx.io.meta = Some(42),
            2 => tx.io.river = Some(44),
            _ => tx.io.extra_route = true,
        }
        ensure!(
            tx.release(|| false).is_err() && tx.rollback() == Untouched && tx.io.writes.is_empty()
        );
    }
    let mut drift_at_ack = Fake::live().probe()?;
    drift_at_ack.recheck(11, 2, "sample", 17890)?;
    drift_at_ack.io.drift_at = Some(false);
    ensure!(drift_at_ack.release(|| false).is_err());
    ensure!(drift_at_ack.rollback() == Uncertain && drift_at_ack.io.writes == [false]);

    let mut changed_route = confirmed()?;
    changed_route.io.river = Some(23);
    changed_route.io.extra_route = true;
    ensure!(changed_route.verify(|| false).is_err());
    let mut external = confirmed()?;
    external.io.meta = Some(24);
    external.io.enabled = true;
    external.io.changed = true;
    ensure!(external.rollback() == Uncertain && external.io.writes == [false]);
    let mut foreign_route = confirmed()?;
    foreign_route.io.reroute_on_restore = true;
    ensure!(foreign_route.rollback() == Uncertain && foreign_route.io.writes == [false, true]);
    let mut read_lost = Fake::live();
    read_lost.lose_first_read = true;
    let mut read_lost = read_lost.probe()?;
    read_lost.recheck(11, 2, "sample", 17890)?;
    ensure!(read_lost.release(|| false).is_err());
    ensure!(read_lost.rollback() == Restored && read_lost.io.writes == [false, true]);
    let mut lost = confirmed()?;
    lost.io.drop_reply = true;
    ensure!(lost.rollback() == Restored && lost.io.writes == [false, true]);

    let mut defaults = Fake::live();
    defaults.default_tun = true;
    let mut defaults = defaults.probe()?;
    defaults.recheck(11, 2, "sample", 17890)?;
    defaults.release(|| false)?;
    defaults.attempt = TakeoverAttempt::Connected(41);
    ensure!(defaults.rollback() == Restored && defaults.io.writes == [false, true]);
    ensure!(defaults.io.service_wait.get() == Some(TakeoverAttempt::Connected(41)));
    for attempt in [TakeoverAttempt::Submitted, TakeoverAttempt::Observed(41)] {
        let mut early = confirmed()?;
        early.attempt = attempt;
        ensure!(early.rollback() == Restored && early.io.service_wait.get() == Some(attempt));
    }
    for live_pid in [None, Some(42)] {
        let mut gone = confirmed()?;
        gone.io.river = Some(22);
        gone.io.live_pid = live_pid;
        ensure!(gone.verify(|| false).is_err() && gone.io.writes == [false]);
    }
    let mut port = Fake::live().probe()?;
    port.recheck(11, 2, "sample", 17890)?;
    port.io.occupied = true;
    ensure!(port.release(|| false).is_err() && port.io.writes.is_empty());
    let mut toggled_off = confirmed()?;
    toggled_off.io.default_tun = true; // Same normalized view. Raw off digest changed.
    ensure!(toggled_off.rollback() == Uncertain && toggled_off.io.writes == [false]);

    let mut busy = Fake::live().probe()?;
    busy.recheck(11, 2, "sample", 17890)?;
    busy.io.make_busy_after = Some(0);
    ensure!(busy.release(|| false).is_err() && busy.io.writes.is_empty());
    let mut busy = confirmed()?;
    busy.io.make_busy_after = Some(1); // SCM changes during last GET before restoring
    ensure!(busy.rollback() == Uncertain && busy.io.writes == [false]);
    let mut proxy = confirmed()?;
    proxy.io.river = Some(25);
    proxy.io.system_proxy = true;
    ensure!(proxy.verify(|| false).is_err());
    proxy.io.river = None;
    ensure!(proxy.rollback() == Uncertain && proxy.io.writes == [false]);

    // A stable pair of samples must fit strictly inside the release budget.
    for delay in 0..=31 {
        let mut tx = Fake::live().probe()?;
        tx.recheck(11, 2, "sample", 17890)?;
        tx.io.drains = delay;
        ensure!(tx.release(|| false).is_ok() == (delay <= 28));
        ensure!(tx.io.writes == [false]);
    }
    let mut delayed = Fake::live().probe()?;
    delayed.recheck(11, 2, "sample", 17890)?;
    delayed.io.drains = 3;
    delayed.release(|| false)?;
    ensure!(delayed.io.meta.is_none() && delayed.io.writes == [false]);
    Ok(())
}
