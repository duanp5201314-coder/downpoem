use super::*;

const CHANGED: &str = "配置、网卡或路由已变化，请重新预检。";
const META: &str = "请确认 Clash Verge 的 Meta 已联网，且启用了自动路由。";
const DRAIN: Duration = Duration::from_millis(2400);
const SAMPLE: Duration = Duration::from_millis(80);

fn snapshot<P: Environment>(io: &mut P) -> Result<http::Snapshot> {
    let end = io.now() + IO;
    let result = http::inspect(io, end).context("无法核对 Clash Verge 的内核配置。")?;
    ensure!(io.now() < end, "读取 Clash Verge 状态超时。");
    Ok(result)
}

fn compatible(v: &http::Snapshot) -> bool {
    v.auto_route && v.device.eq_ignore_ascii_case("Meta")
}

impl<P: Environment> Transfer<P> {
    pub(super) fn inspect(
        mut io: P,
        serial: u64,
        slot: usize,
        yaml: &str,
        port: u16,
    ) -> Result<Self> {
        let start = io.now();
        ensure!(!io.ending(), "系统正在结束会话。");
        let original = snapshot(&mut io)?;
        ensure!(original.enabled && compatible(&original), META);
        ensure!(
            original.mixed_port != port,
            "两个客户端的混合端口相同，请先调整 River 端口并重新授权。"
        );
        let old_luid = io.active("Meta").context(META)?.context(META)?;
        let mut underlay = io.owners().context("无法核对 Windows 路由。")?;
        ensure!(underlay.contains(&old_luid), META);
        underlay.retain(|id| *id != old_luid);
        let mut tx = Self {
            io,
            serial,
            expires: start + VALID_FOR,
            slot,
            digest: crate::core_pin::sha256(yaml.as_bytes())?,
            port,
            original,
            disabled: None,
            attempt: TakeoverAttempt::Idle,
            old_luid,
            underlay,
            phase: Phase::Offered,
            river_luid: None,
            resolved: false,
        };
        tx.validate(yaml)?;
        tx.expires = tx.io.now() + VALID_FOR;
        Ok(tx)
    }

    // The probe and the confirmation both include the complete service,
    // proxy and mixed port checks. Never act on cached UI state alone.
    fn validate(&mut self, yaml: &str) -> Result<()> {
        let until = self.io.now() + Duration::from_secs(7);
        self.io.preflight(yaml, self.port)?;
        ensure!(self.io.clear("River", None).context(CHANGED)?, CHANGED);
        self.original_still_live()?;
        ensure!(
            self.io.now() < until && self.io.now() < self.expires && !self.io.ending(),
            "预检超时，请重新检查。"
        );
        Ok(())
    }

    fn original_still_live(&mut self) -> Result<()> {
        let v = snapshot(&mut self.io)?;
        ensure!(v.enabled && v.same_config(&self.original), CHANGED);
        ensure!(
            self.io.active("Meta").context(META)? == Some(self.old_luid),
            CHANGED
        );
        ensure!(self.matches_owners(self.old_luid)?, CHANGED);
        Ok(())
    }

    // Only the expected TUN may have been added to the underlying network.
    fn matches_owners(&self, id: u64) -> Result<bool> {
        let owners = self.io.owners().context(CHANGED)?;
        Ok(owners.contains(&id)
            && owners
                .into_iter()
                .filter(|i| *i != id)
                .eq(self.underlay.iter().copied()))
    }

    pub(super) fn recheck(&mut self, id: u64, slot: usize, yaml: &str, port: u16) -> Result<()> {
        ensure!(
            self.serial == id
                && self.io.now() < self.expires
                && self.phase == Phase::Offered
                && !self.resolved
                && self.slot == slot
                && self.port == port
                && !self.io.ending()
                && self.digest == crate::core_pin::sha256(yaml.as_bytes())?,
            CHANGED
        );
        self.validate(yaml)?;
        self.phase = Phase::Confirmed;
        Ok(())
    }

    fn read_off(&mut self) -> Result<()> {
        let v = snapshot(&mut self.io)?;
        self.pin_disabled(v)
    }

    fn pin_disabled(&mut self, v: http::Snapshot) -> Result<()> {
        let matches = match &self.disabled {
            None => self.original.matches_disabled(&v),
            Some(pinned) => !v.enabled && pinned.same_config(&v),
        };
        if !matches {
            // A later return to the old digest cannot authorize a second change.
            self.phase = Phase::Conflict;
            anyhow::bail!(CHANGED);
        }
        self.disabled.get_or_insert(v);
        if self.phase == Phase::Acknowledged {
            self.phase = Phase::Disabled;
        }
        Ok(())
    }

    fn idle_routes(&self) -> Result<bool> {
        Ok(self.io.clear("Meta", Some(self.old_luid))?
            && self.io.clear("River", self.river_luid)?
            && self.io.owners()? == self.underlay)
    }

    pub(super) fn release(&mut self, closed: impl Fn() -> bool) -> Result<()> {
        ensure!(
            self.phase == Phase::Confirmed
                && !self.resolved
                && !self.io.ending()
                && self.io.now() < self.expires,
            CHANGED
        );
        ensure!(self.io.clear("River", None)?, CHANGED);
        self.original_still_live()?;
        self.io.ready(self.port)?;
        ensure!(
            self.io.clear("River", None)?
                && self.io.active("Meta")? == Some(self.old_luid)
                && self.matches_owners(self.old_luid)?,
            CHANGED
        );
        ensure!(
            self.io.now() < self.expires && !closed() && !self.io.ending(),
            CHANGED
        );
        let deadline = self.io.now() + IO;
        self.phase = Phase::Sent;
        // Never repeat a mutation after a timeout. A reply may have been lost.
        http::set_tun(&mut self.io, false, deadline)?;
        self.phase = Phase::Acknowledged;
        ensure!(self.io.now() < deadline, CHANGED);
        self.read_off()?;
        let until = self.io.now() + DRAIN;
        let mut prior_clear = false;
        loop {
            ensure!(
                !closed() && !self.io.ending() && self.io.now() < until,
                CHANGED
            );
            let clear = self.idle_routes()?;
            if clear && prior_clear {
                break;
            }
            prior_clear = clear;
            self.io.pause(SAMPLE);
        }
        self.read_off()?;
        self.io.idle()?;
        ensure!(
            self.idle_routes()? && self.io.now() < until && !closed() && !self.io.ending(),
            CHANGED
        );
        self.phase = Phase::Released;
        Ok(())
    }

    pub(super) fn verify(&mut self, closed: impl Fn() -> bool) -> Result<()> {
        ensure!(
            self.phase == Phase::Released && !self.resolved && self.io.proxy_free(),
            CHANGED
        );
        let end = self.io.now() + DRAIN;
        // River's own controller, port owners, service and TUN checks have
        // already succeeded. Wait only for Windows to publish the route.
        let mut last = None;
        loop {
            ensure!(
                self.io.now() < end && !closed() && !self.io.ending(),
                CHANGED
            );
            ensure!(self.io.clear("Meta", Some(self.old_luid))?, CHANGED);
            let current = self.io.active("River").ok().flatten();
            if let Some(id) = current {
                ensure!(
                    id != self.old_luid && self.river_luid.is_none_or(|seen| seen == id),
                    CHANGED
                );
                self.river_luid = Some(id);
                ensure!(self.matches_owners(id)?, CHANGED);
                if last == Some(id) {
                    break;
                }
            }
            last = current;
            self.io.pause(SAMPLE);
        }
        self.read_off()?;
        self.io.running(self.attempt)?;
        ensure!(
            self.io.active("River")? == self.river_luid
                && self.io.clear("Meta", Some(self.old_luid))?
                && self.matches_owners(self.river_luid.context(CHANGED)?)?
                && self.io.proxy_free()
                && self.io.now() < end
                && !closed()
                && !self.io.ending(),
            CHANGED
        );
        self.phase = Phase::Verified;
        Ok(())
    }

    pub(super) fn rollback(&mut self) -> Recovery {
        if self.resolved {
            return Recovery::Uncertain;
        }
        self.resolved = true;
        if matches!(self.phase, Phase::Offered | Phase::Confirmed) {
            return Recovery::Untouched;
        }
        self.restore_checked().unwrap_or(Recovery::Uncertain)
    }

    fn restore_checked(&mut self) -> Result<Recovery> {
        ensure!(!self.io.ending());
        // Called only after all local launch objects have been dropped. Neither
        // a stop request nor a UI error proves that River has released TUN.
        self.io.released(self.attempt)?;
        let state = snapshot(&mut self.io)?;
        if state.enabled {
            ensure!(state.same_config(&self.original));
            let id = self.io.active("Meta")?.context(CHANGED)?;
            ensure!(self.matches_owners(id)? && self.io.clear("River", self.river_luid)?);
            self.io.pause(SAMPLE);
            let next = snapshot(&mut self.io)?;
            self.io.idle()?;
            ensure!(
                next.enabled
                    && next.same_config(&self.original)
                    && self.io.active("Meta")? == Some(id)
                    && self.matches_owners(id)?
                    && self.io.clear("River", self.river_luid)?
                    && !self.io.ending()
            );
            return Ok(Recovery::AlreadyOn);
        }
        // On an ambiguous write, wrong peer, profile change, or remaining
        // owner, never guess that the disabled state belongs to this attempt.
        ensure!(matches!(
            self.phase,
            Phase::Acknowledged | Phase::Disabled | Phase::Released | Phase::Verified
        ));
        self.pin_disabled(state)?;
        let until = self.io.now() + DRAIN;
        let mut clear = false;
        loop {
            ensure!(!self.io.ending() && self.io.now() < until);
            let idle = self.idle_routes()?;
            if idle && clear {
                break;
            }
            clear = idle;
            self.io.pause(SAMPLE);
        }
        self.io.released(TakeoverAttempt::Idle)?;
        self.read_off()?;
        ensure!(self.idle_routes()?);
        self.io.idle()?;
        ensure!(!self.io.ending() && self.io.now() < until);
        let deadline = self.io.now() + IO;
        // Reconcile a lost restore response with a read, never a second write.
        let _ = http::set_tun(&mut self.io, true, deadline);
        let end = self.io.now() + DRAIN;
        let mut last = None;
        loop {
            ensure!(
                self.io.now() < end
                    && !self.io.ending()
                    && self.io.clear("River", self.river_luid)?
            );
            let current = self.io.active("Meta").ok().flatten();
            if let Some(luid) = current {
                ensure!(self.matches_owners(luid)?);
                if last == Some(luid) {
                    let state = snapshot(&mut self.io)?;
                    self.io.idle()?;
                    ensure!(
                        state.enabled
                            && state.same_config(&self.original)
                            && self.io.active("Meta")? == current
                            && self.matches_owners(luid)?
                            && self.io.clear("River", self.river_luid)?
                            && !self.io.ending()
                            && self.io.now() < end
                    );
                    return Ok(Recovery::Restored);
                }
            }
            last = current;
            self.io.pause(SAMPLE);
        }
    }
}
