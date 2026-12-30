//! Distinguish a Windows link announcement from a usable Mihomo tunnel.
//! The offline suite uses a simulated clock and adapter, never a second TUN.
use super::*;

type Link = Option<LinkRow>;
const POLL: Duration = Duration::from_millis(100);
const WINDOW: Duration = Duration::from_secs(4);

// Fixed numeric extension of the existing failure reply. No event log, profile,
// process identifier, interface identifier or controller body crosses this boundary.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StartEvidence {
    elapsed_ms: u32,
    reads: u16,
    alias_gaps: u16,
    row_gaps: u16,
    on: u16,
    off: u16,
    unknown: u16,
    win32: u32,
}
impl StartEvidence {
    fn attach(self, reason: &str) -> String {
        // Older clients use exact equality for their one permitted automatic retry.
        if reason == TUN_CONFIRMED_OFF {
            return reason.to_owned();
        }
        format!(
            "{reason} [R1|{}|{}|{}|{}|{}|{}|{}|{}]",
            self.elapsed_ms, self.reads, self.alias_gaps, self.row_gaps,
            self.on, self.off, self.unknown, self.win32
        )
    }
    pub(crate) fn split(message: &str) -> (&str, Option<Self>) {
        let parse = || {
            let (reason, raw) = message.strip_suffix(']')?.rsplit_once(" [R1|")?;
            if raw.len() > 60 || !raw.bytes().all(|c| c.is_ascii_digit() || c == b'|') {
                return None;
            }
            let mut fields = raw.split('|');
            let data = Self {
                elapsed_ms: fields.next()?.parse().ok()?,
                reads: fields.next()?.parse().ok()?,
                alias_gaps: fields.next()?.parse().ok()?,
                row_gaps: fields.next()?.parse().ok()?,
                on: fields.next()?.parse().ok()?,
                off: fields.next()?.parse().ok()?,
                unknown: fields.next()?.parse().ok()?,
                win32: fields.next()?.parse().ok()?,
            };
            if fields.next().is_some()
                || data.elapsed_ms > 45_000
                || data.reads > 200
                || data.alias_gaps.checked_add(data.row_gaps)? > data.reads
                || data.on.checked_add(data.off)?.checked_add(data.unknown)? > data.reads
                || reason == TUN_CONFIRMED_OFF
            {
                return None;
            }
            Some((reason, Some(data)))
        };
        parse().unwrap_or((message, None))
    }
}
impl std::fmt::Display for StartEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "就绪检查 {} 毫秒 · 网卡查询 {} 次 · 别名不同步 {} 次 · 接口行暂缺 {} 次 · 内核开启 {} 次、关闭 {} 次、未确认 {} 次",
            self.elapsed_ms,
            self.reads,
            self.alias_gaps,
            self.row_gaps,
            self.on,
            self.off,
            self.unknown
        )?;
        if self.win32 != 0 {
            write!(f, " · 最近一次 Windows 错误码 {}", self.win32)?;
        }
        Ok(())
    }
}

trait Target {
    fn elapsed(&self) -> Duration;
    fn guard(&mut self) -> Result<()>;
    fn adapter(&mut self) -> Result<Link>;
    fn remember(&mut self, guid: &str, luid: u64);
    fn controller(&mut self) -> Result<bool>;
    fn pause(&mut self);
}

struct Local<'a, F> {
    core: &'a mut Engine,
    check: &'a F,
    start: Instant,
}
impl<F: Fn() -> Result<()>> Target for Local<'_, F> {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    fn guard(&mut self) -> Result<()> {
        (self.check)()?;
        check_launch_process(self.core.process.child.try_wait(), "等待 TUN 就绪时内核提前退出")?;
        ensure!(
            adapter_up("Meta")? != Some(true),
            "检测到原版 TUN 已开启，已取消启动"
        );
        ensure!(
            owns_ports(
                self.core.process.child.id(),
                self.core.mixed,
                self.core.api_port
            )?,
            "TUN 启动期间内核端口归属已变化"
        );
        Ok(())
    }
    fn adapter(&mut self) -> Result<Link> {
        adapter_row(TUN_DEVICE)
    }
    fn remember(&mut self, guid: &str, luid: u64) {
        self.core.tun_guid = Some(guid.to_owned());
        self.core.tun_luid = Some(luid);
    }
    fn controller(&mut self) -> Result<bool> {
        self.core.tun_active()
    }
    fn pause(&mut self) {
        thread::sleep(POLL);
    }
}
pub(super) fn wait(core: &mut Engine, check: &impl Fn() -> Result<()>) -> Result<()> {
    run(&mut Local {
        core,
        check,
        start: Instant::now(),
    })
}

// Save the first identity even if it is still down. A temporary loss of
// visibility resets confirmation, but must never let a new GUID take its place.
#[derive(PartialEq)]
enum Seen {
    Missing,
    Down,
    Up,
    AliasGap,
    RowGap,
}
#[derive(Default)]
struct Identity {
    luid: Option<u64>,
    guid: Option<String>,
}
impl Identity {
    fn pin(&mut self, target: &mut impl Target, luid: u64, guid: Option<&str>) -> Result<()> {
        ensure!(
            luid != 0 && self.luid.is_none_or(|previous| previous == luid)
                && self.guid.as_deref().zip(guid).is_none_or(|(a, b)| a == b),
            "TUN 启动期间 River 网卡身份已变化，已停止本次启动。"
        );
        self.luid = Some(luid);
        if let (None, Some(id)) = (&self.guid, guid) {
            target.remember(id, luid);
            self.guid = Some(id.to_owned());
        }
        Ok(())
    }
}
fn read_link(
    target: &mut impl Target,
    identity: &mut Identity,
    evidence: &mut StartEvidence,
) -> Result<Seen> {
    evidence.reads += 1;
    match target.adapter() {
        Ok(None) => Ok(Seen::Missing),
        Ok(Some(link)) => {
            identity.pin(target, link.luid, Some(&link.guid))?;
            Ok(if link.up { Seen::Up } else { Seen::Down })
        }
        Err(error) => {
            let Some(gap) = error.downcast_ref::<PendingLink>() else {
                return Err(error);
            };
            evidence.win32 = gap.code;
            let seen = if gap.guid.is_some() {
                evidence.alias_gaps += 1;
                Seen::AliasGap
            } else {
                evidence.row_gaps += 1;
                Seen::RowGap
            };
            identity.pin(target, gap.luid, gap.guid.as_deref())?;
            Ok(seen)
        }
    }
}

fn run(target: &mut impl Target) -> Result<()> {
    let mut evidence = StartEvidence::default();
    sample(target, &mut evidence).map_err(|e| {
        evidence.elapsed_ms = target.elapsed().as_millis().min(u32::MAX as u128) as u32;
        if let Some(read) = e.downcast_ref::<WindowsRead>() {
            evidence.win32 = read.1;
        }
        let reason = e.to_string();
        if reason == TUN_CONFIRMED_OFF {
            e
        } else {
            let detail = evidence.attach(&reason);
            e.context(detail)
        }
    })
}
fn sample(target: &mut impl Target, evidence: &mut StartEvidence) -> Result<()> {
    // Wait up to two 4 s windows total. Once the link first reports Up,
    // controller confirmation has its own 4 s window inside that ceiling.
    // Neither a flap nor an error can extend the deadlines.
    const LIMIT: Duration = Duration::from_secs(8);
    let mut identity = Identity::default();
    let mut confirm_by = None;
    let mut probe = TunProbe::default();
    loop {
        target.guard()?;
        let mut link = read_link(target, &mut identity, evidence)?;
        if link == Seen::Up {
            let started = target.elapsed();
            if confirm_by.is_some_and(|deadline| started >= deadline) {
                // A polling interval crossed the deadline. Only a pair of
                // observations already confirmed in time may permit a retry.
                return Err(probe.expired());
            }
            ensure!(
                started < LIMIT,
                "River 网卡就绪过晚，未能稳定确认 TUN。"
            );
            let deadline = *confirm_by.get_or_insert_with(|| (started + WINDOW).min(LIMIT));
            let observation = target.controller();
            match &observation {
                Ok(true) => {
                    evidence.on += 1;
                    // The reply cannot establish readiness until both guards pass.
                    // It still forbids a later automatic restart, even across a gap.
                    probe.ever_enabled = true;
                }
                Ok(false) => evidence.off += 1,
                Err(_) => evidence.unknown += 1,
            }
            // A local request may have taken 1.2 s. Late replies cannot
            // authorize an adapter change, cancelled session or lost owner.
            target.guard()?;
            link = read_link(target, &mut identity, evidence)?;
            if link == Seen::Up {
                let now = target.elapsed();
                ensure!(now <= deadline, "本机控制器回复超过 TUN 就绪期限。");
                if probe.ready(observation, now >= deadline)? {
                    target.guard()?;
                    ensure!(target.elapsed() <= deadline, "本机控制器回复超过 TUN 就绪期限。");
                    return Ok(());
                }
            }
        }
        if link != Seen::Up {
            probe.gap();
            if target.elapsed() >= confirm_by.unwrap_or(LIMIT) {
                match link {
                    Seen::Missing if identity.luid.is_none() => {
                        bail!("未发现 River 网络适配器，未能启动 TUN。")
                    }
                    Seen::Missing => bail!("River 网卡曾出现，随后消失，未能启动 TUN。"),
                    Seen::Down => bail!("River 网卡已经出现，但仍未连接，未能启动 TUN。"),
                    Seen::AliasGap => bail!("River 网卡别名与接口表未在期限内同步。"),
                    Seen::RowGap => bail!("River 网卡接口行未在期限内可读。"),
                    Seen::Up => unreachable!(),
                }
            }
        }
        target.pause();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OFF: &[u8] = br#"{"tun":{"enable":false}}"#;
    const ON: &[u8] = br#"{"tun":{"enable":true}}"#;
    const MISSING: &[u8] = br#"{"tun":{}}"#;

    fn alias_gap(id: &str) -> anyhow::Error {
        PendingLink {
            luid: 42,
            guid: Some(id.to_owned()),
            code: ERROR_INVALID_PARAMETER,
        }
        .into()
    }
    fn row_gap(luid: u64) -> anyhow::Error {
        PendingLink {
            luid,
            guid: None,
            code: ERROR_FILE_NOT_FOUND,
        }
        .into()
    }

    struct Sim {
        ms: u64,
        link: fn(u64) -> Option<(&'static str, bool)>,
        fault: fn(u64, usize) -> Option<anyhow::Error>,
        state: fn(u64) -> &'static [u8],
        delay: u64,
        stop_at: Option<(u64, &'static str)>,
        observed: Vec<u64>,
        guid: Option<String>,
    }
    impl Default for Sim {
        fn default() -> Self {
            Self {
                ms: 0,
                link: |_| Some(("original", true)),
                fault: |_, _| None,
                state: |_| ON,
                delay: 0,
                stop_at: None,
                observed: vec![],
                guid: None,
            }
        }
    }
    impl Target for Sim {
        fn elapsed(&self) -> Duration {
            Duration::from_millis(self.ms)
        }
        fn guard(&mut self) -> Result<()> {
            if let Some((at, why)) = self.stop_at {
                ensure!(self.ms < at, "{why}");
            }
            Ok(())
        }
        fn adapter(&mut self) -> Result<Link> {
            if let Some(error) = (self.fault)(self.ms, self.observed.len()) {
                return Err(error);
            }
            Ok((self.link)(self.ms).map(|(id, up)| LinkRow {
                guid: id.to_owned(),
                luid: 42,
                up,
                inactive: !up,
            }))
        }
        fn remember(&mut self, guid: &str, _luid: u64) {
            if let Some(id) = &self.guid {
                assert_eq!(id, guid);
            }
            self.guid = Some(guid.to_owned());
        }
        fn controller(&mut self) -> Result<bool> {
            self.observed.push(self.ms);
            let data = (self.state)(self.ms);
            self.ms += self.delay;
            tun_enabled(data)
        }
        fn pause(&mut self) {
            self.ms += POLL.as_millis() as u64;
            assert!(self.ms <= 9_500, "missing bound");
        }
    }

    #[test]
    fn diagnostic_round_trip_is_bounded_and_excludes_arbitrary_text() {
        let evidence = StartEvidence {
            elapsed_ms: 4012,
            reads: 12,
            alias_gaps: 2,
            row_gaps: 1,
            on: 1,
            off: 2,
            unknown: 1,
            win32: 2,
        };
        let reason = "内核 TUN 状态未稳定，未自动重试。";
        let framed = evidence.attach(reason);
        assert_eq!(StartEvidence::split(&framed), (reason, Some(evidence)));
        assert_eq!(evidence.attach(TUN_CONFIRMED_OFF), TUN_CONFIRMED_OFF);
        for bad in [
            "private-marker",
            "x [R1|1|2|3|4|5|6|7|8|9]",
            "x [R1|4294967297|2|0|0|0|0|0|0]",
            "x [R1|1|2|0|0|0|0|0|private-marker]",
            "x [R1|1|2|0|0|0|0|0|-1]",
            "x [R1|1|2|0|0|0|0|0|0] trailing",
            "x [R1|1|2|3|0|0|0|0|0]",
        ] {
            assert_eq!(StartEvidence::split(bad), (bad, None));
        }
    }
    #[test]
    fn first_alias_publication_gap_is_checked_again_on_the_same_start() {
        let mut first = Sim {
            fault: |ms, _| (ms == 0).then(|| alias_gap("original")),
            ..Sim::default()
        };
        let mut second = Sim::default();
        let outcome = run(&mut first);
        run(&mut second).unwrap();
        assert_eq!(second.observed, [0, 100]);
        outcome.unwrap();
        assert_eq!(first.observed, [100, 200]);
        assert_eq!(first.guid.as_deref(), Some("original"));
    }
    #[test]
    fn first_row_gap_and_intermittent_post_controller_gaps_restart_confirmation_only() {
        for fault in [
            (|ms, calls| (ms == 100 && calls == 2).then(|| row_gap(42)))
                as fn(u64, usize) -> Option<anyhow::Error>,
            |ms, calls| (ms == 100 && calls == 2).then(|| alias_gap("original")),
        ] {
            let mut s = Sim { fault, ..Sim::default() };
            run(&mut s).unwrap();
            assert_eq!(s.observed, [0, 100, 200, 300]);
        }
        let mut s = Sim {
            fault: |ms, _| (ms < 200).then(|| row_gap(42)),
            ..Sim::default()
        };
        run(&mut s).unwrap();
        assert_eq!(s.observed, [200, 300]);
    }
    #[test]
    fn partial_identity_is_pinned_and_never_replaced_after_a_gap() {
        for fault in [
            (|ms, _| (ms == 0).then(|| row_gap(43))) as fn(u64, usize) -> Option<anyhow::Error>,
            |ms, _| (ms == 0).then(|| alias_gap("different")),
            |ms, _| (ms == 100).then(|| row_gap(43)),
            |ms, _| (ms == 100).then(|| alias_gap("different")),
        ] {
            let mut s = Sim { fault, ..Sim::default() };
            let error = run(&mut s).unwrap_err().to_string();
            assert!(error.contains("身份已变化") && !error.contains("different"));
            let detail = StartEvidence::split(&error).1.unwrap();
            assert_eq!(detail.row_gaps + detail.alias_gaps, 1);
            assert_eq!(s.ms, 100);
        }
    }
    #[test]
    fn publication_gaps_do_not_mask_meta_ownership_cancellation_or_other_errors() {
        for why in ["Meta", "owner", "cancel", "exit"] {
            let mut s = Sim {
                fault: |_, _| Some(row_gap(42)),
                stop_at: Some((100, why)),
                ..Sim::default()
            };
            let error = run(&mut s).unwrap_err().to_string();
            assert_eq!(StartEvidence::split(&error).0, why);
            assert!(s.observed.is_empty() && s.ms == 100);
        }
        for fault in [
            (|_, _| Some(WindowsRead("Windows 无法读取 TUN 状态", 5).into()))
                as fn(u64, usize) -> Option<anyhow::Error>,
            |_, _| Some(anyhow!("两次网卡查询结果不一致，请稍后复查")),
            |_, _| Some(anyhow!("读取期间网卡身份已变化，请稍后复查")),
            |_, _| Some(anyhow!("无法复核网络适配器列表，暂缓操作")),
        ] {
            let mut s = Sim { fault, ..Sim::default() };
            let error = run(&mut s).unwrap_err().to_string();
            assert!(s.observed.is_empty() && s.ms == 0);
            let (reason, evidence) = StartEvidence::split(&error);
            assert_eq!(
                evidence.unwrap().win32,
                if reason.starts_with("Windows") { 5 } else { 0 }
            );
        }
    }
    #[test]
    fn persistent_gaps_report_the_exact_stage_without_extending_either_deadline() {
        for after_up in [false, true] {
            for alias in [false, true] {
                let mut s = Sim {
                    fault: match (after_up, alias) {
                        (false, false) => |_, _| Some(row_gap(42)),
                        (false, true) => |_, _| Some(alias_gap("original")),
                        (true, false) => |ms, _| (ms != 0).then(|| row_gap(42)),
                        (true, true) => |ms, _| (ms != 0).then(|| alias_gap("original")),
                    },
                    ..Sim::default()
                };
                let err = run(&mut s).unwrap_err().to_string();
                let (reason, data) = StartEvidence::split(&err);
                let data = data.unwrap();
                assert!(reason.contains(if alias { "别名" } else { "接口行" }));
                assert!(!err.contains("original") && !err.contains("private-marker"));
                assert_eq!(s.ms, if after_up { 4000 } else { 8000 });
                assert_eq!(data.elapsed_ms as u64, s.ms);
                assert_eq!(data.on, u16::from(after_up));
                assert_eq!(data.reads, if after_up { 42 } else { 81 });
                assert_eq!(data.alias_gaps + data.row_gaps, if after_up { 40 } else { 81 });
                assert_eq!(data.alias_gaps != 0, alias);
                let expected = if alias {
                    ERROR_INVALID_PARAMETER
                } else {
                    ERROR_FILE_NOT_FOUND
                };
                assert_eq!(data.win32, expected);
            }
        }
    }
    #[test]
    fn positive_reply_followed_by_a_gap_cannot_authorize_a_restart() {
        let mut s = Sim {
            delay: 30,
            link: |ms| (ms != 30).then_some(("original", true)),
            state: |ms| if ms == 0 { ON } else { OFF },
            ..Sim::default()
        };
        let err = run(&mut s).unwrap_err().to_string();
        assert_ne!(err, TUN_CONFIRMED_OFF);
        assert!(err.contains("未稳定"));
    }
    #[test]
    fn late_off_is_not_evidence_and_does_not_authorize_an_automatic_restart() {
        let mut s = Sim {
            delay: 200,
            state: |ms| if ms < 3600 { MISSING } else { OFF },
            ..Sim::default()
        };
        let err = run(&mut s).unwrap_err().to_string();
        assert_ne!(err, TUN_CONFIRMED_OFF);
        assert!(err.contains("期限"));
        assert_eq!(s.ms, 4100);
    }
    #[test]
    fn one_physical_row_can_publish_in_steps_without_accepting_partial_data() {
        fn row() -> MIB_IF_ROW2 {
            let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
            row.Alias[..5].copy_from_slice(&[82, 105, 118, 101, 114]);
            row.InterfaceLuid.Value = 42;
            row.InterfaceGuid.data1 = 17;
            row
        }
        let mut s = Sim {
            link: |_| Some(("{00000011-0000-0000-0000-000000000000}", true)),
            fault: |ms, _| match ms {
                0 => check_absence("River", ERROR_INVALID_PARAMETER, &[row()]).err(),
                100 => check_entry("River", 42, ERROR_FILE_NOT_FOUND, &row()).err(),
                _ => None,
            },
            ..Sim::default()
        };
        run(&mut s).unwrap();
        assert_eq!(s.observed, [200, 300]);
        assert_eq!(s.ms, 300);
    }
    #[test]
    fn all_millisecond_reply_delays_preserve_the_confirmation_window() {
        // Independent integer oracle for the scheduled 100 ms polling interval.
        for delay in 0..=1200 {
            let mut s = Sim {
                delay,
                state: |ms| if ms < 3300 { MISSING } else { OFF },
                ..Sim::default()
            };
            let failure = run(&mut s).unwrap_err().to_string();
            let schedule: Vec<_> = (0..4000).step_by((100 + delay) as usize).collect();
            assert_eq!(s.observed, schedule, "delay={delay}");
            let last = *schedule.last().unwrap();
            let permitted = last + delay <= 4000 && last >= 3300 + delay + 100;
            assert_eq!(failure == TUN_CONFIRMED_OFF, permitted, "delay={delay}");
        }
    }
    #[test]
    fn deadline_crossed_during_sleep_never_sends_another_request() {
        for reply in [OFF, MISSING] {
            let mut s = Sim {
                delay: 3,
                state: if reply == OFF { |_| OFF } else { |_| MISSING },
                ..Sim::default()
            };
            let error = run(&mut s).unwrap_err().to_string();
            assert_eq!(error == TUN_CONFIRMED_OFF, reply == OFF);
            assert_eq!(s.ms, 4017);
            assert_eq!(s.observed.last().copied(), Some(3914));
        }
    }
    #[test]
    fn a_pair_straddling_the_controller_confirmation_deadline_is_too_late() {
        let mut s = Sim {
            delay: 200,
            state: |ms| if ms < 3600 { MISSING } else { ON },
            ..Sim::default()
        };
        let reason = run(&mut s).unwrap_err().to_string();
        assert!(reason.contains("期限"));
        assert_eq!(s.ms, 4100);
    }
    #[test]
    fn legacy_single_read_rejects_early_windows_up_then_real_controller_publication() {
        // The old service checked exactly one JSON value as soon as Windows said Up.
        let old_check = |body: &[u8]| {
            serde_json::from_slice::<serde_json::Value>(body).unwrap()["tun"]["enable"] == true
        };
        assert!(!old_check(OFF) && !old_check(MISSING) && old_check(ON));
        let mut s = Sim {
            state: |t| match t {
                0 => OFF,
                100 => MISSING,
                _ => ON,
            },
            ..Sim::default()
        };
        run(&mut s).unwrap();
        assert_eq!(s.observed, [0, 100, 200, 300]);
        assert_eq!(s.guid.as_deref(), Some("original"));
    }
    #[test]
    fn late_windows_link_gets_a_bounded_confirmation_window() {
        let mut s = Sim {
            link: |t| (t >= 4500).then_some(("original", true)),
            state: |t| if t < 5200 { OFF } else { ON },
            ..Sim::default()
        };
        run(&mut s).unwrap();
        assert_eq!(s.ms, 5300);
        assert_eq!(s.observed.first(), Some(&4500));
    }
    #[test]
    fn brief_same_device_gap_resets_every_confirmation() {
        let mut s = Sim {
            link: |t| match t {
                100 => None,
                300 => Some(("original", false)),
                _ => Some(("original", true)),
            },
            ..Sim::default()
        };
        run(&mut s).unwrap();
        assert_eq!(s.observed, [0, 200, 400, 500]);
    }
    #[test]
    fn identity_change_even_while_down_cannot_be_hidden() {
        for link in [
            (|t| Some((if t == 0 { "original" } else { "other" }, t != 0)))
                as fn(u64) -> Option<(&'static str, bool)>,
            |t| {
                if t == 0 {
                    Some(("original", true))
                } else {
                    Some(("other", false))
                }
            },
        ] {
            let mut s = Sim {
                link,
                ..Sim::default()
            };
            let error = run(&mut s).unwrap_err().to_string();
            assert!(error.contains("变化") && s.ms == 100);
            assert_ne!(error, TUN_CONFIRMED_OFF);
        }
    }
    #[test]
    fn readiness_distinguishes_missing_down_lost_and_controller_failure() {
        let check = |mut s: Sim, expected: &str| {
            let err = run(&mut s).unwrap_err().to_string();
            assert!(err.contains(expected), "{expected}: {err}");
            assert_ne!(err, TUN_CONFIRMED_OFF);
            assert!(s.ms <= 8000);
        };
        check(
            Sim {
                link: |_| None,
                ..Sim::default()
            },
            "未发现",
        );
        check(
            Sim {
                link: |_| Some(("original", false)),
                ..Sim::default()
            },
            "未连接",
        );
        check(
            Sim {
                link: |t| (t == 0).then_some(("original", true)),
                ..Sim::default()
            },
            "消失",
        );
        check(
            Sim {
                state: |_| MISSING,
                ..Sim::default()
            },
            "控制器",
        );
    }
    #[test]
    fn sustained_off_only_and_never_a_mixed_observation_can_retry() {
        let mut s = Sim {
            state: |_| OFF,
            ..Sim::default()
        };
        assert_eq!(run(&mut s).unwrap_err().to_string(), TUN_CONFIRMED_OFF);
        assert_eq!(s.ms, 4000);
        for state in [
            (|t| if t % 200 == 0 { OFF } else { ON }) as fn(u64) -> &'static [u8],
            |t| if t % 200 == 0 { OFF } else { MISSING },
        ] {
            let mut s = Sim {
                state,
                ..Sim::default()
            };
            assert_ne!(run(&mut s).unwrap_err().to_string(), TUN_CONFIRMED_OFF);
            assert!(s.ms <= 8000);
        }
    }
    #[test]
    fn one_positive_then_sustained_off_must_not_restart_a_flapping_tun() {
        for gap in [false, true] {
            let mut s = Sim {
                link: if gap {
                    |t| (t != 100).then_some(("original", true))
                } else {
                    |_| Some(("original", true))
                },
                state: |t| if t == 0 { ON } else { OFF },
                ..Sim::default()
            };
            let reason = run(&mut s).unwrap_err().to_string();
            assert_ne!(reason, TUN_CONFIRMED_OFF);
            assert!(reason.contains("未稳定"));
            assert_eq!(s.ms, 4000);
        }
    }
    #[test]
    fn two_good_replies_cannot_establish_readiness_after_the_limit() {
        let mut s = Sim {
            link: |t| (t >= 6000).then_some(("original", true)),
            delay: 1200,
            ..Sim::default()
        };
        assert!(run(&mut s).unwrap_err().to_string().contains("期限"));
        assert_eq!(s.observed, [6000, 7300]);
    }
    #[test]
    fn ownership_meta_or_cancellation_wins_over_a_late_reply() {
        for why in ["cancelled", "Meta", "owner changed", "core exited"] {
            for at in [0, 80, 250] {
                let mut s = Sim {
                    delay: 100,
                    stop_at: Some((at, why)),
                    ..Sim::default()
                };
                let reported = run(&mut s).unwrap_err().to_string();
                assert_eq!(StartEvidence::split(&reported).0, why);
                assert!(s.observed.iter().all(|t| *t < at));
            }
        }
    }
}
