//! Per-interface counters for the desktop only. No core controller, service
//! command, route probe, socket, profile, identifier in logs, or packet data.
use crate::app::Page;
use anyhow::{ensure, Result};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::{
        IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    },
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Source {
    Off,
    Core,
    Adapter,
}
impl Source {
    pub(crate) fn for_page(page: Page, tun: bool, core_on_home: bool) -> Self {
        match page {
            Page::Home if tun && !core_on_home => Self::Adapter,
            Page::Home | Page::Activity => Self::Core,
            Page::Nodes | Page::Profiles | Page::Rules | Page::Settings => Self::Off,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Counters {
    luid: u64,
    pub bytes: [u64; 2],
    // InErrors, OutErrors, InDiscards, OutDiscards. Windows reports the
    // latter separately from transmission failures.
    pub issues: [u64; 4],
}

const ALIAS: [u16; 6] = [82, 105, 118, 101, 114, 0]; // River

// One lookup hint per worker. The interface record and byte counts are
// always read afresh. Never trust a reused identifier after a restart.
#[derive(Default)]
pub(crate) struct Reader(Option<u64>);
impl Reader {
    fn query(
        &mut self,
        mut probe: impl FnMut(Option<u64>) -> Option<Counters>,
    ) -> Option<Counters> {
        let result = self
            .0
            .take()
            .and_then(|id| probe(Some(id)))
            .or_else(|| probe(None));
        self.0 = result.map(|sample| sample.luid);
        result
    }
    pub(crate) fn read(&mut self) -> Option<Counters> {
        self.query(probe_interface)
    }
}
fn matches_interface(id: u64, actual: u64, up: bool, alias: &[u16]) -> bool {
    id != 0 && actual == id && up && alias.starts_with(&ALIAS)
}
fn probe_interface(hint: Option<u64>) -> Option<Counters> {
    // SAFETY: Both synchronous APIs use an initialized integer-only record.
    // ALIAS includes its terminating NUL, also checked on the returned row.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if let Some(id) = hint {
        row.InterfaceLuid.Value = id;
    } else if unsafe { ConvertInterfaceAliasToLuid(ALIAS.as_ptr(), &mut row.InterfaceLuid) }
        != NO_ERROR
    {
        return None;
    }
    // SAFETY: Value covers all 64 bits of the initialized union.
    let luid = unsafe { row.InterfaceLuid.Value };
    if luid == 0
        || unsafe { GetIfEntry2(&mut row) } != NO_ERROR
        || !matches_interface(
            luid,
            unsafe { row.InterfaceLuid.Value },
            row.OperStatus == IfOperStatusUp,
            &row.Alias,
        )
    {
        return None;
    }
    Some(Counters {
        luid,
        bytes: [row.InOctets, row.OutOctets],
        issues: [row.InErrors, row.OutErrors, row.InDiscards, row.OutDiscards],
    })
}

pub(crate) fn read() -> Option<Counters> {
    probe_interface(None)
}

// Fixed-rate read-only diagnostics. Do not print device addresses, names,
// LUIDs, counters from other interfaces, or any routing information.
pub(crate) fn diagnostic(args: &[std::ffi::OsString]) -> Option<i32> {
    if args.first().is_some_and(|v| v == "--measure-tun-read") {
        if args.len() != 1 {
            return Some(2);
        }
        return Some(if measure_reads().is_some() { 0 } else { 3 });
    }
    if !args.first().is_some_and(|v| v == "--read-tun-counters") {
        return None;
    }
    if args.len() != 1 {
        return Some(2);
    }
    let Some(now) = read() else { return Some(3) };
    println!(
        "{}",
        serde_json::json!({"rx":now.bytes[0],"tx":now.bytes[1],"inErr":now.issues[0],"outErr":now.issues[1],"inDrop":now.issues[2],"outDrop":now.issues[3]})
    );
    Some(0)
}

// Measure the exact counter call and update, separately from the event loop,
// process startup, console serialization and rendering. Never fall back to a
// controller request. A different adapter or discontinuity invalidates the run.
fn measure_reads() -> Option<()> {
    use crate::frame_stats::{current, cycles};
    let mut monitor = Monitor::default();
    let mut reader = Reader::default();
    let mut rows = [[0u64; 7]; 61];
    let start = Instant::now();
    let mut last: Option<Counters> = None;
    let mut previous = start;
    for (i, row) in rows.iter_mut().enumerate() {
        let due = start + Duration::from_secs(i as u64);
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        let at = Instant::now();
        let before = cycles()?;
        let next = reader.read()?;
        let read_cycles = cycles()?;
        let received = Instant::now();
        let _ = monitor.push(Some(next), received);
        let finish = cycles()?;
        let done = Instant::now();
        if let Some(old) = last {
            if old.luid != next.luid
                || old.bytes.iter().zip(next.bytes).any(|(a, b)| *a > b)
                || old.issues.iter().zip(next.issues).any(|(a, b)| *a > b)
                || !(Duration::from_millis(500)..=Duration::from_millis(1500))
                    .contains(&at.duration_since(previous))
            {
                return None;
            }
        }
        let control = cycles()?;
        let control_delta = cycles()?.checked_sub(control)?;
        let (pws, commit) = current();
        if pws == 0 || commit == 0 || monitor.rates.len() != i {
            return None;
        }
        *row = [
            at.duration_since(start).as_micros() as u64,
            read_cycles.checked_sub(before)?,
            finish.checked_sub(read_cycles)?,
            done.duration_since(at).as_nanos() as u64,
            control_delta,
            pws as u64,
            commit as u64,
        ];
        previous = at;
        last = Some(next);
    }
    let issues = monitor.increases()?;
    println!(
        "{}",
        serde_json::json!({
            "app":env!("CARGO_PKG_VERSION"),"samples":&rows[..],
            "columns":["at_us","query_cycles","update_cycles","elapsed_ns","control_cycles","pws_bytes","commit_bytes"],
            "issue_deltas":issues,
        })
    );
    Some(())
}

#[derive(Default)]
pub(crate) struct Monitor {
    first: Option<Counters>,
    last: Option<Counters>,
    at: Option<Instant>,
    pub rates: VecDeque<[u64; 2]>,
    pub unavailable: bool,
}
impl Monitor {
    #[cfg(not(feature = "preview"))]
    pub(crate) fn illustration(&mut self, stage: usize, start: Instant) {
        let s = Duration::from_secs(stage as u64);
        let k = stage as u64;
        let sample = Counters {
            luid: 123,
            bytes: [79000000 + 184620 * k, 805500 + 512 * k],
            issues: [1 + u64::from(stage >= 3), 0, 0, 0],
        };
        self.push((stage != 4).then_some(sample), start + s);
    }
    // Losing foreground interrupts the rate series. A separately retained
    // baseline still detects increases across a gap in observations.
    pub(crate) fn pause(&mut self) {
        self.rates.clear();
        self.at = None;
        self.unavailable = false;
    }
    pub(crate) fn current(&self) -> Option<Counters> {
        self.at.and(self.last)
    }
    pub(crate) fn increases(&self) -> Option<[u64; 4]> {
        let base = self.first?;
        let now = self.current()?;
        Some(std::array::from_fn(|i| now.issues[i] - base.issues[i]))
    }
    pub(crate) fn push(&mut self, next: Option<Counters>, at: Instant) -> Option<&'static str> {
        let Some(next) = next else {
            let first_failure = !self.unavailable;
            self.pause();
            self.unavailable = true;
            return first_failure.then_some("River 网卡计数暂不可读");
        };
        if self.at.is_some_and(|old| old >= at) {
            return None;
        }
        self.unavailable = false;
        let mut alert = None;
        let prev = self.last.filter(|p| {
            p.luid == next.luid
                && p.bytes.iter().zip(next.bytes).all(|(x, y)| *x <= y)
                && p.issues.iter().zip(next.issues).all(|(x, y)| *x <= y)
        });
        if let Some(old) = prev {
            let issue = [0, 1, 2, 3].map(|i| next.issues[i] > old.issues[i]);
            alert = match issue {
                [false, false, false, false] => None,
                [true, false, false, false] => Some("检测到新增入站错误"),
                [false, true, false, false] => Some("检测到新增出站错误"),
                [false, false, true, false] => Some("检测到新增入站丢弃"),
                [false, false, false, true] => Some("检测到新增出站丢弃"),
                _ => Some("多项网卡错误或丢弃计数增加"),
            };
            if let Some(elapsed) = self.at.map(|t| at.duration_since(t)) {
                if elapsed > Duration::from_secs(3) {
                    self.rates.clear();
                } else {
                    let dt = elapsed.as_secs_f64().max(0.1);
                    if self.rates.len() == 60 {
                        self.rates.pop_front();
                    }
                    self.rates.push_back(
                        [0, 1].map(|i| ((next.bytes[i] - old.bytes[i]) as f64 / dt).round() as u64),
                    );
                }
            }
        } else {
            self.first = Some(next);
            self.rates.clear();
        }
        self.last = Some(next);
        self.at = Some(at);
        alert
    }
}

pub(crate) fn offline_check() -> Result<()> {
    use Source::*;
    ensure!(matches_interface(9, 9, true, &ALIAS));
    ensure!(!matches_interface(
        9,
        9,
        true,
        &[82, 105, 118, 101, 114, 49, 0]
    ));
    ensure!(
        !matches_interface(9, 10, true, &ALIAS)
            && !matches_interface(0, 0, true, &ALIAS)
            && !matches_interface(9, 9, false, &ALIAS)
    );
    let mut reader = Reader::default();
    let mut calls = Vec::new();
    for (fresh, cached, want) in [
        (Some(9), None, Some(9)),
        (None, Some(9), Some(9)),
        (Some(11), None, Some(11)),
        (None, None, None),
        (Some(12), None, Some(12)),
    ] {
        let sample = reader.query(|id| {
            calls.push(id);
            (if id.is_some() { cached } else { fresh }).map(|luid| Counters {
                luid,
                ..Default::default()
            })
        });
        ensure!(sample.map(|v| v.luid) == want && reader.0 == want);
    }
    ensure!(calls == [None, Some(9), Some(9), None, Some(11), None, None]);
    for tun in [false, true] {
        for prefer in [false, true] {
            for page in [Page::Nodes, Page::Profiles, Page::Rules, Page::Settings] {
                ensure!(Source::for_page(page, tun, prefer) == Off);
            }
            ensure!(Source::for_page(Page::Activity, tun, prefer) == Core);
            ensure!(
                Source::for_page(Page::Home, tun, prefer)
                    == if tun && !prefer { Adapter } else { Core }
            );
        }
    }
    let mut m = Monitor::default();
    let t = Instant::now();
    let s = Duration::from_secs(1);
    let mut v = Counters {
        luid: 9,
        bytes: [1024, 0],
        issues: [1, 0, 0, 0],
    };
    ensure!(m.push(Some(v), t).is_none() && m.increases() == Some([0; 4]));
    v.bytes = [2048, 512];
    ensure!(m.push(Some(v), t + s).is_none() && m.rates.back() == Some(&[1024, 512]));
    v.issues = [2, 0, 0, 0];
    ensure!(m.push(Some(v), t + s * 2) == Some("检测到新增入站错误"));
    ensure!(m.increases() == Some([1, 0, 0, 0]));
    ensure!(m.push(None, t + s * 3).is_some() && m.current().is_none() && m.rates.is_empty());
    ensure!(m.push(None, t + s * 4).is_none());
    v.issues = [2, 1, 3, 4];
    ensure!(
        m.push(Some(v), t + s * 5).is_some()
            && m.increases() == Some([1, 1, 3, 4])
            && m.rates.is_empty()
    );
    m.pause();
    ensure!(m.increases().is_none());
    m.push(Some(v), t + s * 6);
    ensure!(m.rates.is_empty());
    v.issues[0] = 0;
    ensure!(m.push(Some(v), t + s * 7).is_none() && m.increases() == Some([0; 4]));
    v.luid = 11;
    v.issues = [10; 4];
    ensure!(m.push(Some(v), t + s * 8).is_none() && m.increases() == Some([0; 4]));
    for i in 9..=90 {
        v.bytes[1] += 1;
        m.push(Some(v), t + s * i);
    }
    ensure!(m.rates.len() == 60 && m.rates.back() == Some(&[0, 1]));
    m.push(Some(v), t + s * 96);
    ensure!(m.rates.is_empty());
    v.bytes = [0, u64::MAX];
    ensure!(m.push(Some(v), t + s * 97).is_none() && m.rates.is_empty());
    Ok(())
}
