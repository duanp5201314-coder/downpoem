//! UI actions and the narrow request/reply types shared with the desktop worker.
#[path = "activity_wire.rs"]
pub(crate) mod wire;
use super::{Activity, Clock, Raw, River, Row, Rows, Start, Tab};
use crate::{
    api::Api,
    loopback::{
        inspection::{Cancel, ConnectionId, Sample},
        poll_http::Scope,
    },
    worker::{Command, Event, Wake},
};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
        Arc,
    },
    time::{Duration, Instant},
};

const EXPIRES: Duration = Duration::from_secs(60);
const CONFIRM_DELAY: Duration = Duration::from_millis(350);
const UNCONFIRMED: &str = "未收到断开确认，请刷新快照检查。不会自动重试。";

#[derive(Clone)]
pub(super) struct Proof {
    scope: Scope,
    when: Instant,
}
impl Proof {
    pub(super) fn new(scope: Scope) -> Self {
        Self {
            scope,
            when: Instant::now(),
        }
    }
    fn remaining_at(&self, now: Instant) -> Duration {
        EXPIRES.saturating_sub(now.saturating_duration_since(self.when))
    }
    pub(super) fn remaining(&self) -> Duration {
        self.remaining_at(Instant::now())
    }
    pub(super) fn fresh(&self) -> bool {
        !self.remaining().is_zero()
    }
}

/// The view may be sorted and filtered. Retain the verified row's identity,
/// never an index into the current page of visible rows.
pub(super) struct Choice {
    ticket: u64,
    // Display only. Never send this ordinal in a controller request.
    pub(super) number: usize,
    opened: Instant,
    id: ConnectionId,
    start: Start,
    pub(super) target: String,
    pub(super) protocol: &'static str,
    pub(super) rule: String,
    pub(super) down: u64,
    pub(super) up: u64,
    pub(super) stamp: Clock,
    proof: Proof,
}
impl Choice {
    fn delay_at(&self, now: Instant) -> Duration {
        CONFIRM_DELAY.saturating_sub(now.saturating_duration_since(self.opened))
    }

    pub(super) fn confirm_delay(&self) -> Duration {
        self.delay_at(Instant::now())
    }

    pub(super) fn fresh(&self) -> bool {
        self.proof.fresh()
    }

    fn matches(&self, row: &Row) -> bool {
        row.id.as_ref() == Some(&self.id)
            && row.start == Some(self.start)
            && self.target == row.target
            && self.protocol == row.protocol
    }

    /// Check the whole fresh response, including rows outside the top 128.
    /// Accumulate neither a table of all IDs nor any raw connection details.
    fn unique_in(&self, bytes: &[u8]) -> bool {
        Scan::Find(self).check(bytes)
    }
    fn receipt(&self, bytes: &[u8]) -> Receipt {
        // A missing ID, a reused ID or an incomplete body cannot establish
        // whether the original connection has gone away.
        let mut present = false;
        if !Scan::Receipt(self, &mut present).check(bytes) {
            Receipt::Sent
        } else if present {
            Receipt::Present
        } else {
            Receipt::Absent
        }
    }
}

enum Scan<'a> {
    Find(&'a Choice),
    Receipt(&'a Choice, &'a mut bool),
    Tally(&'a mut BTreeMap<ConnectionId, u8>),
}
impl Scan<'_> {
    fn check(self, bytes: &[u8]) -> bool {
        let mut decoder = serde_json::Deserializer::from_slice(bytes);
        matches!(decoder.deserialize_map(self), Ok(true)) && decoder.end().is_ok()
    }
}
impl<'de> DeserializeSeed<'de> for Scan<'_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_option(self)
    }
}
impl<'de> Visitor<'de> for Scan<'_> {
    type Value = bool;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("connection response")
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<bool, E> {
        Ok(matches!(self, Self::Tally(_) | Self::Receipt(..)))
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_seq(self)
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<bool, M::Error> {
        let mut scan = Some(self);
        let mut valid = false;
        while let Some(key) = map.next_key::<String>()? {
            if key == "connections" {
                let Some(seed) = scan.take() else {
                    return Err(serde::de::Error::duplicate_field("connections"));
                };
                valid = map.next_value_seed(seed)?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(valid)
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut rows: S) -> Result<bool, S::Error> {
        let (choice, receipt) = match self {
            Self::Find(choice) => (choice, None),
            Self::Receipt(choice, present) => (choice, Some(present)),
            Self::Tally(counts) => {
                #[derive(serde::Deserialize)]
                struct Member {
                    #[serde(default, deserialize_with = "super::connection_id")]
                    id: Option<ConnectionId>,
                }
                while let Some(row) = rows.next_element::<Member>()? {
                    if let Some(count) = row.id.as_ref().and_then(|id| counts.get_mut(id)) {
                        *count = count.saturating_add(1);
                    }
                }
                return Ok(true);
            }
        };
        let mut found = false;
        while let Some(row) = rows.next_element::<Raw>()? {
            if receipt.is_some() && row.id.is_none() {
                return Ok(false);
            }
            if row.id.as_ref() != Some(&choice.id) {
                continue;
            }
            if found || !choice.matches(&row.into()) {
                return Err(serde::de::Error::custom("connection changed"));
            }
            found = true;
        }
        if let Some(present) = receipt {
            *present = found;
            Ok(true)
        } else {
            Ok(found)
        }
    }
}

impl Rows {
    /// A lower-ranked duplicate can otherwise silently replace the chosen
    /// connection before confirmation. Only count IDs in the bounded view.
    pub(super) fn restrict_ids(&mut self, bytes: &[u8]) {
        let mut counts = BTreeMap::<ConnectionId, u8>::new();
        for id in self.top.iter().filter_map(|row| row.id.as_ref()) {
            let count = counts.entry(id.clone()).or_default();
            *count += 1;
        }
        if counts.is_empty() {
            return;
        }
        let valid = if self.count > self.top.len() {
            counts.values_mut().for_each(|count| *count = 0);
            Scan::Tally(&mut counts).check(bytes)
        } else {
            true
        };
        for row in &mut self.top {
            if !valid || row.id.as_ref().and_then(|id| counts.get(id)) != Some(&1) {
                row.id = None;
            }
        }
    }

    pub(super) fn can_choose(&self, row: &Row) -> bool {
        row.target != "未提供"
            && matches!(row.protocol, "TCP" | "UDP")
            && row.id.is_some()
            && row.start.is_some()
    }
}

pub(super) struct Pending {
    ticket: u64,
    cancel: Arc<Cancel>,
    pub(super) reading: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.cancel.stop();
    }
}

enum Action {
    Close(Box<Choice>),
    Sample(Sender<Event>, Wake),
    // A wire request is inert until bound to this window's original snapshot.
    Unbound(Option<(u64, usize)>),
}
pub(crate) struct Inspection {
    ticket: u64,
    cancel: Arc<Cancel>,
    action: Action,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum ResultKind {
    Reading,
    Sample(#[serde(with = "wire::sample")] Result<Sample, &'static str>),
    Close(#[serde(deserialize_with = "wire::close_result")] Result<Receipt, &'static str>),
}
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Receipt {
    Sent,
    Present,
    Absent,
}

impl Receipt {
    fn message(self) -> (&'static str, bool) {
        match self {
            Self::Sent => ("单条请求已发送，未能复查，请刷新快照。", true),
            Self::Present => ("请求后复查时仍有这一连接，请稍后刷新。", true),
            Self::Absent => ("请求后已复查，未再发现原连接。", false),
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Outcome {
    ticket: u64,
    result: ResultKind,
}

// At most one log reader, even if the user switches pages repeatedly before
// a cancelled reader returns. No permanent thread or timer is installed.
static READING: AtomicBool = AtomicBool::new(false);
pub(super) fn is_reading() -> bool {
    READING.load(Ordering::Acquire)
}
struct Reader;
impl Drop for Reader {
    fn drop(&mut self) {
        READING.store(false, Ordering::Release);
    }
}

impl Inspection {
    pub(crate) fn run(self, api: &Api) -> anyhow::Result<Outcome> {
        let Self {
            ticket,
            cancel,
            action,
        } = self;
        let result = match action {
            Action::Unbound(_) => anyhow::bail!("未绑定的活动请求"),
            Action::Close(choice) => {
                let close = || -> Result<Receipt, &'static str> {
                    let expired = "快照已过期或连接已变化，请重新读取";
                    if cancel.stopped() || !choice.proof.fresh() {
                        return Err(expired);
                    }
                    let scope = &choice.proof.scope;
                    let rows = api
                        .current_connections(scope)
                        .map_err(|_| "未能复核该连接，请刷新快照")?;
                    if !choice.unique_in(&rows) || cancel.stopped() || !choice.proof.fresh() {
                        return Err(expired);
                    }
                    drop(rows);
                    let mut released = false;
                    let sent = api.disconnect_one(scope, &choice.id, || {
                        released = !cancel.stopped() && choice.proof.fresh();
                        released
                    });
                    if sent.is_err() {
                        return Err(if released {
                            UNCONFIRMED
                        } else if cancel.stopped() || !choice.proof.fresh() {
                            expired
                        } else {
                            "未能提交单条断开请求，请检查内核状态。"
                        });
                    }
                    // A 204 reply alone cannot prove the connection closed.
                    // Check once, on the same worker and session, without retry.
                    if cancel.stopped() {
                        return Ok(Receipt::Sent);
                    }
                    Ok(match api.current_connections(scope) {
                        Ok(bytes) => choice.receipt(&bytes),
                        Err(_) => Receipt::Sent,
                    })
                };
                ResultKind::Close(close())
            }
            Action::Sample(tx, wake) => {
                let start = || -> Result<(), &'static str> {
                    if cancel.stopped() {
                        return Err("已取消采样");
                    }
                    if READING.swap(true, Ordering::AcqRel) {
                        return Err("上次采样正在结束，请稍后再试");
                    }
                    let reader = Reader;
                    let stream = api
                        .warning_stream(&cancel)
                        .map_err(|_| "无法连接本地日志接口")?;
                    std::thread::Builder::new()
                        .name("River log sample".into())
                        .spawn(move || {
                            let sample = stream
                                .sample(&cancel)
                                .map_err(|_| "未能读取日志，请检查内核版本及状态");
                            drop(reader);
                            if !cancel.stopped() {
                                let result = ResultKind::Sample(sample);
                                let _ = tx.send(Event::Inspection(Outcome { ticket, result }));
                            }
                            // Release the UI's "finishing" state on cancellation too.
                            wake.request_repaint();
                        })
                        .map_err(|_| "无法启动日志采样")?;
                    Ok(())
                };
                match start() {
                    Ok(()) => ResultKind::Reading,
                    Err(msg) => ResultKind::Sample(Err(msg)),
                }
            }
        };
        Ok(Outcome { ticket, result })
    }
}

impl Activity {
    pub(super) fn choose(&mut self, index: usize) {
        self.choice = None;
        let Some((stamp, rows)) = &self.data else {
            return;
        };
        let Some(row) = rows.top.get(index) else {
            return;
        };
        let Some(proof) = self.proof.as_ref().filter(|p| p.fresh()) else {
            self.result = Some(("快照已超过 60 秒，请刷新后再试", true));
            return;
        };
        if !rows.can_choose(row) || self.operation.is_some() || self.pending.is_some() {
            return;
        }
        let Some(id) = row.id.clone() else { return };
        let Some(start) = row.start else { return };
        self.choice = Some(Box::new(Choice {
            ticket: self.sequence,
            number: index + 1,
            opened: Instant::now(),
            id,
            start,
            target: row.target.clone(),
            protocol: row.protocol,
            rule: row.rule.clone(),
            up: row.up,
            down: row.down,
            stamp: *stamp,
            proof: proof.clone(),
        }));
    }

    fn valid(&self, choice: &Choice) -> bool {
        self.valid_at(choice, Instant::now())
    }

    fn valid_at(&self, choice: &Choice, now: Instant) -> bool {
        self.tab == Tab::Connections
            && self.sequence == choice.ticket
            && self.pending.is_none()
            && self.operation.is_none()
            && !choice.proof.remaining_at(now).is_zero()
            && self
                .proof
                .as_ref()
                .is_some_and(|p| p.scope.same_session(&choice.proof.scope))
            && self.data.as_ref().is_some_and(|(_, rows)| {
                choice
                    .number
                    .checked_sub(1)
                    .and_then(|i| rows.top.get(i))
                    .is_some_and(|row| choice.matches(row) && rows.can_choose(row))
            })
    }

    pub(crate) fn complete(&mut self, outcome: Outcome) {
        // A confirmed request may already have reached the core when the
        // page closes. A late reply may update only the target-free history.
        if let ResultKind::Close(Ok(receipt)) = &outcome.result {
            let (label, problem) = receipt.message();
            self.record(label, problem);
        }
        let Some(op) = self
            .operation
            .as_mut()
            .filter(|op| op.ticket == outcome.ticket)
        else {
            if matches!(outcome.result, ResultKind::Close(Err(UNCONFIRMED))) {
                self.record("单条连接操作未确认", true);
            }
            return;
        };
        match outcome.result {
            ResultKind::Reading => {
                op.reading = true;
                return;
            }
            ResultKind::Close(Ok(receipt)) => {
                self.result = Some(receipt.message());
            }
            ResultKind::Close(Err(msg)) => {
                self.result = Some((msg, true));
                self.record("单条连接操作未确认", true);
            }
            ResultKind::Sample(Ok(sample)) => self.sample = Some(sample),
            ResultKind::Sample(Err(msg)) => self.result = Some((msg, true)),
        }
        self.operation = None;
    }
}

impl River {
    fn inspect(&mut self, action: Action) {
        if self.busy || !self.running || self.tun || self.park || self.activity.operation.is_some()
        {
            return;
        }
        self.activity.discard_snapshot();
        self.activity.sequence = self.activity.sequence.wrapping_add(1);
        let ticket = self.activity.sequence;
        let cancel = Arc::new(Cancel::default());
        self.activity.operation = Some(Pending {
            ticket,
            cancel: cancel.clone(),
            reading: false,
        });
        self.command(Command::Inspect(Inspection {
            ticket,
            cancel,
            action,
        }));
        if !self.busy {
            self.activity.discard_snapshot();
            self.activity.result = Some(("后台任务不可用，请稍后再试。", true));
        }
    }

    pub(super) fn sample_once(&mut self) {
        if self.activity.tab == Tab::Logs && !is_reading() {
            self.inspect(Action::Sample(
                self.worker.events.clone(),
                self.wake.clone(),
            ));
        }
    }

    pub(super) fn confirm_one(&mut self) {
        let Some(choice) = self.activity.choice.take() else {
            return;
        };
        if !choice.confirm_delay().is_zero() || !self.activity.valid(&choice) {
            self.activity.result = Some(("快照已过期或连接已变化，请重新读取", true));
            return;
        }
        self.inspect(Action::Close(choice));
    }
}

/// Exercise the same parsers, selection, expiration and reply gates as the
/// desktop. All input is synthetic. No controller or worker is created.
pub(super) fn offline_check() -> anyhow::Result<()> {
    use super::{Snapshot, LIMIT};
    use anyhow::{anyhow, ensure};
    use serde_json::json;
    let scope = Scope::default();
    let view = |bytes: &[u8]| -> anyhow::Result<Activity> {
        let mut snapshot: Snapshot = serde_json::from_slice(bytes)?;
        snapshot.connections.restrict_ids(bytes);
        snapshot.proof = Some(Proof::new(scope.clone()));
        let mut activity = Activity::default();
        let (ticket, _) = activity.begin();
        activity.accept(ticket, Ok(snapshot));
        Ok(activity)
    };
    let row = |id: &str, host: &str, down: u64| {
        json!({
            "id": id, "start":"2024-02-29T23:59:59.123456789+08:00",
            "metadata":{"network":"tcp","host":host,"destinationPort":"443"},
            "download":down, "upload":1,
        })
    };
    let chosen = row("test-A", "a.invalid", 9);
    let other = row("test-B", "a.invalid", 9);
    let bytes = serde_json::to_vec(&json!({"connections":[chosen,other]}))?;
    let mut activity = view(&bytes)?;
    activity.choose(0);
    let choice = activity.choice.take().ok_or_else(|| anyhow!("selection"))?;
    ensure!(choice.number == 1 && activity.valid(&choice) && choice.unique_in(&bytes));
    let mut second = view(&bytes)?;
    second.choose(1);
    ensure!(second
        .choice
        .as_ref()
        .is_some_and(|c| c.number == 2 && second.valid(c) && c.id != choice.id));
    second.observe(&Event::Mode("rule".into()), "rule", false);
    ensure!(second.choice.is_some() && second.history.is_empty());
    second.observe(&Event::Mode("global".into()), "rule", false);
    ensure!(
        second.choice.is_none()
            && second.data.is_none()
            && second.proof.is_none()
            && second.history.len() == 1
    );
    let (stale, _) = second.begin();
    second.observe(&Event::Mode("rule".into()), "global", false);
    second.accept(stale, Ok(serde_json::from_slice(&bytes)?));
    ensure!(second.data.is_none() && second.pending.is_none());
    for marker in [
        "2000-02-29T00:00:00Z",
        "2025-03-13T02:09:11.6-05:30",
        "2025-03-13T02:09:11.000000001Z",
        "2024-02-29T23:59:59.123456789+08:00",
    ] {
        let start = Start::parse(marker).ok_or_else(|| anyhow!("start"))?;
        ensure!(!format!("{start:?}").contains(marker));
    }
    for invalid in [
        "",
        " ",
        "0001-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-12-02T24:00:00Z",
        "2024-02-29T00:00:00.Z",
        "2024-02-29T00:00:00.1234567890Z",
        "2024-02-29T00:00:00+24:00",
        "2024-02-29T00:00:00-05:60",
        "2024-02-29T00:00:00",
        "2024-02-29T00:00:00Z\n",
    ] {
        ensure!(Start::parse(invalid).is_none());
    }
    let mut missing = chosen.clone();
    ensure!(missing
        .as_object_mut()
        .ok_or_else(|| anyhow!("row"))?
        .remove("start")
        .is_some());
    let mut invalid_starts = vec![missing];
    for value in [
        json!(""),
        json!(null),
        json!(42),
        json!("2025-02-29T00:00:00Z"),
    ] {
        let mut bad = chosen.clone();
        bad["start"] = value;
        invalid_starts.push(bad);
    }
    for bad in invalid_starts {
        let source = serde_json::to_vec(&json!({"connections":[bad]}))?;
        let mut readonly = view(&source)?;
        readonly.choose(0);
        ensure!(readonly.choice.is_none() && !choice.unique_in(&source));
        ensure!(choice.receipt(&source) == Receipt::Sent);
    }
    let mut reused = chosen.clone();
    reused["start"] = json!("2024-02-29T23:59:59.123456790+08:00");
    let changed = serde_json::to_vec(&json!({"connections":[reused]}))?;
    ensure!(!choice.unique_in(&changed) && choice.receipt(&changed) == Receipt::Sent);
    let mut moved = chosen.clone();
    moved["metadata"]["network"] = json!("udp");
    let changed = serde_json::to_vec(&json!({"connections":[moved]}))?;
    ensure!(!choice.unique_in(&changed) && choice.receipt(&changed) == Receipt::Sent);
    // Traffic counters may change without changing the selected connection.
    let more =
        serde_json::to_vec(&json!({"connections":[other,row("test-A", "a.invalid", u64::MAX)]}))?;
    ensure!(choice.unique_in(&more) && choice.receipt(&more) == Receipt::Present);
    ensure!(choice.receipt(&bytes) == Receipt::Present);
    ensure!(choice.receipt(br#"{"connections":null}"#) == Receipt::Absent);
    ensure!(choice.receipt(br#"{"connections":[]}"#) == Receipt::Absent);
    ensure!(choice.receipt(br#"{"connections":[{}]}"#) == Receipt::Sent);
    ensure!(choice.receipt(br#"{"connections":[],"connections":[]}"#) == Receipt::Sent);
    ensure!(choice.receipt(&bytes[..bytes.len() - 1]) == Receipt::Sent);
    ensure!(choice.receipt(br#"{}"#) == Receipt::Sent);
    ensure!(!choice.unique_in(br#"{"connections":null}"#));
    ensure!(!choice.unique_in(br#"{"connections":[],"connections":[]}"#));
    ensure!(!choice.unique_in(&serde_json::to_vec(&json!({"connections":[other]}))?));
    ensure!(!choice.unique_in(&serde_json::to_vec(
        &json!({"connections":[row("test-A", "b.invalid", 9)]})
    )?));
    ensure!(!choice.unique_in(&serde_json::to_vec(
        &json!({"connections":[chosen,chosen]})
    )?));
    // A new scope must not accept a command even with the same ticket and ID.
    activity.proof = Some(Proof::new(Scope::default()));
    ensure!(!activity.valid(&choice));
    activity.proof = Some(Proof::new(scope.clone()));
    let expiry = choice.proof.when + EXPIRES;
    ensure!(activity.valid_at(&choice, expiry - Duration::from_millis(1)));
    ensure!(!activity.valid_at(&choice, expiry));
    ensure!(choice.proof.remaining_at(expiry).is_zero());
    ensure!(!choice.delay_at(choice.opened).is_zero());
    ensure!(choice.delay_at(choice.opened + CONFIRM_DELAY).is_zero());
    let (new_ticket, _) = activity.begin();
    ensure!(!activity.valid(&choice));
    activity.accept(choice.ticket, Ok(serde_json::from_slice(&bytes)?));
    ensure!(
        activity.sequence == new_ticket && activity.pending.is_some() && activity.data.is_none()
    );
    let mut refreshed: Snapshot = serde_json::from_slice(&bytes)?;
    refreshed.proof = Some(Proof::new(scope.clone()));
    activity.accept(new_ticket, Ok(refreshed));
    ensure!(activity.data.is_some() && !activity.valid(&choice));
    activity.discard_snapshot();
    ensure!(activity.data.is_none() && activity.proof.is_none());

    for duplicate_first in [false, true] {
        let mut values = vec![row("test-A", "a.invalid", 999)];
        values.extend((0..LIMIT).map(|index| row(&format!("n{index}"), "b.invalid", 2)));
        let duplicate = row("test-A", "a.invalid", 0);
        if duplicate_first {
            values.insert(0, duplicate)
        } else {
            values.push(duplicate)
        }
        let source = serde_json::to_vec(&json!({"connections":values}))?;
        let mut restricted = view(&source)?;
        restricted.choose(0);
        ensure!(restricted.choice.is_none());
        restricted.choose(1);
        ensure!(restricted.choice.is_some());
        ensure!(!choice.unique_in(&source));
        ensure!(choice.receipt(&source) == Receipt::Sent);
    }
    let invalid = serde_json::to_vec(&json!({"connections":[
        row("../", "a.invalid", 99),
        {"id":42,"metadata":{"network":"tcp","host":"b.invalid"}},
        {"id":"safe","metadata":{"network":"tcp","host":"bad value"}}
    ]}))?;
    let mut restricted = view(&invalid)?;
    for index in 0..3 {
        restricted.choose(index);
        ensure!(restricted.choice.is_none());
    }

    // A hidden page ignores both the final result and any delayed start event.
    let cancel = Arc::new(Cancel::default());
    activity.operation = Some(Pending {
        ticket: 8,
        cancel: cancel.clone(),
        reading: true,
    });
    activity.discard_snapshot();
    ensure!(cancel.stopped());
    for result in [
        ResultKind::Sample(Ok(Sample::default())),
        ResultKind::Reading,
    ] {
        activity.complete(Outcome { ticket: 8, result });
    }
    ensure!(activity.operation.is_none() && activity.sample.is_none());
    activity.operation = Some(Pending {
        ticket: 9,
        cancel: Arc::default(),
        reading: false,
    });
    activity.complete(Outcome {
        ticket: 9,
        result: ResultKind::Sample(Ok(Sample::default())),
    });
    activity.complete(Outcome {
        ticket: 9,
        result: ResultKind::Reading,
    });
    ensure!(activity.operation.is_none() && activity.sample.is_some());
    activity.discard_snapshot();
    activity.operation = Some(Pending {
        ticket: 10,
        cancel: Arc::default(),
        reading: false,
    });
    activity.complete(Outcome {
        ticket: 10,
        result: ResultKind::Reading,
    });
    activity.observe(&Event::Error("private-marker".into()), "rule", false);
    activity.observe(&Event::Done, "rule", false);
    let before = activity.history.len();
    for result in [
        ResultKind::Reading,
        ResultKind::Sample(Ok(Sample::default())),
        ResultKind::Sample(Err("stale")),
        ResultKind::Close(Err(UNCONFIRMED)),
    ] {
        activity.complete(Outcome { ticket: 9, result });
    }
    ensure!(activity
        .operation
        .as_ref()
        .is_some_and(|op| op.ticket == 10 && op.reading));
    ensure!(activity.sample.is_none() && activity.result.is_none());
    ensure!(activity.history.len() == before + 1);
    ensure!(activity
        .history
        .front()
        .is_some_and(|e| e.problem && e.label == "单条连接操作未确认"));
    for receipt in [Receipt::Sent, Receipt::Present, Receipt::Absent] {
        activity.complete(Outcome {
            ticket: 9,
            result: ResultKind::Close(Ok(receipt)),
        });
        ensure!(activity.history.front().is_some_and(|e| {
            (e.label, e.problem) == receipt.message() && e.problem == (receipt != Receipt::Absent)
        }));
        ensure!(activity.result.is_none() && activity.sample.is_none());
    }
    ensure!(activity
        .history
        .iter()
        .all(|entry| !entry.label.contains("private-marker")));
    activity.complete(Outcome {
        ticket: 10,
        result: ResultKind::Sample(Err("failed")),
    });
    ensure!(activity.operation.is_none() && activity.result == Some(("failed", true)));
    activity.discard_snapshot();
    let cancelled = Arc::new(Cancel::default());
    activity.operation = Some(Pending {
        ticket: 11,
        cancel: cancelled.clone(),
        reading: false,
    });
    activity.observe(&Event::Done, "rule", false);
    ensure!(cancelled.stopped() && activity.operation.is_none());
    ensure!(activity.result.is_some_and(|(_, problem)| problem));
    activity.discard_snapshot();
    let (old, _) = activity.begin();
    activity.observe(
        &Event::Ready("synthetic".into(), "rule".into(), true),
        "rule",
        true,
    );
    activity.accept(old, Ok(serde_json::from_slice(&bytes)?));
    ensure!(activity.pending.is_none() && activity.data.is_none() && activity.choice.is_none());
    check_transitions(&bytes)
}

fn check_transitions(bytes: &[u8]) -> anyhow::Result<()> {
    use super::snapshot_from;
    use crate::app::submit_command;
    use anyhow::{anyhow, ensure};

    // Same cancellation as close_requested, before any Foreground event or drain.
    let mut view = Activity::default();
    let cancel = Arc::new(Cancel::default());
    view.operation = Some(Pending {
        ticket: 20,
        cancel: cancel.clone(),
        reading: false,
    });
    view.discard_snapshot();
    ensure!(cancel.stopped() && view.operation.is_none());

    let (first, owner) = view.begin();
    view.discard_snapshot();
    let mut called = false;
    let cancelled = snapshot_from(first, &owner, || {
        called = true;
        Err("cancelled")
    });
    ensure!(!called && cancelled.is_none());
    let (second, owner) = view.begin();
    let value = || (Proof::new(Scope::default()), bytes.to_vec());
    let late = snapshot_from(second, &owner, || {
        view.discard_snapshot();
        Ok(value())
    });
    ensure!(late.is_none());

    // A delayed failure cannot end a newer request, even after the first
    // worker reply was already placed in the UI queue.
    let (third, owner) = view.begin();
    let Some(Event::Connections(old, Err(reason))) =
        snapshot_from(third, &owner, || Err("offline failure"))
    else {
        return Err(anyhow!("missing ticketed failure"));
    };
    view.discard_snapshot();
    let (current, owner) = view.begin();
    view.accept(old, Err(reason));
    ensure!(view.pending.is_some() && view.result.is_none() && view.history.is_empty());
    let Some(Event::Connections(id, reply)) = snapshot_from(current, &owner, || Ok(value())) else {
        return Err(anyhow!("missing snapshot"));
    };
    view.accept(id, reply);
    ensure!(view.data.is_some() && view.proof.is_some() && owner.strong_count() == 0);

    let (ticket, owner) = view.begin();
    let Some(Event::Connections(id, Err(reason))) = super::snapshot(ticket, &owner, None) else {
        return Err(anyhow!("missing preflight failure"));
    };
    view.accept(id, Err(reason));
    view.observe(&Event::Done, "rule", false);
    ensure!(view.pending.is_none() && view.result == Some((reason, true)));
    ensure!(view.history.len() == 1 && owner.strong_count() == 0);

    view.discard_snapshot();
    let cancel = Arc::new(Cancel::default());
    view.operation = Some(Pending {
        ticket: 21,
        cancel: cancel.clone(),
        reading: true,
    });
    let mode = |name: &str| Command::Mode(name.into());
    ensure!(submit_command(&mut view, "rule", mode("rule"), |_| true));
    ensure!(!submit_command(&mut view, "rule", mode("global"), |_| {
        false
    }));
    ensure!(!cancel.stopped());
    ensure!(submit_command(&mut view, "rule", mode("global"), |_| true));
    ensure!(cancel.stopped() && view.operation.is_none());
    view.observe(&Event::Error("readback".into()), "rule", false);
    view.observe(&Event::Done, "rule", false);
    view.complete(Outcome {
        ticket: 21,
        result: ResultKind::Sample(Ok(Sample::default())),
    });
    ensure!(view.sample.is_none() && view.result.is_none());
    Ok(())
}
