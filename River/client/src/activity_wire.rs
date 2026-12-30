//! The GUI receives a bounded view, not an engine capability. A disconnect
//! request can name only a row of the last verified snapshot for this GUI.
//! Its original creation time and API scope never leave the network process.
use super::{
    Action, Cancel, Choice, Clock, Command, Event, Inspection, Outcome, Proof,
    Receipt, ResultKind, Rows, Sample, Scope, Start, Wake, UNCONFIRMED,
};
use crate::activity::{Snapshot, LIMIT};
use anyhow::{anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::{atomic::{AtomicU64, Ordering}, mpsc::Sender, Arc, Weak};

fn known<E: serde::de::Error>(s: &str, labels: &'static [&'static str]) -> Result<&'static str, E> {
    labels.iter().copied().find(|&item| item == s).ok_or_else(|| E::custom("unknown status"))
}

pub(in crate::activity) fn protocol<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    known(&String::deserialize(d)?, &["TCP", "UDP", "其他"])
}

pub(in crate::activity) fn write_start<S: Serializer>(
    start: &Option<Start>, s: S,
) -> Result<S::Ok, S::Error> {
    start.as_ref().map(|v| {
        std::str::from_utf8(&v.0).unwrap_or("").trim_end_matches('\0')
    }).serialize(s)
}

pub(crate) mod connections {
    use super::*;
    pub(crate) fn serialize<S: Serializer>(
        data: &Result<Snapshot, &'static str>, s: S,
    ) -> Result<S::Ok, S::Error> {
        data.as_ref().map(|v| (&v.connections, v.proof.is_some())).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Result<Snapshot, &'static str>, D::Error> {
        match Result::<(Rows, bool), String>::deserialize(d)? {
            Ok((mut rows, local)) => {
                if rows.top.len() != rows.count.min(LIMIT) {
                    return Err(serde::de::Error::custom("invalid snapshot count"));
                }
                if !local {
                    for row in &mut rows.top {
                        row.id = None;
                    }
                }
                Ok(Ok(Snapshot {
                    connections: rows,
                    // This placeholder can only validate the local display.
                    // The real proof is checked independently in bind().
                    proof: local.then(|| Proof::new(Scope::default())),
                }))
            }
            Err(s) => Ok(Err(known(&s, &[
                "内核返回的连接格式异常",
                "当前本机内核不可用，请重新读取。",
                "未能读取本机连接，请确认内核状态。",
                "未能读取 TUN 服务连接快照，请确认 v2 授权状态。",
            ])?)),
        }
    }
}

const EXPIRED: &str = "快照已过期或连接已变化，请重新读取";
pub(super) fn close_result<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Result<Receipt, &'static str>, D::Error> {
    match Result::<Receipt, String>::deserialize(d)? {
        Ok(v) => Ok(Ok(v)),
        Err(s) => Ok(Err(known(&s, &[EXPIRED, UNCONFIRMED, "未能复核该连接，请刷新快照",
            "未能提交单条断开请求，请检查内核状态。"])?)),
    }
}

pub(super) mod sample {
    use super::*;
    use crate::loopback::inspection::LogEntry;
    type View = (Vec<(String, String, String)>, usize, bool, bool);
    pub(in crate::activity::operations) fn serialize<S: Serializer>(
        data: &Result<Sample, &'static str>, s: S,
    ) -> Result<S::Ok, S::Error> {
        data.as_ref().map(|v| {
            let events: Vec<_> = v.events.iter().map(|e| (e.level, e.category, e.reason)).collect();
            (events, v.skipped, v.capped, v.no_headers)
        }).serialize(s)
    }

    pub(in crate::activity::operations) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Result<Sample, &'static str>, D::Error> {
        match Result::<View, String>::deserialize(d)? {
            Ok((entries, skipped, capped, no_headers)) => {
                if entries.len() > 32 {
                    return Err(serde::de::Error::custom("sample too long"));
                }
                let mut events = Vec::with_capacity(entries.len());
                for (level, category, reason) in entries {
                    events.push(LogEntry {
                        level: known(&level, &["警告", "错误", "严重"])?,
                        category: known(&category, &["TCP 连接", "UDP 连接", "DNS 解析", "提供者",
                            "规则", "流量识别", "配置", "TLS 握手", "其他"])?,
                        reason: known(&reason, &["请求超时", "找不到主机", "连接被拒绝",
                            "连接被重置", "网络不可达", "握手超时", "详情已隐藏"])?,
                    });
                }
                Ok(Ok(Sample { events, skipped, capped, no_headers }))
            }
            Err(s) => Ok(Err(known(&s, &[
                "已取消采样", "上次采样正在结束，请稍后再试", "无法连接本地日志接口",
                "未能读取日志，请检查内核版本及状态", "无法启动日志采样",
            ])?)),
        }
    }
}

impl Serialize for Inspection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let row = match &self.action {
            Action::Close(c) => Some((c.ticket, c.number)),
            Action::Sample(_, _) => None,
            Action::Unbound(key) => *key,
        };
        (self.ticket, row).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Inspection {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (ticket, row) = Deserialize::deserialize(d)?;
        Ok(Inspection { ticket, action: Action::Unbound(row), cancel: Arc::default() })
    }
}

pub(crate) fn cancelled(cmd: &Command) -> Option<Box<dyn Fn() -> bool + Send>> {
    match cmd {
        Command::Inspect(op) => {
            let flag = op.cancel.clone();
            Some(Box::new(move || flag.stopped()))
        }
        Command::Connections(_, link) => {
            let weak = link.clone();
            Some(Box::new(move || weak.strong_count() == 0))
        }
        _ => None,
    }
}

// A GUI's local sequence starts over on every update. Mark the request
// before it reaches the worker so even a late async log reply cannot be
// mistaken for another window's request with the same local ticket.
struct Request<T> {
    host: u64,
    local: u64,
    owner: Arc<T>,
}

impl<T> Request<T> {
    fn new(local: &mut u64, owner: Arc<T>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let host = NEXT.fetch_add(1, Ordering::Relaxed);
        Self { host, local: std::mem::replace(local, host), owner }
    }
}

#[derive(Default)]
pub(crate) struct Bindings {
    gui: Option<Weak<()>>,
    pending: Option<Request<()>>,
    snapshot: Option<(u64, Proof, Rows)>,
    inspection: Option<Request<Cancel>>,
}

impl Drop for Bindings {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Bindings {
    pub(crate) fn cancel(&mut self) {
        self.pending = None;
        if let Some(op) = self.inspection.take() {
            op.owner.stop();
        }
    }

    pub(crate) fn observe(&mut self, event: &mut Event) -> bool {
        if self.snapshot.as_ref().is_some_and(|(_, proof, _)| !proof.fresh()) {
            self.snapshot = None;
        }
        match event {
            Event::Connections(ticket, data) => {
                let Some(op) = self.pending.as_ref().filter(|op| op.host == *ticket) else {
                    return false;
                };
                *ticket = op.local;
                self.pending = None;
                if let Ok(s) = data {
                    self.snapshot = s.proof.as_ref().filter(|p| p.fresh())
                        .map(|p| (*ticket, p.clone(), s.connections.clone()));
                }
            }
            Event::Inspection(data) => {
                let Some(op) = self.inspection.as_ref().filter(|op| op.host == data.ticket) else {
                    return false;
                };
                data.ticket = op.local;
                if !matches!(data.result, ResultKind::Reading) {
                    self.inspection = None;
                }
            }
            Event::Stopped(_) | Event::Ready(..) | Event::Reloaded(..) => {
                self.cancel();
                self.snapshot = None;
            }
            _ => {}
        }
        true
    }

    fn approved(&mut self, ticket: u64, number: usize) -> Option<Box<Choice>> {
        let (expected, proof, rows) = self.snapshot.take()?;
        let row = rows.top.get(number.checked_sub(1)?)?;
        if ticket != expected || !proof.fresh() || !rows.can_choose(row) {
            return None;
        }
        Some(Box::new(Choice {
            ticket, number, opened: proof.when,
            id: row.id.clone()?, start: row.start?, target: row.target.clone(),
            protocol: row.protocol, rule: row.rule.clone(), down: row.down, up: row.up,
            stamp: Clock::now(), proof,
        }))
    }

    pub(crate) fn bind(
        &mut self, command: &mut Command, tx: &Sender<Event>, wake: &Wake, session: &Arc<()>,
    ) -> anyhow::Result<()> {
        let gui = self.gui.get_or_insert_with(|| Arc::downgrade(session));
        ensure!(gui.ptr_eq(&Arc::downgrade(session)), "窗口会话已变化");
        match command {
            Command::Connections(ticket, weak) => {
                self.cancel();
                self.snapshot = None;
                let owner = Arc::new(());
                *weak = Arc::downgrade(&owner);
                self.pending = Some(Request::new(ticket, owner));
            }
            Command::Inspect(op) => {
                self.cancel();
                let Action::Unbound(key) = op.action else {
                    return Err(anyhow!("重复的活动请求"));
                };
                self.inspection = Some(Request::new(&mut op.ticket, op.cancel.clone()));
                op.action = match key {
                    Some((ticket, number)) => {
                        let Some(choice) = self.approved(ticket, number) else {
                            // Release the UI's per-request operation latch too.
                            let _ = tx.send(Event::Inspection(Outcome {
                                ticket: op.ticket,
                                result: ResultKind::Close(Err(EXPIRED)),
                            }));
                            wake.request_repaint();
                            return Err(anyhow!(EXPIRED));
                        };
                        Action::Close(choice)
                    }
                    None => Action::Sample(tx.clone(), wake.clone()),
                };
            }
            Command::Foreground(false, _) | Command::Stop | Command::Quit => {
                self.cancel();
                self.snapshot = None;
            }
            _ => {}
        }
        Ok(())
    }
}

pub(crate) fn offline_check() -> anyhow::Result<()> {
    use crate::worker_wire::{decode_command, decode_event, encode_command, encode_event};
    let mut host = Bindings::default();
    let session = Arc::new(());
    let (tx, _rx) = std::sync::mpsc::channel();
    let wake = Wake::new();
    let bind = |host: &mut Bindings, cmd: &mut Command| host.bind(cmd, &tx, &wake, &session);
    let mut read = Command::Connections(17, Weak::new());
    bind(&mut host, &mut read)?;
    let done = cancelled(&read).ok_or_else(|| anyhow!("snapshot"))?;
    ensure!(!done());
    let scope = Scope::default();
    let mut snapshot: Snapshot = serde_json::from_str(
        r#"{"connections":[{"id":"test-A","start":"2024-02-29T23:59:59.123456789+08:00","metadata":{"network":"tcp","host":"a.invalid","destinationPort":"443"}}]}"#,
    )?;
    snapshot.proof = Some(Proof::new(scope.clone()));
    let Command::Connections(stamp, _) = read else { anyhow::bail!("snapshot"); };
    let mut event = Event::Connections(stamp, Ok(snapshot));
    ensure!(host.observe(&mut event) && matches!(event, Event::Connections(17, _)));
    ensure!(!host.observe(&mut Event::Connections(stamp, Err("late"))));
    let bytes = encode_event(&event)?;
    ensure!(encode_event(&decode_event(&bytes)?)? == bytes);
    host.cancel();
    ensure!(done());
    let close = || Command::Inspect(Inspection {
        ticket: 19, cancel: Arc::default(), action: Action::Unbound(Some((17, 1))),
    });
    let mut req = decode_command(&encode_command(&close())?)?;
    bind(&mut host, &mut req)?;
    ensure!(matches!(&req, Command::Inspect(Inspection { action: Action::Close(c), .. })
        if c.proof.scope.same_session(&scope) && c.target == "a.invalid:443"));
    ensure!(bind(&mut host, &mut close()).is_err());
    ensure!(bind(&mut Bindings::default(), &mut close()).is_err());
    let mut sample = Command::Inspect(Inspection {
        ticket: 29, cancel: Arc::default(), action: Action::Unbound(None),
    });
    bind(&mut host, &mut sample)?;
    let stopped = cancelled(&sample).ok_or_else(|| anyhow!("sample"))?;
    ensure!(!stopped());
    let Command::Inspect(ref sample_op) = sample else { anyhow::bail!("sample"); };
    let mut late = Event::Inspection(Outcome {ticket: sample_op.ticket, result: ResultKind::Reading});
    drop(host);
    ensure!(stopped());
    let mut next = Bindings::default();
    let mut other = Command::Inspect(Inspection {
        ticket: 29, cancel: Arc::default(), action: Action::Unbound(None),
    });
    bind(&mut next, &mut other)?;
    ensure!(!next.observe(&mut late));
    let Command::Inspect(op) = other else { anyhow::bail!("other"); };
    let mut current = Event::Inspection(Outcome { ticket: op.ticket, result: ResultKind::Reading });
    ensure!(next.observe(&mut current) && matches!(current, Event::Inspection(Outcome { ticket: 29, .. })));
    for result in [
        ResultKind::Reading, ResultKind::Sample(Ok(Sample::default())),
        ResultKind::Close(Err(UNCONFIRMED)), ResultKind::Close(Ok(Receipt::Absent)),
    ] {
        let bytes = encode_event(&Event::Inspection(Outcome {ticket: 29, result}))?;
        ensure!(encode_event(&decode_event(&bytes)?)? == bytes);
    }
    Ok(())
}
