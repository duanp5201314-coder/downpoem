//! Opt-in local connection snapshots, single-row actions and log samples.
//! Run history never stores controller payloads, raw errors, IDs or targets.
#[path = "activity_ops.rs"]
mod operations;
use crate::{
    app::River,
    design::{button, card, cut, dim, fmt_bytes, head, opt},
    loopback::inspection::{ConnectionId, Sample},
    platform::ProxyState,
    worker::{Command, Event},
};
use egui::{Align, Layout, RichText, ScrollArea, Ui};
use operations::{Choice, Pending, Proof};
pub(crate) use operations::{wire, Inspection, Outcome};
use serde::{
    de::{SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, VecDeque},
    fmt,
    net::IpAddr,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

const LIMIT: usize = 128;
const HISTORY: usize = 32;
const LIVE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Metadata {
    network: Option<String>,
    host: Option<String>,
    #[serde(rename = "destinationIP")]
    ip: Option<String>,
    #[serde(rename = "destinationPort")]
    port: Option<Port>,
    process: Option<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Port {
    String(String),
    Number(u16),
}
#[derive(Deserialize)]
struct Raw {
    #[serde(default, deserialize_with = "connection_id")]
    id: Option<ConnectionId>,
    #[serde(default, deserialize_with = "connection_start")]
    start: Option<Start>,
    #[serde(default)]
    metadata: Option<Metadata>,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    chains: Option<Vec<String>>,
}

fn optional_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        String(String),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Id::deserialize(d)? {
        Id::String(raw) => Some(raw),
        Id::Other(_) => None,
    })
}

fn connection_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ConnectionId>, D::Error> {
    Ok(optional_text(d)?.and_then(ConnectionId::parse))
}

// Mihomo's tracker serializes Go time.Time in RFC 3339 with 0–9 fractional
// digits. Preserve the exact start marker privately. In particular, do not
// round starts to seconds or treat missing values as a matching pair.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Start([u8; 35]);
impl fmt::Debug for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Start(..)")
    }
}
impl Start {
    fn parse(input: &str) -> Option<Self> {
        let b = input.as_bytes();
        if !(20..=35).contains(&b.len())
            || b[4] != b'-'
            || b[7] != b'-'
            || b[10] != b'T'
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let pair = |i: usize| -> Option<u16> {
            let digits = b.get(i..i + 2)?;
            digits
                .iter()
                .all(u8::is_ascii_digit)
                .then(|| 10 * u16::from(digits[0] - b'0') + u16::from(digits[1] - b'0'))
        };
        let year = 100 * pair(0)? + pair(2)?;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match pair(5)? {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            _ => return None,
        };
        if year < 2
            || !(1..=days).contains(&pair(8)?)
            || pair(11)? > 23
            || pair(14)? > 59
            || pair(17)? > 59
        {
            return None;
        }
        let zone = if b.last() == Some(&b'Z') {
            b.len() - 1
        } else {
            let i = b.len() - 6;
            if !matches!(b[i], b'+' | b'-')
                || b[i + 3] != b':'
                || pair(i + 1)? > 23
                || pair(i + 4)? > 59
            {
                return None;
            }
            i
        };
        match b.get(19..zone)? {
            [] => {}
            [b'.', digits @ ..]
                if (1..=9).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit) => {}
            _ => return None,
        }
        let mut key = [0; 35];
        key[..b.len()].copy_from_slice(b);
        Some(Self(key))
    }
}
fn connection_start<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Start>, D::Error> {
    Ok(optional_text(d)?.as_deref().and_then(Start::parse))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, Deserialize)]
struct Row {
    #[serde(deserialize_with = "connection_id")]
    id: Option<ConnectionId>,
    #[serde(serialize_with = "wire::write_start", deserialize_with = "connection_start")]
    start: Option<Start>,
    target: String,
    #[serde(deserialize_with = "wire::protocol")]
    protocol: crate::worker_wire::Label,
    rule: String,
    process: String,
    chain: String,
    up: u64,
    down: u64,
}

fn safe_label(raw: Option<&str>, max_chars: usize) -> String {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "—".into();
    };
    if text.chars().any(char::is_control) {
        return "—".into();
    }
    text.chars().take(max_chars).collect()
}

fn endpoint(m: Metadata) -> String {
    let host = m.host.as_deref().unwrap_or("");
    let target = if !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        host.to_ascii_lowercase()
    } else {
        match m
            .ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .or_else(|| host.parse::<IpAddr>().ok())
        {
            Some(IpAddr::V6(ip)) => format!("[{ip}]"),
            Some(IpAddr::V4(ip)) => ip.to_string(),
            None => return "未提供".to_owned(),
        }
    };
    let port = match m.port {
        Some(Port::String(v)) if v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit()) => {
            v.parse::<u16>().ok()
        }
        Some(Port::Number(v)) => Some(v),
        _ => None,
    };
    match port {
        Some(v) if v > 0 => format!("{target}:{v}"),
        _ => target,
    }
}

impl From<Raw> for Row {
    fn from(raw: Raw) -> Self {
        let m = raw.metadata.unwrap_or_default();
        let protocol = match m.network.as_deref() {
            Some(n) if n.eq_ignore_ascii_case("tcp") => "TCP",
            Some(n) if n.eq_ignore_ascii_case("udp") => "UDP",
            _ => "其他",
        };
        let rule = raw
            .rule
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 32
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            })
            .unwrap_or_else(|| "—".into());
        let process = safe_label(m.process.as_deref(), 48);
        let chain = raw
            .chains
            .as_deref()
            .and_then(|list| list.first())
            .map(String::as_str);
        let chain = safe_label(chain, 48);
        Self {
            id: raw.id,
            start: raw.start,
            protocol,
            target: endpoint(m),
            rule,
            process,
            chain,
            up: raw.upload,
            down: raw.download,
        }
    }
}

#[derive(Clone, Default, Debug, serde::Serialize, Deserialize)]
struct Rows {
    count: usize,
    top: Vec<Row>,
}
#[derive(Deserialize)]
pub(crate) struct Snapshot {
    #[serde(skip)]
    proof: Option<Proof>,
    #[serde(deserialize_with = "read_rows")]
    connections: Rows,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("count", &self.connections.count)
            .finish_non_exhaustive()
    }
}

pub(crate) fn snapshot_service(
    ticket: u64,
    owner: &Weak<()>,
    read: impl FnOnce() -> Result<Vec<u8>, &'static str>,
) -> Option<Event> {
    let live = || owner.strong_count() != 0;
    if !live() {
        return None;
    }
    let reply = match read() {
        Err(reason) => Err(reason),
        Ok(_) if !live() => return None,
        Ok(bytes) => match serde_json::from_slice::<Snapshot>(&bytes) {
            Err(_) => Err("内核返回的连接格式异常"),
            Ok(_) if !live() => return None,
            Ok(mut data) => {
                // Service mode snapshots are read-only per row (no single-row disconnect).
                for row in &mut data.connections.top {
                    row.id = None;
                }
                data.proof = None;
                Ok(data)
            }
        },
    };
    live().then_some(Event::Connections(ticket, reply))
}

pub(crate) fn snapshot(
    ticket: u64,
    owner: &Weak<()>,
    local: Option<&crate::api::Api>,
) -> Option<Event> {
    snapshot_from(ticket, owner, || {
        let inactive = "当前本机内核不可用，请重新读取。";
        let api = local.ok_or(inactive)?;
        let scope = api.activity_scope().map_err(|_| inactive)?;
        let proof = Proof::new(scope.clone());
        let bytes = api
            .current_connections(scope)
            .map_err(|_| "未能读取本机连接，请确认内核状态。")?;
        Ok((proof, bytes))
    })
}

// Only the view holds a strong reference. Never keep it alive across I/O or
// parsing. An event already queued at cancellation still has to match its ticket.
fn snapshot_from(
    ticket: u64,
    owner: &Weak<()>,
    read: impl FnOnce() -> Result<(Proof, Vec<u8>), &'static str>,
) -> Option<Event> {
    let live = || owner.strong_count() != 0;
    if !live() {
        return None;
    }
    let reply = match read() {
        Err(reason) => Err(reason),
        Ok(_) if !live() => return None,
        Ok((proof, bytes)) => match serde_json::from_slice::<Snapshot>(&bytes) {
            Err(_) => Err("内核返回的连接格式异常"),
            Ok(_) if !live() => return None,
            Ok(mut data) => {
                data.connections.restrict_ids(&bytes);
                data.proof = Some(proof);
                Ok(data)
            }
        },
    };
    live().then_some(Event::Connections(ticket, reply))
}

pub(crate) fn offline_check() -> anyhow::Result<()> {
    let mut history = Activity::default();
    history.observe(
        &Event::StartFailed(true, "UDP 端口 private-marker".to_owned()),
        "",
        true,
    );
    history.observe(
        &Event::StartFailed(
            true,
            crate::tunnel::guard::ensure_meta_free(true)
                .unwrap_err()
                .to_string(),
        ),
        "",
        true,
    );
    anyhow::ensure!(
        history.history.len() == 2
            && history.history[0].label.contains("Meta")
            && history.history[1].label.contains("端口")
    );
    anyhow::ensure!(history
        .history
        .iter()
        .all(|e| e.problem && !e.label.contains("private-marker")));
    history.observe(&Event::Reloaded("rule".into(), vec![]), "rule", false);
    history.observe(&Event::ConnectionsClosed, "rule", false);
    anyhow::ensure!(history.history[0].label == "已断开全部连接");
    anyhow::ensure!(history.history[1].label == "配置已热重载");
    anyhow::ensure!(crate::platform::env_command(17890, 0).contains("$env:http_proxy=\"http://127.0.0.1:17890\""));
    anyhow::ensure!(crate::platform::env_command(17890, 1).contains("set http_proxy=http://127.0.0.1:17890"));
    anyhow::ensure!(crate::platform::env_command(17890, 2).contains("export http_proxy=http://127.0.0.1:17890"));
    anyhow::ensure!(crate::platform::env_command(17890, 3) == "127.0.0.1:17890");
    let exe = std::path::Path::new(r"C:\River\River.exe");
    anyhow::ensure!(crate::platform::autostart_command(exe, true) == r#""C:\River\River.exe" --silent"#);
    anyhow::ensure!(crate::platform::autostart_command(exe, false) == r#""C:\River\River.exe""#);
    let bypass = crate::platform::normalize_bypass(true, "*.corp.local\n10.*\nlocalhost").unwrap();
    anyhow::ensure!(bypass.contains("*.corp.local") && bypass.contains("<local>"));
    anyhow::ensure!(crate::profiles::valid_latency_url("https://cp.cloudflare.com/generate_204"));
    anyhow::ensure!(!crate::profiles::valid_latency_url("file:///etc/passwd"));
    let preview = crate::engine::preview_runtime_yaml(
        "proxies: [{name: A, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: SECRET_TOKEN}]\nrules: ['MATCH,A']\n",
        17890,
        true,
        false,
        false,
    )?;
    anyhow::ensure!(
        !preview.contains("SECRET_TOKEN")
            && preview.contains("<redacted>")
            && preview.contains("allow-lan: true")
            && preview.contains("127.0.0.1:0")
    );
    let parsed_uri = crate::platform::parse_clash_uri(
        "clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dabc&name=Demo%20Sub",
    )
    .ok_or_else(|| anyhow::anyhow!("clash uri"))?;
    anyhow::ensure!(
        parsed_uri.0 == "https://example.com/sub?token=abc" && parsed_uri.1 == "Demo Sub"
    );
    anyhow::ensure!(crate::platform::parse_clash_uri(
        "clash-verge://install-config?url=https://example.com/sub"
    )
    .is_some());
    anyhow::ensure!(
        crate::platform::parse_clash_uri("clash://install-config?url=http://insecure.test/sub")
            .is_none()
    );
    anyhow::ensure!(crate::platform::parse_clash_uri("clash://other?url=https://a.test").is_none());
    crate::diagnostics::offline_check()?;
    check_tun_history()?;
    crate::loopback::inspection::offline_check()?;
    operations::offline_check()
}

pub(crate) fn check_tun_history() -> anyhow::Result<()> {
    let mut activity = Activity::default();
    let failure = "River 网卡别名与接口表未在期限内同步。 [R1|4001|41|5|0|2|3|0|87]";
    activity.observe(&Event::StartFailed(true, failure.into()), "", true);
    activity.observe(&Event::Ready(String::new(), String::new(), false), "", false);
    anyhow::ensure!(!activity.last_start.as_ref().unwrap().recovered);
    activity.observe(&Event::Ready(String::new(), String::new(), true), "", true);
    for _ in 0..HISTORY + 2 {
        activity.record("内核已停止", false);
    }
    let retained = activity.last_start.as_ref().unwrap().text();
    anyhow::ensure!(
        activity.history.len() == HISTORY
            && retained.contains("随后已启动")
            && retained.contains("4001 毫秒")
            && retained.contains("别名不同步 5 次")
            && retained.contains("错误码 87")
            && !retained.contains("[R1|")
    );
    for private in [
        "private-marker http://fake.invalid/secret",
        "TCP 端口 17890 private-marker",
        "内核 TUN 状态未稳定 [R1|1|2|0|0|0|1|0|private-marker]",
        "private-marker [R1|100|2|0|0|1|0|0|0]",
    ] {
        activity.observe(&Event::StartFailed(true, private.into()), "", true);
        let note = activity.last_start.as_ref().unwrap();
        anyhow::ensure!(!note.recovered && note.issue.evidence.is_none());
        anyhow::ensure!(!["private-marker", "17890", "://", "[R1|"]
            .iter()
            .any(|token| note.text().contains(token)));
    }
    let exit = "等待 TUN 就绪时内核提前退出（内核退出码 17） [R1|30|2|0|0|1|0|0|0]";
    activity.observe(&Event::StartFailed(true, exit.to_owned()), "", true);
    let note = activity.last_start.as_ref().unwrap().text();
    anyhow::ensure!(note.contains("内核退出码 17") && note.contains("30 毫秒"));
    activity.observe(&Event::TunRetry, "", true);
    activity.observe(&Event::Ready(String::new(), String::new(), true), "", true);
    let retry = activity.last_start.as_ref().unwrap().text();
    anyhow::ensure!(retry.contains("内核报告关闭") && retry.contains("随后已启动"));
    for (error, category) in [
        ("TCP 端口 17890 仍被占用", "TCP"),
        ("UDP 端口 17890 系统拒绝绑定", "UDP"),
        ("内核未通过本版 SHA-256 校验", "内核文件"),
        ("独立缓存 Country.mmdb 校验失败", "地理数据"),
        ("Mihomo 校验未通过", "配置校验"),
        ("Mihomo 启动后退出", "内核中断"),
        ("内核启动超时", "等待就绪超时"),
        ("不可识别", "未分类"),
    ] {
        let raw = format!("{error} private-marker https://fake.invalid/");
        activity.observe(&Event::StartFailed(false, raw), "", false);
        activity.observe(&Event::Ready(String::new(), String::new(), true), "", true);
        let note = activity.last_local.as_ref().unwrap();
        anyhow::ensure!(!note.recovered && note.issue.label.contains(category));
        anyhow::ensure!(!["private-marker", "17890", "://", "Country.mmdb"]
            .iter().any(|token| note.text().contains(token)));
    }
    activity.observe(&Event::Ready(String::new(), String::new(), false), "", false);
    for _ in 0..HISTORY + 1 {
        activity.record("内核已停止", false);
    }
    anyhow::ensure!(activity.last_local.as_ref().unwrap().text().contains("随后已启动"));
    anyhow::ensure!(activity.last_start.as_ref().unwrap().text() == retry);
    Ok(())
}

#[cfg(test)]
impl Snapshot {
    pub(crate) fn has_loopback_port(&self, port: u16) -> bool {
        let local = format!("127.0.0.1:{port}");
        self.connections
            .top
            .iter()
            .any(|r| r.protocol == "TCP" && r.target == local)
    }
}

fn read_rows<'de, D: Deserializer<'de>>(d: D) -> Result<Rows, D::Error> {
    struct Read;
    impl<'de> Visitor<'de> for Read {
        type Value = Rows;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("array or null")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Rows, E> {
            Ok(Rows::default())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Rows, A::Error> {
            // At most LIMIT rows survive parsing. Exact totals fit in u128.
            // Reverse the input position within each tie to prefer earlier rows.
            let mut heap: BinaryHeap<Reverse<((u128, Reverse<usize>), Row)>> = BinaryHeap::new();
            let mut count = 0;
            while let Some(raw) = a.next_element::<Raw>()? {
                let rank = (
                    u128::from(raw.upload) + u128::from(raw.download),
                    Reverse(count),
                );
                count += 1;
                if heap.len() == LIMIT {
                    if heap
                        .peek()
                        .is_some_and(|Reverse((lowest, _))| *lowest >= rank)
                    {
                        continue;
                    }
                    heap.pop();
                }
                heap.push(Reverse((rank, raw.into())));
            }
            Ok(Rows {
                count,
                top: heap
                    .into_sorted_vec()
                    .into_iter()
                    .map(|Reverse((_, r))| r)
                    .collect(),
            })
        }
    }
    d.deserialize_any(Read)
}

#[derive(Copy, Clone)]
struct Clock(u16, u16, u16, u16);
impl Clock {
    fn now() -> Self {
        let mut t = unsafe { std::mem::zeroed() };
        unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
        Self(t.wHour, t.wMinute, t.wSecond, t.wMilliseconds)
    }
}
impl fmt::Display for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}:{:02}", self.0, self.1, self.2)
    }
}
struct Entry {
    time: Clock,
    label: &'static str,
    problem: bool,
}

// Only fixed labels and advice can reach the journal or clipboard. The
// original error may carry a filesystem path, profile data or a port number.
#[derive(Clone, Copy)]
pub(crate) struct LocalIssue {
    pub(crate) label: &'static str,
    pub(crate) hint: &'static str,
}

pub(crate) fn local_issue(message: &str) -> LocalIssue {
    let (label, hint) = match message {
        s if s.starts_with("TCP 端口") || s.starts_with("UDP 端口") => {
            let tcp = s.starts_with("TCP");
            let label = if tcp { "普通代理未启动 · TCP 端口" } else { "普通代理未启动 · UDP 端口" };
            let hint = if s.contains("系统拒绝绑定") {
                "Windows 拒绝绑定混合端口。请检查系统保留端口和权限。"
            } else if s.contains("仍被占用") {
                "混合端口仍被占用。请检查其他代理程序，或在设置中手动更换端口。"
            } else {
                "混合端口不可用。请检查端口占用和系统保留端口。"
            };
            (label, hint)
        }
        s if s.starts_with("无法分配本机控制器端口") =>
            ("普通代理未启动 · 控制器端口", "请检查本机回环端口是否可用。"),
        s if s.starts_with("无法读取 Windows 监听端口信息") || s.starts_with("Windows 监听端口") =>
            ("普通代理未启动 · 监听确认", "未能核对内核的监听端口，请稍后重试。"),
        s if s.starts_with("内核未通过本版") || s.starts_with("无法安全打开内核")
            || s.starts_with("无法读取内核文件") || s.starts_with("请选择本机 Mihomo") =>
            ("普通代理未启动 · 内核文件", "请在设置中恢复随附内核并检查文件完整性。"),
        s if s.starts_with("无法安全打开独立内核目录") || s.starts_with("无法创建内核专用目录") =>
            ("普通代理未启动 · 数据目录", "请检查内核数据目录的访问权限。"),
        s if s.starts_with("Mihomo 校验未通过") || s.starts_with("Mihomo 校验超时") =>
            ("普通代理未启动 · 配置校验", "请检查节点、规则引用及 GeoIP 和 GeoSite 数据。"),
        s if s.contains("独立缓存") || s.contains("地理数据") =>
            ("普通代理未启动 · 地理数据", "请核对随附地理数据和本机缓存是否完整。"),
        s if s.starts_with("无法运行 Mihomo") || s.starts_with("无法将内核加入独立作业")
            || s.starts_with("无法建立内核配置通道") =>
            ("普通代理未启动 · 创建进程", "请检查 Mihomo 文件及运行权限。"),
        s if s.starts_with("Mihomo 启动后退出") || s.starts_with("启动期间无法读取内核")
            || s.ends_with("未能完成启动。") =>
            ("普通代理未启动 · 内核中断", "内核在就绪前中断，请检查本地配置和运行权限。"),
        s if s.starts_with("内核启动超时") =>
            ("普通代理未启动 · 等待就绪超时", "请检查混合端口、控制器和配置提供者的可用性。"),
        "生成配置失败" | crate::enhance::SCRIPT_DISABLED =>
            ("普通代理未启动 · 配置生成", "请检查当前配置和扩展。"),
        _ => ("普通代理未启动 · 未分类", "请核对所选内核、配置和混合端口。"),
    };
    LocalIssue { label, hint }
}

struct LastLocal {
    time: Clock,
    issue: LocalIssue,
    recovered: bool,
}

impl LastLocal {
    fn text(&self) -> String {
        format!(
            "{}.{:03} · {}{}\n{}",
            self.time,
            self.time.3,
            self.issue.label,
            if self.recovered { " · 随后已启动" } else { "" },
            self.issue.hint
        )
    }
}

// Deliberately separate from the rolling journal. The user can inspect the
// most recent failure even after the next successful start and a busy session.
struct LastStart {
    time: Clock,
    issue: crate::tunnel::TunIssue,
    recovered: bool,
}
impl LastStart {
    fn text(&self) -> String {
        let mut text = format!(
            "{}.{:03} · {}{}",
            self.time,
            self.time.3,
            self.issue.label,
            if self.recovered { " · 随后已启动" } else { "" }
        );
        if let Some(evidence) = self.issue.evidence {
            text.push_str(&format!("\n{evidence}"));
        }
        text.push_str(&self.issue.codes());
        text
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sort {
    #[default]
    Total,
    Down,
    Up,
    Target,
}
impl Sort {
    fn label(self) -> &'static str {
        match self {
            Self::Total => "双向流量",
            Self::Up => "上传最多",
            Self::Down => "下载最多",
            Self::Target => "目标名称",
        }
    }
}
#[derive(Default)]
struct Filter {
    query: String,
    sort: Sort,
    matched: Vec<usize>,
}
impl Filter {
    fn apply(&mut self, rows: &[Row]) {
        self.matched.clear();
        let q = self.query.trim().to_ascii_lowercase();
        let hits = |s: &str| {
            s.as_bytes()
                .windows(q.len().max(1))
                .any(|w| w.eq_ignore_ascii_case(q.as_bytes()))
        };
        for (i, row) in rows.iter().enumerate() {
            if q.is_empty()
                || hits(&row.target)
                || hits(row.protocol)
                || hits(&row.rule)
                || hits(&row.process)
                || hits(&row.chain)
            {
                self.matched.push(i);
            }
        }
        // Keep the stable original rank (total bytes, then source index) for ties.
        self.matched.sort_unstable_by(|&i, &j| {
            let (a, b) = (&rows[i], &rows[j]);
            match self.sort {
                Sort::Total => i.cmp(&j),
                Sort::Up => b.up.cmp(&a.up),
                Sort::Down => b.down.cmp(&a.down),
                Sort::Target => a.target.cmp(&b.target),
            }
            .then(i.cmp(&j))
        });
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Connections,
    Journal,
    Logs,
    Frames,
}

#[derive(Default)]
pub(crate) struct Activity {
    history: VecDeque<Entry>,
    last_start: Option<LastStart>,
    last_local: Option<LastLocal>,
    tab: Tab,
    sequence: u64,
    pending: Option<Arc<()>>,
    data: Option<(Clock, Rows)>,
    filter: Filter,
    proof: Option<Proof>,
    choice: Option<Box<Choice>>,
    operation: Option<Pending>,
    sample: Option<Sample>,
    result: Option<(&'static str, bool)>,
    live: bool,
    last_refresh: Option<Instant>,
}
impl Activity {
    #[cfg(not(feature = "preview"))]
    pub(crate) fn illustration(&mut self, i: usize) {
        self.discard_snapshot();
        self.tab = [Tab::Connections, Tab::Journal, Tab::Logs, Tab::Frames][i % 4];
        if self.tab == Tab::Journal {
            // Deterministic, synthetic data for the production offscreen comparison.
            self.last_start = Some(LastStart {
                time: Clock(12, 34, 56, 789),
                issue: crate::tunnel::issue_summary(
                    "River 网卡接口行未在期限内可读。 [R1|8000|81|1|80|0|0|0|2]",
                ),
                recovered: i >= 4,
            });
        }
    }
    pub(crate) fn wants_totals(&self) -> bool {
        self.tab == Tab::Connections
    }
    pub(crate) fn discard_snapshot(&mut self) {
        self.data = None;
        self.pending = None;
        self.proof = None;
        self.choice = None;
        self.operation = None;
        self.sample = None;
        self.result = None;
        self.live = false;
        self.last_refresh = None;
        self.filter = Filter::default();
    }
    fn begin(&mut self) -> (u64, Weak<()>) {
        self.begin_with(false)
    }
    fn begin_with(&mut self, keep_view: bool) -> (u64, Weak<()>) {
        if !keep_view {
            self.data = None;
            self.proof = None;
            self.filter.matched.clear();
        }
        self.choice = None;
        self.result = None;
        self.sequence = self.sequence.wrapping_add(1);
        let owner = self.pending.insert(Arc::new(()));
        (self.sequence, Arc::downgrade(owner))
    }
    pub(crate) fn accept(&mut self, id: u64, reply: Result<Snapshot, &'static str>) {
        if self.sequence != id || self.pending.take().is_none() {
            return;
        }
        self.last_refresh = Some(Instant::now());
        match reply {
            Ok(data) => {
                self.proof = data.proof;
                self.filter.apply(&data.connections.top);
                self.data = Some((Clock::now(), data.connections));
            }
            Err(reason) => {
                self.live = false;
                self.result = Some((reason, true));
                self.record("连接快照读取失败", true);
            }
        }
    }
    pub(crate) fn record(&mut self, label: &'static str, problem: bool) {
        if self.history.len() == HISTORY {
            self.history.pop_back();
        }
        self.history.push_front(Entry {
            time: Clock::now(),
            label,
            problem,
        });
    }
    pub(crate) fn observe(&mut self, event: &Event, mode: &str, _requested_tun: bool) {
        let (label, problem) = match event {
            Event::Ready(_, _, tun) => {
                if *tun {
                    if let Some(failure) = self.last_start.as_mut() {
                        failure.recovered = true;
                    }
                } else if let Some(failure) = self.last_local.as_mut() {
                    failure.recovered = true;
                }
                self.discard_snapshot();
                (
                    if *tun {
                        "TUN 内核已启动"
                    } else {
                        "本地代理内核已启动"
                    },
                    false,
                )
            }
            Event::Reloaded(_, _) => {
                self.discard_snapshot();
                ("配置已热重载", false)
            }
            Event::ConnectionsClosed => {
                self.data = None;
                self.proof = None;
                self.choice = None;
                self.filter.matched.clear();
                self.result = Some(("已断开全部活动连接。", false));
                ("已断开全部连接", false)
            }
            Event::CacheFlushed(_) => ("已清理内核 DNS / Fake-IP 缓存", false),
            Event::ProxyGuarded => ("代理守卫已恢复系统代理", false),
            Event::Stopped(_) => {
                self.discard_snapshot();
                ("内核已停止", false)
            }
            Event::Mode(name) if name != mode => {
                // A tray command can complete between two GUI frames.
                // Invalidate stale confirmation, retained rows and samples here.
                self.discard_snapshot();
                match name.as_str() {
                    "global" => ("切换到全局模式", false),
                    "direct" => ("切换到直连模式", false),
                    "rule" => ("切换到规则模式", false),
                    _ => ("路由模式已更改", false),
                }
            }
            Event::Proxy(ProxyState::On) => ("系统代理已开启", false),
            Event::Proxy(ProxyState::Off) => ("系统代理已关闭", false),
            Event::Proxy(ProxyState::RestorePending) => ("系统代理待恢复", true),
            Event::Archive(Ok(crate::archive::Outcome::Written(_))) => ("已写入加密备份", false),
            Event::Archive(Ok(crate::archive::Outcome::Read(_))) => ("已读取加密备份", false),
            Event::Archive(Ok(crate::archive::Outcome::Reviewed(_))) => ("已读取备份，等待核对", false),
            Event::Archive(Err(_)) => ("加密备份或恢复失败", true),
            Event::Offline(Ok(_)) => ("离线副本校验通过", false),
            Event::Offline(Err(_)) => ("离线副本校验失败", true),
            Event::Automatic(_, Ok(_)) => ("定时下载已完成", false),
            Event::Automatic(_, Err(_)) => ("定时下载失败", true),
            Event::Compiled(_, _, Ok(_)) => ("扩展处理完成", false),
            Event::Compiled(_, _, Err(_)) => ("扩展处理失败", true),
            Event::Imported(Ok(_)) => ("已读取配置内容", false),
            Event::Imported(Err(_)) => ("读取或更新配置失败", true),
            // Only a completed command can end its own request. A periodic
            // poll may independently report an error while one is in flight.
            Event::Done if self.pending.take().is_some() => {
                self.result = Some(("未能读取本机连接，请确认内核状态。", true));
                ("连接快照读取失败", true)
            }
            Event::Done if self.operation.as_ref().is_some_and(|op| !op.reading) => {
                self.operation = None;
                self.result = Some(("未收到操作结果，请检查当前内核状态。", true));
                ("本次请求未完成", true)
            }
            Event::StartCancelled => ("已取消本次 TUN 启动", false),
            Event::StartFailed(true, _) | Event::TunRetry => {
                let message = match event {
                    Event::StartFailed(_, message) => message.as_str(),
                    _ => crate::engine::TUN_CONFIRMED_OFF,
                };
                let issue = crate::tunnel::issue_summary(message);
                self.last_start = Some(LastStart {
                    time: Clock::now(),
                    issue,
                    recovered: false,
                });
                (issue.label, true)
            }
            Event::StartFailed(false, message) => {
                let issue = local_issue(message);
                self.last_local = Some(LastLocal {
                    time: Clock::now(),
                    issue,
                    recovered: false,
                });
                (issue.label, true)
            }
            Event::StartIncomplete(_, true) => ("内核已启动，未能读取策略组", true),
            Event::StartIncomplete(_, false) => ("内核已启动，部分状态待确认", true),
            Event::Error(_) => ("内核或代理操作未完成", true),
            _ => return,
        };
        self.record(label, problem);
    }
}

impl River {
    fn log_sample_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            head(ui, "内核日志采样");
            if !self.running {
                dim(ui, p, "内核启动后可按需采样警告和错误日志。");
                return;
            }
            if self.tun {
                if !self.tun_caps.diagnostics {
                    dim(
                        ui,
                        p,
                        "当前 TUN 授权未开放日志采样。升级至 RiverTun v2 并启用 allow_diagnostics 后可用。",
                    );
                    return;
                }
                dim(
                    ui,
                    p,
                    "通过 v2 TUN 服务采样接下来 2.5 秒的脱敏警告与错误（仅分类与原因，不含日志原文）。",
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.busy && !self.tun_log_loading, button("采样 2.5 秒", p, true))
                        .clicked()
                    {
                        self.tun_log_loading = true;
                        self.tun_log_sample = None;
                        self.command(Command::TunLogSample);
                    }
                    if self.tun_log_loading {
                        ui.spinner();
                        dim(ui, p, "正在等待服务返回脱敏日志…");
                    } else if self.tun_log_sample.is_some()
                        && ui.add(button("清空结果", p, false)).clicked()
                    {
                        self.tun_log_sample = None;
                    }
                });
                if let Some(res) = &self.tun_log_sample {
                    ui.separator();
                    match res {
                        Err(e) => {
                            ui.colored_label(p.error, e);
                        }
                        Ok((events, skipped, capped, no_headers)) => {
                            if *no_headers {
                                dim(ui, p, "采样期间未收到响应头，可能暂无新日志。");
                            } else if events.is_empty() && *skipped == 0 {
                                dim(ui, p, "这次采样没有收到新的警告或错误。");
                            } else {
                                dim(
                                    ui,
                                    p,
                                    format!(
                                        "按接收顺序显示 {} 条，跳过 {} 条无法识别或不完整的记录。{}",
                                        events.len(),
                                        skipped,
                                        if *capped { "已达到采样上限。" } else { "" }
                                    ),
                                );
                                ScrollArea::vertical().id_salt("tun_log_sample").show_rows(
                                    ui,
                                    25.,
                                    events.len(),
                                    |ui, range| {
                                        for index in range {
                                            let (level, category, reason) = &events[index];
                                            ui.horizontal(|ui| {
                                                cut(ui, &format!("{:02}", index + 1), 45., false);
                                                cut(ui, level, 65., false);
                                                cut(ui, category, 110., false);
                                                cut(ui, reason, ui.available_width(), false);
                                            });
                                        }
                                    },
                                );
                            }
                        }
                    }
                }
                return;
            }
            dim(ui, p, "手动读取接下来 3 秒的警告和错误，最多 32 条。只显示分类和常见原因，不保留日志原文。");
            let pending = self.activity.operation.is_some();
            let ending = !pending && operations::is_reading();
            ui.horizontal(|ui| {
                if ui.add_enabled(!self.busy && !pending && !ending, button("采样 3 秒", p, true)).clicked() {
                    self.sample_once();
                }
                if pending {
                    if ui.add(button("取消采样", p, false)).clicked() {
                        self.activity.discard_snapshot();
                    } else {
                        dim(ui, p, "正在等待新日志…");
                    }
                } else if ending {
                    dim(ui, p, "上次采样正在结束…");
                } else if (self.activity.sample.is_some() || self.activity.result.is_some())
                    && ui.add(button("清空结果", p, false)).clicked()
                {
                    self.activity.discard_snapshot();
                }
            });
            if let Some((label, _)) = self.activity.result {
                ui.colored_label(p.error, label);
            }
            let Some(sample) = &self.activity.sample else { return };
            ui.separator();
            if sample.no_headers {
                dim(ui, p, "采样期间未收到响应头，可能暂无新日志，也可能内核未响应。");
                return;
            }
            if sample.events.is_empty() && sample.skipped == 0 {
                dim(ui, p, "这次采样没有收到新的警告或错误。");
                return;
            }
            dim(ui, p, format!(
                "按接收顺序显示 {} 条，跳过 {} 条无法识别或不完整的记录。{}",
                sample.events.len(), sample.skipped,
                if sample.capped { "已达到采样上限。" } else { "" }
            ));
            ScrollArea::vertical().id_salt("core_log_sample").show_rows(
                ui, 25., sample.events.len(), |ui, range| {
                    for index in range {
                        let event = &sample.events[index];
                        ui.horizontal(|ui| {
                            cut(ui, &format!("{:02}", index + 1), 45., false);
                            cut(ui, event.level, 65., false);
                            cut(ui, event.category, 110., false);
                            cut(ui, event.reason, ui.available_width(), false);
                        });
                    }
                }
            );
        });
    }

    fn confirm_connection(&mut self, ui: &mut Ui) {
        if !self.running || self.tun || self.park || self.busy || self.dialog.is_some() {
            self.activity.choice = None;
            return;
        }
        let Some(choice) = self.activity.choice.as_ref() else {
            return;
        };
        let delay = choice.confirm_delay();
        if !delay.is_zero() {
            ui.ctx().request_repaint_after(delay);
        }
        let p = self.p;
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::new("single_disconnect"))
            .frame(
                card(p)
                    .inner_margin(24)
                    .shadow(ui.ctx().style().visuals.window_shadow),
            )
            .show(ui.ctx(), |ui| {
                ui.set_width((ui.ctx().screen_rect().width() - 85.).clamp(255., 465.));
                head(ui, "断开这条连接？");
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("#{}  {}", choice.number, choice.target)).strong(),
                    )
                    .wrap(),
                );
                dim(
                    ui,
                    p,
                    format!(
                        "{}   {}   {}   下载 {}   上传 {}",
                        choice.stamp,
                        choice.protocol,
                        choice.rule,
                        fmt_bytes(choice.down),
                        fmt_bytes(choice.up)
                    ),
                );
                ui.label("这条连接正在传输的数据将中断，应用可能自动重连。请求发出后无法撤回。");
                if !choice.fresh() {
                    ui.colored_label(p.error, "快照已超过 60 秒，请取消并刷新。");
                }
                ui.horizontal(|ui| {
                    cancel = ui.add(button("取消", p, false)).clicked();
                    confirm = ui
                        .add_enabled(
                            delay.is_zero() && choice.fresh(),
                            button("仅断开此条", p, true),
                        )
                        .clicked();
                });
            });
        if cancel || modal.should_close() {
            self.activity.choice = None;
        } else if confirm {
            self.confirm_one();
        }
    }

    pub(crate) fn activity_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            for (tab, label) in [
                (Tab::Connections, "连接"),
                (Tab::Journal, "运行记录"),
                (Tab::Logs, "内核日志"),
                (Tab::Frames, "前台诊断"),
            ] {
                let active = self.activity.tab == tab;
                if ui.add(opt(label, p, active)).clicked() && !active {
                    self.activity.discard_snapshot();
                    self.activity.tab = tab;
                }
            }
        });
        ui.add_space(9.);
        if self.activity.tab == Tab::Frames {
            self.frame_stats.show(ui, p);
            return;
        }
        if self.activity.tab == Tab::Logs {
            self.log_sample_page(ui);
            return;
        }
        if self.activity.tab == Tab::Journal {
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                head(ui, "本次运行");
                dim(
                    ui,
                    p,
                    "保留最近 32 条事件，以及普通代理和 TUN 各自最近一次启动失败。退出后清除，不记录地址、订阅或错误原文。",
                );
                if let Some(last) = &self.activity.last_local {
                    ui.separator();
                    let text = last.text();
                    let mut clear = false;
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("最近一次普通代理启动失败");
                        if ui.add(button("复制普通代理诊断", p, false)).clicked() {
                            ui.ctx().copy_text(text.clone());
                        }
                        clear = ui.add(button("清除普通代理诊断", p, false)).clicked();
                    });
                    ui.label(text);
                    if clear {
                        self.activity.last_local = None;
                    }
                }
                if let Some(last) = &self.activity.last_start {
                    ui.separator();
                    let text = last.text();
                    let mut clear = false;
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("最近一次 TUN 启动失败");
                        if ui.add(button("复制诊断", p, false)).clicked() {
                            ui.ctx().copy_text(text.clone());
                        }
                        clear = ui.add(button("清除诊断", p, false)).clicked();
                    });
                    ui.label(text);
                    if clear {
                        self.activity.last_start = None;
                    }
                }
                ui.separator();
                if self.activity.history.is_empty() {
                    ui.add_space(12.);
                    dim(
                        ui,
                        p,
                        "暂无事件。启动内核、切换模式或更新订阅后，可以在这里查看。",
                    );
                    return;
                }
                ScrollArea::vertical().id_salt("event_list").show(ui, |ui| {
                    for entry in &self.activity.history {
                        ui.horizontal(|ui| {
                            ui.set_min_height(29.);
                            ui.label(RichText::new(entry.time.to_string()).size(13.).color(p.dim));
                            ui.add_space(12.);
                            ui.colored_label(
                                if entry.problem { p.error } else { p.active },
                                if entry.problem { "注意" } else { "信息" },
                            );
                            ui.add_space(8.);
                            ui.label(entry.label);
                        });
                    }
                });
            });
            return;
        }
        card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.columns(3, |cols| {
                for (col, (title, value)) in cols.iter_mut().zip([
                    ("活动连接", self.traffic.connections.to_string()),
                    ("累计下载", fmt_bytes(self.traffic.down)),
                    ("累计上传", fmt_bytes(self.traffic.up)),
                ]) {
                    dim(col, p, title);
                    col.label(
                        RichText::new(if self.running && self.has_core_sample() {
                            value
                        } else {
                            "—".to_owned()
                        })
                        .size(21.)
                        .strong(),
                    );
                }
            });
        });
        ui.add_space(9.);
        let mut request = false;
        let mut keep_view = false;
        let mut close_all = false;
        let mut selected = None;
        card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !self.running {
                head(ui, "内核未启动");
                dim(
                    ui,
                    p,
                    "启动内核后可查看连接统计。运行记录会保留至本次退出。",
                );
                return;
            }
            if self.tun && !self.tun_caps.diagnostics {
                head(ui, "TUN 连接统计");
                dim(
                    ui,
                    p,
                    if self.tun_caps.close_all {
                        "当前 v2 TUN 授权未开放连接详情诊断（可启用 allow_diagnostics 开启），支持一键断开全部连接。"
                    } else {
                        "按需服务仅提供连接数与累计流量。升级至 v2 授权并开启 allow_diagnostics 后可查看连接详情。"
                    },
                );
                if self.tun_caps.close_all
                    && ui
                        .add_enabled(!self.busy, button("断开全部", p, false))
                        .clicked()
                {
                    close_all = true;
                }
                return;
            }
            let tun_diag = self.tun;
            ui.horizontal(|ui| {
                head(
                    ui,
                    if tun_diag {
                        if self.activity.live {
                            "TUN 实时连接（只读）"
                        } else {
                            "TUN 连接快照（只读）"
                        }
                    } else if self.activity.live {
                        "本机实时连接"
                    } else {
                        "本机连接快照"
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if self.activity.pending.is_some() {
                        "读取中…"
                    } else if self.activity.data.is_some() {
                        "刷新快照"
                    } else {
                        "查看连接"
                    };
                    if ui
                        .add_enabled(
                            !self.busy
                                && self.activity.pending.is_none()
                                && self.activity.operation.is_none(),
                            button(label, p, true),
                        )
                        .clicked()
                    {
                        request = true;
                        keep_view = self.activity.data.is_some();
                    }
                    if ui
                        .add_enabled(
                            !self.busy && self.activity.operation.is_none(),
                            opt(
                                if self.activity.live {
                                    "实时刷新 · 开"
                                } else {
                                    "实时刷新"
                                },
                                p,
                                self.activity.live,
                            ),
                        )
                        .on_hover_text("开启后前台每 2 秒自动刷新连接列表，切页或收起窗口时自动停止。")
                        .clicked()
                    {
                        self.activity.live = !self.activity.live;
                        if self.activity.live && self.activity.pending.is_none() {
                            request = true;
                            keep_view = self.activity.data.is_some();
                        }
                    }
                    if self.can_close_all()
                        && ui
                            .add_enabled(
                                !self.busy
                                    && self.activity.pending.is_none()
                                    && self.activity.operation.is_none(),
                                button("断开全部", p, false),
                            )
                            .on_hover_text("立即关闭当前所有活动代理连接（不影响内核运行）。")
                            .clicked()
                    {
                        close_all = true;
                    }
                    if self.activity.data.is_some()
                        && ui.add(button("隐藏详情", p, false)).clicked()
                    {
                        self.activity.discard_snapshot();
                    }
                });
            });
            if self.activity.live
                && self.visible
                && !self.park
                && self.activity.choice.is_none()
                && self.activity.operation.is_none()
                && self.activity.pending.is_none()
                && !self.busy
            {
                let due = self
                    .activity
                    .last_refresh
                    .map_or(Duration::ZERO, |t| LIVE_INTERVAL.saturating_sub(t.elapsed()));
                if due.is_zero() {
                    request = true;
                    keep_view = self.activity.data.is_some();
                } else {
                    ui.ctx().request_repaint_after(due);
                }
            }
            if let Some((label, error)) = self.activity.result {
                ui.colored_label(if error { p.error } else { p.active }, label);
            }
            if self.activity.operation.is_some() {
                dim(ui, p, "正在核对连接并提交请求…");
                return;
            }
            let Some((stamp, rows)) = &self.activity.data else {
                dim(
                    ui,
                    p,
                    "按需读取或开启前台实时刷新，查看目标域名/IP、进程、出口链路、规则和流量。切页或收起窗口时自动停止并释放详情。",
                );
                return;
            };
            if rows.count == 0 {
                dim(ui, p, format!("{stamp}   未发现活动连接。"));
                return;
            }
            let f = &mut self.activity.filter;
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                let mut input = egui::TextEdit::singleline(&mut f.query)
                    .id(egui::Id::new("activity_filter"))
                    .desired_width(215.)
                    .char_limit(128)
                    .hint_text("筛选目标、进程、链路、协议或规则")
                    .show(ui);
                // A discarded filter may have contained a destination. Keep
                // cursor/IME state, but never retain its text for later undo.
                input.state.clear_undoer();
                changed |= input.response.changed();
                egui::ComboBox::from_id_salt("active_sort")
                    .selected_text(f.sort.label())
                    .show_ui(ui, |ui| {
                        for order in [Sort::Total, Sort::Down, Sort::Up, Sort::Target] {
                            changed |= ui
                                .selectable_value(&mut f.sort, order, order.label())
                                .changed();
                        }
                    });
                if ui
                    .add_enabled(
                        !f.query.is_empty() || f.sort != Sort::Total,
                        egui::Button::new("重置"),
                    )
                    .clicked()
                {
                    f.query.clear();
                    f.sort = Sort::Total;
                    changed = true;
                }
            });
            if changed {
                f.apply(&rows.top);
            }
            dim(
                ui,
                p,
                format!(
                    "{stamp}   共 {} 条，在双向流量前 {} 条中匹配 {} 条。",
                    rows.count,
                    rows.top.len(),
                    f.matched.len()
                ),
            );
            if f.matched.is_empty() {
                dim(ui, p, "没有匹配项，请修改筛选条件或刷新快照。");
                return;
            }
            ui.separator();
            let remaining = self
                .activity
                .proof
                .as_ref()
                .map(Proof::remaining)
                .unwrap_or_default();
            let fresh = !remaining.is_zero();
            if fresh {
                // One expiry event, not a timer for every row or every second.
                ui.ctx().request_repaint_after(remaining);
            } else if tun_diag {
                dim(
                    ui,
                    p,
                    "v2 TUN 诊断快照仅供查看，可使用上方「断开全部」按钮清理连接。",
                );
            } else {
                dim(ui, p, "快照已超过 60 秒，仅供查看。刷新后方可断开。");
            }
            let avail = ui.available_width();
            let show_extra = avail > 760.;
            let target = if show_extra {
                (avail - 548.).max(95.)
            } else {
                (avail - 402.).max(75.)
            };
            let mut columns = |ui: &mut Ui, fields: [&str; 7], entry: Option<(usize, &Row)>| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    ui.spacing_mut().interact_size.y = 25.;
                    ui.spacing_mut().button_padding = egui::vec2(6., 2.);
                    if show_extra {
                        for (value, width) in fields
                            .into_iter()
                            .zip([target, 74., 42., 72., 76., 74., 74.])
                        {
                            cut(ui, value, width, false);
                        }
                    } else {
                        for (value, width) in [fields[0], fields[2], fields[3], fields[5], fields[6]]
                            .into_iter()
                            .zip([target, 46., 76., 82., 82.])
                        {
                            cut(ui, value, width, false);
                        }
                    }
                    if let Some((index, row)) = entry {
                        let valid = rows.can_choose(row);
                        let control = egui::Button::new(RichText::new("断开…").size(13.))
                            .min_size(egui::vec2(62., 25.));
                        let trigger = ui
                            .push_id((self.activity.sequence, index), |ui| {
                                ui.add_enabled(!self.busy && valid && fresh, control)
                            })
                            .inner;
                        if trigger.clicked() {
                            selected = Some(index);
                        } else if !valid {
                            trigger.on_disabled_hover_text(
                                "缺少有效的唯一标识、开始时间、协议或目标，仅供查看。",
                            );
                        } else if !fresh {
                            trigger.on_disabled_hover_text("快照已超过 60 秒，请刷新后再试。");
                        }
                    } else {
                        cut(ui, "操作", 62., false);
                    }
                });
            };
            columns(
                ui,
                ["编号 · 目标", "进程", "协议", "规则", "出口", "下载", "上传"],
                None,
            );
            ui.separator();
            ScrollArea::vertical().id_salt("active_list").show_rows(
                ui,
                25.,
                f.matched.len(),
                |ui, range| {
                    for &index in &f.matched[range] {
                        let item = &rows.top[index];
                        columns(
                            ui,
                            [
                                &format!("#{}  {}", index + 1, item.target),
                                &item.process,
                                item.protocol,
                                &item.rule,
                                &item.chain,
                                &fmt_bytes(item.down),
                                &fmt_bytes(item.up),
                            ],
                            Some((index, item)),
                        );
                    }
                },
            );
        });
        if close_all {
            self.command(Command::CloseAllConnections);
        } else if request {
            let (id, owner) = self.activity.begin_with(keep_view);
            self.command(Command::Connections(id, owner));
            if !self.busy {
                self.activity.discard_snapshot();
                self.activity.result = Some(("后台任务不可用，请稍后再试。", true));
            }
        } else if let Some(index) = selected {
            self.activity.choose(index);
            ui.ctx().request_repaint();
        } else {
            self.confirm_connection(ui);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn snapshot(items: Value) -> Snapshot {
        serde_json::from_value(json!({"connections":items})).unwrap()
    }
    fn row(name: &str, down: u64, up: u64) -> Value {
        json!({"metadata":{"network":"TCP","host":name,"destinationPort":"443"},
            "download":down,"upload":up,"rule":"RuleSet"})
    }
    #[test]
    fn filter_sort_equal_keys_are_stable_and_clear_when_hidden() {
        let r = |t: &str, u, d| Row {
            id: None,
            start: None,
            target: t.to_string(),
            protocol: "TCP",
            rule: "Domain".into(),
            process: "—".into(),
            chain: "—".into(),
            up: u,
            down: d,
        };
        let rows = [
            r("b.test", u64::MAX, 5),
            r("a.test", 7, 6),
            r("a.test", 7, 3),
            r("else", 0, 5),
        ];
        let mut a = Activity::default();
        a.filter.query = " TESt ".into();
        for (sort, expected) in [
            (Sort::Total, [0, 1, 2]),
            (Sort::Up, [0, 1, 2]),
            (Sort::Down, [1, 0, 2]),
            (Sort::Target, [1, 2, 0]),
        ] {
            a.filter.sort = sort;
            a.filter.apply(&rows);
            assert_eq!(a.filter.matched, expected);
        }
        a.filter.query = "tcp".into();
        a.filter.apply(&rows);
        assert_eq!(a.filter.matched, [1, 2, 0, 3]);
        a.discard_snapshot();
        assert!(a.filter.matched.is_empty() && a.filter.query.is_empty());
    }
    #[test]
    fn stable_largest_totals_use_both_directions_and_no_overflow() {
        let mut values = vec![row("first", 10, 0), row("second", 0, 10), row("tiny", 0, 1)];
        values.extend((0..LIMIT).map(|n| row(&format!("r{n}"), 3, 1)));
        values.push(row("huge", u64::MAX, 1));
        values.push(row("bigger", u64::MAX, 2));
        let data = snapshot(Value::Array(values)).connections;
        assert_eq!((data.count, data.top.len()), (LIMIT + 5, LIMIT));
        let targets: Vec<_> = data.top.iter().map(|x| x.target.as_str()).collect();
        assert_eq!(
            &targets[..4],
            ["bigger:443", "huge:443", "first:443", "second:443"]
        );
        assert_eq!(targets[LIMIT - 1], "r123:443");
    }
    #[test]
    fn accepts_empty_and_both_port_encodings() {
        let host_ipv6 = snapshot(
            json!([{"metadata":{"host":"2001:db8::1","destinationIP":"","destinationPort":443}}]),
        );
        assert_eq!(host_ipv6.connections.top[0].target, "[2001:db8::1]:443");
        for v in [Value::Null, json!([])] {
            assert_eq!(snapshot(v).connections.count, 0);
        }
        let s = snapshot(
            json!([{"metadata":{"network":"uDp","destinationIP":"::1","destinationPort":53}},
          {"metadata":{"network":"tcp","destinationIP":"127.0.0.1","destinationPort":"1080"}}]),
        );
        assert!(s.has_loopback_port(1080));
        assert_eq!(s.connections.top[0].target, "[::1]:53");
        assert_eq!(s.connections.top[0].protocol, "UDP");
        for s in [
            r#"{}"#,
            r#"{"connections":7}"#,
            r#"{"connections":[{"upload":-1}]}"#,
        ] {
            assert!(serde_json::from_str::<Snapshot>(s).is_err());
        }
    }
    #[test]
    fn private_fields_and_invalid_targets_do_not_reach_the_view() {
        let s = snapshot(json!([{"id":"SECRET","rule":"bad=SECRET",
            "metadata":{"host":"https://user:SECRET@test","processPath":"SECRET",
                "destinationPort":"SECRET","destinationIP":"SECRET"},
            "chains":["SECRET"],"rulePayload":"SECRET"}]));
        assert_eq!(s.connections.top[0].target, "未提供");
        assert!(!format!("{s:?}").contains("SECRET"));
    }
    #[test]
    fn late_results_do_not_restore_hidden_connections() {
        let mut a = Activity::default();
        let (first, _) = a.begin();
        a.discard_snapshot();
        a.accept(first, Ok(snapshot(Value::Null)));
        assert!(a.data.is_none());
        let (second, _) = a.begin();
        a.accept(first, Ok(snapshot(Value::Null)));
        assert!(a.pending.is_some() && a.sequence == second);
        a.accept(second, Ok(snapshot(Value::Null)));
        assert!(a.data.is_some());
        a.observe(&Event::Stopped(ProxyState::Off), "rule", false);
        assert!(a.pending.is_none() && a.data.is_none());
    }
    #[test]
    fn log_has_no_raw_errors_or_sampling_noise() {
        let mut a = Activity::default();
        a.observe(&Event::Mode("rule".into()), "rule", false);
        a.observe(
            &Event::Traffic(Default::default(), std::time::Instant::now(), 0),
            "rule",
            false,
        );
        assert!(a.history.is_empty());
        for _ in 0..64 {
            a.observe(&Event::Error("SECRET".into()), "rule", false);
        }
        a.observe(
            &Event::Ready("SECRET".into(), "rule".into(), true),
            "rule",
            false,
        );
        assert_eq!(a.history.len(), HISTORY);
        assert!(a.history[0].label.contains("TUN"));
        assert!(a.history.iter().all(|e| !e.label.contains("SECRET")));
    }
}
