//! One HTTP/1.1 message per already verified pipe connection. No redirects,
//! authentication, address selection, connection reuse or automatic retries.

use anyhow::{anyhow, ensure, Result};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, time::Instant};

const LIMIT: usize = 256 * 1024;
const HEAD_LIMIT: usize = 16 * 1024;
const GET: &[u8] = b"GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

pub(super) trait Exchange {
    /// Send once and read one complete, bounded reply under the same deadline.
    fn exchange(&mut self, request: &[u8], deadline: Instant) -> Result<Vec<u8>>;
}

#[derive(Clone)]
pub(super) struct Snapshot {
    pub(super) enabled: bool,
    pub(super) mixed_port: u16,
    pub(super) device: String,
    pub(super) auto_route: bool,
    config_digest: String,
    enabled_variants: Vec<String>,
}

impl Snapshot {
    /// The caller checks the expected switch state separately.
    pub(super) fn same_config(&self, other: &Self) -> bool {
        self.config_digest == other.config_digest
    }

    /// Only the initial enabled-to-disabled transition may reveal defaults.
    /// Subsequent reads of either state must use its exact pinned digest.
    pub(super) fn matches_disabled(&self, off: &Self) -> bool {
        self.enabled
            && !off.enabled
            && (self.same_config(off) || off.enabled_variants.contains(&self.config_digest))
    }
}

pub(super) fn inspect(peer: &mut impl Exchange, deadline: Instant) -> Result<Snapshot> {
    let body = once(peer, GET, deadline, Reply::Config)?;
    let state = snapshot(&body).ok_or_else(|| anyhow!("外部内核配置不符合安全接管条件"))?;
    ensure!(Instant::now() < deadline, "读取外部内核配置超时");
    Ok(state)
}

pub(super) fn set_tun(peer: &mut impl Exchange, enabled: bool, deadline: Instant) -> Result<()> {
    let body = if enabled {
        r#"{"tun":{"enable":true}}"#
    } else {
        r#"{"tun":{"enable":false}}"#
    };
    let request = format!(
        "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    // An acknowledgement alone does not prove the requested state. The
    // transition owner must inspect it again on a fresh verified connection.
    once(peer, request.as_bytes(), deadline, Reply::NoContent)?;
    Ok(())
}

enum Reply {
    Config,
    NoContent,
}

fn once(
    peer: &mut impl Exchange,
    request: &[u8],
    deadline: Instant,
    expected: Reply,
) -> Result<Vec<u8>> {
    ensure!(Instant::now() < deadline, "外部内核控制请求已超时");
    let raw = peer
        .exchange(request, deadline)
        .map_err(|_| anyhow!("无法确认外部内核控制请求的结果"))?;
    ensure!(Instant::now() < deadline, "外部内核控制请求已超时");
    let body = response(&raw, expected).ok_or_else(|| anyhow!("外部内核控制响应无效"))?;
    ensure!(Instant::now() < deadline, "外部内核控制请求已超时");
    Ok(body)
}

// A narrow profile of the Go controller's HTTP output. Require a self-delimiting
// reply so an EOF after a partial write can never stand in for a length.
fn response(mut raw: &[u8], expected: Reply) -> Option<Vec<u8>> {
    let wire_len = raw.len();
    if wire_len > LIMIT {
        return None;
    }
    let status = line(&mut raw)?;
    let prefix = match expected {
        Reply::Config => b"HTTP/1.1 200 ",
        Reply::NoContent => b"HTTP/1.1 204 ",
    };
    if !status.starts_with(prefix) {
        return None;
    }

    let mut fields = BTreeMap::new();
    loop {
        let field = line(&mut raw)?;
        if wire_len - raw.len() > HEAD_LIMIT {
            return None;
        }
        if field.is_empty() {
            break;
        }
        let colon = field.iter().position(|&b| b == b':')?;
        let name = &field[..colon];
        if name.is_empty()
            || !name
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let name = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
        match name.as_str() {
            "trailer" | "upgrade" | "content-range" => return None,
            "content-length" | "transfer-encoding" | "content-type" | "content-encoding"
            | "connection" => {
                let value = std::str::from_utf8(&field[colon + 1..]).ok()?;
                if fields
                    .insert(name, value.trim_matches([' ', '\t']))
                    .is_some()
                {
                    return None;
                }
            }
            _ => {}
        }
    }
    let get = |key: &str| fields.get(key).copied();
    if get("connection").is_some_and(|s| !s.eq_ignore_ascii_case("close"))
        || get("content-encoding").is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
    {
        return None;
    }
    let length = get("content-length");
    let transfer = get("transfer-encoding");
    if matches!(expected, Reply::NoContent) {
        return (length.is_none() && transfer.is_none() && raw.is_empty()).then(Vec::new);
    }
    if !is_json(get("content-type")?) {
        return None;
    }
    match (length, transfer) {
        (Some(n), None) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            (n.parse::<usize>().ok()? == raw.len()).then(|| raw.to_vec())
        }
        (None, Some(t)) if t.eq_ignore_ascii_case("chunked") => chunks(raw),
        _ => None,
    }
}

fn is_json(media: &str) -> bool {
    let Some((kind, param)) = media.split_once(';') else {
        return media.eq_ignore_ascii_case("application/json");
    };
    kind.trim_end_matches([' ', '\t'])
        .eq_ignore_ascii_case("application/json")
        && matches!(
            param
                .trim_start_matches([' ', '\t'])
                .to_ascii_lowercase()
                .as_str(),
            "charset=utf-8" | "charset=\"utf-8\""
        )
}

// Only CRLF can end a line. Reject bare CR/LF, NUL and other controls.
fn line<'a>(raw: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = raw.iter().position(|&b| b == b'\n')?;
    let value = raw[..end].strip_suffix(b"\r")?;
    if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return None;
    }
    *raw = &raw[end + 1..];
    Some(value)
}

// The controller does not send extensions or trailers. Bound the whole wire
// response, including the framing, and never allocate from a declared size.
fn chunks(mut raw: &[u8]) -> Option<Vec<u8>> {
    let mut json = Vec::new();
    loop {
        let hex = line(&mut raw)?;
        if hex.is_empty() || hex.len() > 16 || !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let size = usize::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
        if size == 0 {
            return (raw == b"\r\n").then_some(json);
        }
        let data = raw.get(..size)?;
        raw = raw[size..].strip_prefix(b"\r\n")?;
        json.extend_from_slice(data);
    }
}

fn digest(config: &mut Value) -> Option<String> {
    // Ignore object key order at every depth, but preserve array order.
    config.sort_all_objects();
    let canonical = serde_json::to_vec(config).ok()?;
    crate::core_pin::sha256(canonical.as_slice()).ok()
}

fn snapshot(json: &[u8]) -> Option<Snapshot> {
    let Unique(mut config) = serde_json::from_slice(json).ok()?;
    // A PATCH also recreates these special listeners. Do not touch a
    // controller with either listener configured or a malformed field.
    for field in ["ss-config", "vmess-config"] {
        if config.get(field).is_some_and(|v| v.as_str() != Some("")) {
            return None;
        }
    }
    let mixed_port = u16::try_from(config.get("mixed-port")?.as_u64()?).ok()?;
    let tun = config.get_mut("tun")?.as_object_mut()?;
    let enabled = tun.remove("enable")?.as_bool()?;
    let device = tun.get("device")?.as_str()?;
    if device.len() > 256 || device.chars().any(char::is_control) {
        return None;
    }
    let device = device.to_owned();
    let auto_route = tun.get("auto-route")?.as_bool()?;
    let default_device = !enabled
        && device.is_empty()
        && tun.get("file-descriptor").and_then(Value::as_u64) == Some(0);
    let default_gso = !enabled && !tun.contains_key("gso-max-size");

    // Keep the exact digest (minus /tun/enable) before projecting the stopped
    // configuration to the values returned by Mihomo's running listener.
    // Store only digests, never the response or its authentication settings.
    let config_digest = digest(&mut config)?;
    let mut enabled_variants = Vec::new();
    if default_device {
        config["tun"]["device"] = Value::from("Meta");
        enabled_variants.push(digest(&mut config)?);
    }
    if default_gso {
        config["tun"]["gso-max-size"] = Value::from(65_536u32);
        enabled_variants.push(digest(&mut config)?);
        if default_device {
            // Also allow the GSO default by itself.
            config["tun"]["device"] = Value::from("");
            enabled_variants.push(digest(&mut config)?);
        }
    }
    Some(Snapshot {
        enabled,
        mixed_port,
        device,
        auto_route,
        config_digest,
        enabled_variants,
    })
}

// Value's default map deserializer would silently overwrite duplicate keys.
// Check decoded names at every depth, including escaped spelling variants.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some((key, Unique(value))) = map.next_entry::<String, Unique>()? {
            if object.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Unique(Value::Object(object)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        let mut values = Vec::new();
        while let Some(Unique(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(Unique(Value::Array(values)))
    }

    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }

    fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }

    fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
}

#[cfg(not(feature = "preview"))]
fn check_disabled_defaults() -> Result<()> {
    use serde_json::json;

    let read = |value: &Value| -> Result<Snapshot> {
        snapshot(&serde_json::to_vec(value)?).ok_or_else(|| anyhow!("默认字段自检样本无效"))
    };
    // A stopped v1.19.35 listener exposes the configured device and omits
    // the zero GSO size. The running listener fills in both defaults.
    let off = json!({
        "mixed-port": 7897, "mode": "rule", "authentication": ["synthetic"],
        "ss-config": "", "vmess-config": "",
        "tun": {
            "enable": false, "device": "", "file-descriptor": 0,
            "auto-route": true, "strict-route": true, "stack": "mixed",
            "dns-hijack": ["any:53"], "dns-mode": ""
        }
    });
    let mut on = off.clone();
    on["tun"]["enable"] = json!(true);
    on["tun"]["device"] = json!("Meta");
    on["tun"]["gso-max-size"] = json!(65536);
    let original = read(&on)?;
    let disabled = read(&off)?;
    let mut exact = on.clone();
    exact["tun"]["enable"] = json!(false);
    let unchanged = read(&exact)?;
    ensure!(
        original.same_config(&unchanged)
            && original.matches_disabled(&unchanged)
            && !original.matches_disabled(&original)
            && !unchanged.matches_disabled(&unchanged)
            && !unchanged.matches_disabled(&original),
        "关闭态比较方向错误"
    );
    let mut explicit_device = off.clone();
    explicit_device["tun"]["device"] = json!("Meta");
    let mut explicit_size = off.clone();
    explicit_size["tun"]["gso-max-size"] = json!(65536);
    for candidate in [&off, &explicit_device, &explicit_size] {
        let stopped = read(candidate)?;
        ensure!(
            original.matches_disabled(&stopped) && !original.same_config(&stopped),
            "未正确区分关闭态默认值和原始配置"
        );
        let mut restarted = (*candidate).clone();
        restarted["tun"]["enable"] = json!(true);
        let restarted = read(&restarted)?;
        ensure!(
            !original.same_config(&restarted) && !original.matches_disabled(&restarted),
            "重启后误接受了未还原的默认字段"
        );
    }
    ensure!(
        !disabled.same_config(&read(&explicit_device)?)
            && !disabled.same_config(&read(&explicit_size)?)
            && original.same_config(&read(&on)?),
        "关闭态或重启态的精确比较失效"
    );

    for fd in [
        None,
        Some(json!(1)),
        Some(json!(-1)),
        Some(json!("0")),
        Some(json!(0.0)),
        Some(json!(false)),
        Some(Value::Null),
    ] {
        let mut left = on.clone();
        let mut right = off.clone();
        for doc in [&mut left, &mut right] {
            let tun = doc["tun"]
                .as_object_mut()
                .ok_or_else(|| anyhow!("自检样本缺少 TUN"))?;
            if let Some(value) = &fd {
                tun.insert("file-descriptor".into(), value.clone());
            } else {
                tun.remove("file-descriptor");
            }
        }
        ensure!(
            !read(&left)?.matches_disabled(&read(&right)?),
            "空设备缺少明确的零描述符"
        );
    }
    for size in [
        json!(0),
        json!(65535),
        json!(65537),
        json!("65536"),
        json!(65536.0),
        Value::Null,
    ] {
        let mut left = on.clone();
        let mut right = off.clone();
        left["tun"]["gso-max-size"] = size.clone();
        right["tun"]["gso-max-size"] = size;
        ensure!(
            !read(&left)?.matches_disabled(&disabled) && !original.matches_disabled(&read(&right)?),
            "错误接受了非默认 GSO 大小"
        );
    }
    for (path, value) in [
        ("/authentication", json!(["changed"])),
        ("/mixed-port", json!(7898)),
        ("/mode", json!("direct")),
        ("/tun/device", json!("meta")),
        ("/tun/device", json!(" ")),
        ("/tun/dns-hijack", json!(["tcp://any:53"])),
        ("/tun/dns-mode", json!("invalid")),
        ("/tun/strict-route", json!(false)),
        ("/tun/auto-route", json!(false)),
    ] {
        let mut changed = off.clone();
        *changed
            .pointer_mut(path)
            .ok_or_else(|| anyhow!("自检样本缺少字段"))? = value;
        ensure!(
            !original.matches_disabled(&read(&changed)?),
            "默认字段掩盖了其他配置变化"
        );
    }
    let mut lower = on.clone();
    lower["tun"]["device"] = json!("meta");
    ensure!(
        !read(&lower)?.matches_disabled(&disabled),
        "错误忽略了默认设备名大小写"
    );
    for (name, value) in [("auto-redirect", json!(true)), ("mtu", json!(9000))] {
        let mut changed = off.clone();
        changed["tun"][name] = value;
        ensure!(
            !original.matches_disabled(&read(&changed)?),
            "错误接受了额外的 TUN 字段"
        );
    }
    Ok(())
}

#[cfg(not(feature = "preview"))]
pub(super) fn offline_check() -> Result<()> {
    use std::time::Duration;

    const CONFIG: &str = r#"{"mixed-port":7897,"tun":{"enable":true,"device":"Meta","auto-route":true},"ss-config":"","vmess-config":"","other":[{"x":1,"enable":true},null]}"#;
    const OFF: &str = r#"{"other":[{"enable":true,"x":1},null],"vmess-config":"","ss-config":"","tun":{"auto-route":true,"device":"Meta","enable":false},"mixed-port":7897}"#;
    const OK: &str = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
    const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
    const SECRET: &str = "synthetic-private-data";

    #[derive(Default)]
    struct Fake {
        reply: Option<Vec<u8>>,
        calls: Vec<(Vec<u8>, Instant)>,
    }

    impl Exchange for Fake {
        fn exchange(&mut self, request: &[u8], deadline: Instant) -> Result<Vec<u8>> {
            self.calls.push((request.to_vec(), deadline));
            self.reply.take().ok_or_else(|| anyhow!("{SECRET}"))
        }
    }

    check_disabled_defaults()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut peer = Fake::default();
    let fixed = |s: &str| format!("{HEAD}Content-Length: {}\r\n\r\n{s}", s.len());
    peer.reply = Some(fixed(CONFIG).into_bytes());
    let before = inspect(&mut peer, deadline)?;
    let get = b"GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ensure!(
        peer.calls == [(get.to_vec(), deadline)],
        "读取请求不符合约定"
    );
    ensure!(
        before.enabled && before.device == "Meta" && before.auto_route && before.mixed_port == 7897,
        "读取外部内核配置自检失败"
    );

    let (a, b) = OFF.split_at(14);
    let split = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\
         Transfer-Encoding: Chunked\r\nConnection: close\r\n\r\n\
         {:X}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
        a.len(),
        b.len()
    );
    peer.reply = Some(split.into_bytes());
    let after = inspect(&mut peer, deadline)?;
    ensure!(
        !after.enabled && before.same_config(&after),
        "分块响应或配置比较自检失败"
    );
    for (key, changed) in [
        ("7897", "7898"),
        ("Meta", "Else"),
        ("\"auto-route\":true", "\"auto-route\":false"),
        ("\"x\":1,\"enable\":true", "\"x\":1,\"enable\":false"),
    ] {
        let altered = snapshot(CONFIG.replace(key, changed).as_bytes());
        ensure!(
            altered.is_some_and(|s| !before.same_config(&s)),
            "未识别配置变化"
        );
    }

    for (key, bad) in [
        ("7897", "-1"),
        ("7897", "65536"),
        ("7897", "\"7897\""),
        ("7897", "7897,\"mixed-port\":7897"),
        ("\"enable\":true", "\"enable\":1"),
        ("\"enable\":true", r#""enable":true,"\u0065nable":false"#),
        ("\"device\":\"Meta\"", "\"device\":null"),
        ("\"auto-route\"", "\"missing\""),
        (
            "\"ss-config\":\"\"",
            "\"ss-config\":\"synthetic-private-data\"",
        ),
        (
            "\"vmess-config\":\"\"",
            "\"vmess-config\":\"synthetic-private-data\"",
        ),
        ("\"x\":1", "\"x\":null,\"x\":1"),
    ] {
        let invalid = CONFIG.replacen(key, bad, 1);
        peer.reply = Some(fixed(&invalid).into_bytes());
        let err = inspect(&mut peer, deadline)
            .err()
            .ok_or_else(|| anyhow!("不安全配置未被拒绝"))?;
        ensure!(!format!("{err:#}").contains(SECRET), "控制错误包含配置内容");
    }

    let valid = fixed(CONFIG);
    for bad in [
        valid.replacen("200 OK", "401 Unauthorized", 1),
        valid.replacen("application/json", "text/html", 1),
        valid.replacen("Content-Type: application/json\r\n", "", 1),
        format!("{valid}{OK}"),
        fixed(&format!("{CONFIG}{{}}")),
        fixed("null"),
    ] {
        peer.calls.clear();
        peer.reply = Some(bad.into_bytes());
        ensure!(
            inspect(&mut peer, deadline).is_err() && peer.calls.len() == 1,
            "异常配置响应或重试检查失败"
        );
    }
    let n = CONFIG.len();
    for field in [
        format!("Content-Length: {n}\r\ncontent-length: {n}"),
        format!("Content-Length: {n}\r\nTransfer-Encoding: chunked"),
        format!("Content-Length: {n}\r\nContent-Encoding: gzip"),
        format!("Content-Length: {n}\r\n folded"),
        format!("Content-Length: {n}\r\nBad\0Header: x"),
        format!("Content-Length : {n}"),
        format!("Content-Length: +{n}"),
        format!("Content-Length: {}", n + 1),
        format!("Content-Length: {}", n - 1),
        "Content-Length: 18446744073709551616".to_owned(),
        "Transfer-Encoding: gzip".to_owned(),
        "Connection: close".to_owned(),
    ] {
        let bytes = format!("{HEAD}{field}\r\n\r\n{CONFIG}");
        ensure!(
            response(bytes.as_bytes(), Reply::Config).is_none(),
            "异常响应头未被拒绝"
        );
    }
    for invalid in [
        "0\r\n",
        "0\r\n\r\nextra",
        "1\r\nx\r\n",
        "2\r\nx",
        "1\r\nx\n0\r\n\r\n",
        "+1\r\nx\r\n0\r\n\r\n",
        "1;ext\r\nx\r\n0\r\n\r\n",
        "ffffffffffffffff\r\n",
    ] {
        ensure!(chunks(invalid.as_bytes()).is_none(), "异常分块未被拒绝");
    }
    let padded = |size: usize| {
        let len = size - HEAD.len() - "Content-Length: 000000\r\n\r\n".len();
        let mut data = format!("{HEAD}Content-Length: {len:06}\r\n\r\n{CONFIG}").into_bytes();
        data.resize(size, b' ');
        data
    };
    ensure!(
        response(&padded(LIMIT), Reply::Config).is_some()
            && response(&padded(LIMIT + 1), Reply::Config).is_none(),
        "响应大小边界自检失败"
    );

    for (enabled, len, json) in [
        (true, 23, r#"{"tun":{"enable":true}}"#),
        (false, 24, r#"{"tun":{"enable":false}}"#),
    ] {
        peer.calls.clear();
        peer.reply = Some(OK.as_bytes().to_vec());
        set_tun(&mut peer, enabled, deadline)?;
        let exact = format!(
            "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\n\r\n{json}"
        );
        ensure!(
            peer.calls == [(exact.into_bytes(), deadline)],
            "切换请求不符合约定"
        );
    }
    for invalid in [
        "HTTP/1.0 204 No Content\r\n\r\n",
        "HTTP/1.1 2040 No Content\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 307 Redirect\r\nLocation: /configs\r\n\r\n",
        "HTTP/1.1 204 No Content\n\n",
        "HTTP/1.1 204 No Content\r\n",
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\nx",
    ] {
        peer.calls.clear();
        peer.reply = Some(invalid.as_bytes().to_vec());
        ensure!(
            set_tun(&mut peer, true, deadline).is_err() && peer.calls.len() == 1,
            "异常确认响应或重试检查失败"
        );
    }
    peer.calls.clear();
    let err = set_tun(&mut peer, false, deadline)
        .err()
        .ok_or_else(|| anyhow!("断开时收到虚假确认"))?;
    ensure!(
        peer.calls.len() == 1 && !format!("{err:#}").contains(SECRET),
        "传输错误自检失败"
    );
    peer.calls.clear();
    let expired = Instant::now();
    ensure!(
        inspect(&mut peer, expired).is_err()
            && set_tun(&mut peer, true, expired).is_err()
            && peer.calls.is_empty(),
        "过期请求未被拦截"
    );
    Ok(())
}
