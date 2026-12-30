//! VMess v2 share links contain a Base64-encoded JSON object.
use anyhow::{anyhow, bail, ensure, Result};
use base64::{engine::general_purpose, Engine as _};
use serde::Deserialize;
use serde_json::Value as Json;
use serde_yaml::{Mapping, Value};
use std::net::{IpAddr, Ipv6Addr};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Share {
    v: Json,
    ps: String,
    add: String,
    port: Json,
    id: String,
    #[serde(alias = "alterId")]
    aid: Json,
    #[serde(alias = "cipher", alias = "security")]
    scy: String,
    net: String,
    #[serde(rename = "type")]
    header: String,
    host: String,
    path: String,
    #[serde(rename = "serviceName", alias = "service-name")]
    service_name: String,
    mode: String,
    tls: Json,
    #[serde(alias = "serverName")]
    sni: String,
    alpn: Json,
    fp: String,
    #[serde(alias = "allowInsecure", alias = "skip-cert-verify")]
    insecure: Json,
    udp: Json,
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, Json>,
}

fn number(value: &Json, default: u16) -> Result<u16> {
    match value {
        Json::Null => Some(default),
        Json::String(s) if s.is_empty() => Some(default),
        Json::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => value.as_u64().and_then(|n| u16::try_from(n).ok()),
    }
    .ok_or_else(|| anyhow!("VMess 数字字段无效"))
}

fn flag(value: &Json, default: bool) -> Result<bool> {
    match value {
        Json::Null => Ok(default),
        Json::Bool(b) => Ok(*b),
        Json::String(s) if s.is_empty() => Ok(default),
        Json::String(s) if s == "1" || s.eq_ignore_ascii_case("true") => Ok(true),
        Json::String(s) if s == "0" || s.eq_ignore_ascii_case("false") => Ok(false),
        _ if value.as_u64() == Some(1) => Ok(true),
        _ if value.as_u64() == Some(0) => Ok(false),
        _ => bail!("VMess 开关字段无效"),
    }
}

fn uuid(mut id: String) -> Result<String> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        id.reserve(4);
        for i in [20, 16, 12, 8] {
            id.insert(i, '-');
        }
    }
    ensure!(
        id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            }),
        "VMess UUID 无效"
    );
    Ok(id)
}

fn address(raw: &str) -> Result<String> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if let Some(ip) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<Ipv6Addr>()
            .map(|v| v.to_string())
            .map_err(|_| anyhow!("VMess IPv6 地址无效"));
    }
    ensure!(
        !raw.contains('%') && !raw.chars().any(char::is_control),
        "VMess 地址无效"
    );
    let Ok(url::Host::Domain(host)) = url::Host::parse(raw) else {
        bail!("VMess 地址无效");
    };
    let domain = host.strip_suffix('.').unwrap_or(&host);
    ensure!(
        domain.len() <= 253
            && domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "VMess 域名无效"
    );
    Ok(host)
}

// A WebSocket Host may carry an explicit port. Never pass that port into SNI.
fn ws_host(raw: &str) -> Result<(String, String)> {
    let (host, suffix) = match raw.rsplit_once(':') {
        Some((host, port)) if !raw.ends_with(']') => {
            ensure!(
                port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().unwrap_or(0) > 0,
                "VMess WebSocket 主机端口无效"
            );
            (host, &raw[host.len()..])
        }
        _ => (raw, ""),
    };
    let name = address(host)?;
    let header = if name.contains(':') {
        ensure!(host.starts_with('['), "VMess WebSocket IPv6 主机须加方括号");
        format!("[{name}]{suffix}")
    } else {
        format!("{name}{suffix}")
    };
    Ok((header, name))
}

fn protocols(raw: &Json) -> Result<Vec<Value>> {
    let mut result = Vec::new();
    let mut push = |s: &str| -> Result<()> {
        let s = s.trim_matches(' ');
        ensure!(
            (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic() && b != b','),
            "VMess ALPN 无效"
        );
        result.push(Value::from(s));
        Ok(())
    };
    match raw {
        Json::Null => {}
        Json::String(s) if s.is_empty() => {}
        Json::String(s) => {
            for item in s.split(',') {
                push(item)?;
            }
        }
        Json::Array(items) => {
            for item in items {
                push(item.as_str().ok_or_else(|| anyhow!("VMess ALPN 无效"))?)?;
            }
        }
        _ => bail!("VMess ALPN 无效"),
    }
    Ok(result)
}

// Exporters can include a placeholder path alongside the gRPC service name.
fn grpc_service<'a>(path: &'a str, name: &'a str) -> Result<&'a str> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let name = name.strip_prefix('/').unwrap_or(name);
    ensure!(
        path.is_empty() || name.is_empty() || path == name,
        "VMess gRPC 服务名与路径冲突"
    );
    let service = if name.is_empty() { path } else { name };
    ensure!(
        service.is_empty()
            || (!service.contains(['?', '#', '\\'])
                && !service.chars().any(|c| c.is_control() || c.is_whitespace())
                && service
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | ".."))),
        "VMess gRPC 服务名无效"
    );
    Ok(service)
}

pub fn parse(line: &str) -> Result<Value> {
    let (scheme, body) = line
        .trim()
        .split_once("://")
        .ok_or_else(|| anyhow!("VMess 链接无效"))?;
    ensure!(
        scheme.eq_ignore_ascii_case("vmess") && (1..=65536).contains(&body.len()),
        "VMess 链接无效"
    );
    let (data, fragment) = body.split_once('#').unwrap_or((body, ""));
    let engine = match (data.contains(['-', '_']), data.ends_with('=')) {
        (false, true) => general_purpose::STANDARD,
        (false, false) => general_purpose::STANDARD_NO_PAD,
        (true, true) => general_purpose::URL_SAFE,
        (true, false) => general_purpose::URL_SAFE_NO_PAD,
    };
    let bytes = engine
        .decode(data)
        .map_err(|_| anyhow!("VMess Base64 无效"))?;
    let s: Share = serde_json::from_slice(&bytes).map_err(|_| anyhow!("VMess JSON 无效"))?;
    ensure!(number(&s.v, 2)? == 2, "不支持此 VMess 链接版本");
    // Do not silently drop active parameters for another transport or TLS mode.
    for (key, val) in &s.extra {
        ensure!(
            matches!(key.as_str(), "group" | "remarks" | "description" | "tag")
                || val.is_null()
                || val.as_str() == Some("")
                || val.as_bool() == Some(false),
            "VMess 含不支持的扩展参数"
        );
    }
    let port = number(&s.port, 0)?;
    ensure!(port > 0, "VMess 端口无效");
    let label = percent_encoding::percent_decode_str(fragment)
        .decode_utf8()
        .map_err(|_| anyhow!("VMess 名称无效"))?;
    let name = if !label.is_empty() { &*label } else { &s.ps };
    ensure!(!name.chars().any(char::is_control), "VMess 名称无效");
    let cipher = if s.scy.is_empty() {
        "auto".to_owned()
    } else {
        s.scy.to_ascii_lowercase()
    };
    ensure!(
        matches!(
            cipher.as_str(),
            "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
        ),
        "不支持此 VMess 加密方式"
    );
    let tls = match s.tls.as_str() {
        Some(t) if t.eq_ignore_ascii_case("tls") => true,
        Some(t) if t.eq_ignore_ascii_case("none") => false,
        _ => flag(&s.tls, false)?,
    };
    let insecure = flag(&s.insecure, false)?;
    let alpn = protocols(&s.alpn)?;
    let fp = s.fp.to_ascii_lowercase();
    ensure!(
        tls || (!insecure && s.sni.is_empty() && alpn.is_empty() && fp.is_empty()),
        "VMess 未启用 TLS，无法使用 TLS 参数"
    );
    let mut sni = if s.sni.is_empty() {
        None
    } else {
        Some(address(&s.sni)?)
    };
    let net = if s.net.is_empty() {
        "tcp".to_owned()
    } else {
        s.net.to_ascii_lowercase()
    };
    let mut node = Value::Mapping(Mapping::new());
    node["name"] = Value::from(if name.trim().is_empty() {
        "VMess"
    } else {
        name.trim()
    });
    node["type"] = Value::from("vmess");
    node["server"] = Value::from(address(&s.add)?);
    node["port"] = Value::from(port);
    node["uuid"] = Value::from(uuid(s.id)?);
    node["alterId"] = Value::from(number(&s.aid, 0)?);
    node["cipher"] = Value::from(cipher);
    node["udp"] = Value::from(flag(&s.udp, true)?);
    node["tls"] = Value::from(tls);
    ensure!(!s.path.chars().any(char::is_control), "VMess 路径无效");
    ensure!(
        net == "grpc" || s.service_name.is_empty(),
        "VMess 服务名仅适用于 gRPC"
    );
    for mode in [&s.header, &s.mode] {
        ensure!(
            mode.is_empty()
                || mode.eq_ignore_ascii_case("none")
                || (net == "grpc" && mode.eq_ignore_ascii_case("gun")),
            "不支持此 VMess 传输模式"
        );
    }
    match net.as_str() {
        "tcp" => {
            ensure!(
                s.host.is_empty() && matches!(s.path.as_str(), "" | "/"),
                "不支持 VMess TCP 伪装"
            );
        }
        "ws" => {
            let path = if s.path.is_empty() { "/" } else { &s.path };
            ensure!(
                path.starts_with('/') && !path.contains(['#', ' ']),
                "VMess WebSocket 路径无效"
            );
            let mut opts = Value::Mapping(Mapping::new());
            opts["path"] = Value::from(path);
            if !s.host.is_empty() {
                let (host, domain) = ws_host(&s.host)?;
                let mut headers = Value::Mapping(Mapping::new());
                headers["Host"] = Value::from(host);
                opts["headers"] = headers;
                if tls && sni.is_none() {
                    sni = Some(domain);
                }
            }
            node["ws-opts"] = opts;
        }
        "grpc" => {
            ensure!(s.host.is_empty(), "不支持 VMess gRPC 独立主机参数");
            let service = grpc_service(&s.path, &s.service_name)?;
            let mut opts = Value::Mapping(Mapping::new());
            opts["grpc-service-name"] = Value::from(service);
            node["grpc-opts"] = opts;
        }
        _ => bail!("不支持此 VMess 传输协议"),
    }
    node["network"] = Value::from(net);
    if tls {
        node["skip-cert-verify"] = Value::from(insecure);
        if let Some(domain) = sni {
            node["servername"] = Value::from(domain);
        }
        if !alpn.is_empty() {
            node["alpn"] = Value::Sequence(alpn);
        }
        if !fp.is_empty() {
            ensure!(
                matches!(
                    fp.as_str(),
                    "chrome"
                        | "firefox"
                        | "safari"
                        | "ios"
                        | "android"
                        | "edge"
                        | "360"
                        | "qq"
                        | "random"
                        | "randomized"
                ),
                "不支持此 VMess TLS 指纹"
            );
            node["client-fingerprint"] = Value::from(fp);
        }
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Json {
        json!({
            "v": "2", "ps": "合成节点", "add": "node.example", "port": "443",
            "id": "01234567-89ab-4cde-8123-456789abcdef"
        })
    }

    fn link(data: &Json) -> String {
        format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(data.to_string())
        )
    }

    #[test]
    fn tcp_defaults_and_numeric_limits() {
        let mut data = sample();
        data["port"] = json!(65535);
        data["add"] = json!("[2001:db8::1]");
        data["id"] = json!("0123456789ab4cde8123456789abcdef");
        let p = parse(&link(&data)).unwrap();
        assert_eq!(p["name"], "合成节点");
        assert_eq!(p["type"], "vmess");
        assert_eq!(p["server"], "2001:db8::1");
        assert_eq!(p["uuid"], "01234567-89ab-4cde-8123-456789abcdef");
        assert_eq!(p["port"], 65535);
        assert_eq!(p["network"], "tcp");
        assert_eq!(p["cipher"], "auto");
        assert_eq!(p["alterId"], 0);
        assert_eq!(p["udp"], true);
        assert_eq!(p["tls"], false);
        assert!(p.get("ws-opts").is_none());
        assert!(p.get("grpc-opts").is_none());
    }

    #[test]
    fn websocket_tls_with_explicit_and_implicit_sni() {
        let mut data = sample();
        data["net"] = json!("ws");
        data["path"] = json!("/hello?id=1");
        data["host"] = json!("front.example:8443");
        data["tls"] = json!("tls");
        data["alpn"] = json!("h2, http/1.1");
        data["fp"] = json!("chrome");
        data["aid"] = json!("3");
        data["scy"] = json!("aes-128-gcm");
        let p = parse(&link(&data)).unwrap();
        assert_eq!(p["ws-opts"]["headers"]["Host"], "front.example:8443");
        assert_eq!(p["ws-opts"]["path"], "/hello?id=1");
        assert_eq!(p["servername"], "front.example");
        assert_eq!(p["client-fingerprint"], "chrome");
        assert_eq!(p["alpn"][1], "http/1.1");
        assert_eq!(p["skip-cert-verify"], false);
        assert_eq!(p["alterId"], 3);
        assert_eq!(p["cipher"], "aes-128-gcm");
        data["sni"] = json!("tls.example");
        assert_eq!(parse(&link(&data)).unwrap()["servername"], "tls.example");
    }

    #[test]
    fn grpc_url_safe_without_padding() {
        let mut data = sample();
        data["net"] = json!("grpc");
        data["type"] = json!("gun");
        data["path"] = json!("/stream");
        data["tls"] = json!(true);
        data["alpn"] = json!(["h2"]);
        data["udp"] = json!(0);
        data["ps"] = json!("~~~???~~~");
        let body = general_purpose::URL_SAFE_NO_PAD.encode(data.to_string());
        let p = parse(&format!("VMESS://{body}#node%201")).unwrap();
        assert_eq!(p["name"], "node 1");
        assert_eq!(p["network"], "grpc");
        assert_eq!(p["grpc-opts"]["grpc-service-name"], "stream");
        assert_eq!(p["alpn"][0], "h2");
        assert_eq!(p["udp"], false);
    }

    #[test]
    fn grpc_service_and_path_can_agree_or_use_placeholders() {
        let mut data = sample();
        data["net"] = json!("grpc");
        data["serviceName"] = json!("api/Stream");
        for path in [None, Some(""), Some("/"), Some("/api/Stream")] {
            if let Some(path) = path {
                data["path"] = json!(path);
            }
            let p = parse(&link(&data)).unwrap();
            assert_eq!(p["grpc-opts"]["grpc-service-name"], "api/Stream");
        }
        data["serviceName"] = json!("");
        assert_eq!(
            parse(&link(&data)).unwrap()["grpc-opts"]["grpc-service-name"],
            "api/Stream"
        );
        data["net"] = json!("ws");
        assert_eq!(
            parse(&link(&data)).unwrap()["ws-opts"]["path"],
            "/api/Stream"
        );

        let mut alias = sample();
        alias["net"] = json!("grpc");
        alias["service-name"] = json!("/stream");
        assert_eq!(
            parse(&link(&alias)).unwrap()["grpc-opts"]["grpc-service-name"],
            "stream"
        );
    }

    #[test]
    fn grpc_service_rejects_conflicts_and_wrong_transports() {
        let mut data = sample();
        data["net"] = json!("grpc");
        data["path"] = json!("/stream");
        data["serviceName"] = json!("private-other");
        assert!(!parse(&link(&data))
            .unwrap_err()
            .to_string()
            .contains("private"));
        data["path"] = json!("");
        for name in ["private\n", "a//b", "a/../b", "a?b", "a#b", "a b"] {
            data["serviceName"] = json!(name);
            assert!(parse(&link(&data)).is_err());
        }
        for (net, name) in [("ws", "/stream"), ("tcp", "/")] {
            let mut bad = sample();
            bad["net"] = json!(net);
            bad["serviceName"] = json!(name);
            assert!(parse(&link(&bad)).is_err());
        }
    }

    #[test]
    fn transport_validation_and_tls_options() {
        let mut data = sample();
        data["net"] = json!("ws");
        data["tls"] = json!("tls");
        data["host"] = json!("[2001:db8::2]:443");
        data["allowInsecure"] = json!("0");
        let p = parse(&link(&data)).unwrap();
        assert_eq!(p["servername"], "2001:db8::2");
        assert_eq!(p["ws-opts"]["path"], "/");
        assert_eq!(p["skip-cert-verify"], false);
        for (key, invalid) in [
            ("host", json!("front.example:65536")),
            ("host", json!("front.example\r\nX-Injected: 1")),
            ("host", json!("front.example/path")),
            ("path", json!("relative")),
            ("alpn", json!(["h2", false])),
            ("sni", json!("front.example:443")),
            ("insecure", json!(true)),
        ] {
            let mut bad = data.clone();
            bad[key] = invalid;
            assert!(parse(&link(&bad)).is_err());
        }
    }

    #[test]
    fn unsupported_and_invalid_inputs_never_echo_credentials() {
        let mut data = sample();
        data["ps"] = json!("private-label");
        for (key, bad) in [
            ("port", json!("0")),
            ("port", json!(65536)),
            ("port", json!(1.5)),
            ("aid", json!(-1)),
            ("id", json!("private-id")),
            ("add", json!("private-user@node.example")),
            ("add", json!("node.example:443")),
            ("tls", json!("reality")),
            ("scy", json!("private-cipher")),
            ("net", json!("kcp")),
            ("type", json!("http")),
            ("flow", json!("private-flow")),
            ("host", json!("private.example\r\nHost: private")),
            ("path", json!("/\nprivate")),
            ("insecure", json!("maybe")),
            ("ps", json!({"private-key": 1})),
        ] {
            let mut bad_data = data.clone();
            bad_data[key] = bad;
            let input = link(&bad_data);
            let message = format!("{:#}", parse(&input).unwrap_err());
            assert!(!message.contains("private"));
            assert!(!message.contains("01234567"));
            assert!(!message.contains(&input));
        }
        data["net"] = json!("grpc");
        data["mode"] = json!("multi");
        assert!(parse(&link(&data)).is_err());
        assert!(parse("vmess://!bad!").is_err());
        assert!(parse("vmess://e30=").is_err());
    }
}
