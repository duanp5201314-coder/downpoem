//! URI imports. Never propagate a third-party parse error containing input.
use anyhow::{anyhow, bail, ensure, Result};
use base64::{engine::general_purpose, Engine};
use percent_encoding::percent_decode_str;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use url::Host;

type Params = BTreeMap<String, String>;

fn put(map: &mut Mapping, key: &str, value: impl Into<Value>) {
    map.insert(Value::from(key), value.into());
}

fn decode(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'%' {
            ensure!(
                bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                    && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit),
                "节点链接中的百分号编码无效"
            );
        }
    }
    let text = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| anyhow!("节点链接的文字编码无效"))?;
    ensure!(!text.chars().any(char::is_control), "节点链接包含控制字符");
    Ok(text.into_owned())
}

fn params(query: &str) -> Result<Params> {
    let mut out = Params::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, raw) = pair
            .split_once('=')
            .ok_or_else(|| anyhow!("节点参数缺少值"))?;
        let key = decode(key)?.to_ascii_lowercase().replace('_', "-");
        let key = match key.as_str() {
            "servername" | "server-name" | "peer" => "sni",
            "allowinsecure" | "allow-insecure" | "skip-cert-verify" | "skipcertverify" => {
                "insecure"
            }
            "client-fingerprint" => "fp",
            "public-key" | "publickey" => "pbk",
            "short-id" | "shortid" => "sid",
            "spiderx" | "spider-x" => "spx",
            "servicename" => "service-name",
            "headertype" => "header-type",
            "packetencoding" => "packet-encoding",
            "network" | "net" => "type",
            "max-early-data" => "ed",
            "early-data-header-name" => "eh",
            "obfspassword" => "obfs-password",
            "mport" => "ports",
            "congestion-control" | "congestioncontrol" => "congestion-controller",
            "remarks" | "remark" | "ps" => "name",
            other => other,
        };
        ensure!(!key.is_empty(), "节点参数名称为空");
        if raw.is_empty()
            && matches!(
                key,
                "flow"
                    | "sid"
                    | "host"
                    | "sni"
                    | "path"
                    | "fp"
                    | "alpn"
                    | "spx"
                    | "service-name"
                    | "name"
                    | "obfs"
                    | "obfs-password"
            )
        {
            continue;
        }
        ensure!(
            out.insert(key.into(), decode(raw)?).is_none(),
            "节点参数重复或冲突"
        );
    }
    Ok(out)
}

fn flag(value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("节点开关参数无效"),
    }
}

fn positive(value: &str) -> Result<u16> {
    ensure!(value.bytes().all(|b| b.is_ascii_digit()), "节点数值无效");
    value
        .parse::<u16>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| anyhow!("节点数值超出范围"))
}

fn ports(value: &str) -> Result<u16> {
    let mut first = None;
    for entry in value.split(',') {
        let (left, right) = entry.split_once('-').unwrap_or((entry, entry));
        let start = positive(left)?;
        ensure!(start <= positive(right)?, "节点端口范围无效");
        first.get_or_insert(start);
    }
    first.ok_or_else(|| anyhow!("缺少节点端口"))
}

fn list(value: &str) -> Result<Value> {
    let mut values = Vec::new();
    for item in value.split(',').map(str::trim) {
        ensure!(!item.is_empty(), "节点列表参数包含空值");
        values.push(Value::from(item));
    }
    Ok(Value::Sequence(values))
}

fn base64_text(input: &str) -> Option<String> {
    use general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(input).ok())
        .and_then(|data| String::from_utf8(data).ok())
        .filter(|s| !s.chars().any(char::is_control))
}

fn uuid(value: &str) -> Result<String> {
    let valid = match value.len() {
        32 => value.bytes().all(|b| b.is_ascii_hexdigit()),
        36 => value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        }),
        _ => false,
    };
    ensure!(valid, "节点 UUID 格式无效");
    if value.len() == 32 {
        Ok(format!(
            "{}-{}-{}-{}-{}",
            &value[..8],
            &value[8..12],
            &value[12..16],
            &value[16..20],
            &value[20..]
        ))
    } else {
        Ok(value.to_owned())
    }
}

fn credentials(kind: &str, raw: Option<&str>, q: &mut Params, out: &mut Mapping) -> Result<()> {
    if matches!(kind, "http" | "socks5") {
        let Some(raw) = raw else { return Ok(()) };
        let (user, pass) = if let Some((user, pass)) = raw.split_once(':') {
            (decode(user)?, decode(pass)?)
        } else if kind == "socks5" {
            let user = decode(raw)?;
            let pair = base64_text(&user);
            match pair.as_deref().and_then(|s| s.split_once(':')) {
                Some((u, p)) => (u.to_owned(), p.to_owned()),
                None => (user, String::new()),
            }
        } else {
            (decode(raw)?, String::new())
        };
        ensure!(!user.is_empty(), "节点缺少用户名");
        put(out, "username", user);
        put(out, "password", pass);
        return Ok(());
    }
    let raw = raw
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("节点缺少认证信息"))?;
    match kind {
        "vless" => put(out, "uuid", uuid(&decode(raw)?)?),
        "tuic" => {
            let version = q.remove("version");
            if let Some((user, pass)) = raw.split_once(':') {
                ensure!(
                    matches!(version.as_deref(), None | Some("5")),
                    "TUIC 版本与认证方式不符"
                );
                ensure!(!pass.is_empty(), "TUIC 缺少密码");
                put(out, "uuid", uuid(&decode(user)?)?);
                put(out, "password", decode(pass)?);
            } else {
                ensure!(
                    matches!(version.as_deref(), None | Some("4")),
                    "TUIC 版本与认证方式不符"
                );
                put(out, "token", decode(raw)?);
            }
        }
        _ => put(out, "password", decode(raw)?),
    }
    Ok(())
}

fn tls(scheme: &str, kind: &str, q: &mut Params, out: &mut Mapping) -> Result<bool> {
    let required = scheme == "https" || implicit_tls(kind);
    let mut mode = q.remove("security").map(|v| v.to_ascii_lowercase());
    if let Some(tls) = q.remove("tls") {
        let enabled = tls.eq_ignore_ascii_case("tls") || flag(&tls)?;
        let requested = if enabled { "tls" } else { "none" };
        ensure!(
            mode.as_deref().unwrap_or(requested) == requested,
            "TLS 参数冲突"
        );
        mode = Some(requested.into());
    }
    let mode = mode
        .as_deref()
        .unwrap_or(if required { "tls" } else { "none" });
    if mode == "none" {
        ensure!(!required, "此节点协议必须启用 TLS");
        if let Some(value) = q.remove("insecure") {
            ensure!(!flag(&value)?, "未启用 TLS，不能设置跳过证书验证");
        }
        return Ok(false);
    }
    ensure!(matches!(mode, "tls" | "reality"), "暂不支持此 TLS 模式");
    if !implicit_tls(kind) {
        put(out, "tls", true);
    }
    if let Some(sni) = q.remove("sni") {
        put(out, if kind == "vless" { "servername" } else { "sni" }, sni);
    }
    if let Some(insecure) = q.remove("insecure") {
        put(out, "skip-cert-verify", flag(&insecure)?);
    }
    if !matches!(kind, "http" | "socks5") {
        if let Some(alpn) = q.remove("alpn") {
            put(out, "alpn", list(&alpn)?);
        }
    }
    if matches!(kind, "vless" | "trojan" | "anytls") {
        if let Some(fp) = q.remove("fp") {
            put(out, "client-fingerprint", fp);
        } else if mode == "reality" {
            put(out, "client-fingerprint", "chrome");
        }
    }
    if mode == "reality" {
        ensure!(matches!(kind, "vless" | "trojan"), "此协议不支持 Reality");
        let mut reality = Mapping::new();
        let key = q
            .remove("pbk")
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow!("Reality 缺少公钥"))?;
        put(&mut reality, "public-key", key);
        if let Some(sid) = q.remove("sid") {
            ensure!(
                sid.len() <= 16 && sid.len() % 2 == 0 && sid.bytes().all(|b| b.is_ascii_hexdigit()),
                "Reality 短 ID 无效"
            );
            put(&mut reality, "short-id", sid);
        }
        if let Some(spider) = q.remove("spx") {
            ensure!(spider == "/", "暂不支持自定义 Reality 爬取路径");
        }
        put(out, "reality-opts", reality);
    }
    Ok(true)
}

fn websocket(upgrade: bool, q: &mut Params, out: &mut Mapping) -> Result<()> {
    let mut ws = Mapping::new();
    let mut path = q.remove("path").unwrap_or_else(|| "/".into());
    if let Some((base, query)) = path.split_once('?') {
        let mut keep = Vec::new();
        for pair in query.split('&') {
            if let Some(data) = pair.strip_prefix("ed=") {
                ensure!(
                    q.insert("ed".into(), data.into()).is_none(),
                    "WebSocket 早期数据参数重复"
                );
            } else {
                keep.push(pair);
            }
        }
        path = if keep.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{}", keep.join("&"))
        };
    }
    if let Some(ed) = q.remove("ed").filter(|v| v != "0") {
        put(&mut ws, "max-early-data", positive(&ed)?);
        let header = q
            .remove("eh")
            .unwrap_or_else(|| "Sec-WebSocket-Protocol".into());
        ensure!(
            !header.is_empty()
                && header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "WebSocket 早期数据请求头无效"
        );
        put(&mut ws, "early-data-header-name", header);
    }
    if let Some(host) = q.remove("host") {
        let mut headers = Mapping::new();
        put(&mut headers, "Host", host);
        put(&mut ws, "headers", headers);
    }
    if upgrade {
        put(&mut ws, "v2ray-http-upgrade", true);
    }
    put(&mut ws, "path", path);
    put(out, "network", "ws");
    put(out, "ws-opts", ws);
    Ok(())
}

fn transport(kind: &str, secure: bool, q: &mut Params, out: &mut Mapping) -> Result<()> {
    let network = q
        .remove("type")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let header = q
        .remove("header-type")
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    let tcp = matches!(network.as_str(), "tcp" | "raw");
    ensure!(
        header == "none" || (kind == "vless" && tcp && header == "http"),
        "暂不支持此传输伪装方式"
    );
    if kind == "vless" {
        if let Some(enc) = q.remove("encryption") {
            ensure!(enc == "none", "暂不支持此 VLESS 加密方式");
        }
        if let Some(flow) = q.remove("flow") {
            ensure!(
                secure && tcp && header == "none" && flow == "xtls-rprx-vision",
                "暂不支持此 VLESS 流控组合"
            );
            put(out, "flow", flow);
        }
        if let Some(packet) = q.remove("packet-encoding") {
            ensure!(
                matches!(packet.as_str(), "xudp" | "packetaddr"),
                "暂不支持此 UDP 封装方式"
            );
            put(out, "packet-encoding", packet);
        }
    }
    match network.as_str() {
        "tcp" | "raw" if header == "none" => put(out, "network", "tcp"),
        "ws" | "httpupgrade" => websocket(network == "httpupgrade", q, out)?,
        "grpc" => {
            if let Some(mode) = q.remove("mode") {
                ensure!(mode == "gun", "暂不支持此 gRPC 模式");
            }
            let mut grpc = Mapping::new();
            if let Some(service) = q.remove("service-name") {
                put(&mut grpc, "grpc-service-name", service);
            } else if let Some(path) = q.remove("path") {
                put(&mut grpc, "grpc-service-name", path.trim_start_matches('/'));
            }
            put(out, "network", "grpc");
            put(out, "grpc-opts", grpc);
        }
        "h2" | "http" if kind == "vless" && secure => {
            let mut h2 = Mapping::new();
            if let Some(host) = q.remove("host") {
                put(&mut h2, "host", list(&host)?);
            }
            put(
                &mut h2,
                "path",
                q.remove("path").unwrap_or_else(|| "/".into()),
            );
            put(out, "network", "h2");
            put(out, "h2-opts", h2);
        }
        "tcp" | "raw" if header == "http" => {
            let mut http = Mapping::new();
            if let Some(host) = q.remove("host") {
                let mut headers = Mapping::new();
                put(&mut headers, "Host", list(&host)?);
                put(&mut http, "headers", headers);
            }
            let path = q.remove("path").unwrap_or_else(|| "/".into());
            put(&mut http, "path", list(&path)?);
            put(&mut http, "method", "GET");
            put(out, "network", "http");
            put(out, "http-opts", http);
        }
        _ => bail!("暂不支持此节点传输方式"),
    }
    Ok(())
}

fn hysteria(q: &mut Params, out: &mut Mapping) -> Result<()> {
    if let Some(obfs) = q.remove("obfs") {
        ensure!(obfs == "salamander", "暂不支持此 Hysteria2 混淆方式");
        let pass = q
            .remove("obfs-password")
            .ok_or_else(|| anyhow!("Hysteria2 缺少混淆密码"))?;
        put(out, "obfs", obfs);
        put(out, "obfs-password", pass);
    }
    for field in ["up", "down"] {
        if let Some(value) = q.remove(field) {
            ensure!(!value.trim().is_empty(), "Hysteria2 带宽参数为空");
            put(out, field, value);
        }
    }
    if let Some(value) = q.remove("ports") {
        ports(&value)?;
        put(out, "ports", value);
        if let Some(hop) = q.remove("hop-interval") {
            put(out, "hop-interval", positive(&hop)?);
        }
    }
    Ok(())
}

fn tuic(q: &mut Params, out: &mut Mapping) -> Result<()> {
    for key in ["disable-sni", "reduce-rtt", "fast-open"] {
        if let Some(v) = q.remove(key) {
            put(out, key, flag(&v)?);
        }
    }
    if let Some(mode) = q.remove("udp-relay-mode") {
        ensure!(
            matches!(mode.as_str(), "native" | "quic"),
            "TUIC 的 UDP 转发方式无效"
        );
        put(out, "udp-relay-mode", mode);
    }
    if let Some(cc) = q.remove("congestion-controller") {
        ensure!(
            matches!(cc.as_str(), "cubic" | "bbr" | "new_reno"),
            "TUIC 拥塞控制参数无效"
        );
        put(out, "congestion-controller", cc);
    }
    Ok(())
}

pub fn parse(line: &str) -> Result<Value> {
    let line = line.trim();
    ensure!(!line.chars().any(char::is_control), "节点链接包含控制字符");
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| anyhow!("节点链接格式无效"))?;
    let scheme = scheme.to_ascii_lowercase();
    let (kind, default_port) = match scheme.as_str() {
        "vless" => ("vless", None),
        "trojan" => ("trojan", Some("443")),
        "hysteria2" | "hy2" => ("hysteria2", Some("443")),
        "tuic" => ("tuic", None),
        "anytls" => ("anytls", None),
        "socks" | "socks5" => ("socks5", Some("1080")),
        "http" => ("http", Some("80")),
        "https" => ("http", Some("443")),
        _ => bail!("暂不支持此节点协议"),
    };
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut q = params(query)?;
    // Some clients wrap the whole SOCKS authority in base64.
    let decoded = if kind == "socks5" && !authority.contains(['@', ':']) {
        base64_text(authority).filter(|s| s.contains(':'))
    } else {
        None
    };
    let authority = decoded.as_deref().unwrap_or(authority);
    // Only an empty path or "/" is supported. Reject paths before looking for
    // userinfo so an '@' in a path cannot change the destination.
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    ensure!(
        !authority.contains(['/', '\\', '?', '#']),
        "节点地址或路径无效"
    );
    let (auth, endpoint) = match authority.rsplit_once('@') {
        Some((auth, endpoint)) => (Some(auth), endpoint),
        None => (None, authority),
    };
    ensure!(!endpoint.contains('%'), "节点地址或路径无效");
    let (host, port) = match endpoint.rsplit_once(':') {
        Some(parts) if !endpoint.ends_with(']') => parts,
        _ => (
            endpoint,
            default_port.ok_or_else(|| anyhow!("缺少节点端口"))?,
        ),
    };
    let host = match Host::parse(host).map_err(|_| anyhow!("节点主机名无效"))? {
        Host::Ipv6(ip) => ip.to_string(),
        other => other.to_string(),
    };
    let port = if kind == "hysteria2" && port.contains([',', '-']) {
        ensure!(
            q.insert("ports".into(), port.into()).is_none(),
            "节点跳跃端口重复"
        );
        ports(port)?
    } else {
        positive(port)?
    };
    let mut out = Mapping::new();
    let label = decode(fragment)?;
    let fallback = q.remove("name").unwrap_or_default();
    let name = if label.trim().is_empty() {
        fallback.trim()
    } else {
        label.trim()
    };
    if name.is_empty() {
        let address = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        put(&mut out, "name", format!("{kind} {address}:{port}"));
    } else {
        put(&mut out, "name", name);
    }
    put(&mut out, "type", kind);
    put(&mut out, "server", host);
    put(&mut out, "port", port);
    credentials(kind, auth, &mut q, &mut out)?;
    let secure = tls(&scheme, kind, &mut q, &mut out)?;
    if matches!(kind, "vless" | "trojan" | "socks5") {
        let udp = q
            .remove("udp")
            .map(|s| flag(&s))
            .transpose()?
            .unwrap_or(true);
        put(&mut out, "udp", udp);
    }
    if let Some(tfo) = q.remove("tfo") {
        put(&mut out, "tfo", flag(&tfo)?);
    }
    match kind {
        "vless" | "trojan" => transport(kind, secure, &mut q, &mut out)?,
        "hysteria2" => hysteria(&mut q, &mut out)?,
        "tuic" => tuic(&mut q, &mut out)?,
        _ => {}
    }
    // Do not silently lose security or transport settings on conversion.
    ensure!(q.is_empty(), "节点包含暂不支持或不适用的参数");
    Ok(Value::Mapping(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "01234567-89ab-4cde-8fab-0123456789ab";
    const PUBLIC: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    #[test]
    fn vless_reality_preserves_identifiers_as_strings() {
        let node = parse(&format!(
            "vless://{ID}@[2001:db8::1]:443?security=reality&encryption=none&pbk={PUBLIC}&sid=0012&spx=%2F&sni=edge.example&flow=xtls-rprx-vision&type=tcp&fp=firefox#%E6%B5%8B%E8%AF%95"
        )).unwrap();
        assert_eq!(node["name"].as_str(), Some("测试"));
        assert_eq!(node["server"].as_str(), Some("2001:db8::1"));
        assert_eq!(node["port"].as_u64(), Some(443));
        assert_eq!(node["uuid"].as_str(), Some(ID));
        assert_eq!(node["tls"].as_bool(), Some(true));
        assert_eq!(node["servername"].as_str(), Some("edge.example"));
        assert_eq!(node["client-fingerprint"].as_str(), Some("firefox"));
        assert_eq!(node["reality-opts"]["public-key"].as_str(), Some(PUBLIC));
        assert_eq!(node["reality-opts"]["short-id"].as_str(), Some("0012"));
        assert_eq!(node["flow"].as_str(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn ws_and_grpc_keep_tls_and_transport_separate() {
        let ws = parse("trojan://p%40ss%3A%2B@edge.example:8443/?type=ws&host=ws.example&path=%2Fsocket%3Fed%3D2048&peer=tls.example&allowInsecure=0&alpn=h2%2Chttp%2F1.1#A+B").unwrap();
        assert_eq!(ws["name"].as_str(), Some("A+B"));
        assert_eq!(ws["password"].as_str(), Some("p@ss:+"));
        assert_eq!(ws["sni"].as_str(), Some("tls.example"));
        assert_eq!(ws["skip-cert-verify"].as_bool(), Some(false));
        assert_eq!(ws["alpn"][1].as_str(), Some("http/1.1"));
        assert_eq!(
            ws["ws-opts"]["headers"]["Host"].as_str(),
            Some("ws.example")
        );
        assert_eq!(ws["ws-opts"]["path"].as_str(), Some("/socket"));
        assert_eq!(ws["ws-opts"]["max-early-data"].as_u64(), Some(2048));
        let grpc = parse(&format!(
            "vless://{ID}@g.example:443?security=tls&type=grpc&mode=gun&serviceName=api%2Ftest"
        ))
        .unwrap();
        assert_eq!(grpc["network"].as_str(), Some("grpc"));
        assert_eq!(
            grpc["grpc-opts"]["grpc-service-name"].as_str(),
            Some("api/test")
        );
    }

    #[test]
    fn distinguishes_http_transports_and_keeps_ws_query_data() {
        let links = |opts: &str| parse(&format!("vless://{ID}@edge.example:443?{opts}")).unwrap();
        let h2 = links("type=http&security=tls&host=a.example,b.example&path=%2Fservice");
        assert_eq!(h2["network"].as_str(), Some("h2"));
        assert_eq!(h2["h2-opts"]["host"][1].as_str(), Some("b.example"));
        assert_eq!(h2["h2-opts"]["path"].as_str(), Some("/service"));
        let tcp = links("type=tcp&headerType=http&host=a.example&path=%2Fone,%2Ftwo");
        assert_eq!(tcp["network"].as_str(), Some("http"));
        assert_eq!(
            tcp["http-opts"]["headers"]["Host"][0].as_str(),
            Some("a.example")
        );
        assert_eq!(tcp["http-opts"]["path"][1].as_str(), Some("/two"));
        let upgrade = links("type=httpupgrade&path=%2Fapp%3Fid%3D1%26ed%3D512%26lang%3Dzh");
        assert_eq!(upgrade["network"].as_str(), Some("ws"));
        assert_eq!(
            upgrade["ws-opts"]["v2ray-http-upgrade"].as_bool(),
            Some(true)
        );
        assert_eq!(
            upgrade["ws-opts"]["path"].as_str(),
            Some("/app?id=1&lang=zh")
        );
        assert_eq!(upgrade["ws-opts"]["max-early-data"].as_u64(), Some(512));
    }

    #[test]
    fn hysteria2_and_tuic_use_their_own_authentication() {
        let h = parse("hy2://user:pass%40test@edge.example:443,5000-5100/?insecure=1&obfs=salamander&obfs-password=123456&hop-interval=30").unwrap();
        assert_eq!(h["type"].as_str(), Some("hysteria2"));
        assert_eq!(h["password"].as_str(), Some("user:pass@test"));
        assert_eq!(h["obfs-password"].as_str(), Some("123456"));
        assert_eq!(h["port"].as_u64(), Some(443));
        assert_eq!(h["ports"].as_str(), Some("443,5000-5100"));
        assert_eq!(h["skip-cert-verify"].as_bool(), Some(true));
        let default = parse("hysteria2://password@edge.example/").unwrap();
        assert_eq!(default["port"].as_u64(), Some(443));
        assert!(default.get("skip-cert-verify").is_none());
        let t = parse(&format!("tuic://{ID}:p%3Aa@edge.example:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&disable_sni=0&reduce_rtt=1")).unwrap();
        assert_eq!(t["uuid"].as_str(), Some(ID));
        assert_eq!(t["password"].as_str(), Some("p:a"));
        assert_eq!(t["congestion-controller"].as_str(), Some("bbr"));
        assert_eq!(t["udp-relay-mode"].as_str(), Some("quic"));
        assert_eq!(t["reduce-rtt"].as_bool(), Some(true));
        let t = parse("tuic://token@edge.example:443?version=4").unwrap();
        assert_eq!(t["token"].as_str(), Some("token"));
    }

    #[test]
    fn basic_proxy_credentials_and_defaults() {
        let s = parse("socks5://127.0.0.1:1080#A").unwrap();
        assert_eq!(s["name"].as_str(), Some("A"));
        assert!(s.get("username").is_none());
        let s = parse("socks://dXNlcjpwYXNz@host.example:1080?udp=0").unwrap();
        assert_eq!(s["username"].as_str(), Some("user"));
        assert_eq!(s["password"].as_str(), Some("pass"));
        assert_eq!(s["udp"].as_bool(), Some(false));
        let h = parse("http://127.0.0.1:8080#A").unwrap();
        assert_eq!(h["type"].as_str(), Some("http"));
        assert_eq!(h["port"].as_u64(), Some(8080));
        let h = parse("HTTPS://abc%3Adef:p%40s%23s@edge.example").unwrap();
        assert_eq!(h["username"].as_str(), Some("abc:def"));
        assert_eq!(h["password"].as_str(), Some("p@s#s"));
        assert_eq!(h["tls"].as_bool(), Some(true));
        assert_eq!(h["port"].as_u64(), Some(443));
        assert_eq!(h["name"].as_str(), Some("http edge.example:443"));
    }

    #[test]
    fn http_usernames_are_literal_even_when_they_encode_a_pair() {
        for link in [
            "http://dXNlcjpwYXNz@host.example",
            "https://%64XNlcjpwYXNz@host.example/",
        ] {
            let h = parse(link).unwrap();
            assert_eq!(h["username"].as_str(), Some("dXNlcjpwYXNz"));
            assert_eq!(h["password"].as_str(), Some(""));
        }
    }

    #[test]
    fn only_authority_can_supply_userinfo() {
        for link in [
            "https://host.example:443/secret@other.example:8080",
            r"http://host.example\secret@other.example",
            "trojan://pass@host.example/secret@other.example/",
            "socks5://host.example/@other.example",
        ] {
            let err = parse(link).unwrap_err();
            let debug = format!("{err:?}");
            assert!(!debug.contains("secret") && !debug.contains("example"));
        }
        let wrapped = general_purpose::STANDARD.encode("host.example:1080/path@other.example:80");
        assert!(parse(&format!("socks://{wrapped}")).is_err());
        let h = parse("https://a%2Fb:p%40s@host.example/?name=one@two#tag@home").unwrap();
        assert_eq!(h["server"].as_str(), Some("host.example"));
        assert_eq!(h["username"].as_str(), Some("a/b"));
        assert_eq!(h["password"].as_str(), Some("p@s"));
        assert_eq!(h["name"].as_str(), Some("tag@home"));
    }

    #[test]
    fn rejects_malformed_or_lossy_links_without_returning_input() {
        for link in [
            "https://secret@invalid.example:443?tls=0",
            "https://secret@invalid.example:443/subscription",
            "trojan://secret@invalid.example:0",
            "socks5://secret@invalid.example:65536",
            "trojan://secret%ZZ@invalid.example:443",
            "trojan://secret@invalid.example:443?security=none",
            "trojan://secret@invalid.example:443?type=xhttp",
            "trojan://secret@invalid.example:443?insecure=1&allowInsecure=0",
            "trojan://secret@invalid.example:443?type=ws&host=a%0D%0Ab",
            "vless://secret@invalid.example:443",
            "hy2://secret@invalid.example:443?obfs=salamander",
            "hy2://secret@invalid.example:9000-8000",
            "tuic://secret@invalid.example:443?version=5",
            "http://invalid.example?secret=value",
        ] {
            let err = parse(link).unwrap_err();
            let debug = format!("{err:?}");
            assert!(!debug.contains("secret") && !debug.contains("invalid.example"));
        }
        for opts in [
            "security=reality",
            "security=tls&type=ws&flow=xtls-rprx-vision",
            "security=tls&encryption=unsupported",
            "type=grpc&mode=multi",
            "type=kcp",
        ] {
            assert!(parse(&format!("vless://{ID}@invalid.example:443?{opts}")).is_err());
        }
    }
}

fn implicit_tls(kind: &str) -> bool {
    // hy2 已在 parse 中归一为 hysteria2。HTTPS 则映射为 http 并须输出 tls: true。
    matches!(kind, "trojan" | "hysteria2" | "tuic" | "anytls")
}

#[cfg(test)]
mod anytls_tests {
    use super::*;
    use crate::node_links::convert;

    #[test]
    fn anytls_matches_native_yaml() {
        let link =
            "AnyTLS://demo%40%3A%252B@[2001:db8::1]:443/?sni=edge.invalid&fp=chrome&insecure=0#A";
        let expected: Value = serde_yaml::from_str(
            "proxies:
              - {name: A, type: anytls, server: '2001:db8::1', port: 443,
                 password: 'demo@:%2B', sni: edge.invalid, client-fingerprint: chrome,
                 skip-cert-verify: false}",
        )
        .unwrap();
        for raw in [link.to_owned(), general_purpose::STANDARD.encode(link)] {
            let yaml = convert(&raw).unwrap().unwrap();
            assert_eq!(serde_yaml::from_str::<Value>(&yaml).unwrap(), expected);
        }
    }

    #[test]
    fn anytls_failures_reject_the_list_and_redact_input() {
        for invalid in [
            "anytls://hidden.invalid:443",
            "anytls://hidden-secret@hidden.invalid",
            "anytls://hidden-secret@hidden.invalid:443?tls=0",
            "anytls://hidden-secret@hidden.invalid:443?security=reality&pbk=x",
            "anytls://hidden-secret@hidden.invalid:443?fp=chrome&client-fingerprint=firefox",
            "anytls://hidden-secret@hidden.invalid:443?type=ws",
            "anytls://hidden-secret@hidden.invalid:443?unknown=x",
        ] {
            let raw = format!("http://first.invalid#A\n{invalid}\nhttp://last.invalid#B");
            let err = convert(&raw).unwrap_err();
            assert_eq!(format!("{err:#}"), "第 2 行的节点参数无效或暂不支持");
        }
    }
}
