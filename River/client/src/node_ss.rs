//! Convert Shadowsocks share links to native Mihomo proxies.
use anyhow::{anyhow, bail, ensure, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use serde_yaml::{Mapping, Value};
use std::net::{IpAddr, Ipv6Addr};

pub fn parse(line: &str) -> Result<Value> {
    let line = line.trim();
    ensure!(
        line.len() <= 16 * 1024 && !line.contains(char::is_control),
        "节点链接无效或过长"
    );
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| anyhow!("节点链接格式无效"))?;
    let (body, tag) = rest.split_once('#').unwrap_or((rest, ""));
    let name = unescape(tag)?;
    if scheme.eq_ignore_ascii_case("ss") {
        parse_ss(body, name)
    } else if scheme.eq_ignore_ascii_case("ssr") {
        parse_ssr(body, name)
    } else {
        bail!("节点协议无效")
    }
}

// Form decoding would change literal '+' in passwords and standard Base64.
fn unescape(raw: &str) -> Result<String> {
    for (i, _) in raw.match_indices('%') {
        let hex = raw.as_bytes().get(i + 1..i + 3);
        ensure!(
            hex.is_some_and(|b| b.iter().all(u8::is_ascii_hexdigit)),
            "节点转义无效"
        );
    }
    let value = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| anyhow!("节点编码无效"))?;
    ensure!(!value.contains(char::is_control), "节点字段含控制字符");
    Ok(value.into_owned())
}

fn decode64(raw: &str) -> Result<Vec<u8>> {
    let engine = match (raw.contains(['-', '_']), raw.ends_with('=')) {
        (true, true) => URL_SAFE,
        (true, false) => URL_SAFE_NO_PAD,
        (false, true) => STANDARD,
        (false, false) => STANDARD_NO_PAD,
    };
    engine
        .decode(raw)
        .map_err(|_| anyhow!("节点 Base64 编码无效"))
}

fn text64(raw: &str) -> Result<String> {
    let text = String::from_utf8(decode64(raw)?).map_err(|_| anyhow!("节点文本编码无效"))?;
    ensure!(!text.contains(char::is_control), "节点字段含控制字符");
    Ok(text)
}

fn host(raw: &str) -> Result<String> {
    if let Some(ip) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| anyhow!("节点 IPv6 地址无效"));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(!raw.contains('%'), "节点地址无效");
    let Ok(url::Host::Domain(domain)) = url::Host::parse(raw) else {
        bail!("节点地址无效")
    };
    let domain = domain.strip_suffix('.').unwrap_or(&domain);
    ensure!(
        domain.len() <= 253
            && domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }),
        "节点域名无效"
    );
    Ok(domain.to_owned())
}

fn proxy(
    kind: &str,
    server: &str,
    port: &str,
    name: &str,
    cipher: &str,
    password: &str,
) -> Result<Value> {
    let server = host(server)?;
    ensure!(port.bytes().all(|c| c.is_ascii_digit()), "节点端口无效");
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| anyhow!("节点端口无效"))?;
    ensure!(!password.is_empty(), "节点缺少密码");
    let mut node = Value::Mapping(Mapping::new());
    node["type"] = kind.into();
    node["name"] = if name.trim().is_empty() {
        if server.contains(':') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        }
    } else {
        name.trim().to_owned()
    }
    .into();
    node["server"] = server.into();
    node["port"] = port.into();
    node["cipher"] = cipher.into();
    node["password"] = password.into();
    node["udp"] = true.into();
    Ok(node)
}

fn parse_ss(body: &str, name: String) -> Result<Value> {
    let (target, query) = body.split_once('?').unwrap_or((body, ""));
    let target = target.strip_suffix('/').unwrap_or(target);
    let legacy;
    let credentials;
    let (user, address) = if let Some((raw, address)) = target.rsplit_once('@') {
        // SIP002 permits either Base64 userinfo or percent-encoded cleartext.
        let user = unescape(raw)?;
        credentials = if user.contains(':') {
            user
        } else {
            text64(&user)?
        };
        (credentials.as_str(), address)
    } else {
        legacy = text64(&unescape(target)?)?;
        legacy
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("SS 节点地址缺失"))?
    };
    let (cipher, password) = user
        .split_once(':')
        .ok_or_else(|| anyhow!("SS 节点凭据无效"))?;
    let (server, port) = address
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("SS 节点端口缺失"))?;
    let cipher = cipher.to_ascii_lowercase();
    let cipher = match cipher.as_str() {
        "chacha20-poly1305" => "chacha20-ietf-poly1305",
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305",
        "aes-128-gcm"
        | "aes-192-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305"
        | "aes-128-ctr"
        | "aes-192-ctr"
        | "aes-256-ctr"
        | "aes-128-cfb"
        | "aes-192-cfb"
        | "aes-256-cfb"
        | "rc4-md5"
        | "chacha20-ietf"
        | "xchacha20"
        | "none"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305" => cipher.as_str(),
        _ => bail!("不支持的 SS 加密方式"),
    };
    let mut node = proxy("ss", server, port, &name, cipher, password)?;
    if cipher.starts_with("2022-") {
        let size = if cipher == "2022-blake3-aes-128-gcm" {
            16
        } else {
            32
        };
        let mut keys = Vec::new();
        for part in password.split(':') {
            let key = decode64(part)?;
            ensure!(key.len() == size, "SS 2022 密钥长度无效");
            keys.push(STANDARD.encode(key));
        }
        node["password"] = keys.join(":").into();
    }
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if unescape(key)?.eq_ignore_ascii_case("plugin") {
            ensure!(node["plugin"].is_null(), "SS 插件重复");
            set_plugin(&mut node, &unescape(value)?)?;
        }
    }
    Ok(node)
}

fn plugin_path(raw: &str) -> Result<String> {
    let mut path = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(escaped @ ('\\' | ';' | '=' | ':')) => path.push(escaped),
                _ => bail!("SS 插件路径转义无效"),
            }
        } else {
            path.push(ch);
        }
    }
    Ok(path)
}

// Only translate options for built-in adapters. Never forward executable names,
// paths, command lines or arbitrary YAML keys from a share link.
fn set_plugin(node: &mut Value, raw: &str) -> Result<()> {
    // A quoted semicolon belongs to the value. Two backslashes quote each other.
    let mut escaped = false;
    let mut parts = raw.split(|ch| {
        let separator = ch == ';' && !escaped;
        escaped = ch == '\\' && !escaped;
        separator
    });
    let plugin = match parts.next() {
        Some("obfs-local" | "simple-obfs" | "obfs") => "obfs",
        Some("v2ray-plugin") => "v2ray-plugin",
        _ => bail!("不支持的 SS 插件"),
    };
    let mut opts = Value::Mapping(Mapping::new());
    for part in parts.filter(|p| !p.is_empty()) {
        let (key, value) = match part.split_once('=') {
            Some(pair) => pair,
            None if matches!(part, "tls" | "mux") => (part, "true"),
            _ => bail!("SS 插件参数缺少值"),
        };
        let (key, value) = match (plugin, key) {
            ("obfs", "obfs" | "mode") if matches!(value, "http" | "tls") => ("mode", value.into()),
            ("obfs", "obfs-host" | "host") | ("v2ray-plugin", "host") => {
                host(value)?;
                ("host", value.into())
            }
            ("v2ray-plugin", "mode") if value == "websocket" => ("mode", value.into()),
            ("v2ray-plugin", "path") if value.starts_with('/') => {
                ("path", plugin_path(value)?.into())
            }
            ("v2ray-plugin", "tls" | "mux") => {
                let enabled = match value {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ if key == "mux" => {
                        let count = value
                            .parse::<u16>()
                            .map_err(|_| anyhow!("SS 复用参数无效"))?;
                        count > 0
                    }
                    _ => bail!("SS 插件开关无效"),
                };
                (key, Value::Bool(enabled))
            }
            _ => bail!("不支持的 SS 插件参数"),
        };
        ensure!(opts[key].is_null(), "SS 插件参数重复");
        opts[key] = value;
    }
    if plugin == "v2ray-plugin" && opts["mode"].is_null() {
        opts["mode"] = "websocket".into();
    }
    ensure!(!opts["mode"].is_null(), "SS 插件缺少模式");
    node["plugin"] = plugin.into();
    node["plugin-opts"] = opts;
    Ok(())
}

fn parse_ssr(body: &str, mut name: String) -> Result<Value> {
    let decoded = text64(&unescape(body)?)?;
    let (target, query) = decoded.split_once('?').unwrap_or((&decoded, ""));
    // Work from the right so both bare and bracketed IPv6 addresses survive.
    let mut parts = target.rsplitn(6, ':');
    let mut field = || parts.next().ok_or_else(|| anyhow!("SSR 节点字段缺失"));
    let raw_password = field()?;
    let mut encoded = unescape(raw_password)?;
    // "/?" is a delimiter. Without a query, a final '/' can be Base64 data.
    // Accept a legacy trailing slash only if the entire token is not Base64.
    if raw_password.ends_with('/') && (decoded.contains('?') || decode64(&encoded).is_err()) {
        encoded.pop();
    }
    let password = text64(&encoded)?;
    let obfs = field()?.trim_end_matches("_compatible");
    let cipher = field()?;
    ensure!(!cipher.eq_ignore_ascii_case("chacha20"), "随附内核不支持旧版 SSR chacha20，请使用兼容的节点");
    let protocol = field()?.trim_end_matches("_compatible");
    let port = field()?;
    let server = field()?;
    ensure!(
        matches!(
            protocol,
            "origin"
                | "auth_sha1_v4"
                | "auth_aes128_md5"
                | "auth_aes128_sha1"
                | "auth_chain_a"
                | "auth_chain_b"
        ),
        "不支持的 SSR 协议"
    );
    ensure!(
        matches!(
            obfs,
            "plain"
                | "http_simple"
                | "http_post"
                | "random_head"
                | "tls1.2_ticket_auth"
                | "tls1.2_ticket_fastauth"
        ),
        "不支持的 SSR 混淆模式"
    );
    ensure!(
        matches!(
            cipher,
            "none"
                | "aes-128-cfb"
                | "aes-192-cfb"
                | "aes-256-cfb"
                | "aes-128-ctr"
                | "aes-192-ctr"
                | "aes-256-ctr"
                | "rc4"
                | "rc4-md5"
                | "rc4-md5-6"
                | "chacha20-ietf"
                | "salsa20"
        ),
        "不支持的 SSR 加密方式"
    );
    let mut node = proxy("ssr", server, port, &name, cipher, &password)?;
    node["protocol"] = protocol.into();
    node["obfs"] = obfs.into();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = match unescape(key)?.as_str() {
            "obfsparam" => "obfs-param",
            "protoparam" => "protocol-param",
            "remarks" if name.trim().is_empty() => "name",
            "plugin" => bail!("SSR 不支持插件"),
            _ => continue,
        };
        let value = text64(&unescape(value)?)?;
        if !value.trim().is_empty() {
            if key == "name" {
                name = value.trim().to_owned();
                node[key] = name.clone().into();
            } else {
                ensure!(node[key].is_null(), "SSR 参数重复");
                node[key] = value.into();
            }
        }
    }
    Ok(node)
}

// Verify that removing an unsupported method never converts a share link
// into another method or rejects the similarly named supported alternative.
pub(crate) fn check_bundled_methods() -> Result<()> {
    for (method, supported) in [("chacha20", false), ("chacha20-ietf", true)] {
        let body = URL_SAFE_NO_PAD.encode(format!("node.invalid:443:origin:{method}:plain:eA"));
        let node = parse(&format!("ssr://{body}"));
        if supported {
            ensure!(node?["cipher"].as_str() == Some(method));
        } else {
            ensure!(node.is_err());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip002_userinfo_ipv6_and_builtin_obfs() {
        let user = URL_SAFE_NO_PAD.encode("aes-256-gcm:ab:+@/?中文");
        let node = parse(&format!(
            "SS://{user}@[2001:db8::1]:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example#%E6%B5%8B%E8%AF%95%201"
        ))
        .unwrap();
        assert_eq!(node["type"], "ss");
        assert_eq!(node["name"], "测试 1");
        assert_eq!(node["server"], "2001:db8::1");
        assert_eq!(node["port"].as_u64(), Some(443));
        assert_eq!(node["password"], "ab:+@/?中文");
        assert_eq!(node["plugin"], "obfs");
        assert_eq!(node["plugin-opts"]["mode"], "tls");
        assert_eq!(node["plugin-opts"]["host"], "cdn.example");
    }

    #[test]
    fn clear_userinfo_and_websocket_options_are_decoded_once() {
        let node = parse(concat!(
            "ss://chacha20-ietf-poly1305:a%40b%3A%2520+%2F%23@ss.example:8443/",
            "?plugin=v2ray-plugin%3Btls%3Bhost%3Dedge.example%3Bpath%3D%2Fw%3Fm%3D1%3Bmux%3D0"
        ))
        .unwrap();
        assert_eq!(node["name"], "ss.example:8443");
        assert_eq!(node["password"], "a@b:%20+/#");
        assert_eq!(node["plugin"], "v2ray-plugin");
        assert_eq!(node["plugin-opts"]["mode"], "websocket");
        assert_eq!(node["plugin-opts"]["path"], "/w?m=1");
        assert_eq!(node["plugin-opts"]["tls"].as_bool(), Some(true));
        assert_eq!(node["plugin-opts"]["mux"].as_bool(), Some(false));
    }

    #[test]
    fn base64_userinfo_preserves_literal_percent_sequences_and_trailing_slash() {
        let raw = "aes-128-gcm:ab>%2F%ZZab?";
        let standard = STANDARD.encode(raw);
        assert!(standard.contains('+') && standard.ends_with('/'));
        let escaped = standard.replace('+', "%2B").replace('/', "%2F");
        for user in [standard, escaped, URL_SAFE_NO_PAD.encode(raw)] {
            let node = parse(&format!("ss://{user}@ss.example:443/")).unwrap();
            assert_eq!(node["password"], "ab>%2F%ZZab?");
        }
    }

    #[test]
    fn quoted_path_separators_are_not_plugin_options() {
        let node = parse(concat!(
            "ss://aes-128-gcm:test@ss.example:443/?plugin=v2ray-plugin",
            "%3Bpath%3D%2Fa%5C%3Btls%5C%3Dfalse%5C%5C%3Bmux%3D1"
        ))
        .unwrap();
        let opts = &node["plugin-opts"];
        assert_eq!(opts["path"], "/a;tls=false\\");
        assert!(opts["tls"].is_null());
        assert_eq!(opts["mux"].as_bool(), Some(true));
    }

    #[test]
    fn legacy_all_in_one_preserves_password_delimiters() {
        let body = STANDARD.encode("aes-128-gcm:pass@:word@legacy.example:65535");
        let node = parse(&format!("ss://{body}#Legacy")).unwrap();
        assert_eq!(node["server"], "legacy.example");
        assert_eq!(node["password"], "pass@:word");
        assert_eq!(node["port"].as_u64(), Some(65535));
    }

    #[test]
    fn ss2022_keys_are_checked_individually() {
        let a = STANDARD.encode([251_u8; 16]);
        let b = STANDARD.encode([255_u8; 16]);
        let node = parse(&format!(
            "ss://2022-blake3-aes-128-gcm:{a}%3A{b}@ss.example:1"
        ))
        .unwrap();
        assert_eq!(node["password"].as_str().unwrap(), format!("{a}:{b}"));
        assert!(parse(&format!("ss://2022-blake3-aes-256-gcm:{a}@ss.example:1")).is_err());
    }

    #[test]
    fn ssr_decodes_nested_fields_and_bare_ipv6() {
        let enc = |s: &str| URL_SAFE_NO_PAD.encode(s);
        let body = enc(&format!(
            "2001:db8::2:8080:auth_aes128_sha1:aes-128-cfb:tls1.2_ticket_auth:{}/?obfsparam={}&protoparam={}&remarks={}&group={}",
            enc("demo:+@"), enc("cdn.example"), enc("42:pass"), enc("示例"), enc("group")
        ));
        let node = parse(&format!("ssr://{body}")).unwrap();
        assert_eq!(node["type"], "ssr");
        assert_eq!(node["server"], "2001:db8::2");
        assert_eq!(node["port"].as_u64(), Some(8080));
        assert_eq!(node["name"], "示例");
        assert_eq!(node["password"], "demo:+@");
        assert_eq!(node["protocol"], "auth_aes128_sha1");
        assert_eq!(node["protocol-param"], "42:pass");
        assert_eq!(node["obfs"], "tls1.2_ticket_auth");
        assert_eq!(node["obfs-param"], "cdn.example");
        assert!(node["group"].is_null());
    }

    #[test]
    fn ssr_password_distinguishes_base64_data_from_query_delimiters() {
        let parse_tail = |tail: &str| {
            let body =
                URL_SAFE_NO_PAD.encode(format!("ssr.example:443:origin:aes-128-cfb:plain:{tail}"));
            parse(&format!("ssr://{body}"))
        };
        for (tail, password) in [
            ("YWI/", "ab?"),
            ("YWI//?remarks=bm9kZQ", "ab?"),
            ("YWI%2F", "ab?"),
            ("YWI%2F/?", "ab?"),
            ("YWI/?", "ab"),
            ("YQ%3D%3D/", "a"),
        ] {
            let node = parse_tail(tail).unwrap();
            assert_eq!(node["password"], password);
        }
        for tail in ["YWI%252F", "YWI%2", "YWI%0A", "YWI%3D%3D"] {
            assert!(parse_tail(tail).is_err());
        }
    }

    #[test]
    fn invalid_or_executable_options_are_rejected_without_echoing_input() {
        for target in [
            "aes-128-gcm:private@ss.example:0",
            "aes-128-gcm:private@ss.example:65536",
            "aes-128-gcm:private@ss.example:+1",
            "aes-128-gcm:private@bad host:80",
            "aes-128-gcm:private@[bad]:80",
            "aes-128-gcm:private@ss.example:80#%0A",
            "aes-128-gcm:private%ZZ@ss.example:80",
            "aes-128-gcm:private@ss.example:80?plugin=cmd.exe%3Bargs%3Dtest",
            "aes-128-gcm:private@ss.example:80?plugin=v2ray-plugin;exec=private",
            "aes-128-gcm:private@ss.example:80?plugin=v2ray-plugin;path=%2Fx%5C",
            "aes-128-gcm:private@ss.example:80?plugin=v2ray-plugin&plugin=v2ray-plugin",
            "aes-128-gcm:private@ss.example:80?plugin=obfs-local;obfs=tls;mode=http",
            "unknown:private@ss.example:80",
            "private!@ss.example:123",
        ] {
            let err = parse(&format!("ss://{target}")).unwrap_err();
            let message = format!("{err:#}");
            assert!(!message.contains("private") && !message.contains("ss.example"));
        }
        let raw = "ss.example:443:origin:aes-128-cfb:plain:!!!/?remarks=cHJpdmF0ZQ";
        let error = parse(&format!("ssr://{}", URL_SAFE.encode(raw))).unwrap_err();
        assert!(!format!("{error:#}").contains("ss.example"));
    }
}
