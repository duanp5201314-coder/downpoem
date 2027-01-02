//! Display-only copy. Never use the masked document to start or reload a core.
use super::{encode_config_with, normalize, LAN_USER};
use anyhow::{bail, ensure, Result};
use serde_yaml::Value;

fn confidential_field(key: &str) -> bool {
    // Cover variants such as X-API-Key, private_key, authStr and HTTP-Headers.
    let mut key: String = key.chars().filter(char::is_ascii_alphanumeric).collect();
    key.make_ascii_lowercase();
    let exact = matches!(
        key.as_str(),
        "id" | "user" | "pass" | "ca" | "cert" | "grpcservicename"
        | "obfs" | "obfsparam" | "protocolparam"
    );
    const PARTS: &[&str] = &[
        "password", "passwd", "passphrase", "username", "uuid", "shortid", "token",
        "secret", "auth", "credential", "key", "cookie", "header", "certificate",
        "clientcert", "url", "path", "query", "psk",
    ];
    exact
        || key.ends_with("uri")
        || key.ends_with("uris")
        || PARTS.iter().any(|part| key.contains(*part))
}

fn sensitive_text(text: &str) -> bool {
    // A subscription can use any portion of a URI as its credential. Mask
    // whole strings, including links embedded in names, rules and DNS lists.
    if text.contains("//")
        || text.contains(['?', '@', '#', '\\'])
        || text.trim_start().starts_with('/')
        || text.contains("-----BEGIN ")
    {
        return true;
    }
    if !text.contains(['%', ':', '=', ' ']) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    [
        "%2f", "%3a", "%3f", "%40", "%23", "%25", "http:", "https:", "data:",
        "bearer ", "basic ", "token=", "password=", "secret=", "key=",
    ]
    .iter()
    .any(|marker| lower.contains(*marker))
}

fn mask(value: &mut Value) -> Result<()> {
    match value {
        Value::Mapping(map) => {
            for (key, child) in map.iter_mut() {
                let Value::String(field) = key else {
                    bail!("无法安全预览非文本字段名");
                };
                // Replacing a map key could collapse distinct providers.
                ensure!(!sensitive_text(field), "字段名可能含敏感信息，已阻止预览");
                if !child.is_null() && confidential_field(field) {
                    *child = Value::from("<redacted>");
                } else {
                    mask(child)?;
                }
            }
        }
        Value::Sequence(items) => {
            for item in items {
                mask(item)?;
            }
        }
        Value::String(text) if sensitive_text(text) => *value = Value::from("<redacted>"),
        Value::Tagged(_) => bail!("不支持预览带标签的配置"),
        _ => {}
    }
    Ok(())
}

pub(crate) fn preview_runtime_yaml(
    yaml: &str,
    port: u16,
    lan_password: Option<&str>,
    tun: bool,
    reveal_secrets: bool,
) -> Result<String> {
    let mut cfg = normalize(yaml)?;
    if !reveal_secrets {
        mask(&mut cfg)?;
    }
    let rendered = encode_config_with(cfg, port, 0, "<runtime-secret>", tun, lan_password)?;
    Ok(match lan_password.filter(|_| !reveal_secrets && !tun) {
        Some(password) => rendered.replace(
            &format!("{LAN_USER}:{password}"),
            &format!("{LAN_USER}:<redacted>"),
        ),
        None => rendered,
    })
}

/// Offline regression checks with synthetic data only.
pub(crate) fn check_preview_redaction() -> Result<()> {
    let sample = r#"
proxies:
  - name: example
    type: http
    port: 443
    UserName: CANARY_USER
    passWord: CANARY_PASS
    obfs: CANARY_OBFS
    protocol-param: CANARY_PARAM
    tls-psk: CANARY_PSK
    ws-opts:
      path: /CANARY_PATH
      Headers: {X-Custom: [CANARY_HEADER]}
    extra: [{Private_Key: CANARY_KEY}, {aUtH_sTr: CANARY_AUTH}, {X-API-KEY: CANARY_API}]
proxy-providers:
  source:
    type: http
    url: https://CANARY_LOGIN:CANARY_PW@example.invalid/CANARY_ID?q=CANARY_QUERY#CANARY_FRAGMENT
    header: {Authorization: [CANARY_BEARER]}
dns:
  nameserver: ['https://example.invalid/CANARY_DNS', 'https%3A%2F%2Fexample.invalid%2FCANARY_ENCODED']
  fallback: ['//example.invalid/CANARY_REL', '?q=CANARY_Q', '-----BEGIN PRIVATE KEY----- CANARY_PEM']
"#;
    let display = |input: &str, reveal| preview_runtime_yaml(input, 7890, None, true, reveal);
    let hidden = display(sample, false)?;
    ensure!(!hidden.contains("CANARY") && hidden.contains("<redacted>"));
    let doc: Value = serde_yaml::from_str(&hidden)?;
    ensure!(doc["proxies"][0]["name"] == "example");
    ensure!(doc["tun"]["enable"].as_bool() == Some(true));
    let shown = display(sample, true)?;
    ensure!(shown.matches("CANARY").count() == sample.matches("CANARY").count());
    ensure!(shown.contains("<runtime-secret>"));
    let lan_password = "abcdefghijkmnpqr";
    let lan = |reveal| preview_runtime_yaml("rules: ['MATCH,DIRECT']", 7890, Some(lan_password), false, reveal);
    let hidden = lan(false)?;
    ensure!(!hidden.contains(lan_password) && hidden.contains("river:<redacted>"));
    ensure!(lan(true)?.contains(&format!("river:{lan_password}")));
    for invalid in [
        "rules: [MATCH]\nhosts: {'https://example.invalid/CANARY': localhost}",
        "proxies: [CANARY",
    ] {
        let Err(error) = display(invalid, false) else {
            bail!("未能拒绝不安全预览");
        };
        ensure!(!error.to_string().contains("CANARY"));
    }
    Ok(())
}
