use anyhow::{anyhow, ensure, Result};
use serde_yaml::Value;

// A WebSocket "path" is a request target. Only check fields that can refer to
// certificates and keys on disk, allowing inline PEM and WireGuard material.
fn check_proxy_field(key: &str, item: &Value, wireguard: bool) -> Result<()> {
    const KEY_FIELDS: &[&str] = &[
        "ca",
        "certificate",
        "private-key",
        "client-cert",
        "client-key",
        "ca-file",
        "cert-file",
        "key-file",
        "private-key-file",
    ];
    if item.is_null()
        || !KEY_FIELDS
            .iter()
            .any(|field| key.eq_ignore_ascii_case(field))
    {
        return Ok(());
    }
    let text = item
        .as_str()
        .ok_or_else(|| anyhow!("证书或密钥应为内嵌文本"))?;
    let pem = text.trim_start().starts_with("-----BEGIN ") && text.contains("\n-----END ");
    let raw = text.strip_suffix('=').unwrap_or(text);
    let inline_wg = wireguard
        && key.eq_ignore_ascii_case("private-key")
        && raw.len() == 43
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
    ensure!(
        text.is_empty() || pem || inline_wg,
        "配置不能引用本地证书或密钥文件，请内嵌内容"
    );
    Ok(())
}

// Provider cache paths have already been removed and file-backed providers
// rejected by normalize. Check remaining references on both sides of the IPC.
// Only data fields can start with the literal text "file:".
#[derive(Clone, Copy, PartialEq)]
enum Field {
    Option,
    Text,
    HeaderMap,
}

pub(crate) fn check_files(doc: &Value) -> Result<()> {
    fn visit(value: &Value, proxy: bool, groups: bool, field: Field, depth: usize) -> Result<()> {
        ensure!(depth <= 64, "配置嵌套过深");
        match value {
            Value::Sequence(items) => {
                for item in items {
                    visit(item, proxy, groups, field, depth + 1)?;
                }
            }
            Value::Mapping(map) => {
                let headers = field == Field::HeaderMap;
                let kind = map.get("type").and_then(Value::as_str).unwrap_or_default();
                ensure!(
                    headers || !kind.eq_ignore_ascii_case("file"),
                    "配置不能引用本地文件"
                );
                let wireguard = kind.eq_ignore_ascii_case("wireguard");
                for (key, item) in map {
                    ensure!(
                        !matches!(
                            key,
                            Value::Tagged(_) | Value::Sequence(_) | Value::Mapping(_)
                        ),
                        "配置含不支持的字段名"
                    );
                    let key = key.as_str().unwrap_or_default();
                    if proxy && !headers {
                        check_proxy_field(key, item, wireguard)?;
                    }
                    // Never propagate Text into a nested mapping. Even a
                    // malformed map where a name should be must get checked.
                    let next = match key {
                        _ if headers => Field::Text,
                        "header" | "headers" if proxy || groups => Field::HeaderMap,
                        "name" if proxy || groups => Field::Text,
                        "password" | "username" if proxy => Field::Text,
                        "proxies" | "use" if groups => Field::Text,
                        _ => Field::Option,
                    };
                    visit(item, proxy, groups, next, depth + 1)?;
                }
            }
            Value::String(text) if field != Field::Text => ensure!(
                !text
                    .trim_start()
                    .get(..5)
                    .is_some_and(|s| s.eq_ignore_ascii_case("file:")),
                "配置不能引用本地文件"
            ),
            Value::Tagged(_) => anyhow::bail!("配置不支持自定义 YAML 标签"),
            _ => (),
        }
        Ok(())
    }
    let root = doc.as_mapping().ok_or_else(|| anyhow!("配置应为键值表"))?;
    for (key, value) in root {
        match key.as_str() {
            Some("proxy-providers") => {
                if let Some(providers) = value.as_mapping() {
                    for (name, entry) in providers {
                        ensure!(matches!(name, Value::String(_)), "节点提供者需要文本名称");
                        visit(entry, true, false, Field::Option, 0)?;
                    }
                }
            }
            Some("proxies") => visit(value, true, false, Field::Option, 0)?,
            Some("proxy-groups") => visit(value, false, true, Field::Option, 0)?,
            _ => visit(value, false, false, Field::Option, 0)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod portable_fields {
    use super::*;
    fn check(yaml: &str) -> Result<()> {
        check_files(&serde_yaml::from_str(yaml).unwrap())
    }
    #[test]
    fn literal_names_credentials_and_header_values_are_data() {
        check(r#"proxies: [{name: 'file:线路', type: http, username: 'FILE:name', password: 'file:pass', headers: {ca: x, type: file, hint: ['file:literal']}}]
proxy-groups: [{name: 'file:组', type: select, proxies: ['file:线路'], use: ['file:本地']}]
proxy-providers: {'file:本地': {type: inline, payload: [{name: 'file:成员', type: http, password: 'file:口令'}]}}"#).unwrap();
    }
    #[test]
    fn file_urls_tagged_keys_and_certificates_still_rejected() {
        for doc in [
            "proxy-groups: [{type: url-test, url: ' File:///probe'}]",
            "dns: {nameserver: ['FILE://resolver']}",
            "proxies: [{name: x, type: http, tls: {ca: cert.pem}}]",
            "proxies: [{name: x, type: http, !key headers: 0}]",
            "proxies: [{name: x, type: http, headers: {X: !tag x}}]",
            "proxies: [{name: x, type: http, password: {private-key: abc}}]",
            "proxy-providers: {P: {type: inline, payload: [{type: ssh, private-key: old}]}}",
            "proxy-providers: {P: {type: file, path: local}}",
            "proxy-providers: {P: {type: http, url: 'file:/local'}}",
        ] {
            assert!(check(doc).is_err(), "unexpected acceptance");
        }
    }
}
