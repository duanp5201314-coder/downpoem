//! Import a complete list of share links or leave a native YAML profile alone.
use anyhow::{anyhow, bail, ensure, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_yaml::Value;
use std::borrow::Cow;
use std::collections::HashMap;

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_LINK_BYTES: usize = 64 * 1024;
const MAX_NODES: usize = 10_000;

pub fn convert(raw: &str) -> Result<Option<String>> {
    ensure!(raw.len() <= MAX_BYTES, "单份配置不能超过 8 MiB");
    let raw = raw.trim_start_matches('\u{feff}');
    if raw.contains("://") && looks_like_list(raw) {
        return convert_list(raw).map(Some);
    }

    // Don't allocate a copy of an ordinary YAML subscription.
    let text = raw.trim();
    if text.len() < 7
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b"+/-_=".contains(&b))
    {
        return Ok(None);
    }
    let compact: Cow<'_, [u8]> = if text.bytes().any(|b| b.is_ascii_whitespace()) {
        Cow::Owned(text.bytes().filter(|b| !b.is_ascii_whitespace()).collect())
    } else {
        Cow::Borrowed(text.as_bytes())
    };
    let url_safe = compact.contains(&b'-') || compact.contains(&b'_');
    let alphabet = match (url_safe, compact.ends_with(b"=")) {
        (false, true) => STANDARD,
        (false, false) => STANDARD_NO_PAD,
        (true, true) => URL_SAFE,
        (true, false) => URL_SAFE_NO_PAD,
    };
    let bytes = alphabet
        .decode(&compact)
        .map_err(|_| anyhow!("订阅的 Base64 编码无效"))?;
    drop(compact);
    let decoded =
        std::str::from_utf8(&bytes).map_err(|_| anyhow!("解码后的订阅不是 UTF-8 文本"))?;
    convert_list(decoded.trim_start_matches('\u{feff}')).map(Some)
}

fn entries(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    })
}

fn starts_with_uri(line: &str) -> bool {
    let Some((scheme, _)) = line.split_once("://") else {
        return false;
    };
    // Check URI syntax, not the supported protocol list. Unknown schemes
    // must still reach parse_entry so that a bad list fails as a whole.
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn looks_like_list(text: &str) -> bool {
    let mut yaml_prefix = false;
    for (_, line) in entries(text) {
        let possible_key = line.ends_with(':') || line.contains(": ") || line.contains(":\t");
        if starts_with_uri(line) {
            // Ordinary lists need no YAML parse. Only check ambiguous input:
            // a URI could be a mapping key or part of a multiline YAML value.
            // Bare broken lines followed by links also form a valid YAML plain
            // scalar, so never use YAML success alone to accept those lists.
            return !(yaml_prefix || possible_key)
                || serde_yaml::from_str::<serde::de::IgnoredAny>(text).is_err();
        }
        yaml_prefix |= possible_key
            || line.starts_with(['{', '[', '"', '\'', '|', '>', '!', '&', '%'])
            || matches!(line, "---" | "-" | "?")
            || line.starts_with("--- ")
            || line.starts_with("- ")
            || line.starts_with("? ");
    }
    false
}

fn parse_entry(line: &str, row: usize) -> Result<Value> {
    ensure!(
        line.len() <= MAX_LINK_BYTES,
        "第 {row} 行节点链接超过 64 KiB"
    );
    let (scheme, payload) = line
        .split_once("://")
        .ok_or_else(|| anyhow!("第 {row} 行不是节点链接"))?;
    ensure!(
        !payload.is_empty() && !line.chars().any(char::is_control),
        "第 {row} 行节点链接无效"
    );
    let mut link = Cow::Borrowed(line);
    if scheme.bytes().any(|c| c.is_ascii_uppercase()) {
        link.to_mut()[..scheme.len()].make_ascii_lowercase();
    }
    let parsed = match &link[..scheme.len()] {
        "ss" | "ssr" => crate::node_ss::parse(&link),
        "vmess" => crate::node_vmess::parse(&link),
        "vless" | "trojan" | "hysteria2" | "hy2" | "tuic" | "socks" | "socks5" | "http"
        | "https" | "anytls" => crate::node_url::parse(&link),
        _ => bail!("第 {row} 行的节点协议暂不支持"),
    };
    // Never attach a parser error chain that could contain the original link.
    parsed.map_err(|_| anyhow!("第 {row} 行的节点参数无效或暂不支持"))
}

fn make_unique(name: &mut String, used: &mut HashMap<String, usize>) {
    // Remember the next suffix for each base so repeated names don't rescan
    // all their predecessors. Generated names also reserve their own slot.
    while let Some(next) = used.get_mut(name) {
        let candidate = format!("{name} ({next})");
        *next += 1;
        if !used.contains_key(&candidate) {
            *name = candidate;
            break;
        }
    }
    used.insert(name.clone(), 2);
}

fn convert_list(text: &str) -> Result<String> {
    let count = entries(text).take(MAX_NODES + 1).count();
    ensure!(count > 0, "订阅中没有节点链接");
    ensure!(count <= MAX_NODES, "单份订阅不能超过 {MAX_NODES} 个节点");
    let mut yaml = b"proxies:\n".to_vec();
    let mut used = HashMap::new();
    for name in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
    ] {
        used.insert(name.to_owned(), 2);
    }
    for (row, line) in entries(text) {
        let mut node = parse_entry(line, row)?;
        let Some(Value::String(name)) = node.get_mut("name") else {
            bail!("第 {row} 行节点缺少名称");
        };
        ensure!(
            !name.trim().is_empty() && !name.chars().any(char::is_control),
            "第 {row} 行节点名称无效"
        );
        make_unique(name, &mut used);
        // Each one-element sequence contributes one YAML list item. Discard
        // the parsed node immediately, keeping only names and bounded output.
        serde_yaml::to_writer(&mut yaml, &[node]).map_err(|_| anyhow!("生成节点配置失败"))?;
        ensure!(yaml.len() <= MAX_BYTES, "转换后的配置超过 8 MiB");
    }
    String::from_utf8(yaml).map_err(|_| anyhow!("生成节点配置失败"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes(text: &str) -> Vec<Value> {
        let yaml = convert(text).unwrap().unwrap();
        let mut config: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(config.as_mapping().unwrap().len(), 1);
        std::mem::take(config["proxies"].as_sequence_mut().unwrap())
    }

    #[test]
    fn preserves_yaml_including_provider_urls() {
        for yaml in [
            "proxy-providers:\n  p:\n    type: http\n    url: https://example.invalid/a",
            "# https://example.invalid\nproxies: []",
            "description: |\n  socks5://127.0.0.1:1080\nrules: [MATCH,DIRECT]",
            r#"{"proxies":[],"url":"https://example.invalid/a"}"#,
            "\u{feff}---\nmode: rule",
            "",
        ] {
            assert!(convert(yaml).unwrap().is_none());
        }
    }

    #[test]
    fn leaves_native_uri_values_and_block_scalars_untouched() {
        for yaml in [
            "\u{feff}---\r\n\"description\": |-\r\n  socks5://127.0.0.1:1080\r\nproxies: []\r\n",
            "'note: with colon': >2+\n  private+v2://example.invalid\n\n  ss://\n",
            "\"url\":\n  https://example.invalid/a\nproxies: []",
            "proxies: []\n'note': \"first line\n  http://example.invalid\n  last line\"",
            "urls: [\n  private://example.invalid,\n  http://example.invalid\n]",
            "'https://example.invalid/a': value\nproxies: []",
            "https://example.invalid/a: value\nproxies: []",
            "note: prefix=https://example.invalid/a\nproxies: []",
            "|-\n  socks5://127.0.0.1:1080\n  private://example.invalid",
            ">\n  https://example.invalid/a\n",
            "token=https://example.invalid/a",
        ] {
            // None tells both file and text imports to use the original bytes.
            assert!(convert(yaml).unwrap().is_none());
        }
    }

    #[test]
    fn standalone_unknown_schemes_are_reported_without_echoing_the_link() {
        for scheme in ["private", "Custom+v2", "x.y-z"] {
            let link = format!("# comment\n  {scheme}://secret@example.invalid/a");
            for input in [&link, &STANDARD.encode(&link)] {
                let error = format!("{:#}", convert(input).unwrap_err());
                assert_eq!(error, "第 2 行的节点协议暂不支持");
            }
        }
    }

    #[test]
    fn mixed_list_keeps_order_and_protects_existing_names() {
        let list = nodes(concat!(
            "\u{feff}# example\r\n  SOCKS5://127.0.0.1:1080#A  \r\n\r\n",
            "http://127.0.0.1:8080#A%20%282%29\n",
            "socks5://127.0.0.1:1081#A\n",
            "http://127.0.0.1:8081#A\n",
            "http://127.0.0.1:8082#DIRECT\n",
            "ss://aes-128-gcm:test%40pass@ss.example:443#SS%20Demo",
        ));
        let names: Vec<_> = list.iter().map(|n| n["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            ["A", "A (2)", "A (3)", "A (4)", "DIRECT (2)", "SS Demo"]
        );
        assert_eq!(list[0]["type"], "socks5");
        assert_eq!(list[1]["type"], "http");
        assert_eq!(list[5]["type"], "ss");
    }

    #[test]
    fn decodes_both_alphabets_padding_and_wrapped_lines() {
        let mut plain = "\u{feff}socks5://127.0.0.1:1080#A~~~\nhttp://127.0.0.1:8080#B".to_owned();
        while plain.len() % 3 != 1 {
            plain.push(' ');
        }
        let expected = nodes(&plain);
        assert!(STANDARD.encode(&plain).contains('+'));
        for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
            let encoded = engine.encode(&plain);
            let (first, rest) = encoded.split_at(15);
            assert_eq!(nodes(&format!("\u{feff} {first}\r\n\t{rest}\n")), expected);
        }
    }

    #[test]
    fn vmess_in_an_encoded_list_keeps_yaml_punctuation_in_the_name() {
        let node = serde_json::json!({
            "v": "2", "ps": "测试: [a] # b", "add": "node.example", "port": "443",
            "id": "01234567-89ab-4cde-8123-456789abcdef"
        });
        let vmess = STANDARD.encode(node.to_string());
        let plain = format!("vmess://{vmess}\nsocks5://127.0.0.1:1080#A");
        let parsed = nodes(&URL_SAFE_NO_PAD.encode(plain));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["type"], "vmess");
        assert_eq!(parsed[0]["name"], "测试: [a] # b");
        assert_eq!(parsed[1]["name"], "A");
    }

    #[test]
    fn invalid_items_reject_the_whole_list_without_exposing_data() {
        let good = "socks5://127.0.0.1:1080#A";
        for bad in [
            "private://secret@invalid",
            "broken-secret",
            "invalid: secret",
            "vmess://secret!",
            "ss://",
        ] {
            for text in [format!("{good}\n{bad}"), format!("{bad}\n{good}")] {
                for input in [&text, &STANDARD.encode(&text)] {
                    let err = format!("{:#}", convert(input).unwrap_err());
                    assert!(err.contains("行"));
                    assert!(
                        !err.contains("secret") && !err.contains("private") && !err.contains("://")
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_bad_envelopes_and_excessive_inputs() {
        assert!(convert("c3M6Ly8===").is_err());
        assert!(convert(&STANDARD.encode([0xff; 16])).is_err());
        assert!(convert(&STANDARD.encode("# empty\n")).is_err());
        assert!(convert(&"a".repeat(MAX_BYTES + 1)).is_err());
        assert!(convert(&format!("ss://{}", "a".repeat(MAX_LINK_BYTES))).is_err());
        assert!(convert(&"socks5://127.0.0.1:1080\n".repeat(MAX_NODES + 1)).is_err());
    }
}
