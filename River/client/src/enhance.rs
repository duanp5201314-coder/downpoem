use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::io::{self, Write};

const MAX_CONFIG: usize = 16 * 1024 * 1024;
const MAX_MERGE: usize = 256 * 1024;
pub(crate) const SCRIPT_DISABLED: &str =
    "安全版停用脚本和原脚本结果。请在「配置扩展」清空脚本页并移除关联脚本，核对 YAML 变更后再保存。";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Enhancement {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<crate::layers::Layer>,
    pub merge: String,
    pub script: String,
    pub rendered: Option<String>,
}

impl Enhancement {
    pub fn active(&self) -> bool {
        !self.linked.is_empty() || !self.merge.trim().is_empty() || !self.script.trim().is_empty()
    }

    pub(crate) fn has_script(&self) -> bool {
        !self.script.trim().is_empty() || self.linked.iter().any(|layer| layer.kind.script())
    }

    /// Block legacy rendered output too. Never silently fall back to the
    /// unmodified profile when an active extension is no longer supported.
    pub(crate) fn ensure_safe(&self) -> Result<()> {
        ensure!(!self.has_script(), SCRIPT_DISABLED);
        Ok(())
    }

    /// Only declarative YAML can reach the compiler in the portable build.
    pub fn compile(&self, base: &str, name: &str) -> Result<Self> {
        self.ensure_safe()?;
        if !self.active() {
            return Ok(Self::default());
        }
        ensure!(self.merge.len() <= MAX_MERGE, "合并配置超过 256 KiB");

        // Applying defaults before the patch could generate a group or rule
        // that still points at a node removed by the user.
        let mut doc = crate::merge::parse_mapping(base)?;
        let generated_default = doc
            .get("rules")
            .and_then(Value::as_sequence)
            .is_none_or(Vec::is_empty);
        crate::layers::apply(&mut doc, name, &self.linked)?;
        if !self.merge.trim().is_empty() {
            crate::merge::apply(&mut doc, &self.merge)?;
        }
        // Persist only what the engine allowlist accepted.
        let mut normalized = crate::engine::normalize(&encode(doc)?)?;
        // A node-only subscription relies on an implicit catch-all. Generate
        // it after editing so that it targets the *new* default group.
        if generated_default {
            let has_match = normalized["rules"].as_sequence().is_some_and(|list| {
                list.iter().filter_map(Value::as_str).any(|line| {
                    let kind = line.split(',').next().unwrap_or("").trim();
                    kind.eq_ignore_ascii_case("MATCH") || kind.eq_ignore_ascii_case("FINAL")
                })
            });
            if !has_match {
                if let Some(name) = normalized["proxy-groups"][0]["name"].as_str() {
                    ensure!(!name.contains(','), "生成默认规则时策略组名不能含逗号");
                    let fallback = Value::from(format!("MATCH,{name}"));
                    if let Some(rules) = normalized["rules"].as_sequence_mut() {
                        rules.push(fallback);
                    }
                }
            }
        }
        let rendered = encode(normalized)?;
        crate::engine::validate(&rendered)?;
        Ok(Self {
            linked: self.linked.clone(),
            merge: self.merge.clone(),
            script: String::new(),
            rendered: Some(rendered),
        })
    }
}

// Bound escaped text and indentation while encoding, even when a compact
// input expands substantially through YAML aliases.
fn encode(doc: Value) -> Result<String> {
    #[derive(Default)]
    struct Buffer(Vec<u8>);
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > MAX_CONFIG - self.0.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut buf = Buffer::default();
    serde_yaml::to_writer(&mut buf, &doc)
        .map_err(|_| anyhow!("扩展结果无法写入 YAML 或超过 16 MiB"))?;
    String::from_utf8(buf.0).map_err(|_| anyhow!("扩展结果不是有效的 UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "rules: ['MATCH,DIRECT']";

    fn patch(merge: &str) -> Enhancement {
        Enhancement {
            merge: merge.into(),
            ..Default::default()
        }
    }

    #[test]
    fn patching_a_node_subscription_keeps_implicit_match() {
        let nodes = "proxies: [{name: a, type: http}]";
        let saved = patch("prepend-rules: ['DOMAIN,yaml-demo.invalid,REJECT']")
            .compile(nodes, "demo")
            .unwrap();
        let result: Value = serde_yaml::from_str(saved.rendered.as_deref().unwrap()).unwrap();
        assert_eq!(result["rules"][1], "MATCH,节点选择");
        let saved = patch("rules: ['MATCH,REJECT']")
            .compile(nodes, "demo")
            .unwrap();
        let result: Value = serde_yaml::from_str(saved.rendered.as_deref().unwrap()).unwrap();
        assert_eq!(result["rules"].as_sequence().unwrap().len(), 1);
    }
    #[test]
    fn disabled_clears_stale_result_without_parsing() {
        let mut edit: Enhancement = serde_json::from_str("{}").unwrap();
        edit.merge = " \t\n".into();
        edit.script = "\r\n".into();
        edit.rendered = Some("stale".into());
        assert!(!edit.active());
        let cleared = edit.compile("[", "example").unwrap();
        assert!(cleared.rendered.is_none() && !cleared.active());
    }

    #[test]
    fn expands_base_then_merges_and_saves_only_normalized_yaml() {
        let base = r#"
defaults: &defaults {type: select, proxies: [DIRECT]}
proxy-groups:
  - <<: *defaults
    name: Group
rules: ['MATCH,Group']
"#;
        let mut edit = patch(
            r#"
prepend-rules: ['DOMAIN,example.test,DIRECT']
mixed-port: 1234
external-controller: 0.0.0.0:1234
dns: {enable: true, listen: '0.0.0.0:53'}
proxy-providers:
  remote: {type: http, url: 'https://example.invalid/sub', path: '../outside'}
"#,
        );
        edit.rendered = Some("stale".into());
        let saved = edit.compile(base, "example").unwrap();
        assert!(saved.active());
        assert_eq!(saved.merge, edit.merge);
        let doc: Value = serde_yaml::from_str(saved.rendered.as_deref().unwrap()).unwrap();
        assert_eq!(doc["proxy-groups"][0]["type"], "select");
        assert_eq!(doc["rules"][0], "DOMAIN,example.test,DIRECT");
        assert_eq!(doc["rules"][1], "MATCH,Group");
        assert_eq!(doc["dns"]["enable"], true);
        assert!(doc["dns"].get("listen").is_none());
        assert!(doc["proxy-providers"]["remote"].get("path").is_none());
        for key in ["defaults", "mixed-port", "external-controller"] {
            assert!(doc.get(key).is_none());
        }
    }

    #[test]
    fn rejects_file_references_and_invalid_yaml_without_echoing_input() {
        for (base, merge) in [
            ("[private-marker", "mode: rule"),
            (BASE, "rules: [private-marker"),
            (
                BASE,
                "rule-providers: {a: {type: file, path: private-marker}}",
            ),
            (BASE, "dns: {nameserver: ['file:///private-marker']}"),
            (
                BASE,
                "proxies: [{name: A, type: ssh, private-key: private-marker}]",
            ),
            (
                BASE,
                "proxies: [{name: B, type: wireguard, private-key: '../private-marker'}]",
            ),
            (
                BASE,
                "proxy-providers: {p: {type: inline, payload: \
                [{name: A, type: hysteria2, ca: private-marker}]}}",
            ),
        ] {
            let err = patch(merge).compile(base, "example").err().unwrap();
            assert!(!format!("{err:#}").contains("private-marker"));
        }
    }

    #[test]
    fn rejects_deep_base_before_merging() {
        let base = format!("x: {}0{}\n{BASE}", "[".repeat(64), "]".repeat(64));
        assert!(patch("mode: rule").compile(&base, "example").is_err());
    }

    #[test]
    fn preserves_transport_paths_and_inline_wireguard_keys() {
        let edit = patch(
            r#"
proxies:
  - {name: A, type: vmess, ws-opts: {path: /websocket}}
  - {name: B, type: wireguard, private-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
"#,
        );
        let saved = edit.compile(BASE, "example").unwrap();
        let doc: Value = serde_yaml::from_str(saved.rendered.as_deref().unwrap()).unwrap();
        assert_eq!(doc["proxies"][0]["ws-opts"]["path"], "/websocket");
        assert!(doc["proxies"][1]["private-key"].is_string());
    }

    #[test]
    fn enforces_merge_limit_before_parsing() {
        let mut merge = String::from("mode: rule\n#");
        merge.push_str(&"a".repeat(MAX_MERGE - merge.len()));
        assert!(patch(&merge).compile(BASE, "example").is_ok());
        merge.push('a');
        assert!(patch(&merge).compile(BASE, "example").is_err());
    }
}
