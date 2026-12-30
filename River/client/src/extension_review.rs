//! Compare only normalized trees. Neither names nor arbitrary mapping keys,
//! URLs, source text, parser errors or credentials enter a review message.
use crate::profiles::Profile;
use serde_yaml::Value;

pub(crate) const GRANT_WARNING: &str =
    "改动 YAML 原文或端口可能使原 TUN 授权失效，便携版不能重新授权。";

#[derive(Default)]
struct Links {
    total: usize,
    changed: bool,
}

impl Links {
    // The normalizer validates depth <= 64 and rules out tagged nodes. Check
    // both directions so additions/removals and same-count edits all register.
    fn inspect(&mut self, item: &Value, peer: Option<&Value>, url_field: bool) {
        match item {
            Value::Mapping(map) => {
                for (key, value) in map {
                    let named = key.as_str().is_some_and(|s| {
                        s.rsplit(['-', '_']).next().is_some_and(|part| part.eq_ignore_ascii_case("url"))
                    });
                    self.inspect(value, peer.and_then(Value::as_mapping).and_then(|m| m.get(key)), named);
                }
            }
            Value::Sequence(items) => {
                for (n, value) in items.iter().enumerate() {
                    self.inspect(value, peer.and_then(|p| p.get(n)), url_field);
                }
            }
            Value::String(text) if url_field || text.contains("://") => {
                self.total += 1;
                self.changed |= peer != Some(item);
            }
            _ => {}
        }
    }
}

fn count(v: Option<&Value>) -> usize {
    match v {
        Some(Value::Sequence(seq)) => seq.len(),
        Some(Value::Mapping(map)) => map.len(),
        Some(_) => 1,
        None => 0,
    }
}

fn label(name: &str, before: usize, after: usize, changed: bool) -> String {
    if changed {
        let effect = if before == after { "内容变化" } else { "数量变化" };
        format!("{name} {before} → {after}（{effect}）")
    } else {
        format!("{name} {after}（未变）")
    }
}

pub(super) fn describe(previous: Option<&Value>, next: &Value) -> String {
    let mut lines = vec![];
    if previous.is_none() {
        lines.push("旧结果不可用。以下仅列出新配置，请逐项复核。".to_owned());
    }
    const FIELDS: [(&str, &str); 9] = [
        ("proxies", "节点 proxies"),
        ("hosts", "主机映射 hosts"),
        ("dns", "解析设置 dns"),
        ("proxy-groups", "策略组"),
        ("proxy-providers", "节点提供者"),
        ("rule-providers", "规则提供者"),
        ("rules", "基础规则"),
        ("sub-rules", "子规则"),
        ("mode", "路由模式"),
    ];
    for (key, display) in FIELDS {
        let a = previous.and_then(|v| v.get(key));
        let b = next.get(key);
        if matches!(key, "proxies" | "hosts" | "dns") || a != b {
            lines.push(if previous.is_none() {
                format!("{display} {}", count(b))
            } else {
                label(display, count(a), count(b), a != b)
            });
        }
    }
    // Include every other engine-allowed field without printing a key from
    // untrusted input. A same-count edit (e.g. ipv6 true -> false) matters.
    let other = |doc: Option<&Value>| {
        doc.and_then(Value::as_mapping)
            .into_iter()
            .flat_map(|m| m.keys())
            .filter(|k| !FIELDS.iter().any(|(name, _)| k.as_str() == Some(*name)))
            .count()
    };
    let a = other(previous);
    let b = other(Some(next));
    if a != b || next.as_mapping().is_some_and(|m| m.iter().any(|(k, v)| {
        !FIELDS.iter().any(|(name, _)| k.as_str() == Some(*name))
            && previous.and_then(Value::as_mapping).and_then(|old| old.get(k)) != Some(v)
    })) {
        lines.push(label("其他网络设置（如 IPv6、流量嗅探）", a, b, true));
    }
    let mut old = Links::default();
    let mut new = Links::default();
    new.inspect(next, previous, false);
    let url = "外链 URL（含健康检查和解析地址）";
    if let Some(before) = previous {
        old.inspect(before, Some(next), false);
        lines.push(label(url, old.total, new.total, old.changed || new.changed));
    } else {
        lines.push(format!("{url} {}", new.total));
    }
    lines.join("\n")
}

// Run in the import worker using exactly the normalized documents already
// checked there. Keep only a redacted description and the untouched profile.
pub(crate) fn describe_import(p: &Profile, original: &Value, overlay: Option<&Value>) -> String {
    let empty = Value::Mapping(Default::default());
    let mut text = format!(
        "{} · 前置规则 {} 条 · 未启用草稿 {} 项\n原始 YAML\n{}",
        if p.url.is_some() { "含订阅地址" } else { "无订阅地址" },
        p.overrides.len(), p.snapshots.len(), describe(Some(&empty), original)
    );
    if p.enhancement.has_script() {
        text.insert_str(0, "旧脚本和旧结果已停用。仅保留内容，手动解除并重新核对前无法启动。\n");
    } else if let Some(applied) = overlay {
        text.push_str("\n已启用 YAML 扩展 · 原始 YAML → 已保存结果\n");
        text.push_str(&describe(Some(original), applied));
        if p.enhancement.rendered.as_deref() != Some(p.yaml.as_str()) {
            text.push_str("\n扩展结果的 YAML 原文与原始配置不同。");
        }
    }
    text
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { Single, Backup, Offline }

/// A review owns the exact profiles it describes. Nothing is fetched, parsed
/// or compiled a second time between consent and the library transaction.
pub(crate) struct ImportReview {
    items: Vec<Profile>,
    summaries: Vec<String>,
    revision: u64,
    kind: Kind,
    page: usize,
    pub(crate) confirmed: bool,
}

impl ImportReview {
    pub(crate) fn single(p: Profile, doc: &Value, revision: u64) -> Self {
        let summary = describe_import(&p, doc, None);
        Self {
            items: vec![p], summaries: vec![summary], revision,
            kind: Kind::Single, page: 0, confirmed: false,
        }
    }

    pub(crate) fn offline(p: Profile, doc: &Value, revision: u64) -> Self {
        Self { kind: Kind::Offline, ..Self::single(p, doc, revision) }
    }

    pub(crate) fn backup(items: Vec<Profile>, summaries: Vec<String>, revision: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(!items.is_empty() && items.len() == summaries.len(), "备份核对信息不完整");
        Ok(Self { items, summaries, revision, kind: Kind::Backup, page: 0, confirmed: false })
    }

    pub(crate) fn is_backup(&self) -> bool { self.kind == Kind::Backup }
    pub(crate) fn append_only(&self) -> bool { self.kind != Kind::Single }
    pub(crate) fn page(&self) -> usize { self.page }
    pub(crate) fn len(&self) -> usize { self.items.len() }
    pub(crate) fn summary(&self) -> &str { &self.summaries[self.page] }
    pub(crate) fn current(&self, revision: u64) -> bool { self.revision == revision }
    pub(crate) fn last(&self) -> bool { self.page + 1 == self.len() }

    pub(crate) fn turn(&mut self, forward: bool) {
        self.confirmed = false;
        if forward && !self.last() {
            self.page += 1;
        } else if !forward && self.page > 0 {
            self.page -= 1;
        }
    }

    pub(crate) fn approved(self, revision: u64) -> Option<Vec<Profile>> {
        (self.current(revision) && self.last() && self.confirmed).then_some(self.items)
    }
}
