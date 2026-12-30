//! Redacted diagnostics for explicit local library, backup and in-memory checks.
//! Never evaluate extensions, load pending YAML, follow a provider, or print
//! user-supplied names, paths, URLs or exception text.
pub(crate) mod panel;
use super::{inspected_shape, profiles, Shape};
use anyhow::Result;
use serde_yaml::Value;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(super) struct Inspection {
    pub(super) audit: crate::migration::Audit,
    summary: Summary,
}

#[derive(Default)]
pub(super) struct Summary {
    blocked_scripts: usize,
    pending: usize,
    repeated: usize,
    hidden: usize,
    remote_nodes: usize,
    remote_rules: usize,
    plain_http: usize,
    mrs: usize,
    unsupported_mrs: usize,
    bad_references: usize,
    possible_recursion: usize,
    service_only: usize,
}

// Shared by both CLI paths and the desktop. Never load inactive drafts or
// pending YAML. Only compare a saved source if disabling an active extension
// could bring a remote provider back. Keep one normalized tree at a time.
fn inspect_one(
    profile: &profiles::Profile,
    original: Option<&str>,
    summary: &mut Summary,
) -> Result<Shape> {
    let base = profile.base()?;
    let shape = if profile.overrides.is_empty() {
        inspected_shape(base, Some(summary))?
    } else {
        inspected_shape(&profile.archival_yaml()?, Some(summary))?
    };
    if let Some(raw) = original.filter(|s| shape.remote == 0 && *s != base) {
        let source = crate::engine::normalize(raw)?;
        if ["proxy-providers", "rule-providers"].iter().any(|key| {
            source[*key]
                .as_mapping()
                .is_some_and(|m| m.values().any(|entry| entry["type"] == "http"))
        }) {
            summary.hidden += 1;
        }
    }
    Ok(shape)
}

impl Inspection {
    pub(super) fn library(profiles: &mut [profiles::Profile]) -> Result<Self> {
        // check_items clears scheduling metadata, including an unreviewed
        // candidate. Count it first, without parsing or retaining its content.
        let pending = profiles
            .iter()
            .filter(|p| p.schedule.pending.is_some())
            .count();
        if !profiles.is_empty() {
            crate::archive::check_items(profiles)?;
        }
        Self::checked(profiles, pending)
    }

    pub(super) fn backup(profiles: &[profiles::Profile]) -> Result<Self> {
        // Decoding has already validated each item and reset its schedule.
        Self::checked(profiles, 0)
    }

    fn checked(items: &[profiles::Profile], pending: usize) -> Result<Self> {
        let mut result = Self::default();
        result.summary.pending = pending;
        let mut names = HashSet::new();
        for p in items {
            if !names.insert(p.name.trim()) {
                result.summary.repeated += 1;
            }
            let original = p.enhancement.active().then_some(p.yaml.as_str());
            // The audit counts syntax only. Disclose blocked activation
            // separately rather than treating a script as a format error.
            let shape = inspect_one(p, original, &mut result.summary)?;
            if p.enhancement.has_script() {
                result.summary.blocked_scripts += 1;
            }
            // A cached result may still be syntactically valid. It cannot
            // count as TUN-ready or give a successful readiness exit status.
            result.audit.add(p, shape.remote, shape.service && !p.enhancement.has_script());
        }
        Ok(result)
    }

    pub(super) fn print(&self) {
        let s = &self.summary;
        if s.blocked_scripts != 0 {
            println!("有 {} 份配置含已停用的脚本。旧结果只做静态检查，不能启动或转为独立副本。请解除脚本并核对 YAML 后重新保存。", s.blocked_scripts);
        }
        if s.remote_nodes + s.remote_rules != 0 {
            println!(
                "生效配置中的远程节点提供者 {} 项，远程规则提供者 {} 项。其中明文 HTTP {} 项，声明 MRS {} 项。",
                s.remote_nodes, s.remote_rules, s.plain_http, s.mrs
            );
        }
        if s.unsupported_mrs != 0 {
            println!("有 {} 项规则的类型不支持直接匹配 MRS 文件。请复核规则类型并提供等效的 YAML 或文本。", s.unsupported_mrs);
        }
        let supported_mrs = s.mrs - s.unsupported_mrs;
        if supported_mrs > 64 {
            println!("可匹配 MRS 的规则超过单批 64 份文件限制。其余规则请另选等效的 YAML 或文本。");
        }
        if supported_mrs != 0 {
            println!(
                "每批 MRS 的压缩文件和解码文本合计不得超过 8 MiB。仅按声明统计，未读取规则文件。"
            );
        }
        if s.hidden != 0 && s.blocked_scripts == 0 {
            println!("有 {} 份配置的生效内容已无远程提供者，原始配置仍保留引用。停用扩展前建议另存生效内容的离线副本。", s.hidden);
        }
        if s.pending != 0 {
            println!(
                "待审更新 {} 份。备份不含待审内容，请先在原库核对。",
                s.pending
            );
        }
        if s.repeated != 0 {
            println!(
                "有 {} 份配置与前项重名。请按库中顺序核对提供者文件，恢复备份会追加配置。",
                s.repeated
            );
        }
        if s.bad_references != 0 {
            println!("有 {} 份配置的引用或规则结构异常。请核对策略组的 use、RULE-SET、SUB-RULE 和前置规则。", s.bad_references);
        }
        if s.possible_recursion != 0 {
            println!("有 {} 份配置的 SUB-RULE 存在潜在循环。请检查子规则调用顺序，静态检查未判断条件能否同时命中。", s.possible_recursion);
        }
        if s.service_only != 0 {
            println!(
                "另有 {} 份配置未通过服务格式校验。请核对外部证书、文件和不支持的字段。",
                s.service_only
            );
        }
        if self.audit.ok > 256 || self.audit.remote > 512 {
            println!(
                "整库离线转换一次最多处理 256 份配置、匹配 512 个提供者文件。请分批制作副本。"
            );
        }
        if s.possible_recursion != 0 || s.hidden != 0 {
            println!("上述风险仅作提示。即使返回 0，也只代表当前生效内容通过静态检查。");
        }
    }
}

impl Summary {
    // Called with the exact document used by the ordinary shape check, after
    // applying priority rules. Keep a single normalized tree in memory.
    pub(super) fn observe(&mut self, doc: &Value, shape: &Shape, references: bool) {
        self.plain_http += shape.plain_http;
        let mut rules = 0;
        if let Some(providers) = doc["rule-providers"].as_mapping() {
            for entry in providers.values().filter(|entry| entry["type"] == "http") {
                rules += 1;
                if entry["format"] == "mrs" {
                    self.mrs += 1;
                    if !matches!(entry["behavior"].as_str(), Some("domain" | "ipcidr")) {
                        self.unsupported_mrs += 1;
                    }
                }
            }
        }
        self.remote_rules += rules;
        self.remote_nodes += shape.remote.saturating_sub(rules);
        if !references {
            self.bad_references += 1;
        }
        if recursive_subrules(doc) {
            self.possible_recursion += 1;
        }
    }

    pub(super) fn failed_service(&mut self) {
        self.service_only += 1;
    }
}

/// Check only top-level SUB-RULE edges reachable from the effective rules.
/// An unrelated invalid reference must not hide a reachable back edge.
/// This is advisory: conditions along the cycle may be exclusive.
fn recursive_subrules(doc: &Value) -> bool {
    let Some(table) = doc["sub-rules"].as_mapping().filter(|m| !m.is_empty()) else {
        return false;
    };
    let Some(main) = doc["rules"].as_sequence() else {
        return false;
    };
    // Iterative DFS avoids call-stack growth for long chains. A completed
    // branch can be shared by any number of callers without being a cycle.
    let mut active = HashMap::<&str, bool>::new();
    let mut stack = vec![(None::<&str>, main.iter())];
    while let Some((source, rules)) = stack.last_mut() {
        let Some(rule) = rules.next() else {
            if let Some(name) = *source {
                active.insert(name, false);
            }
            stack.pop();
            continue;
        };
        let Some((kind, rest)) = rule.as_str().and_then(|s| s.split_once(',')) else {
            continue;
        };
        if !kind.trim().eq_ignore_ascii_case("SUB-RULE") {
            continue;
        }
        let Some((condition, target)) = rest.rsplit_once(',') else {
            continue;
        };
        let condition = condition.trim();
        let target = target.trim();
        if target.is_empty() || !condition.starts_with('(') || !condition.ends_with(')') {
            continue;
        }
        match active.get(target) {
            Some(true) => return true,
            Some(false) => continue,
            None => {}
        }
        if let Some(children) = table.get(target).and_then(Value::as_sequence) {
            active.insert(target, true);
            stack.push((Some(target), children.iter()));
        }
    }
    false
}
