//! Imported profile extensions are self-contained snapshots, not paths. Only
//! declarative YAML layers can be applied. Script drafts remain inert.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Rules,
    Proxies,
    Groups,
    GlobalMerge,
    GlobalScript,
    Merge,
    Script,
}

impl Kind {
    pub fn script(self) -> bool {
        matches!(self, Self::Script | Self::GlobalScript)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Rules => "规则覆写",
            Self::Proxies => "节点覆写",
            Self::Groups => "策略组覆写",
            Self::GlobalMerge => "全局合并覆写",
            Self::GlobalScript => "全局脚本",
            Self::Merge => "配置合并覆写",
            Self::Script => "配置脚本",
        }
    }
    pub(crate) fn expected(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Proxies => "proxies",
            Self::Groups => "groups",
            Self::GlobalMerge | Self::Merge => "merge",
            _ => "script",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layer {
    pub kind: Kind,
    pub source: String,
}

fn named(item: &Value) -> Option<&str> {
    item.as_str().or_else(|| item.get("name")?.as_str())
}
fn list(doc: &mut Value, key: &str) -> Result<Vec<Value>> {
    match doc.as_mapping_mut().context("覆写需要键值表")?.remove(key) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Sequence(seq)) => Ok(seq),
        _ => anyhow::bail!("覆写字段 {key} 应为列表"),
    }
}
fn sequence(doc: &mut Value, kind: Kind, mut patch: Value) -> Result<()> {
    let key = if kind == Kind::Groups {
        "proxy-groups"
    } else {
        kind.expected()
    };
    let mut first = list(&mut patch, "prepend")?;
    let last = list(&mut patch, "append")?;
    let delete = list(&mut patch, "delete")?;
    ensure!(
        patch.as_mapping().is_some_and(Mapping::is_empty),
        "独立列表仅支持 prepend、append、delete"
    );
    if first.is_empty() && last.is_empty() && delete.is_empty() {
        return Ok(());
    }
    let removed = delete
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.trim().is_empty())
                .context("删除项应为规则或名称")
        })
        .collect::<Result<HashSet<_>>>()?;
    let mut additions = Vec::<String>::new();
    for item in first.iter().chain(&last) {
        if kind == Kind::Rules {
            ensure!(
                item.as_str().is_some_and(|s| !s.trim().is_empty()),
                "规则列表包含空值或无效条目"
            );
        } else {
            let node = item
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .context("节点或组缺少名称")?;
            ensure!(item["type"].as_str().is_some(), "节点或组缺少类型");
            if kind == Kind::Proxies {
                additions.push(node.to_owned());
            }
        }
    }
    let middle = list(doc, key)?;
    first.extend(
        middle
            .into_iter()
            .filter(|v| named(v).is_none_or(|n| !removed.contains(n))),
    );
    first.extend(last);
    doc[key] = Value::Sequence(first);
    if kind != Kind::Proxies {
        return Ok(());
    }
    let Some(groups) = doc.get_mut("proxy-groups").and_then(Value::as_sequence_mut) else {
        return Ok(());
    };
    let mut consumed = false;
    for group in groups {
        let place = !consumed
            && !additions.is_empty()
            && group["type"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("select"));
        if group.get("proxies").is_none() && !place {
            continue;
        }
        let mut members = list(group, "proxies")?;
        members.retain(|v| v.as_str().is_none_or(|name| !removed.contains(name)));
        if place {
            consumed = true;
            let mut all: Vec<Value> = additions.drain(..).map(Value::String).collect();
            all.append(&mut members);
            let mut seen = HashSet::new();
            all.retain(|v| v.as_str().is_none_or(|s| seen.insert(s.to_owned())));
            members = all;
        }
        group["proxies"] = Value::Sequence(members);
    }
    Ok(())
}

fn overlay(dest: &mut Value, src: Value, level: usize) -> Result<()> {
    ensure!(level < 52, "原版合并覆写嵌套过深");
    match (dest, src) {
        (Value::Mapping(current), Value::Mapping(incoming)) => {
            for (key, val) in incoming {
                if let Some(old) = current.get_mut(&key) {
                    overlay(old, val, level + 1)?;
                } else {
                    current.insert(key, val);
                }
            }
        }
        (place, val) => *place = val,
    }
    Ok(())
}
fn original_merge(doc: &mut Value, patch: Value) -> Result<()> {
    let Value::Mapping(patch) = patch else {
        anyhow::bail!("原版合并覆写需要键值表")
    };
    let root = doc.as_mapping_mut().context("原配置应为键值表")?;
    let mut seen = HashSet::new();
    for (key, val) in patch {
        let field = key.as_str().context("覆写键应为文本")?.to_ascii_lowercase();
        ensure!(seen.insert(field.clone()), "覆写包含重复的字段");
        let key = Value::String(field.clone());
        match (field.as_str(), root.get_mut(&key), val) {
            ("dns", Some(Value::Mapping(old)), Value::Mapping(top)) => {
                for (k, v) in top {
                    old.insert(k, v);
                }
            }
            ("hosts", _, value) | (_, None, value) => {
                root.insert(key, value);
            }
            (_, Some(old), value) => overlay(old, value, 0)?,
        }
    }
    Ok(())
}

pub fn apply(doc: &mut Value, _name: &str, layers: &[Layer]) -> Result<()> {
    ensure!(
        layers.len() <= 7 && layers.windows(2).all(|pair| pair[0].kind < pair[1].kind),
        "关联扩展重复或顺序异常"
    );
    // Check the whole list before mutating even the first YAML field.
    ensure!(
        !layers.iter().any(|l| l.kind.script()),
        crate::enhance::SCRIPT_DISABLED
    );
    for l in layers {
        ensure!(l.source.len() <= 256 * 1024, "单项关联扩展不能超过 256 KiB");
        if l.source.trim().is_empty() {
            continue;
        }
        if l.source
            .trim_start_matches('\u{feff}')
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        {
            continue;
        }
        let patch = crate::merge::parse_mapping(&l.source)?;
        if matches!(l.kind, Kind::GlobalMerge | Kind::Merge) {
            original_merge(doc, patch)?;
        } else {
            sequence(doc, l.kind, patch)?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn layer(kind: Kind, src: &str) -> Layer {
        Layer {
            kind,
            source: src.into(),
        }
    }
    #[test]
    fn profile_overrides_preserve_order_and_member_references() {
        let mut doc=crate::merge::parse_mapping("proxies: [{name: old,type: http},{name: keep,type: http}]\nproxy-groups: [{name: auto, type: url-test, proxies: [keep, old]}, {name: pick, type: select, proxies: [old,keep]}]\nrules: ['MATCH,old']").unwrap();
        let items=[
            layer(Kind::Rules,"delete: ['MATCH,old']\nprepend: ['DOMAIN,local.invalid,REJECT']\nappend: ['MATCH,pick']"),
            layer(Kind::Proxies,"delete: [old]\nprepend: [{name: first, type: http}]\nappend: [{name: extra,type: http}]"),
            layer(Kind::Groups,"append: [{name: manual, type: select, proxies: [keep]}]"),
        ];
        apply(&mut doc, "test", &items).unwrap();
        assert_eq!(doc["rules"][1], "MATCH,pick");
        assert_eq!(doc["proxies"][1]["name"], "keep");
        assert_eq!(
            doc["proxy-groups"][0]["proxies"]
                .as_sequence()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(doc["proxy-groups"][1]["proxies"][1], "extra");
        assert_eq!(doc["proxy-groups"][1]["proxies"][2], "keep");
        assert_eq!(doc["proxy-groups"][2]["name"], "manual");
        assert!(apply(&mut doc, "test", &[items[0].clone(), items[0].clone()]).is_err());
    }
    #[test]
    fn per_profile_after_global_and_replacement_inside_dns() {
        let mut doc = crate::merge::parse_mapping(
            "hosts: {old: 127.0.0.1}\ndns: {enable: true, nameserver-policy: {old: a}}",
        )
        .unwrap();
        let items = [
            layer(Kind::GlobalMerge, "mode: direct\nhosts: {new: 127.0.0.1}"),
            layer(
                Kind::Merge,
                "mode: rule\ndns: {nameserver-policy: {new: b}}",
            ),
        ];
        apply(&mut doc, "test", &items).unwrap();
        assert_eq!(doc["mode"], "rule");
        assert!(
            doc["dns"]["nameserver-policy"].get("old").is_none()
                && doc["hosts"].get("old").is_none()
        );
        assert_eq!(doc["dns"]["enable"], true);
    }
}
