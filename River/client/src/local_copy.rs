//! User-directed snapshots of HTTP providers. Never follow the URL, cache path
//! or script in a subscription, even if a referenced file happens to exist.
use crate::{
    engine, inline_files,
    profiles::{self, Profile},
    provider_mrs::Batch,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_yaml::Value;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

const LIMIT: usize = 8 * 1024 * 1024;
const MAX: usize = 512;
const PROXIES: &str = "proxy-providers";
const RULES: &str = "rule-providers";

#[derive(Debug)]
pub(crate) struct Slot {
    section: &'static str,
    key: String,
    binary: bool,
    path: Option<PathBuf>,
}
fn describe(doc: &Value) -> Result<Vec<Slot>> {
    let mut inputs = Vec::new();
    for section in [PROXIES, RULES] {
        let Some(entries) = doc.get(section) else {
            continue;
        };
        let Value::Mapping(entries) = entries else {
            bail!("提供者列表格式错误")
        };
        for (key, value) in entries {
            let (Value::String(key), Value::Mapping(entry)) = (key, value) else {
                bail!("提供者名称或格式无效")
            };
            ensure!(
                !key.trim().is_empty() && entry.keys().all(|k| matches!(k, Value::String(_))),
                "不支持带标签的提供者字段"
            );
            if value["type"] == "inline" {
                continue;
            }
            ensure!(
                value["type"] == "http" && inputs.len() < MAX,
                "仅可匹配最多 512 个远程提供者"
            );
            inputs.push(Slot {
                section,
                key: key.clone(),
                binary: section == RULES
                    && value["format"] == "mrs"
                    && matches!(value["behavior"].as_str(), Some("domain" | "ipcidr")),
                path: None,
            });
        }
    }
    Ok(inputs)
}
fn input(
    path: &Path,
    slot: &Slot,
    entry: &Value,
    remaining: usize,
    batch: &mut Batch,
) -> Result<ValueAndSize> {
    let proxies = slot.section == PROXIES;
    let ext = path.extension().context("请选择含扩展名的提供者文件")?;
    if ext.eq_ignore_ascii_case("mrs") {
        ensure!(
            slot.binary,
            "仅声明为 domain 或 ipcidr 的 MRS 规则可匹配 .mrs 文件"
        );
        let (raw, n) = batch.decode(
            path,
            entry.as_mapping().context("规则提供者格式错误")?,
            remaining,
        )?;
        return Ok(ValueAndSize(inline_files::payload(&raw, false, true)?, n));
    }
    let text = !proxies
        && ["txt", "text", "list"]
            .iter()
            .any(|s| ext.eq_ignore_ascii_case(*s));
    ensure!(
        text || ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"),
        "节点需要 YAML，规则需要 YAML、文本或匹配的 MRS"
    );
    let mut raw = String::new();
    inline_files::open_checked(path)?
        .take(remaining as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| anyhow!("所选文件必须是 UTF-8 文本"))?;
    ensure!(raw.len() <= remaining, "配置和所选文件合计不能超过 8 MiB");
    let value = inline_files::payload(raw.trim_start_matches('\u{feff}'), proxies, text)?;
    Ok(ValueAndSize(value, raw.len()))
}
struct ValueAndSize(Value, usize);

// Mihomo v1.19.35 parses a top-level logic rule's last field as the
// target. A nested predicate has no target. Only descend into logic
// operands, never scan ordinary regex payloads for a textual RULE-SET.
fn rule_dependencies(doc: &Value, rule: &str, depth: usize) -> Result<()> {
    ensure!(depth <= 32, "逻辑规则嵌套超过 32 层，无法安全检查");
    let (kind, rest) = rule.trim().split_once(',').unwrap_or((rule.trim(), ""));
    let kind = kind.trim();
    if kind.eq_ignore_ascii_case("RULE-SET") {
        let mut fields = rest.split(',').map(str::trim);
        let key = fields.next().unwrap_or_default();
        ensure!(
            !key.is_empty()
                && (depth != 0 || fields.next().is_some_and(|v| !v.is_empty()))
                && doc["rule-providers"].get(key).is_some(),
            "规则缺少目标或引用了不存在的规则提供者"
        );
        return Ok(());
    }
    let branch = kind.eq_ignore_ascii_case("SUB-RULE");
    let negated = kind.eq_ignore_ascii_case("NOT");
    if !branch && !negated && !kind.eq_ignore_ascii_case("AND") && !kind.eq_ignore_ascii_case("OR")
    {
        return Ok(());
    }
    let payload = if depth == 0 {
        let (body, dest) = rest.rsplit_once(',').context("逻辑规则缺少目标")?;
        let dest = dest.trim();
        ensure!(!dest.is_empty(), "逻辑规则缺少目标");
        if branch {
            ensure!(
                doc["sub-rules"].get(dest).is_some_and(Value::is_sequence),
                "引用了不存在的子规则"
            );
        }
        body.trim()
    } else {
        ensure!(!branch, "逻辑条件内不支持调用子规则");
        rest.trim()
    };
    fn part(s: &str) -> Result<(&str, &str)> {
        let s = s.trim_start();
        ensure!(s.starts_with('('), "逻辑规则缺少条件括号");
        let mut level = 0usize;
        for (i, b) in s.bytes().enumerate() {
            match b {
                b'(' => level += 1,
                b')' => {
                    level -= 1;
                    if level == 0 {
                        return Ok((s[1..i].trim(), s[i + 1..].trim_start()));
                    }
                }
                _ => (),
            }
        }
        bail!("逻辑规则括号未闭合")
    }
    // Logic.parsePayload omits an enclosing pair, except that SUB-RULE
    // adds a pair itself. Its condition is already a single operand.
    let (inner, suffix) = part(payload)?;
    let mut args = if !branch && suffix.is_empty() {
        inner
    } else {
        payload
    };
    let mut count = 0;
    loop {
        let (item, more) = part(args)?;
        ensure!(!item.is_empty(), "逻辑条件不能为空");
        count += 1;
        rule_dependencies(doc, item, depth + 1)?;
        if more.is_empty() {
            break;
        }
        args = more.strip_prefix(',').context("逻辑规则条件需要逗号分隔")?;
    }
    ensure!(
        count == 1 || (!branch && !negated),
        "NOT 和 SUB-RULE 只允许一个条件"
    );
    Ok(())
}

pub(crate) fn check_references(doc: &Value, overrides: &[String]) -> Result<()> {
    if let Some(groups) = doc["proxy-groups"].as_sequence() {
        for group in groups {
            if let Some(names) = group.get("use").filter(|v| !v.is_null()) {
                for name in names.as_sequence().context("策略组的 use 应为列表")? {
                    let name = name.as_str().context("策略组的提供者名称应为文本")?;
                    ensure!(
                        doc["proxy-providers"].get(name).is_some(),
                        "策略组引用了不存在的节点提供者"
                    );
                }
            }
        }
    }
    let check_rule = |rule: &str| rule_dependencies(doc, rule, 0);
    for rule in overrides {
        check_rule(rule)?;
    }
    let check_rules = |value: &Value| -> Result<()> {
        for rule in value.as_sequence().context("规则应为列表")? {
            check_rule(rule.as_str().context("规则应为文本")?)?;
        }
        Ok(())
    };
    check_rules(&doc["rules"])?;
    if let Some(sub_rules) = doc.get("sub-rules").filter(|s| !s.is_null()) {
        let sub_rules = sub_rules.as_mapping().context("子规则应为键值表")?;
        for rules in sub_rules.values() {
            check_rules(rules)?;
        }
    }
    Ok(())
}

/// The slots are positional only within this one immutable, normalized snapshot.
/// Resolve every slot before committing any of the converted data.
fn embed(base: &str, files: &[PathBuf], overrides: &[String], batch: &mut Batch) -> Result<String> {
    ensure!(
        base.len() <= LIMIT && files.len() <= MAX,
        "配置或提供者数量超过限制"
    );
    let mut doc = engine::normalize(base)?;
    check_references(&doc, overrides)?;
    let slots = describe(&doc)?;
    ensure!(
        slots.len() == files.len(),
        "请为每个远程提供者选择一个本地文件"
    );
    let mut left = LIMIT - base.len();
    for (slot, file) in slots.iter().zip(files) {
        let ValueAndSize(payload, n) = input(
            file,
            slot,
            &doc[slot.section][slot.key.as_str()],
            left,
            batch,
        )?;
        left -= n;
        let entry = doc
            .get_mut(slot.section)
            .and_then(Value::as_mapping_mut)
            .and_then(|m| m.get_mut(slot.key.as_str()))
            .and_then(Value::as_mapping_mut)
            .context("提供者列表发生变化")?;
        entry.insert(Value::from("type"), Value::from("inline"));
        entry.insert(Value::from("payload"), payload);
    }
    for section in [PROXIES, RULES] {
        if let Some(map) = doc.get_mut(section).and_then(Value::as_mapping_mut) {
            for entry in map.values_mut() {
                ensure!(entry["type"] == "inline", "仍有远程提供者");
                let entry = entry.as_mapping_mut().context("提供者格式错误")?;
                inline_files::strip_transport(entry);
            }
        }
    }
    inline_files::encode_snapshot(&doc)
}

#[cfg(test)]
fn check(base: &str, files: &[PathBuf]) -> Result<String> {
    check_snapshot(base, files, &mut Batch::default())
}
pub(crate) fn check_snapshot(base: &str, files: &[PathBuf], batch: &mut Batch) -> Result<String> {
    let yaml = embed(base, files, &[], batch)?;
    crate::tunnel::validate_service_profile(&yaml)?;
    Ok(yaml)
}

fn finish_snapshot(snapshot: &mut Profile, files: &[PathBuf], batch: &mut Batch) -> Result<Value> {
    snapshot.yaml = embed(&snapshot.yaml, files, &snapshot.overrides, batch)?;
    let effective = snapshot.effective_yaml()?;
    ensure!(effective.len() <= LIMIT, "叠加前置规则后超过 8 MiB");
    crate::tunnel::checked_service_profile(&effective)
        .map_err(|_| anyhow!("内嵌后仍有不支持的引用或规则，未保存副本"))
}

// Freeze only explicitly supplied snapshots. Never chase cache hints or URLs,
// resume schedules, run extensions, or copy a core path from the old library.
pub(crate) fn freeze_library(items: Vec<Profile>, files: &[PathBuf]) -> Result<Vec<Profile>> {
    ensure!(files.len() <= MAX, "提供者文件过多");
    Collection::prepare(items, true)?.finish(files)
}

mod collection;
pub(crate) mod selected;
pub(crate) use collection::illustrate_library;
pub(crate) use collection::Collection;

pub(crate) struct Plan {
    snapshot: Profile,
    slots: Vec<Slot>,
}
impl Plan {
    pub(crate) fn new(src: &Profile) -> Result<Self> {
        let mut snapshot = src.backup_copy()?;
        snapshot.name = format!("{} · 离线", src.name.chars().take(56).collect::<String>());
        let slots = describe(&engine::normalize(&snapshot.yaml)?)?;
        Ok(Self { snapshot, slots })
    }
    fn finish(mut self, revision: u64) -> Result<crate::extensions::ImportReview> {
        let files = self
            .slots
            .into_iter()
            .map(|s| s.path.context("文件尚未选齐"))
            .collect::<Result<Vec<_>>>()?;
        let doc = finish_snapshot(&mut self.snapshot, &files, &mut Batch::default())?;
        Ok(crate::extensions::ImportReview::offline(self.snapshot, &doc, revision))
    }
}

fn caption(s: &str) -> String {
    if s.contains("://") || s.contains('?') || s.contains('@') || s.chars().any(char::is_control) {
        "名称已隐藏".to_string()
    } else {
        s.chars().take(56).collect()
    }
}

impl crate::app::River {
    pub(crate) fn offline_form(&mut self, ui: &mut egui::Ui) {
        use crate::app::Dialog;
        let p = self.p;
        let Some(Dialog::Offline(plan)) = self.dialog.as_mut() else {
            return;
        };
        ui.heading("生成离线副本");
        ui.label("保存已应用的配置和前置规则，不复制更新地址、草稿、脚本或自动下载计划。原配置和当前线路保持不变。");
        ui.small("此处只消除提供者下载依赖。启动后，节点、健康检查和 DNS 仍可能联网。按需服务可能需要重新授权。");
        if !plan.slots.is_empty() {
            ui.label(format!(
                "请匹配 {} 个远程提供者。节点选 YAML，规则选 YAML、文本或对应的 MRS。",
                plan.slots.len()
            ));
            let height = (ui.ctx().screen_rect().height() - 355.).clamp(80., 260.);
            egui::ScrollArea::vertical()
                .max_height(height)
                .show(ui, |ui| {
                    for (i, slot) in plan.slots.iter_mut().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.horizontal(|ui| {
                                let proxies = slot.section == PROXIES;
                                if ui
                                    .button(if slot.path.is_some() {
                                        "重选"
                                    } else {
                                        "选择"
                                    })
                                    .clicked()
                                {
                                    slot.select_local_file();
                                }
                                ui.add(
                                    egui::Label::new(format!(
                                        "{} · {} · {}",
                                        i + 1,
                                        if proxies {
                                            "节点"
                                        } else if slot.binary {
                                            "规则（可选 MRS）"
                                        } else {
                                            "规则"
                                        },
                                        caption(&slot.key)
                                    ))
                                    .truncate(),
                                );
                            });
                            if let Some(path) = &slot.path {
                                let label = path.file_name().unwrap_or_default().to_string_lossy();
                                ui.colored_label(p.active, format!("已选 {}", caption(&label)));
                            }
                        });
                    }
                });
        } else {
            ui.label("没有远程提供者，无需另选文件。");
        }
        let complete = plan.slots.iter().all(|slot| slot.path.is_some());
        let mut cancel = false;
        let mut finish = false;
        ui.horizontal(|ui| {
            cancel = ui.button("取消").clicked();
            finish = ui
                .add_enabled(
                    complete && !self.importing && !self.busy && !self.running,
                    egui::Button::new("校验并核对"),
                )
                .clicked();
        });
        if cancel {
            self.dialog = None;
            return;
        }
        if finish {
            let Some(Dialog::Offline(plan)) = self.dialog.take() else {
                return;
            };
            let wake = self.wake.clone();
            let tx = self.worker.events.clone();
            self.importing = true;
            let revision = self.library_revision;
        if std::thread::Builder::new().name("River offline profile".into()).spawn(move||{
                let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||plan.finish(revision)))
                  .map_err(|_|"生成副本失败，原配置已保留".to_string())
                  .and_then(|v|v.map_err(|_| "内嵌校验失败。请检查文件格式、8 MiB 大小限制及按需服务配置要求，未保存副本。".to_string()));
                let _=tx.send(crate::worker::Event::Offline(result));
                wake.request_repaint();
            }).is_err(){
                self.importing=false;
                self.note("无法启动离线校验，未保存副本",true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_copy_preserves_the_original_and_order() {
        let yaml = r#"proxy-providers:
  b: {type: http, url: 'https://one.invalid/data', path: C:/old.yaml}
  a: {type: http, url: 'https://two.invalid/data'}
rule-providers:
  r: {type: http, url: 'https://three.invalid/rules', behavior: domain}
rules: ["MATCH,REJECT"]"#;
        let p = profiles::import("测试".into(), profiles::Source::Text(yaml.into())).unwrap();
        let plan = Plan::new(&p).unwrap();
        assert_eq!(
            plan.slots
                .iter()
                .map(|s| s.key.as_str())
                .collect::<Vec<_>>(),
            ["b", "a", "r"]
        );
        assert!(plan.finish(0).is_err());
        assert_eq!(p.yaml, yaml);
        assert_eq!(caption("https://private.invalid/data"), "名称已隐藏");
    }
    #[test]
    fn removes_stale_http_metadata_from_inline_providers() {
        let yaml = r#"rule-providers:
  r: {type: inline, behavior: domain, url: https://never.invalid/s, header: {Authorization: ["s"]}, payload: ["demo.invalid"]}
rules: ["RULE-SET,r,REJECT","MATCH,DIRECT"]"#;
        let out = check(yaml, &[]).unwrap();
        assert!(!out.contains("never.invalid") && !out.contains("Authorization"));
        assert!(out.contains("demo.invalid"));
        assert!(check(yaml, &[PathBuf::from("extra")]).is_err());
    }

    #[test]
    fn direct_references_require_the_correct_provider_table() {
        let base = r#"proxy-providers:
  shared: {type: inline, payload: [{name: A, type: direct}]}
proxy-groups: [{name: Select, type: select, use: [shared]}]
rule-providers:
  shared: {type: inline, behavior: domain, payload: ["+.example.invalid"]}
rules: ["RULE-SET,shared,Select,no-resolve", "MATCH,DIRECT"]"#;
        assert!(check(base, &[]).is_ok());
        for bad in [
            base.replace("use: [shared]", "use: [missing]"),
            base.replace("use: [shared]", "use: shared"),
            base.replace("RULE-SET,shared", "RULE-SET,missing"),
            base.replace("RULE-SET,shared,Select,no-resolve", "RULE-SET,shared"),
            format!("{base}\nsub-rules: {{child: ['RULE-SET,missing,DIRECT']}}"),
        ] {
            assert!(check(&bad, &[]).is_err());
        }
        assert!(embed(
            base,
            &[],
            &["RULE-SET,missing,DIRECT".into()],
            &mut Batch::default()
        )
        .is_err());
    }

    #[test]
    fn library_freeze_detaches_sources_and_keeps_the_applied_rules() {
        let mut item = profiles::import(
            "示例".into(),
            profiles::Source::Text(profiles::DIRECT.into()),
        )
        .unwrap();
        item.url = Some("https://example.invalid/feed".into());
        item.schedule.minutes = 120;
        item.overrides.push("DOMAIN,example.invalid,REJECT".into());
        let frozen = freeze_library(vec![item.clone()], &[]).unwrap();
        let profile = &frozen[0];
        assert_eq!(profile.name, item.name);
        assert_eq!(profile.overrides, item.overrides);
        assert!(profile.url.is_none() && profile.schedule.minutes == 0);
        assert!(profile.snapshots.is_empty() && !profile.enhancement.active());
        assert!(item.url.is_some() && item.schedule.minutes == 120);
        assert!(freeze_library(vec![], &[]).is_err());
        assert!(freeze_library(vec![item], &[PathBuf::from("extra")]).is_err());
    }
}
