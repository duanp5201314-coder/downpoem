//! File updates are two separate decisions: stage one explicitly chosen file,
//! then optionally apply it with an old-version snapshot. Never contact a site.
//!
//! The existing no-argument --check-render path runs offline_check() before
//! its timed loop. A failure aborts that diagnostic; no additional test binary,
//! browser, configuration files, JS evaluation, TUN or network are required.
//! The synthetic assertions do not exercise the Windows picker or disk writes.
use crate::{
    app::{Dialog, Page, River},
    design::{button, dim, head, Palette},
    profiles::{self, Profile},
    settings_ui::{self, Action},
    worker::Event,
};
use egui::Ui;
use serde_yaml::Value;
use std::collections::HashSet;

const INVALID: &str = "请从订阅站保存完整的 Mihomo YAML 或节点列表。不要选择登录网页、订阅地址或依赖其他本地文件的配置。";
const CHANGED: &str = "目标配置或运行状态已变化，未暂存。请重新选择文件。";
const NO_CHANGE: &str = "文件内容与原始订阅相同，未暂存。";
const FILE_ERROR: &str = "请选择本机普通 YAML、YML 或 TXT 文件，限 UTF-8、8 MiB 以内。";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    index: usize,
    revision: u64,
}

impl Target {
    pub(crate) fn matches(self, index: usize, revision: u64) -> bool {
        self.index == index && self.revision == revision
    }
}

#[derive(Default)]
struct Counts {
    nodes: usize,
    groups: usize,
    remote: usize,
    remote_nodes: usize,
    http: bool,
    single_http_node: bool,
}

pub(crate) struct Review {
    target: Target,
    yaml: String,
    before: Counts,
    after: Counts,
    overlap: usize,
    distinct_source_checked: bool,
    confirmed: bool,
}

pub(crate) enum Outcome {
    Preview(Box<Review>),
    Apply(Target),
}

pub(crate) type Response = Result<Outcome, &'static str>;

fn eligible(p: &Profile) -> bool {
    p.schedule.pending.is_none() && p.schedule.minutes == 0
}

// Node names stay inside the worker and are used only to calculate an overlap
// count. No source path, names, links or error chains enter a notification.
fn inventory(doc: &Value) -> Result<(Counts, HashSet<String>), &'static str> {
    let mut counts = Counts {
        groups: doc["proxy-groups"].as_sequence().map_or(0, Vec::len),
        ..Default::default()
    };
    let mut names = HashSet::new();
    let mut collect = |nodes: &[Value]| -> Result<(), &'static str> {
        for node in nodes {
            let Some(name) = node["name"].as_str().filter(|s| !s.trim().is_empty()) else {
                return Err(INVALID);
            };
            if !node["type"].as_str().is_some_and(|s| !s.trim().is_empty()) {
                return Err(INVALID);
            }
            names.insert(name.to_owned());
            counts.nodes += 1;
        }
        Ok(())
    };
    if let Some(nodes) = doc["proxies"].as_sequence() {
        collect(nodes)?;
        counts.single_http_node = nodes.len() == 1 && nodes[0]["type"] == "http";
    }
    for key in ["proxy-providers", "rule-providers"] {
        if let Some(map) = doc[key].as_mapping() {
            for provider in map.values() {
                if provider["type"] == "http" {
                    counts.remote += 1;
                    if key == "proxy-providers" {
                        counts.remote_nodes += 1;
                    }
                    counts.http |= provider["url"].as_str().is_some_and(|s| {
                        url::Url::parse(s).is_ok_and(|parsed| parsed.scheme() == "http")
                    });
                } else if key == "proxy-providers" {
                    collect(provider["payload"].as_sequence().ok_or(INVALID)?)?;
                }
            }
        }
    }
    Ok((counts, names))
}

pub(crate) fn check_rules(doc: &Value, overrides: &[String]) -> Result<(), &'static str> {
    let text_list = |value: &Value| {
        value.as_sequence().is_some_and(|items| {
            items
                .iter()
                .all(|item| item.as_str().is_some_and(|s| !s.trim().is_empty()))
        })
    };
    if let Some(groups) = doc["proxy-groups"].as_sequence() {
        for group in groups {
            if group.get("proxies").is_some_and(|list| !text_list(list)) {
                return Err("策略组的节点列表无效。请核对下载内容。");
            }
        }
    }
    if let Some(rules) = doc["rule-providers"].as_mapping() {
        for rule in rules.values() {
            if rule["type"] == "inline"
                && (!text_list(&rule["payload"])
                    || rule["payload"].as_sequence().is_none_or(Vec::is_empty))
            {
                return Err("内嵌规则列表无效。请核对下载内容。");
            }
        }
    }
    if !text_list(&doc["rules"]) {
        return Err("基础规则列表无效。请核对下载内容。");
    }
    let fixed_nodes = doc["proxy-providers"]
        .as_mapping()
        .is_none_or(|map| map.is_empty());
    if fixed_nodes || !overrides.is_empty() {
        // River's own pre-rules have exactly three fields. Resolve their
        // targets against the final static groups and nodes, never a provider
        // download. A renamed group must not leave an unusable pre-rule.
        let mut names: HashSet<&str> = HashSet::from([
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
            "GLOBAL",
            "COMPATIBLE",
        ]);
        for key in ["proxy-groups", "proxies"] {
            if let Some(items) = doc[key].as_sequence() {
                names.extend(items.iter().filter_map(|entry| entry["name"].as_str()));
            }
        }
        // Only reject a missing static member when the complete node set is
        // already known. Never infer provider membership or resolve a URL.
        if fixed_nodes {
            if let Some(groups) = doc["proxy-groups"].as_sequence() {
                for group in groups {
                    if let Some(entries) = group["proxies"].as_sequence() {
                        if entries
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|name| !names.contains(name))
                        {
                            return Err("策略组引用了不存在的节点或策略组。请核对文件和扩展。");
                        }
                    }
                }
            }
            if let Some(rules) = doc["rules"].as_sequence() {
                for rule in rules.iter().filter_map(Value::as_str) {
                    if let Some((kind, target)) = rule.split_once(',') {
                        if (kind.trim().eq_ignore_ascii_case("MATCH")
                            || kind.trim().eq_ignore_ascii_case("FINAL"))
                            && !names.contains(target.trim())
                        {
                            return Err("兜底规则的目标不存在。请核对文件和扩展。");
                        }
                    }
                }
            }
        }
        for rule in overrides {
            let mut fields = rule.split(',');
            if !fields
                .nth(2)
                .is_some_and(|target| names.contains(target.trim()))
                || fields.next().is_some()
            {
                return Err("无法在新版中确认前置规则的目标。请核对策略组名称，或把文件作为新配置单独导入。");
            }
        }
    }
    crate::local_copy::check_references(doc, overrides)
        .map_err(|_| "规则或提供者引用不完整。请核对原有前置规则、扩展及新配置。")
}

fn prepare(
    target: Target,
    original: &str,
    overrides: &[String],
    extended: bool,
    raw: String,
) -> Result<Box<Review>, &'static str> {
    if raw
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('<')
    {
        return Err(INVALID);
    }
    // Passing None prevents implicit expansion of file providers. This path
    // never reads a neighbouring file or calls a downloader, script or core.
    let yaml = profiles::prepare_input(raw, None).map_err(|_| INVALID)?;
    if crate::schedule::same_content(original, &yaml) {
        return Err(NO_CHANGE);
    }
    let (before, old_names) = inventory(&crate::engine::normalize(original).map_err(|_| INVALID)?)?;
    let doc = crate::engine::normalize(&yaml).map_err(|_| INVALID)?;
    let (after, names) = inventory(&doc)?;
    if after.nodes == 0 && after.remote_nodes == 0 {
        return Err("文件没有节点或可用的节点提供者。请核对订阅下载内容。");
    }
    // An active extension can supply a missing provider. Its final result
    // must pass the same check at the existing editor's preview/save boundary.
    if !extended {
        check_rules(&doc, overrides)?;
    }
    Ok(Box::new(Review {
        target,
        yaml,
        before,
        after,
        overlap: old_names.intersection(&names).count(),
        distinct_source_checked: false,
        confirmed: false,
    }))
}

impl Review {
    fn ready(&self, current: Target, profile: &Profile) -> bool {
        self.confirmed
            && (self.overlap != 0 || self.distinct_source_checked)
            && self.target == current
            && eligible(profile)
    }

    fn show(&mut self, ui: &mut Ui, p: Palette, profile: &Profile) {
        head(ui, "核对本地更新");
        ui.label(format!(
            "目标配置　{}（库内第 {} 份）",
            profile.name,
            self.target.index + 1
        ));
        let old = &self.before;
        let new = &self.after;
        ui.label(format!(
            "扩展前解析结果　节点 {} → {}　策略组 {} → {}　远程提供者 {} → {}",
            old.nodes, new.nodes, old.groups, new.groups, old.remote, new.remote
        ));
        if self.overlap == 0 {
            ui.colored_label(
                p.error,
                "未找到同名的本地节点。请特别核对下载来源和目标配置。",
            );
            ui.checkbox(
                &mut self.distinct_source_checked,
                "已再次核对下载来源，知道节点可能全部变化或无法比较。",
            );
        } else {
            dim(
                ui,
                p,
                format!(
                    "可见同名节点 {} 个。同名不能证明来自同一订阅。",
                    self.overlap
                ),
            );
        }
        if new.remote != 0 {
            ui.colored_label(
                p.error,
                "包含远程提供者。此处未下载，启用配置后可能联网，按需服务要求先内嵌。",
            );
        }
        if new.http {
            ui.colored_label(p.error, "包含明文 HTTP 提供者，请核对风险。");
        }
        if new.single_http_node {
            ui.colored_label(
                p.error,
                "解析到单个 HTTP(S) 代理。请确认文件中是代理节点，未误选登录网址或订阅链接。",
            );
        }
        dim(ui, p, "这里只暂存，稍后可放弃或保留旧版再替换。不会下载、登录、执行脚本、切换配置或操作 TUN。");
        dim(ui, p, "定时下载保持关闭。原订阅地址和 User-Agent 设置不变。文件不含订阅响应头，应用后清除旧用量。");
        if profile.enhancement.active() {
            dim(
                ui,
                p,
                "应用前请核对 YAML 变更。脚本已停用，旧配置如有关联脚本，须先在「配置扩展」中解除。",
            );
        }
        if !profile.overrides.is_empty() || !profile.choices.is_empty() {
            dim(
                ui,
                p,
                "保留前置规则和手选记录。请核对策略组名称，启动时只恢复仍有效的手选项。",
            );
        }
        ui.checkbox(
            &mut self.confirmed,
            "已核对文件来自这份订阅，内容可信，目标配置正确。",
        );
    }
}

pub(crate) fn entry(ui: &mut Ui, p: Palette, profile: &Profile, locked: bool) -> bool {
    let hint = if profile.schedule.pending.is_some() {
        "请先处理已有的待审版本。"
    } else if profile.schedule.minutes != 0 {
        "请先在这份配置中关闭定时下载。"
    } else {
        "在自己的浏览器登录并下载配置，选择本机 YAML 或节点列表。只读取这一份文件，不读取浏览器会话。"
    };
    ui.add_enabled(!locked && eligible(profile), button("从文件更新", p, false))
        .on_disabled_hover_text(hint)
        .on_hover_text(hint)
        .clicked()
}

// Both actions still require the original review popup. Local updates cannot
// request the no-backup path or enable a background subscription.
pub(crate) fn schedule(ui: &mut Ui, p: Palette, profile: &Profile, locked: bool) -> Option<Action> {
    let s = &profile.schedule;
    if !s.is_file_review() {
        return settings_ui::schedule(
            ui,
            s.minutes,
            profile.url.is_some(),
            profile.enhancement.has_script(),
            s.pending.is_some(),
            s.failed,
            locked,
            &profile.refresh,
        );
    }
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(p.active, "本地文件待确认");
        if settings_ui::review_button(ui, p, locked, "保留旧版再替换",
            "旧版副本保留生效内容、前置规则及手选记录，不带更新地址、脚本和计划。副本仍可能含凭据，请勿分享。应用后清除原用量。启用扩展时还需确认。") {
            action = Some(Action::KeepAndAccept);
        }
        if settings_ui::review_button(ui, p, locked, "放弃",
            "放弃已暂存的本地文件？原有配置和用量不变。") {
            action = Some(Action::Discard);
        }
    });
    dim(ui, p, "定时下载关闭。原用量仅对应旧版。保留订阅地址和 User-Agent 设置，应用后可能需重新核对 TUN 授权。");
    action
}

impl River {
    fn file_target(&self, index: usize, applying: bool) -> Option<Target> {
        if self.page != Page::Profiles
            || self.park
            || self.busy
            || self.tun_locked()
            || self.importing
            || self.editor.is_some()
        {
            return None;
        }
        let p = self.lib.profiles.get(index)?;
        if applying {
            if !p.schedule.is_file_review() || p.schedule.minutes != 0 || p.enhancement.active() {
                return None;
            }
        } else if !eligible(p) {
            return None;
        }
        Some(Target {
            index,
            revision: self.library_revision,
        })
    }

    pub(crate) fn choose_file_update(&mut self, index: usize) {
        if self.dialog.is_some() {
            return;
        }
        let Some(target) = self.file_target(index, false) else {
            return;
        };
        let Some(path) = profiles::pick_file(false) else {
            return;
        };
        if self.dialog.is_some() || self.file_target(index, false) != Some(target) {
            self.note(CHANGED, true);
            return;
        }
        let profile = &self.lib.profiles[index];
        let original = profile.yaml.clone();
        let overrides = profile.overrides.clone();
        let extended = profile.enhancement.active();
        self.file_check(move || {
            let (_, raw) = crate::independence::local_data(&path, true).map_err(|_| FILE_ERROR)?;
            prepare(target, &original, &overrides, extended, raw).map(Outcome::Preview)
        });
    }

    // The user may edit pre-rules or remove extensions after staging. Recheck
    // the actual pending bytes and current rules, without opening the file again.
    pub(crate) fn verify_file_update(&mut self, index: usize) {
        if self.dialog.is_some() {
            return;
        }
        let Some(target) = self.file_target(index, true) else {
            return;
        };
        let profile = &self.lib.profiles[index];
        let Some(yaml) = profile.schedule.pending.clone() else {
            return;
        };
        let rules = profile.overrides.clone();
        self.file_check(move || {
            let doc = crate::engine::normalize(&yaml).map_err(|_| INVALID)?;
            check_rules(&doc, &rules)?;
            Ok(Outcome::Apply(target))
        });
    }

    fn file_check(
        &mut self,
        job: impl FnOnce() -> Response + std::panic::UnwindSafe + Send + 'static,
    ) {
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        self.importing = true;
        self.dialog = Some(Dialog::FileUpdate(None));
        if std::thread::Builder::new()
            .name("River local update".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(job).unwrap_or(Err(INVALID));
                let _ = tx.send(Event::FileUpdate(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.dialog = None;
            self.note("无法启动文件检查。原配置未变。", true);
        }
    }

    pub(crate) fn file_update_ready(&mut self, visible: bool, result: Response) {
        self.importing = false;
        if !matches!(self.dialog, Some(Dialog::FileUpdate(None))) {
            return;
        }
        self.dialog = None;
        if !visible || self.park {
            return;
        }
        match result {
            Ok(Outcome::Preview(r))
                if self.file_target(r.target.index, false) == Some(r.target) =>
            {
                self.dialog = Some(Dialog::FileUpdate(Some(r)));
            }
            Ok(Outcome::Apply(target)) if self.file_target(target.index, true) == Some(target) => {
                self.apply_review(target.index, Action::KeepAndAccept, Some(target));
            }
            Ok(_) => self.note(CHANGED, true),
            Err(reason) => self.note(reason, reason != NO_CHANGE),
        }
    }

    pub(crate) fn file_update_form(&mut self, ui: &mut Ui) {
        let Some(Dialog::FileUpdate(state)) = self.dialog.take() else {
            return;
        };
        let Some(mut review) = state else {
            head(ui, "正在核对本地更新");
            dim(
                ui,
                self.p,
                "取消后丢弃本次检查结果，不改变现有配置或待审状态。",
            );
            if !ui.button("取消").clicked() {
                self.dialog = Some(Dialog::FileUpdate(None));
            }
            return;
        };
        let index = review.target.index;
        let Some(target) = self
            .file_target(index, false)
            .filter(|t| *t == review.target)
        else {
            self.note(CHANGED, true);
            return;
        };
        let profile = &self.lib.profiles[index];
        let p = self.p;
        let height = (ui.ctx().screen_rect().height() - 178.).max(80.);
        egui::ScrollArea::vertical()
            .id_salt("file_preview")
            .max_height(height)
            .show(ui, |ui| {
                review.show(ui, p, profile);
            });
        let mut cancel = false;
        let mut submit = false;
        ui.horizontal(|ui| {
            cancel = ui.add(button("取消", p, false)).clicked();
            submit = ui
                .add_enabled(review.ready(target, profile), button("仅暂存待审", p, true))
                .clicked();
        });
        if cancel {
            return;
        }
        if !submit || !review.ready(target, profile) {
            self.dialog = Some(Dialog::FileUpdate(Some(review)));
            return;
        }
        let now = profiles::now();
        let yaml = review.yaml;
        let mut staged = false;
        if self.change(|lib| {
            staged = lib.profiles[index].schedule.stage_file(yaml, now);
        }) && staged
        {
            self.note(
                "本地文件已暂存。请核对后选择保留旧版再替换，或放弃。",
                false,
            );
        }
    }
}

// Included in the regular no-argument --check-render path, outside the timed
// frame loop. All fixtures are in memory. No file picker, worker, JS or I/O.
#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> anyhow::Result<()> {
    use anyhow::ensure;
    use base64::Engine;
    const OLD: &str = "proxies: [{name: A, type: direct}]\nproxy-groups: [{name: G, type: select, proxies: [A]}]\nrules: ['MATCH,G']\n";
    const NEW: &str = "proxies: [{name: A, type: direct}, {name: B, type: direct}]\nproxy-groups: [{name: G, type: select, proxies: [A, B]}]\nrules: ['MATCH,G']\n";
    let target = Target {
        index: 1,
        revision: 7,
    };
    let input = |text: &str| prepare(target, OLD, &[], false, text.to_owned());
    ensure!(input(&format!("\u{feff}{}", OLD.replace('\n', "\r\n"))).err() == Some(NO_CHANGE));
    for bad in [
        "",
        "<!DOCTYPE html><title>Sign in</title>",
        r#"{"status":401}"#,
        "rules: ['MATCH,DIRECT']",
        "proxy-providers: {p: {type: file, path: missing.yaml}}",
        "proxy-providers: {p: {type: inline, payload: []}}",
        "proxies: [{name: A, type: direct}]\nrules: [null]",
        "proxies: [{name: A, type: direct}]\nproxy-groups: [{name: G, type: select, proxies: [Missing]}]",
        "proxies: [{name: A, type: direct}]\nrules: ['MATCH,Missing']",
        "proxies: [{name: A, type: direct}]\nrule-providers: {r: {type: inline, payload: [null]}}",
        "proxies: [{name: A, type: direct}]\nrules: ['RULE-SET,missing,DIRECT']",
    ] {
        ensure!(input(bad).is_err(), "manual update accepted invalid input");
    }
    let remote = input("proxy-providers: {p: {type: http, url: 'http://fixture.invalid/nodes'}}")
        .map_err(anyhow::Error::msg)?;
    ensure!(remote.after.remote_nodes == 1 && remote.after.http && remote.overlap == 0);
    let inline = input("proxy-providers: {p: {type: inline, payload: [{name: A, type: direct}]}}")
        .map_err(anyhow::Error::msg)?;
    ensure!(inline.after.nodes == 1 && inline.overlap == 1);

    let hint: Value = serde_yaml::from_str("{user_agent: Demo, update_interval: 90}")?;
    let mut p = Profile {
        name: "Example".into(),
        yaml: OLD.into(),
        updated: 100,
        url: Some("https://fixture.invalid/source".into()),
        overrides: vec!["DOMAIN,fixture.invalid,G".into()],
        choices: Default::default(),
        snapshots: Vec::new(),
        enhancement: Default::default(),
        usage: crate::fetchinfo::parse("upload=12; total=100"),
        refresh: crate::refresh::Hints::inspect(&hint).0,
        schedule: serde_json::from_str(r#"{"last_attempt":90}"#)?,
    };
    ensure!(p.choices.remember("G".into(), "A".into()));
    let old = p.clone();
    let mut candidate =
        prepare(target, OLD, &p.overrides, false, NEW.into()).map_err(anyhow::Error::msg)?;
    ensure!(candidate.after.nodes == 2 && candidate.overlap == 1 && !candidate.ready(target, &p));
    ensure!(target.matches(1, 7) && !target.matches(1, 8) && !target.matches(0, 7));
    candidate.confirmed = true;
    ensure!(candidate.ready(target, &p));
    ensure!(!candidate.ready(Target { index: 0, ..target }, &p));
    ensure!(!candidate.ready(
        Target {
            revision: 8,
            ..target
        },
        &p
    ));
    let link = "socks5://192.0.2.1:1080#B";
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(link);
    ensure!(prepare(target, OLD, &p.overrides, false, link.into()).is_err());
    let deferred =
        prepare(target, OLD, &p.overrides, true, link.into()).map_err(anyhow::Error::msg)?;
    ensure!(check_rules(&crate::engine::normalize(&deferred.yaml)?, &p.overrides).is_err());
    let mut independent = old.clone();
    independent.overrides.clear();
    let mut other = input(&encoded).map_err(anyhow::Error::msg)?;
    ensure!(other.yaml == input(link).map_err(anyhow::Error::msg)?.yaml && other.overlap == 0);
    other.confirmed = true;
    ensure!(!other.ready(target, &independent));
    other.distinct_source_checked = true;
    ensure!(other.ready(target, &independent));
    let mut scheduled = old.clone();
    scheduled.schedule.set_minutes(30, 111);
    ensure!(
        !candidate.ready(target, &scheduled) && !scheduled.schedule.stage_file(NEW.into(), 120)
    );
    ensure!(p.schedule.stage_file(candidate.yaml, 120));
    ensure!(p.schedule.is_file_review() && !eligible(&p) && p.yaml == OLD && p.usage == old.usage);
    ensure!(
        !p.schedule.finish(125, OLD, Some("late".into()))
            && !p.schedule.stage_file("late".into(), 125)
    );
    ensure!(p.schedule.received == 120 && p.schedule.last_attempt == 90);
    let mut resumed: Profile = serde_json::from_slice(&serde_json::to_vec(&p)?)?;
    ensure!(resumed.schedule.is_file_review() && resumed.schedule.pending.as_deref() == Some(NEW));
    crate::extensions::discard(&mut p, 130);
    ensure!(serde_json::to_vec(&p)? == serde_json::to_vec(&old)?);
    let snapshot = resumed.backup_copy()?;
    crate::extensions::accept(&mut resumed, 140);
    ensure!(
        snapshot.yaml == OLD
            && snapshot.choices == old.choices
            && snapshot.overrides == old.overrides
    );
    ensure!(snapshot.url.is_none() && snapshot.schedule.pending.is_none());
    ensure!(resumed.yaml == NEW && resumed.updated == 140 && resumed.usage.is_none());
    ensure!(
        resumed.url == old.url
            && resumed.choices == old.choices
            && resumed.overrides == old.overrides
    );
    ensure!(resumed.refresh.enabled() && resumed.schedule.minutes == 0 && eligible(&resumed));
    let mut local = snapshot;
    local.enhancement.merge = "mode: rule".into();
    let rendered = format!("mode: rule\n{OLD}");
    local.enhancement.rendered = Some(rendered.clone());
    ensure!(local.schedule.stage_file(NEW.into(), 150));
    ensure!(local.base()? == rendered && local.backup_copy()?.yaml == rendered);
    crate::extensions::discard(&mut local, 151);
    ensure!(local.url.is_none() && local.base()? == rendered && local.enhancement.active());
    Ok(())
}
