//! Optional features remain dormant until a user enables or opens them.
use crate::{
    app::River,
    enhance::Enhancement,
    extension_ui::{Action, Editor},
    profiles::{self, Profile, Source},
    settings_ui,
    worker::{Command, Event},
};
use anyhow::{ensure, Context, Result};
use std::{io::Read, path::Path};
use windows_sys::Win32::System::Threading::INFINITE;

#[path = "extension_review.rs"]
mod review;
pub(crate) use review::{describe_import, ImportReview, GRANT_WARNING};

pub(crate) struct Draft {
    index: usize,
    revision: u64,
    reviewed: Option<Enhancement>,
    pending: bool,
    keep_old: bool,
    editor: Editor,
    choices: Vec<crate::layers::Layer>,
}

fn source(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .context("无法打开扩展文件")?
        .take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
        .context("扩展读取失败")?;
    ensure!(bytes.len() <= 256 * 1024, "单份扩展不能超过 256 KiB");
    Ok(std::str::from_utf8(&bytes)
        .context("请使用 UTF-8 文本")?
        .trim_start_matches('\u{feff}')
        .to_owned())
}
fn compile(
    draft: Enhancement,
    name: &str,
    base: &str,
    previous: Option<&str>,
    local_rules: Option<&[String]>,
) -> Result<(Enhancement, String)> {
    let e = draft.compile(base, name)?;
    let config = crate::engine::normalize(e.rendered.as_deref().unwrap_or(base))?;
    if let Some(rules) = local_rules {
        crate::manual_update::check_rules(&config, rules).map_err(anyhow::Error::msg)?;
    }
    // An existing overlay can hide the same upstream changes every time.
    // Show both comparisons. Drop each old tree before parsing the next.
    let describe = |raw: Option<&str>| {
        let original = raw.and_then(|text| crate::engine::normalize(text).ok());
        review::describe(original.as_ref(), &config)
    };
    let mut diff = format!("上次保存 → 待保存\n{}", describe(previous));
    if previous.is_some_and(|old| old != e.rendered.as_deref().unwrap_or(base)) {
        diff.push_str("\n待用 YAML 原文已变化，即使各项数量和内容相同，原授权也可能失效。");
    }
    if e.active() && previous != Some(base) {
        diff.push_str("\n本次原始 YAML → 应用扩展后\n");
        diff.push_str(&describe(Some(base)));
    }
    let count = |key: &str| config[key].as_sequence().map_or(0, Vec::len);
    let summary = format!(
        "新配置含 {} 个节点、{} 个策略组、{} 条基础规则。\n{diff}\n{}\n{GRANT_WARNING}",
        count("proxies"),
        count("proxy-groups"),
        count("rules"),
        if e.active() {
            "扩展将按新结果保存，前置规则仍优先。"
        } else {
            "保存后恢复原始配置。"
        }
    );
    Ok((e, summary))
}
impl River {
    pub(crate) fn tray_mode(&mut self, mode: &str) {
        if self.running && !self.busy && self.mode != mode {
            self.command(Command::Mode(mode.to_owned()));
        }
    }
    pub(crate) fn open_editor(&mut self, index: usize, pending: bool) {
        if self.busy || self.tun_locked() || self.importing || self.editor.is_some() {
            return;
        }
        if let Some(p) = self.lib.profiles.get(index) {
            let name = if pending {
                format!("{} · 新订阅待应用", p.name)
            } else {
                p.name.clone()
            };
            let mut editor = Editor::new(&name, &p.enhancement.merge, &p.enhancement.script)
                .with_pending(pending);
            editor.linked = p.enhancement.linked.clone();
            editor.has_snapshots = !p.snapshots.is_empty();
            if pending {
                editor.feedback(
                    "请核对扩展。保存后同时应用待审订阅和扩展，取消会保留待审版本。".into(),
                );
            }
            self.editor = Some(Draft {
                index,
                revision: self.library_revision,
                reviewed: None,
                pending,
                keep_old: false,
                editor,
                choices: Vec::new(),
            });
        }
    }
    pub(crate) fn show_extensions(&mut self, ctx: &egui::Context) {
        let Some(d) = self.editor.as_mut() else {
            return;
        };
        if !d.choices.is_empty() {
            let mut selected = None;
            let response=egui::Modal::new(egui::Id::new("river-extension-drafts")).show(ctx,|ui|{
                ui.set_width((ctx.screen_rect().width()-70.).clamp(180.,460.));
                ui.heading("选择要导入的扩展");
                ui.label("导入只替换关联草稿，不改动原文件。旧脚本只供查看，保存前须解除。");
                if ui.button(format!("导入全部 {} 项",d.choices.len())).clicked(){selected=Some(usize::MAX-1);}
                egui::ScrollArea::vertical().max_height((ctx.screen_rect().height()-200.).max(80.)).show(ui, |ui|{
                for (i,l) in d.choices.iter().enumerate(){
                    if ui.button(format!("只导入{}    {}",l.kind.label(),if l.kind.script() {"已停用 · 只读"} else {"YAML"})).clicked(){selected=Some(i);}
                }
                });
                if ui.button("取消").clicked(){selected=Some(usize::MAX);}
            });
            if let Some(i) = selected {
                if i != usize::MAX {
                    let linked = if i < d.choices.len() {
                        vec![d.choices.remove(i)]
                    } else {
                        std::mem::take(&mut d.choices)
                    };
                    if linked.iter().any(|l| l.source.len() > 256 * 1024) {
                        d.editor
                            .feedback("单项扩展超过 256 KiB，请精简后再导入。".into())
                    } else {
                        d.editor.replace_linked(linked)
                    }
                }
                d.choices.clear();
            } else if response.should_close() {
                d.choices.clear()
            }
            return;
        }
        let Some(action) = d.editor.show(ctx, self.importing) else {
            return;
        };
        match action {
            Action::Cancel => self.editor = None,
            Action::Back => d.reviewed = None,
            Action::Commit => self.commit_extension(),
            Action::ImportSnapshots => {
                if let Some(item) = self.lib.profiles.get(d.index) {
                    d.choices = item.snapshots.clone();
                }
            }
            Action::ImportMerge => {
                let Some(path) = profiles::pick_with_filter("YAML\0*.yaml;*.yml\0\0") else {
                    return;
                };
                match source(&path) {
                    Ok(text) => d.editor.source(false, text),
                    Err(_) => d.editor.feedback("无法读取扩展。请检查 UTF-8 编码和 256 KiB 大小限制。".into()),
                }
            }
            Action::ImportOriginal => {
                let Some(path) =
                    profiles::pick_with_filter("原版 profiles 目录中的订阅 YAML\0*.yaml;*.yml\0\0")
                else {
                    return;
                };
                match crate::compat::extensions(&path) {
                    Ok(v) if v.is_empty() => d.editor.feedback(
                        "未找到关联草稿。可直接打开合并 YAML 文件。".into(),
                    ),
                    Ok(v) => d.choices = v,
                    Err(_) => d.editor.feedback("无法导入关联扩展。请检查文件和格式。".into()),
                }
            }
            other => {
                let save = matches!(other, Action::Save(..));
                let (merge, script) = match other {
                    Action::Preview(m, s) | Action::Save(m, s) => (m, s),
                    _ => return,
                };
                let index = d.index;
                let linked = d.editor.linked.clone();
                let Some(p) = self.lib.profiles.get(index) else {
                    self.editor = None;
                    return;
                };
                d.reviewed = None;
                if d.revision != self.library_revision {
                    d.editor.feedback("配置已变化，请关闭并重新打开配置扩展。".into());
                    return;
                }
                let name = p.name.clone();
                let local_rules = (!p.overrides.is_empty() || d.pending)
                    .then(|| p.overrides.clone());
                let previous = p.base().ok().map(str::to_owned);
                let yaml = if d.pending {
                    let Some(s) = p.schedule.pending.clone() else {
                        return;
                    };
                    s
                } else {
                    p.yaml.clone()
                };
                let source_changed = d.pending && yaml != p.yaml;
                let tx = self.worker.events.clone();
                let wake = self.wake.clone();
                self.importing = true;
                if std::thread::Builder::new()
                    .name("River profile review".into())
                    .spawn(move || {
                        let val = std::panic::catch_unwind(|| {
                            compile(
                                Enhancement {
                                    linked,
                                    merge,
                                    script,
                                    rendered: None,
                                },
                                &name,
                                &yaml,
                                previous.as_deref(),
                                local_rules.as_deref(),
                            ).map(|(e, mut summary)| {
                                if source_changed && e.active() {
                                    summary.push_str("\n上游 YAML 原文已变化，部分差异可能被扩展覆盖。");
                                }
                                (e, summary)
                            })
                        })
                        .map_err(|_| "扩展处理失败，原配置已保留".to_owned())
                        .and_then(|v| v.map_err(|_| "YAML 或前置规则未通过校验，未保存更改。".to_owned()));
                        let _ = tx.send(Event::Compiled(index, save, val));
                        wake.request_repaint();
                    })
                    .is_err()
                {
                    self.importing = false;
                    d.editor.feedback("无法启动扩展任务".into())
                }
            }
        }
    }
    pub(crate) fn compiled(
        &mut self,
        index: usize,
        save: bool,
        result: Result<(Enhancement, String), String>,
    ) {
        self.importing = false;
        let Some(d) = self.editor.as_mut().filter(|d| d.index == index) else {
            return;
        };
        let (e, msg) = match result {
            Err(err) => {
                d.editor.feedback(err);
                return;
            }
            Ok(v) => v,
        };
        if !save {
            d.editor.feedback(msg);
            return;
        }
        // The second decision consumes this exact compiled result. No script,
        // disk read, network operation or fresh compilation runs on acceptance.
        if d.revision != self.library_revision || e.ensure_safe().is_err() {
            d.editor.feedback("配置状态已变化，请重新打开扩展检查。".into());
            return;
        }
        d.reviewed = Some(e);
        d.editor.request_review(msg);
    }

    fn commit_extension(&mut self) {
        let Some(d) = self.editor.as_mut() else {
            return;
        };
        let Some(e) = d.reviewed.take() else {
            d.editor.feedback("请重新检查待保存的变更。".into());
            return;
        };
        let index = d.index;
        let pending = d.pending;
        if !d.editor.take_commit()
            || self.importing
            || d.revision != self.library_revision
            || e.ensure_safe().is_err()
            || (self.running && self.tun && !self.tun_caps.reload)
            || self.busy
            || self
                .lib
                .profiles
                .get(index)
                .is_none_or(|p| pending && p.schedule.pending.is_none())
        {
            d.editor.feedback("配置状态已变化，请重新检查".into());
            return;
        }
        let snapshot =
            if pending && (d.keep_old || self.lib.profiles[index].schedule.is_file_review()) {
                match self.lib.profiles[index].backup_copy() {
                    Ok(snapshot) => Some(snapshot),
                    Err(_) => {
                        d.editor.feedback("无法生成旧版副本，未替换配置".into());
                        return;
                    }
                }
            } else {
                None
            };
        let kept = snapshot.is_some();
        if self.change(|lib| {
            let p = &mut lib.profiles[index];
            if pending {
                accept(p, profiles::now());
            }
            install_reviewed(p, e, profiles::now());
            if let Some(snapshot) = snapshot {
                lib.profiles.push(snapshot);
            }
        }) {
            self.editor = None;
            self.trigger_auto_backup();
            if self.lib.selected == index + 1 && self.can_hot_reload() {
                self.reload_current();
            }
            self.note(
                if kept {
                    "已保存配置并保留旧版副本。TUN 可能需要重新授权。"
                } else {
                    "已保存配置。内容变化后，TUN 可能需要重新授权。"
                },
                false,
            );
        } else if let Some(d) = &mut self.editor {
            d.editor.feedback("保存失败，未覆盖原配置".into());
        }
    }
    pub(crate) fn apply_schedule(&mut self, index: usize, action: settings_ui::Action) {
        self.apply_review(index, action, None);
    }
    pub(crate) fn apply_review(
        &mut self,
        index: usize,
        action: settings_ui::Action,
        checked: Option<crate::manual_update::Target>,
    ) {
        use settings_ui::Action::*;
        if self.busy || self.tun_locked() || self.importing || self.editor.is_some() {
            return;
        }
        let Some(p) = self.lib.profiles.get(index) else {
            return;
        };
        if p.schedule.is_file_review() && !matches!(action, KeepAndAccept | Discard) {
            return;
        }
        if matches!(action, Set(n) if !can_set_interval(p, n)) {
            self.note("旧脚本关联期间仅可关闭定时下载。", true);
            return;
        }
        let replacing = matches!(action, Accept | KeepAndAccept);
        if replacing && p.schedule.pending.is_none() {
            return;
        }
        if replacing && p.enhancement.has_script() {
            self.open_editor(index, false);
            if let Some(d) = &mut self.editor {
                d.editor.feedback("旧脚本已停用。请先解除脚本并保存当前配置，再单独核对新版。待审内容会保留。".into());
            }
            return;
        }
        if action == KeepAndAccept
            && p.schedule.is_file_review()
            && !p.enhancement.active()
            && !checked.is_some_and(|t| t.matches(index, self.library_revision))
        {
            self.verify_file_update(index);
            return;
        }
        // Scheduled downloads, manual refreshes and staged file replacements
        // all go through the same final review, even with no active overlay.
        if replacing {
            self.open_editor(index, true);
            if action == KeepAndAccept {
                if let Some(d) = &mut self.editor {
                    d.keep_old = true;
                    d.editor.feedback(
                        "保存时将一并保留先前生效的本地副本。取消或校验失败时不替换。".into(),
                    );
                }
            }
            return;
        }
        let now = profiles::now();
        self.change(|lib| {
            let p = &mut lib.profiles[index];
            match action {
                Set(n) => p.schedule.set_minutes(n, now),
                Agent(on) => p.refresh.set_enabled(on),
                Discard => discard(p, now),
                Accept | KeepAndAccept => (),
            }
        });
    }
    /// The default path owns no timer or idle thread. At most one download
    /// may be active, and an update cannot change a live or authorized session.
    pub(crate) fn schedule_tick(&mut self) -> u32 {
        if self.login_wait.is_some() || self.worker.link_lost()
            || self.importing
            || self.busy
            || (!self.park && (self.editor.is_some() || self.dialog.is_some()))
        {
            return INFINITE;
        }
        let now = profiles::now();
        let earliest = self
            .lib
            .profiles
            .iter_mut()
            .enumerate()
            .filter(|(_, p)| p.url.is_some() && !p.enhancement.has_script())
            .filter_map(|(i, p)| p.schedule.due_at(p.updated, now).map(|at| (at, i)))
            .min();
        let Some((at, i)) = earliest else {
            return INFINITE;
        };
        if at > now {
            return (at - now).saturating_mul(1000).min((INFINITE - 1) as u64) as u32;
        }
        let p = &mut self.lib.profiles[i];
        p.schedule.last_attempt = now;
        let name = p.name.clone();
        let agent = p.refresh.for_download();
        let Some(url) = p.url.clone() else {
            return INFINITE;
        };
        let wake = self.wake.clone();
        let tx = self.worker.events.clone();
        self.importing = true;
        if std::thread::Builder::new()
            .name("River subscription".into())
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(|| profiles::import(name, Source::Url(url, agent)))
                        .ok()
                        .and_then(Result::ok)
                        .ok_or_else(|| "订阅下载失败".to_owned());
                let _ = tx.send(Event::Automatic(i, result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.downloaded(i, Err("无法启动下载".into()));
            return 60_000;
        }
        INFINITE
    }
    pub(crate) fn downloaded(&mut self, index: usize, result: Result<Profile, String>) {
        self.importing = false;
        if self
            .lib
            .profiles
            .get(index)
            .is_none_or(|p| p.schedule.pending.is_some())
        {
            return;
        }
        let changed = self.change(|lib| {
            let p = &mut lib.profiles[index];
            let data = result.ok().map(|n| {
                p.usage = n.usage;
                n.yaml
            });
            p.schedule.finish(profiles::now(), &p.yaml, data);
        });
        if changed && self.lib.profiles[index].schedule.pending.is_some() {
            self.note("订阅新版已暂存。请在「订阅配置」确认后再替换。", false)
        } else if changed && !self.lib.profiles[index].schedule.failed {
            self.note("订阅内容未变化", false)
        }
    }
}
fn can_set_interval(p: &Profile, minutes: u32) -> bool {
    minutes == 0 || !p.enhancement.has_script()
}

fn install_reviewed(p: &mut Profile, e: Enhancement, now: u64) {
    if p.enhancement.has_script() && p.schedule.minutes != 0 {
        // An expired timer must not cause a download as soon as a legacy
        // script is detached. Preserve the requested interval and pending data.
        p.schedule.last_attempt = now;
        p.schedule.failed = false;
    }
    p.enhancement = e;
}

pub(crate) fn discard(p: &mut Profile, now: u64) {
    if !p.schedule.is_file_review() {
        p.schedule.last_attempt = now;
    }
    p.schedule.clear();
}

pub(crate) fn accept(p: &mut Profile, now: u64) {
    if p.schedule.is_file_review() {
        p.usage = None;
        p.schedule.failed = false;
    }
    if let Some(data) = p.schedule.pending.take() {
        p.yaml = data;
        p.updated = now;
        p.schedule.clear();
    }
}

/// Release-only diagnostic using synthetic in-memory data. No execution of
/// script source, file access, network lookup, tray creation or live library.
pub(crate) fn offline_security_check() -> Result<()> {
    use crate::layers::{Kind, Layer};
    use crate::profiles::DIRECT;
    ensure!(Editor::offline_review_check(), "review gate");
    let mut profile = profiles::import("fixture".into(), Source::Text(DIRECT.into()))?;
    profile.overrides.push("DOMAIN,example.invalid,REJECT".into());
    for kind in [None, Some(Kind::Script), Some(Kind::GlobalScript)] {
        let mut draft = Enhancement {
            rendered: Some("rules: ['MATCH,REJECT']".into()),
            ..Default::default()
        };
        if let Some(kind) = kind {
            draft.linked.push(Layer { kind, source: "inert marker".into() });
            let mut doc = crate::engine::normalize(DIRECT)?;
            let original = doc.clone();
            let layers = [Layer { kind: Kind::GlobalMerge, source: "mode: direct".into() }, draft.linked[0].clone()];
            ensure!(crate::layers::apply(&mut doc, "", &layers).is_err() && doc == original, "linked script");
        } else {
            draft.script = "inert marker".into();
        }
        ensure!(compile(draft.clone(), "", DIRECT, Some(DIRECT), None).is_err(), "preview script");
        profile.enhancement = draft;
        ensure!(profile.effective_yaml().is_err() && profile.backup_copy().is_err(), "cached script");
        crate::archive::check_items(std::slice::from_mut(&mut profile))?;
        ensure!(profile.enhancement.has_script() && profile.effective_yaml().is_err(), "archival script");
    }
    profile.snapshots = profile.enhancement.linked.clone();
    profile.schedule.set_minutes(30, 100);
    profile.schedule.failed = true;
    ensure!(!can_set_interval(&profile, 15) && can_set_interval(&profile, 0), "paused schedule");
    install_reviewed(&mut profile, Enhancement::default(), 10_000);
    ensure!(can_set_interval(&profile, 15) && !profile.schedule.failed
        && profile.schedule.due_at(100, 10_000) == Some(11_800), "detached schedule");
    ensure!(profile.effective_yaml()?.contains("MATCH,DIRECT") && profile.backup_copy().is_ok(), "detach");
    let yaml = r#"
proxies: [{name: PRIVATE_NODE, type: http, server: private.invalid, port: 443, password: PRIVATE_TOKEN}]
proxy-groups: [{name: PRIVATE_GROUP, type: url-test, proxies: [PRIVATE_NODE], url: 'https://private.invalid/PRIVATE_CHECK'}]
hosts: {PRIVATE_HOST: '192.0.2.5'}
dns: {enable: true, nameserver: ['https://private.invalid/PRIVATE_DNS']}
proxy-providers:
  PRIVATE_OWNER:
    type: http
    url: 'https://private.invalid/PRIVATE_LIST'
    health-check: {enable: true, url: 'https://private.invalid/PRIVATE_HEALTH'}
rules: ['MATCH,PRIVATE_GROUP']
"#;
    let changed = yaml.replace("PRIVATE_TOKEN", "PRIVATE_NEW")
        .replace("192.0.2.5", "192.0.2.9")
        .replace("PRIVATE_CHECK", "PRIVATE_OTHER")
        .replace("PRIVATE_DNS", "PRIVATE_RESOLVER");
    let (safe, diff) = compile(Enhancement { merge: changed, ..Default::default() }, "fixture", DIRECT, Some(yaml), None)?;
    ensure!(safe.rendered.is_some() && safe.ensure_safe().is_ok(), "declarative YAML");
    for key in ["proxies 1 → 1", "hosts 1 → 1", "dns 2 → 2", "外链 URL", "4 → 4"] {
        ensure!(diff.contains(key), "same count change");
    }
    for marker in ["PRIVATE", "private.invalid", "https://", "192.0.2.", "fixture"] {
        ensure!(!diff.contains(marker), "redacted review");
    }
    let (_, existing) = compile(safe.clone(), "", DIRECT, safe.rendered.as_deref(), None)?;
    ensure!(existing.contains("4（未变）") && existing.contains("0 → 4") && !existing.contains("PRIVATE"), "existing overlay");
    let (_, unchanged) = compile(Enhancement::default(), "", yaml, Some(yaml), None)?;
    ensure!(unchanged.contains("4（未变）") && !unchanged.contains("内容变化") && !unchanged.contains("数量变化"), "unchanged URLs");
    let (_, nested) = compile(Enhancement::default(), "", &yaml.replace("PRIVATE_HEALTH", "PRIVATE_NEW"), Some(yaml), None)?;
    ensure!(nested.contains("4 → 4") && !nested.contains("PRIVATE"), "nested URL");
    let (_, removed) = compile(Enhancement::default(), "", DIRECT, Some(yaml), None)?;
    ensure!(removed.contains("4 → 0") && !removed.contains("PRIVATE"), "removed URLs");
    let (_, added) = compile(Enhancement::default(), "", yaml, Some(DIRECT), None)?;
    ensure!(added.contains("0 → 4") && !added.contains("PRIVATE"), "added URLs");
    let network = format!("{DIRECT}ipv6: true\nsniffer: {{enable: false}}\n");
    let old = network.replace("true", "false");
    let (_, other) = compile(Enhancement::default(), "", &network, Some(&old), None)?;
    ensure!(other.contains("其他网络设置") && other.contains("2 → 2"), "network-only change");
    let raw = yaml.replace('\n', "\r\n");
    let (_, bytes) = compile(Enhancement::default(), "", &raw, Some(yaml), Some(&[]))?;
    ensure!(bytes.contains("YAML 原文已变化") && bytes.contains(GRANT_WARNING), "raw bytes");
    ensure!(compile(Enhancement::default(), "", "rules: ['MATCH,missing']", None, Some(&[])).is_err(),
        "missing static target");
    let dynamic = yaml.replace("MATCH,PRIVATE_GROUP", "MATCH,PRIVATE_DYNAMIC");
    compile(Enhancement::default(), "", &dynamic, None, Some(&[]))?;
    let (mut p, doc) = profiles::import_with_document("PRIVATE_NAME".into(), Source::Text(raw.clone()))?;
    let local = ImportReview::single(p.clone(), &doc, 3);
    ensure!(local.summary().contains("无订阅地址") && !local.append_only()
        && local.approved(3).is_none(), "unchecked import");
    let mut offline = ImportReview::offline(p.clone(), &doc, 3);
    ensure!(offline.append_only() && !offline.is_backup(), "offline copy");
    offline.confirmed = true;
    ensure!(offline.approved(4).is_none(), "stale import");
    p.url = Some("https://private.invalid/PRIVATE_SOURCE".into());
    let mut incoming = ImportReview::single(p.clone(), &doc, 3);
    ensure!(incoming.summary().contains("含订阅地址") && incoming.summary().contains("0 → 4")
        && !incoming.summary().contains("PRIVATE") && !incoming.summary().contains("private.invalid")
        && !incoming.summary().contains("192.0.2."), "redacted import");
    incoming.confirmed = true;
    let accepted = incoming.approved(3).context("import approval")?;
    ensure!(accepted[0].yaml == raw && accepted[0].url == p.url, "original bytes");
    crate::migration::offline_review_check(&p, &doc)?;
    crate::archive::offline_review_check(p, safe)?;
    Ok(())
}
