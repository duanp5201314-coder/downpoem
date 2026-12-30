//! One explicit local snapshot, shared by --check-migration and the batch preview.
//! No live library, subscriptions, script engine or network in the loader.
use crate::{
    app::{Dialog, River},
    design::*,
    profiles::{self, Catalog, Profile},
    worker::Event,
};
use anyhow::{anyhow, ensure, Result};
use egui::*;
use std::{collections::BTreeSet, io};

const LIMIT: usize = 64 * 1024 * 1024;
const ENTRIES: usize = 256;

#[derive(Default)]
pub(crate) struct Audit {
    pub ok: usize,
    pub failed: usize,
    pub local_only: usize,
    pub updates: usize,
    pub agents: usize,
    pub intervals: usize,
    pub review: usize,
    pub selections: usize,
    pub drafts: usize,
    pub remote: usize,
    pub tun: usize,
}
impl Audit {
    pub(crate) fn add(&mut self, p: &Profile, remote: usize, service: bool) {
        self.remote += remote;
        self.tun += usize::from(service);
        self.updates += usize::from(p.url.is_some());
        self.agents += usize::from(p.refresh.has_agent());
        self.intervals += usize::from(p.refresh.minutes().is_some());
        self.selections += p.choices.len();
        self.drafts += p.snapshots.len();
        self.ok += 1;
    }
}
pub struct Plan {
    pub(crate) audit: Audit,
    items: Vec<Profile>,
    reviews: Vec<String>,
    revision: Option<u64>,
    page: usize,
    confirmed: bool,
    submit: bool,
}
impl Plan {
    pub(crate) fn complete(&self) -> bool {
        self.audit.failed == 0
            && self.audit.ok == self.items.len()
            && self.reviews.len() == self.items.len()
            && !self.items.is_empty()
    }

    fn ready(&self, revision: u64) -> bool {
        self.complete()
            && self.revision == Some(revision)
            && self.page + 1 == self.items.len()
            && self.confirmed
    }
}

pub(crate) fn offline_review_check(p: &Profile, doc: &serde_yaml::Value) -> Result<()> {
    let summary = crate::extensions::describe_import(p, doc, None);
    let mut plan = Plan {
        audit: Audit { ok: 2, ..Default::default() },
        items: vec![p.clone(), p.clone()],
        reviews: vec![summary.clone(), summary],
        revision: Some(5),
        page: 0,
        confirmed: false,
        submit: false,
    };
    ensure!(plan.complete() && !plan.ready(5));
    ensure!(!plan.reviews[0].contains("PRIVATE") && !plan.reviews[0].contains("://"));
    plan.confirmed = true;
    ensure!(!plan.ready(5), "must reach the final review");
    plan.page = 1;
    ensure!(plan.ready(5) && !plan.ready(6), "revision guard");
    plan.audit.failed = 1;
    ensure!(!plan.ready(5), "incomplete batch");
    plan.audit.failed = 0;
    plan.reviews.pop();
    ensure!(!plan.ready(5), "missing review");
    Ok(())
}

// An explicit conversion can be completed without launching a second
// desktop or opening the user's River library. Only a NEW output name is
// accepted. Extra arguments must never enter an install or desktop path.
pub(crate) fn save_cli(args: &[std::ffi::OsString]) -> Option<i32> {
    if !args.iter().any(|s| {
        s.to_string_lossy()
            .to_ascii_lowercase()
            .starts_with("--prepare-migration")
    }) {
        return None;
    }
    let [flag, source, output, rest @ ..] = args else {
        return Some(usage());
    };
    let extras = match rest {
        [] => false,
        [arg] if arg == "--with-extras" => true,
        _ => return Some(usage()),
    };
    if flag != "--prepare-migration"
        || [source, output]
            .iter()
            .any(|s| s.is_empty() || s.to_string_lossy().starts_with('-'))
    {
        return Some(usage());
    }
    // SAFETY: the query takes no arguments and does not request elevation.
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0 {
        eprintln!("请在普通权限窗口执行迁移。");
        return Some(2);
    }
    if crate::bundle::verify_portable().is_err() {
        eprintln!("请检查随附内核和资源，未创建备份。");
        return Some(4);
    }
    let convert = || -> Result<(Audit, Vec<Profile>, std::path::PathBuf)> {
        let input = crate::independence::resolve_local(std::path::Path::new(source))?;
        let target = crate::independence::resolve_local(std::path::Path::new(output))?;
        let catalog = profiles::read_index(&input)?;
        let plan = prepare(
            catalog,
            Options {
                choices: extras,
                extensions: extras,
                updates: extras,
            },
        )?;
        ensure!(plan.complete(), "配置清单不完整");
        Ok((plan.audit, plan.items, target))
    };
    let Ok((a, items, path)) = convert() else {
        eprintln!("无法完整迁移，未创建备份。请先用 --check-migration 检查原版资料。");
        return Some(2);
    };
    let Ok(crate::archive::Outcome::Written(n)) = crate::archive::write_file(&path, items) else {
        eprintln!("未能新建或回读备份。请保留原资料，改用本机未使用的 .riverbak 文件名。");
        return Some(2);
    };
    println!("已加密并回读 {n} 份配置。可更新 {} · 仅本地副本 {} · 更新需复核 {} · 已记节点 {} · 草稿 {} · 远程提供者 {} · TUN 格式通过 {}。",a.updates,a.local_only,a.review,a.selections,a.drafts,a.remote,a.tun);
    println!("只适用于本机当前 Windows 账户。未改变当前配置，未执行脚本或联网。恢复后定时更新与自定义标识仍关闭。");
    if a.local_only != 0 || a.review != 0 || a.remote != 0 || n != a.tun {
        println!("部分配置还需复核。请核对更新条件与提供者，并保留原资料。");
    }
    Some(0)
}
fn usage() -> i32 {
    eprintln!("用法  River.exe --prepare-migration profiles.yaml 新文件.riverbak [--with-extras]");
    2
}

// Charge the JSON form too. Local provider expansion and shared extension
// files may add significant content even when primary files are tiny.
pub(crate) struct Budget(usize);
impl Budget {
    pub(crate) fn for_batch(count: usize) -> Result<Self> {
        ensure!(
            (1..=ENTRIES).contains(&count),
            "批量读取支持 1 至 256 份配置，请分开导入"
        );
        // Count the array brackets and the commas between profiles too.
        Ok(Self(LIMIT - 1 - count))
    }
    pub(crate) fn charge(&mut self, profile: &Profile) -> Result<()> {
        serde_json::to_writer(self, profile)
            .map_err(|_| anyhow!("整理后的数据超过 64 MiB 或格式不受支持，请分开导入"))
    }
}
impl io::Write for Budget {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(buf.len())
            .ok_or_else(|| io::Error::other("batch too large"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct Options {
    pub choices: bool,
    pub extensions: bool,
    pub updates: bool,
}
impl Options {
    pub const ALL: Self = Self {
        choices: true,
        extensions: true,
        updates: true,
    };
}

pub(crate) fn prepare(catalog: Catalog, options: Options) -> Result<Plan> {
    let count = catalog.items.len();
    let mut available = Budget::for_batch(count)?;
    let mut bytes = 0u64;
    let mut a = Audit {
        failed: catalog.skipped,
        local_only: catalog.local_only,
        ..Default::default()
    };
    let mut profiles = Vec::with_capacity(count);
    let mut reviews = Vec::with_capacity(count);
    let mut files = BTreeSet::new();
    for mut item in catalog.items {
        // All items come from the same local directory and have checked UTF-8 names.
        let file = item
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("原版文件名异常"))?
            .to_uppercase();
        if !files.insert(file) {
            a.failed += 1;
            continue;
        }
        let meta = crate::inline_files::open_checked(&item.path)?
            .metadata()
            .map_err(|_| anyhow!("无法核实配置文件大小"))?;
        bytes = bytes.saturating_add(meta.len());
        ensure!(
            bytes <= LIMIT as u64,
            "批量读取的主文件超过 64 MiB，请分开导入"
        );
        item.include_extensions = options.extensions;
        if !options.choices {
            item.choices = Default::default();
        }
        if !options.updates {
            item.refresh = Default::default();
        }
        a.review += usize::from(item.review_update);
        let result =
            profiles::import_with_document(item.name.clone(), profiles::Source::Verge(item))
                .and_then(|(mut p, doc)| {
                let summary = crate::extensions::describe_import(&p, &doc, None);
                drop(doc);
                // Check the result using exactly the same constraints as an
                // individual backup. This also ensures schedules start disabled.
                crate::archive::check_items(std::slice::from_mut(&mut p))?;
                let (remote, service) = crate::independence::classify(&p)?;
                Ok((p, remote, service, summary))
            });
        match result {
            Err(_) => a.failed += 1,
            Ok((p, remote, service, summary)) => {
                available.charge(&p)?;
                a.add(&p, remote, service);
                profiles.push(p);
                reviews.push(summary);
            }
        }
    }
    Ok(Plan {
        audit: a,
        items: profiles,
        reviews,
        revision: None,
        page: 0,
        confirmed: false,
        submit: false,
    })
}

impl River {
    pub(crate) fn preview_migration(&mut self) {
        if self.importing
            || self.busy
            || self.running
            || self.editor.is_some()
            || !matches!(self.dialog, Some(Dialog::Import))
            || self.form.tab != 3
        {
            return;
        }
        if self.form.skipped_files != 0 || self.form.originals.len() > ENTRIES {
            self.form.error =
                "批量导入要求索引中的主文件完整有效，最多 256 份。可逐份导入。".into();
            return;
        }
        self.form.error.clear();
        let catalog = Catalog {
            items: self.form.originals.clone(),
            skipped: self.form.skipped_files,
            local_only: self.form.local_only,
        };
        let options = Options {
            choices: self.form.include_choices,
            extensions: self.form.include_extensions,
            updates: self.form.include_updates,
        };
        let revision = self.library_revision;
        let wake = self.wake.clone();
        let tx = self.worker.events.clone();
        self.importing = true;
        if std::thread::Builder::new()
            .name("River migration preview".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(|| prepare(catalog, options))
                    .map_err(|_| "无法预览，未改动任何配置".to_owned())
                    .and_then(|r| r.map(|mut plan| {
                        plan.revision = Some(revision);
                        Box::new(plan)
                    }).map_err(|_| "批量检查失败。请核对来源和文件大小。".to_owned()));
                let _ = tx.send(Event::Migrate(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.form.error = "无法启动本地预览".into();
        }
    }

    pub(crate) fn migration_form(&mut self, ui: &mut Ui) {
        let available = self.allow_selected_files();
        let Some(Dialog::Migrate(plan)) = self.dialog.as_mut() else {
            return;
        };
        let a = &plan.audit;
        let p = self.p;
        head(ui, "确认批量追加");
        ui.label(format!(
            "{} 份配置 · {} 条更新地址 · {} 条节点选择 · {} 项草稿",
            a.ok, a.updates, a.selections, a.drafts
        ));
        plan.submit = false;
        let Some(summary) = plan.reviews.get(plan.page) else {
            ui.colored_label(p.error, "缺少核对信息，请取消并重新读取。");
            if ui.add(button("取消", p, false)).clicked() {
                self.dialog = None;
            }
            return;
        };
        ui.label(format!(
            "第 {} / {} 份 · 隐藏配置名称、地址与凭据",
            plan.page + 1, plan.items.len()
        ));
        ScrollArea::vertical()
            .id_salt(("migration_preview", plan.page))
            .max_height(156.)
            .show(ui, |ui| { ui.label(summary); });
        if a.agents > 0 || a.intervals > 0 {
            dim(
                ui,
                p,
                format!(
                    "{} 个用户代理标识将在对应订阅更新时发送，另有 {} 个间隔供手动选择。",
                    a.agents, a.intervals
                ),
            );
        }
        if a.review > 0 {
            ui.colored_label(
                p.error,
                format!(
                    "{} 份更新设置需核对。不会带入代理选项、证书例外及无效参数。",
                    a.review
                ),
            );
        }
        if a.local_only != 0 {
            ui.colored_label(
                p.error,
                format!(
                    "{} 条远程配置缺少可用的 HTTPS 更新地址，只保留副本。",
                    a.local_only
                ),
            );
        }
        if a.remote != 0 {
            ui.colored_label(
                p.error,
                format!("启用这些配置时仍可能下载 {} 个远程提供者。", a.remote),
            );
        }
        dim(
            ui,
            p,
            format!("{} 份通过 TUN 配置格式检查。未验证授权或连通性。", a.tun),
        );
        dim(ui,p,"保持当前选择。重名配置也会追加。定时更新关闭，草稿不执行，现有配置和原版文件保持原样。");
        ui.colored_label(p.error, crate::extensions::GRANT_WARNING);
        let current = available && plan.revision == Some(self.library_revision);
        if !current {
            ui.colored_label(p.error, "状态已变化，请取消后重新读取。");
        } else if plan.page + 1 == plan.items.len() {
            ui.checkbox(&mut plan.confirmed, "我已逐份核对并信任这批配置。");
        }
        let mut cancel = false;
        ui.horizontal_wrapped(|ui| {
            cancel = ui.add(button("取消", p, false)).clicked();
            if plan.page > 0 && ui.add(button("上一份", p, false)).clicked() {
                plan.page -= 1;
                plan.confirmed = false;
            } else if plan.page + 1 < plan.items.len() {
                if ui.add_enabled(current, button("核对下一份", p, true)).clicked() {
                    plan.page += 1;
                    plan.confirmed = false;
                }
            } else {
                plan.submit = ui.add_enabled(
                    current && plan.ready(self.library_revision), button("全部追加", p, true),
                ).clicked();
            }
        });
        if cancel {
            self.dialog = None;
        }
    }

    // Do not publish inside the modal. Escape or an outside click wins.
    pub(crate) fn commit_migration(&mut self) {
        let available = self.allow_selected_files();
        let Some(Dialog::Migrate(plan)) = self.dialog.as_mut() else {
            return;
        };
        if !std::mem::take(&mut plan.submit) {
            return;
        }
        if !plan.ready(self.library_revision) || !available {
            plan.confirmed = false;
            return;
        }
        plan.confirmed = false;
        let previous = self.lib.profiles.len();
        let n = plan.items.len();
        self.lib.profiles.append(&mut plan.items);
        // One atomic library save, no intermediate selection changes. Restore
        // the preview in full on a write error, without cloning the library.
        match self.lib.save(&self.dir) {
            Ok(()) => {
                self.check = None;
                self.pending_prefs = None;
                self.library_revision = self.library_revision.wrapping_add(1);
                self.dialog = None;
                self.note(
                    format!("已追加 {n} 份配置。当前配置和网络状态未改变。"),
                    false,
                );
            }
            Err(_) => {
                plan.items = self.lib.profiles.split_off(previous);
                self.note("保存失败，整批未写入。已保留预览，可稍后重试。", true);
            }
        }
    }
}
