//! The GUI and CLI use one ordered plan and one budget for the entire
//! operation. No lookup by provider name across profiles, no cache discovery.
use super::{
    caption, describe, engine, finish_snapshot, profiles, Batch, Profile, Slot, LIMIT, MAX, PROXIES,
};
use crate::{
    app::{Dialog, River},
    archive,
    migration::Budget,
    worker::Event,
};
use anyhow::{ensure, Context, Result};
use std::{ops::Range, path::PathBuf};

pub(crate) struct Collection {
    items: Vec<Profile>,
    ranges: Vec<Range<usize>>,
    slots: Vec<Slot>,
    reviewed: bool,
}

impl Slot {
    pub(super) fn select_local_file(&mut self) {
        let filter = if self.section == PROXIES {
            "节点提供者 (*.yaml;*.yml)\0*.yaml;*.yml\0\0"
        } else if self.binary {
            "规则提供者 (*.mrs;*.yaml;*.yml;*.txt;*.text;*.list)\0*.mrs;*.yaml;*.yml;*.txt;*.text;*.list\0\0"
        } else {
            "规则提供者 (*.yaml;*.yml;*.txt;*.text;*.list)\0*.yaml;*.yml;*.txt;*.text;*.list\0\0"
        };
        if let Some(path) = profiles::pick_with_filter(filter) {
            self.path = Some(path);
        }
    }
}

impl Collection {
    pub(super) fn prepare(mut items: Vec<Profile>, cli: bool) -> Result<Self> {
        let mut available = Budget::for_batch(items.len())?;
        let mut ranges = Vec::with_capacity(items.len());
        let mut slots = Vec::new();
        for (i, item) in items.iter_mut().enumerate() {
            let mut snapshot = item.backup_copy()?;
            snapshot.name = std::mem::take(&mut item.name);
            *item = snapshot;
            ensure!(item.yaml.len() <= LIMIT, "单份离线配置超过 8 MiB");
            available.charge(item)?;
            let group = describe(&engine::normalize(&item.yaml)?)?;
            let start = slots.len();
            ensure!(
                start + group.len() <= MAX,
                "整库最多可匹配 512 个远程提供者"
            );
            if cli && !group.is_empty() {
                let n = group.iter().filter(|s| s.section == PROXIES).count();
                println!("配置 {} · 先节点 {}，后规则 {}", i + 1, n, group.len() - n);
            }
            slots.extend(group);
            ranges.push(start..slots.len());
        }
        Ok(Self {
            items,
            ranges,
            slots,
            reviewed: false,
        })
    }

    pub(super) fn finish(mut self, files: &[PathBuf]) -> Result<Vec<Profile>> {
        ensure!(
            self.slots.len() == files.len(),
            "请按配置顺序为每个远程提供者选择一个文件"
        );
        let mut available = Budget::for_batch(self.items.len())?;
        let mut batch = Batch::default();
        for (snapshot, range) in self.items.iter_mut().zip(self.ranges) {
            finish_snapshot(snapshot, &files[range], &mut batch)?;
            available.charge(snapshot)?;
        }
        archive::check_items(&mut self.items)?;
        Ok(self.items)
    }

    fn write(mut self, path: PathBuf) -> Result<archive::Outcome> {
        ensure!(self.reviewed, "请先确认备份范围");
        let files = self
            .slots
            .iter_mut()
            .map(|s| s.path.take().context("文件尚未选齐"))
            .collect::<Result<Vec<_>>>()?;
        let items = self.finish(&files)?;
        archive::write_file(&path, items)
    }

    fn rows(&mut self, ui: &mut egui::Ui) {
        if self.slots.is_empty() {
            ui.label("当前没有需要另选文件的提供者。");
            return;
        }
        ui.small("为各配置逐一选择本机文件。节点选 YAML，规则选 YAML 或文本，标有 MRS 时也可选相应的二进制文件。");
        let height = (ui.ctx().screen_rect().height() - 405.).clamp(80., 236.);
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.;
            let label_height = ui.text_style_height(&egui::TextStyle::Body).ceil() + 1.;
            let row_height = ui.spacing().interact_size.y.max(26.) + label_height + 6.;
            egui::ScrollArea::vertical()
                .id_salt("offline-library-files")
                .max_height(height)
                .show_rows(ui, row_height, self.slots.len(), |ui, range| {
                    for index in range {
                        let owner = self.ranges.partition_point(|r| r.end <= index);
                        let ordinal = index + 1 - self.ranges[owner].start;
                        let name = caption(&self.items[owner].name);
                        let slot = &mut self.slots[index];
                        let kind = if slot.section == PROXIES {
                            "节点"
                        } else if slot.binary {
                            "规则/MRS"
                        } else {
                            "规则"
                        };
                        ui.push_id(index, |ui| {
                            ui.set_min_height(row_height);
                            ui.horizontal(|ui| {
                                if ui
                                    .button(if slot.path.is_some() {
                                        "重选"
                                    } else {
                                        "选择"
                                    })
                                    .clicked()
                                {
                                    slot.select_local_file();
                                    self.reviewed = false;
                                }
                                let label = format!(
                                    "配置 {} · {}　{}. {} · {}",
                                    owner + 1,
                                    name,
                                    ordinal,
                                    kind,
                                    caption(&slot.key)
                                );
                                ui.add(egui::Label::new(label.as_str()).truncate())
                                    .on_hover_text(label);
                            });
                            let file = slot.path.as_deref().and_then(|p| p.file_name());
                            let text = file.map_or_else(
                                || "未选择".to_owned(),
                                |s| format!("已选  {}", caption(&s.to_string_lossy())),
                            );
                            ui.add(egui::Label::new(text).truncate());
                        });
                    }
                });
        });
    }
}

// Exercise the same preview and batch indexing on synthetic documents
// during --check-render. No file picker, network access or file reads.
pub(crate) fn illustrate_library(view: &mut River, i: usize) -> Result<()> {
    view.dialog = None;
    if !matches!(i, 18 | 28 | 38 | 48 | 58) {
        return Ok(());
    }
    let plain = profiles::import(
        "示例".into(),
        profiles::Source::Text(profiles::DIRECT.into()),
    )?;
    let mut external = plain.clone();
    external.yaml = r#"proxy-providers:
  a: {type: http, url: 'https://one.invalid/file'}
rule-providers:
  r: {type: http, url: 'https://two.invalid/rules', format: mrs, behavior: domain}
rules: ["MATCH,REJECT"]"#
        .into();
    let mut items = vec![plain.clone()];
    if i != 28 {
        items.extend([external.clone(), plain, external.clone()]);
        if i == 58 {
            items.extend(vec![external; 12]);
        }
    }
    let plan = Collection::prepare(items, false)?;
    if i != 28 {
        ensure!(plan.ranges[..4] == [0..0, 0..2, 2..2, 2..4] && plan.slots[1].binary);
        ensure!(plan.slots.iter().all(|s| s.path.is_none()));
    } else {
        ensure!(plan.slots.is_empty());
    }
    view.dialog = Some(match i {
        18 => Dialog::ExportBackup,
        38 => Dialog::PreparingLibrary,
        _ => Dialog::OfflineLibrary(Box::new(plan)),
    });
    Ok(())
}

impl River {
    pub(crate) fn plan_offline_library(&mut self) {
        if self.importing || self.busy || self.editor.is_some() || self.lib.profiles.is_empty() {
            return;
        }
        let items = self.lib.profiles.clone();
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        self.importing = true;
        self.dialog = Some(Dialog::PreparingLibrary);
        if std::thread::Builder::new()
            .name("River backup preview".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(|| Collection::prepare(items, false))
                    .ok()
                    .and_then(Result::ok)
                    .map(Box::new)
                    .ok_or_else(|| {
                        "无法整理配置。请检查配置格式，整库最多 256 份、512 个外部提供者和 64 MiB。"
                            .to_owned()
                    });
                let _ = tx.send(Event::LibraryPlan(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.dialog = None;
            self.note("无法启动预览，未写入备份", true);
        }
    }

    pub(crate) fn offline_library_form(&mut self, ui: &mut egui::Ui) {
        let Some(Dialog::OfflineLibrary(plan)) = self.dialog.as_mut() else {
            return;
        };
        ui.heading("离线备份全部配置");
        let chosen = plan.slots.iter().filter(|s| s.path.is_some()).count();
        ui.label(format!(
            "共 {} 份配置，已选择 {}/{} 个提供者文件。",
            plan.items.len(),
            chosen,
            plan.slots.len()
        ));
        ui.small("保留已应用内容、前置规则、节点凭据与选择。不含订阅更新地址、脚本、草稿或定时计划。仅限本机同一 Windows 账户恢复。节点、DNS 和健康检查仍可能联网。");
        plan.rows(ui);
        ui.checkbox(
            &mut plan.reviewed,
            "已核对备份范围和文件对应关系。请妥善保管备份。",
        );
        let ready = plan.reviewed
            && plan.slots.iter().all(|s| s.path.is_some())
            && !self.busy
            && !self.importing
            && self.editor.is_none();
        let (cancel, commit) = ui
            .horizontal(|ui| {
                (
                    ui.button("取消").clicked(),
                    ui.add_enabled(ready, egui::Button::new("选择新文件并加密备份"))
                        .clicked(),
                )
            })
            .inner;
        if cancel {
            self.dialog = None;
            return;
        }
        if !commit || !ready {
            return;
        }
        let Some(path) = archive::destination() else {
            return;
        };
        let Some(Dialog::OfflineLibrary(plan)) = self.dialog.take() else {
            return;
        };
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        self.importing = true;
        if std::thread::Builder::new().name("River offline backup".into()).spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| plan.write(path)))
                .ok().and_then(Result::ok)
                .ok_or_else(|| "离线备份未通过复核，请检查提供者文件、规则、大小和目标文件名。如出现不完整文件，请勿使用。原配置已保留。".to_owned());
            let _ = tx.send(Event::Archive(result));
            wake.request_repaint();
        }).is_err() {
            self.importing = false;
            self.note("无法启动备份，未写入文件", true);
        }
    }
}
