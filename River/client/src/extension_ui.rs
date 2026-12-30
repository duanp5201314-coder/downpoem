use crate::design::{button, card, dim, head, opt, Palette};
use egui::{Context, Id, Label, Modal, RichText, ScrollArea, TextEdit, TextStyle, Ui};

const MERGE_EXAMPLE: &str = "prepend-rules:\n  - DOMAIN,yaml-demo.invalid,REJECT\n";
#[cfg(test)]
const SCRIPT_EXAMPLE: &str = "legacy script marker";

pub enum Action {
    Cancel,
    Back,
    Commit,
    Save(String, String),
    ImportMerge,
    ImportOriginal,
    ImportSnapshots,
    Preview(String, String),
}

struct Draft {
    text: String,
    previous: Option<String>,
    reset_view: bool,
}

impl Draft {
    fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            previous: None,
            reset_view: true,
        }
    }

    fn replace(&mut self, text: String) -> bool {
        if self.text == text {
            return false;
        }
        self.previous = Some(std::mem::replace(&mut self.text, text));
        self.reset_view = true;
        true
    }

    fn undo(&mut self) -> bool {
        let Some(previous) = self.previous.take() else {
            return false;
        };
        self.text = previous;
        self.reset_view = true;
        true
    }

    fn edit(&mut self, ui: &mut Ui, js: bool, height: f32) -> bool {
        let id = ui.make_persistent_id(("extension-code", js));
        let mut area = ScrollArea::vertical()
            .id_salt(("extension-scroll", js))
            .max_height(height)
            .auto_shrink([false, false]);
        if std::mem::take(&mut self.reset_view) {
            // Never reuse another profile's cursor or undo history.
            TextEdit::store_state(ui.ctx(), id, Default::default());
            area = area.vertical_scroll_offset(0.);
        }
        let rows = ((height - 16.) / ui.text_style_height(&TextStyle::Monospace)).floor() as usize;
        let changed = area
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.text)
                        .id(id)
                        .code_editor()
                        .lock_focus(js)
                        .margin(8)
                        .desired_width(f32::INFINITY)
                        .desired_rows(rows.max(1))
                        .hint_text(if js { "未保存脚本" } else { MERGE_EXAMPLE }),
                )
                .changed()
            })
            .inner;
        if changed {
            self.previous = None;
        }
        changed
    }
}

#[derive(Clone, Copy)]
enum Confirm {
    Save,
    Discard,
}

pub struct Editor {
    pub(crate) has_snapshots: bool,
    pub(crate) linked: Vec<crate::layers::Layer>,
    selected_link: Option<usize>,
    previous_links: Option<Vec<crate::layers::Layer>>,
    name: String,
    pending: bool,
    reset_body: bool,
    merge: Draft,
    script: Draft,
    js: bool,
    dirty: bool,
    confirm: Option<Confirm>,
    acknowledged: bool,
    message: Option<String>,
}

impl Editor {
    pub fn new(name: &str, merge: &str, script: &str) -> Self {
        Self {
            name: name.to_owned(),
            linked: vec![],
            has_snapshots: false,
            selected_link: None,
            previous_links: None,
            pending: false,
            reset_body: true,
            merge: Draft::new(merge),
            script: Draft::new(script),
            js: merge.trim().is_empty() && !script.trim().is_empty(),
            dirty: false,
            confirm: None,
            acknowledged: false,
            message: None,
        }
    }

    pub(crate) fn with_pending(mut self, pending: bool) -> Self {
        self.pending = pending;
        self
    }

    pub fn source(&mut self, js: bool, text: String) {
        self.selected_link = None;
        self.js = js;
        self.reset_body = true;
        let draft = if js {
            &mut self.script
        } else {
            &mut self.merge
        };
        self.dirty |= draft.replace(text);
        self.confirm = None;
        self.message = None;
    }

    pub(crate) fn replace_linked(&mut self, items: Vec<crate::layers::Layer>) {
        self.previous_links = Some(std::mem::replace(&mut self.linked, items));
        self.selected_link = (!self.linked.is_empty()).then_some(0);
        self.dirty = true;
        self.message = None;
        self.confirm = None;
        self.reset_body = true;
    }
    fn has_script(&self) -> bool {
        !self.script.text.trim().is_empty()
            || self.linked.iter().any(|l| l.kind.script())
    }

    pub(crate) fn request_review(&mut self, summary: String) {
        self.feedback(summary);
        self.confirm = Some(Confirm::Save);
    }

    fn can_commit(&self) -> bool {
        matches!(self.confirm, Some(Confirm::Save))
            && self.acknowledged
            && self.message.is_some()
            && !self.has_script()
    }

    // Recheck in the commit path, not only on the button. A stale action,
    // duplicate click or previously acknowledged draft cannot save a result.
    pub(crate) fn take_commit(&mut self) -> bool {
        let ready = self.can_commit();
        self.confirm = None;
        self.acknowledged = false;
        self.message = None;
        self.reset_body = true;
        ready
    }

    pub(crate) fn offline_review_check() -> bool {
        let mut editor = Self::new("fixture", MERGE_EXAMPLE, "");
        if editor.take_commit() {
            return false;
        }
        editor.request_review("fixture".into());
        if editor.take_commit() {
            return false;
        }
        editor.request_review("fixture".into());
        editor.acknowledged = true;
        if !editor.can_commit() || !matches!(editor.cancel(), Some(Action::Back)) || editor.take_commit() {
            return false;
        }
        editor.request_review("fixture".into());
        if editor.can_commit() {
            return false;
        }
        editor.acknowledged = true;
        if !editor.take_commit() || editor.take_commit() {
            return false;
        }
        editor.request_review("fixture".into());
        editor.acknowledged = true;
        editor.source(false, String::new());
        if editor.take_commit() {
            return false;
        }
        editor.source(true, "disabled".into());
        editor.request_review("fixture".into());
        editor.acknowledged = true;
        !editor.take_commit()
    }

    /// Receives a sanitized error or summary from the caller.
    pub fn feedback(&mut self, message: String) {
        self.confirm = None;
        self.acknowledged = false;
        self.reset_body = true;
        self.message = Some(message);
    }

    fn cancel(&mut self) -> Option<Action> {
        if let Some(confirm) = self.confirm.take() {
            self.acknowledged = false;
            return matches!(confirm, Confirm::Save).then_some(Action::Back);
        }
        if self.dirty {
            self.confirm = Some(Confirm::Discard);
            self.reset_body = true;
            None
        } else {
            Some(Action::Cancel)
        }
    }

    pub fn show(&mut self, ctx: &Context, busy: bool) -> Option<Action> {
        let p = Palette::new(ctx.style().visuals.dark_mode);
        let screen = ctx.screen_rect().size();
        let frame = card(p).shadow(ctx.style().visuals.window_shadow);
        let modal = Modal::new(Id::new("extension-editor"))
            .frame(frame)
            .show(ctx, |ui| {
                ui.set_width((screen.x - 64.).clamp(112., 710.));
                ui.spacing_mut().item_spacing.y = 8.;
                // Keep the entire dialog reachable even at high display scaling.
                let height = (screen.y - 64.).clamp(64., 784.);
                ui.set_max_height(height);
                let mut body = ScrollArea::vertical()
                    .id_salt(("extension-body", self.confirm.is_some()))
                    .max_height(height)
                    .auto_shrink([false, true]);
                if std::mem::take(&mut self.reset_body) {
                    body = body.vertical_scroll_offset(0.);
                }
                body.show(ui, |ui| {
                    head(ui, "配置扩展");
                    ui.add(Label::new(RichText::new(&self.name).color(p.dim)).truncate());
                    if busy {
                        ui.horizontal_wrapped(|ui| {
                            ui.spinner();
                            dim(ui, p, "正在处理，请稍候…");
                        });
                    }
                    ui.add_enabled_ui(!busy, |ui| match self.confirm {
                        Some(confirm) => self.review(ui, p, confirm),
                        None => self.form(ui, p, (height - 368.).clamp(116., 380.)),
                    })
                    .inner
                })
                .inner
            });
        if busy {
            return None;
        }
        if matches!(&modal.inner, None | Some(Action::Commit)) && modal.should_close() {
            return self.cancel();
        }
        modal.inner
    }

    fn form(&mut self, ui: &mut Ui, p: Palette, height: f32) -> Option<Action> {
        let mut action = None;
        if let Some(message) = &self.message {
            ui.add(Label::new(message.as_str()).wrap());
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(opt(
                    "合并 YAML",
                    p,
                    !self.js && self.selected_link.is_none(),
                ))
                .clicked()
            {
                self.js = false;
                self.selected_link = None;
            }
            if (!self.script.text.is_empty() || self.script.previous.is_some() || self.js)
                && ui
                .add(opt("旧脚本（已停用）", p, self.js && self.selected_link.is_none()))
                .clicked()
            {
                self.js = true;
                self.selected_link = None;
            }
            if !self.linked.is_empty() {
                let caption = self
                    .selected_link
                    .and_then(|i| self.linked.get(i))
                    .map(|l| l.kind.label().to_owned())
                    .unwrap_or_else(|| format!("关联扩展 · {}", self.linked.len()));
                egui::ComboBox::from_id_salt("linked-layers")
                    .width(134.)
                    .selected_text(caption)
                    .show_ui(ui, |ui| {
                        for (i, entry) in self.linked.iter().enumerate() {
                            ui.selectable_value(
                                &mut self.selected_link,
                                Some(i),
                                format!("{}   {}", i + 1, entry.kind.label()),
                            );
                        }
                    });
            }
            if self.has_snapshots && ui.add(button("载入已存草稿", p, false)).clicked() {
                action = Some(Action::ImportSnapshots);
            }
            if ui
                .add(button(
                    if self.has_snapshots {
                        "从文件导入"
                    } else {
                        "导入原版扩展"
                    },
                    p,
                    false,
                ))
                .clicked()
            {
                action = Some(Action::ImportOriginal);
            }
            if self.previous_links.is_some() && ui.add(button("撤回导入", p, false)).clicked() {
                self.linked = self.previous_links.take().unwrap_or_default();
                self.selected_link = None;
                self.dirty = true;
                self.message = None;
            }
        });
        if let Some(i) = self.selected_link.filter(|i| *i < self.linked.len()) {
            let kind = self.linked[i].kind;
            dim(ui,p,"按列表顺序处理关联 YAML，最后应用 River 的合并 YAML。保存前须移除所有脚本项。");
            let mut remove = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "{} / {} · {}",
                    i + 1,
                    self.linked.len(),
                    kind.label()
                ));
                if ui.add(button("移除此项", p, false)).clicked() {
                    remove = true;
                }
                if ui.add(button("清空关联项", p, false)).clicked() {
                    self.replace_linked(vec![]);
                }
            });
            if remove && i < self.linked.len() {
                let mut retained = self.linked.clone();
                retained.remove(i);
                self.replace_linked(retained);
            }
            if let Some(entry) = self.linked.get(i) {
                ScrollArea::vertical()
                    .id_salt(("review-layer", i))
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut text = entry.source.as_str();
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .desired_width(f32::INFINITY)
                                .code_editor()
                                .desired_rows(6),
                        );
                    });
            }
        } else {
            if self.linked.is_empty() && self.has_snapshots {
                dim(
                    ui,
                    p,
                    "已存草稿是导入时保存的副本。可以离线载入，脚本仅供查看和解除。",
                );
            } else if self.linked.is_empty() {
                dim(
                    ui,
                    p,
                    "导入和示例只更改草稿。导入原版扩展时，请选择原版 profiles 目录下的订阅 YAML。",
                );
            } else {
                dim(
                    ui,
                    p,
                    "已关联原版覆写。先处理关联项，再应用当前 YAML，保存时一并写入配置库。",
                );
            }
            if self.js {
                dim(ui, p, "旧脚本和生成结果均已停用。清空本页只修改草稿，核对并确认保存后才会解除。");
            } else {
                dim(ui, p, "用空格缩进。示例通过 prepend-rules 在原规则前添加一条拒绝访问 yaml-demo.invalid 的规则。");
            }
            let draft = if self.js {
                &mut self.script
            } else {
                &mut self.merge
            };
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                if !self.js && ui.add(button("导入 YAML", p, false)).clicked() {
                    action = Some(Action::ImportMerge);
                }
                if !self.js && ui.add(button("填入示例", p, false)).clicked() {
                    changed |= draft.replace(MERGE_EXAMPLE.to_owned());
                }
                if ui
                    .add_enabled(!draft.text.is_empty(), button("清空本页", p, false))
                    .clicked()
                {
                    changed |= draft.replace(String::new());
                }
                let undo = if draft.text.is_empty() {
                    "撤回清空"
                } else {
                    "撤回替换"
                };
                if ui
                    .add_enabled(draft.previous.is_some(), button(undo, p, false))
                    .clicked()
                {
                    changed |= draft.undo();
                }
            });
            changed |= ui.add_enabled_ui(!self.js, |ui| draft.edit(ui, self.js, height)).inner;
            if changed {
                self.dirty = true;
                self.message = None;
            }
        }
        let blocked = self.has_script();
        if !blocked {
            dim(
                ui,
                p,
                "预览只显示脱敏变更。保存前将再次核对，单份 YAML 最多 256 KiB。",
            );
        } else {
            ui.colored_label(p.error, crate::enhance::SCRIPT_DISABLED);
            if ui.add(button("从草稿中解除全部脚本", p, false)).clicked() {
                self.script.replace(String::new());
                let mut keep = self.linked.clone();
                keep.retain(|entry| !entry.kind.script());
                if keep.len() != self.linked.len() {
                    self.replace_linked(keep);
                }
                self.js = false;
                self.selected_link = None;
                self.dirty = true;
                self.feedback("草稿已解除脚本，旧结果不会沿用。取消编辑可保留原配置。".into());
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui.add(button("取消", p, false)).clicked() {
                action = self.cancel();
            }
            if ui.add_enabled(!blocked, button("预览", p, false)).clicked() {
                action = Some(Action::Preview(self.merge.text.clone(), self.script.text.clone()));
            }
            if ui.add_enabled(!blocked, button("核对并保存", p, true)).clicked() {
                action = Some(Action::Save(self.merge.text.clone(), self.script.text.clone()));
            }
        });
        action
    }

    fn prompt(&self, confirm: Confirm) -> (&'static str, &'static str) {
        let js = self.has_script();
        let merge = !self.merge.text.trim().is_empty();
        match confirm {
            Confirm::Save if self.pending && !self.linked.is_empty() && !js => {
                ("应用新版订阅并保存关联覆写和当前草稿？", "应用并保存")
            }
            Confirm::Save if !self.pending && !self.linked.is_empty() && !js => (
                "保存关联覆写和当前草稿？它们将替换此配置现有的扩展。",
                "确认保存",
            ),
            Confirm::Discard if self.pending => (
                "放弃所有未保存的修改？新版订阅仍会保留待审，已保存的扩展不变。",
                "放弃草稿",
            ),
            Confirm::Discard => ("放弃所有未保存的草稿？已保存的扩展会保留。", "放弃草稿"),
            Confirm::Save if js => (crate::enhance::SCRIPT_DISABLED, "请先解除脚本"),
            Confirm::Save if self.pending && merge => (
                "应用新版订阅并保存合并配置？脚本页为空，保存后会移除原有脚本。",
                "应用并保存",
            ),
            Confirm::Save if self.pending => (
                "应用新版订阅并使用原始 YAML？草稿为空，保存后移除扩展（如有）。",
                "确认应用新版",
            ),
            Confirm::Save if merge => (
                "用检查后的 YAML 替换当前扩展？保存后会移除原有脚本。",
                "确认保存",
            ),
            Confirm::Save => (
                "两页草稿均为空。确认移除此配置的合并内容和脚本？",
                "移除扩展",
            ),
        }
    }

    fn review(&mut self, ui: &mut Ui, p: Palette, confirm: Confirm) -> Option<Action> {
        let (description, accept) = self.prompt(confirm);
        ui.add(Label::new(description).wrap());
        let saving = matches!(confirm, Confirm::Save);
        if saving {
            if let Some(summary) = self.message.as_deref() {
                ui.add(Label::new(summary).wrap());
            }
            ui.colored_label(p.error, "节点、DNS、主机映射及外链可能改变流量去向或发送网络请求。仅在确认来源和变更可信后保存。");
            ui.checkbox(&mut self.acknowledged, "已核对变更，确认应用这份配置");
        }
        if !self.linked.is_empty() {
            ui.add(
                Label::new(format!(
                    "已关联  {}",
                    self.linked
                        .iter()
                        .map(|l| l.kind.label())
                        .collect::<Vec<_>>()
                        .join(" → ")
                ))
                .wrap(),
            );
        }
        let allow = !saving || self.can_commit();
        ui.horizontal_wrapped(|ui| {
            if ui.add(button("返回编辑", p, false)).clicked() {
                return self.cancel();
            }
            if !ui.add_enabled(allow, button(accept, p, true)).clicked() {
                return None;
            }
            if saving {
                return Some(Action::Commit);
            }
            self.confirm = None;
            self.acknowledged = false;
            self.message = None;
            self.reset_body = true;
            Some(Action::Cancel)
        })
        .inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_save_always_identifies_revision_and_extension_effect() {
        for (merge, script, effect) in [
            (MERGE_EXAMPLE, "", "移除原有脚本"),
            ("  ", "\n", "移除扩展"),
        ] {
            let mut editor = Editor::new("示例", merge, script).with_pending(true);
            editor.source(false, merge.to_owned());
            let (message, _) = editor.prompt(Confirm::Save);
            assert!(message.starts_with("应用新版订阅并"));
            assert!(message.contains(effect));
            assert!(editor.prompt(Confirm::Discard).0.contains("保留待审"));
            let normal = Editor::new("示例 · 新订阅待应用", merge, script);
            assert!(!normal.prompt(Confirm::Save).0.contains("应用新版订阅"));
        }
        let mut editor = Editor::new("示例", "", SCRIPT_EXAMPLE);
        assert_eq!(editor.prompt(Confirm::Save).0, crate::enhance::SCRIPT_DISABLED);
        editor.request_review("synthetic".to_owned());
        assert!(matches!(editor.cancel(), Some(Action::Back)));
        assert!(!editor.acknowledged);
    }

    #[test]
    fn replacing_drafts_resets_review_and_keeps_undo_separate() {
        let mut editor = Editor::new("示例", MERGE_EXAMPLE, SCRIPT_EXAMPLE);
        editor.confirm = Some(Confirm::Save);
        editor.source(false, String::new());
        assert!(editor.confirm.is_none());
        assert!(editor.merge.text.is_empty());
        editor.source(true, String::new());
        assert!(editor.merge.undo());
        assert_eq!(editor.merge.text, MERGE_EXAMPLE);
        assert!(editor.script.text.is_empty());
        assert!(editor.script.undo());
        assert_eq!(editor.script.text, SCRIPT_EXAMPLE);
        assert!(!editor.script.undo());
        assert!(editor.cancel().is_none());
        assert!(matches!(editor.confirm, Some(Confirm::Discard)));
        assert!(editor.cancel().is_none());
        assert!(editor.confirm.is_none());
    }
}
