use crate::design::{button, dim, Palette};
use egui::{popup, ComboBox, RichText, Ui};

const INTERVALS: &[(u32, &str)] = &[
    (0, "关闭"),
    (15, "每 15 分钟"),
    (30, "每 30 分钟"),
    (60, "每小时"),
    (180, "每 3 小时"),
    (360, "每 6 小时"),
    (720, "每 12 小时"),
    (1440, "每 24 小时"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Set(u32),
    Agent(bool),
    Accept,
    KeepAndAccept,
    Discard,
}

pub(crate) fn review_button(
    ui: &mut Ui,
    p: Palette,
    locked: bool,
    label: &str,
    prompt: &str,
) -> bool {
    let id = ui.make_persistent_id(("schedule_review", label));
    let response = ui.add_enabled(!locked, button(label, p, false));
    if !response.enabled() {
        ui.memory_mut(|m| {
            if m.is_popup_open(id) {
                m.close_popup();
            }
        });
        return false;
    }
    if response.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    popup::popup_below_widget(
        ui,
        id,
        &response,
        popup::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_width(250.);
            ui.label(prompt);
            ui.horizontal(|ui| {
                let cancel = ui.add(button("取消", p, false)).clicked();
                let confirm = ui.add(button(&format!("确认{label}"), p, true)).clicked();
                if cancel || confirm {
                    ui.memory_mut(|m| m.close_popup());
                }
                confirm
            })
            .inner
        },
    )
    .unwrap_or(false)
}

fn custom_minutes(input: &str) -> Option<u32> {
    if input.len() > 5 || !input.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    input.parse().ok().filter(|n| (15..=10080).contains(n))
}

fn choose_interval(ui: &mut Ui, p: Palette, minutes: u32, locked: bool) -> Option<Action> {
    // The enclosing profile id keeps this draft separate from every other
    // subscription. Never write a partial value or re-arm a timer on edit.
    let id = ui.make_persistent_id("custom_interval");
    let response = ui.add_enabled(!locked, button("自定义间隔", p, false));
    if response.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    if !ui.memory(|m| m.is_popup_open(id)) {
        return None;
    }
    if !response.enabled() {
        ui.memory_mut(|m| m.close_popup());
        ui.data_mut(|data| data.remove::<String>(id));
        return None;
    }
    let editor = id.with("minutes");
    let mut draft = if response.clicked() {
        // A removed subscription may have occupied the same row. Do not
        // retain its undo history or a cancelled edit from a prior opening.
        egui::TextEdit::store_state(ui.ctx(), editor, Default::default());
        if minutes == 0 {
            String::new()
        } else {
            minutes.to_string()
        }
    } else {
        ui.data_mut(|data| data.remove_temp::<String>(id))?
    };
    let result = popup::popup_below_widget(
        ui,
        id,
        &response,
        popup::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_width(250.);
            ui.label("每隔 15 至 10080 分钟检查一次");
            ui.horizontal(|ui| {
                // Keep one extra character so a long paste cannot silently
                // turn into a valid (but shorter) 5-digit interval.
                let mut input = egui::TextEdit::singleline(&mut draft)
                    .id(editor)
                    .char_limit(6)
                    .desired_width(90.)
                    .show(ui);
                if response.clicked() {
                    use egui::text::{CCursor, CCursorRange};
                    input.response.request_focus();
                    input.state.cursor.set_char_range(Some(CCursorRange::two(
                        CCursor::new(0),
                        CCursor::new(draft.chars().count()),
                    )));
                    input.state.store(ui.ctx(), editor);
                }
                ui.label("分钟");
            });
            let n = custom_minutes(&draft);
            if !draft.is_empty() && n.is_none() {
                ui.colored_label(p.error, "请输入范围内的整数。");
            } else {
                dim(ui, p, "仅在 River 运行时检查，新版仍需确认。");
            }
            ui.horizontal(|ui| {
                let cancel = ui.add(button("取消", p, false)).clicked();
                let apply = ui
                    .add_enabled(n.is_some_and(|n| n != minutes), button("应用间隔", p, true))
                    .clicked();
                if cancel || apply {
                    ui.memory_mut(|m| m.close_popup());
                }
                n.filter(|_| apply).map(Action::Set)
            })
            .inner
        },
    )
    .flatten();
    if ui.memory(|m| m.is_popup_open(id)) {
        ui.data_mut(|data| data.insert_temp(id, draft));
    }
    result
}

/// Call inside the profile's ID scope so confirmations belong to that profile.
pub fn schedule(
    ui: &mut Ui,
    minutes: u32,
    has_url: bool,
    script_paused: bool,
    pending: bool,
    failed: bool,
    locked: bool,
    hints: &crate::refresh::Hints,
) -> Option<Action> {
    if !has_url && !pending {
        return None;
    }
    let p = Palette::new(ui.visuals().dark_mode);
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        if has_url && script_paused {
            if minutes == 0 {
                ui.label("定时下载已关闭，解除旧脚本后可设置。");
            } else {
                ui.label(format!("旧脚本已暂停定时下载，解除后将重新计时（每 {minutes} 分钟）。"));
                if ui.add_enabled(!locked, button("关闭定时", p, false)).clicked() {
                    action = Some(Action::Set(0));
                }
            }
        } else if has_url {
            ui.label("定时下载");
            let selected = INTERVALS
                .iter()
                .find(|&&(n, _)| n == minutes)
                .map_or_else(|| std::borrow::Cow::Owned(format!("每 {minutes} 分钟")),
                    |&(_, label)| std::borrow::Cow::Borrowed(label));
            ui.add_enabled_ui(!locked, |ui| {
                ComboBox::from_id_salt("schedule_minutes")
                    .width(126.)
                    .selected_text(&*selected)
                    .show_ui(ui, |ui| {
                        if let Some(n)=hints.minutes().filter(|n| !INTERVALS.iter().any(|(m,_)|m==n)){
                            if ui.selectable_label(n==minutes,format!("原间隔 · {n} 分钟")).clicked() && n!=minutes {
                                action=Some(Action::Set(n));
                            }
                        }
                        for &(n, label) in INTERVALS {
                            let label = if hints.minutes() == Some(n) {
                                format!("{label} · 原间隔")
                            } else {
                                label.to_string()
                            };
                            if ui.selectable_label(n == minutes, label).clicked() && n != minutes {
                                action = Some(Action::Set(n));
                            }
                        }
                    });
            });
            if let Some(custom) = choose_interval(ui, p, minutes, locked) {
                action = Some(custom);
            }
        }
        if has_url && hints.has_agent() {
            let mut enabled=hints.enabled();
            if ui.add_enabled(!locked,egui::Checkbox::new(&mut enabled,"更新时使用原 User-Agent"))
                .on_hover_text("开启后向对应 HTTPS 订阅站发送导入的标识，不跟随跨站跳转。关闭后使用 River 默认标识。")
                .changed() {
                action=Some(Action::Agent(enabled));
            }
        }
        if pending {
            ui.label(RichText::new("新版待确认").color(p.active));
            if review_button(ui,p,locked,"保留旧版再替换",
                "将当前生效内容和手选节点另存为本地副本，同时应用新版。副本不带脚本、订阅地址和定时任务。涉及扩展时还需确认。") {
                action=Some(Action::KeepAndAccept);
            }
            if review_button(
                ui,
                p,
                locked,
                "替换",
                "用暂存版本覆盖这份配置？启用 TUN 时可能需要重新授权。",
            ) {
                action = Some(Action::Accept);
            }
            if review_button(
                ui,
                p,
                locked,
                "放弃",
                "放弃暂存版本并保留现有配置？如需新版，请重新下载。",
            ) {
                action = Some(Action::Discard);
            }
        }
    });
    if failed {
        ui.colored_label(p.error, "上次更新失败，现有配置未变。");
    }
    dim(
        ui,
        p,
        if pending {
            "新版已暂存。普通代理下替换将自动热重载；改动 YAML 或端口可能使原 TUN 授权失效。"
        } else {
            "下载后仅暂存，运行中的内核继续使用现有配置。普通代理下可直接确认替换。"
        },
    );
    if locked {
        None
    } else {
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_interval_requires_an_explicit_in_range_number() {
        for (input, minutes) in [("15", 15), ("95", 95), ("10080", 10080)] {
            assert_eq!(custom_minutes(input), Some(minutes));
        }
        for input in [
            "", "0", "14", "-3", "+15", "1.5", " 20", "10081", "100800", "000015", "１5",
        ] {
            assert_eq!(custom_minutes(input), None, "{input}");
        }
    }
}
