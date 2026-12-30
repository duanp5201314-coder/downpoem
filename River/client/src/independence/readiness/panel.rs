//! On-demand inspection of the open in-memory library. The dialog owns both
//! ends facing the UI. Dropping it breaks the reply path, even across reopen.
use super::{inspect_one, Summary};
use crate::{
    app::{Dialog, Page, River},
    design::{button, dim, head, opt, Palette},
    profiles::{Library, Profile},
    worker::Wake,
};
use egui::{ScrollArea, Ui};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
        Arc,
    },
};

#[cfg(not(feature = "preview"))]
mod verify;
#[cfg(not(feature = "preview"))]
pub(crate) use verify::verify_panel;

// Never send the complete library, a pending subscription, scripts, credentials
// for updating it, cached selections, or a path to the inspection thread.
// At most one profile's YAML is outstanding. Profile is the existing adapter
// for effective_yaml(), which applies priority rules in their actual order.
struct Input {
    name: String,
    base: Option<Profile>,
    original: Option<String>,
    row: Row,
}

impl Input {
    fn capture(p: &Profile, number: usize) -> Self {
        let base = p.base().ok().map(|yaml| Profile {
            refresh: Default::default(),
            choices: Default::default(),
            snapshots: Vec::new(),
            enhancement: Default::default(),
            schedule: Default::default(),
            usage: None,
            overrides: p.overrides.clone(),
            name: String::new(),
            url: None,
            yaml: yaml.to_owned(),
            updated: 0,
        });
        Self {
            name: p.name.trim().to_owned(),
            original: (base.is_some() && p.enhancement.active()).then(|| p.yaml.clone()),
            base,
            row: Row {
                number,
                subscription: p.url.is_some(),
                scheduled: p.schedule.minutes != 0,
                pending: p.schedule.pending.is_some(),
                script_blocked: p.enhancement.has_script(),
                ..Default::default()
            },
        }
    }

    fn inspect(self, seen: &mut HashMap<String, usize>) -> Row {
        let mut row = self.row;
        row.first = *seen.entry(self.name).or_insert(row.number);
        if let Some(p) = self.base {
            let mut details = Summary::default();
            if let Ok(shape) = inspect_one(&p, self.original.as_deref(), &mut details) {
                row.checked = true;
                row.passed = shape.service && !row.script_blocked;
                row.details = details;
            }
        }
        row
    }
}

// Only numeric results and booleans cross the reply channel. No error strings.
#[derive(Default)]
struct Row {
    number: usize,
    first: usize,
    subscription: bool,
    scheduled: bool,
    pending: bool,
    script_blocked: bool,
    checked: bool,
    passed: bool,
    details: Summary,
}

impl Row {
    fn reason(&self) -> &'static str {
        let s = &self.details;
        if self.script_blocked {
            "旧脚本已停用，不能启动"
        } else if !self.checked {
            "配置解析失败"
        } else if s.bad_references > 0 {
            "引用或规则异常"
        } else if s.remote_nodes + s.remote_rules > 0 {
            "需要下载提供者"
        } else if !self.passed {
            "服务格式未通过"
        } else if s.hidden > 0 {
            "停用扩展会恢复远程引用"
        } else if s.possible_recursion > 0 {
            "子规则可能循环"
        } else if self.pending {
            "更新待审"
        } else if self.first != self.number {
            "与前项同名"
        } else {
            "当前服务格式通过"
        }
    }

    fn caution(&self) -> bool {
        self.details.hidden > 0
            || self.details.possible_recursion > 0
            || self.pending
            || self.first != self.number
    }

    fn details_ui(&self, ui: &mut Ui, p: Palette) {
        let s = &self.details;
        head(ui, &format!("配置 {} · {}", self.number, self.reason()));
        if self.script_blocked {
            ui.colored_label(p.error, crate::enhance::SCRIPT_DISABLED);
        } else if !self.checked {
            ui.colored_label(
                p.error,
                "未能完整解析。请核对原始配置、扩展结果和前置规则。",
            );
        } else {
            ui.label(format!(
                "远程节点 {} 项 · 远程规则 {} 项 · 明文 HTTP {} 项",
                s.remote_nodes, s.remote_rules, s.plain_http
            ));
            if s.remote_nodes + s.remote_rules != 0 {
                ui.label("在「加密备份 → 改为离线备份…」按编号匹配，先选节点 YAML，再选规则文件。");
            }
            if s.mrs > 0 {
                ui.label(format!(
                    "声明 MRS {} 项，其中 {} 项不支持二进制。仅 domain 和 ipcidr 可用对应的 MRS，其他请选等效 YAML 或文本。",
                    s.mrs, s.unsupported_mrs
                ));
            }
            if s.bad_references > 0 {
                ui.colored_label(
                    p.error,
                    "核对策略组 use、RULE-SET、SUB-RULE 和前置规则中的引用，也要检查嵌套逻辑。",
                );
            }
            if s.service_only > 0 {
                ui.colored_label(p.error, "检查外部证书、文件引用和服务不支持的字段。");
            }
            if s.hidden > 0 {
                ui.label("当前已无远程提供者，原始配置仍有引用。停用扩展前，先保存已应用结果的离线副本。");
            }
            if s.possible_recursion > 0 {
                ui.label(
                    "沿 SUB-RULE 的调用顺序核对子规则。可能存在循环，尚未判断条件能否同时命中。",
                );
            }
        }
        if self.first != self.number {
            ui.label(format!(
                "与配置 {} 同名。请按编号区分，恢复备份会追加配置。",
                self.first
            ));
        }
        if self.pending {
            ui.label("有订阅更新待审。体检和备份都不包含待审内容。");
        }
        if self.scheduled && self.script_blocked {
            ui.label("此配置的定时更新已暂停。");
        } else if self.scheduled {
            ui.label("定时更新已开启。恢复备份时定时更新将关闭。");
        } else if self.subscription {
            dim(
                ui,
                p,
                "保留订阅地址，定时更新关闭。订阅更新与运行时提供者下载分开统计。",
            );
        }
    }
}

#[derive(Default)]
struct Report {
    rows: Vec<Row>,
    blocked: Vec<usize>,
    review: Vec<usize>,
    updates: usize,
    schedules: usize,
    pending: usize,
    nodes: usize,
    rules: usize,
    http: usize,
    mrs: usize,
    unsupported: usize,
    invalid: usize,
}

impl Report {
    fn add(&mut self, item: Row) {
        let index = self.rows.len();
        if !item.passed {
            self.blocked.push(index);
        } else if item.caution() {
            self.review.push(index);
        }
        self.invalid += usize::from(!item.checked);
        self.updates += usize::from(item.subscription);
        self.schedules += usize::from(item.scheduled);
        self.pending += usize::from(item.pending);
        self.nodes += item.details.remote_nodes;
        self.rules += item.details.remote_rules;
        self.http += item.details.plain_http;
        self.mrs += item.details.mrs;
        self.unsupported += item.details.unsupported_mrs;
        self.rows.push(item);
    }
}

// A cancelled parse can finish the current document but must not stack another
// large parse behind it. No waiting for a thread or network on the UI thread.
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

struct Task {
    send: SyncSender<Input>,
    receive: Receiver<Row>,
    cancelled: Arc<AtomicBool>,
    sent: usize,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

impl Task {
    fn start(wake: Wake, total: usize) -> Result<Self, &'static str> {
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err("上次体检正在收尾，请稍后重试。");
        }
        let permit = Permit;
        let (send, input) = mpsc::sync_channel::<Input>(1);
        let (output, receive) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        std::thread::Builder::new()
            .name("River library inspection".into())
            .spawn(move || {
                let _permit = permit;
                let mut seen = HashMap::new();
                for _ in 0..total {
                    let Ok(job) = input.recv() else { break };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let row = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        job.inspect(&mut seen)
                    }));
                    let Ok(row) = row else {
                        drop(output);
                        if !stop.load(Ordering::Acquire) {
                            wake.request_repaint();
                        }
                        return;
                    };
                    if stop.load(Ordering::Acquire) || output.try_send(row).is_err() {
                        break;
                    }
                    if !stop.load(Ordering::Acquire) {
                        wake.request_repaint();
                    }
                }
            })
            .map_err(|_| "无法启动整库体检，配置未改动。")?;
        Ok(Self {
            send,
            receive,
            cancelled,
            sent: 0,
        })
    }
}

pub(crate) struct Panel {
    task: Option<Task>,
    report: Report,
    total: usize,
    bundled: bool,
    service_port: bool,
    filter: usize,
    detail: Option<usize>,
    last_item: Option<usize>,
    failed: bool,
}

impl Panel {
    fn new(lib: &Library, task: Option<Task>) -> Self {
        Self {
            task,
            report: Report::default(),
            total: lib.profiles.len(),
            bundled: lib.use_bundle,
            service_port: lib.port >= 1024,
            filter: 0,
            detail: None,
            last_item: None,
            failed: false,
        }
    }

    fn advance(&mut self, profiles: &[Profile]) -> Result<(), ()> {
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        if task.sent > self.report.rows.len() {
            match task.receive.try_recv() {
                Ok(row) if row.number == task.sent => self.report.add(row),
                Err(TryRecvError::Empty) => return Ok(()),
                _ => return Err(()),
            }
        }
        if task.sent == self.total {
            self.task = None;
            if !self.report.blocked.is_empty() {
                self.filter = 1;
            } else if !self.report.review.is_empty() {
                self.filter = 2;
            }
            return Ok(());
        }
        let profile = profiles.get(task.sent).ok_or(())?;
        let job = Input::capture(profile, task.sent + 1);
        task.send.try_send(job).map_err(|_| ())?;
        task.sent += 1;
        Ok(())
    }

    fn body(&mut self, ui: &mut Ui, p: Palette) -> bool {
        let r = &self.report;
        head(ui, "整库体检");
        if self.task.is_some() {
            ui.label(format!(
                "正在检查已应用配置    {} / {}",
                r.rows.len(),
                self.total
            ));
            dim(
                ui,
                p,
                "只读当前内存中的配置，收起窗口会取消。不会下载、运行脚本或切换线路。",
            );
            return ui.add(button("取消体检", p, false)).clicked();
        }
        if self.failed {
            ui.colored_label(p.error, "体检未完成，请稍后重试。已丢弃不完整的结果。");
            return ui.add(button("关闭", p, false)).clicked();
        }
        ui.spacing_mut().item_spacing.y = 7.;
        let h = (ui.ctx().screen_rect().height() - 218.).clamp(120., 394.);
        if let Some(i) = self.detail {
            ScrollArea::vertical()
                .id_salt(("health-item", i))
                .max_height(h)
                .show(ui, |ui| {
                    r.rows[i].details_ui(ui, p);
                    dim(ui, p, format!("在订阅页从上数第 {} 项。", self.total - i));
                });
            let mut close = false;
            ui.horizontal(|ui| {
                if ui.add(button("返回列表", p, false)).clicked() {
                    self.detail = None;
                }
                close = ui.add(button("关闭", p, false)).clicked();
            });
            return close;
        } else {
            ui.label(format!(
                "已检查 {} 份 · 服务格式通过 {} 份 · 未能解析 {} 份",
                r.rows.len(),
                r.rows.len() - r.blocked.len(),
                r.invalid
            ));
            if r.invalid > 0 {
                dim(ui, p, "提供者统计仅包含已完整解析的配置。");
            }
            if !self.bundled {
                ui.colored_label(
                    p.error,
                    "已选择固定内核路径。请在设置中核对「恢复随附内核」。",
                );
            }
            if !self.service_port {
                ui.colored_label(p.error, "当前端口低于按需服务要求的 1024。");
            }
            dim(
                ui,
                p,
                format!(
                    "订阅 {} · 已定时 {} · 待审 {}  /  远程节点 {} · 规则 {} · 明文 HTTP {}",
                    r.updates, r.schedules, r.pending, r.nodes, r.rules, r.http
                ),
            );
            if r.mrs > 0 {
                dim(
                    ui,
                    p,
                    format!(
                        "声明 MRS {} 项 · 需改用 YAML 或文本 {} 项",
                        r.mrs, r.unsupported
                    ),
                );
            }
            if r.mrs - r.unsupported > 64 {
                ui.label("每批最多 64 份 MRS，其他请选等效 YAML 或文本。");
            }
            if self.total > 256 || r.nodes + r.rules > 512 {
                ui.label("超出整库离线备份的 256 份配置或 512 个提供者上限。请分批处理。");
            }
            ui.horizontal_wrapped(|ui| {
                for (i, label) in [
                    format!("全部 {}", self.total),
                    format!("需处理 {}", r.blocked.len()),
                    format!("通过但需核对 {}", r.review.len()),
                ]
                .iter()
                .enumerate()
                {
                    if ui.add(opt(label, p, self.filter == i)).clicked() {
                        self.filter = i;
                    }
                }
            });
            let indices = match self.filter {
                1 => Some(&r.blocked),
                2 => Some(&r.review),
                _ => None,
            };
            let count = indices.map_or(r.rows.len(), Vec::len);
            if count == 0 {
                dim(
                    ui,
                    p,
                    if self.total == 0 {
                        "库中尚无已保存配置。"
                    } else {
                        "这一类没有配置。"
                    },
                );
            }
            let used = ui.min_rect().height();
            let available = ui.ctx().screen_rect().height() - used - 226.;
            let row_h = ui.spacing().interact_size.y.max(32.);
            let list_height = available.clamp(78., 218.);
            ScrollArea::vertical()
                .id_salt(("health-list", self.filter))
                .max_height(list_height)
                .show_rows(ui, row_h, count, |ui, range| {
                    for k in range {
                        let index = indices.map_or(k, |items| items[k]);
                        let row = &r.rows[index];
                        let color = if row.passed { p.title } else { p.error };
                        let text = egui::RichText::new(format!(
                            "配置 {}    {}    ›",
                            row.number,
                            row.reason()
                        ))
                        .color(color);
                        let fill = if self.last_item == Some(index) {
                            p.tint
                        } else {
                            p.panel
                        };
                        let entry = egui::Button::new(text).fill(fill);
                        if ui.add_sized([ui.available_width(), row_h], entry).clicked() {
                            self.last_item = Some(index);
                            self.detail = Some(index);
                        }
                    }
                });
            dim(
                ui,
                p,
                "编号从库中最早的位置开始，和离线备份一致，与订阅页显示顺序相反。",
            );
            dim(
                ui,
                p,
                "只检查已应用内容。未访问外部文件、核验随包资源、服务授权或实际网络。",
            );
        }
        ui.add(button("关闭", p, false)).clicked()
    }
}

impl River {
    pub(crate) fn health_button(&mut self, ui: &mut Ui) {
        let ready = !self.busy && !self.importing && self.editor.is_none() && self.dialog.is_none();
        if !ui
            .add_enabled(ready, button("整库体检", self.p, false))
            .on_hover_text("只读已加载的配置，按编号查看远程依赖和引用问题")
            .clicked()
        {
            return;
        }
        let task = if self.lib.profiles.is_empty() {
            None
        } else {
            match Task::start(self.wake.clone(), self.lib.profiles.len()) {
                Ok(task) => Some(task),
                Err(message) => {
                    self.note(message, true);
                    return;
                }
            }
        };
        self.dialog = Some(Dialog::LibraryHealth(Box::new(Panel::new(&self.lib, task))));
    }

    pub(crate) fn dismiss_health(&mut self) {
        if matches!(self.dialog, Some(Dialog::LibraryHealth(_))) {
            self.dialog = None;
        }
    }

    pub(crate) fn health_form(&mut self, ui: &mut Ui) {
        let Some(Dialog::LibraryHealth(panel)) = self.dialog.as_mut() else {
            return;
        };
        if self.park
            || self.page != Page::Profiles
            || self.importing
            || self.busy
            || panel.total != self.lib.profiles.len()
            || panel.bundled != self.lib.use_bundle
            || panel.service_port != (self.lib.port >= 1024)
        {
            self.dialog = None;
            return;
        }
        if panel.body(ui, self.p) {
            self.dialog = None;
        }
    }

    // Called only after both the explicit cancel button and Modal::should_close
    // had their chance to drop the task. Never enqueue the next row on cancel.
    pub(crate) fn advance_health(&mut self, ctx: &egui::Context) {
        let Some(Dialog::LibraryHealth(panel)) = self.dialog.as_mut() else {
            return;
        };
        if panel.task.is_none() {
            return;
        }
        if panel.advance(&self.lib.profiles).is_err() {
            panel.task = None;
            panel.report = Report::default();
            panel.failed = true;
        }
        if panel.task.is_none() {
            ctx.request_repaint();
        } else {
            // Only a fallback while the dialog is open. A reply normally wakes
            // the native message pump as soon as it reaches our private channel.
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }
}
