use super::{caption, suffix, PathBuf, Selection, PROXIES};
use crate::{
    app::{Dialog, Form, River},
    design::{button, dim, head, Palette},
    worker::Wake,
};
use egui::{ScrollArea, Ui};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, TryRecvError},
    Arc,
};

const LOAD: &str = "请选可信的本机 YAML，确认至少有一个 file 或 http 提供者。检查相对路径、格式和数量。MRS 只支持 domain 和 ipcidr。";
const BUILD: &str =
    "未生成副本。请核对提供者文件、引用和大小。MRS 需要相符的规则类型、普通权限及完整的随包内核。";
const RETRY: &str = "检查未完成，原配置未变。请稍后重试。";

// A cancelled conversion may still be inside the bounded convert-ruleset
// call. Never start a second one from a newly opened instance of this dialog.
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

enum Step {
    Files(Selection),
    Preview(Box<crate::extensions::ImportReview>),
    Failed(&'static str),
}

struct Waiting {
    results: Receiver<Step>,
    cancelled: Arc<AtomicBool>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[cfg(not(feature = "preview"))]
pub(super) fn check_drop() -> anyhow::Result<()> {
    let (send, results) = mpsc::sync_channel(1);
    let cancelled = Arc::new(AtomicBool::new(false));
    drop(Waiting {
        results,
        cancelled: Arc::clone(&cancelled),
    });
    anyhow::ensure!(
        cancelled.load(Ordering::Acquire) && send.try_send(Step::Failed(RETRY)).is_err(),
        "selected cancelled receiver"
    );
    Ok(())
}

enum State {
    Waiting(Waiting),
    Show(Step),
}

fn run(wake: Wake, job: impl FnOnce(&AtomicBool) -> Step + Send + 'static) -> State {
    if ACTIVE.swap(true, Ordering::AcqRel) {
        return State::Show(Step::Failed("上次检查正在收尾，请稍后重试。"));
    }
    let guard = Guard;
    let (send, results) = mpsc::sync_channel(1);
    let cancelled = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&cancelled);
    if std::thread::Builder::new()
        .name("River selected files".into())
        .spawn(move || {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&stop)))
                .unwrap_or(Step::Failed(RETRY));
            drop(guard);
            if !stop.load(Ordering::Acquire) && send.try_send(output).is_ok() {
                wake.request_repaint();
            }
        })
        .is_err()
    {
        return State::Show(Step::Failed(RETRY));
    }
    State::Waiting(Waiting { results, cancelled })
}

impl Selection {
    fn picker(&mut self, ui: &mut Ui, p: Palette) -> bool {
        head(ui, "手选提供者");
        dim(
            ui,
            p,
            "每项都要选择本机文件。不会自动打开相邻文件或下载。类型相同也请逐项核对来源。",
        );
        let h = (ui.ctx().screen_rect().height() - 387.).clamp(88., 278.);
        ui.spacing_mut().item_spacing.y = 6.;
        let mut changed = false;
        ScrollArea::vertical()
            .id_salt("explicit-providers")
            .max_height(h)
            .show_rows(ui, 68., self.choices.len(), |ui, range| {
                for index in range {
                    let choice = &mut self.choices[index];
                    let node = choice.slot.section == PROXIES;
                    let title = format!(
                        "{}. {} · {}  {}",
                        index + 1,
                        if node { "节点" } else { "规则" },
                        choice.label(),
                        choice.behavior
                    );
                    ui.push_id(index, |ui| {
                        ui.set_min_height(68.);
                        ui.add(egui::Label::new(title).truncate());
                        ui.horizontal(|ui| {
                            let action = if choice.slot.path.is_none() {
                                "选择"
                            } else {
                                "重选"
                            };
                            if ui.add(button(action, p, false)).clicked() {
                                changed = true;
                                choice.choose();
                            }
                            let file = match choice.slot.path.as_deref() {
                                Some(path) if !choice.accepts(path) => {
                                    "文件格式不符，请重选".into()
                                }
                                Some(path) => path.file_name().map_or_else(
                                    || "无法辨认".to_string(),
                                    |s| caption(&s.to_string_lossy()),
                                ),
                                None => "未选择".into(),
                            };
                            ui.add(
                                egui::Label::new(format!(
                                    "{}   ·   {}",
                                    caption(&choice.slot.key),
                                    file
                                ))
                                .truncate(),
                            );
                        });
                    });
                }
            });
        if changed {
            self.reviewed = false;
        }
        let chosen = self
            .choices
            .iter()
            .filter(|c| c.slot.path.as_deref().is_some_and(|path| c.accepts(path)))
            .count();
        let count = self.binary_count();
        ui.label(format!(
            "已匹配 {chosen}/{} 项 · MRS {count} 项",
            self.choices.len()
        ));
        if count > crate::provider_mrs::MAX_FILES {
            ui.colored_label(
                p.error,
                "MRS 超出单批上限。远程规则可以改选等效 YAML 或文本。",
            );
        } else if count > 0 {
            dim(
                ui,
                p,
                "选中 MRS 后，校验会用已核验的随附 Mihomo 离线转换规则。不会启动代理或 TUN。",
            );
        }
        ui.checkbox(
            &mut self.reviewed,
            "已核对每个文件的来源、对应关系和规则类型。",
        );
        ui.add_enabled(self.ready(), button("校验并预览", p, true))
            .clicked()
    }
}

pub(crate) struct Session {
    revision: u64,
    state: State,
    submit: bool,
}

impl Session {
    pub(crate) fn show(&mut self, ui: &mut Ui, p: Palette) -> bool {
        self.submit = false;
        if let State::Waiting(task) = &self.state {
            match task.results.try_recv() {
                Ok(step) => self.state = State::Show(step),
                Err(TryRecvError::Disconnected) => self.state = State::Show(Step::Failed(RETRY)),
                Err(TryRecvError::Empty) => {
                    head(ui, "正在核对离线文件");
                    dim(
                        ui,
                        p,
                        "取消后丢弃结果，正在转换的单份文件可能需要片刻收尾。",
                    );
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(500));
                }
            }
        }
        if let State::Show(result) = &mut self.state {
            match result {
                Step::Files(selection) => self.submit = selection.picker(ui, p),
                Step::Preview(_) => {
                    // The final review is the same transaction as other
                    // offline copies. No DB write on this transition.
                    self.submit = true;
                    ui.ctx().request_repaint();
                }
                Step::Failed(reason) => {
                    head(ui, "未追加离线副本");
                    ui.colored_label(p.error, *reason);
                }
            }
        }
        ui.add(button("取消", p, false)).clicked()
    }
}

impl River {
    pub(crate) fn selected_form(&mut self, ui: &mut Ui) {
        if let Some(Dialog::SelectedFiles(session)) = self.dialog.as_mut() {
            if session.show(ui, self.p) {
                self.dialog = None;
            }
        }
    }

    pub(crate) fn select_providers(&mut self) {
        if !self.allow_selected_files()
            || self.form.tab != 1
            || !matches!(self.dialog, Some(Dialog::Import))
        {
            return;
        }
        let Some(path) = self
            .form
            .file
            .clone()
            .filter(|file| suffix(file, &["yaml", "yml"]))
        else {
            self.form.error = "请选择本机的 .yaml 或 .yml 主配置文件。".into();
            return;
        };
        let name = self.form.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            self.form.error = "请填写 1 至 64 个字符的配置名称。".into();
            return;
        }
        let state = run(self.wake.clone(), move |_| read_main(path, name));
        self.form = Form::default();
        self.dialog = Some(Dialog::SelectedFiles(Box::new(Session {
            revision: self.library_revision,
            state,
            submit: false,
        })));
    }

    pub(crate) fn dismiss_selected_files(&mut self) {
        if matches!(self.dialog, Some(Dialog::SelectedFiles(_))) {
            self.dialog = None;
        }
    }

    // Runs *after* Modal::should_close, so an Escape/outside click cannot race
    // a confirm button. Only the last explicit confirmation may touch the DB.
    pub(crate) fn advance_selected_files(&mut self) {
        if !matches!(self.dialog, Some(Dialog::SelectedFiles(_))) {
            return;
        }
        let Some(Dialog::SelectedFiles(mut session)) = self.dialog.take() else {
            return;
        };
        if session.revision != self.library_revision || !self.allow_selected_files() {
            self.note("运行状态或配置库已变化，未追加离线副本。", true);
            return;
        }
        if session.submit {
            session.submit = false;
            let state = std::mem::replace(&mut session.state, State::Show(Step::Failed(RETRY)));
            session.state = match state {
                State::Show(Step::Files(plan)) if plan.ready() => {
                    let revision = session.revision;
                    run(self.wake.clone(), move |stop| {
                        plan.finish(stop, revision)
                            .map_or(Step::Failed(BUILD), |review| Step::Preview(Box::new(review)))
                    })
                }
                State::Show(Step::Preview(review)) if review.current(self.library_revision) => {
                    self.dialog = Some(Dialog::ReviewImport(*review));
                    return;
                }
                _ => State::Show(Step::Failed(RETRY)),
            };
        }
        self.dialog = Some(Dialog::SelectedFiles(session));
    }
}

fn read_main(path: PathBuf, name: String) -> Step {
    crate::independence::local_data(&path, false)
        .and_then(|(_, raw)| Selection::plan(name, raw))
        .map_or(Step::Failed(LOAD), Step::Files)
}
