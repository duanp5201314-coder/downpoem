//! Desktop application updates are independent of subscription refresh.
//! No polling thread while idle. Native and tray pumps share one deadline.
pub(crate) mod cross;
mod directory;
mod feed;
mod install;
mod restart;
mod signature;
mod publisher;
pub(crate) use install::{recover_owner, recover_startup};
pub(crate) use restart::{awaiting_restart, restart_ready, wants_frame};
use restart::restart_confirmed;
pub(crate) fn check_files()->anyhow::Result<()> { install::offline_files()?; cross::offline_check() }
mod package;

use crate::{app::River, design::{button, card, dim, head, switch}, platform::ProxyState};
use anyhow::{ensure, Result};
use egui::{Context, Ui};
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
use std::{sync::mpsc::{self, Receiver, TryRecvError}, time::{Duration, Instant}};

pub(crate) const LABEL: &str = "River 0.1.7 Full.8";
const CURRENT_TAG: &str = "river-v0.1.7-full.8";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const RELEASES: &str = "https://github.com/duanp5201314-coder/downpoem/releases/latest";

enum Outcome {
    Checked(Result<Option<feed::Release>, &'static str>),
    Prepared(Result<install::Plan, &'static str>),
}

#[derive(Default)]
pub(crate) struct Updates {
    directory: directory::Directory,
    desktop: bool,
    due: Option<Instant>,
    job: Option<Receiver<Outcome>>,
    progress: Option<Arc<AtomicU64>>,
    offered: Option<feed::Release>,
    prepared: Option<install::Plan>,
    // Captured at the user's click. A changed session must not silently
    // turn a live handover into a cold restart (or the converse).
    requested_live: Option<bool>,
    apply: bool,
    exiting: bool,
    status: Option<&'static str>,
    failed: bool,
}

pub(crate) fn verify_handover(root:&std::path::Path,expected:&str)->Result<()> {
    let input=crate::local_file::Input::open(&root.join("SHA256SUMS.txt"))?;
    ensure!(input.size()?<=4096 && crate::core_pin::sha256(input.file())?==expected);
    package::verify(root)
}

impl Updates {
    fn mode_unchanged(&self, running: bool) -> bool {
        self.requested_live == Some(running)
    }
    fn consent(&mut self, running: bool) {
        self.requested_live = Some(running);
        self.apply = true;
        self.failed = false;
        self.status = None;
    }
    pub(crate) fn was_interrupted(&self)->bool { self.exiting }
    pub(crate) fn wait_ms(&self) -> u32 {
        self.due.map_or(u32::MAX, |due| {
            due.saturating_duration_since(Instant::now()).as_millis()
                .clamp(1, (u32::MAX - 1) as u128) as u32
        })
    }

    fn schedule(&mut self, enabled: bool, delay: Duration) {
        self.due = (self.desktop && enabled && self.job.is_none() && self.prepared.is_none())
            .then(|| Instant::now() + delay);
    }
}

impl River {
    pub(crate) fn enable_release_checks(&mut self) {
        self.updates.desktop = true;
        self.updates.schedule(self.lib.check_river_updates, Duration::from_secs(8));
    }

    pub(crate) fn has_uncommitted_edits(&self) -> bool {
        self.port.parse::<u16>().ok() != Some(self.lib.port)
            || self.latency_url_draft != self.lib.latency_url
            || self.latency_timeout_draft != self.lib.effective_latency_timeout().to_string()
            || self.bypass_draft != self.lib.custom_bypass || !self.rule_text.is_empty()
    }

    fn release_block(&self) -> Option<&'static str> {
        if self.has_directory_origin() {
            Some("本次已跨目录接管，请保留两处文件。完整退出后可从新目录启动。")
        } else if self.worker.link_lost() {
            Some("网络进程已失联，请重新打开 River 后再更新。")
        } else if self.login_wait.is_some() {
            Some("请先取消本次 TUN 等待，或等启动完成后再更新。")
        } else if self.proxy == ProxyState::RestorePending || (!self.running && self.proxy != ProxyState::Off) {
            Some("请先确认系统代理已恢复，再更新。")
        } else if self.running && self.worker.link.is_none() {
            Some("当前会话不支持无缝更新，请在方便时停止内核再更新。")
        } else if self.busy || self.importing || self.editor.is_some() || self.dialog.is_some()
            || self.pending_prefs.is_some() || self.web_checking || self.exit_ip_checking
            || self.unlock_checking || self.tun_log_loading {
            Some("请先完成当前操作或编辑，再更新。")
        } else if self.has_uncommitted_edits() {
            Some("还有未保存的设置或规则，请先保存或撤销。")
        } else {
            None
        }
    }

    fn begin_release_job(&mut self, install: bool) {
        if !self.updates.desktop || self.updates.job.is_some() || self.updates.prepared.is_some() {
            return;
        }
        let target = if install {
            if self.release_block().is_some() || self.updates.offered.is_none() {
                return;
            }
            self.updates.offered.clone()
        } else {
            None
        };
        let wake = self.wake.clone();
        let received = Arc::new(AtomicU64::new(0));
        let progress = received.clone();
        let (tx, rx) = mpsc::channel();
        let spawn = std::thread::Builder::new().name("River update".into()).spawn(move || {
            let result = std::panic::catch_unwind(move || match target {
                Some(r) => Outcome::Prepared(install::prepare(&r, |n| progress.store(n, Ordering::Relaxed))),
                None => Outcome::Checked(feed::check().map_err(|e| if e.to_string()==feed::UNSIGNED { feed::UNSIGNED } else { "无法确认 GitHub 最新正式版，请稍后重试。" })),
            });
            if let Ok(value) = result {
                let _ = tx.send(value);
            }
            drop(tx);
            wake.request_repaint();
        });
        let u = &mut self.updates;
        u.failed = spawn.is_err();
        if u.failed {
            u.status = Some("无法启动更新任务，请重试。");
            u.schedule(self.lib.check_river_updates, DAY);
        } else {
            u.requested_live = install.then_some(self.running);
            u.job = Some(rx);
            u.progress = install.then_some(received);
            u.due = None;
            u.status = Some(if install { "正在下载并校验完整包，请保持窗口打开…" } else { "正在检查 GitHub 正式版…" });
        }
    }

    pub(crate) fn poll_release_checks(&mut self) {
        if self.updates.exiting { return; }
        if !self.updates.desktop { return; }
        if self.updates.due.is_some_and(|at| Instant::now() >= at) {
            self.updates.due = None;
            if self.lib.check_river_updates { self.begin_release_job(false); }
        }
        let u = &mut self.updates;
        let Some(job) = &u.job else { return };
        let outcome = match job.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Outcome::Checked(Err("更新任务中断，请重试。")),
            Ok(value) => value,
        };
        u.job = None;
        u.progress = None;
        match outcome {
            Outcome::Checked(Ok(value)) => {
                u.offered = value;
                u.status = u.offered.is_none().then_some("未发现更新的正式版。");
            }
            Outcome::Prepared(Ok(plan)) => {
                u.prepared = Some(plan);
                let same = u.mode_unchanged(self.running);
                u.apply = same && self.visible && !self.park;
                u.status = Some(if !same {
                    "连接状态已改变，已暂停更新。请核对上方操作后重新确认。"
                } else if self.running {
                    "校验通过，可完成桌面切换。"
                } else { "校验通过，可完成更新并重启。" });
            }
            Outcome::Checked(Err(msg)) | Outcome::Prepared(Err(msg)) => {
                u.failed = true;
                u.status = Some(msg);
            }
        }
        u.schedule(self.lib.check_river_updates, DAY);
        self.wake.request_repaint();
    }

    pub(crate) fn request_update_exit(&mut self, ctx: &Context) -> bool {
        self.poll_directory_request();
        if self.updates.apply && self.updates.prepared.is_some() {
            self.updates.apply = false;
            if !self.updates.mode_unchanged(self.running) {
                self.updates.status = Some("更新方式已改变，请重新确认。");
            } else if self.visible && !self.park && self.release_block().is_none() {
                self.updates.exiting = true;
                self.park = false;
                // Never close the parent launch gate during a desktop handover.
            }
        }
        if self.updates.exiting {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.updates.exiting
    }

    pub(crate) fn take_release_update(&mut self) -> Option<install::Plan> {
        if self.updates.exiting && self.updates.mode_unchanged(self.running) && self.release_block().is_none() {
            self.updates.prepared.take()
        } else {
            None
        }
    }

    pub(crate) fn update_failed(&mut self,message:String) {
        self.clear_directory_request();
        self.updates.exiting=false;
        self.updates.apply=false;
        self.updates.failed=true;
        self.updates.status=Some("更新未完成，仍在使用当前版本。");
        self.updates.schedule(self.lib.check_river_updates, DAY);
        self.park=false;
        self.note(message,true);
        self.wake.request_repaint();
    }

    pub(crate) fn release_panel(&mut self, ui: &mut Ui, settings: bool) {
        if !settings && self.updates.offered.is_none() && !self.has_directory_prompt() { return; }
        let p = self.p;
        card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                head(ui, LABEL);
                if settings {
                    let idle = self.updates.desktop && self.updates.job.is_none() && self.updates.prepared.is_none();
                    if ui.add_enabled(idle, button("检查更新", p, false)).clicked() {
                        self.begin_release_job(false);
                    }
                }
                ui.hyperlink_to("GitHub 版本说明", RELEASES);
            });
            if settings {
                ui.horizontal_wrapped(|ui| {
                    if switch(ui, p, self.lib.check_river_updates).clicked()
                        && self.change(|l| l.check_river_updates = !l.check_river_updates)
                    {
                        self.updates.schedule(self.lib.check_river_updates, Duration::from_secs(1));
                    }
                    ui.label("启动后及每 24 小时自动检查 GitHub 正式版");
                });
                dim(ui, p, "只检查版本，不自动安装。检查时不会上传订阅或配置。");
            }
            if settings || self.has_directory_prompt() { self.directory_panel(ui); }
            if let Some(r) = &self.updates.offered {
                let caption = format!("可更新至 {}  ·  {:.1} MiB",
                    r.name.trim_end_matches("-Windows-x64.zip").replace('-', " "), r.size as f64 / 1048576.);
                let blocked = self.release_block();
                if let Some(received) = &self.updates.progress {
                    let bytes = received.load(Ordering::Relaxed);
                    let fraction = bytes as f32 / r.size as f32;
                    let text = if bytes == r.size { "正在校验并解压…".into() }
                        else { format!("已下载 {:.1} / {:.1} MiB", bytes as f64 / 1048576., r.size as f64 / 1048576.) };
                    ui.add(egui::ProgressBar::new(fraction).text(text));
                    ui.ctx().request_repaint_after(Duration::from_millis(250));
                }
                ui.horizontal_wrapped(|ui| {
                    ui.strong(caption);
                    let ready = self.updates.prepared.is_some();
                    let label = match (self.running,ready) {
                        (true,false)=>"无缝更新桌面", (true,true)=>"完成桌面切换",
                        (false,true)=>"完成更新并重启", (false,false)=>"一键更新并重启",
                    };
                    if ui.add_enabled(blocked.is_none() && self.updates.job.is_none(), button(label, p, true)).clicked() {
                        if ready {
                            self.updates.consent(self.running);
                            ui.ctx().request_repaint();
                        } else {
                            self.begin_release_job(true);
                        }
                    }
                });
                dim(ui, p, blocked.unwrap_or(if self.running {
                    "仅切换桌面窗口，连接由网络进程保持。若内核或 GEO 需更换，将暂停更新。"
                } else { "保留用户配置和旧版备份。本次重启不会自动启动代理。" }));
            }
            if let Some(text) = self.updates.status {
                if self.updates.failed { ui.colored_label(p.error, text); }
                else { dim(ui, p, text); }
            }
        });
        ui.add_space(4.);
    }
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> Result<()> {
    restart::check()?;
    directory::offline_check()?;
    crate::platform::cross_notice::offline_check()?;
    signature::check()?;
    let mut state = Updates::default();
    ensure!(!state.mode_unchanged(false) && !state.mode_unchanged(true));
    for active in [true, false] {
        state.consent(active);
        ensure!(state.mode_unchanged(active) && !state.mode_unchanged(!active));
    }
    feed::offline_check()?;
    install::offline_check()?;
    package::offline_check()?;
    let (mut view, commands) = River::offline_display(&Context::default());
    // Old encrypted libraries contain this exact JSON shape after DPAPI.
    let mut legacy = serde_json::to_value(&view.lib)?;
    legacy.as_object_mut().unwrap().remove("check_river_updates");
    let mut lib: crate::profiles::Library = serde_json::from_value(legacy.clone())?;
    ensure!(lib.check_river_updates);
    lib.check_river_updates = false;
    let mut saved = serde_json::to_value(&lib)?;
    ensure!(saved.as_object_mut().unwrap().remove("check_river_updates") == Some(false.into()));
    ensure!(legacy == saved);
    ensure!(!view.updates.desktop && view.updates.wait_ms() == u32::MAX);
    ensure!(view.release_block().is_none());
    view.login_tun_enabled = true;
    ensure!(view.release_block().is_none());
    view.login_wait = Some(crate::login_tun::Wait::new(1, 0, Instant::now()));
    ensure!(view.release_block().is_some());
    view.login_wait = None;
    view.login_tun_enabled = false;
    view.running = true;
    ensure!(view.release_block().is_some());
    view.running = false;
    view.proxy = ProxyState::RestorePending;
    ensure!(view.release_block().is_some());
    view.proxy = ProxyState::Off;
    view.importing = true;
    ensure!(view.release_block().is_some());
    view.importing = false;
    view.busy = true;
    ensure!(view.release_block().is_some());
    view.busy = false;
    view.port.push('0');
    ensure!(view.release_block().is_some());
    view.port = format!("0{}", view.lib.port);
    ensure!(view.release_block().is_none());
    view.enable_release_checks();
    ensure!(view.updates.wait_ms() <= 8000 && view.updates.job.is_none());
    view.updates.schedule(false, DAY);
    ensure!(view.updates.wait_ms() == u32::MAX && commands.try_recv().is_err());
    let (send, recv) = mpsc::channel();
    view.updates.job = Some(recv);
    view.lib.check_river_updates = false;
    send.send(Outcome::Checked(Ok(None))).unwrap();
    view.poll_release_checks();
    ensure!(view.updates.job.is_none() && !view.updates.failed && view.updates.due.is_none());
    Ok(())
}

