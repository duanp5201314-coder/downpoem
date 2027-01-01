//! A path hint is never a launch request. Only a fresh click on the running
//! desktop can authorize an offer bound to this session and this library.
use super::*;
use crate::{
    app::Page,
    continuity::{library_id, DirectoryRequest},
};
use std::path::PathBuf;

const OFFER_LIFE: Duration = Duration::from_secs(60);
const ARM: Duration = Duration::from_millis(650);

#[derive(Default)]
pub(super) struct Directory {
    supported: bool,
    original_core: Option<PathBuf>,
    pending: Option<Choice>,
}

struct Choice {
    request: DirectoryRequest,
    revision: u64,
    started: Option<Instant>,
    presented: Instant,
    shown: Option<Instant>,
    checking: Option<Receiver<Result<(), String>>>,
    failure: Option<String>,
    confirmed: bool,
}

impl Choice {
    fn armed(&self, now: Instant) -> bool {
        self.checking.is_none()
            && self.failure.is_none()
            && self
                .shown
                .is_some_and(|at| now.saturating_duration_since(at) >= ARM)
            && now.saturating_duration_since(self.presented) < OFFER_LIFE
    }
    fn poll(&mut self) {
        let Some(checking) = &self.checking else {
            return;
        };
        match checking.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.failure = Some("校验中断，请重新选择完整包。".into())
            }
            Ok(result) => self.failure = result.err(),
        }
        self.checking = None;
    }
    fn fresh(&self, app: &River, now: Instant) -> bool {
        self.revision == app.library_revision
            && self.started == app.start_time
            && self.request.tun == app.tun
            && app.running
            && now.saturating_duration_since(self.presented) < OFFER_LIFE
    }
}

impl River {
    pub(crate) fn directory_session(&mut self, supported: bool, original_core: Option<PathBuf>) {
        self.updates.directory = Directory {
            supported: supported && original_core.is_none(),
            original_core,
            pending: None,
        };
    }
    pub(crate) fn has_directory_origin(&self) -> bool {
        self.updates.directory.original_core.is_some()
    }
    pub(super) fn has_directory_prompt(&self) -> bool {
        self.updates.directory.pending.is_some()
    }
    pub(crate) fn cancel_directory_prompt(&mut self) {
        if !self.updates.exiting {
            self.clear_directory_request();
        }
    }
    pub(super) fn clear_directory_request(&mut self) {
        self.updates.directory.pending = None;
    }

    // The network process resolves the bundled core relative to its own
    // image. The on-disk library continues to describe the selected bundle.
    pub(crate) fn session_core(&self) -> PathBuf {
        if self.lib.use_bundle && crate::bundle::bundled(&self.lib.exe) {
            if let Some(path) = &self.updates.directory.original_core {
                return path.clone();
            }
        }
        self.lib.exe.clone()
    }

    fn directory_block(&self) -> Option<&'static str> {
        if !self.updates.desktop || !self.updates.directory.supported {
            Some("当前后台不支持跨目录交接。请在方便时完整启动支持交接的版本。")
        } else if !self.running {
            Some("内核运行后可交接普通代理或 TUN。")
        } else if self.measuring.is_some() || self.group_measuring.is_some() || self.batch.is_some()
        {
            Some("请先结束测速，再切换窗口。")
        } else if self.updates.job.is_some() || self.updates.prepared.is_some() {
            Some("请先完成当前更新任务。")
        } else {
            self.release_block()
        }
    }

    fn offer_directory(&mut self, path: PathBuf) {
        if let Some(reason) = self.directory_block() {
            self.note(reason, true);
            return;
        }
        if std::env::current_exe().is_ok_and(|here| here == path) {
            self.note("请选择另一目录里的 River.exe。", true);
            return;
        }
        let (Ok(image), Ok(library)) = (cross::selected_hash(&path), library_id(&self.lib)) else {
            self.note(
                "无法核对本地程序或当前配置。请完整解压到另一个本地目录，再选其中的 River.exe。",
                true,
            );
            return;
        };
        // Preflight is read-only and does not close the original window.
        // The owner repeats all checks after confirmation and holds its pins.
        let (tx, rx) = mpsc::channel();
        let (file, expected, wake) = (path.clone(), image.clone(), self.wake.clone());
        if std::thread::Builder::new()
            .name("River directory check".into())
            .spawn(move || {
                let check = || -> Result<()> {
                    let pins = cross::verify(&std::env::current_exe()?, &file)?;
                    ensure!(pins.hash == expected, "目标程序已变化，请重新选择。");
                    Ok(())
                };
                let _ = tx.send(check().map_err(|e| e.to_string()));
                wake.request_repaint();
            })
            .is_err()
        {
            self.note("无法启动完整包校验。原窗口继续运行。", true);
            return;
        }
        self.updates.directory.pending = Some(Choice {
            request: DirectoryRequest {
                target: path,
                image,
                library,
                tun: self.tun,
            },
            revision: self.library_revision,
            started: self.start_time,
            presented: Instant::now(),
            shown: None,
            checking: Some(rx),
            failure: None,
            confirmed: false,
        });
        self.wake.request_repaint();
    }

    pub(crate) fn check_directory_notice(&mut self) {
        if !self.updates.desktop || cfg!(feature = "preview") {
            return;
        }
        let Some(path) = crate::platform::cross_notice::take() else {
            return;
        };
        if self.has_directory_prompt() || self.updates.exiting {
            return;
        }
        self.offer_directory(path);
        if self.has_directory_prompt() {
            self.page = Page::Settings;
            self.note("另一目录的 River 正在请求交接，请核对目标后确认。", false);
        }
    }

    pub(super) fn directory_panel(&mut self, ui: &mut Ui) {
        if !self.updates.desktop {
            return;
        }
        let p = self.p;
        ui.separator();
        if self.has_directory_origin() {
            ui.strong("已接管原网络会话");
            dim(ui,p,"原后台继续管理内核和 TUN，请保留两个目录。退出 River 会停止连接。快捷方式和登录启动项保持原样，下方开机开关只显示新目录的状态。");
            return;
        }
        let blocked = self.directory_block();
        if let Some(choice) = self.updates.directory.pending.as_mut() {
            choice.poll();
            let age = choice.presented.elapsed();
            let left = OFFER_LIFE.as_secs().saturating_sub(age.as_secs());
            let heading = ui.strong(if choice.request.tun {
                "确认交接当前 TUN 会话"
            } else {
                "确认交接当前代理会话"
            });
            if choice.shown.is_none() {
                heading.scroll_to_me(Some(egui::Align::Min));
                choice.shown = Some(Instant::now());
            }
            ui.add(egui::Label::new(choice.request.target.display().to_string()).wrap());
            if let Some(message) = &choice.failure {
                ui.label(format!("暂不能交接。{message}"));
            } else if choice.checking.is_some() {
                dim(ui, p, "正在校验两个目录的完整包，当前连接继续运行…");
            } else {
                dim(ui,p,"完整包校验通过。确认后会复核配置和订阅，再由新窗口接管同一后台。桌面和登录入口保持原样。");
            }
            let mut cancel = false;
            let mut confirm = false;
            ui.horizontal_wrapped(|ui| {
                confirm = ui
                    .add_enabled(
                        blocked.is_none() && choice.armed(Instant::now()),
                        button("确认切换到新目录", p, true),
                    )
                    .clicked();
                cancel = ui.button("取消").clicked();
                dim(ui, p, &format!("剩余 {left} 秒"));
            });
            if let Some(reason) = blocked {
                dim(ui, p, reason);
            }
            if cancel {
                self.clear_directory_request();
            } else if confirm {
                if let Some(choice) = &mut self.updates.directory.pending {
                    choice.confirmed = true;
                }
                ui.ctx().request_repaint();
            }
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        } else {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(blocked.is_none(), button("跨目录接管", p, false))
                    .clicked()
                {
                    if let Some(path) =
                        crate::profiles::pick_with_filter("River 完整版 (River.exe)\0River.exe\0\0")
                    {
                        self.offer_directory(path);
                    }
                }
                dim(
                    ui,
                    p,
                    blocked.unwrap_or("选另一目录的 River.exe，确认后切换窗口。"),
                );
            });
            dim(ui,p,"可用同一 ZIP 的两份独立解压。升级须使用支持本包的签名新版，保留原目录名、ZIP 和 .sig，内核和数据须相同。");
        }
    }

    pub(super) fn poll_directory_request(&mut self) {
        let Some(item) = &self.updates.directory.pending else {
            return;
        };
        if self.updates.exiting {
            return;
        }
        let now = Instant::now();
        if !item.fresh(self, now) {
            self.clear_directory_request();
            self.note("交接已超时或会话已变化，请重新选择。", true);
        } else if item.confirmed {
            if item.armed(now)
                && self.visible
                && !self.park
                && self.directory_block().is_none()
                && library_id(&self.lib).ok().as_ref() == Some(&item.request.library)
            {
                self.updates.exiting = true;
            } else {
                self.clear_directory_request();
                self.note("窗口或配置已变化，已取消本次交接。", true);
            }
        }
    }

    pub(crate) fn take_directory_request(&mut self) -> Option<DirectoryRequest> {
        if !self.updates.exiting || self.directory_block().is_some() {
            return None;
        }
        let item = self.updates.directory.pending.take()?;
        (item.confirmed
            && item.armed(Instant::now())
            && item.fresh(self, Instant::now())
            && library_id(&self.lib).ok().as_ref() == Some(&item.request.library))
        .then_some(item.request)
    }
}

// Drive the actual confirmation panel on an off-screen egui surface.
// Only cross_lab calls this, after the private test link has been authenticated.
#[cfg(not(feature = "preview"))]
impl River {
    pub(crate) fn probe_directory_panel(
        &mut self,
        target: &std::path::Path,
    ) -> Result<DirectoryRequest> {
        use egui::{Event, PointerButton, Pos2, Shape};
        fn center(shape: &Shape, label: &str) -> Option<Pos2> {
            match shape {
                Shape::Text(text) if text.galley.text() == label => {
                    Some(text.pos + text.galley.size() * 0.5)
                }
                Shape::Vec(list) => list.iter().find_map(|item| center(item, label)),
                _ => None,
            }
        }
        fn frame(app: &mut River, ctx: &Context, events: Vec<Event>) -> egui::FullOutput {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    Pos2::ZERO,
                    egui::vec2(920., 560.),
                )),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.directory_panel(ui));
            })
        }
        fn click(app: &mut River, ctx: &Context, label: &str) -> Result<()> {
            let drawn = frame(app, ctx, vec![]);
            let pos = drawn
                .shapes
                .iter()
                .find_map(|item| center(&item.shape, label))
                .ok_or_else(|| anyhow::anyhow!("missing handover control"))?;
            for pressed in [true, false] {
                frame(
                    app,
                    ctx,
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            button: PointerButton::Primary,
                            pressed,
                            modifiers: Default::default(),
                        },
                    ],
                );
            }
            Ok(())
        }
        self.handle(crate::worker::Event::Done);
        ensure!(self.directory_block().is_none());
        self.measuring = Some("synthetic".into());
        ensure!(self.directory_block().is_some());
        self.measuring = None;
        self.group_measuring = Some("synthetic".into());
        ensure!(self.directory_block().is_some());
        self.group_measuring = None;
        self.port.push('0');
        ensure!(self.directory_block().is_some());
        self.port.pop();
        let ctx = Context::default();
        for final_attempt in [false, true] {
            self.offer_directory(target.to_owned());
            ensure!(self.has_directory_prompt() && !self.updates.exiting);
            let before = Instant::now();
            while let Some(choice) = self.updates.directory.pending.as_mut() {
                choice.poll();
                ensure!(choice.failure.is_none(), "preflight");
                if choice.checking.is_none() {
                    break;
                }
                ensure!(
                    before.elapsed() < Duration::from_secs(20),
                    "preflight timeout"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            frame(self, &ctx, vec![]);
            self.poll_directory_request();
            ensure!(!self.updates.exiting && self.take_directory_request().is_none());
            let choice = self.updates.directory.pending.as_mut().unwrap();
            ensure!(!choice.confirmed && choice.shown.is_some());
            choice.shown = Instant::now().checked_sub(ARM);
            if !final_attempt && !self.tun {
                click(self, &ctx, "取消")?;
                ensure!(!self.has_directory_prompt() && !self.updates.exiting);
                continue;
            }
            click(self, &ctx, "确认切换到新目录")?;
            ensure!(self
                .updates
                .directory
                .pending
                .as_ref()
                .is_some_and(|c| c.confirmed));
            if !final_attempt {
                self.close_requested();
                self.poll_directory_request();
                ensure!(!self.has_directory_prompt() && !self.updates.exiting);
                continue;
            }
            ensure!(self.request_update_exit(&ctx));
        }
        self.take_directory_request()
            .ok_or_else(|| anyhow::anyhow!("missing confirmed request"))
    }
}

#[cfg(not(feature = "preview"))]
pub(super) fn offline_check() -> Result<()> {
    let (mut app, commands) = River::offline_display(&Context::default());
    app.lib.exe = crate::bundle::core();
    app.lib.use_bundle = true;
    let original = PathBuf::from(r"C:\Synthetic A\runtime\mihomo.exe");
    app.directory_session(false, Some(original.clone()));
    ensure!(app.session_core() == original && app.lib.exe == crate::bundle::core());
    ensure!(app.release_block().is_some() && app.directory_block().is_some());
    app.lib.use_bundle = false;
    ensure!(app.session_core() == app.lib.exe);
    app.lib.use_bundle = true;
    app.directory_session(true, None);
    app.running = true;
    app.start_time = Some(Instant::now());
    let now = Instant::now();
    let mut item = Choice {
        request: DirectoryRequest {
            target: PathBuf::from(r"C:\B\River.exe"),
            image: "d".repeat(64),
            library: library_id(&app.lib)?,
            tun: app.tun,
        },
        revision: app.library_revision,
        started: app.start_time,
        presented: now,
        shown: None,
        failure: None,
        checking: None,
        confirmed: false,
    };
    ensure!(item.fresh(&app, now) && !item.fresh(&app, now + OFFER_LIFE));
    ensure!(!item.armed(now + ARM));
    item.shown = Some(now);
    ensure!(!item.armed(now) && item.armed(now + ARM) && !item.armed(now + OFFER_LIFE));
    let (tx, rx) = mpsc::channel();
    item.checking = Some(rx);
    ensure!(!item.armed(now + ARM));
    drop(tx);
    item.poll();
    ensure!(item.failure.is_some() && !item.armed(now + ARM));
    item.failure = None;
    app.tun = !app.tun;
    ensure!(!item.fresh(&app, now));
    app.tun = !app.tun;
    app.start_time = None;
    ensure!(!item.fresh(&app, now));
    app.updates.directory.pending = Some(item);
    app.poll_directory_request();
    ensure!(!app.has_directory_prompt() && !app.updates.exiting && commands.try_recv().is_err());
    Ok(())
}
