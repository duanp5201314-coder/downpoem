use crate::{
    api::{Group, Rule, Traffic},
    design::*,
    extensions::ImportReview,
    platform::{
        self, Dispatch, HotkeyStatus, Instance, ProxyState, Tray, TrayAction, TrayGroup,
        TrayProfile, TraySnapshot,
    },
    profiles::{self, Library, Source, VergeItem},
    worker::{Command, Event, Wake, Worker},
};
use egui::*;
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};

const CANCEL_MISSED: &str = "检查已结束，未能取消。请等待启动结果。";
const LINK_LOST: &str = "已与后台进程失去联系，内核和系统代理的实际状态未知。";
const MISSING_DETAILS: &str =
    "内核已启动，版本或路由模式尚未读全。前台会再读两次，也可在节点页刷新。";

/// The rules are a view of Mihomo state, never the user's editable YAML.
/// A late reply must not repopulate a hidden window.
#[derive(Default)]
pub enum RuleView {
    #[default]
    Unloaded,
    Loading,
    Ready(Vec<Rule>),
    Failed,
}
impl RuleView {
    fn accept(&mut self, rows: Vec<Rule>) {
        if matches!(self, Self::Loading) {
            *self = Self::Ready(rows);
        }
    }

    fn release(&mut self) {
        *self = Self::Unloaded;
    }
}

#[test]
fn hidden_rules_drop_large_lists_and_ignore_late_replies() {
    let rule = Rule {
        kind: "Domain".into(),
        payload: "example.org".into(),
        proxy: "DIRECT".into(),
    };
    let mut view = RuleView::Loading;
    view.accept(vec![rule.clone(); 10_000]);
    assert!(matches!(&view, RuleView::Ready(r) if r.len() == 10_000));
    view.release();
    assert!(matches!(view, RuleView::Unloaded));
    view.accept(vec![rule.clone()]);
    assert!(matches!(view, RuleView::Unloaded));
    view = RuleView::Loading;
    view.accept(vec![rule]);
    assert!(matches!(&view, RuleView::Ready(r) if r.len() == 1));
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Page {
    Home,
    Nodes,
    Profiles,
    Rules,
    Activity,
    Settings,
}
impl Page {
    pub fn info(self) -> (&'static str, &'static str) {
        match self {
            Page::Home => ("\u{e80f}", "概览"),
            Page::Nodes => ("\u{e774}", "代理节点"),
            Page::Profiles => ("\u{e8f1}", "订阅配置"),
            Page::Rules => ("\u{e8fd}", "分流规则"),
            Page::Activity => ("\u{e9d9}", "连接与日志"),
            Page::Settings => ("\u{e713}", "设置"),
        }
    }
}
pub(crate) enum ImportResult {
    New(ImportReview),
    Update(usize, profiles::Profile),
}

pub enum Dialog {
    Tun,
    Proxy,
    Remove(usize),
    RemoveRule(usize),
    Import,
    NewRule,
    ChooseCore(PathBuf),
    ExportBackup,
    LibraryHealth(Box<crate::independence::panel::Panel>),
    ExportOne(usize),
    FileUpdate(Option<Box<crate::manual_update::Review>>),
    SelectedFiles(Box<crate::local_copy::selected::Session>),
    Offline(Box<crate::local_copy::Plan>),
    OfflineLibrary(Box<crate::local_copy::Collection>),
    PreparingLibrary,
    ReviewImport(ImportReview),
    Migrate(Box<crate::migration::Plan>),
    Batch(crate::latency::Batch),
    RuntimeYaml {
        slot: usize,
        title: String,
        yaml: String,
        reveal: bool,
    },
    Providers {
        loading: bool,
        updating: Option<String>,
        proxies: Vec<crate::api::ProviderInfo>,
        rules: Vec<crate::api::ProviderInfo>,
        error: Option<String>,
    },
    WebUi {
        api_port: u16,
        secret: String,
        reveal: bool,
    },
    UnlockCheck,
}
#[derive(Default)]
pub struct Form {
    pub tab: u8,
    pub name: String,
    pub url: String,
    pub yaml: String,
    pub file: Option<PathBuf>,
    pub originals: Vec<VergeItem>,
    pub skipped_files: usize,
    pub local_only: usize,
    pub original: usize,
    pub include_extensions: bool,
    pub include_choices: bool,
    pub include_updates: bool,
    pub migrate_all: bool,
    pub error: String,
}
pub struct River {
    pub(crate) updates: crate::release_update::Updates,
    pub dir: PathBuf,
    pub lib: Library,
    pub page: Page,
    pub p: Palette,
    pub dialog: Option<Dialog>,
    pub form: Form,
    pub port: String,
    pub(crate) bypass_draft: String,
    pub(crate) latency_url_draft: String,
    pub(crate) latency_timeout_draft: String,
    pub(crate) uwp_exempt: Option<Result<Vec<String>, String>>,
    pub(crate) grant_info: Option<Result<crate::tunnel::GrantSummary, String>>,
    pub(crate) web_checks: Option<Result<Vec<crate::diagnostics::WebResult>, String>>,
    pub(crate) web_checking: bool,
    pub(crate) exit_ip: Option<Result<crate::diagnostics::ExitIpInfo, String>>,
    pub(crate) exit_ip_checking: bool,
    pub(crate) unlock_checks: Option<Result<Vec<crate::diagnostics::UnlockItem>, String>>,
    pub(crate) unlock_checking: bool,
    pub(crate) tun_log_loading: bool,
    pub(crate) tun_log_sample:
        Option<Result<(Vec<(String, String, String)>, usize, bool, bool), String>>,
    pub search: String,
    pub filter: String,
    pub group: usize,
    pub(crate) node_order: crate::latency::NodeOrder,
    saved_group: Option<String>,
    pub rule_kind: usize,
    pub rule_text: String,
    pub rule_target: String,
    pub busy: bool,
    pub importing: bool,
    pub(crate) check: Option<crate::independence::Report>,
    pub(crate) pending_prefs: Option<crate::preferences::Preview>,
    pub(crate) library_revision: u64,
    pub running: bool,
    pub proxy: ProxyState,
    pub tun: bool,
    pub(crate) tun_caps: crate::tunnel::ServiceCaps,
    pub(crate) core_memory: Option<u64>,
    pub version: String,
    pub mode: String,
    pub groups: Vec<Group>,
    tray_groups: Vec<Group>,
    pub(crate) autostart: bool,
    pub(crate) login_tun_enabled: bool,
    pub(crate) login_wait: Option<crate::login_tun::Wait>,
    pub(crate) transfer: Option<crate::takeover::Panel>,
    // Only a completed quick probe can offer a new, explicit background watch.
    manual_residue: Option<(usize, u64, &'static str)>,
    pub(crate) clash_scheme: platform::SchemeState,
    deferred_uri: bool,
    pub(crate) hotkey_statuses: Vec<HotkeyStatus>,
    pub(crate) visible: bool,
    watching_groups: bool,
    watching_traffic: crate::meter::Source,
    sample_epoch: u64,
    pub rules: RuleView,
    pub delays: HashMap<String, Option<u64>>,
    pub measuring: Option<String>,
    pub(crate) group_measuring: Option<String>,
    pub(crate) batch: Option<crate::latency::Batch>,
    pub(crate) probe_id: u64,
    pub(crate) by_latency: bool,
    pub traffic: Traffic,
    pub(crate) meter: crate::meter::Monitor,
    pub(crate) activity: crate::activity::Activity,
    pub(crate) frame_stats: crate::frame_stats::Stats,
    pub rates: VecDeque<[u64; 2]>,
    pub start_time: Option<Instant>,
    pub tray: Option<Tray>,
    pub worker: Worker,
    pub(crate) editor: Option<crate::extensions::Draft>,
    logo: Option<TextureHandle>,
    pub(crate) wake: Wake,
    pub(crate) park: bool,
    last_sample: Option<Instant>,
    message: Option<(String, bool, Instant)>,
    pub(crate) last_tun_issue: Option<&'static str>,
    // Keep only a predefined hint for this login, never raw service errors.
    pub(crate) login_check_issue: Option<&'static str>,
    #[cfg(feature = "preview")]
    pub preview: crate::preview::Preview,
}
// A mode write can succeed even if the worker's subsequent readback fails.
// Retire the old view once the different-mode command has actually been queued.
pub(crate) fn submit_command(
    activity: &mut crate::activity::Activity,
    mode: &str,
    cmd: Command,
    send: impl FnOnce(Command) -> bool,
) -> bool {
    let switching = matches!(&cmd, Command::Mode(next) if next.as_str() != mode);
    let sent = send(cmd);
    if sent && switching {
        activity.discard_snapshot();
    }
    sent
}

impl River {
    pub fn new(dir: PathBuf, lib: Library) -> Self {
        let wake = Wake::new();
        let worker = Worker::new(dir.clone(), wake.clone());
        Self::with_worker(dir, lib, wake, worker, false)
    }

    pub(crate) fn with_worker(dir: PathBuf, lib: Library, wake: Wake, worker: Worker, keep_policy: bool) -> Self {
        let c = wake.clone();
        let mut tray = Tray::new(LOGO.to_vec(), 64, move || c.request_repaint());
        let mut message = tray
            .as_ref()
            .err()
            .map(|e| (e.to_owned(), true, Instant::now()));
        let mut hotkey_statuses = platform::disabled_hotkeys();
        if let Ok(tray) = tray.as_mut() {
            if !worker.end_notifier().is_some_and(|finish| tray.watch_session_end(finish)) {
                message = Some(("关机前主动释放未就绪。托盘和手动停止仍可用。".into(), true, Instant::now()));
            }
            if lib.global_hotkeys {
                hotkey_statuses = tray.set_hotkeys(true);
            }
        }
        let autostart = platform::autostart_enabled();
        let clash_scheme = platform::clash_scheme_state();
        let mut app = Self::assemble(
            dir,
            lib,
            wake,
            worker,
            tray.ok(),
            message,
            autostart,
            clash_scheme,
            hotkey_statuses,
        );
        app.login_tun_enabled = autostart && platform::login_tun_enabled();
        // A resumed live worker already holds its policy and lease.
        if !keep_policy { app.sync_proxy_policy(false); }
        app.sync_tray();
        app
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn offline_display(ctx: &Context) -> (Self, std::sync::mpsc::Receiver<Command>) {
        let (worker, commands) = Worker::disconnected();
        let mut app = Self::assemble(
            PathBuf::new(),
            Library::default(),
            Wake::new(),
            worker,
            None,
            None,
            false,
            platform::SchemeState::Free,
            platform::disabled_hotkeys(),
        );
        app.attach_display(ctx);
        app.watching_groups = false;
        (app, commands)
    }
    #[allow(clippy::too_many_arguments)]
    fn assemble(
        dir: PathBuf,
        lib: Library,
        wake: Wake,
        worker: Worker,
        tray: Option<Tray>,
        message: Option<(String, bool, Instant)>,
        autostart: bool,
        clash_scheme: platform::SchemeState,
        hotkey_statuses: Vec<HotkeyStatus>,
    ) -> Self {
        let p = Palette::new(lib.dark);
        let port = lib.port.to_string();
        let bypass_draft = lib.custom_bypass.clone();
        let latency_url_draft = lib.latency_url.clone();
        let latency_timeout_draft = lib.effective_latency_timeout().to_string();
        let by_latency = lib.default_by_latency;
        Self {
            updates: Default::default(),
            login_tun_enabled: false,
            login_wait: None,
            transfer: None,
            manual_residue: None,
            dir,
            lib,
            page: Page::Home,
            p,
            dialog: None,
            form: Form::default(),
            port,
            bypass_draft,
            latency_url_draft,
            latency_timeout_draft,
            uwp_exempt: None,
            grant_info: None,
            web_checks: None,
            web_checking: false,
            exit_ip: None,
            exit_ip_checking: false,
            unlock_checks: None,
            unlock_checking: false,
            tun_log_loading: false,
            tun_log_sample: None,
            search: String::new(),
            filter: String::new(),
            group: 0,
            node_order: Default::default(),
            saved_group: None,
            rule_kind: 0,
            rule_text: String::new(),
            rule_target: "DIRECT".into(),
            busy: false,
            importing: false,
            check: None,
            pending_prefs: None,
            library_revision: 0,
            running: false,
            proxy: ProxyState::Off,
            tun: false,
            tun_caps: crate::tunnel::ServiceCaps::default(),
            core_memory: None,
            version: String::new(),
            mode: "rule".into(),
            groups: vec![],
            tray_groups: vec![],
            autostart,
            clash_scheme,
            deferred_uri: false,
            hotkey_statuses,
            visible: true,
            watching_groups: true,
            watching_traffic: crate::meter::Source::Core,
            sample_epoch: 0,
            rules: RuleView::Unloaded,
            delays: HashMap::new(),
            measuring: None,
            group_measuring: None,
            batch: None,
            probe_id: 0,
            by_latency,
            traffic: Traffic::default(),
            meter: Default::default(),
            activity: crate::activity::Activity::default(),
            frame_stats: Default::default(),
            rates: VecDeque::new(),
            start_time: None,
            tray,
            worker,
            editor: None,
            logo: None,
            wake,
            park: false,
            last_sample: None,
            message,
            last_tun_issue: None,
            login_check_issue: None,
            #[cfg(feature = "preview")]
            preview: Default::default(),
        }
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn startup_error(&self) -> Option<&str> {
        self.message
            .as_ref()
            .filter(|(_, error, _)| *error)
            .map(|(text, _, _)| text.as_str())
    }
    pub fn note(&mut self, text: impl Into<String>, error: bool) {
        self.message = Some((text.into(), error, Instant::now()));
    }
    pub(crate) fn tun_running(&self) -> bool {
        self.running && self.tun
    }
    pub(crate) fn tun_locked(&self) -> bool {
        self.running && self.tun && !self.tun_caps.reload
    }
    pub(crate) fn can_local_only(&self) -> bool {
        self.running && !self.tun && !self.busy
    }
    pub(crate) fn can_hot_reload(&self) -> bool {
        self.running && !self.busy && (!self.tun || self.tun_caps.reload)
    }
    pub(crate) fn can_close_all(&self) -> bool {
        self.running && !self.busy && (!self.tun || self.tun_caps.close_all)
    }
    pub(crate) fn can_flush_cache(&self) -> bool {
        self.running && !self.busy && (!self.tun || self.tun_caps.flush_cache)
    }
    pub(crate) fn allow_selected_files(&self) -> bool {
        self.visible
            && !self.park
            && !self.tun_locked()
            && !self.busy
            && !self.importing
            && self.editor.is_none()
    }
    pub fn change(&mut self, f: impl FnOnce(&mut Library)) -> bool {
        // The lost owner may no longer hold our exclusive library lock.
        if self.worker.link_lost() { return false; }
        let mut next = self.lib.clone();
        f(&mut next);
        match next.save(&self.dir) {
            Ok(()) => {
                self.check = None;
                self.pending_prefs = None;
                self.dismiss_health();
                self.dismiss_selected_files();
                self.lib = next;
                self.library_revision = self.library_revision.wrapping_add(1);
                self.sync_tray();
                true
            }
            Err(e) => {
                self.note(format!("保存失败，已保留原配置。{e}"), true);
                false
            }
        }
    }
    pub(crate) fn sync_tray(&mut self) {
        if self.worker.link_lost() { return; }
        let can_switch_profile = !self.tun_locked();
        let can_close_all = self.can_close_all();
        let Some(tray) = self.tray.as_mut() else {
            return;
        };
        let mut profiles = Vec::with_capacity(self.lib.profiles.len() + 1);
        for idx in (0..=self.lib.profiles.len()).rev() {
            let name = idx
                .checked_sub(1)
                .and_then(|i| self.lib.profiles.get(i))
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "本机直连".to_owned());
            profiles.push(TrayProfile {
                slot: idx,
                name,
                selected: self.lib.selected == idx,
            });
        }
        let source_groups = if !self.groups.is_empty() {
            &self.groups
        } else {
            &self.tray_groups
        };
        let groups = source_groups
            .iter()
            .filter(|g| g.selectable)
            .map(|g| TrayGroup {
                name: g.name.clone(),
                now: g.now.clone(),
                nodes: g
                    .nodes
                    .iter()
                    .map(|n| (n.clone(), self.delays.get(n).copied().flatten()))
                    .collect(),
            })
            .collect();
        let snap = TraySnapshot {
            running: self.running,
            busy: self.busy,
            tun: self.tun,
            can_switch_profile,
            can_close_all,
            mode: self.mode.clone(),
            proxy_on: self.proxy == ProxyState::On,
            proxy_pending: self.proxy == ProxyState::RestorePending,
            port: self.lib.port,
            profiles,
            groups,
        };
        tray.sync(&snap);
    }
    pub(crate) fn sync_proxy_policy(&self, reapply: bool) {
        let _ = self.worker.send(Command::ProxyPolicy {
            bypass: self.lib.effective_bypass(),
            guard: self.lib.proxy_guard,
            reapply,
        });
    }
    pub(crate) fn open_runtime_yaml(&mut self, slot: usize, reveal: bool) {
        // A failed return to masked mode must never leave the old plaintext open.
        if matches!(self.dialog, Some(Dialog::RuntimeYaml { .. })) {
            self.dialog = None;
        }
        let (title, yaml) = if slot == 0 {
            ("本机直连".to_owned(), Ok(profiles::DIRECT.to_owned()))
        } else if let Some(p) = self.lib.profiles.get(slot - 1) {
            let title = if reveal { p.name.clone() } else { format!("配置 {slot}") };
            (title, p.archival_yaml())
        } else {
            return;
        };
        let raw = match yaml {
            Ok(s) => s,
            Err(_) => {
                self.note("无法读取此配置，已关闭预览。", true);
                return;
            }
        };
        let tun = self.tun && self.lib.selected == slot;
        match crate::engine::preview_runtime_yaml(
            &raw,
            self.lib.port,
            self.lib.allow_lan,
            tun,
            reveal,
        ) {
            Ok(rendered) => {
                self.dialog = Some(Dialog::RuntimeYaml {
                    slot,
                    title,
                    yaml: rendered,
                    reveal,
                });
            }
            Err(_) => self.note("无法安全生成运行配置，已关闭预览。", true),
        }
    }
    pub(crate) fn open_providers(&mut self) {
        if !self.can_local_only() {
            return;
        }
        self.dialog = Some(Dialog::Providers {
            loading: true,
            updating: None,
            proxies: Vec::new(),
            rules: Vec::new(),
            error: None,
        });
        self.command(Command::LoadProviders);
    }
    pub(crate) fn flush_cache(&mut self) {
        if !self.can_flush_cache() {
            return;
        }
        self.command(Command::FlushCache {
            fakeip: true,
            dns: true,
        });
    }
    pub(crate) fn open_webui_info(&mut self) {
        if !self.can_local_only() {
            return;
        }
        self.command(Command::WebUiInfo);
    }
    pub(crate) fn toggle_clash_scheme(&mut self) {
        use platform::SchemeState::*;
        let next = match self.clash_scheme {
            Free => true,
            Owned | Partial => false,
            Conflict | Unknown => return,
        };
        let result = platform::set_clash_scheme(next);
        self.clash_scheme = platform::clash_scheme_state();
        match result {
            Ok(()) => {
                self.note(
                    if next {
                        "已关联 clash:// 与 clash-verge:// 订阅导入协议"
                    } else {
                        "已解除本程序的订阅协议关联"
                    },
                    false,
                );
            }
            Err(e) => self.note(e, true),
        }
    }
    fn can_open_uri(&self) -> bool {
        !self.busy && !self.importing && self.editor.is_none()
            && self.dialog.is_none() && !self.tun_locked()
    }
    // Restore only the existence bit. The encrypted link never crosses
    // the desktop channel, and the normal form still requires consent.
    pub(crate) fn resume_deferred_import(&mut self) -> bool {
        self.deferred_uri = !cfg!(feature = "preview") && !self.dir.as_os_str().is_empty()
            && platform::has_pending_uri(&self.dir);
        self.deferred_uri
    }
    pub(crate) fn consume_pending_uri(&mut self) {
        if self.worker.link_lost() { return; }
        if cfg!(feature = "preview") || self.dir.as_os_str().is_empty() {
            return;
        }
        if !self.can_open_uri() {
            self.deferred_uri = platform::has_pending_uri(&self.dir);
            if self.deferred_uri {
                self.note("已暂存订阅链接。允许导入时会预填，仍需你确认。", false);
            }
            return;
        }
        self.deferred_uri = false;
        let Some((url, name)) = platform::take_pending_uri(&self.dir) else {
            return;
        };
        self.page = Page::Profiles;
        self.form = Form {
            tab: 0,
            name,
            url,
            ..Default::default()
        };
        self.dialog = Some(Dialog::Import);
        self.note("已从订阅链接预填地址，请核对后点击「读取并核对」。", false);
    }
    pub(crate) fn run_web_checks(&mut self) {
        if !self.running || self.web_checking {
            return;
        }
        self.web_checking = true;
        let port = self.lib.port;
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        if std::thread::Builder::new()
            .name("River web check".into())
            .spawn(move || {
                let res =
                    crate::diagnostics::run_web_checks(port).map_err(|e| e.to_string());
                let _ = tx.send(Event::WebChecks(res));
                wake.request_repaint();
            })
            .is_err()
        {
            self.web_checking = false;
            self.note("无法启动网站连通性测试任务", true);
        }
    }
    pub(crate) fn run_exit_ip(&mut self) {
        if !self.running || self.exit_ip_checking {
            return;
        }
        self.exit_ip_checking = true;
        let port = self.lib.port;
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        if std::thread::Builder::new()
            .name("River exit ip".into())
            .spawn(move || {
                let res = crate::diagnostics::check_exit_ip(port).map_err(|e| e.to_string());
                let _ = tx.send(Event::ExitIp(res));
                wake.request_repaint();
            })
            .is_err()
        {
            self.exit_ip_checking = false;
            self.note("无法启动出口 IP 检测任务", true);
        }
    }
    pub(crate) fn run_unlock_checks(&mut self) {
        if !self.running || self.unlock_checking {
            return;
        }
        self.unlock_checking = true;
        self.dialog = Some(Dialog::UnlockCheck);
        let port = self.lib.port;
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        if std::thread::Builder::new()
            .name("River unlock check".into())
            .spawn(move || {
                let res =
                    crate::diagnostics::run_unlock_checks(port).map_err(|e| e.to_string());
                let _ = tx.send(Event::UnlockChecks(res));
                wake.request_repaint();
            })
            .is_err()
        {
            self.unlock_checking = false;
            self.note("无法启动流媒体解锁探测任务", true);
        }
    }
    pub(crate) fn reload_current(&mut self) {
        if !self.can_hot_reload() {
            return;
        }
        if self
            .lib
            .selected_profile()
            .is_some_and(|p| p.enhancement.has_script())
        {
            self.note(crate::enhance::SCRIPT_DISABLED, true);
            return;
        }
        match self.lib.effective_yaml() {
            Ok(yaml) => {
                if self.tun {
                    if let Err(e) = crate::tunnel::validate_service_profile(&yaml) {
                        self.note(format!("TUN 热重载未执行：{e}"), true);
                        return;
                    }
                }
                self.command(Command::Reload {
                    slot: self.lib.selected,
                    choices: self
                        .lib
                        .selected_profile()
                        .map(|p| p.choices.clone())
                        .unwrap_or_default(),
                    exe: self.session_core(),
                    yaml,
                    close_connections: self.lib.auto_close_connections,
                    allow_lan: self.lib.allow_lan,
                });
            }
            Err(e) => self.note(e.to_string(), true),
        }
    }
    pub(crate) fn restart_local(&mut self) {
        if !self.can_local_only() || self.importing || self.editor.is_some() {
            return;
        }
        if self
            .lib
            .selected_profile()
            .is_some_and(|p| p.enhancement.has_script())
        {
            self.note(crate::enhance::SCRIPT_DISABLED, true);
            return;
        }
        match self.lib.effective_yaml() {
            Ok(yaml) => self.command(Command::Restart {
                slot: self.lib.selected,
                choices: self
                    .lib
                    .selected_profile()
                    .map(|p| p.choices.clone())
                    .unwrap_or_default(),
                exe: self.session_core(),
                yaml,
                port: self.lib.port,
                allow_lan: self.lib.allow_lan,
            }),
            Err(_) => self.note("生成配置失败，未重启当前内核。请检查配置和扩展。", true),
        }
    }
    pub(crate) fn select_profile(&mut self, slot: usize) {
        if self.busy || self.tun_locked() || self.importing || self.editor.is_some() {
            return;
        }
        if slot > self.lib.profiles.len() || self.lib.selected == slot {
            return;
        }
        self.cancel_login_wait();
        if self.change(|l| l.selected = slot) && self.can_hot_reload() {
            self.reload_current();
        }
    }
    pub(crate) fn select_node(&mut self, group: String, node: String) {
        if !self.running || self.busy {
            return;
        }
        self.command(Command::Select(
            group,
            node,
            self.lib.auto_close_connections,
        ));
    }
    pub(crate) fn toggle_login_tun(&mut self) {
        let next = !self.login_tun_enabled;
        if !self.autostart || self.worker.link_lost() { return; }
        match platform::set_login_tun(next, self.lib.silent_start) {
            Ok(()) => {
                self.login_tun_enabled = next;
                self.login_wait = None;
                self.note(if next { "将在下次登录联网后尝试一次 TUN" }
                          else { "已关闭登录自动 TUN，当前连接不变" }, false);
            }
            Err(e) => self.note(e, true),
        }
    }

    pub(crate) fn residue_hint(&self) -> Option<&'static str> {
        let (profile, revision, hint) = self.manual_residue?;
        (self.tun && !self.running && !self.busy && !self.importing
            && self.login_wait.is_none() && !self.worker.link_lost()
            && self.lib.selected == profile && self.library_revision == revision
            && self.proxy == ProxyState::Off && self.editor.is_none()
            && self.dialog.is_none() && self.pending_prefs.is_none()
            && !self.has_uncommitted_edits() && !self.updates.was_interrupted()
        ).then_some(hint)
    }

    pub(crate) fn continue_release_watch(&mut self) {
        if self.residue_hint().is_none() { return; }
        // A new user request, with fresh Meta, service and identity checks.
        self.start_desktop();
        if let Some(wait) = self.login_wait.as_mut() {
            wait.background = true;
            self.message = None;
        }
    }

    pub(crate) fn select_local_after_residue(&mut self) {
        if self.residue_hint().is_none() { return; }
        self.cancel_login_wait();
        self.tun = false;
        self.sync_tray();
        self.note("已选择普通代理。点击「启动内核」后可在本机使用，系统代理未更改。", false);
    }

    pub(crate) fn cancel_login_wait(&mut self) {
        self.manual_residue = None;
        if self.login_wait.take().is_some() {
            self.note("已取消本次 TUN 等待", false);
        }
    }

    pub(crate) fn arm_login_tun(&mut self, now: Instant) {
        if !self.autostart || !self.login_tun_enabled || self.worker.link_lost()
            || self.running || self.busy || self.tun { return; }
        let Some(profile) = self.lib.selected_profile() else {
            self.note("未选中配置，已跳过登录自动 TUN。", true);
            return;
        };
        if profile.enhancement.has_script() {
            self.note(crate::enhance::SCRIPT_DISABLED, true);
            return;
        }
        if !crate::bundle::bundled(&self.lib.exe) {
            self.note("登录自动 TUN 已跳过，请先恢复随附内核。", true);
            return;
        }
        self.login_wait = Some(crate::login_tun::Wait::new(
            self.lib.selected, self.library_revision, now
        ));
    }

    // Called after processing pending user/tray actions, from both pumps.
    // Consume the one-shot before starting. No automatic fallback or retry.
    pub(crate) fn poll_login_tun(&mut self) -> u32 {
        if let Some(wait) = &mut self.login_wait {
            if wait.needs_watch() && !wait.expired(Instant::now()) && wait.begin(self.wake.clone()).is_err() {
                self.login_wait = None;
                self.note("无法启动只读网卡检查，未请求服务。", true);
                self.wake.request_repaint();
                return u32::MAX;
            }
        }
        self.poll_login_with(Instant::now(), crate::login_tun::internet,
            platform::login_tun_enabled, crate::tunnel::guard::check_meta)
    }

    fn poll_login_with(&mut self, now: Instant, online: impl FnOnce() -> Option<bool>,
        registered: impl FnOnce() -> bool, check_meta: impl FnOnce() -> anyhow::Result<()>) -> u32 {
        let Some(wait) = self.login_wait.as_ref() else { return u32::MAX; };
        let manual = wait.manual;
        if self.worker.link_lost() || self.running || self.tun != manual
            || (!manual && (!self.autostart || !self.login_tun_enabled))
            || self.has_uncommitted_edits() || self.lib.selected != wait.selected
            || self.library_revision != wait.revision || self.importing || self.editor.is_some()
            || self.pending_prefs.is_some() || self.dialog.is_some()
            || self.proxy != ProxyState::Off || self.updates.was_interrupted()
        {
            self.cancel_login_wait();
            self.wake.request_repaint();
            return u32::MAX;
        }
        let wait = self.login_wait.as_mut().unwrap();
        // A busy UI can pick up a completed diagnostic after the deadline.
        // Retain its explanation, but never act on a late success.
        let result = wait.released();
        if wait.expired(now) && result.is_ok() {
            self.login_wait = None;
            self.handle(Event::StartFailed(true, crate::tunnel::guard::CHECK_FAILED.to_owned()));
            if !manual { self.login_check_issue = self.last_tun_issue; }
            self.wake.request_repaint();
            return u32::MAX;
        }
        let released = match result {
            Ok(done) => done,
            Err(error) => {
                let offer = manual && !wait.background && error.is::<crate::tunnel::guard::ManualResidue>();
                self.login_wait = None;
                self.handle(Event::StartFailed(true, error.to_string()));
                if offer {
                    self.manual_residue = self.last_tun_issue.map(|hint| (self.lib.selected, self.library_revision, hint));
                }
                if !manual { self.login_check_issue = self.last_tun_issue; }
                self.wake.request_repaint();
                return u32::MAX;
            }
        };
        if wait.notice_changed() { self.wake.request_repaint(); }
        let stable = manual || wait.ready_for_start(now, || if self.busy { Some(false) } else { online() });
        if wait.failed() {
            self.login_wait = None;
            self.note("无法读取 Windows 互联网状态，已取消本次自动 TUN。可在首页手动开启。", true);
            self.wake.request_repaint();
            return u32::MAX;
        }
        if self.busy || !stable || !released {
            return if wait.needs_watch() { 1 } else { wait.wait_ms(now) };
        }
        self.login_wait = None;
        if !manual && !registered() {
            self.login_tun_enabled = false;
            self.note("启动项已变更，已跳过登录自动 TUN。", true);
            self.wake.request_repaint();
            return u32::MAX;
        }
        self.select_tun();
        self.start_checked(check_meta);
        self.sync_tray();
        self.wake.request_repaint();
        u32::MAX
    }

    #[cfg(not(feature = "preview"))]
    pub(crate) fn check_login_tun() -> anyhow::Result<()> {
        use anyhow::ensure;
        let t = Instant::now();
        let at = |s| t + std::time::Duration::from_secs(s);
        let (mut view, rx) = Self::offline_display(&Context::default());
        view.lib.exe = crate::bundle::core();
        view.autostart = true;
        view.login_tun_enabled = true;
        view.arm_login_tun(t);
        ensure!(view.login_wait.is_none()); // no profile
        let mut profile = crate::profiles::import(
            "offline".into(), crate::profiles::Source::Text(crate::profiles::DIRECT.into()))?;
        profile.enhancement.script = "inert marker".into();
        view.lib.profiles.push(profile);
        view.lib.selected = 1;
        view.arm_login_tun(t);
        ensure!(view.login_wait.is_none());
        view.lib.profiles[0].enhancement.script.clear();
        view.lib.exe = std::env::current_exe()?;
        view.arm_login_tun(t);
        ensure!(view.login_wait.is_none());
        view.lib.exe = crate::bundle::core();
        let no = || panic!("unexpected service preflight");
        for which in 0..10 {
            view.arm_login_tun(t);
            ensure!(view.login_wait.is_some());
            match which {
                0 => view.cancel_login_wait(),
                1 => view.library_revision += 1,
                2 => view.lib.selected = 0,
                3 => view.running = true,
                4 => view.importing = true,
                5 => view.proxy = ProxyState::RestorePending,
                6 => view.autostart = false,
                7 => view.port.clear(),
                8 => view.bypass_draft.push('x'),
                _ => view.rule_text.push('x'),
            }
            ensure!(view.poll_login_with(at(2), || panic!("cancelled"), || false, no) == u32::MAX);
            ensure!(view.login_wait.is_none());
            view.autostart = true;
            view.lib.selected = 1;
            view.running = false;
            view.importing = false;
            view.proxy = ProxyState::Off;
            view.port = view.lib.port.to_string();
            view.bypass_draft = view.lib.custom_bypass.clone();
            view.rule_text.clear();
        }
        view.arm_login_tun(t);
        for k in 1..=15 {
            view.poll_login_with(at(2*k), || None, || panic!("no network hint"), no);
            ensure!(view.login_wait.is_some() == (k < 15));
        }
        ensure!(!view.tun && rx.try_recv().is_err());
        view.arm_login_tun(t);
        ensure!(view.schedule_tick() == u32::MAX);
        view.dispatch_tray(TrayAction::ToggleTun);
        ensure!(view.login_wait.is_none() && view.tun && rx.try_recv().is_err());
        view.tun = false;
        // Feed the exact desktop poller a delayed read-only result without
        // touching the system service, adapter, registry or the network.
        for mode in 0..7 {
            view.arm_login_tun(t);
            ensure!(!view.login_wait.as_ref().unwrap().needs_watch());
            view.poll_login_with(at(2), || Some(true), || panic!(), no);
            ensure!(view.login_wait.as_ref().unwrap().needs_watch());
            let (tx, gate) = view.login_wait.as_mut().unwrap().simulate();
            for n in [4,6,8,10,12,14] {
                view.poll_login_with(at(n), || Some(true), || panic!(), no);
                ensure!(view.login_wait.is_some() && !view.busy && !view.tun && rx.try_recv().is_err());
            }
            match mode {
                0 => view.cancel_login_wait(),
                1 => view.library_revision += 1,
                2 => view.port.clear(),
                3 => tx.send(crate::tunnel::guard::ensure_meta_free(true)).unwrap(),
                4 => drop(tx),
                _ => tx.send(Ok(())).unwrap(),
            }
            view.poll_login_with(at(15), || Some(mode != 6), || true, || Ok(()));
            if mode == 6 {
                ensure!(view.login_wait.is_some() && !view.busy && rx.try_recv().is_err());
                for n in [17,19,21,23,25,27] {
                    view.poll_login_with(at(n), || Some(true), || panic!("stale release"), no);
                    ensure!(view.login_wait.as_ref().unwrap().needs_watch());
                    ensure!(rx.try_recv().is_err());
                }
                view.cancel_login_wait();
            }
            ensure!(gate.closed() && view.login_wait.is_none());
            if mode == 5 {
                ensure!(matches!(rx.try_recv(), Ok(Command::Start { tun: true, slot: 1, .. })));
                view.busy = false;
                view.tun = false;
            }
            ensure!(!view.busy && !view.tun && rx.try_recv().is_err());
            view.port = view.lib.port.to_string();
        }
        // Missing service in the early watch must retain the same guidance
        // as a missing service at the final submission gate.
        view.arm_login_tun(t);
        let (tx, gate) = view.login_wait.as_mut().unwrap().simulate();
        tx.send(Err(anyhow::anyhow!(crate::tunnel::SERVICE_REQUIRED))).unwrap();
        view.poll_login_with(at(2), || panic!(), || panic!(), no);
        ensure!(gate.closed() && !view.busy && !view.tun && rx.try_recv().is_err());
        ensure!(view.last_tun_issue.is_some_and(|s| s.contains("已授权")));
        let early_issue = view.last_tun_issue;
        ensure!(view.login_check_issue == early_issue);
        view.tun = true;
        view.autostart = false;
        for cancel in [true, false] {
            view.start_desktop();
            let (tx, gate) = view.login_wait.as_mut().unwrap().simulate();
            view.poll_login_with(at(2), || panic!(), || panic!(), no);
            ensure!(!view.busy && rx.try_recv().is_err());
            if cancel {
                view.start_desktop();
                ensure!(tx.send(Ok(())).is_err());
            } else {
                tx.send(Ok(())).unwrap();
                view.poll_login_with(at(3), || panic!(), || panic!(), || Ok(()));
                ensure!(matches!(rx.try_recv(), Ok(Command::Start { tun: true, slot: 1, .. })));
                view.busy = false;
            }
            ensure!(gate.closed() && view.login_wait.is_none() && rx.try_recv().is_err());
        }
        // A quick timeout offers choices. No action occurs until a user decides.
        for option in 0..5 {
            view.tun = true;
            view.start_desktop();
            let pending = view.login_wait.as_mut().unwrap();
            ensure!(pending.manual && !pending.background);
            let (tx, gate) = pending.simulate();
            tx.send(Err(crate::tunnel::guard::simulated_residue())).unwrap();
            let poll_at = if option == 4 { at(8) } else { at(3) };
            view.poll_login_with(poll_at, || panic!(), || panic!(), no);
            ensure!(gate.closed() && view.login_wait.is_none());
            ensure!(view.residue_hint().is_some_and(|s| s.contains("接口列表")));
            view.poll_login_with(at(65), || panic!(), || panic!(), no);
            ensure!(rx.try_recv().is_err());
            match option {
                0 => {
                    view.select_local_after_residue();
                    ensure!(!view.tun && view.proxy == ProxyState::Off);
                }
                1 => {
                    view.library_revision += 1;
                    view.continue_release_watch();
                    ensure!(view.residue_hint().is_none() && view.login_wait.is_none());
                }
                _ => {
                    view.continue_release_watch();
                    let watch = view.login_wait.as_mut().unwrap();
                    ensure!(watch.manual && watch.background);
                    let (later, second) = watch.simulate();
                    if option == 2 {
                        view.cancel_login_wait();
                        ensure!(later.send(Ok(())).is_err());
                    } else {
                        later.send(Ok(())).unwrap();
                        view.poll_login_with(at(18), || panic!(), || panic!(),
                            || crate::tunnel::guard::ensure_meta_free(option == 3));
                        if option == 4 {
                            ensure!(matches!(rx.try_recv(), Ok(Command::Start { tun: true, slot: 1, .. })));
                            view.busy = false;
                        }
                    }
                    ensure!(second.closed());
                }
            }
            ensure!(view.login_wait.is_none() && !view.busy && rx.try_recv().is_err());
        }
        for queued in [false, true] {
            view.tun = true;
            view.start_desktop();
            let (late, gate) = view.login_wait.as_mut().unwrap().simulate();
            if queued { late.send(Ok(())).unwrap(); }
            view.poll_login_with(at(10), || panic!(), || panic!(), no);
            ensure!(gate.closed() && late.send(Ok(())).is_err() && view.residue_hint().is_none());
            ensure!(view.login_wait.is_none() && rx.try_recv().is_err());
        }
        view.tun = false;
        view.autostart = true;
        for scenario in 0..3 {
            view.arm_login_tun(t);
            ensure!(view.login_wait.is_some());
            for n in [2,4,6,8,10,12,14,16] {
                view.busy = n == 8;
                ensure!(view.poll_login_with(at(n), || Some(n != 4), || panic!("too early"), no) < u32::MAX);
                let w = view.login_wait.as_mut().unwrap();
                ensure!(w.needs_watch() == matches!(n, 2 | 6 | 10));
                if w.needs_watch() {
                    w.simulate().0.send(Ok(())).unwrap();
                }
                ensure!(rx.try_recv().is_err());
            }
            view.poll_login_with(at(18), || Some(true), || scenario != 0,
                || crate::tunnel::guard::ensure_meta_free(scenario == 1));
            ensure!(view.login_wait.is_none());
            view.poll_login_with(at(50), || panic!("retried"), || false, no);
            match scenario {
                0 => {
                    ensure!(!view.tun && !view.busy && !view.login_tun_enabled);
                    view.login_tun_enabled = true;
                }
                1 => {
                    ensure!(view.tun && !view.busy && view.last_tun_issue.is_some_and(|s| s.contains("Meta")));
                    view.tun = false;
                }
                _ => ensure!(matches!(rx.try_recv(), Ok(Command::Start { tun: true, slot: 1, .. }))),
            }
            ensure!(rx.try_recv().is_err());
        }
        view.handle(Event::Ready("v".into(), "rule".into(), true));
        ensure!(view.last_tun_issue.is_none() && view.login_check_issue == early_issue);
        Ok(())
    }

    pub(crate) fn auto_start_on_launch(&mut self) {
        if self.running || self.busy || self.tun || self.lib.selected == 0 {
            return;
        }
        if self
            .lib
            .selected_profile()
            .is_some_and(|p| p.enhancement.has_script())
        {
            return;
        }
        self.start();
    }
    pub(crate) fn copy_env_command(&mut self, shell: u8) {
        let Some(tray) = self.tray.as_ref() else { return };
        match tray.copy_env(self.lib.port, shell) {
            Ok(()) => self.note(
                format!("已复制 {} 代理命令", platform::env_shell_label(shell)),
                false,
            ),
            Err(e) => self.note(e, true),
        }
    }
    pub(crate) fn toggle_autostart(&mut self) {
        let next = !self.autostart;
        match platform::set_autostart(next, self.lib.silent_start, self.autostart.then_some(self.login_tun_enabled)) {
            Ok(()) => {
                self.autostart = next;
                self.login_tun_enabled = false;
                self.login_wait = None;
                self.note(
                    if next {
                        "已开启开机自动启动"
                    } else {
                        "已关闭开机自动启动"
                    },
                    false,
                );
            }
            Err(e) => self.note(e, true),
        }
    }
    pub(crate) fn toggle_silent_start(&mut self) {
        let next = !self.lib.silent_start;
        if self.change(|l| l.silent_start = next) && self.autostart && !self.login_tun_enabled {
            if let Err(e) = platform::set_autostart(true, next, Some(false)) {
                self.note(e, true);
            }
        }
    }
    pub(crate) fn toggle_global_hotkeys(&mut self) {
        let next = !self.lib.global_hotkeys;
        if self.change(|l| l.global_hotkeys = next) {
            if let Some(tray) = self.tray.as_mut() {
                self.hotkey_statuses = tray.set_hotkeys(next);
                let ok_count = self
                    .hotkey_statuses
                    .iter()
                    .filter(|s| s.registered)
                    .count();
                if next {
                    self.note(
                        if ok_count == self.hotkey_statuses.len() {
                            "全局快捷键已启用".to_owned()
                        } else {
                            format!(
                                "全局快捷键已启用（{ok_count}/{} 生效，其余可能被其他程序占用）",
                                self.hotkey_statuses.len()
                            )
                        },
                        ok_count == 0,
                    );
                } else {
                    self.note("已关闭全局快捷键", false);
                }
            }
        }
    }
    pub(crate) fn dispatch_tray(&mut self, action: TrayAction) {
        if self.worker.link_lost() { return; }
        match action {
            TrayAction::Show | TrayAction::ToggleWindow | TrayAction::Exit => {}
            TrayAction::Mode(mode) => self.tray_mode(mode),
            TrayAction::CycleMode => {
                if self.running && !self.busy {
                    let next = match self.mode.as_str() {
                        "rule" => "global",
                        "global" => "direct",
                        _ => "rule",
                    };
                    self.command(Command::Mode(next.to_owned()));
                }
            }
            TrayAction::ToggleCore => {
                if self.busy || self.importing || self.editor.is_some() {
                    return;
                }
                if self.running {
                    self.command(Command::Stop);
                } else {
                    self.start_desktop();
                }
            }
            TrayAction::RestartCore => self.restart_local(),
            TrayAction::ToggleProxy => {
                if self.busy {
                    return;
                }
                match self.proxy {
                    ProxyState::On | ProxyState::RestorePending => {
                        self.command(Command::Proxy(false));
                    }
                    ProxyState::Off if self.running => {
                        self.command(Command::Proxy(true));
                    }
                    ProxyState::Off => {}
                }
            }
            TrayAction::ToggleTun => {
                self.cancel_login_wait();
                if self.busy || self.importing || self.editor.is_some() {
                    return;
                }
                if self.running {
                    if self.tun {
                        self.command(Command::Stop);
                    }
                } else {
                    self.invalidate_transfer();
                    self.tun = !self.tun;
                    self.sync_tray();
                }
            }
            TrayAction::SelectProfile(slot) => self.select_profile(slot),
            TrayAction::SelectNode(group, node) => self.select_node(group, node),
            TrayAction::CloseAllConnections => {
                if self.can_close_all() {
                    self.command(Command::CloseAllConnections);
                }
            }
            TrayAction::CopyEnv(shell) => self.copy_env_command(shell),
        }
    }
    pub fn theme(&mut self, ctx: &Context) {
        if self.change(|lib| {
            lib.dark = !lib.dark;
            lib.follow_system = false;
        }) {
            self.p = Palette::new(self.lib.dark);
            style(ctx, self.lib.dark);
        }
    }
    pub fn command(&mut self, cmd: Command) {
        if matches!(&cmd, Command::Start {..} | Command::Stop | Command::Proxy(_)) {
            self.invalidate_transfer();
            self.manual_residue = None;
            self.login_wait = None;
        }
        if self.worker.link_lost() {
            self.busy = false;
            self.note(LINK_LOST, true);
            return;
        }
        if self.busy {
            return;
        }
        let worker = &self.worker;
        if submit_command(&mut self.activity, &self.mode, cmd, |cmd| worker.send(cmd)) {
            self.busy = true;
            self.message = None
        } else {
            self.note("后台任务不可用，请重新打开 River", true);
        }
    }
    pub(crate) fn can_read_tun_status(&self) -> bool {
        !cfg!(feature = "preview")
            && (self.page == Page::Settings || (self.page == Page::Home && self.tun))
            && self.visible
            && !self.park
            && !self.running
            && !self.busy
            && !self.importing
            && self.editor.is_none()
            && self.dialog.is_none()
    }
    pub(crate) fn read_tun_status(&mut self) {
        if self.can_read_tun_status() {
            self.command(Command::ReadTunStatus(self.sample_epoch));
        }
    }
    pub(crate) fn select_tun(&mut self) {
        self.tun = true;
    }
    fn invalidate_transfer(&mut self) {
        use crate::takeover::Status;
        if self.transfer.as_ref().is_some_and(|p| matches!(p.status,
            Status::Checking | Status::Eligible(_))) {
            self.transfer = None;
        }
    }
    pub(crate) fn resume_transfer(&mut self, status: crate::takeover::Status) {
        use crate::takeover::{Panel, Status};
        // Only display the owner's observation. Never reconstruct an offer
        // or start either core when a desktop window is replaced.
        match &status {
            Status::Rechecking | Status::Releasing | Status::Starting | Status::Verifying | Status::Recovering =>
                self.busy = true,
            Status::Failed(_) => {}
            Status::Connected if self.running && self.tun => {}
            _ => return,
        }
        self.transfer = Some(Panel {
            slot: self.lib.selected, revision: self.library_revision,
            at: Instant::now(), status,
        });
    }
    fn transfer_ready(&self) -> bool {
        !cfg!(feature = "preview") && self.tun && !self.running && !self.busy
            && self.page == Page::Home && self.visible && !self.park
            && self.proxy == ProxyState::Off && self.login_wait.is_none()
            && self.dialog.is_none() && !self.importing && self.editor.is_none()
            && self.pending_prefs.is_none() && !self.worker.link_lost()
            && !self.updates.was_interrupted() && !self.has_uncommitted_edits()
            && crate::bundle::bundled(&self.lib.exe)
            && self.lib.selected_profile().is_some_and(|p| !p.enhancement.has_script())
    }

    pub(crate) fn begin_transfer(&mut self, confirm: bool) {
        use crate::takeover::{Action, Panel, Status, VALID_FOR};
        if !self.transfer_ready() {
            self.note("接管需要选中已授权的配置、使用随附内核、保存编辑并结束其他任务。", true);
            return;
        }
        let now = Instant::now();
        let (action, status) = if confirm {
            let Some(Panel { slot, revision, at, status: Status::Eligible(id) }) = &self.transfer else {return};
            let elapsed = now.saturating_duration_since(*at);
            if *slot != self.lib.selected || *revision != self.library_revision || elapsed >= VALID_FOR {
                self.transfer = None;
                self.note("预检已过期，请重新检查。", true);
                return;
            }
            // Repeated clicks on the probe must not confirm a network change.
            if elapsed < std::time::Duration::from_millis(700) { return; }
            (Action::Confirm(*id), Status::Rechecking)
        } else {
            (Action::Probe, Status::Checking)
        };
        let Ok(yaml) = self.lib.effective_yaml() else {
            self.transfer = None;
            self.note("无法生成当前配置，尚未请求接管。", true);
            return;
        };
        let Some(profile) = self.lib.selected_profile() else {return};
        self.command(Command::Takeover {
            action, slot:self.lib.selected, choices:profile.choices.clone(),
            exe:self.session_core(), yaml, port:self.lib.port,
        });
        if self.busy {
            self.manual_residue = None;
            self.last_tun_issue = None;
            self.transfer = Some(Panel {
                slot:self.lib.selected, revision:self.library_revision, at:now, status,
            });
        }
    }

    #[cfg(not(feature = "preview"))]
    pub(crate) fn check_takeover_panel() -> anyhow::Result<()> {
        use crate::takeover::{Action,Status,VALID_FOR};
        use anyhow::ensure;
        let (mut view, rx) = Self::offline_display(&Context::default());
        view.visible = true;
        view.park = false;
        view.page = Page::Home;
        view.tun = true;
        view.lib.exe = crate::bundle::core();
        view.begin_transfer(false);
        ensure!(rx.try_recv().is_err()); // no profile, no direct fallback
        view.lib.profiles.push(crate::profiles::import("offline".into(),
            crate::profiles::Source::Text(crate::profiles::DIRECT.into()))?);
        view.lib.selected = 1;
        view.begin_transfer(true);
        ensure!(rx.try_recv().is_err()); // only after a positive preflight
        for i in 0..5 {
            view.begin_transfer(false);
            ensure!(matches!(rx.try_recv(),Ok(Command::Takeover{action:Action::Probe,..})));
            view.handle(Event::Takeover(Status::Eligible(9)));
            view.handle(Event::Done);
            view.begin_transfer(true); // double click
            ensure!(rx.try_recv().is_err());
            view.transfer.as_mut().unwrap().at -= if i==0 { VALID_FOR } else { std::time::Duration::from_secs(2) };
            match i {
                1 => view.library_revision+=1,
                2 => view.transfer=None,
                3 => view.tun=false,
                _ => {}
            }
            view.begin_transfer(true);
            view.begin_transfer(true);
            if i==4 {
                ensure!(matches!(rx.try_recv(),Ok(Command::Takeover{action:Action::Confirm(9),..})));
            }
            ensure!(rx.try_recv().is_err());
            view.tun=true;
        }
        // An owner built without transfer support may finish without
        // sending a terminal event. Never leave a stale confirmation.
        view.handle(Event::Done);
        ensure!(matches!(view.transfer.as_ref().map(|p|&p.status),
            Some(Status::Failed(crate::takeover::Recovery::Uncertain))));
        view.busy = true;
        view.start_desktop();
        ensure!(matches!(view.transfer.as_ref().map(|p|&p.status),
            Some(Status::Failed(crate::takeover::Recovery::Uncertain))));
        view.busy = false;
        view.transfer=None;
        view.begin_transfer(false);
        ensure!(matches!(rx.try_recv(), Ok(Command::Takeover{action:Action::Probe,..})));
        view.handle(Event::Done);
        ensure!(matches!(view.transfer.as_ref().map(|p|&p.status), Some(Status::Blocked(_))));
        view.begin_transfer(false);
        ensure!(matches!(rx.try_recv(), Ok(Command::Takeover{action:Action::Probe,..})));
        view.handle(Event::Takeover(Status::Eligible(12)));
        view.handle(Event::Done);
        view.set_foreground(false);
        ensure!(view.transfer.is_none());
        view.handle(Event::Takeover(Status::Eligible(12)));
        ensure!(view.transfer.is_none());
        view.handle(Event::Takeover(Status::Releasing));
        ensure!(view.busy && view.transfer.is_some());
        view.handle(Event::Takeover(Status::Connected)); // no Ready event
        view.handle(Event::Done);
        ensure!(matches!(view.transfer.as_ref().map(|p|&p.status),
            Some(Status::Failed(crate::takeover::Recovery::Uncertain))));
        Ok(())
    }

    fn start_desktop(&mut self) {
        self.invalidate_transfer();
        self.manual_residue = None;
        if !self.tun || cfg!(feature = "preview") {
            self.start();
            return;
        }
        if self.login_wait.is_some() {
            self.cancel_login_wait();
            return;
        }
        if self.worker.link_lost() || self.busy || self.running || self.importing { return; }
        if self.lib.selected_profile().is_some_and(|p| p.enhancement.has_script()) {
            self.note(crate::enhance::SCRIPT_DISABLED, true);
            return;
        }
        if !crate::bundle::bundled(&self.lib.exe) {
            self.handle(Event::StartFailed(
                true, "按需服务使用已授权的独立内核，请在设置中恢复随附内核".into(),
            ));
            return;
        }
        if self.has_uncommitted_edits() {
            self.note("有未保存的设置或规则，请保存或撤销后再启动 TUN。", true);
            return;
        }
        self.login_wait = Some(crate::login_tun::Wait::manual(
            self.lib.selected, self.library_revision, Instant::now()
        ));
        self.wake.request_repaint();
    }

    pub fn start(&mut self) {
        self.login_wait = None;
        self.start_checked(crate::tunnel::guard::check_meta)
    }
    fn start_checked(&mut self, check_meta: impl FnOnce() -> anyhow::Result<()>) {
        if self.worker.link_lost() { return; }
        if matches!(self.dialog, Some(Dialog::SelectedFiles(_) | Dialog::ReviewImport(_))) {
            return;
        }
        if self.importing || self.editor.is_some() || self.running || self.busy {
            return;
        }
        if self.lib.selected_profile().is_some_and(|p| p.enhancement.has_script()) {
            self.note(crate::enhance::SCRIPT_DISABLED, true);
            return;
        }
        // Run the same read-only interlock before preparing the profile. The
        // worker and service still check again closer to the point of use.
        if self.tun {
            if let Err(e) = check_meta() {
                self.handle(Event::StartFailed(true, e.to_string()));
                return;
            }
        }
        // Never stat an untrusted stored path on the UI thread. The worker
        // opens and hashes the local file before ordinary proxy startup.
        if self.tun && !crate::bundle::bundled(&self.lib.exe) {
            self.handle(Event::StartFailed(
                true,
                "按需服务使用已授权的独立内核，请在设置中恢复随附内核".into(),
            ));
            return;
        }
        match self.lib.effective_yaml() {
            Ok(yaml) => self.command(Command::Start {
                slot: self.lib.selected,
                choices: self
                    .lib
                    .selected_profile()
                    .map(|p| p.choices.clone())
                    .unwrap_or_default(),
                exe: self.session_core(),
                yaml,
                port: self.lib.port,
                tun: self.tun,
                allow_lan: self.lib.allow_lan && !self.tun,
            }),
            Err(_) => {
                if self.tun {
                    self.handle(Event::StartFailed(
                        true,
                        "生成配置失败，尚未请求启动服务。".into(),
                    ));
                } else {
                    self.handle(Event::StartFailed(false, "生成配置失败".into()));
                }
            }
        }
    }
    pub fn fetch(&mut self, idx: Option<usize>, name: String, src: Source) {
        if self.importing {
            return;
        }
        self.importing = true;
        self.message = None;
        self.form.error.clear();
        let tx = self.worker.events.clone();
        let ctx = self.wake.clone();
        let revision = self.library_revision;
        if std::thread::Builder::new().name("River import".into()).spawn(move || {
            let result = std::panic::catch_unwind(|| match idx {
                Some(i) => profiles::import(name, src).map(|p| ImportResult::Update(i, p)),
                None => profiles::import_with_document(name, src)
                    .map(|(p, doc)| ImportResult::New(ImportReview::single(p, &doc, revision))),
            })
            .map_err(|_| "读取配置失败，原配置已保留。".to_owned())
            .and_then(|r| r.map_err(|e| e.to_string()));
            let _ = tx.send(Event::Imported(result));
            ctx.request_repaint();
        }).is_err() {
            self.handle(Event::Imported(Err("无法启动配置读取任务。".into())));
        }
    }

    fn review_import(&mut self, review: ImportReview) {
        let expected = if review.append_only() {
            self.dialog.is_none()
        } else {
            matches!(self.dialog, Some(Dialog::Import))
        };
        if expected && self.allow_selected_files() && review.current(self.library_revision) {
            self.dialog = Some(Dialog::ReviewImport(review));
        } else {
            self.note("当前状态已变化，未导入配置。", true);
        }
    }

    pub(crate) fn commit_import(&mut self) {
        if !matches!(self.dialog, Some(Dialog::ReviewImport(_))) {
            return;
        }
        let Some(Dialog::ReviewImport(review)) = self.dialog.take() else { return };
        let append_only = review.append_only();
        let Some(items) = review.approved(self.library_revision).filter(|_| self.allow_selected_files()) else {
            self.note("尚未完成核对或当前状态已变化，未导入配置。", true);
            return;
        };
        let count = items.len();
        let choices = items[0].choices.len();
        let drafts = items[0].snapshots.len();
        if self.change(|lib| {
            lib.profiles.extend(items);
            if !append_only {
                lib.selected = lib.profiles.len();
            }
        }) {
            self.form = Form::default();
            self.trigger_auto_backup();
            if !append_only && self.can_hot_reload() {
                self.reload_current();
            }
            if append_only {
                self.note(format!("已追加 {count} 份配置，当前选择未改变。"), false);
            } else if choices > 0 {
                self.note(format!("已导入配置、{choices} 条节点选择和 {drafts} 项未启用草稿。启动时仅恢复有效的手选组。"), false);
            } else if drafts > 0 {
                self.note(format!("已保存配置及 {drafts} 项草稿。请在配置扩展中载入并检查，草稿尚未启用。"), false);
            } else {
                self.note("配置已导入并选中。", false);
            }
        } else if !append_only {
            self.dialog = Some(Dialog::Import);
            self.form.error = "未能保存配置。输入已保留，请检查磁盘空间和目录权限后重试。".into();
        }
    }
    pub(crate) fn traffic_source(&self) -> crate::meter::Source {
        if self.page == Page::Activity && !self.activity.wants_totals() {
            return crate::meter::Source::Off;
        }
        crate::meter::Source::for_page(self.page, self.tun, self.lib.core_on_tun_home)
    }
    pub(crate) fn has_core_sample(&self) -> bool {
        self.watching_traffic == crate::meter::Source::Core && self.last_sample.is_some()
    }
    pub(crate) fn updating_overview(&self) -> bool {
        self.visible
            && self.running
            && !self.park
            && self.page == Page::Home
            && self.dialog.is_none()
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn check_sample_epoch() -> anyhow::Result<()> {
        use anyhow::ensure;
        let (mut view, commands) = Self::offline_display(&Context::default());
        view.running = true;
        view.tun = false;
        view.page = Page::Home;
        let t = Instant::now();
        view.set_foreground(false);
        view.set_foreground(true);
        ensure!(matches!(
            commands.try_recv(),
            Ok(Command::Foreground(false, 1))
        ));
        ensure!(matches!(
            commands.try_recv(),
            Ok(Command::Foreground(true, 2))
        ));
        view.handle(Event::Traffic(Traffic::default(), t, 0));
        view.handle(Event::TrafficError("stale".into(), 0));
        ensure!(view.last_sample.is_none() && view.message.is_none());
        view.handle(Event::Traffic(Traffic::default(), t, 2));
        ensure!(view.last_sample == Some(t) && view.rates.is_empty());
        view.tun = true;
        view.lib.core_on_tun_home = false;
        view.handle(Event::Interface(Some(Default::default()), t, 1));
        ensure!(view.meter.current().is_none());
        view.handle(Event::Interface(Some(Default::default()), t, 2));
        ensure!(view.meter.current().is_some());
        Ok(())
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn replay_interface(&mut self, bytes: [u64; 2], at: Instant) {
        let mut sample = crate::meter::Counters::default();
        sample.bytes = bytes;
        self.handle(Event::Interface(Some(sample), at, self.sample_epoch))
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn check_start_state() -> anyhow::Result<()> {
        use anyhow::ensure;
        let (mut view, commands) = Self::offline_display(&Context::default());
        ensure!(!view.can_restore_core());
        view.lib.use_bundle = false;
        ensure!(view.can_restore_core());
        view.running = true;
        ensure!(!view.can_restore_core());
        view.running = false;
        view.importing = true;
        ensure!(!view.can_restore_core());
        view.importing = false;
        ensure!(view.can_open_uri());
        view.busy = true;
        ensure!(!view.can_restore_core());
        view.lib.use_bundle = true;
        ensure!(!view.can_open_uri());
        view.busy = false;
        view.dialog = Some(Dialog::Import);
        ensure!(!view.can_open_uri());
        view.dialog = None;
        view.open_runtime_yaml(0, true);
        ensure!(matches!(view.dialog, Some(Dialog::RuntimeYaml { reveal: true, .. })));
        view.open_runtime_yaml(usize::MAX, false);
        ensure!(view.dialog.is_none());
        view.open_runtime_yaml(0, true);
        view.set_foreground(false);
        ensure!(view.dialog.is_none());
        view.set_foreground(true);
        ensure!(matches!(commands.try_recv(), Ok(Command::Foreground(false, _))));
        ensure!(matches!(commands.try_recv(), Ok(Command::Foreground(true, _))));
        // This worker is a disconnected channel. No thread can execute the command.
        view.lib.exe = crate::bundle::core();
        view.select_tun();
        let mut scripted = crate::profiles::import(
            "offline".into(), crate::profiles::Source::Text(crate::profiles::DIRECT.into()),
        )?;
        scripted.enhancement.script = "inert marker".into();
        scripted.enhancement.rendered = Some(crate::profiles::DIRECT.into());
        view.lib.profiles.push(scripted);
        view.lib.selected = view.lib.profiles.len();
        view.start_desktop();
        ensure!(view.login_wait.is_none() && !view.busy && commands.try_recv().is_err());
        ensure!(view.message.as_ref().is_some_and(|(m, error, _)| {
            *error && m == crate::enhance::SCRIPT_DISABLED
        }));
        view.start_checked(|| panic!("blocked profile must not probe a live adapter"));
        ensure!(!view.busy && commands.try_recv().is_err());
        ensure!(view.message.as_ref().is_some_and(|(m, error, _)| {
            *error && m == crate::enhance::SCRIPT_DISABLED
        }));
        view.lib.profiles.pop();
        view.lib.selected = 0;
        view.lib.exe = std::env::current_exe()?;
        view.start_checked(|| Ok(()));
        ensure!(!view.busy && commands.try_recv().is_err());
        ensure!(view.last_tun_issue.is_some_and(|s| s.contains("恢复随附内核")));
        view.lib.exe = crate::bundle::core();
        ensure!(view.tun && !view.running && !view.busy && commands.try_recv().is_err());
        view.start_checked(|| crate::tunnel::guard::ensure_meta_free(true));
        ensure!(view.tun && !view.busy && !view.running && commands.try_recv().is_err());
        ensure!(view.last_tun_issue.is_some_and(|s| s.contains("Meta")));
        ensure!(view.startup_error().is_some_and(|m| m.contains("普通代理") && m.contains("保留")));
        view.start_checked(|| Err(anyhow::anyhow!("unreadable")));
        ensure!(view.tun && !view.busy && commands.try_recv().is_err());
        view.start_checked(|| Ok(()));
        view.start_checked(|| panic!("busy"));
        ensure!(view.tun && !view.running && view.busy);
        ensure!(matches!(
            commands.try_recv(),
            Ok(Command::Start {
                tun: true,
                port: 17890,
                ..
            })
        ));
        ensure!(commands.try_recv().is_err());
        view.handle(Event::Error("代理恢复失败".into()));
        view.handle(Event::Done);
        ensure!(view.tun && !view.running && !view.busy);
        view.handle(Event::StartCancelled);
        view.handle(Event::Done);
        ensure!(view.tun && !view.running && !view.busy && view.startup_error().is_none());
        ensure!(view
            .message
            .as_ref()
            .is_some_and(|(s, err, _)| !*err && s.contains("已取消")));
        ensure!(commands.try_recv().is_err());
        view.start_checked(|| Ok(()));
        ensure!(matches!(
            commands.try_recv(),
            Ok(Command::Start { tun: true, .. })
        ));
        let error = crate::tunnel::guard::ensure_meta_free(true).unwrap_err();
        view.handle(Event::StartFailed(true, error.to_string()));
        view.handle(Event::Done);
        ensure!(
            view.tun && !view.running && view.startup_error().is_some_and(|m| m.contains("Meta"))
        );
        // A home-page recheck queues one read. It cannot trigger Start, toggle
        // TUN, retry a failed request or overwrite the original failure reason.
        view.page = Page::Home;
        view.visible = true;
        let failure = view.last_tun_issue;
        let epoch = view.sample_epoch;
        view.read_tun_status();
        view.read_tun_status();
        ensure!(matches!(commands.try_recv(), Ok(Command::ReadTunStatus(v)) if v == epoch));
        ensure!(view.busy && commands.try_recv().is_err());
        view.handle(Event::TunStatus(epoch, Some(("只读复查".into(), true))));
        ensure!(!view.busy && view.tun && !view.running && view.last_tun_issue == failure);
        ensure!(view.startup_error() == Some("只读复查"));
        ensure!(commands.try_recv().is_err());
        view.handle(Event::StartFailed(true, error.to_string()));
        view.page = Page::Settings;
        view.busy = true;
        view.handle(Event::TunStatus(99, Some(("stale".into(), false))));
        ensure!(!view.busy && view.startup_error().is_some_and(|m| m.contains("Meta")));
        view.busy = true;
        view.handle(Event::TunStatus(
            view.sample_epoch,
            Some(("Windows 1066".into(), true)),
        ));
        ensure!(view.tun && !view.busy && view.startup_error() == Some("Windows 1066"));
        ensure!(view
            .last_tun_issue
            .is_some_and(|m| m.contains("Meta") && !m.contains("1066")));
        view.handle(Event::StartFailed(true, "private-marker".into()));
        ensure!(view
            .last_tun_issue
            .is_some_and(|m| !m.contains("private-marker")));
        ensure!(view.startup_error().is_some_and(|m| !m.contains("private-marker")));
        for text in [
            "TCP 端口 17890 private-marker",
            "TUN 等待就绪失败，private-marker",
            "Windows 未能启动 TUN 服务（private-marker）",
            "内核 TUN 状态未稳定 [R1|private-marker]",
        ] {
            view.handle(Event::StartFailed(true, text.to_string()));
            ensure!(view.startup_error().is_some_and(|m| {
                !m.contains("private-marker") && !m.contains("17890") && !m.contains("[R1|")
            }));
        }
        view.handle(Event::StartFailed(true, "Windows 未能启动 TUN 服务（5）".to_string()));
        ensure!(view.startup_error().is_some_and(|m| m.contains("Windows 5")));
        // A pre-existing error can arrive before Ready. The runtime wins.
        view.tun = false;
        view.handle(Event::Ready(String::new(), String::new(), true));
        ensure!(view.last_tun_issue.is_none());
        view.handle(Event::StartIncomplete(true, false));
        ensure!(view.running && view.tun && view.startup_error() == Some(MISSING_DETAILS));
        view.handle(Event::Details(Some("v".into()), None));
        ensure!(view.version == "v" && view.mode.is_empty());
        view.handle(Event::Details(None, Some("global".into())));
        ensure!(view.mode == "global" && view.startup_error().is_none());
        view.handle(Event::StartIncomplete(false, true));
        ensure!(
            view.running && view.tun && view.startup_error().is_some_and(|s| s.contains("策略组"))
        );
        view.handle(Event::Stopped(ProxyState::Off));
        ensure!(!view.tun && !view.running && view.start_time.is_none());
        view.note(CANCEL_MISSED, false);
        view.handle(Event::Ready("v".into(), "rule".into(), true));
        ensure!(view.running && view.tun && view.message.is_none());
        view.handle(Event::Stopped(ProxyState::Off));
        view.tun = true;
        view.handle(Event::Ready("v".into(), "rule".into(), false));
        ensure!(view.running && !view.tun);
        view.handle(Event::Stopped(ProxyState::Off));
        ensure!(commands.try_iter().all(|cmd| !matches!(
            cmd,
            Command::Start { .. } | Command::Stop | Command::Proxy(_)
        )));
        view.start_checked(|| panic!("non-TUN launch cannot depend on Meta"));
        ensure!(matches!(
            commands.try_recv(),
            Ok(Command::Start { tun: false, .. })
        ));
        view.handle(Event::StartFailed(false, "TCP 端口 17890 仍被占用 private-marker".into()));
        view.handle(Event::Done);
        ensure!(!view.running && !view.busy && !view.tun);
        ensure!(view.startup_error().is_some_and(|m| m.contains("TCP") && m.contains("占用")
            && !m.contains("private-marker") && !m.contains("17890")));
        view.handle(Event::Ready("v".into(), "rule".into(), false));
        view.handle(Event::Stopped(ProxyState::RestorePending));
        view.handle(Event::StartFailed(false, "private-marker".into()));
        view.handle(Event::Done);
        ensure!(!view.running && !view.busy && view.proxy == ProxyState::RestorePending);
        ensure!(view.startup_error().is_some_and(|m| m.contains("重试恢复") && !m.contains("private-marker")));
        Ok(())
    }
    fn apply_mode(&mut self, mode: String) {
        self.mode = mode;
        if self.mode == "global" {
            self.saved_group = None;
            self.group = self
                .groups
                .iter()
                .position(|g| g.name == "GLOBAL")
                .unwrap_or(0);
        }
    }
    pub(crate) fn handle(&mut self, ev: Event) {
        if self.worker.link_lost() { return; }
        // A read may finish after a hide/show pair or a round trip through
        // another page. Matching just the current source would accept it.
        if matches!(&ev,Event::Traffic(_,_,e)|Event::Interface(_,_,e)|Event::TrafficError(_,e)
            if *e!=self.sample_epoch)
        {
            return;
        }
        if matches!(ev, Event::Traffic(..) | Event::Interface(..)) {
            self.frame_stats.received_traffic();
        }
        self.activity.observe(&ev, &self.mode, self.tun);
        match ev {
            Event::Ready(v, m, tun) => {
                if self.transfer.as_ref().is_some_and(|p| matches!(p.status,
                    crate::takeover::Status::Failed(_) | crate::takeover::Status::Blocked(_))) {
                    self.transfer = None;
                }
                self.manual_residue = None;
                if tun {
                    self.last_tun_issue = None;
                    if matches!(&self.message, Some((text, false, _)) if text == CANCEL_MISSED) {
                        self.message = None;
                    }
                }
                self.tun = tun;
                self.tun_caps = if tun {
                    crate::tunnel::ServiceCaps::default()
                } else {
                    crate::tunnel::ServiceCaps::all()
                };
                self.core_memory = None;
                self.version = v;
                self.meter = Default::default();
                self.running = true;
                self.mode = m;
                self.start_time = Some(Instant::now());
                self.group = 0;
            }
            Event::TunCaps(caps) => {
                if self.running && self.tun {
                    self.tun_caps = caps;
                }
            }
            Event::Memory(inuse) => {
                if self.running {
                    self.core_memory = Some(inuse);
                }
            }
            Event::WebUiInfo(api_port, secret) => {
                if self.running && !self.tun && self.visible && !self.park {
                    self.dialog = Some(Dialog::WebUi {
                        api_port,
                        secret,
                        reveal: false,
                    });
                }
            }
            Event::TunLogSample(res) => {
                self.tun_log_loading = false;
                self.tun_log_sample = Some(res);
            }
            Event::WebChecks(res) => {
                self.web_checking = false;
                self.web_checks = Some(res);
            }
            Event::ExitIp(res) => {
                self.exit_ip_checking = false;
                self.exit_ip = Some(res);
            }
            Event::UnlockChecks(res) => {
                self.unlock_checking = false;
                self.unlock_checks = Some(res);
            }
            Event::Reloaded(mode, groups) => {
                self.apply_mode(mode);
                self.rules.release();
                self.delays = HashMap::new();
                self.measuring = None;
                self.batch = None;
                self.tray_groups = groups.iter().filter(|g| g.selectable).cloned().collect();
                if !self.park && self.visible && self.page == Page::Nodes {
                    self.node_order.replacing(&self.groups, &groups);
                    self.groups = groups;
                    self.group = self
                        .groups
                        .iter()
                        .position(|g| g.selectable && g.name != "GLOBAL")
                        .unwrap_or(0);
                }
                self.note("配置已热重载。", false);
            }
            Event::ConnectionsClosed => {
                self.note("已断开全部活动连接。", false);
            }
            Event::CacheFlushed(msg) => {
                self.note(msg, false);
            }
            Event::ProxyGuarded => {
                self.note("代理守卫已自动恢复系统代理。", false);
            }
            Event::Providers(res) => {
                if let Some(Dialog::Providers {
                    loading,
                    updating,
                    proxies,
                    rules,
                    error,
                }) = self.dialog.as_mut()
                {
                    *loading = false;
                    *updating = None;
                    match res {
                        Ok((p, r)) => {
                            *proxies = p;
                            *rules = r;
                            *error = None;
                        }
                        Err(e) => *error = Some(e),
                    }
                }
            }
            Event::ProviderUpdated(name, res) => {
                if let Some(Dialog::Providers {
                    loading,
                    updating,
                    proxies,
                    rules,
                    error,
                }) = self.dialog.as_mut()
                {
                    *loading = false;
                    *updating = None;
                    match res {
                        Ok((p, r)) => {
                            *proxies = p;
                            *rules = r;
                            *error = None;
                            self.note(format!("提供者「{name}」已更新。"), false);
                        }
                        Err(e) => {
                            *error = Some(format!("更新「{name}」失败：{e}"));
                        }
                    }
                }
            }
            Event::GroupDelays(group, id, res) => self.group_probe_done(group, id, res),
            Event::Takeover(status) => {
                use crate::takeover::Status;
                if let Some(panel) = self.transfer.as_mut() {
                    if matches!(&status, Status::Eligible(_)) && !matches!(panel.status, Status::Checking)
                        || matches!(&status, Status::Connected) && !(self.running && self.tun) {
                        return;
                    }
                    panel.at = Instant::now();
                    panel.status = status;
                } else {
                    self.resume_transfer(status);
                }
            }
            Event::TunRetry => {}
            Event::StartCancelled => self.note("已取消本次 TUN 启动。", false),
            Event::StartFailed(tun, message) => {
                if tun {
                    let issue = crate::tunnel::issue_summary(&message);
                    let hint = if issue.label == "TUN 未启动 · Meta 在用" {
                        "Meta 正在使用，已保留现有连接。若只需普通代理，请确认概览里的 TUN 已关闭，再点「启动内核」。"
                    } else {
                        issue.hint
                    };
                    self.last_tun_issue = Some(hint);
                    self.note(format!("TUN 启动失败。{hint}{}", issue.codes()), true);
                } else {
                    let issue = crate::activity::local_issue(&message);
                    let recovery = if self.proxy == ProxyState::RestorePending {
                        "系统代理尚未恢复，请在概览点击「重试恢复」。"
                    } else {
                        ""
                    };
                    self.note(format!("{}。{}{recovery}", issue.label, issue.hint), true);
                }
            }
            Event::Details(version, mode) => {
                if self.running {
                    if let Some(v) = version {
                        self.version = v;
                    }
                    if let Some(m) = mode {
                        self.apply_mode(m);
                    }
                    if !self.version.is_empty()
                        && !self.mode.is_empty()
                        && self
                            .message
                            .as_ref()
                            .is_some_and(|(text, _, _)| text == MISSING_DETAILS)
                    {
                        self.note("已重新读取内核版本和路由模式。", false);
                    }
                }
            }
            Event::StartIncomplete(_, true) => {
                self.note(
                    "内核已启动，未能读取策略组。节点选择可能未恢复，请在节点页刷新并核对。",
                    true,
                );
            }
            Event::StartIncomplete(true, false) => self.note(MISSING_DETAILS, true),
            Event::StartIncomplete(false, false) => {}
            Event::Stopped(proxy) => {
                self.transfer = None;
                self.running = false;
                self.proxy = proxy;
                self.tun = false;
                self.tun_caps = crate::tunnel::ServiceCaps::default();
                self.core_memory = None;
                self.tun_log_loading = false;
                self.tun_log_sample = None;
                if matches!(self.dialog, Some(Dialog::WebUi { .. } | Dialog::Providers { .. })) {
                    self.dialog = None;
                }
                self.start_time = None;
                self.last_sample = None;
                self.groups = Vec::new();
                self.tray_groups = Vec::new();
                self.node_order.release();
                self.saved_group = None;
                self.rules.release();
                self.rates.clear();
                self.delays = HashMap::new();
                self.measuring = None;
                self.group_measuring = None;
                self.batch = None;
                self.traffic = Traffic::default();
                self.meter = Default::default();
            }
            Event::Proxy(v) => self.proxy = v,
            Event::Remember(slot, group, node) => {
                // Persist independently of the group's visibility. A parked
                // window may drop Groups but must still receive this event.
                if self.running && self.lib.selected == slot {
                    if let Some(p) = self.lib.selected_profile() {
                        if !p.choices.has(&group, &node) {
                            let mut next = p.choices.clone();
                            if next.remember(group, node) {
                                self.change(|lib| lib.profiles[slot - 1].choices = next);
                            } else {
                                self.note("已切换节点。选择记录超过限制，本次未保存。", true);
                            }
                        }
                    }
                }
            }
            Event::Checked(report) => {
                self.importing = false;
                self.check = report;
                if self.check.is_none() {
                    self.note("离线自检未完成", true);
                }
            }
            Event::SelectionSkipped(n) => {
                self.note(
                    format!(
                        "有 {n} 条历史选择未恢复。自动组、失效节点或无响应的组将保留当前选择。"
                    ),
                    true,
                );
            }
            Event::Groups(groups) => {
                self.tray_groups = groups.iter().filter(|g| g.selectable).cloned().collect();
                if self.park || !self.visible || self.page != Page::Nodes {
                    return;
                }
                let saved = self.saved_group.take();
                let name = self
                    .groups
                    .get(self.group)
                    .map(|g| &g.name)
                    .or(saved.as_ref());
                self.group = name
                    .and_then(|n| groups.iter().position(|g| g.name == *n))
                    .or_else(|| {
                        if self.mode == "global" {
                            groups.iter().position(|g| g.name == "GLOBAL")
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| {
                        groups
                            .iter()
                            .position(|g| g.selectable && g.name != "GLOBAL")
                            .unwrap_or(0)
                    });
                self.node_order.replacing(&self.groups, &groups);
                self.groups = groups;
            }
            Event::Mode(m) => self.apply_mode(m),
            Event::Rules(r) => self.rules.accept(r),
            Event::Connections(ticket, reply) => self.activity.accept(ticket, reply),
            Event::Inspection(result) => self.activity.complete(result),
            Event::Interface(sample, at, _) => {
                if self.running
                    && self.visible
                    && !self.park
                    && self.traffic_source() == crate::meter::Source::Adapter
                {
                    if let Some(alert) = self.meter.push(sample, at) {
                        self.activity.record(alert, true);
                    }
                }
            }
            Event::TrafficError(message, _) => {
                if self.running
                    && self.visible
                    && !self.park
                    && self.traffic_source() == crate::meter::Source::Core
                {
                    self.handle(Event::Error(message));
                }
            }
            Event::Traffic(t, at, _) => {
                if !self.running
                    || !self.visible
                    || self.park
                    || self.traffic_source() != crate::meter::Source::Core
                {
                    return;
                }
                if self.last_sample.is_none() {
                    self.traffic = t;
                    self.last_sample = Some(at);
                    return;
                }
                let dt = at
                    .duration_since(self.last_sample.or(self.start_time).unwrap_or(at))
                    .as_secs_f64()
                    .max(0.1);
                let rate =
                    |new: u64, old: u64| (new.saturating_sub(old) as f64 / dt).round() as u64;
                self.rates
                    .push_back([rate(t.down, self.traffic.down), rate(t.up, self.traffic.up)]);
                if self.rates.len() > 60 {
                    self.rates.pop_front();
                }
                self.traffic = t;
                self.last_sample = Some(at);
            }
            Event::Delay(n, id, d) => self.probe_done(n, id, d),
            Event::TunStatus(epoch, report) => {
                // This is the only completion event for ReadTunStatus. Do
                // not touch pending rules, connection operations or self.tun.
                self.busy = false;
                if epoch == self.sample_epoch && self.can_read_tun_status() {
                    match report {
                        Some((message, attention)) => self.note(message, attention),
                        None => self.note(
                            "无法确认 River 网卡已释放。可能仍在使用或状态不明，请稍后复查。",
                            true,
                        ),
                    }
                }
            }
            Event::Error(e) => self.note(e, true),
            Event::Done => {
                use crate::takeover::{Recovery, Status};
                if let Some(panel) = self.transfer.as_mut() {
                    match panel.status {
                        Status::Checking => panel.status = Status::Blocked(
                            "未收到预检结果。请在方便时完整退出并重开当前版本。".into()),
                        Status::Rechecking | Status::Releasing | Status::Starting
                        | Status::Verifying | Status::Recovering =>
                            panel.status = Status::Failed(Recovery::Uncertain),
                        _ => {}
                    }
                }
                if matches!(self.rules, RuleView::Loading) {
                    self.rules = RuleView::Failed;
                }
                self.tun_log_loading = false;
                self.busy = false;
            }
            Event::FileUpdate(result) => self.file_update_ready(self.visible, result),
            Event::Automatic(index, result) => self.downloaded(index, result),
            Event::Catalog(result) => {
                self.importing = false;
                match result {
                    Err(e) => self.note(e, true),
                    Ok(_)
                        if self.tun_running()
                            || self.park
                            || !self.visible
                            || self.busy
                            || self.dialog.is_some()
                            || self.editor.is_some() =>
                    {
                        self.note("当前状态已变化，请重新打开导入。", true);
                    }
                    Ok(catalog) => {
                        self.form = Form {
                            tab: 3,
                            name: catalog.items[0].name.clone(),
                            originals: catalog.items,
                            skipped_files: catalog.skipped,
                            local_only: catalog.local_only,
                            ..Default::default()
                        };
                        self.dialog = Some(Dialog::Import);
                    }
                }
            }
            Event::Migrate(result) => {
                self.importing = false;
                if !matches!(self.dialog, Some(Dialog::Import))
                    || self.tun_running()
                    || self.busy
                    || self.park
                    || !self.visible
                    || self.editor.is_some()
                {
                    self.note("当前状态已变化，未追加配置。", true);
                } else {
                    match result {
                        Err(message) => self.form.error = message,
                        Ok(plan) if !plan.complete() => {
                            self.form.error = format!("{} 项未通过，整批未写入。请检查缺失文件、重复引用、配置或扩展，或分开导入。",plan.audit.failed);
                        }
                        Ok(plan) => {
                            self.form = Form::default();
                            self.dialog = Some(Dialog::Migrate(plan));
                        }
                    }
                }
            }
            Event::LibraryPlan(result) => {
                self.importing = false;
                if matches!(self.dialog, Some(Dialog::PreparingLibrary)) {
                    self.dialog = None;
                    if self.visible && !self.park && !self.busy && self.editor.is_none() {
                        match result {
                            Ok(plan) => self.dialog = Some(Dialog::OfflineLibrary(plan)),
                            Err(message) => self.note(message, true),
                        }
                    }
                }
            }
            Event::Offline(result) => {
                self.importing = false;
                match result {
                    Err(e) => self.note(e, true),
                    Ok(review) => self.review_import(review),
                }
            }
            Event::Archive(result) => {
                self.importing = false;
                match result {
                    Ok(crate::archive::Outcome::Written(n)) => self.note(
                        format!("已加密备份 {n} 份配置，可在本机同一 Windows 账户恢复"),
                        false,
                    ),
                    Ok(crate::archive::Outcome::Reviewed(review)) => self.review_import(review),
                    Ok(crate::archive::Outcome::Read(_)) => self.note("缺少核对信息，未追加备份。", true),
                    Err(msg) => self.note(msg, true),
                }
            }
            Event::Compiled(index, save, result) => self.compiled(index, save, result),
            Event::Imported(result) => {
                self.importing = false;
                match result {
                    Err(e) => {
                        if matches!(self.dialog, Some(Dialog::Import)) {
                            self.form.error = e
                        } else {
                            self.note(e, true)
                        }
                    }
                    Ok(ImportResult::New(review)) => self.review_import(review),
                    Ok(ImportResult::Update(i, p)) => self.downloaded(i, Ok(p)),
                }
            }
        }
    }
    fn sidebar(&mut self, ctx: &Context) {
        let p = self.p;
        SidePanel::left("side")
            .resizable(false)
            .exact_width(186.)
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .inner_margin(Margin::symmetric(14, 22)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add_space(7.);
                    if let Some(logo) = &self.logo {
                        ui.image((logo.id(), vec2(38., 38.)));
                    }
                    ui.label(RichText::new("River").size(26.).strong());
                });
                ui.add_space(29.);
                ui.spacing_mut().item_spacing.y = 6.;
                for page in [
                    Page::Home,
                    Page::Nodes,
                    Page::Profiles,
                    Page::Rules,
                    Page::Activity,
                    Page::Settings,
                ] {
                    let (icon, title) = page.info();
                    let (r, resp) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 45.), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    let selected = self.page == page;
                    if selected || resp.hovered() {
                        ui.painter()
                            .rect_filled(r, 9, if selected { p.tint } else { p.bg });
                    }
                    let fg = if selected { p.active } else { p.dim };
                    ui.painter().text(
                        pos2(r.left() + 23., r.center().y),
                        Align2::CENTER_CENTER,
                        icon,
                        FontId::new(17., FontFamily::Name("icons".into())),
                        fg,
                    );
                    ui.painter().text(
                        pos2(r.left() + 44., r.center().y),
                        Align2::LEFT_CENTER,
                        title,
                        FontId::proportional(15.),
                        fg,
                    );
                    if resp.clicked() {
                        if page != Page::Home { self.invalidate_transfer(); }
                        self.page = page;
                        self.message = None;
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(6.);
                        let t = if self.lib.dark {
                            "浅色模式"
                        } else {
                            "深色模式"
                        };
                        if ui
                            .add(
                                Button::new(
                                    glyph(
                                        if self.lib.dark {
                                            "\u{e706}"
                                        } else {
                                            "\u{e708}"
                                        },
                                        16.,
                                    )
                                    .color(p.dim),
                                )
                                .frame(false),
                            )
                            .on_hover_text(t)
                            .clicked()
                        {
                            self.theme(ctx);
                        }
                        if ui
                            .add(Button::new(RichText::new(t).size(13.).color(p.dim)).frame(false))
                            .clicked()
                        {
                            self.theme(ctx);
                        }
                    });
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.add_space(12.);
                        let (r, _) = ui.allocate_exact_size(vec2(9., 10.), Sense::hover());
                        ui.painter().circle_filled(
                            r.center(),
                            4.,
                            if self.running { p.active } else { p.dim },
                        );
                        let status = if self.busy {
                            "处理中…"
                        } else if self.running && self.tun {
                            "TUN 运行中"
                        } else if self.running {
                            "内核运行中"
                        } else if self.tun {
                            "TUN 待启动"
                        } else {
                            "内核已停止"
                        };
                        dim(ui, p, status);
                    });
                });
            });
    }
    fn content(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(RichText::new(self.page.info().1).size(25.).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = match (self.running, self.busy) {
                    (_, true) => "处理中…",
                    (true, false) if self.tun => "停止 TUN",
                    (true, false) => "停止内核",
                    (false, false) if self.tun && self.login_wait.is_some() => "取消等待",
                    (false, false) if self.tun => "启动 TUN",
                    _ => "启动内核",
                };
                if ui
                    .add_enabled(
                        !self.busy && !self.importing,
                        button(label, p, !self.running),
                    )
                    .clicked()
                {
                    if self.running {
                        self.command(Command::Stop)
                    } else {
                        self.start_desktop()
                    }
                }
                if self.running
                    && !self.tun
                    && ui
                        .add_enabled(!self.busy && !self.importing, button("重启", p, false))
                .on_hover_text("重启本地代理内核，现有连接可能中断")
                        .clicked()
                {
                    self.restart_local();
                }
                if self.page == Page::Home && self.can_read_tun_status()
                    && ui.small_button("只查网卡")
                        .on_hover_text("读取 River、Meta 和服务状态，不启动内核。")
                        .clicked()
                {
                    self.read_tun_status();
                }
                if let Some(start) = self.start_time {
                    let t = start.elapsed().as_secs();
                    dim(
                        ui,
                        p,
                        format!("{:02}:{:02}:{:02}", t / 3600, (t / 60) % 60, t % 60),
                    );
                }
                if self.importing || (self.busy && self.worker.launch.release_seconds().is_none()) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(7.);
        if self.busy && self.worker.launch.waiting() {
            // The countdown replaces the continuous spinner during a long
            // teardown. Completion still wakes the window via the worker.
            ui.ctx().request_repaint_after(Duration::from_millis(500));
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("取消本次启动").clicked() {
                    if self.worker.launch.cancel() {
                if let Some(link) = &self.worker.link { link.cancel_launch(); }
                        self.note("已取消本次启动，正在结束检查。", false);
                    } else {
                        self.note(CANCEL_MISSED, false);
                    }
                } else if let Some((seconds, reason)) = self.worker.launch.release_progress() {
                    dim(ui, p, format!(
                            "{reason}。尚未启动服务，释放后会立即复核。可取消本次启动（剩余上限 {seconds} 秒）。"
                    ));
                } else {
                    dim(ui, p, "正在核对 TUN 服务和网卡。");
                }
            });
        }
        if let Some((msg, err, time)) = &self.message {
            if *err || time.elapsed() < Duration::from_secs(6) {
                let mut close = false;
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("×").clicked() {
                        close = true;
                    }
                    ui.colored_label(if *err { p.error } else { p.active }, msg);
                });
                if close {
                    self.message = None
                }
            } else {
                self.message = None
            }
        }
        ui.add_space(2.);
        match self.page {
            Page::Home => self.home(ui),
            Page::Profiles => self.profiles_page(ui),
            Page::Nodes => self.nodes(ui),
            Page::Rules => self.rules_page(ui),
            Page::Activity => self.activity_page(ui),
            Page::Settings => self.settings(ui),
        }
    }
}
impl River {
    fn attach_display(&mut self, ctx: &Context) {
        fonts(ctx);
        style(ctx, self.lib.dark);
        self.logo = Some(ctx.load_texture(
            "river",
            ColorImage::from_rgba_unmultiplied([64, 64], LOGO),
            TextureOptions::LINEAR,
        ));
    }
    pub fn attach(&mut self, ctx: &Context, repaint: winit::event_loop::EventLoopProxy<()>) {
        self.attach_display(ctx);
        self.wake.bind(Some(repaint));
        if self.park {
            self.drain();
            self.park = false;
            self.set_foreground(true);
        }
    }

    pub fn set_foreground(&mut self, visible: bool) {
        self.visible = visible;
        self.meter.pause();
        if !visible {
            self.cancel_directory_prompt();
            self.invalidate_transfer();
            self.dismiss_health();
            self.dismiss_selected_files();
            self.frame_stats.stop();
            self.node_order.release();
            self.pending_prefs = None;
            self.activity.discard_snapshot();
            self.batch = None;
            if matches!(
                self.dialog,
                Some(
                    Dialog::Batch(_)
                        | Dialog::FileUpdate(_)
                        | Dialog::Offline(_)
                        | Dialog::OfflineLibrary(_)
                        | Dialog::PreparingLibrary
                        | Dialog::WebUi { .. }
                        | Dialog::RuntimeYaml { reveal: true, .. }
                )
            ) {
                self.dialog = None;
            }
            self.tun_log_sample = None;
            // Release an unconfirmed bulk preview, which can be far larger
            // than the library. Never append it in the background.
            if matches!(
                self.dialog,
                Some(Dialog::Migrate(_) | Dialog::ReviewImport(_))
            ) {
                self.dialog = None;
                self.form = Form::default();
                self.note("已收起预览，未追加配置。", false);
            }
        }
        if visible {
            self.last_sample = None;
            self.rates.clear();
        } else {
            self.rules.release();
        }
        self.sample_epoch = self.sample_epoch.wrapping_add(1);
        self.worker
            .send(Command::Foreground(visible, self.sample_epoch));
    }

    pub(crate) fn park_on_close(has_tray: bool, hide_on_close: bool) -> bool {
        has_tray && hide_on_close
    }

    // Closing a window never requests a process exit. End this event loop
    // only when the tray can take over, otherwise minimize to the taskbar.
    pub fn close_requested(&mut self) -> bool {
        self.cancel_directory_prompt();
        self.invalidate_transfer();
        if self.worker.link_lost() {
            self.park = false;
            return true;
        }
        // The worker may finish its preflight while the window is torn down.
        self.activity.discard_snapshot();
        self.dismiss_health();
        self.dismiss_selected_files();
        self.park = Self::park_on_close(self.tray.is_some(), self.lib.hide_on_close);
        self.park
    }

    pub fn action(&self) -> Option<TrayAction> {
        let action = self.tray.as_ref().and_then(Tray::poll);
        if matches!(action, Some(TrayAction::Exit)) {
            // Both visible and parked windows must cancel an unsubmitted
            // request as soon as Exit is handled. Closing the window parks it.
            self.worker.launch.close();
        }
        action
    }

    pub fn drain(&mut self) {
        if !self.worker.link_lost() { self.poll_release_checks(); }
        let mut updated = false;
        while let Ok(event) = self.worker.rx.try_recv() {
            updated = true;
            self.handle(event);
        }
        if self.worker.link_lost() {
            // Do not synthesize Stopped or alter the system proxy. The previous
            // generation's events (including late Ready replies) are stale.
            self.busy = false;
            self.running = false;
            self.tun = false;
            self.start_time = None;
            self.core_memory = None;
            self.tun_log_loading = false;
            self.batch = None;
            self.tray = None;
            self.activity.discard_snapshot();
        } else if updated {
            self.sync_tray();
        }
    }

    /// A real close tears down the renderer, but leaves the core and its job alive.
    /// The Win32 message pump blocks until the tray, worker or launcher wakes it.
    pub fn after_window(&mut self, instance: &Instance) -> Result<bool, String> {
        self.dismiss_health();
        self.dismiss_selected_files();
        self.pending_prefs = None;
        self.wake.bind(None);
        self.logo = None;
        self.drain();
        if self.worker.link_lost() { return Ok(self.park); }
        if !self.park || self.tray.is_none() {
            return Ok(false);
        }
        self.set_foreground(false);
        self.groups = Vec::new();
        self.delays = HashMap::new();
        self.rates = VecDeque::new();
        self.measuring = None;
        self.group_measuring = None;
        self.rules.release();
        if self.dialog.is_none() {
            self.form = Form::default();
        }
        let _ = crate::tunnel::return_idle_memory();
        self.sync_tray();
        loop {
            self.drain();
            if self.worker.link_lost() { return Ok(true); }
            match self.action() {
                Some(TrayAction::Exit) => return Ok(false),
                Some(TrayAction::Show | TrayAction::ToggleWindow) => return Ok(true),
                Some(other) => {
                    self.dispatch_tray(other);
                    self.sync_tray();
                    continue;
                }
                None => {}
            }
            // A cancellation releases the subscription scheduler in this very pass.
            let login_timeout = self.poll_login_tun();
            let timeout = self.schedule_tick().min(self.updates.wait_ms()).min(login_timeout);
            let dispatch = if timeout == u32::MAX {
                instance.wait()
            } else {
                instance.wait_for(timeout)
            }?;
            match dispatch {
                Dispatch::Show => {
                    self.check_directory_notice();
                    self.consume_pending_uri();
                    return Ok(true);
                }
                Dispatch::Quit => return Ok(false),
                Dispatch::Messages => {}
            }
        }
    }

    pub fn draw(&mut self, ctx: &Context) {
        self.drain();
        if self.page != Page::Home { self.invalidate_transfer(); }
        if self.worker.link_lost() {
            CentralPanel::default()
                .frame(Frame::new().fill(self.p.bg).inner_margin(Margin::same(28)))
                .show(ctx, |ui| {
                    ui.heading("网络状态未知");
                    ui.add_space(12.);
                    ui.colored_label(self.p.error, LINK_LOST);
                    ui.label("已暂停操作和配置写入。请关闭此窗口后重新打开 River，再确认连接状态。");
                    if self.editor.is_some() || self.dialog.is_some() || self.pending_prefs.is_some()
                        || self.port != self.lib.port.to_string() || !self.rule_text.is_empty()
                        || self.latency_url_draft != self.lib.latency_url
                        || self.latency_timeout_draft != self.lib.effective_latency_timeout().to_string()
                        || self.bypass_draft != self.lib.custom_bypass
                    {
                        ui.label("窗口中可能有未保存的编辑。关闭后这些更改将丢失，已保存的配置不会被覆盖。");
                    }
                    ui.add_space(16.);
                    if ui.add(button("关闭窗口", self.p, true)).clicked() {
                        self.park = false;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                });
            return;
        }
        self.sync_system_theme(ctx);
        if self.request_update_exit(ctx) {
            return;
        }
        if self.deferred_uri && self.can_open_uri() {
            self.consume_pending_uri();
        }
        self.sidebar(ctx);
        if self.page != Page::Settings {
            self.pending_prefs = None;
        }
        if self.page != Page::Rules {
            self.rules.release();
        }
        if self.page != Page::Activity {
            self.activity.discard_snapshot();
        }
        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(self.p.bg)
                    .inner_margin(Margin::symmetric(27, 24)),
            )
            .show(ctx, |ui| {
                self.content(ui);
            });
        self.dialogs(ctx);
        self.show_extensions(ctx);
        self.advance_probes(ctx);
        let wants_groups = self.page == Page::Nodes;
        let wants_traffic = self.traffic_source();
        let next_epoch = self.sample_epoch.wrapping_add(1);
        if self.watching_traffic != wants_traffic
            && self
                .worker
                .send(Command::WatchTraffic(wants_traffic, next_epoch))
        {
            self.sample_epoch = next_epoch;
            self.watching_traffic = wants_traffic;
            self.meter.pause();
            self.traffic = Traffic::default();
            // Never join two distant samples into a fictitious one-second rate.
            self.last_sample = None;
            self.rates.clear();
        }
        if !wants_groups && !self.groups.is_empty() {
            self.saved_group = self.groups.get(self.group).map(|g| g.name.clone());
            self.groups = Vec::new();
            self.node_order.release();
            self.group = 0;
        }
        if self.watching_groups != wants_groups
            && self.worker.send(Command::WatchGroups(wants_groups))
        {
            self.watching_groups = wants_groups;
        }
        // Only successful notices expire. Permanent warnings need no timer.
        if let Some((_, false, at)) = &self.message {
            ctx.request_repaint_after(Duration::from_secs(6).saturating_sub(at.elapsed()));
        }
        #[cfg(feature = "preview")]
        crate::preview::drive(self, ctx);
    }
}
