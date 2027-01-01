use crate::{
    app::{Dialog, Form, Page, River, RuleView},
    design::*,
    platform::ProxyState,
    profiles::{self, Source},
    worker::Command,
};
use egui::*;
const TYPES: [&str; 5] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "PROCESS-NAME",
];

impl River {
    pub(crate) fn can_restore_core(&self) -> bool {
        !self.lib.use_bundle && !self.running && !self.busy && !self.importing
    }

    fn restore_core_button(&mut self, ui: &mut Ui) {
        if !ui
            .add_enabled(self.can_restore_core(), button("恢复随附内核", self.p, false))
            .on_hover_text("校验并使用当前 River.exe 同目录的 runtime，以后移动完整文件夹即可。")
            .on_disabled_hover_text("请先停止内核并等待当前操作完成。")
            .clicked()
        {
            return;
        }
        if crate::bundle::verify_portable().is_err() {
            self.note("随包文件未通过校验，已保留原有内核设置。请重新完整解压。", true);
            return;
        }
        if self.change(|l| {
            l.exe = crate::bundle::core();
            l.use_bundle = true;
        }) {
            self.note("已恢复随附内核。以后移动整个文件夹，内核路径会自动更新。", false);
        }
    }

    fn transfer_card(&mut self, ui: &mut Ui) {
        use crate::takeover::{Recovery, Status, VALID_FOR};
        if cfg!(feature = "preview") { return; }
        if !self.tun || self.login_wait.is_some() {
            // A reopened window can still have a pending switch or a warning,
            // even when the new desktop has no TUN preference selected.
            if !self.transfer.as_ref().is_some_and(|p| matches!(p.status, Status::Failed(_)
                | Status::Rechecking | Status::Releasing | Status::Starting | Status::Verifying | Status::Recovering)) {
                self.transfer = None;
                return;
            }
        }
        if self.running && self.transfer.is_none() { return; }
        let p = self.p;
        let age = self.transfer.as_ref().map(|t|t.at.elapsed()).unwrap_or_default();
        if self.transfer.as_ref().is_some_and(|t| matches!(t.status,Status::Eligible(_))
            && (age >= VALID_FOR || t.revision!=self.library_revision || t.slot!=self.lib.selected)) {
            self.transfer = None;
        }
        let state = self.transfer.as_ref().map(|t|t.status.clone());
        ui.add_space(5.);
        card(p).show(ui, |ui| {
            head(ui, "从 Clash Verge 接管");
            let mut retry=false;
            match state {
                None => {
                    dim(ui,p,"先检查配置、TUN 授权、端口和路由。预检不会关闭 Meta，确认切换后可能短暂断网或直连。");
                    if ui.add_enabled(!self.busy, button("预检接管",p,false)).clicked() {
                        self.begin_transfer(false);
                    }
                }
                Some(Status::Eligible(_)) => {
                    dim(ui,p,"预检通过。确认后会临时关闭 Clash Verge 的 TUN，再以当前配置启动 River。");
                    ui.label("切换时连接可能中断或暂时直连。失败时仅在确认安全后恢复原 TUN。");
                    dim(ui,p,"请勿同时修改 Clash Verge。其界面偏好不会改变，重载配置可能再次启用 Meta。");
                    ui.horizontal_wrapped(|ui| {
                        let armed=age>=std::time::Duration::from_millis(700) && !self.busy;
                        if ui.add_enabled(armed,button("确认接管并开启 TUN",p,true)).clicked() {
                            self.begin_transfer(true);
                        }
                        if ui.button("取消").clicked() { self.transfer=None; }
                        dim(ui,p,&format!("预检还有 {} 秒有效", VALID_FOR.as_secs().saturating_sub(age.as_secs())));
                    });
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(300));
                }
                Some(Status::Blocked(reason)) => {
                    ui.label(format!("预检未通过，未请求关闭 Meta。{reason}"));
                    retry=true;
                }
                Some(Status::Failed(outcome)) => {
                    ui.label(match outcome {
                        Recovery::Untouched => "检查已取消或状态已变化，未请求关闭 Meta。",
                        Recovery::AlreadyOn => "未接管，已复核 Clash Verge 的 Meta 网卡和路由。",
                        Recovery::Restored => "River 未能完成接管。已重新开启 Clash Verge TUN，并复核 Meta 网卡和路由。",
                        Recovery::Uncertain => "未能确认网络已恢复。请检查 River 是否已停，再到 Clash Verge 检查虚拟网卡模式。请勿同时开启两个 TUN。",
                    });
                    retry=self.tun && outcome!=Recovery::Uncertain;
                    if !retry && ui.button("知道了").clicked() {self.transfer=None;}
                }
                Some(Status::Connected) => {
                    ui.label("River TUN 已接管，网卡和路由已复核。");
                    dim(ui,p,"Clash Verge 仍在运行。重载其配置可能重开 Meta。停止 River 不会自动开启 Meta。");
                    if ui.button("收起").clicked() {self.transfer=None;}
                }
                Some(progress) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(match progress {
                            Status::Checking => "正在检查授权、端口和当前 TUN，尚未切换…",
                            Status::Rechecking => "正在重新核实预检结果…",
                            Status::Releasing => "正在等待 Meta 释放网卡和路由…",
                            Status::Starting => "正在启动 River TUN…",
                            Status::Verifying => "正在复核 River 网卡与路由…",
                            Status::Recovering => "接管未完成，正在核实能否恢复 Meta…",
                            _ => unreachable!(),
                        });
                    });
                }
            }
            if retry && ui.add_enabled(!self.busy,button("重新预检",p,false)).clicked() {
                self.begin_transfer(false);
            }
        });
    }

    pub fn home(&mut self, ui: &mut Ui) {
        let p = self.p;
        ScrollArea::vertical().id_salt("overview").show(ui, |ui| {
            self.release_panel(ui, false);
            if let Some(wait) = self.login_wait.as_ref() {
                let status = wait.status();
                let progress = wait.login_progress();
                let mode = if !wait.manual { "登录自动 TUN" }
                    else if wait.background { "后台等待" } else { "快速检查" };
                ui.horizontal_wrapped(|ui| {
                    if let Some((seconds, reason)) = progress {
                        ui.label(format!("{mode} · {reason}。尚未请求服务，剩余约 {seconds} 秒。"));
                        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
                    } else {
                        ui.label(status);
                    }
                    if ui.button("取消本次等待").clicked() {
                        self.cancel_login_wait();
                    }
                });
            }
            if let Some(hint) = self.residue_hint() {
                card(p).show(ui, |ui| {
                    head(ui, "旧网卡尚未释放");
                    ui.label(hint);
                    dim(ui, p, "本次未请求服务。可重新点击启动 TUN，或在后台等网卡释放后自动启动一次。");
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("继续后台等待").on_hover_text("根据阻塞项最多等 12 秒或 120 秒，复核通过后自动启动一次，可取消。").clicked() {
                            self.continue_release_watch();
                        }
                        if ui.button("改用普通代理").on_hover_text("仅切换模式，不启动内核或更改系统代理。").clicked() {
                            self.select_local_after_residue();
                        }
                        if ui.button("收起").clicked() { self.cancel_login_wait(); }
                    });
                });
            }
            let width = ui.available_width();
            card(p).show(ui, |ui| {
                ui.set_min_width((width - 42.).max(200.));
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.;
                        dim(ui, p, "当前配置");
                        cut(ui, self.lib.title(), width - 210., true);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(button(
                                if self.lib.selected == 0 {
                                    "导入配置"
                                } else {
                                    "管理配置"
                                },
                                p,
                                false,
                            ))
                            .clicked()
                        {
                            self.page = Page::Profiles;
                            if self.lib.selected == 0 && !self.running && !self.busy {
                                self.dialog = Some(Dialog::Import);
                            }
                        }
                    });
                });
                if self.lib.selected == 0 {
                    dim(
                        ui,
                        p,
                        "本机直连仅用于测试。使用代理节点前，请先导入订阅或 YAML 文件。",
                    );
                }
                if !self.lib.use_bundle {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        dim(ui, p, if self.running {
                            "内核路径已固定。要使用新目录的内核，请先停止运行。"
                        } else {
                            "内核路径已固定，升级后可能仍指向旧目录。"
                        });
                        self.restore_core_button(ui);
                    });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    dim(ui, p, "路由模式");
                    ui.spacing_mut().item_spacing.x = 1.;
                    for (name, key) in [("规则", "rule"), ("全局", "global"), ("直连", "direct")]
                    {
                        if ui
                            .add_enabled(
                                self.running && !self.busy,
                                opt(name, p, self.running && self.mode == key),
                            )
                            .on_disabled_hover_text("启动后可切换路由模式")
                            .clicked()
                        {
                            self.command(Command::Mode(key.into()));
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 10.;
                        ui.add_enabled_ui(!self.running && !self.busy && !self.importing, |ui| {
                            if switch(ui, p, self.tun)
                                .on_hover_text(
                                    "只选择下次启动方式。启动失败会保留选择，停止内核后自动取消。",
                                )
                                .clicked()
                            {
                                self.cancel_login_wait();
                                if self.tun {
                                    self.tun = false;
                                } else {
                                    self.dialog = Some(Dialog::Tun);
                                }
                            }
                            ui.label(if self.tun && !self.running {
                                "TUN 待启动"
                            } else {
                                "TUN"
                            });
                        });
                        ui.add_space(10.);
                        if self.proxy == ProxyState::RestorePending {
                            if ui
                                .add_enabled(!self.busy, Button::new("重试恢复"))
                                .on_hover_text("重试恢复接管前的系统代理设置")
                                .clicked()
                            {
                                self.command(Command::Proxy(false));
                            }
                            ui.colored_label(p.error, "系统代理");
                        } else {
                            ui.add_enabled_ui(self.running && !self.busy, |ui| {
                                if switch(ui, p, self.proxy == ProxyState::On)
                                    .on_disabled_hover_text("内核启动后可开启")
                                    .clicked()
                                {
                                    if self.proxy == ProxyState::On {
                                        self.command(Command::Proxy(false))
                                    } else {
                                        self.dialog = Some(Dialog::Proxy)
                                    }
                                }
                                ui.label("系统代理");
                            });
                        }
                    });
                });
            });
            self.transfer_card(ui);
            ui.add_space(5.);
            card(p).show(ui, |ui| {
                ui.set_min_width((width - 42.).max(200.));
                ui.horizontal(|ui| {
                    let adapter =
                        self.running && self.traffic_source() == crate::meter::Source::Adapter;
                    head(
                        ui,
                        if adapter {
                            "River 网卡流量"
                        } else {
                            "实时流量"
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        dim(ui, p, "最近 60 次采样")
                    });
                });
                ui.add_space(2.);
                let adapter =
                    self.running && self.traffic_source() == crate::meter::Source::Adapter;
                let rates = if adapter {
                    &self.meter.rates
                } else {
                    &self.rates
                };
                let [down, up] = rates.back().copied().unwrap_or_default();
                let items = if adapter {
                    let totals = self.meter.current();
                    let amount = |i: usize| {
                        totals.map_or_else(
                            || "累计  —".into(),
                            |v| format!("累计  {}", fmt_bytes(v.bytes[i])),
                        )
                    };
                    let speed = |v| {
                        if rates.is_empty() {
                            "—".into()
                        } else {
                            format!("{}/s", fmt_bytes(v))
                        }
                    };
                    let issues = self.meter.increases();
                    let counts = issues.map_or_else(
                        || "—".to_owned(),
                        |[a, b, c, d]| {
                            let short = |n: u64| {
                                if n > 9999 {
                                    "9999+".to_owned()
                                } else {
                                    n.to_string()
                                }
                            };
                            format!(
                                "{} / {}",
                                short(a.saturating_add(b)),
                                short(c.saturating_add(d))
                            )
                        },
                    );
                    [
                        ("接收", speed(down), amount(0), p.active),
                        ("发送", speed(up), amount(1), p.alt),
                        (
                            "新增错误 / 丢弃",
                            counts,
                            "本次监测以来".to_owned(),
                            if issues.is_some_and(|v| v != [0; 4]) {
                                p.error
                            } else {
                                p.title
                            },
                        ),
                    ]
                } else {
                    [
                        (
                            "下载",
                            format!("{}/s", fmt_bytes(down)),
                            format!("累计  {}", fmt_bytes(self.traffic.down)),
                            p.active,
                        ),
                        (
                            "上传",
                            format!("{}/s", fmt_bytes(up)),
                            format!("累计  {}", fmt_bytes(self.traffic.up)),
                            p.alt,
                        ),
                        (
                            "活动连接",
                            self.traffic.connections.to_string(),
                            if self.proxy == ProxyState::RestorePending {
                                "系统代理待恢复"
                            } else if self.tun && self.running {
                                "TUN 已开启"
                            } else if self.proxy == ProxyState::On {
                                "系统代理已开启"
                            } else {
                                "系统代理未接管"
                            }
                            .to_string(),
                            p.title,
                        ),
                    ]
                };
                ui.columns(3, |cols| {
                    for (i, (name, val, sub, col)) in items.into_iter().enumerate() {
                        let u = &mut cols[i];
                        u.spacing_mut().item_spacing.y = 4.;
                        u.label(
                            RichText::new(name)
                                .color(if i < 2 { col } else { p.dim })
                                .size(13.),
                        );
                        u.label(RichText::new(val).color(col).size(24.).strong());
                        dim(u, p, sub);
                    }
                });
                chart(ui, p, rates, self.running, adapter.then_some(&self.meter));
                if adapter {
                    ui.collapsing("接口明细", |ui| {
                        dim(
                            ui,
                            p,
                            "仅统计 River 网卡。内核流量与活动连接请查看「连接与日志」。",
                        );
                        if let (Some(total), Some(delta)) =
                            (self.meter.current(), self.meter.increases())
                        {
                            for (i, label) in ["入站错误", "出站错误", "入站丢弃", "出站丢弃"]
                                .into_iter()
                                .enumerate()
                            {
                                ui.label(format!(
                                    "{label}   累计 {}   新增 {}",
                                    total.issues[i], delta[i]
                                ));
                            }
                            dim(
                                ui,
                                p,
                                "网卡更换或计数重置后重算新增值。窗口收起期间的增量在恢复时核对。",
                            );
                        }
                    });
                }
            });
            ui.add_space(4.);
            card(p).show(ui, |ui| {
                ui.set_min_width((width - 42.).max(200.));
                ui.horizontal_wrapped(|ui| {
                    dim(ui, p, "HTTP / SOCKS5");
                    let addr = format!(
                        "{}:{}",
                        if self.lib.allow_lan && !self.tun {
                            "0.0.0.0"
                        } else {
                            "127.0.0.1"
                        },
                        self.lib.port
                    );
                    let copy_addr = format!("127.0.0.1:{}", self.lib.port);
                    ui.label(&addr);
                    if ui
                        .add(Button::new(glyph("\u{e8c8}", 15.).color(p.dim)).frame(false))
                        .on_hover_text("复制本机地址")
                        .clicked()
                    {
                        ui.ctx().copy_text(copy_addr);
                        self.note("已复制本机代理地址", false);
                    }
                    ui.add_space(6.);
                    let mut shell = self.lib.env_shell.min(2);
                    ComboBox::from_id_salt("env_shell")
                        .width(96.)
                        .selected_text(crate::platform::env_shell_label(shell))
                        .show_ui(ui, |ui| {
                            for id in 0..=2u8 {
                                ui.selectable_value(
                                    &mut shell,
                                    id,
                                    crate::platform::env_shell_label(id),
                                );
                            }
                        });
                    if shell != self.lib.env_shell {
                        self.change(|l| l.env_shell = shell);
                    }
                    if ui
                        .add(button("复制终端命令", p, false))
                        .on_hover_text("复制适用于当前终端的 http_proxy / https_proxy / all_proxy 环境变量命令")
                        .clicked()
                    {
                        let cmd = crate::platform::env_command(self.lib.port, shell);
                        ui.ctx().copy_text(cmd);
                        self.note(
                            format!(
                                "已复制 {} 代理命令",
                                crate::platform::env_shell_label(shell)
                            ),
                            false,
                        );
                    }
                    if self.can_flush_cache()
                        && ui
                            .add_enabled(!self.busy, button("清 DNS 缓存", p, false))
                            .on_hover_text("清理 Mihomo 的 Fake-IP 与 DNS 缓存")
                            .clicked()
                    {
                        self.flush_cache();
                    }
                    if self.running
                        && !self.tun
                        && ui
                            .add_enabled(!self.busy, button("WebUI", p, false))
                            .on_hover_text("查看本机 127.0.0.1 控制地址、随机密钥与 Zashboard/MetaCubeXD 连接链接")
                            .clicked()
                    {
                        self.open_webui_info();
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let base = if self.running && self.version.is_empty() {
                            "Mihomo · 版本待确认".into()
                        } else if self.running {
                            if crate::bundle::version_differs(&self.version) {
                                "Mihomo · 版本不一致".into()
                            } else {
                                format!("Mihomo  {}", self.version)
                            }
                        } else if self.lib.use_bundle {
                            "随附 Mihomo · 未启动".into()
                        } else {
                            "自选 Mihomo · 未启动".into()
                        };
                        let text = match (self.running, self.core_memory) {
                            (true, Some(mem)) => format!("{base}  ·  内存 {}", fmt_bytes(mem)),
                            _ => base,
                        };
                        dim(ui, p, text);
                    });
                });
            });
            ui.add_space(4.);
            card(p).show(ui, |ui| {
                ui.set_min_width((width - 42.).max(200.));
                ui.horizontal(|ui| {
                    head(ui, "网络诊断与解锁");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        dim(
                            ui,
                            p,
                            if self.running {
                                "经本机代理按需探测，无后台轮询"
                            } else {
                                "启动内核后可用"
                            },
                        );
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            self.running && !self.web_checking,
                            button(
                                if self.web_checking {
                                    "连通性探测中…"
                                } else {
                                    "网站连通性"
                                },
                                p,
                                false,
                            ),
                        )
                        .on_hover_text("并发检测 Apple / GitHub / Google / YouTube / Cloudflare 连通延迟")
                        .clicked()
                    {
                        self.run_web_checks();
                    }
                    if ui
                        .add_enabled(
                            self.running && !self.exit_ip_checking,
                            button(
                                if self.exit_ip_checking {
                                    "查询出口 IP…"
                                } else {
                                    "出口 IP 检测"
                                },
                                p,
                                false,
                            ),
                        )
                        .on_hover_text("通过当前代理查询公网出口 IP、国家地区与运营商")
                        .clicked()
                    {
                        self.run_exit_ip();
                    }
                    if ui
                        .add_enabled(
                            self.running && !self.unlock_checking,
                            button(
                                if self.unlock_checking {
                                    "解锁探测中…"
                                } else {
                                    "AI / 流媒体解锁"
                                },
                                p,
                                true,
                            ),
                        )
                        .on_hover_text("按需检测 ChatGPT / Claude / Gemini / Netflix / YouTube / Disney+ / Spotify / TikTok")
                        .clicked()
                    {
                        self.run_unlock_checks();
                    }
                    if self.web_checking || self.exit_ip_checking || self.unlock_checking {
                        ui.spinner();
                    }
                });
                if let Some(res) = &self.web_checks {
                    match res {
                        Ok(items) => {
                            ui.horizontal_wrapped(|ui| {
                                for item in items {
                                    let (label, color) = match item.ms {
                                        Some(ms) if item.ok => {
                                            (format!("{} · {} ms", item.name, ms), p.active)
                                        }
                                        _ if item.status > 0 => {
                                            (format!("{} · HTTP {}", item.name, item.status), p.error)
                                        }
                                        _ => (format!("{} · 超时", item.name), p.error),
                                    };
                                    Frame::new()
                                        .fill(p.bg)
                                        .corner_radius(6)
                                        .inner_margin(Margin::symmetric(8, 3))
                                        .show(ui, |ui| {
                                            ui.colored_label(color, label);
                                        });
                                }
                            });
                        }
                        Err(e) => {
                            ui.colored_label(p.error, e);
                        }
                    }
                }
                if let Some(res) = &self.exit_ip {
                    let mut copy_ip: Option<String> = None;
                    match res {
                        Ok(info) => {
                            ui.horizontal_wrapped(|ui| {
                                dim(ui, p, "当前出口");
                                ui.strong(&info.ip);
                                let mut parts = Vec::new();
                                if !info.country.is_empty() {
                                    parts.push(info.country.as_str());
                                }
                                if !info.city.is_empty() {
                                    parts.push(info.city.as_str());
                                }
                                if !info.org.is_empty() {
                                    parts.push(info.org.as_str());
                                }
                                if !parts.is_empty() {
                                    dim(ui, p, parts.join("  ·  "));
                                }
                                if ui.small_button("复制 IP").clicked() {
                                    copy_ip = Some(info.ip.clone());
                                }
                            });
                        }
                        Err(e) => {
                            ui.colored_label(p.error, e);
                        }
                    }
                    if let Some(ip) = copy_ip {
                        ui.ctx().copy_text(ip);
                        self.note("已复制出口 IP", false);
                    }
                }
            });
        });
    }
    fn offline(&mut self, ui: &mut Ui, title: &str, description: &str) {
        let p = self.p;
        card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(70.);
                ui.label(glyph(self.page.info().0, 34.).color(p.active));
                head(ui, title);
                dim(ui, p, description);
                ui.add_space(6.);
                if ui.add(button("管理配置", p, false)).clicked() {
                    self.page = Page::Profiles;
                }
                ui.add_space(70.);
            });
        });
    }
    pub fn nodes(&mut self, ui: &mut Ui) {
        use std::hash::BuildHasher;
        let p = self.p;
        if !self.running {
            self.offline(
                ui,
                "启动内核后查看节点",
                "选择一份含有节点的订阅配置，在右上角启动内核。",
            );
            return;
        }
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.search)
                    .margin(Margin::symmetric(10, 7))
                    .hint_text("搜索节点")
                    .desired_width(175.),
            );
            if ui
                .add_enabled(!self.busy, button("刷新", p, false))
                .clicked()
            {
                self.command(Command::Refresh);
            }
            if ui
                .add(opt("按延迟", p, self.by_latency))
                .on_hover_text("延迟从低到高，未测试和失败的节点排在后面")
                .clicked()
            {
                self.by_latency = !self.by_latency;
            }
            if let Some(batch) = &self.batch {
                if ui
                    .add(button(&batch.progress(), p, false))
                    .on_hover_text("取消剩余测试，当前单项仍会完成")
                    .clicked()
                {
                    self.batch = None;
                }
            } else {
                let ready = !self.busy
                    && self.measuring.is_none()
                    && self.group_measuring.is_none()
                    && self.lib.selected > 0
                    && self.group < self.groups.len();
                if !self.tun {
                    let group_label = if self.group_measuring.is_some() {
                        "并发测速中…"
                    } else {
                        "整组并发测速"
                    };
                    if ui
                        .add_enabled(ready, button(group_label, p, true))
                        .on_hover_text("调用内核 /group/.../delay 并发测试当前分组全部节点")
                        .clicked()
                    {
                        let name = self.groups[self.group].name.clone();
                        self.probe_group(name);
                    }
                }
                if ui
                    .add_enabled(ready, button("逐项测延迟", p, false))
                    .on_hover_text("逐一检测当前筛选结果的延迟，跳过策略组和内置动作")
                    .clicked()
                {
                    let group = &self.groups[self.group];
                    let query = self.search.to_lowercase();
                    let visible: Vec<_> = group
                        .nodes
                        .iter()
                        .filter(|n| query.is_empty() || n.to_lowercase().contains(&query))
                        .collect();
                    let batch =
                        crate::latency::Batch::filtered(&group.name, &visible, &self.groups);
                    if batch.len() == 0 {
                        self.note("当前筛选结果中没有可测试的独立节点", false);
                    } else {
                        self.dialog = Some(Dialog::Batch(batch));
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                dim(ui, p, format!("{} 个策略组", self.groups.len()));
            });
        });
        if self.groups.is_empty() || self.lib.selected == 0 {
            self.offline(
                ui,
                "当前配置没有代理节点",
                "停止内核并导入含有代理节点的配置。",
            );
            return;
        }
        let mut action = None;
        ScrollArea::horizontal()
            .id_salt("group-tabs")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (i, g) in self.groups.iter().enumerate() {
                        let salt = self.delays.hasher().hash_one((i, g.name.as_str()));
                        let tab = ui.push_id(("group-tab", salt), |ui| {
                            ui.add(opt(&g.name, p, self.group == i))
                        });
                        if tab.inner.clicked() {
                            self.group = i;
                            self.search.clear();
                        }
                    }
                });
            });
        let Some(g) = self.groups.get(self.group) else {
            return;
        };
        ui.horizontal(|ui| {
            dim(
                ui,
                p,
                if g.selectable {
                    "当前选择"
                } else {
                    "自动选择"
                },
            );
            cut(ui, &g.now, ui.available_width() - 185., true);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                dim(ui, p, &g.kind)
            });
        });
        let visible = self.node_order.visible(
            self.group,
            &g.nodes,
            &self.search,
            self.by_latency,
            &self.delays,
        );
        let mut probe = None;
        if visible.is_empty() {
            dim(ui, p, "没有匹配的节点");
        }
        let busy = self.busy;
        let count = if ui.available_width() > 870. { 3 } else { 2 };
        ScrollArea::vertical()
            .id_salt((
                "nodes",
                self.group,
                self.delays.hasher().hash_one(self.search.as_str()),
            ))
            .show_rows(ui, 59., visible.len().div_ceil(count), |ui, range| {
                for row in range {
                    ui.columns(count, |cols| {
                        for (index, col) in cols.iter_mut().enumerate() {
                            let Some(name) = visible.get(row * count + index) else {
                                continue;
                            };
                            // Bind both hit targets to the node AND its current cell.
                            // A delay reply can reorder the grid between press and release.
                            // Use the session-local map seed, never a reversible label.
                            let salt = self.delays.hasher().hash_one((
                                g.name.as_str(),
                                name.as_str(),
                                row,
                                index,
                            ));
                            let selected = g.now == *name;
                            let (r, _) = col.allocate_exact_size(
                                vec2(col.available_width(), 57.),
                                Sense::hover(),
                            );
                            let box1 = Rect::from_min_max(r.min, r.max - vec2(81., 0.));
                            let select =
                                col.interact(box1, col.id().with(("select", salt)), Sense::click());
                            let fill = if selected { p.tint } else { p.panel };
                            let border = if selected || select.hovered() {
                                p.active
                            } else {
                                p.line
                            };
                            col.painter().rect(
                                r,
                                10,
                                fill,
                                Stroke::new(1_f32, border),
                                StrokeKind::Inside,
                            );
                            let dot = pos2(r.left() + 18., r.center().y);
                            col.painter().circle_stroke(
                                dot,
                                6.,
                                Stroke::new(1.3_f32, if selected { p.active } else { p.dim }),
                            );
                            if selected {
                                col.painter().circle_filled(dot, 3., p.active);
                            }
                            let tr = Rect::from_min_max(box1.min + vec2(34., 0.), box1.max);
                            col.painter()
                                .with_clip_rect(tr.intersect(col.clip_rect()))
                                .text(
                                    tr.left_center(),
                                    Align2::LEFT_CENTER,
                                    name,
                                    FontId::proportional(14.),
                                    p.title,
                                );
                            if select.on_hover_text(name).clicked()
                                && g.selectable
                                && !busy
                                && !selected
                            {
                                action = Some((g.name.clone(), name.clone()));
                            }
                            let label = if self.measuring.as_ref() == Some(name) {
                                "测试中".into()
                            } else {
                                match self.delays.get(name) {
                                    None => "测延迟".into(),
                                    Some(None) => "失败 · 重试".into(),
                                    Some(Some(ms)) => format!("{ms} ms"),
                                }
                            };
                            let test_area = Rect::from_center_size(
                                pos2(r.right() - 41., r.center().y),
                                vec2(74., 32.),
                            );
                            let measure = col
                                .allocate_new_ui(
                                    UiBuilder::new()
                                        .id_salt(("probe", salt))
                                        .max_rect(test_area)
                                        .layout(Layout::centered_and_justified(Direction::TopDown)),
                                    |ui| {
                                        ui.add(
                                            Button::new(
                                                RichText::new(label).size(12.).color(p.active),
                                            )
                                            .frame(false),
                                        )
                                    },
                                )
                                .inner;
                            if measure
                                .on_hover_text("经此节点访问 www.gstatic.com 测试延迟")
                                .clicked()
                                && self.measuring.is_none()
                                && self.batch.is_none()
                                && !busy
                            {
                                probe = Some(name.clone());
                            }
                        }
                    });
                }
            });
        if let Some((group, node)) = action {
            self.select_node(group, node);
        } else if let Some(name) = probe {
            self.probe(name);
        }
    }

    pub fn profiles_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        let locked = self.busy || self.tun_locked() || self.importing || self.editor.is_some();
        let mut schedule = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!locked, button("添加配置", p, true))
                .clicked()
            {
                self.form = Form::default();
                self.dialog = Some(Dialog::Import);
            }
            if ui
                .add_enabled(!locked, button("从 Clash Verge 导入", p, false))
                .clicked()
            {
                if let Some(dir) = profiles::verge_dir() {
                    self.open_verge(dir.join("profiles.yaml"));
                } else {
                    self.note("找不到原版数据目录，可选择备份索引。", true);
                }
            }
            if ui
                .add_enabled(!locked, button("从原版备份导入", p, false))
                .on_hover_text("选择本地备份中的 profiles.yaml。旁边应有 profiles 文件夹。")
                .clicked()
            {
                if let Some(index) =
                    profiles::pick_with_filter("原版索引 (profiles.yaml)\0profiles.yaml\0\0")
                {
                    self.open_verge(index);
                }
            }
            if ui
                .add_enabled(
                    !self.busy && !self.importing && !self.lib.profiles.is_empty(),
                    button("加密备份", p, false),
                )
                .on_hover_text("另存所有已应用配置，仅限本机同一 Windows 账户恢复")
                .clicked()
            {
                self.dialog = Some(Dialog::ExportBackup);
            }
            if ui
                .add_enabled(!locked, button("恢复备份", p, false))
                .on_hover_text("仅追加配置，不会替换当前配置或切换线路")
                .clicked()
            {
                self.archive(false);
            }
            if self.running
                && !self.tun
                && ui
                    .add_enabled(!self.busy && !self.importing, button("提供者管理", p, false))
                    .on_hover_text("查看内核当前加载的节点与规则提供者并手动刷新")
                    .clicked()
            {
                self.open_providers();
            }
            self.health_button(ui);
        });
        dim(
            ui,
            p,
            if self.tun_locked() {
                "TUN 运行中（v1 / 未启用热重载），停止 TUN 后可切换、更新或导入配置。"
            } else if self.tun_running() {
                "TUN (v2) 运行中：切换内嵌配置或保存扩展后自动热重载，无需停止网卡。"
            } else if self.running {
                "普通代理运行中：切换配置、确认更新或编辑扩展将自动热重载。"
            } else {
                "独立保存至当前 Windows 账户。更新订阅不会覆盖原版文件。"
            },
        );
        let mut action = None;
        ScrollArea::vertical().id_salt("profiles").show(ui, |ui| {
            for idx in (0..=self.lib.profiles.len()).rev() {
                let item = idx.checked_sub(1).map(|i| &self.lib.profiles[i]);
                let name = item.map(|x| x.name.as_str()).unwrap_or("本机直连");
                let selected = self.lib.selected == idx;
                let remote = item.is_some_and(|x| x.url.is_some());
                let sub = if let Some(prof) = item {
                    format!(
                        "{}    ·    {}更新",
                        if remote {
                            "远程订阅"
                        } else {
                            "本地配置"
                        },
                        elapsed(profiles::now().saturating_sub(prof.updated))
                    )
                } else {
                    "内置配置    ·    无代理节点".to_owned()
                };
                let frame = if selected {
                    card(p).stroke(Stroke::new(1_f32, p.active))
                } else {
                    card(p)
                };
                frame.show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let w = ui.available_width() - 260.;
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.;
                            cut(ui, name, w, true);
                            dim(ui, p, sub);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if selected {
                                ui.label(RichText::new("已选用").color(p.active));
                            } else if ui.add_enabled(!locked, button("选用", p, false)).clicked()
                            {
                                action = Some((0, idx));
                            }
                            if remote && ui.add_enabled(!locked && item.is_some_and(|p|p.schedule.pending.is_none()), button("更新", p, false)).clicked()
                            {
                                action = Some((1, idx));
                            }
                            if idx > 0
                                && ui
                                    .add_enabled(
                                        !locked,
                                        Button::new(glyph("\u{e74d}", 16.).color(p.dim))
                                            .frame(false),
                                    )
                                    .on_hover_text("移除副本")
                                    .clicked()
                            {
                                action = Some((2, idx));
                            }
                            if ui
                                .add_enabled(
                                    !self.busy && !self.importing,
                                    button("运行配置", p, false),
                                )
                                .on_hover_text("只读查看最终交给 Mihomo 的规范化 YAML（默认脱敏）")
                                .clicked()
                            {
                                action = Some((8, idx));
                            }
                        });
                    });
                    if let Some(prof)=item {
                        ui.push_id(("profile-detail",idx),|ui|{
                            ui.horizontal_wrapped(|ui|{
                                if ui.add_enabled(!locked,button("配置扩展",p,false)).clicked() {
                                    action=Some((3,idx));
                                }
                                if ui.add_enabled(!self.busy && !self.importing && self.editor.is_none(),button("保留副本",p,false))
                                    .on_hover_text("保存当前内容和前置规则，不带订阅更新地址、脚本和定时下载，不切换当前配置。").clicked() {
                                    action=Some((4,idx));
                                }
                                if ui.add_enabled(!locked, button("生成离线副本",p,false)).on_hover_text("用你选择的本地文件替代远程提供者，另存为独立配置").clicked(){action=Some((5,idx));}
                                if ui.add_enabled(!self.busy&&!self.importing&&self.editor.is_none(),button("单独备份",p,false)).on_hover_text("仅加密备份这一份配置，可在本机同一 Windows 账户恢复").clicked(){action=Some((6,idx));}
                                if crate::manual_update::entry(ui,p,prof,locked || self.dialog.is_some()) {
                                    action=Some((7,idx));
                                }
                                if prof.enhancement.has_script(){ui.colored_label(p.error,"脚本已停用，请解除后保存");}
                                else if prof.enhancement.active(){ui.colored_label(p.active,"扩展已启用");}
                                else if !prof.snapshots.is_empty(){dim(ui,p,format!("已存 {} 项扩展草稿，尚未启用",prof.snapshots.len()));}
                                else {dim(ui,p,"YAML 合并与变更审查");}
                            });
                            if let Some(info)=&prof.usage {dim(ui,p,crate::fetchinfo::display(info));}
                            if !prof.choices.is_empty(){
                                dim(ui,p,format!("已记住 {} 条节点选择，启动时仅恢复有效的手选组",prof.choices.len()));
                            }
                            if let Some(a)=crate::manual_update::schedule(ui,p,prof,locked || self.dialog.is_some()) {
                                schedule=Some((idx-1,a));
                            }
                        });
                    }
                });
            }
        });
        if let Some((i, a)) = schedule {
            self.apply_schedule(i, a);
        }
        if let Some((act, idx)) = action {
            match act {
                0 => {
                    self.select_profile(idx);
                }
                1 => {
                    let item = &self.lib.profiles[idx - 1];
                    self.fetch(
                        Some(idx - 1),
                        item.name.clone(),
                        Source::Url(item.url.clone().unwrap(), item.refresh.for_download()),
                    );
                }
                3 => self.open_editor(idx - 1, false),
                4 => match self.lib.profiles[idx - 1].backup_copy() {
                    Ok(item) => {
                        if self.change(|lib| lib.profiles.push(item)) {
                            self.note("本机副本已保存，当前配置未切换。", false);
                        }
                    }
                    Err(e) => self.note(e.to_string(), true),
                },
                5 => match crate::local_copy::Plan::new(&self.lib.profiles[idx - 1]) {
                    Ok(plan) => self.dialog = Some(Dialog::Offline(Box::new(plan))),
                    Err(_) => self.note("请检查已保存的配置、扩展和提供者格式，未生成副本", true),
                },
                6 => self.dialog = Some(Dialog::ExportOne(idx - 1)),
                7 => self.choose_file_update(idx - 1),
                8 => self.open_runtime_yaml(idx, false),
                _ => self.dialog = Some(Dialog::Remove(idx - 1)),
            }
        }
    }
    pub fn rules_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        let mut remove = None;
        let tun_locked = self.tun_locked();
        let tun_running = self.tun_running();
        let rules_locked = self.busy || tun_locked || self.importing;
        if let Some(profile) = self.lib.selected_profile() {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!rules_locked, button("添加前置规则", p, false))
                    .clicked()
                {
                    self.rule_text.clear();
                    self.rule_target = "DIRECT".into();
                    self.rule_kind = 0;
                    self.form.error.clear();
                    self.dialog = Some(Dialog::NewRule);
                }
                dim(
                    ui,
                    p,
                    if tun_locked {
                        "停止 TUN 后可编辑，按从上到下的顺序生效。"
                    } else if tun_running {
                        "TUN (v2) 运行中，增删前置规则后自动热重载。"
                    } else if self.running {
                        "优先于订阅规则生效，增删后自动热重载。"
                    } else {
                        "优先于订阅规则生效，仅应用到当前配置。"
                    },
                );
            });
            if !profile.overrides.is_empty() {
                ScrollArea::vertical()
                    .id_salt("overrides")
                    .max_height(120.)
                    .show(ui, |ui| {
                        for (i, rule) in profile.overrides.iter().enumerate() {
                            ui.horizontal(|ui| {
                                cut(ui, rule, ui.available_width() - 100., false);
                                if ui
                                    .add_enabled(!rules_locked, Button::new("移除"))
                                    .clicked()
                                {
                                    remove = Some(i)
                                }
                            });
                        }
                    });
            }
        }
        if let Some(i) = remove {
            self.dialog = Some(Dialog::RemoveRule(i));
        }
        if !self.running {
            self.offline(
                ui,
                "内核尚未启动",
                "运行后可查看 Mihomo 实际加载的规则与匹配顺序。",
            );
            return;
        }
        let mut request_rules = matches!(self.rules, RuleView::Unloaded) && !self.busy;
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .margin(Margin::symmetric(10, 7))
                    .hint_text("搜索类型、内容或策略")
                    .desired_width(235.),
            );
            if ui
                .add_enabled(!self.busy, button("刷新", p, false))
                .clicked()
            {
                request_rules = true;
            }
            if !self.tun
                && ui
                    .add_enabled(!self.busy && !self.importing, button("提供者管理", p, false))
                    .on_hover_text("查看并手动更新规则/节点提供者")
                    .clicked()
            {
                self.open_providers();
            }
        });
        if request_rules {
            self.command(Command::LoadRules);
            self.rules = if self.busy {
                RuleView::Loading
            } else {
                RuleView::Failed
            };
        }
        let RuleView::Ready(rules) = &self.rules else {
            dim(
                ui,
                p,
                if matches!(self.rules, RuleView::Failed) {
                    "规则加载失败，可点击刷新重试。"
                } else {
                    "正在读取内核规则…"
                },
            );
            return;
        };
        let query = self.filter.trim().to_lowercase();
        // Scrolling an unfiltered list requires only the visible rows.
        let hits = (!query.is_empty()).then(|| {
            rules
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    [&r.kind, &r.payload, &r.proxy]
                        .iter()
                        .any(|x| x.to_lowercase().contains(&query))
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        });
        let count = hits.as_ref().map_or(rules.len(), Vec::len);
        dim(ui, p, format!("已匹配 {} / {} 条规则", count, rules.len()));
        let w = ui.available_width();
        let line = |ui: &mut Ui, n: &str, k: &str, v: &str, t: &str| {
            ui.horizontal(|ui| {
                ui.add_sized([48., 25.], Label::new(RichText::new(n).color(p.dim)));
                cut(ui, k, (w - 95.) * 0.23, false);
                cut(ui, v, (w - 95.) * 0.47, false);
                cut(ui, t, (w - 95.) * 0.30, false);
            });
        };
        line(ui, "顺序", "类型", "内容", "策略");
        ui.separator();
        ScrollArea::vertical()
            .id_salt(("rules", &self.filter))
            .show_rows(ui, 32., count, |ui, range| {
                for j in range {
                    let i = hits.as_ref().map_or(j, |indices| indices[j]);
                    let r = &rules[i];
                    line(ui, &(i + 1).to_string(), &r.kind, &r.payload, &r.proxy);
                }
            });
    }
    pub fn settings(&mut self, ui: &mut Ui) {
        let p = self.p;
        ScrollArea::vertical().id_salt("settings").show(ui, |ui| {
            self.release_panel(ui, true);
            let locked = self.running || self.busy;
            // Keep the saved endpoint identical to the running listener. A
            // failed replacement must never publish an unverified port.
            let port_locked = locked;
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui|{
                    head(ui, "Mihomo 内核");
                    ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                        if ui.add_enabled(!self.importing && !self.busy,button("离线自检",p,false))
                            .on_hover_text("分别检查普通代理和按需服务。不会访问自选内核、启动程序或修改网络。").clicked(){
                            self.check_independence();
                        }
                    });
                });
                let expected = crate::core_pin::EXPECTED_VERSION;
                if self.running && crate::bundle::version_differs(&self.version) {
                    ui.colored_label(p.error, format!("运行内核报告的版本与随附预期 v{expected} 不同，请在维护时核对两个副本。"));
                } else {
                    dim(ui, p, format!("随附内核预期 v{expected}。服务副本独立维护，未核验其文件哈希。"));
                }
                if let Some(last)=&self.check{
                    ui.label(egui::RichText::new(last.summary).strong());
                    ui.collapsing("查看上次静态检查详情",|ui|{
                        for line in &last.details{dim(ui,p,line.as_str());}
                    });
                    ui.add_space(5.);
                }
                dim(
                    ui,
                    p,
                    if self.lib.use_bundle {"使用随附的 Mihomo。移动程序时请保留同目录的 runtime 文件夹。"} else {"自选内核必须与随附版本的 SHA-256 一致。TUN 需要恢复随附内核。"},
                );
                ui.horizontal(|ui| {
                    cut(
                        ui,
                        &self.lib.exe.to_string_lossy(),
                        ui.available_width() - 125.,
                        false,
                    );
                    if ui
                        .add_enabled(!locked, button("更换内核", p, false))
                        .clicked()
                    {
                        if let Some(path) = profiles::pick_file(true) {
                            self.dialog = Some(Dialog::ChooseCore(path));
                        }
                    }
                });
                if !self.lib.use_bundle {
                    self.restore_core_button(ui);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("混合端口");
                    ui.add_enabled(
                        !port_locked,
                        TextEdit::singleline(&mut self.port)
                            .margin(Margin::symmetric(8, 7))
                            .desired_width(76.)
                            .char_limit(5),
                    );
                    if ui
                        .add_enabled(!port_locked, button("保存端口", p, false))
                        .clicked()
                    {
                        if let Ok(port @ 1..=65535) = self.port.parse::<u16>() {
                            if self.change(|l| l.port = port) {
                                self.note("已保存混合端口", false);
                            }
                        } else {
                            self.note("端口必须是 1 至 65535 之间的整数", true);
                        }
                    }
                    dim(
                        ui,
                        p,
                        if self.lib.allow_lan {
                            "监听 0.0.0.0（局域网可达，控制器仍限 127.0.0.1）"
                        } else {
                            "仅监听 127.0.0.1"
                        },
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("允许局域网连接（Allow LAN）");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(!port_locked, |ui| {
                            if switch(ui, p, self.lib.allow_lan).clicked() {
                                let next = !self.lib.allow_lan;
                                if self.change(|l| l.allow_lan = next) {
                                    self.note("已保存局域网设置，下次启动普通代理时生效。", false);
                                }
                            }
                        });
                    });
                });
                dim(
                    ui,
                    p,
                    "请先停止内核再修改端口或局域网设置。仅普通代理可开放局域网连接，控制接口与 TUN 始终限于本机。",
                );
                ui.separator();
                ui.label("延迟测试地址与超时（毫秒）");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.latency_url_draft)
                            .margin(Margin::symmetric(8, 6))
                            .desired_width(290.)
                            .hint_text(crate::api::DEFAULT_LATENCY_URL),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.latency_timeout_draft)
                            .margin(Margin::symmetric(8, 6))
                            .desired_width(72.)
                            .char_limit(5),
                    );
                    if ui.add(button("保存测速设置", p, false)).clicked() {
                        let url_trimmed = self.latency_url_draft.trim().to_owned();
                        let url_ok = url_trimmed.is_empty()
                            || crate::profiles::valid_latency_url(&url_trimmed);
                        let ms = self
                            .latency_timeout_draft
                            .trim()
                            .parse::<u32>()
                            .ok()
                            .filter(|v| (1000..=15000).contains(v));
                        if !url_ok {
                            self.note("测速地址须为有效的 HTTP(S) URL，或留空使用默认值。", true);
                        } else if let Some(timeout) = ms {
                            if self.change(|l| {
                                l.latency_url = url_trimmed.clone();
                                l.latency_timeout_ms = timeout;
                            }) {
                                self.latency_url_draft = url_trimmed;
                                self.latency_timeout_draft = timeout.to_string();
                                self.note("已保存测速地址与超时设置。", false);
                            }
                        } else {
                            self.note("测速超时必须是 1000 至 15000 之间的毫秒数。", true);
                        }
                    }
                    if ui.add(button("恢复默认", p, false)).clicked()
                        && self.change(|l| {
                            l.latency_url.clear();
                            l.latency_timeout_ms = 0;
                        })
                    {
                        self.latency_url_draft.clear();
                        self.latency_timeout_draft = "5000".into();
                        self.note("已恢复默认测速设置。", false);
                    }
                });
                dim(
                    ui,
                    p,
                    "留空默认使用 gstatic generate_204（5000 ms）；对普通代理的单项与整组并发测速立即生效。",
                );
            });
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                head(ui, "系统代理、缓存与 UWP");
                ui.horizontal(|ui| {
                    ui.label("系统代理启用默认内网绕过列表");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.use_default_bypass).clicked()
                            && self.change(|l| l.use_default_bypass = !l.use_default_bypass)
                        {
                            self.sync_proxy_policy(true);
                            self.note("已更新系统代理绕过策略。", false);
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    "接管系统代理时自动写入 ProxyOverride（跳过 localhost / 127.* / 10.* / 172.16-31.* / 192.168.* / <local>），关闭或退出时完整还原原值。",
                );
                ui.label("自定义绕过地址（分号、逗号或换行分隔）");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.bypass_draft)
                            .margin(Margin::symmetric(8, 6))
                            .desired_width(340.)
                            .hint_text("例如 *.company.local;*.lan;192.168.50.*"),
                    );
                    if ui.add(button("保存绕过", p, false)).clicked() {
                        let next = self.bypass_draft.trim().to_owned();
                        if next.len() > 2048 || next.contains('"') {
                            self.note("自定义绕过列表过长或含非法引号。", true);
                        } else if self.change(|l| l.custom_bypass = next.clone()) {
                            self.bypass_draft = next;
                            self.sync_proxy_policy(true);
                            self.note("已保存自定义绕过列表。", false);
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("代理守卫（Proxy Guard）");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.proxy_guard).clicked()
                            && self.change(|l| l.proxy_guard = !l.proxy_guard)
                        {
                            self.sync_proxy_policy(false);
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    "接管期间，前台和托盘每 10 秒核对一次。仅在地址和绕过列表未变、只有开关被关闭时恢复。遇到 PAC、读取异常或其他改动时避让。",
                );
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(self.can_flush_cache(), button("清理 Fake-IP / DNS 缓存", p, false))
                        .on_hover_text("普通代理及 v2 TUN 运行中可用，立即清理 Mihomo Fake-IP 池与 DNS 缓存。")
                        .clicked()
                    {
                        self.flush_cache();
                    }
                    if ui
                        .add(button("查看 UWP 回环豁免列表", p, false))
                        .on_hover_text("只读调用 CheckNetIsolation.exe 读取当前已放行的 UWP 应用，无需管理员权限。")
                        .clicked()
                    {
                        self.uwp_exempt = Some(crate::platform::uwp_loopback_list());
                    }
                    if ui
                        .add(button("复制 UWP 一键放行命令", p, false))
                        .on_hover_text("复制管理员 PowerShell 放行命令到剪贴板（River 自身不申请提权）。")
                        .clicked()
                    {
                        ui.ctx()
                            .copy_text(crate::platform::uwp_exempt_all_command().to_owned());
                        self.note("已复制 UWP 回环放行命令，可在管理员 PowerShell 中按需执行。", false);
                    }
                });
                if let Some(uwp) = &self.uwp_exempt {
                    match uwp {
                        Ok(list) => {
                            dim(ui, p, format!("当前已放行 {} 个 UWP 应用容器。", list.len()));
                            if !list.is_empty() {
                                ui.collapsing("展开已放行 UWP 列表", |ui| {
                                    ScrollArea::vertical().max_height(110.).show(ui, |ui| {
                                        for item in list {
                                            dim(ui, p, item);
                                        }
                                    });
                                });
                            }
                        }
                        Err(e) => {
                            ui.colored_label(p.error, e);
                        }
                    }
                }
            });
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                head(ui, "窗口与托盘");
                ui.horizontal(|ui| {
                    ui.label("关闭窗口时最小化到托盘");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(self.tray.is_some(), |ui| {
                            if switch(ui, p, self.lib.hide_on_close).clicked() {
                                self.change(|l| l.hide_on_close = !l.hide_on_close);
                            }
                        });
                    });
                });
                if self.tray.is_some() {
                    dim(ui, p, if self.lib.hide_on_close {
                        "关闭窗口会收至托盘，最小化会留在任务栏。点击托盘图标可恢复窗口。"
                    } else {
                        "关闭窗口会最小化到任务栏。"
                    });
                    dim(ui, p, "收起后内核继续运行。要退出 River，请使用托盘菜单。");
                } else {
                    dim(ui, p, "托盘暂不可用。关闭窗口会最小化到任务栏，内核继续运行。");
                    if ui.add_enabled(!self.running && !locked, egui::Button::new("退出 River（请先停止内核）")).clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("深色外观");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.dark).clicked() {
                            self.theme(ui.ctx());
                        }
                    });
                });
                self.preferences_ui(ui,locked || self.importing || self.editor.is_some());
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("开机自动启动");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.autostart).clicked() {
                            self.toggle_autostart();
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    "仅写入当前 Windows 用户的登录启动项（HKCU\\...\\Run），无需管理员权限。",
                );
                if self.autostart {
                    ui.horizontal(|ui| {
                        ui.label("联网后自动开启 TUN");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if switch(ui, p, self.login_tun_enabled).clicked() {
                                self.toggle_login_tun();
                            }
                        });
                    });
                    dim(ui, p, "登录后等 Windows 报告互联网稳定，再用所选配置尝试一次。需已授权的 RiverTun，会接管路由和 DNS。手动打开不触发。");
                }
                let cleanup = self.tray.as_ref().and_then(|t| t.shutdown_cleanup());
                ui.horizontal(|ui| {
                    ui.label("关机时自动清理内核");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(cleanup.is_some(), |ui| {
                            if switch(ui, p, cleanup.unwrap_or(false)).clicked() {
                                if let (Some(tray), Some(on)) = (self.tray.as_mut(), cleanup) {
                                    if let Err(error) = tray.set_shutdown_cleanup(!on) {
                                        self.note(error, true);
                                    }
                                }
                            }
                        });
                    });
                });
                dim(ui, p, if cleanup.is_some() {
                    "确认关机或重启后，优先停止 River 自己的内核并等待 TUN 网卡释放，最多约 4 秒。关闭后保留常规退出清理。"
                } else {
                    "关机通知暂不可用，仍可手动停止内核。"
                });
                ui.horizontal(|ui| {
                    ui.label("启动时静默收至托盘");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(self.tray.is_some(), |ui| {
                            if switch(ui, p, self.lib.silent_start).clicked() {
                                self.toggle_silent_start();
                            }
                        });
                    });
                });
                dim(
                    ui,
                    p,
                    "开启后启动 River 不弹出主窗口，直接驻留托盘（托盘不可用时自动显示窗口）。",
                );
                ui.horizontal(|ui| {
                    ui.label("启动时自动开启普通代理");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.auto_start_core).clicked() {
                            self.change(|l| l.auto_start_core = !l.auto_start_core);
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    if self.login_tun_enabled {
                        "登录自动 TUN 优先，普通代理仅在手动打开时按此设置启动。"
                    } else {
                        "仅在已选用有效配置时自动启动普通代理，不会自动拉起 TUN 服务。"
                    },
                );
                {
                    use crate::platform::SchemeState::*;
                    let (label, explanation) = match self.clash_scheme {
                        Free => (Some("关联两项"), "两项均空闲。关联后仅预填订阅，需手动确认。"),
                        Owned => (Some("解除关联"), "两项均由当前 River 处理。导入前需手动确认。"),
                        Partial => (Some("仅解除本程序关联"), "当前 River 只持有一项，另一项保持原状。"),
                        Conflict => (None, "协议已被占用，保留现有关联。"),
                        Unknown => (None, "无法核实协议归属，暂停更改。"),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label("订阅导入 · clash:// 和 clash-verge://");
                        if let Some(label) = label {
                            if ui.add(button(label, p, false)).clicked() {
                                self.toggle_clash_scheme();
                            }
                        }
                        if ui.add(button("刷新状态", p, false)).clicked() {
                            self.clash_scheme = crate::platform::clash_scheme_state();
                        }
                    });
                    dim(ui, p, explanation);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("切换节点时自动断开旧连接");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.auto_close_connections).clicked() {
                            self.change(|l| l.auto_close_connections = !l.auto_close_connections);
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    "普通代理模式下切换节点或热重载后立即清理旧连接，避免长连接继续沿用旧线路。",
                );
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("全局快捷键");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(self.tray.is_some(), |ui| {
                            if switch(ui, p, self.lib.global_hotkeys).clicked() {
                                self.toggle_global_hotkeys();
                            }
                        });
                    });
                });
                dim(
                    ui,
                    p,
                    "窗口前台与收起至托盘时均可用，不占用后台轮询。",
                );
                ui.collapsing("查看快捷键列表", |ui| {
                    for item in &self.hotkey_statuses {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(item.shortcut).strong());
                            ui.add_space(8.);
                            ui.label(item.label);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let (state, color) = if !self.lib.global_hotkeys {
                                    ("未启用", p.dim)
                                } else if item.registered {
                                    ("已生效", p.active)
                                } else {
                                    ("已被占用", p.error)
                                };
                                ui.colored_label(color, state);
                            });
                        });
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("TUN 概览使用网卡计数");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui,p,!self.lib.core_on_tun_home).clicked(){
                            self.change(|lib|lib.core_on_tun_home=!lib.core_on_tun_home);
                        }
                    });
                });
                dim(ui,p,"开启时直接读取 River 网卡的收发、错误与丢弃。关闭后显示内核流量和连接数。");
            });
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let ready = crate::tunnel::available();
                head(ui, "TUN 按需服务");
                dim(
                    ui,
                    p,
                    if ready {
                        "已找到 RiverTun。支持 v1 兼容授权与 v2 增强授权（热重载 / 诊断 / 缓存 / 内存）。手动停止时会等待网卡释放。"
                    } else {
                        "未找到可用的 RiverTun。TUN 需要已授权的服务，普通代理可独立运行。"
                    },
                );
                if self.tun_running() {
                    let c = self.tun_caps;
                    let summary = if c.reload || c.close_all || c.memory || c.diagnostics {
                        let mut tags = Vec::new();
                        if c.reload {
                            tags.push("热重载");
                        }
                        if c.diagnostics {
                            tags.push("连接/日志诊断");
                        }
                        if c.close_all {
                            tags.push("断开全部");
                        }
                        if c.flush_cache {
                            tags.push("清缓存");
                        }
                        if c.memory {
                            tags.push("内存监测");
                        }
                        format!("当前会话：RiverTun v2 增强模式（{}）", tags.join(" · "))
                    } else {
                        "当前会话：RiverTun v1 基础模式（向后兼容旧服务/旧授权）".into()
                    };
                    ui.colored_label(p.active, summary);
                }
                dim(
                    ui,
                    p,
                    "桌面端只读核验。服务版本和 v2 授权需分别确认。请保留启动与网卡释放修复，勿用旧版服务覆盖。授权变更需等下次启动服务才会生效。",
                );
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(self.can_read_tun_status(), button("检查 TUN 状态", p, false))
                        .on_hover_text(
                            "查看 Meta 和 River 网卡、服务状态与上次退出码，不更改设备、服务或授权。",
                        )
                        .clicked()
                    {
                        self.read_tun_status();
                    }
                    if ui
                        .add(button("读取授权详情", p, false))
                        .on_hover_text("只读解析 C:\\Program Files\\RiverTun\\approval.json，不启动服务。")
                        .clicked()
                    {
                        self.grant_info = Some(
                            crate::tunnel::inspect_grant().map_err(|e| format!("未能读取授权：{e}")),
                        );
                    }
                    if ui
                        .add(button("复制只读核验命令", p, false))
                        .on_hover_text("在 PowerShell 查看服务状态和程序 SHA-256。不会切换服务或读取授权内容。")
                        .clicked()
                    {
                        ui.ctx().copy_text(
                            r"Get-Service -Name RiverTun | Select-Object Name, Status
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Program Files\RiverTun\RiverTun.exe'".to_owned(),
                        );
                        self.note("已复制只读核验命令，未执行。", false);
                    }
                });
                if let Some(info) = &self.grant_info {
                    match info {
                        Ok(g) => {
                            let mode = if g.protocol >= 2 { "v2 增强" } else { "v1 基础" };
                            dim(
                                ui,
                                p,
                                format!(
                                    "当前授权：{mode}  ·  端口 {}  ·  主配置 {}…  ·  热重载:{}  ·  诊断:{}  ·  附加哈希 {} 条",
                                    g.port,
                                    g.profile_prefix,
                                    if g.allow_reload { "开" } else { "关" },
                                    if g.allow_diagnostics { "开" } else { "关" },
                                    g.allow_profiles_count
                                ),
                            );
                        }
                        Err(e) => {
                            ui.colored_label(p.error, e);
                        }
                    }
                }
                if let Some(issue) = self.last_tun_issue {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(p.error, format!("上次启动 TUN 失败。{issue}"));
                        if ui.small_button("知道了").clicked() {
                            if self.login_check_issue == Some(issue) { self.login_check_issue = None; }
                            self.last_tun_issue = None;
                        }
                    });
                }
                if let Some(issue) = self.login_check_issue.filter(|s| Some(*s) != self.last_tun_issue) {
                    ui.horizontal_wrapped(|ui| {
                        dim(ui, p, format!("登录时的预检记录（当时未启动 TUN）  {issue}"));
                        if ui.small_button("收起记录").clicked() {
                            self.login_check_issue = None;
                        }
                    });
                }
            });
            card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                head(ui, crate::release_update::LABEL);
                ui.horizontal(|ui| {
                    ui.label("配置变更时自动加密备份");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if switch(ui, p, self.lib.auto_backup_on_change).clicked() {
                            self.change(|l| l.auto_backup_on_change = !l.auto_backup_on_change);
                        }
                    });
                });
                dim(
                    ui,
                    p,
                    "导入、删除配置或保存扩展/前置规则时自动备份至数据目录下的 auto-backups（仅保留最近 5 份，DPAPI 加密）。",
                );
                ui.separator();
                dim(ui, p, format!("数据目录    {}", self.dir.display()));
                dim(
                    ui,
                    p,
                    "订阅与配置库使用 Windows DPAPI 加密。内核缓存和地理数据库独立存放。",
                );
            });
        });
    }
}
impl River {
    fn open_verge(&mut self, index: std::path::PathBuf) {
        if self.importing || self.busy || self.tun_running() || self.editor.is_some() {
            return;
        }
        self.importing = true;
        let wake = self.wake.clone();
        let tx = self.worker.events.clone();
        if std::thread::Builder::new()
            .name("River migration".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(|| profiles::read_index(&index))
                    .map_err(|_| "读取索引失败，未改动任何配置".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()));
                let _ = tx.send(crate::worker::Event::Catalog(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.note("无法启动索引读取", true);
        }
    }
    fn import_form(&mut self, ui: &mut Ui) {
        let p = self.p;
        let allow_pick = self.allow_selected_files();
        let form = &mut self.form;
        let mut submit = false;
        let mut pick_providers = false;
        let mut cancel = false;
        head(
            ui,
            if form.tab == 3 {
                "从 Clash Verge 复制配置"
            } else {
                "添加配置"
            },
        );
        ui.add_enabled_ui(!self.importing,|ui|{
            if form.tab!=3{
                ui.horizontal(|ui|{
                    for (id,t) in ["订阅地址","本地文件","粘贴文本"].iter().enumerate(){
                        if ui.add(opt(t,p,form.tab==id as u8)).clicked(){form.tab=id as u8;form.error.clear();}
                    }
                });
            }
            ui.add_space(2.);
            match form.tab{
                0=>{
                    ui.label("HTTPS 订阅地址");
                    ui.add(TextEdit::singleline(&mut form.url).margin(Margin::symmetric(10,7)).desired_width(f32::INFINITY).password(true).hint_text("https://…"));
                    dim(ui,p,"导入时连接订阅服务器。支持 Mihomo YAML 和常见节点链接列表。");
                }
                1=>{
                    ui.horizontal(|ui|{
                        if ui.add(button("选择文件",p,false)).clicked(){
                            if let Some(file)=profiles::pick_file(false){
                                if form.name.is_empty(){form.name=file.file_stem().unwrap_or_default().to_string_lossy().to_string();}
                                form.file=Some(file);
                            }
                        }
                        cut(ui,&form.file.as_ref().and_then(|f|f.file_name()).unwrap_or_default().to_string_lossy(),320.,false);
                    });
                    dim(ui,p,"支持 YAML、节点链接及 Base64 列表。仅打开可信本地文件，文件型提供者会读取同目录或子目录内的引用文件。");
                    dim(ui,p,"含本地 MRS 请用「手选提供者」。逐项选择所有外部文件，最后仅追加离线副本。");
                }
                2=>{
                    ScrollArea::vertical().max_height(145.).show(ui,|ui|{
                        ui.add(TextEdit::multiline(&mut form.yaml).desired_width(f32::INFINITY).desired_rows(6).font(TextStyle::Monospace).hint_text("proxies:\n  - name: …"));
                    });
                }
                _=>{
                    if form.originals.len()>1{
                        ui.horizontal_wrapped(|ui|{
                            for (all,text) in [(false,"单份导入"),(true,"批量追加")] {
                                if ui.add(opt(text,p,form.migrate_all==all)).clicked() && form.migrate_all!=all {
                                    form.migrate_all=all;
                                    form.error.clear();
                                    form.include_extensions=false;
                                    form.include_choices=false;
                                    form.include_updates=false;
                                }
                            }
                        });
                    }
                    if !form.migrate_all {
                    let old=form.original;
                    ComboBox::from_id_salt("original").width(400.).selected_text(&form.originals[old].name).show_ui(ui,|ui|{
                        for (i,item) in form.originals.iter().enumerate(){ui.selectable_value(&mut form.original,i,&item.name);}
                    });
                    if old!=form.original{form.name=form.originals[form.original].name.clone();form.include_extensions=false;form.include_choices=false;form.include_updates=false;}
                    } else {
                        ui.label(format!("预览索引中的 {} 份配置，确认后追加，不会切换。",form.originals.len()));
                    }
                    dim(ui,p,"复制配置和可用的 HTTPS 更新地址。本地配置会读取同目录内的文件提供者。");
                    if form.skipped_files>0 || form.local_only>0 {
                        dim(ui,p,format!("索引中跳过 {} 个缺失或不合规文件。{} 条远程配置只能作为本地副本导入。",form.skipped_files,form.local_only));
                    }
                    if !form.migrate_all && !form.originals[form.original].local && form.originals[form.original].url.is_none() {
                        dim(ui,p,"这条配置没有可用的 HTTPS 更新地址。");
                    }
                    let count=if form.migrate_all {form.originals.iter().map(|item| item.choices.len()).sum()}else{form.originals[form.original].choices.len()};
                    if count>0 {
                        ui.checkbox(&mut form.include_choices,format!("导入节点选择（{count} 条）")).on_hover_text("仅在启动此配置时恢复仍然有效的手选组。自动策略保持原样。");
                    }
                    let items=if form.migrate_all {form.originals.as_slice()}else{std::slice::from_ref(&form.originals[form.original])};
                    let agents=items.iter().filter(|i|i.refresh.has_agent()).count();
                    let intervals=items.iter().filter(|i|i.refresh.minutes().is_some()).count();
                    if agents+intervals>0 {
                        ui.checkbox(&mut form.include_updates,format!("保留更新设置（{agents} 个 User-Agent，{intervals} 个建议间隔）"));
                        dim(ui,p,"更新时会向对应订阅站发送已选标识。定时下载仍关闭。");
                    }
                    if items.iter().any(|item|item.review_update) {
                        ui.colored_label(p.error,"部分更新设置需核对。不会带入代理选项、证书例外及无效参数。");
                    }
                    ui.checkbox(&mut form.include_extensions,"同时保存关联的 YAML 和脚本草稿");
                    dim(ui,p,"勾选后可使用「配置扩展 → 载入已存草稿」。脚本仅保留草稿，不能用于启动。");
                }
            }
            if !form.migrate_all {
            ui.label("配置名称");
            ui.add(TextEdit::singleline(&mut form.name).margin(Margin::symmetric(10,7)).char_limit(64).hint_text("例如  工作线路").desired_width(f32::INFINITY));
            }
            if !form.error.is_empty(){ui.colored_label(p.error,&form.error);}
            ui.add_space(3.);
            ui.horizontal(|ui|{
                cancel=ui.add(button("取消",p,false)).clicked();
                submit=ui.add(button(if form.migrate_all{"预览全部"}else{"读取并核对"},p,true)).clicked();
                if form.tab == 1 {
                    pick_providers = ui.add_enabled(allow_pick && form.file.is_some(),
                        button("手选提供者", p, false)).clicked();
                }
            });
        });
        if self.importing {
            ui.horizontal(|ui| {
                ui.spinner();
                dim(ui, p, "正在读取并检查配置…");
            });
        }
        if cancel {
            self.dialog = None;
            self.form = Form::default();
            return;
        }
        if pick_providers {
            self.select_providers();
            return;
        }
        if submit {
            if form.tab == 3 && form.migrate_all {
                self.preview_migration();
                return;
            }
            if form.name.trim().is_empty() {
                form.error = "请填写配置名称".into();
                return;
            }
            let src = match form.tab {
                0 => Source::Url(form.url.clone(), None),
                1 => {
                    if let Some(path) = form.file.clone() {
                        Source::File(path)
                    } else {
                        form.error = "请选择配置文件".into();
                        return;
                    }
                }
                2 => Source::Text(form.yaml.clone()),
                _ => {
                    let mut item = form.originals[form.original].clone();
                    if !form.include_choices {
                        item.choices = Default::default();
                    }
                    if !form.include_updates {
                        item.refresh = Default::default();
                    }
                    item.include_extensions = form.include_extensions;
                    Source::Verge(item)
                }
            };
            let name = form.name.clone();
            self.fetch(None, name, src);
        }
    }
    fn add_rule(&mut self, ui: &mut Ui) {
        let p = self.p;
        head(ui, "添加前置规则");
        ComboBox::from_id_salt("kind")
            .width(240.)
            .selected_text(TYPES[self.rule_kind])
            .show_ui(ui, |ui| {
                for (i, t) in TYPES.iter().enumerate() {
                    ui.selectable_value(&mut self.rule_kind, i, *t);
                }
            });
        ui.label("匹配内容");
        ui.add(
            TextEdit::singleline(&mut self.rule_text)
                .hint_text(
                    [
                        "example.org",
                        "example.org",
                        "example",
                        "10.0.0.0/8",
                        "example.exe",
                    ][self.rule_kind],
                )
                .desired_width(f32::INFINITY),
        );
        ui.label("目标策略");
        ui.add(
            TextEdit::singleline(&mut self.rule_target)
                .hint_text("DIRECT、REJECT 或配置中的策略组名称")
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            for s in ["DIRECT", "REJECT"] {
                if ui.small_button(s).clicked() {
                    self.rule_target = s.into();
                }
            }
        });
        dim(ui, p, "新规则置顶。策略组名称须与订阅中的名称完全一致。");
        if !self.form.error.is_empty() {
            ui.colored_label(p.error, &self.form.error);
        }
        ui.horizontal(|ui| {
            if ui.add(button("取消", p, false)).clicked() {
                self.dialog = None;
                self.form.error.clear();
            }
            if ui.add(button("保存规则", p, true)).clicked() {
                let value = self.rule_text.trim();
                let target = self.rule_target.trim();
                if [value, target]
                    .iter()
                    .any(|s| s.is_empty() || s.contains(',') || s.chars().any(char::is_control))
                {
                    self.form.error = "匹配内容和目标不能为空，也不能包含逗号或换行".into();
                    return;
                }
                let rule = format!("{},{value},{target}", TYPES[self.rule_kind]);
                let mut candidate = self.lib.clone();
                candidate.profiles[candidate.selected - 1]
                    .overrides
                    .insert(0, rule);
                match candidate
                    .effective_yaml()
                    .and_then(|s| crate::engine::validate(&s))
                    .and_then(|_| candidate.save(&self.dir))
                {
                    Ok(()) => {
                        self.lib = candidate;
                        self.library_revision = self.library_revision.wrapping_add(1);
                        self.sync_tray();
                        self.trigger_auto_backup();
                        self.rule_text.clear();
                        self.form.error.clear();
                        self.dialog = None;
                        if self.can_hot_reload() {
                            self.reload_current();
                        }
                    }
                    Err(e) => self.form.error = e.to_string(),
                }
            }
        });
    }
    fn import_review_form(&mut self, ui: &mut Ui) -> bool {
        let p = self.p;
        let Some(Dialog::ReviewImport(review)) = self.dialog.as_mut() else { return false };
        let append_only = review.append_only();
        if review.is_backup() {
            head(ui, "核对加密备份");
            ui.label(format!("将追加 {} 份配置，保留当前选择、端口和内核。定时下载与自定义 User-Agent 均关闭。旧脚本及其结果已停用。", review.len()));
        } else if append_only {
            head(ui, "核对离线副本");
            ui.label("将追加一份离线副本，保留当前选择和原配置。");
        } else {
            head(ui, "核对导入配置");
            ui.label("确认后将保存并选中这份配置。不会自动启动内核。");
        }
        ui.label(format!("第 {} / {} 份 · 只列变化和数量，隐藏名称、地址及凭据", review.page() + 1, review.len()));
        ui.label(review.summary());
        ui.colored_label(p.error, crate::extensions::GRANT_WARNING);
        dim(ui, p, "使用时可能向外部地址发起解析、健康检查或提供者下载。请只导入可信内容。");
        let current = review.current(self.library_revision);
        if !current {
            ui.colored_label(p.error, "配置库已变化，请取消后重新读取。");
        } else if review.last() {
            ui.checkbox(&mut review.confirmed, "我已核对以上配置和来源，确认可以保存。");
        }
        let mut cancel = false;
        let mut save = false;
        ui.horizontal_wrapped(|ui| {
            cancel = ui.add(button("取消", p, false)).clicked();
            if review.page() > 0 && ui.add(button("上一份", p, false)).clicked() {
                review.turn(false);
            } else if !review.last() {
                if ui.add_enabled(current, button("核对下一份", p, true)).clicked() {
                    review.turn(true);
                }
            } else {
                let label = if append_only { "确认追加" } else { "导入并选用" };
                save = ui.add_enabled(current && review.confirmed, button(label, p, true)).clicked();
            }
        });
        if cancel {
            self.dialog = (!append_only).then_some(Dialog::Import);
        }
        save && !cancel
    }

    pub fn dialogs(&mut self, ctx: &Context) {
        if self.dialog.is_none() {
            return;
        }
        let p = self.p;
        let frame = card(p)
            .inner_margin(24)
            .shadow(ctx.style().visuals.window_shadow);
        let mut save_import = false;
        let modal=Modal::new(Id::new("dialog")).frame(frame).show(ctx,|ui|{
            ui.set_width(465.);
            ui.spacing_mut().item_spacing.y=12.;
            let (title,description,label)=match self.dialog.as_ref().unwrap(){
                Dialog::Batch(batch)=>("批量测试节点延迟？",format!("将逐一通过筛选出的 {} 个节点访问 www.gstatic.com，可能消耗订阅流量。不会自动切换节点。可随时取消剩余测试，离开节点页或收起窗口时自动停止队列。",batch.len()),"开始测试"),
                Dialog::Import if self.form.tab == 3=>{
                    let height = (ctx.screen_rect().height()-85.).max(200.);
                    ScrollArea::vertical().id_salt("catalog_dialog").max_height(height).show(ui,|ui| self.import_form(ui));
                    return;
                }
                Dialog::Import=>{self.import_form(ui);return;}
                Dialog::ReviewImport(review)=>{
                    let height = (ctx.screen_rect().height()-85.).max(150.);
                    let id = ("import_review", self.library_revision, review.page());
                    ScrollArea::vertical().id_salt(id).max_height(height).show(ui, |ui| {
                        save_import = self.import_review_form(ui);
                    });
                    return;
                }
                Dialog::Migrate(_)=>{
                    let height = (ctx.screen_rect().height()-85.).max(200.);
                    ScrollArea::vertical().id_salt("migration_dialog").max_height(height).show(ui,|ui| self.migration_form(ui));
                    return;
                }
                Dialog::FileUpdate(_)=>{self.file_update_form(ui);return;}
                Dialog::SelectedFiles(_)=>{self.selected_form(ui);return;}
                Dialog::LibraryHealth(_)=>{self.health_form(ui);return;}
                Dialog::Offline(_)=>{self.offline_form(ui);return;}
                Dialog::PreparingLibrary=>{
                    head(ui,"整理离线备份");
                    ui.label("正在检查已应用配置。不会下载、切换线路或保存文件。");
                    if ui.button("取消预览").clicked(){ self.dialog = None; }
                    return;
                }
                Dialog::OfflineLibrary(_)=>{self.offline_library_form(ui);return;}
                Dialog::NewRule=>{self.add_rule(ui);return;}
                Dialog::RuntimeYaml { .. } => {
                    ui.set_width((ctx.screen_rect().width() - 90.).clamp(480., 760.));
                    let height = (ctx.screen_rect().height() - 160.).clamp(180., 520.);
                    let mut toggle_reveal = None;
                    let mut close = false;
                    let mut copied = false;
                    if let Some(Dialog::RuntimeYaml {
                        slot,
                        title,
                        yaml,
                        reveal,
                    }) = self.dialog.as_ref()
                    {
                        head(ui, &format!("运行配置预览 · {title}"));
                        dim(
                            ui,
                            p,
                            if *reveal {
                                "正在显示敏感原文，复制会包含凭据。请勿分享。"
                            } else {
                                "预览使用占位控制器信息，已遮盖链接与常见凭据。分享前仍请核对。"
                            },
                        );
                        ui.horizontal_wrapped(|ui| {
                            let mut show = *reveal;
                            if ui.checkbox(&mut show, "显示敏感凭据原文").changed() {
                                toggle_reveal = Some((*slot, show));
                            }
                            if ui.add(button(if *reveal { "复制敏感原文" } else { "复制脱敏预览" }, p, false)).clicked() {
                                ui.ctx().copy_text(yaml.clone());
                                copied = true;
                            }
                            if ui.add(button("关闭", p, true)).clicked() {
                                close = true;
                            }
                        });
                        ScrollArea::both()
                            .id_salt(("runtime_yaml_view", *slot, *reveal))
                            .max_height(height)
                            .show(ui, |ui| {
                                let mut preview = yaml.as_str();
                                ui.add(
                                    TextEdit::multiline(&mut preview)
                                        .code_editor()
                                        .desired_width(f32::INFINITY),
                                );
                            });
                    }
                    if copied {
                        self.note("已复制运行配置 YAML。", false);
                    }
                    if close {
                        self.dialog = None;
                    } else if let Some((slot, reveal)) = toggle_reveal {
                        self.open_runtime_yaml(slot, reveal);
                    }
                    return;
                }
                Dialog::Providers { .. } => {
                    ui.set_width((ctx.screen_rect().width() - 90.).clamp(480., 700.));
                    let height = (ctx.screen_rect().height() - 180.).clamp(180., 460.);
                    let mut reload = false;
                    let mut update_target: Option<(bool, String)> = None;
                    let mut close = false;
                    if let Some(Dialog::Providers {
                        loading,
                        updating,
                        proxies,
                        rules,
                        error,
                    }) = self.dialog.as_ref()
                    {
                        head(ui, "运行时提供者管理");
                        dim(
                            ui,
                            p,
                            "查看 Mihomo 当前加载的远程/内嵌提供者，支持手动刷新（普通代理模式）。",
                        );
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    !*loading && updating.is_none() && !self.busy,
                                    button("刷新列表", p, false),
                                )
                                .clicked()
                            {
                                reload = true;
                            }
                            if ui.add(button("关闭", p, true)).clicked() {
                                close = true;
                            }
                            if *loading || updating.is_some() {
                                ui.spinner();
                                if let Some(name) = updating {
                                    dim(ui, p, format!("正在更新 {name}…"));
                                } else {
                                    dim(ui, p, "正在读取…");
                                }
                            }
                        });
                        if let Some(err) = error {
                            ui.colored_label(p.error, err);
                        }
                        ScrollArea::vertical()
                            .id_salt("providers_modal")
                            .max_height(height)
                            .show(ui, |ui| {
                                ui.strong(format!("节点提供者（{}）", proxies.len()));
                                if proxies.is_empty() {
                                    dim(ui, p, "当前配置未加载独立节点提供者。");
                                }
                                for item in proxies {
                                    ui.horizontal(|ui| {
                                        cut(ui, &item.name, 185., true);
                                        let stamp = item
                                            .updated_at
                                            .get(..16)
                                            .map(|s| s.replace('T', " "))
                                            .unwrap_or_default();
                                        let info = if stamp.is_empty() {
                                            format!("{} · {} 节点", item.vehicle, item.count)
                                        } else {
                                            format!("{} · {} 节点 · {}", item.vehicle, item.count, stamp)
                                        };
                                        dim(ui, p, info);
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let can_update =
                                                    item.vehicle.eq_ignore_ascii_case("HTTP")
                                                        && !*loading
                                                        && updating.is_none()
                                                        && !self.busy;
                                                if ui
                                                    .add_enabled(
                                                        can_update,
                                                        button("更新", p, false),
                                                    )
                                                    .clicked()
                                                {
                                                    update_target =
                                                        Some((false, item.name.clone()));
                                                }
                                            },
                                        );
                                    });
                                }
                                ui.separator();
                                ui.strong(format!("规则提供者（{}）", rules.len()));
                                if rules.is_empty() {
                                    dim(ui, p, "当前配置未加载规则提供者。");
                                }
                                for item in rules {
                                    ui.horizontal(|ui| {
                                        cut(ui, &item.name, 185., true);
                                        let stamp = item
                                            .updated_at
                                            .get(..16)
                                            .map(|s| s.replace('T', " "))
                                            .unwrap_or_default();
                                        let info = if stamp.is_empty() {
                                            format!(
                                                "{} · {} · {} 条",
                                                item.vehicle, item.behavior, item.count
                                            )
                                        } else {
                                            format!(
                                                "{} · {} · {} 条 · {}",
                                                item.vehicle, item.behavior, item.count, stamp
                                            )
                                        };
                                        dim(ui, p, info);
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let can_update =
                                                    item.vehicle.eq_ignore_ascii_case("HTTP")
                                                        && !*loading
                                                        && updating.is_none()
                                                        && !self.busy;
                                                if ui
                                                    .add_enabled(
                                                        can_update,
                                                        button("更新", p, false),
                                                    )
                                                    .clicked()
                                                {
                                                    update_target =
                                                        Some((true, item.name.clone()));
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                    }
                    if close {
                        self.dialog = None;
                    } else if reload {
                        if let Some(Dialog::Providers { loading, error, .. }) =
                            self.dialog.as_mut()
                        {
                            *loading = true;
                            *error = None;
                        }
                        self.command(Command::LoadProviders);
                    } else if let Some((is_rule, name)) = update_target {
                        if let Some(Dialog::Providers {
                            updating, error, ..
                        }) = self.dialog.as_mut()
                        {
                            *updating = Some(name.clone());
                            *error = None;
                        }
                        self.command(Command::UpdateProvider { is_rule, name });
                    }
                    return;
                }
                Dialog::WebUi { .. } => {
                    ui.set_width((ctx.screen_rect().width() - 90.).clamp(440., 620.));
                    let mut close = false;
                    let mut copied: Option<&'static str> = None;
                    if let Some(Dialog::WebUi {
                        api_port,
                        secret,
                        reveal,
                    }) = self.dialog.as_mut()
                    {
                        let port = *api_port;
                        let addr = format!("http://127.0.0.1:{port}");
                        head(ui, "本机控制器 / 外部 WebUI");
                        dim(
                            ui,
                            p,
                            "控制器仅监听 127.0.0.1，密钥为本次会话随机生成的 256 位十六进制串，重启内核自动轮换。请勿向他人泄露密钥。",
                        );
                        ui.horizontal(|ui| {
                            dim(ui, p, "控制地址");
                            ui.strong(&addr);
                            if ui.small_button("复制地址").clicked() {
                                ui.ctx().copy_text(addr.clone());
                                copied = Some("已复制本机控制器地址");
                            }
                        });
                        ui.horizontal(|ui| {
                            dim(ui, p, "会话密钥");
                            if *reveal {
                                cut(ui, secret, 310., false);
                            } else {
                                ui.label("••••••••••••••••••••••••••••••••");
                            }
                            if ui.small_button("复制密钥").clicked() {
                                ui.ctx().copy_text(secret.clone());
                                copied = Some("已复制本次会话密钥");
                            }
                        });
                        ui.checkbox(reveal, "显示本次会话密钥原文");
                        ui.separator();
                        dim(
                            ui,
                            p,
                            "一键复制外部面板预填链接后在自己的浏览器打开（River 不会自动唤起外部浏览器）：",
                        );
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(button("复制 Zashboard 链接", p, true)).clicked() {
                                let link = format!(
                                    "https://board.zash.run.place/#/setup?http=true&hostname=127.0.0.1&port={port}&secret={secret}"
                                );
                                ui.ctx().copy_text(link);
                                copied = Some("已复制 Zashboard 预填连接链接");
                            }
                            if ui.add(button("复制 MetaCubeXD 链接", p, false)).clicked() {
                                let link = format!(
                                    "https://metacubex.github.io/metacubexd/#/setup?http=true&hostname=127.0.0.1&port={port}&secret={secret}"
                                );
                                ui.ctx().copy_text(link);
                                copied = Some("已复制 MetaCubeXD 预填连接链接");
                            }
                            if ui.add(button("关闭", p, false)).clicked() {
                                close = true;
                            }
                        });
                    }
                    if let Some(msg) = copied {
                        self.note(msg, false);
                    }
                    if close {
                        self.dialog = None;
                    }
                    return;
                }
                Dialog::UnlockCheck => {
                    ui.set_width((ctx.screen_rect().width() - 90.).clamp(460., 660.));
                    let height = (ctx.screen_rect().height() - 180.).clamp(180., 460.);
                    let mut retest = false;
                    let mut close = false;
                    head(ui, "AI 与流媒体解锁检测");
                    dim(
                        ui,
                        p,
                        format!(
                            "经本机代理端口 127.0.0.1:{} 并发探测常见 AI 与流媒体服务（按需手动触发）。",
                            self.lib.port
                        ),
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                self.running && !self.unlock_checking,
                                button("重新检测", p, true),
                            )
                            .clicked()
                        {
                            retest = true;
                        }
                        if ui.add(button("关闭", p, false)).clicked() {
                            close = true;
                        }
                        if self.unlock_checking {
                            ui.spinner();
                            dim(ui, p, "正在并发探测 8 项服务，请稍候…");
                        }
                    });
                    ui.separator();
                    ScrollArea::vertical()
                        .id_salt("unlock_modal")
                        .max_height(height)
                        .show(ui, |ui| {
                            match &self.unlock_checks {
                                None if self.unlock_checking => {
                                    dim(ui, p, "等待各服务响应…");
                                }
                                None => {
                                    dim(ui, p, "点击「重新检测」开始探测。");
                                }
                                Some(Err(e)) => {
                                    ui.colored_label(p.error, e);
                                }
                                Some(Ok(items)) => {
                                    for item in items {
                                        let color = match item.status {
                                            crate::diagnostics::UnlockStatus::Unlocked => p.active,
                                            crate::diagnostics::UnlockStatus::OriginalsOnly => p.alt,
                                            crate::diagnostics::UnlockStatus::Blocked
                                            | crate::diagnostics::UnlockStatus::Error => p.error,
                                        };
                                        ui.horizontal(|ui| {
                                            ui.add_sized(
                                                [132., 24.],
                                                Label::new(RichText::new(item.service).strong()),
                                            );
                                            let badge = if item.region.is_empty() {
                                                item.status.label().to_owned()
                                            } else {
                                                format!("{} [{}]", item.status.label(), item.region)
                                            };
                                            ui.add_sized(
                                                [115., 24.],
                                                Label::new(RichText::new(badge).color(color)),
                                            );
                                            dim(ui, p, &item.detail);
                                        });
                                    }
                                }
                            }
                        });
                    if close {
                        self.dialog = None;
                    } else if retest {
                        self.run_unlock_checks();
                    }
                    return;
                }
            Dialog::Tun=>("下次启动时开启 TUN？","选择后不会立即切换。使用 Clash Verge 的 Meta 时，请在概览点「预检接管」。普通「启动 TUN」仍会避让 Meta。开启 TUN 会接管路由和 DNS，已有连接可能中断。".to_owned(),"选择 TUN"),
                Dialog::Proxy=>("接管 Windows 系统代理？",format!("将当前用户的系统代理指向 127.0.0.1:{}。请先关闭其他客户端的系统代理，以免冲突。关闭开关或正常退出时，River 会尝试还原原有设置。",self.lib.port),"接管代理"),
                Dialog::Remove(i)=>("移除配置副本？",format!("将从 River 移除「{}」以及该副本的前置规则和订阅地址。原版文件会保留。",self.lib.profiles[*i].name),"移除"),
                Dialog::RemoveRule(i)=>("移除前置规则？",format!("将从当前配置移除此规则\n{}",self.lib.selected_profile().unwrap().overrides[*i]),"移除"),
                Dialog::ChooseCore(path)=>("使用此内核文件？",format!("仅允许与本版随附内核 SHA-256 相同的本地副本。保存选择及启动前都会核验。此程序将接收配置和订阅凭据。\n{}",path.display()),"校验并使用"),
                Dialog::ExportOne(i)=>("单独加密备份这份配置？",format!("只保存「{}」的已应用配置、节点选择和扩展，可能含订阅凭据。仅限本机同一 Windows 账户恢复。不会导出待审更新、授权或内核。",self.lib.profiles[*i].name),"选择新文件"),
                Dialog::ExportBackup=>("加密备份全部配置？",format!("另存 {} 份配置，包含订阅地址、节点凭据、扩展和前置规则，不含待审更新、授权或内核。仅限本机同一 Windows 账户恢复。请妥善保管，不要分享。",self.lib.profiles.len()),"选择新文件"),
            };
            head(ui,title);ui.label(description);ui.add_space(7.);
            if matches!(self.dialog, Some(Dialog::ExportBackup)) {
                if ui.add_enabled(!self.importing && !self.busy && self.editor.is_none(),
                    button("改为离线备份…",p,false)).clicked() {
                    self.plan_offline_library();
                    return;
                }
                dim(ui,p,"离线备份只保留已应用的配置和手选节点，需另选提供者文件。");
            }
            ui.horizontal(|ui|{
                if ui.add(button("取消",p,false)).clicked(){self.dialog=None;return;}
                if ui.add(button(label,p,true)).clicked(){
                    match self.dialog.take(){
                    Some(Dialog::Tun)=>self.select_tun(),
                        Some(Dialog::Batch(batch))=>{if self.running && self.measuring.is_none(){self.batch=Some(batch);}}
                        Some(Dialog::ExportBackup)=>self.archive(true),
                        Some(Dialog::ExportOne(index))=>self.archive_one(index),
                        Some(Dialog::Proxy)=>self.command(Command::Proxy(true)),
                        Some(Dialog::Remove(i)) => {
                            let was_selected = self.lib.selected == i + 1;
                            if self.change(|l| l.remove(i)) {
                                self.trigger_auto_backup();
                                if was_selected && self.can_hot_reload() {
                                    self.reload_current();
                                }
                            }
                        }
                        Some(Dialog::RemoveRule(i)) => {
                            if self.change(|l| {
                                l.profiles[l.selected - 1].overrides.remove(i);
                            }) {
                                self.trigger_auto_backup();
                                if self.can_hot_reload() {
                                    self.reload_current();
                                }
                            }
                        }
                        Some(Dialog::ChooseCore(path)) => {
                            if let Ok(checked) = crate::bundle::verified_core(&path) {
                                let approved = checked.path().to_owned();
                                self.change(|l| {
                                    l.use_bundle = crate::bundle::bundled(&approved);
                                    l.exe = approved;
                                });
                            } else {
                                self.note("内核未通过本地路径或 SHA-256 校验，已保留原设置。", true);
                            }
                        }
                        _=>()
                    }
                }
            });
        });
        if modal.should_close() && !self.importing {
            self.dialog = None;
            self.form = Form::default();
        } else if save_import {
            self.commit_import();
        } else if matches!(self.dialog, Some(Dialog::Migrate(_))) {
            self.commit_migration();
        } else if matches!(self.dialog, Some(Dialog::LibraryHealth(_))) {
            self.advance_health(ctx);
        } else if matches!(self.dialog, Some(Dialog::SelectedFiles(_))) {
            self.advance_selected_files();
        }
    }
}
