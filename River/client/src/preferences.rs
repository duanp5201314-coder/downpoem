//! Explicitly selected appearance and port only. Never import startup,
//! TUN, proxy, script, secret, executable, file or provider options.
use crate::{app::River, design::*, independence, inline_files, profiles};
use anyhow::{bail, ensure, Result};
use egui::{Context, Theme, Ui};
use serde_yaml::{Mapping, Value};
use std::{io::Read, path::Path};

const LIMIT: u64 = 512 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Appearance {
    Light,
    Dark,
    System,
}

impl Appearance {
    fn current(dark: bool, follow_system: bool) -> Self {
        if follow_system {
            Self::System
        } else if dark {
            Self::Dark
        } else {
            Self::Light
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Dark => "深色",
            Self::Light => "浅色",
            Self::System => "跟随系统",
        }
    }
    fn dark(self, system: Option<Theme>, fallback: bool) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => system.map_or(fallback, |theme| theme == Theme::Dark),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Preview {
    theme: Option<Appearance>,
    port: Option<u16>,
    use_theme: bool,
    use_port: bool,
}

fn parse(text: &str) -> Result<Preview> {
    // A struct deserializer can also accept an ordered sequence. Require a
    // mapping, read only explicit top-level keys and never expand YAML merges.
    crate::yaml_guard::check(text)?;
    let obj: Mapping = serde_yaml::from_str(text.trim_start_matches('\u{feff}'))?;
    let theme = match obj.get("theme_mode") {
        None | Some(Value::Null) => None,
        Some(Value::String(v)) => match v.as_str() {
            "dark" => Some(Appearance::Dark),
            "light" => Some(Appearance::Light),
            "system" => Some(Appearance::System),
            _ => bail!("未知主题"),
        },
        _ => bail!("主题字段无效"),
    };
    let port = match obj.get("verge_mixed_port") {
        None | Some(Value::Null) => None,
        Some(Value::Number(num)) => match num.as_u64() {
            Some(v @ 1024..=65535) => Some(v as u16),
            _ => bail!("端口范围无效"),
        },
        _ => bail!("端口字段无效"),
    };
    Ok(Preview {
        theme,
        port,
        ..Default::default()
    })
}
fn read(file: &Path) -> Result<Preview> {
    let path = independence::resolve_local(file)?;
    ensure!(
        path.file_name().is_some_and(
            |n| n.eq_ignore_ascii_case("verge.yaml") || n.eq_ignore_ascii_case("verge.yml")
        ),
        "请选择 verge.yaml 或 verge.yml"
    );
    let mut data = String::new();
    inline_files::open_checked(&path)?
        .take(LIMIT + 1)
        .read_to_string(&mut data)?;
    ensure!(data.len() as u64 <= LIMIT, "文件过大");
    parse(&data)
}
const BAD:&str="未读取偏好。请选择本机普通文件 verge.yaml 或 verge.yml，核对主题与混合端口（1024 至 65535），文件上限 512 KiB。";
const NONE: &str = "文件中没有可迁移的外观或混合端口。";

pub(crate) fn diagnostic(path: &Path) -> i32 {
    match read(path) {
        Ok(p) if p.theme.is_some() || p.port.is_some() => {
            println!(
                "可选偏好 · 外观 {} · 混合端口 {}。未检查占用，未应用或保存设置。",
                match p.theme {
                    Some(Appearance::System) => "可用（跟随系统）",
                    Some(_) => "可用",
                    None => "跳过",
                },
                if p.port.is_some() { "可用" } else { "跳过" }
            );
            0
        }
        Ok(_) => {
            println!("{NONE}");
            3
        }
        Err(_) => {
            eprintln!("{BAD}");
            2
        }
    }
}
impl Preview {
    fn selected(self) -> (Option<Appearance>, Option<u16>) {
        (
            self.theme.filter(|_| self.use_theme),
            self.port.filter(|_| self.use_port),
        )
    }
}

impl River {
    // egui-winit carries the window's initial theme and ThemeChanged events.
    // No registry polling, worker timer or library write on a system change.
    pub(crate) fn sync_system_theme(&mut self, ctx: &Context) {
        if self.lib.follow_system {
            let dark = Appearance::System.dark(ctx.system_theme(), self.lib.dark);
            if dark != self.lib.dark {
                self.lib.dark = dark;
                self.p = Palette::new(dark);
                style(ctx, dark);
            }
        }
    }

    pub(crate) fn preferences_ui(&mut self, ui: &mut Ui, locked: bool) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label("外观跟随系统");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if switch(ui, p, self.lib.follow_system).clicked() {
                    let system = ui.ctx().system_theme();
                    if self.change(|lib| {
                        lib.follow_system = !lib.follow_system;
                        if lib.follow_system {
                            lib.dark = Appearance::System.dark(system, lib.dark);
                        }
                    }) {
                        self.p = Palette::new(self.lib.dark);
                        style(ui.ctx(), self.lib.dark);
                    }
                }
            });
        });
        if self.lib.follow_system {
            dim(
                ui,
                p,
                if ui.ctx().system_theme().is_some() {
                    "手动切换深浅外观后停止跟随。"
                } else {
                    "暂时无法获取系统主题，沿用当前外观。"
                },
            );
        }
        ui.horizontal(|ui| {
            ui.label("节点默认按延迟排序");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if switch(ui, p, self.lib.default_by_latency).clicked()
                    && self.change(|lib| lib.default_by_latency = !lib.default_by_latency)
                {
                    self.by_latency = self.lib.default_by_latency;
                }
            });
        });
        dim(
            ui,
            p,
            "适用于所有配置，只按已有结果排序，不自动测速。节点页临时切换不改默认值。",
        );
        ui.separator();
        if locked {
            self.pending_prefs = None;
        }
        if ui
            .add_enabled(
                !locked,
                button("从 verge.yaml 或 verge.yml 选择偏好", p, false),
            )
            .on_hover_text(
                "仅读取外观和端口，不导入登录信息、自启、系统代理、TUN、内核路径或脚本。",
            )
            .clicked()
        {
            if let Some(file) = profiles::pick_with_filter("外观和端口\0verge.yaml;verge.yml\0\0")
            {
                self.pending_prefs = None;
                match read(&file) {
                    Ok(v) if v.port.is_some() || v.theme.is_some() => self.pending_prefs = Some(v),
                    Ok(_) => self.note(NONE, false),
                    Err(_) => self.note(BAD, true),
                }
            }
        }
        let Some(mut q) = self.pending_prefs else {
            return;
        };
        dim(
            ui,
            p,
            "勾选后再保存。不会改动托盘、自启、代理或 TUN。端口变化可能需要重新授权。",
        );
        if let Some(appearance) = q.theme {
            let current = Appearance::current(self.lib.dark, self.lib.follow_system);
            ui.checkbox(
                &mut q.use_theme,
                format!("外观　{} → {}", current.label(), appearance.label()),
            );
        } else {
            dim(ui, p, "外观未指定，保留当前外观。");
        }
        if let Some(port) = q.port {
            ui.checkbox(
                &mut q.use_port,
                format!("混合端口　{} → {port}　未检查占用", self.lib.port),
            );
        }
        let (theme, port) = q.selected();
        self.pending_prefs = Some(q);
        ui.horizontal(|ui| {
            if ui.add(button("取消", p, false)).clicked() {
                self.pending_prefs = None;
            }
            if ui
                .add_enabled(
                    !locked && (theme.is_some() || port.is_some()),
                    button("保存所选偏好", p, true),
                )
                .clicked()
                && self.change(|lib| {
                    if let Some(v) = theme {
                        lib.follow_system = v == Appearance::System;
                        lib.dark = v.dark(ui.ctx().system_theme(), lib.dark);
                    }
                    if let Some(v) = port {
                        lib.port = v;
                    }
                })
            {
                if theme.is_some() {
                    self.p = Palette::new(self.lib.dark);
                    style(ui.ctx(), self.lib.dark);
                }
                if port.is_some() {
                    self.port = self.lib.port.to_string();
                }
                self.pending_prefs = None;
                self.note("已保存所选偏好。未启动内核。", false);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_imported_setting_is_opt_in() {
        let mut p=parse("theme_mode: light\nverge_mixed_port: 7897\nenable_auto_launch: true\nenable_tun_mode: true\n").unwrap();
        assert_eq!(p.selected(), (None, None));
        p.use_port = true;
        assert_eq!(p.selected(), (None, Some(7897)));
        p.use_theme = true;
        assert_eq!(p.selected(), (Some(Appearance::Light), Some(7897)));
        p.use_port = false;
        assert_eq!(p.selected(), (Some(Appearance::Light), None));
        let mut system = parse("theme_mode: system").unwrap();
        assert_eq!(system.selected(), (None, None));
        system.use_theme = true;
        assert_eq!(system.selected(), (Some(Appearance::System), None));
    }
    #[test]
    fn follows_only_when_requested_and_retains_last_known_theme() {
        use Appearance::*;
        assert!(System.dark(Some(Theme::Dark), false));
        assert!(!System.dark(Some(Theme::Light), true));
        assert!(System.dark(None, true));
        assert!(!System.dark(None, false));
        assert!(!Light.dark(Some(Theme::Dark), true));
        assert!(Dark.dark(Some(Theme::Light), false));
        assert_eq!(Appearance::current(false, true), System);
        assert_eq!(Appearance::current(true, false), Dark);
    }
    #[test]
    fn refuse_ambiguous_inputs() {
        for v in [
            "[light, 7890]",
            "theme_mode: light\ntheme_mode: dark",
            "verge_mixed_port: 1023",
            "verge_mixed_port: '7890'",
            "verge_mixed_port: 65536",
            "theme_mode: false",
        ] {
            assert!(parse(v).is_err());
        }
    }
}
