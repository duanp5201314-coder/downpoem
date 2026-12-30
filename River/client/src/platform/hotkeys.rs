//! Optional Windows global hotkeys hosted on the tray's existing top-level HWND.
//! Never spawns a polling timer or thread; works both when the window is visible
//! and when parked in the tray pump.
use super::TrayAction;
use std::{
    cell::RefCell,
    sync::{mpsc, Arc},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
};

const SUBCLASS_ID: usize = 2;
const WM_HOTKEY: u32 = 0x0312;
const MOD_ALT: u32 = 0x0001;
const MOD_CONTROL: u32 = 0x0002;
const MOD_NOREPEAT: u32 = 0x4000;

#[link(name = "user32")]
extern "system" {
    fn RegisterHotKey(hwnd: HWND, id: i32, fs_modifiers: u32, vk: u32) -> i32;
    fn UnregisterHotKey(hwnd: HWND, id: i32) -> i32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotkeySpec {
    pub id: i32,
    pub vk: u32,
    pub shortcut: &'static str,
    pub label: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotkeyStatus {
    pub shortcut: &'static str,
    pub label: &'static str,
    pub registered: bool,
}

pub const SPECS: [HotkeySpec; 5] = [
    HotkeySpec {
        id: 1,
        vk: 0x52, // 'R'
        shortcut: "Ctrl + Alt + R",
        label: "显示 / 隐藏窗口",
    },
    HotkeySpec {
        id: 2,
        vk: 0x50, // 'P'
        shortcut: "Ctrl + Alt + P",
        label: "开关系统代理",
    },
    HotkeySpec {
        id: 3,
        vk: 0x4D, // 'M'
        shortcut: "Ctrl + Alt + M",
        label: "切换路由模式",
    },
    HotkeySpec {
        id: 4,
        vk: 0x4B, // 'K'
        shortcut: "Ctrl + Alt + K",
        label: "启动 / 停止内核",
    },
    HotkeySpec {
        id: 5,
        vk: 0x58, // 'X'
        shortcut: "Ctrl + Alt + X",
        label: "复制 PowerShell 代理命令",
    },
];

fn action_for(id: i32) -> Option<TrayAction> {
    match id {
        1 => Some(TrayAction::ToggleWindow),
        2 => Some(TrayAction::ToggleProxy),
        3 => Some(TrayAction::CycleMode),
        4 => Some(TrayAction::ToggleCore),
        5 => Some(TrayAction::CopyEnv(0)),
        _ => None,
    }
}

#[cfg(not(feature = "preview"))]
pub(crate) fn check_copy_shortcut() -> anyhow::Result<()> {
    let key = SPECS.iter().find(|s| s.vk == b'X' as u32)
        .ok_or_else(|| anyhow::anyhow!("missing X shortcut"))?;
    anyhow::ensure!(matches!(action_for(key.id), Some(TrayAction::CopyEnv(0))));
    anyhow::ensure!(key.label.contains("PowerShell"));
    anyhow::ensure!(super::env_command(7982, 0).starts_with("$env:http_proxy=\"http://127.0.0.1:7982\""));
    Ok(())
}

struct Handler {
    hwnd: usize,
    sender: mpsc::Sender<TrayAction>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Handler>> = const { RefCell::new(None) };
}

unsafe extern "system" fn hotkey_proc(
    hwnd: HWND,
    message: u32,
    wp: WPARAM,
    lp: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if message == WM_HOTKEY {
        if let Some(action) = action_for(wp as i32) {
            let _ = ACTIVE.try_with(|slot| {
                if let Ok(guard) = slot.try_borrow() {
                    if let Some(handler) = guard.as_ref().filter(|h| h.hwnd == hwnd as usize) {
                        if handler.sender.send(action).is_ok() {
                            (handler.wake)();
                        }
                    }
                }
            });
            return 0;
        }
    }
    // SAFETY: preserve the tray window's existing subclass chain.
    unsafe { DefSubclassProc(hwnd, message, wp, lp) }
}

pub(super) struct Guard {
    hwnd: HWND,
    registered: Vec<i32>,
}

impl Guard {
    pub(super) fn attach(
        hwnd: HWND,
        sender: mpsc::Sender<TrayAction>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> (Option<Self>, Vec<HotkeyStatus>) {
        if hwnd.is_null() {
            return (None, disabled_status());
        }
        let installed = ACTIVE.with(|slot| {
            let Ok(mut entry) = slot.try_borrow_mut() else {
                return false;
            };
            if entry.is_some() {
                return false;
            }
            // SAFETY: called on the tray owner thread with a live top-level HWND.
            if unsafe { SetWindowSubclass(hwnd, Some(hotkey_proc), SUBCLASS_ID, 0) } == 0 {
                return false;
            }
            *entry = Some(Handler {
                hwnd: hwnd as usize,
                sender,
                wake,
            });
            true
        });
        if !installed {
            return (None, disabled_status());
        }
        let mods = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
        let mut registered = Vec::with_capacity(SPECS.len());
        let mut statuses = Vec::with_capacity(SPECS.len());
        for spec in SPECS {
            // SAFETY: hwnd is a valid thread-owned window; mods and vk are constants.
            let ok = unsafe { RegisterHotKey(hwnd, spec.id, mods, spec.vk) } != 0;
            if ok {
                registered.push(spec.id);
            }
            statuses.push(HotkeyStatus {
                shortcut: spec.shortcut,
                label: spec.label,
                registered: ok,
            });
        }
        (Some(Self { hwnd, registered }), statuses)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        for &id in &self.registered {
            // SAFETY: paired with successful RegisterHotKey on the same HWND/thread.
            unsafe { UnregisterHotKey(self.hwnd, id) };
        }
        let _ = ACTIVE.try_with(|slot| {
            if let Ok(mut entry) = slot.try_borrow_mut() {
                if entry.as_ref().is_some_and(|h| h.hwnd == self.hwnd as usize) {
                    *entry = None;
                }
            }
        });
        // SAFETY: paired with SetWindowSubclass before TrayIcon drops its HWND.
        unsafe { RemoveWindowSubclass(self.hwnd, Some(hotkey_proc), SUBCLASS_ID) };
    }
}

pub fn disabled_status() -> Vec<HotkeyStatus> {
    SPECS
        .iter()
        .map(|spec| HotkeyStatus {
            shortcut: spec.shortcut,
            label: spec.label,
            registered: false,
        })
        .collect()
}
