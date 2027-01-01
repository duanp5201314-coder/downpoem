//! Windows integration. A proxy lease records only the two values River changes.
//! The durable intent is written before the first registry write. A mismatched
//! value means another application has taken over and must be left alone.

use std::{
    collections::HashMap,
    fs,
    io,
    os::windows::ffi::OsStrExt,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{mpsc, Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use tray_icon::{
    menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::{
    Foundation::{GetLastError, LocalFree, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_PROXY_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED,
    },
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
    Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH},
    System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        INFINITE,
    },
    UI::WindowsAndMessaging::{
        DispatchMessageW, MsgWaitForMultipleObjectsEx, PeekMessageW, TranslateMessage, MSG,
        MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT, WM_QUIT,
    },
};
use winreg::{enums::*, RegKey, RegValue};

type Result<T> = std::result::Result<T, String>;

pub(crate) mod cross_notice;

pub struct Instance {
    show: OwnedHandle,
    _lock: OwnedHandle,
}

#[cfg(not(feature = "preview"))]
pub(crate) fn lock_library(dir: &Path) -> Result<fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let guard = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join("library-016.lock"))
        .map_err(|_| "另一个 Windows 会话正在使用 River，或配置目录不可写")?;
    let meta = guard.metadata().map_err(|_| "无法检查配置目录锁")?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("配置目录锁文件异常".into());
    }
    Ok(guard)
}

pub fn single_instance(show: bool) -> Result<Option<Instance>> {
    if cfg!(feature = "preview") {
        return instance_with_name("Local\\River.Isolated.Preview.016", show);
    }
    instance_with_name(
        "Local\\River.Mihomo.6183741F-CC3D-46A8-BF9D-56A4468BFDF8",
        show,
    )
}

fn instance_with_name(id: &str, show: bool) -> Result<Option<Instance>> {
    let name: Vec<u16> = format!("{id}\0").encode_utf16().collect();
    let signal: Vec<u16> = format!("{id}.Show\0").encode_utf16().collect();
    // The lifetime of the handle, not ownership of the mutex, marks our instance.
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err("无法创建 River 单实例锁".into());
    }
    let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let lock = unsafe { OwnedHandle::from_raw_handle(handle) };
    if already_running {
        if !show {
            return Err("River 已在运行，未启动重复试用".into());
        }
        // No profile data, arguments or commands cross this boundary.
        let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, signal.as_ptr()) };
        if !event.is_null() {
            let show = unsafe { OwnedHandle::from_raw_handle(event) };
            // Only a second, interactive launch can offer its installed path.
            // A hint never authorizes a switch and carries no app arguments.
            let notice = if !cfg!(any(test, feature="preview"))
                && std::env::args_os().len() == 1 { cross_notice::offer() } else { None };
            if unsafe { SetEvent(show.as_raw_handle()) } != 0 {
                drop(lock);
                if let Some(notice) = notice { notice.wait(); }
                return Ok(None);
            }
        }
        return Err("River 已在运行，请从系统托盘打开窗口".into());
    }
    let event = unsafe { CreateEventW(null(), 0, 0, signal.as_ptr()) };
    if event.is_null() {
        return Err("无法创建 River 窗口唤醒事件".into());
    }
    Ok(Some(Instance {
        show: unsafe { OwnedHandle::from_raw_handle(event) },
        _lock: lock,
    }))
}

pub enum Dispatch {
    Show,
    Quit,
    Messages,
}

impl Instance {
    // Only an authenticated child of our network owner calls this. The owner
    // keeps the actual mutex and library lock through desktop replacement.
    pub(crate) fn for_desktop() -> Result<Self> {
        let id = windows_sys::w!("Local\\River.Mihomo.6183741F-CC3D-46A8-BF9D-56A4468BFDF8.Show");
        let event = unsafe { OpenEventW(0x00100000, 0, id) }; // SYNCHRONIZE
        if event.is_null() { return Err("找不到网络进程的窗口事件".into()); }
        let show = unsafe { OwnedHandle::from_raw_handle(event) };
        let lock = show.try_clone().map_err(|_| "无法复制窗口事件")?;
        Ok(Self { show, _lock: lock })
    }

    pub fn requested(&self) -> bool {
        unsafe { WaitForSingleObject(self.show.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    /// Run on the tray owner thread, only after the egui event loop has returned.
    /// Pump all windows so that deferred destruction of the old GL window completes.
    pub fn wait(&self) -> Result<Dispatch> {
        self.wait_for(INFINITE)
    }

    /// A timeout returns control to the tray owner without installing a timer.
    pub fn wait_for(&self, timeout_ms: u32) -> Result<Dispatch> {
        let handle = self.show.as_raw_handle();
        unsafe {
            let result = MsgWaitForMultipleObjectsEx(
                1,
                &handle,
                timeout_ms,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            );
            if result == WAIT_OBJECT_0 {
                return Ok(Dispatch::Show);
            }
            if result == WAIT_TIMEOUT {
                return Ok(Dispatch::Messages);
            }
            if result != WAIT_OBJECT_0 + 1 {
                return Err("Windows 托盘消息循环失败".into());
            }
            let mut msg: MSG = std::mem::zeroed();
            // Bound each batch so the worker and the tray queue cannot starve.
            for _ in 0..64 {
                if PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) == 0 {
                    break;
                }
                if msg.message == WM_QUIT {
                    return Ok(Dispatch::Quit);
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Ok(Dispatch::Messages)
        }
    }
}

#[test]
fn zero_timeout_yields_and_consumes_a_pending_show_once() {
    let id = format!("Local\\River.WaitTest.{}", std::process::id());
    let primary = instance_with_name(&id, true).unwrap().unwrap();
    assert!(matches!(primary.wait_for(0), Ok(Dispatch::Messages)));
    assert!(instance_with_name(&id, false).is_err());
    assert!(!primary.requested());
    assert!(instance_with_name(&id, true).unwrap().is_none());
    assert!(matches!(primary.wait_for(0), Ok(Dispatch::Show)));
    assert!(matches!(primary.wait_for(0), Ok(Dispatch::Messages)));
}

#[test]
fn another_launch_requests_show_once_without_replacing_the_owner() {
    let id = format!("Local\\River.UnitTest.{}", std::process::id());
    let primary = instance_with_name(&id, true).unwrap().unwrap();
    assert!(!primary.requested());
    assert!(instance_with_name(&id, false).is_err());
    assert!(!primary.requested());
    assert!(instance_with_name(&id, true).unwrap().is_none());
    assert!(primary.requested());
    assert!(!primary.requested());
    drop(primary);
    assert!(instance_with_name(&id, true).unwrap().is_some());
}

pub fn seal(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, true)
}

pub fn open_sealed(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, false)
}

fn dpapi(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| "数据过大")?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI reads input synchronously and allocates output using LocalAlloc.
    // No machine-wide key or interactive prompt. Only this user's key can open it.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(if encrypt {
            "Windows 无法加密数据"
        } else {
            "数据已损坏或当前 Windows 账户无法解密"
        }
        .into());
    }
    if output.pbData.is_null() {
        return if output.cbData == 0 {
            Ok(Vec::new())
        } else {
            Err("Windows 未返回数据".into())
        };
    }
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = bytes.to_vec();
        if !encrypt {
            for byte in bytes {
                std::ptr::write_volatile(byte, 0);
            }
        }
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

/// Write to a sibling file before replacing the previous, known-good version.
/// The app is single-instance. Serialize writes to the same path within the app.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    crate::user_data::replace(path, data)
        .map_err(|_| "无法安全写入数据，请检查目录权限、文件占用及磁盘空间".to_string())
}

/// Copy a pre-validated resource in bounded chunks and publish only if absent.
/// A concurrent file creation (including a pre-existing staging link) must not
/// cause an overwrite. The caller keeps the verified input handle open.
pub(crate) fn copy_resource(path: &Path, source: fs::File) -> Result<()> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const MAX: u64 = 128 * 1024 * 1024;
    let len = source.metadata().map_err(|_| "无法读取地理数据长度")?.len();
    if len > MAX {
        return Err("地理数据过大".into());
    }
    static SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.{}.next", std::process::id(), id));
    let temp = PathBuf::from(name);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&temp)
            .map_err(|_| "无法创建独立缓存临时文件")?;
        let n = io::copy(&mut source.take(MAX + 1), &mut file).map_err(|_| "写入地理数据失败")?;
        if n != len {
            return Err("地理数据长度发生变化".into());
        }
        file.sync_all().map_err(|_| "无法保存地理数据")?;
    }
    publish(&temp, path)
}
fn publish(temp: &Path, path: &Path) -> Result<()> {
    let wide = |path: &Path| {
        path.as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let from = wide(temp);
    let to = wide(path);
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err("无法替换数据文件，请检查其是否被占用".into());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    ToggleWindow,
    Mode(&'static str),
    CycleMode,
    ToggleCore,
    RestartCore,
    ToggleProxy,
    ToggleTun,
    SelectProfile(usize),
    SelectNode(String, String),
    CloseAllConnections,
    CopyEnv(u8),
    Exit,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayProfile {
    pub slot: usize,
    pub name: String,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayGroup {
    pub name: String,
    pub now: String,
    pub nodes: Vec<(String, Option<u64>)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraySnapshot {
    pub running: bool,
    pub busy: bool,
    pub tun: bool,
    pub can_switch_profile: bool,
    pub can_close_all: bool,
    pub mode: String,
    pub proxy_on: bool,
    pub proxy_pending: bool,
    pub port: u16,
    pub profiles: Vec<TrayProfile>,
    pub groups: Vec<TrayGroup>,
}

pub fn env_shell_label(shell: u8) -> &'static str {
    match shell {
        0 => "PowerShell",
        1 => "CMD",
        2 => "Bash / Zsh",
        _ => "仅地址",
    }
}

pub fn env_command(port: u16, shell: u8) -> String {
    match shell {
        0 => format!(
            "$env:http_proxy=\"http://127.0.0.1:{port}\"; $env:https_proxy=\"http://127.0.0.1:{port}\"; $env:all_proxy=\"socks5://127.0.0.1:{port}\""
        ),
        1 => format!(
            "set http_proxy=http://127.0.0.1:{port} && set https_proxy=http://127.0.0.1:{port} && set all_proxy=socks5://127.0.0.1:{port}"
        ),
        2 => format!(
            "export http_proxy=http://127.0.0.1:{port} https_proxy=http://127.0.0.1:{port} all_proxy=socks5://127.0.0.1:{port}"
        ),
        _ => format!("127.0.0.1:{port}"),
    }
}

fn copy_text(owner: windows_sys::Win32::Foundation::HWND, text: &str) -> Result<()> {
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd: *mut core::ffi::c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut core::ffi::c_void;
        fn GlobalLock(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GlobalUnlock(hmem: *mut core::ffi::c_void) -> i32;
        fn GlobalFree(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let bytes = wide.len().saturating_mul(2);
    unsafe {
        if owner.is_null() || OpenClipboard(owner) == 0 {
            return Err("无法打开剪贴板".into());
        }
        let result = (|| -> Result<()> {
            let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if mem.is_null() {
                return Err("无法分配剪贴板内存".into());
            }
            let ptr = GlobalLock(mem).cast::<u16>();
            if ptr.is_null() {
                GlobalFree(mem);
                return Err("无法锁定剪贴板内存".into());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(mem);
            if EmptyClipboard() == 0 {
                GlobalFree(mem);
                return Err("无法清空剪贴板".into());
            }
            if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                GlobalFree(mem);
                return Err("无法写入剪贴板".into());
            }
            Ok(())
        })();
        CloseClipboard();
        result
    }
}

const AUTOSTART_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE: &str = "River";

pub fn autostart_command(exe: &Path, silent: bool) -> String {
    if silent {
        format!("\"{}\" --silent", exe.display())
    } else {
        format!("\"{}\"", exe.display())
    }
}

pub(crate) fn matches_launch(exe: &Path, raw: &str, tun: bool) -> bool {
    if tun {
        raw.eq_ignore_ascii_case(&login_tun_command(exe))
    } else {
        [false, true].iter().any(|&silent| raw.eq_ignore_ascii_case(&autostart_command(exe, silent)))
    }
}

pub(crate) fn validate_launch(cmd: &str) -> Result<()> {
    if cmd.encode_utf16().count() > 260 {
        return Err("启动命令过长，请将 River 解压到路径较短的目录再设置开机启动。".into());
    }
    Ok(())
}

pub fn autostart_enabled() -> bool {
    if cfg!(feature = "preview") {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(AUTOSTART_KEY, KEY_QUERY_VALUE) else {
        return false;
    };
    let Ok(value) = key.get_value::<String, _>(AUTOSTART_VALUE) else {
        return false;
    };
    matches_launch(&exe, &value, false) || matches_launch(&exe, &value, true)
}

pub(crate) fn login_tun_command(exe: &Path) -> String {
    format!("{} {}", autostart_command(exe, false), crate::login_tun::FLAG)
}

pub(crate) fn login_tun_enabled() -> bool {
    if cfg!(feature = "preview") { return false; }
    let Ok(exe) = std::env::current_exe() else { return false; };
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(AUTOSTART_KEY, KEY_QUERY_VALUE) else { return false; };
    key.get_value::<String,_>(AUTOSTART_VALUE)
        .is_ok_and(|s| matches_launch(&exe, &s, true))
}

pub(crate) fn set_login_tun(enable: bool, silent: bool) -> Result<()> {
    if cfg!(feature = "preview") { return Err(String::from("预览版不能修改自启动")); }
    let exe = std::env::current_exe().map_err(|_| String::from("无法定位 River"))?;
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(AUTOSTART_KEY, KEY_QUERY_VALUE | KEY_SET_VALUE)
        .map_err(|_| String::from("无法访问当前用户启动项"))?;
    let existing = key.get_value::<String,_>(AUTOSTART_VALUE)
        .map_err(|_| String::from("原启动项已改变，请检查开机设置"))?;
    let expected = matches_launch(&exe, &existing, !enable);
    if !expected { return Err(String::from("启动项已改变，已保留原设置")); }
    let cmd = if enable { login_tun_command(&exe) } else { autostart_command(&exe, silent) };
    validate_launch(&cmd)?;
    key.set_value(AUTOSTART_VALUE, &cmd).map_err(|_| String::from("无法保存启动项"))?;
    Ok(())
}

pub fn set_autostart(enabled: bool, silent: bool, expected_tun: Option<bool>) -> Result<()> {
    if cfg!(feature = "preview") {
        return Ok(());
    }
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(AUTOSTART_KEY, KEY_QUERY_VALUE | KEY_SET_VALUE)
        .map_err(|_| "无法访问当前用户开机启动项注册表")?;
    let exe = std::env::current_exe().map_err(|_| "无法定位当前程序路径")?;
    // Only an explicit opt-in can redirect an older installation's entry.
    if let Some(tun) = expected_tun {
        let current = key.get_value::<String,_>(AUTOSTART_VALUE)
            .map_err(|_| "启动项已改变，请检查开机设置")?;
        if !matches_launch(&exe, &current, tun) { return Err("启动项已改变，已保留原设置".into()); }
    } else if !enabled {
        return Err("请先确认当前启动项".into());
    }
    if !enabled {
        match key.delete_value(AUTOSTART_VALUE) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("无法移除开机启动项".into()),
        }
    }
    let exe_str = exe.to_string_lossy();
    if exe_str.is_empty() || exe_str.contains('"') || exe_str.chars().any(char::is_control) {
        return Err("当前程序路径不支持设置为开机启动".into());
    }
    let cmd = autostart_command(&exe, silent);
    validate_launch(&cmd)?;
    key.set_value(AUTOSTART_VALUE, &cmd)
        .map_err(|_| "无法写入开机启动项".into())
}

/// Strictly parses `clash://install-config?url=...&name=...` or
/// `clash-verge://install-config?url=...&name=...`.
/// Only HTTPS subscription URLs are accepted; never auto-imports without review.
pub fn parse_clash_uri(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if !scheme.eq_ignore_ascii_case("clash") && !scheme.eq_ignore_ascii_case("clash-verge") {
        return None;
    }
    let host = parsed.host_str().unwrap_or("");
    if !host.eq_ignore_ascii_case("install-config") {
        return None;
    }
    let mut sub_url: Option<String> = None;
    let mut name: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("url") && sub_url.is_none() {
            sub_url = Some(v.into_owned());
        } else if k.eq_ignore_ascii_case("name") && name.is_none() {
            name = Some(v.into_owned());
        }
    }
    let raw_url = sub_url?;
    let trimmed_url = raw_url.trim();
    if trimmed_url.is_empty()
        || trimmed_url.len() > 2048
        || trimmed_url.chars().any(char::is_control)
    {
        return None;
    }
    let target = url::Url::parse(trimmed_url).ok()?;
    if target.scheme() != "https" || !target.has_host() {
        return None;
    }
    let clean_name = name
        .as_deref()
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            target
                .host_str()
                .unwrap_or("订阅配置")
                .chars()
                .take(64)
                .collect()
        });
    Some((trimmed_url.to_owned(), clean_name))
}

mod uri;
pub use uri::{check_clash_scheme_policy, clash_scheme_state, set_clash_scheme, SchemeState};

#[derive(Serialize, Deserialize)]
struct PendingUri {
    url: String,
    name: String,
}

const PENDING_URI_FILE: &str = "pending-uri.bin";

pub fn has_pending_uri(dir: &Path) -> bool {
    dir.join(PENDING_URI_FILE).is_file()
}

pub fn stage_pending_uri(dir: &Path, url: &str, name: &str) -> Result<()> {
    let payload = serde_json::to_vec(&PendingUri {
        url: url.to_owned(),
        name: name.to_owned(),
    })
    .map_err(|_| "无法编码订阅链接")?;
    let sealed = seal(&payload)?;
    write_atomic(&dir.join(PENDING_URI_FILE), &sealed)
}

pub fn take_pending_uri(dir: &Path) -> Option<(String, String)> {
    let path = dir.join(PENDING_URI_FILE);
    let bytes = fs::read(&path).ok()?;
    let _ = fs::remove_file(&path);
    if bytes.is_empty() || bytes.len() > 16384 {
        return None;
    }
    let plain = open_sealed(&bytes).ok()?;
    let item: PendingUri = serde_json::from_slice(&plain).ok()?;
    let parsed_url = url::Url::parse(item.url.trim()).ok()?;
    if parsed_url.scheme() != "https" || !parsed_url.has_host() {
        return None;
    }
    Some((item.url, item.name))
}

// tray-icon 0.21.3, Windows backend: a mouse move arms this repeating
// 15 ms timer to report Leave. River only handles buttons, never hover.
// The ID is scoped to the dedicated tray HWND and dependency version.
const LEAVE_TIMER: usize = 6008;

fn cancel_unused_hover_timer(hwnd: usize) {
    if hwnd != 0 {
        // The Move callback is synchronous on the window owner thread.
        // The timer can already be absent if SetTimer failed.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::KillTimer(hwnd as _, LEAVE_TIMER);
        }
    }
}

#[cfg(test)]
#[test]
fn tray_timer_cleanup_is_local_and_idempotent() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, KillTimer, SetTimer, HWND_MESSAGE,
    };
    unsafe {
        let w = CreateWindowExW(
            0,
            windows_sys::w!("STATIC"),
            null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!w.is_null());
        assert_ne!(SetTimer(w, LEAVE_TIMER, 15, None), 0);
        assert_ne!(SetTimer(w, LEAVE_TIMER + 1, 15, None), 0);
        cancel_unused_hover_timer(w as usize);
        cancel_unused_hover_timer(w as usize);
        assert_eq!(KillTimer(w, LEAVE_TIMER), 0);
        assert_ne!(KillTimer(w, LEAVE_TIMER + 1), 0);
        assert_ne!(DestroyWindow(w), 0);
    }
}

mod end_session;
#[cfg(not(feature = "preview"))]
pub(crate) use end_session::SHUTDOWN_WAIT_MS;
mod hotkeys;
#[cfg(not(feature = "preview"))]
pub(crate) use hotkeys::check_copy_shortcut;
pub use hotkeys::{disabled_status as disabled_hotkeys, HotkeyStatus};
#[cfg(not(feature = "preview"))]
pub(crate) use end_session::offline_check as check_end_session;

fn truncate_menu(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn build_menu(snap: &TraySnapshot) -> Result<(Menu, HashMap<MenuId, TrayAction>)> {
    let mut map = HashMap::new();
    let mut items: Vec<Box<dyn IsMenuItem>> = Vec::new();
    let show = MenuItem::new("显示 River", true, None);
    map.insert(show.id().clone(), TrayAction::Show);
    items.push(Box::new(show));
    items.push(Box::new(PredefinedMenuItem::separator()));

    for (label, key) in [
        ("规则模式", "rule"),
        ("全局模式", "global"),
        ("直连模式", "direct"),
    ] {
        let item = CheckMenuItem::new(
            label,
            snap.running && !snap.busy,
            snap.running && snap.mode == key,
            None,
        );
        map.insert(item.id().clone(), TrayAction::Mode(key));
        items.push(Box::new(item));
    }
    items.push(Box::new(PredefinedMenuItem::separator()));

    let proxy_label = if snap.proxy_pending {
        "重试恢复系统代理"
    } else {
        "系统代理"
    };
    let proxy = CheckMenuItem::new(
        proxy_label,
        !snap.busy && (snap.running || snap.proxy_pending),
        snap.proxy_on,
        None,
    );
    map.insert(proxy.id().clone(), TrayAction::ToggleProxy);
    items.push(Box::new(proxy));

    let tun_label = if snap.tun && !snap.running {
        "TUN 模式（待启动）"
    } else {
        "TUN 模式"
    };
    let tun = CheckMenuItem::new(
        tun_label,
        !snap.busy && (!snap.running || snap.tun),
        snap.tun,
        None,
    );
    map.insert(tun.id().clone(), TrayAction::ToggleTun);
    items.push(Box::new(tun));

    let core_label = match (snap.running, snap.tun) {
        (true, true) => "停止 TUN",
        (true, false) => "停止内核",
        (false, true) => "启动 TUN",
        (false, false) => "启动内核",
    };
    let core_toggle = MenuItem::new(core_label, !snap.busy, None);
    map.insert(core_toggle.id().clone(), TrayAction::ToggleCore);
    items.push(Box::new(core_toggle));

    let restart = MenuItem::new("重启内核", snap.running && !snap.tun && !snap.busy, None);
    map.insert(restart.id().clone(), TrayAction::RestartCore);
    items.push(Box::new(restart));
    items.push(Box::new(PredefinedMenuItem::separator()));

    if !snap.profiles.is_empty() {
        let can_switch_profile = !snap.busy && snap.can_switch_profile;
        let mut p_items: Vec<Box<dyn IsMenuItem>> = Vec::new();
        for prof in snap.profiles.iter().take(24) {
            let item = CheckMenuItem::new(
                truncate_menu(&prof.name, 36),
                can_switch_profile,
                prof.selected,
                None,
            );
            map.insert(item.id().clone(), TrayAction::SelectProfile(prof.slot));
            p_items.push(Box::new(item));
        }
        let refs: Vec<&dyn IsMenuItem> = p_items.iter().map(|i| i.as_ref()).collect();
        let sub = Submenu::with_items("订阅配置", can_switch_profile, &refs)
            .map_err(|_| "无法创建配置子菜单")?;
        items.push(Box::new(sub));
    }

    if snap.running && !snap.groups.is_empty() {
        let mut g_menus: Vec<Box<dyn IsMenuItem>> = Vec::new();
        for g in snap.groups.iter().take(16) {
            let mut n_items: Vec<Box<dyn IsMenuItem>> = Vec::new();
            for (node, delay) in g.nodes.iter().take(64) {
                let text = match delay {
                    Some(ms) => format!("{}  ({ms} ms)", truncate_menu(node, 32)),
                    None => truncate_menu(node, 38),
                };
                let item = CheckMenuItem::new(text, !snap.busy, g.now == *node, None);
                map.insert(
                    item.id().clone(),
                    TrayAction::SelectNode(g.name.clone(), node.clone()),
                );
                n_items.push(Box::new(item));
            }
            if !n_items.is_empty() {
                let refs: Vec<&dyn IsMenuItem> = n_items.iter().map(|i| i.as_ref()).collect();
                let title = if g.now.is_empty() {
                    truncate_menu(&g.name, 28)
                } else {
                    format!(
                        "{}  [{}]",
                        truncate_menu(&g.name, 18),
                        truncate_menu(&g.now, 18)
                    )
                };
                let sub = Submenu::with_items(title, !snap.busy, &refs)
                    .map_err(|_| "无法创建节点子菜单")?;
                g_menus.push(Box::new(sub));
            }
        }
        if !g_menus.is_empty() {
            let refs: Vec<&dyn IsMenuItem> = g_menus.iter().map(|i| i.as_ref()).collect();
            let sub = Submenu::with_items("代理节点", !snap.busy, &refs)
                .map_err(|_| "无法创建代理节点菜单")?;
            items.push(Box::new(sub));
        }
    }

    items.push(Box::new(PredefinedMenuItem::separator()));
    let close_all = MenuItem::new("断开全部连接", snap.can_close_all && !snap.busy, None);
    map.insert(close_all.id().clone(), TrayAction::CloseAllConnections);
    items.push(Box::new(close_all));

    let env_ps = MenuItem::new("PowerShell", true, None);
    map.insert(env_ps.id().clone(), TrayAction::CopyEnv(0));
    let env_cmd = MenuItem::new("CMD", true, None);
    map.insert(env_cmd.id().clone(), TrayAction::CopyEnv(1));
    let env_bash = MenuItem::new("Bash / Zsh", true, None);
    map.insert(env_bash.id().clone(), TrayAction::CopyEnv(2));
    let env_addr = MenuItem::new(format!("仅地址 (127.0.0.1:{})", snap.port), true, None);
    map.insert(env_addr.id().clone(), TrayAction::CopyEnv(3));
    let env_sub = Submenu::with_items(
        "复制代理命令",
        true,
        &[&env_ps, &env_cmd, &env_bash, &env_addr],
    )
    .map_err(|_| "无法创建复制命令子菜单")?;
    items.push(Box::new(env_sub));

    items.push(Box::new(PredefinedMenuItem::separator()));
    let exit = MenuItem::new("退出 River", true, None);
    map.insert(exit.id().clone(), TrayAction::Exit);
    items.push(Box::new(exit));

    let refs: Vec<&dyn IsMenuItem> = items.iter().map(|i| i.as_ref()).collect();
    let menu = Menu::with_items(&refs).map_err(|_| "无法创建托盘菜单")?;
    Ok((menu, map))
}

pub struct Tray {
    // Subclasses must be removed before tray-icon destroys the native window.
    hotkeys: Option<hotkeys::Guard>,
    end: Option<end_session::Watch>,
    _icon: TrayIcon,
    actions: Arc<Mutex<HashMap<MenuId, TrayAction>>>,
    sender: mpsc::Sender<TrayAction>,
    wake: Arc<dyn Fn() + Send + Sync>,
    receiver: mpsc::Receiver<TrayAction>,
    last: Option<TraySnapshot>,
}

impl Tray {
    pub(crate) fn copy_env(&self, port: u16, shell: u8) -> Result<()> {
        let owner = self._icon.window_handle() as windows_sys::Win32::Foundation::HWND;
        copy_text(owner, &env_command(port, shell))
    }

    pub(crate) fn shutdown_cleanup(&self) -> Option<bool> {
        self.end.as_ref().map(|watch| watch.enabled())
    }
    pub(crate) fn set_shutdown_cleanup(&mut self, value: bool) -> std::result::Result<(), &'static str> {
        self.end.as_mut().ok_or("关机通知尚未就绪。")?.set_enabled(value)
    }

    pub(crate) fn watch_session_end(&mut self, finish: crate::worker::EndNotice) -> bool {
        if self.end.is_some() {
            return true;
        }
        let hwnd = self._icon.window_handle() as windows_sys::Win32::Foundation::HWND;
        self.end = end_session::Watch::attach(hwnd, finish);
        self.end.is_some()
    }

    pub(crate) fn set_hotkeys(&mut self, enabled: bool) -> Vec<HotkeyStatus> {
        self.hotkeys = None;
        if !enabled {
            return hotkeys::disabled_status();
        }
        let hwnd = self._icon.window_handle() as windows_sys::Win32::Foundation::HWND;
        let (guard, statuses) =
            hotkeys::Guard::attach(hwnd, self.sender.clone(), self.wake.clone());
        self.hotkeys = guard;
        statuses
    }

    pub(crate) fn sync(&mut self, snap: &TraySnapshot) {
        if let Some(watch) = &self.end {
            watch.set_tun(snap.running && snap.tun);
        }
        if self.last.as_ref() == Some(snap) {
            return;
        }
        let Ok((menu, map)) = build_menu(snap) else {
            return;
        };
        *self.actions.lock().unwrap_or_else(|e| e.into_inner()) = map;
        self._icon.set_menu(Some(Box::new(menu)));
        let mode_label = match snap.mode.as_str() {
            "global" => "全局",
            "direct" => "直连",
            _ => "规则",
        };
        let tip = if snap.running && snap.tun {
            format!("River · TUN 运行中 · {mode_label}")
        } else if snap.running {
            format!("River · 运行中 (127.0.0.1:{}) · {mode_label}", snap.port)
        } else {
            "River · Mihomo（已停止）".to_owned()
        };
        let _ = self._icon.set_tooltip(Some(tip));
        self.last = Some(snap.clone());
    }

    /// Build once on the thread that owns the window and pumps Windows messages.
    pub fn new(rgba: Vec<u8>, size: u32, wake: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        let icon = Icon::from_rgba(rgba, size, size).map_err(|_| "托盘图标无效")?;
        let initial = TraySnapshot::default();
        let (menu, map) = build_menu(&initial)?;
        let icon = TrayIconBuilder::new()
            .with_icon(icon)
            .with_tooltip("River · Mihomo")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()
            .map_err(|_| "无法创建系统托盘")?;

        let (sender, receiver) = mpsc::channel();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let actions = Arc::new(Mutex::new(map));
        let menu_actions = actions.clone();
        let menu_sender = sender.clone();
        let menu_wake = wake.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let action = menu_actions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&event.id)
                .cloned();
            if let Some(action) = action {
                if menu_sender.send(action).is_ok() {
                    menu_wake();
                }
            }
        }));
        let our_window = icon.window_handle() as usize;
        let our_id = icon.id().clone();
        let click_sender = sender.clone();
        let click_wake = wake.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if event.id() != &our_id {
                return;
            }
            if matches!(event, TrayIconEvent::Move { .. }) {
                cancel_unused_hover_timer(our_window);
                return;
            }
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) && click_sender.send(TrayAction::Show).is_ok()
            {
                click_wake();
            }
        }));
        Ok(Self {
            hotkeys: None,
            end: None,
            _icon: icon,
            actions,
            sender,
            wake,
            receiver,
            last: None,
        })
    }

    pub fn poll(&self) -> Option<TrayAction> {
        self.receiver.try_recv().ok()
    }
}

pub const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

pub fn normalize_bypass(use_default: bool, custom: &str) -> Option<String> {
    let mut entries: Vec<String> = Vec::new();
    let mut push_entry = |raw: &str| {
        let item = raw.trim();
        if item.is_empty()
            || item.len() > 128
            || item.contains('"')
            || item.chars().any(char::is_control)
        {
            return;
        }
        if !entries.iter().any(|existing| existing.eq_ignore_ascii_case(item)) {
            entries.push(item.to_owned());
        }
    };
    if use_default {
        for part in DEFAULT_BYPASS.split(';') {
            push_entry(part);
        }
    }
    for part in custom.split(|c| matches!(c, ';' | ',' | '\n' | '\r')) {
        push_entry(part);
    }
    if entries.is_empty() {
        return None;
    }
    let joined = entries.join(";");
    if joined.len() <= 4096 {
        Some(joined)
    } else {
        Some(joined.chars().take(4096).collect())
    }
}

pub fn uwp_exempt_all_command() -> &'static str {
    "Get-AppxPackage | ForEach-Object { CheckNetIsolation LoopbackExempt -a -n=\"$($_.PackageFamilyName)\" }"
}

pub fn uwp_loopback_list() -> Result<Vec<String>> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    if cfg!(feature = "preview") {
        return Ok(Vec::new());
    }
    let sysroot = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let exe = PathBuf::from(sysroot).join(r"System32\CheckNetIsolation.exe");
    let out = std::process::Command::new(exe)
        .args(["LoopbackExempt", "-s"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "无法运行 CheckNetIsolation.exe 读取 UWP 回环豁免列表")?;
    if !out.status.success() {
        return Err("读取 UWP 回环豁免列表失败".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut names = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Name:")
            .or_else(|| trimmed.strip_prefix("名称:"))
        {
            let value = rest.trim();
            if !value.is_empty() && !value.chars().any(char::is_control) {
                names.push(value.to_owned());
            }
        }
    }
    Ok(names)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Settings {
    enabled: Option<u32>,
    server: Option<String>,
    #[serde(default)]
    bypass: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    original: Settings,
    port: u16,
    // A crash during setup or restore may leave the server set, but disabled.
    transitioning: bool,
    #[serde(default)]
    bypass: Option<String>,
}

impl Lease {
    fn target(&self) -> Settings {
        Settings {
            enabled: Some(1),
            server: Some(format!("127.0.0.1:{}", self.port)),
            bypass: self
                .bypass
                .clone()
                .or_else(|| self.original.bypass.clone()),
        }
    }

    fn owns(&self, current: &Settings) -> bool {
        let target = self.target();
        current.server == target.server
            && (current.enabled == target.enabled
                || (self.transitioning && current.enabled == self.original.enabled))
    }
}

trait Backend: Send + Sync {
    fn read(&self) -> Result<Settings>;
    fn has_pac(&self) -> Result<bool>;
    fn recovery_port_clear(&self, port: u16) -> Result<bool>;
    fn set_server(&self, value: Option<&str>) -> Result<()>;
    fn set_bypass(&self, value: Option<&str>) -> Result<()>;
    fn set_enabled(&self, value: Option<u32>) -> Result<()>;
    fn guard_enable(&self, expected: &Settings) -> Result<()>;
    fn notify(&self) -> Result<()>;
    fn load(&self) -> Result<Option<Lease>>;
    fn save(&self, lease: Option<&Lease>) -> Result<()>;
}

struct Windows {
    journal: PathBuf,
}

const SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const SETTINGS_ERROR: &str = "Windows 代理设置不可用，请检查用户权限或组策略";
const UNSUPPORTED: &str = "现有代理设置格式不受支持，已保留原设置";
const CONFLICT: &str = "代理设置已被其他程序更改，River 已停止接管";

impl Windows {
    fn key(&self, flags: u32) -> Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(SETTINGS_KEY, flags)
            .map_err(|_| SETTINGS_ERROR.to_owned())
    }

    fn read_value(key: &RegKey, name: &str) -> Result<Option<RegValue>> {
        match key.get_raw_value(name) {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SETTINGS_ERROR.into()),
        }
    }

    fn string(raw: RegValue) -> Result<String> {
        if raw.vtype != REG_SZ || raw.bytes.len() % 2 != 0 || raw.bytes.len() > 65536 {
            return Err(UNSUPPORTED.into());
        }
        let mut words = raw
            .bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        if words.last() == Some(&0) {
            words.pop();
        }
        if words.contains(&0) {
            return Err(UNSUPPORTED.into());
        }
        String::from_utf16(&words).map_err(|_| UNSUPPORTED.into())
    }
}

// Read-only. A foreign system proxy or PAC would keep steering traffic
// to the previous core, even after Windows has accepted River's routes.
pub(crate) fn takeover_proxy_free() -> bool {
    let reader = Windows { journal: PathBuf::new() };
    reader.read().is_ok_and(|s| s.enabled.unwrap_or(0) == 0)
        && matches!(reader.has_pac(), Ok(false))
}

impl Backend for Windows {
    // A journal may outlive the old desktop. Only inspect the IPv4 endpoint
    // it used. Do not bind the port or send a probe to another application.
    fn recovery_port_clear(&self, port: u16) -> Result<bool> {
        use std::mem::{offset_of, size_of};
        use windows_sys::Win32::{
            Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
            NetworkManagement::IpHelper::{
                GetTcpTable2, MIB_TCPROW2, MIB_TCPTABLE2, MIB_TCP_STATE_LISTEN,
            },
        };
        const ERR: &str = "无法核实旧代理端口，已保留原设置和恢复记录";
        let mut data = Vec::<u32>::new();
        let mut bytes = 0u32;
        for _ in 0..4 {
            let ptr = if data.is_empty() {
                std::ptr::null_mut()
            } else {
                data.as_mut_ptr().cast::<MIB_TCPTABLE2>()
            };
            // SAFETY: the initial null request yields a byte count. Storage
            // is DWORD-aligned and resized before every subsequent request.
            let result = unsafe { GetTcpTable2(ptr, &mut bytes, 0) };
            if result == ERROR_INSUFFICIENT_BUFFER && bytes > 0 && bytes <= 128 * 1024 * 1024 {
                data.resize((bytes as usize).div_ceil(4), 0);
                continue;
            }
            let head = offset_of!(MIB_TCPTABLE2, table) / 4;
            let stride = size_of::<MIB_TCPROW2>() / 4;
            if result != NO_ERROR
                || data.len() < head
                || data.is_empty()
                || data[0] as usize > (data.len() - head) / stride
            {
                return Err(ERR.into());
            }
            let rows = data[head..].chunks_exact(stride).take(data[0] as usize);
            for r in rows {
                let addr = r[offset_of!(MIB_TCPROW2, dwLocalAddr) / 4];
                if r[offset_of!(MIB_TCPROW2, dwState) / 4] == MIB_TCP_STATE_LISTEN as u32
                    && u16::from_be(r[offset_of!(MIB_TCPROW2, dwLocalPort) / 4] as u16) == port
                    && (addr == 0 || addr.to_ne_bytes() == [127, 0, 0, 1])
                {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Err(ERR.into())
    }
    fn read(&self) -> Result<Settings> {
        let key = self.key(KEY_QUERY_VALUE)?;
        let enabled = match Self::read_value(&key, "ProxyEnable")? {
            Some(raw) if raw.vtype == REG_DWORD => {
                let value = u32::from_le_bytes(raw.bytes.try_into().map_err(|_| UNSUPPORTED)?);
                if value > 1 {
                    return Err(UNSUPPORTED.into());
                }
                Some(value)
            }
            Some(_) => return Err(UNSUPPORTED.into()),
            None => None,
        };
        let server = Self::read_value(&key, "ProxyServer")?
            .map(Self::string)
            .transpose()?;
        let bypass = Self::read_value(&key, "ProxyOverride")?
            .map(Self::string)
            .transpose()?;
        Ok(Settings {
            enabled,
            server,
            bypass,
        })
    }

    fn has_pac(&self) -> Result<bool> {
        let key = self.key(KEY_QUERY_VALUE)?;
        let pac = Self::read_value(&key, "AutoConfigURL")?
            .map(Self::string)
            .transpose()?;
        Ok(pac.is_some_and(|url| !url.trim().is_empty()))
    }

    fn set_server(&self, value: Option<&str>) -> Result<()> {
        let key = self.key(KEY_SET_VALUE)?;
        match value {
            Some(s) => key.set_value("ProxyServer", &s),
            // Only reached when this value did not exist before River created it.
            None => key.delete_value("ProxyServer"),
        }
        .map_err(|_| SETTINGS_ERROR.to_owned())
    }

    fn set_bypass(&self, value: Option<&str>) -> Result<()> {
        let key = self.key(KEY_SET_VALUE)?;
        match value {
            Some(s) => key.set_value("ProxyOverride", &s),
            None => match key.delete_value("ProxyOverride") {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
        }
        .map_err(|_| SETTINGS_ERROR.to_owned())
    }

    fn set_enabled(&self, value: Option<u32>) -> Result<()> {
        let key = self.key(KEY_SET_VALUE)?;
        match value {
            Some(n) => key.set_value("ProxyEnable", &n),
            None => key.delete_value("ProxyEnable"),
        }
        .map_err(|_| SETTINGS_ERROR.to_owned())
    }

    fn guard_enable(&self, expected: &Settings) -> Result<()> {
        // Stage the bit privately. Recheck committed values while holding the
        // transaction, and never fall back to a blind write on conflict.
        let tx = winreg::transaction::Transaction::new().map_err(|_| SETTINGS_ERROR)?;
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_transacted_with_flags(SETTINGS_KEY, &tx, KEY_SET_VALUE)
            .map_err(|_| SETTINGS_ERROR)?;
        key.set_value("ProxyEnable", &1u32).map_err(|_| SETTINGS_ERROR)?;
        if self.has_pac()? || self.read()? != *expected {
            return Err("代理设置有变，守卫已取消恢复".into());
        }
        drop(key);
        tx.commit().map_err(|_| "代理守卫更新失败，未强制覆盖".into())
    }

    fn notify(&self) -> Result<()> {
        // Broadcast a change and refresh WinINet. We never touch WinHTTP,
        // interface settings, ProxyOverride, PAC URLs, or machine policy.
        let update = |option| unsafe { InternetSetOptionW(null_mut(), option, null_mut(), 0) != 0 };
        let changed = update(INTERNET_OPTION_SETTINGS_CHANGED);
        let broadcast = update(INTERNET_OPTION_PROXY_SETTINGS_CHANGED);
        let refreshed = update(INTERNET_OPTION_REFRESH);
        if (changed || broadcast) && refreshed {
            Ok(())
        } else {
            Err("Windows 无法刷新代理设置".into())
        }
    }

    fn load(&self) -> Result<Option<Lease>> {
        let bytes = match fs::read(&self.journal) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("无法读取代理恢复记录".into()),
            Ok(bytes) if bytes.is_empty() => return Ok(None),
            Ok(bytes) => bytes,
        };
        let decoded = open_sealed(&bytes)?;
        let lease: Lease = serde_json::from_slice(&decoded).map_err(|_| "代理恢复记录损坏")?;
        if lease.port == 0
            || lease.original.enabled.is_some_and(|n| n > 1)
            || lease
                .original
                .server
                .as_ref()
                .is_some_and(|s| s.contains('\0'))
        {
            return Err("代理恢复记录无效".into());
        }
        Ok(Some(lease))
    }

    fn save(&self, lease: Option<&Lease>) -> Result<()> {
        let bytes = match lease {
            Some(value) => seal(&serde_json::to_vec(value).map_err(|_| "无法生成代理恢复记录")?)?,
            None => Vec::new(),
        };
        write_atomic(&self.journal, &bytes)
    }
}

pub(crate) mod guard;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProxyState {
    Off,
    On,
    RestorePending,
}

pub struct Proxy {
    backend: Box<dyn Backend>,
    lease: Option<Lease>,
    restore_pending: bool,
    from_disk: bool,
}

impl Proxy {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            backend: Box::new(Windows {
                journal: data_dir.join("proxy-recovery.bin"),
            }),
            lease: None,
            restore_pending: false,
            from_disk: false,
        }
    }

    /// Call after claiming the single-instance handle and before starting a core.
    /// A normal first launch touches neither the registry nor the journal.
    pub fn recover(&mut self) -> Result<()> {
        if cfg!(all(feature = "preview", not(test))) {
            return Ok(());
        }
        if self.lease.is_none() {
            self.restore_pending = true;
            self.lease = self.backend.load()?;
            self.from_disk = self.lease.is_some();
            self.restore_pending = false;
        }
        self.disable()
    }

    pub fn state(&self) -> ProxyState {
        if self.restore_pending {
            ProxyState::RestorePending
        } else if self.is_active() {
            ProxyState::On
        } else {
            ProxyState::Off
        }
    }

    pub fn is_active(&self) -> bool {
        self.lease.as_ref().is_some_and(|lease| {
            self.backend
                .read()
                .is_ok_and(|current| current == lease.target())
        })
    }

    /// Only call following an explicit request, after the loopback port is ready.
    #[cfg(test)]
    pub fn enable(&mut self, port: u16) -> Result<()> {
        self.enable_with_bypass(port, None)
    }

    pub fn enable_with_bypass(&mut self, port: u16, bypass: Option<String>) -> Result<()> {
        if cfg!(all(feature = "preview", not(test))) {
            return Err("预览模式禁止设置系统代理".into());
        }
        if port == 0 {
            return Err("代理端口不能为 0".into());
        }
        if self
            .lease
            .as_ref()
            .is_some_and(|l| l.port == port && l.bypass == bypass)
            && self.state() == ProxyState::On
        {
            return Ok(());
        }
        self.recover()?;
        if self.backend.has_pac()? {
            return Err("系统已设置 PAC 脚本。为保留现有配置，River 未接管代理".into());
        }
        let mut lease = Lease {
            original: self.backend.read()?,
            port,
            transitioning: true,
            bypass,
        };
        if lease.original.enabled.unwrap_or_default() != 0 {
            return Err(
                "系统代理已经启用。请先在原客户端关闭已有代理，River 已保留当前设置".into(),
            );
        }
        self.backend.save(Some(&lease))?;
        self.from_disk = false;
        self.lease = Some(lease.clone());
        let mut apply = || -> Result<()> {
            self.change(lease.original.clone(), lease.target(), true)?;
            self.backend.notify()?;
            if self.backend.read()? != lease.target() {
                return Err(CONFLICT.into());
            }
            lease.transitioning = false;
            self.backend.save(Some(&lease))
        };
        if let Err(reason) = apply() {
            if let Err(restore) = self.disable() {
                return Err(format!("{reason}，恢复时出现问题，请重试。{restore}"));
            }
            return Err(reason);
        }
        self.lease = Some(lease);
        Ok(())
    }

    pub fn disable(&mut self) -> Result<()> {
        // Keep a failed journal read visible until an explicit recovery retry.
        if self.lease.is_none() {
            return Ok(());
        }
        let result = self.restore();
        // A conflict releases the lease without overwriting another app's settings.
        self.restore_pending = result.is_err() && self.lease.is_some();
        result
    }

    fn restore(&mut self) -> Result<()> {
        let Some(mut lease) = self.lease.clone() else {
            return Ok(());
        };
        let current = self.backend.read()?;
        let owned = lease.owns(&current);
        if owned && current != lease.original {
            // A different client may now own exactly this address. A failed
            // check keeps the journal, even on Drop and explicit retries.
            if self.from_disk
                && (self.backend.has_pac()? || !self.backend.recovery_port_clear(lease.port)?)
            {
                return Err("检测到 PAC 或有程序占用旧代理端口。已保留系统设置和恢复记录，请确认端口空闲后重试恢复".into());
            }
            let desired = lease.restore_target(&current);
            if !lease.transitioning || desired != lease.original {
                lease.transitioning = true;
                // A notification retry must compare against the preserved bypass.
                lease.original = desired.clone();
                // A full disk must not prevent restoring the original settings.
                let _ = self.backend.save(Some(&lease));
                self.lease = Some(lease.clone());
            }
            self.change(current.clone(), desired, false)?;
            self.backend.notify()?;
        } else if lease.transitioning && current == lease.original {
            // Retry a failed notification after a restore, with no registry writes.
            self.backend.notify()?;
        }
        self.backend.save(None)?;
        self.lease = None;
        self.from_disk = false;
        if !owned && current != lease.original {
            return Err(CONFLICT.into());
        }
        Ok(())
    }

    fn change(&self, mut current: Settings, desired: Settings, enabling: bool) -> Result<()> {
        // Verify ownership between writes. Set the server/bypass before enabling, and
        // disable before restoring a previous inactive or absent server/bypass.
        for server in [enabling, !enabling] {
            if self.backend.read()? != current {
                return Err(CONFLICT.into());
            }
            if server && current.server != desired.server {
                self.backend.set_server(desired.server.as_deref())?;
                current.server.clone_from(&desired.server);
            }
            if server && current.bypass != desired.bypass {
                if self.backend.read()? != current {
                    return Err(CONFLICT.into());
                }
                self.backend.set_bypass(desired.bypass.as_deref())?;
                current.bypass.clone_from(&desired.bypass);
            }
            if !server && current.enabled != desired.enabled {
                self.backend.set_enabled(desired.enabled)?;
                current.enabled = desired.enabled;
            }
        }
        Ok(())
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct State {
        settings: Settings,
        record: Option<Lease>,
        pac: bool,
        deny_enable: bool,
        deny_backup: bool,
        deny_read: bool,
        deny_load: bool,
        reused_port: bool,
        failed_port_check: bool,
        writes: usize,
    }

    #[derive(Default, Clone)]
    struct Memory(Arc<Mutex<State>>);

    impl Backend for Memory {
        fn guard_enable(&self, expected: &Settings) -> Result<()> {
            if self.has_pac()? || self.read()? != *expected {
                return Err(CONFLICT.into());
            }
            self.set_enabled(Some(1))
        }
        fn recovery_port_clear(&self, _: u16) -> Result<bool> {
            let s = self.0.lock().unwrap();
            if s.failed_port_check {
                return Err("query".into());
            }
            Ok(!s.reused_port)
        }
        fn read(&self) -> Result<Settings> {
            let store = self.0.lock().unwrap();
            if store.deny_read {
                return Err("read blocked".into());
            }
            Ok(store.settings.clone())
        }
        fn has_pac(&self) -> Result<bool> {
            Ok(self.0.lock().unwrap().pac)
        }
        fn set_server(&self, value: Option<&str>) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.settings.server = value.map(String::from);
            state.writes += 1;
            Ok(())
        }
        fn set_bypass(&self, value: Option<&str>) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.settings.bypass = value.map(String::from);
            state.writes += 1;
            Ok(())
        }
        fn set_enabled(&self, value: Option<u32>) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.deny_enable {
                return Err("mock".into());
            }
            state.settings.enabled = value;
            state.writes += 1;
            Ok(())
        }
        fn notify(&self) -> Result<()> {
            Ok(())
        }
        fn load(&self) -> Result<Option<Lease>> {
            let store = self.0.lock().unwrap();
            if store.deny_load {
                return Err("cannot load".into());
            }
            Ok(store.record.clone())
        }
        fn save(&self, lease: Option<&Lease>) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.deny_backup {
                return Err("mock".into());
            }
            state.record = lease.cloned();
            Ok(())
        }
    }

    impl Memory {
        fn client(&self) -> Proxy {
            Proxy {
                backend: Box::new(self.clone()),
                lease: None,
                restore_pending: false,
                from_disk: false,
            }
        }
    }

    #[test]
    fn core_crash_preserves_pending_restore_and_failure_reason() {
        use crate::worker::{unexpected_exit, Event};
        for fail_read in [true, false] {
            let store = Memory::default();
            let mut proxy = store.client();
            proxy.enable(8111).unwrap();
            {
                let mut state = store.0.lock().unwrap();
                state.deny_read = fail_read;
                state.deny_enable = !fail_read;
            }
            let (tx, rx) = std::sync::mpsc::channel();
            unexpected_exit(
                &mut proxy,
                |event| tx.send(event).unwrap(),
                "Mihomo 内核提前退出",
            );
            assert!(matches!(
                rx.try_recv(),
                Ok(Event::Stopped(ProxyState::RestorePending))
            ));
            let Ok(Event::Error(msg)) = rx.try_recv() else {
                panic!("missing recovery error")
            };
            assert!(
                msg.contains("重试恢复")
                    && msg.contains(if fail_read { "read blocked" } else { "mock" })
            );
            assert!(rx.try_recv().is_err());
            assert!(store.load().unwrap().is_some());
            assert_eq!(proxy.state(), ProxyState::RestorePending);
            {
                let mut state = store.0.lock().unwrap();
                state.deny_read = false;
                state.deny_enable = false;
            }
            proxy.recover().unwrap();
            assert_eq!(proxy.state(), ProxyState::Off);
            assert_eq!(store.read().unwrap(), Settings::default());
            assert!(store.load().unwrap().is_none());
        }
    }

    #[test]
    fn unreadable_journal_remains_retryable_without_a_core() {
        let store = Memory::default();
        let mut proxy = store.client();
        store.0.lock().unwrap().deny_load = true;
        assert!(proxy.recover().is_err());
        assert_eq!(proxy.state(), ProxyState::RestorePending);
        proxy.disable().unwrap();
        assert_eq!(proxy.state(), ProxyState::RestorePending);
        store.0.lock().unwrap().deny_load = false;
        proxy.recover().unwrap();
        assert_eq!(proxy.state(), ProxyState::Off);
        assert_eq!(store.0.lock().unwrap().writes, 0);
    }

    #[test]
    fn restores_old_proxy_and_absent_values() {
        for enabled in [None, Some(0)] {
            for server in [
                None,
                Some("http=127.0.0.1:8080;https=localhost:8443".to_owned()),
            ] {
                let original = Settings {
                    enabled,
                    server,
                    bypass: None,
                };
                let store = Memory::default();
                store.0.lock().unwrap().settings = original.clone();
                let mut proxy = store.client();
                proxy.recover().unwrap();
                assert_eq!(store.0.lock().unwrap().writes, 0);
                proxy.enable(7899).unwrap();
                proxy.enable(7899).unwrap();
                assert!(proxy.is_active());
                assert_eq!(
                    store.read().unwrap().server.as_deref(),
                    Some("127.0.0.1:7899")
                );
                drop(proxy);
                assert_eq!(store.read().unwrap(), original);
                assert!(store.load().unwrap().is_none());
            }
        }
    }

    #[test]
    fn existing_enabled_proxy_is_not_taken_over() {
        for server in [
            None,
            Some("127.0.0.1:8888".into()),
            Some("127.0.0.1:8889".into()),
        ] {
            let store = Memory::default();
            let original = Settings {
                enabled: Some(1),
                server,
                bypass: None,
            };
            store.0.lock().unwrap().settings = original.clone();
            assert!(store.client().enable(8888).is_err());
            assert_eq!(store.read().unwrap(), original);
            assert!(store.load().unwrap().is_none());
            assert_eq!(store.0.lock().unwrap().writes, 0);
        }
    }

    #[test]
    fn ambiguous_recovery_does_not_write_on_retry_or_drop() {
        for cause in 0..3 {
            let store = Memory::default();
            let lease = Lease {
                original: Settings::default(),
                port: 8901,
                transitioning: false,
                bypass: None,
            };
            store.save(Some(&lease)).unwrap();
            {
                let mut s = store.0.lock().unwrap();
                s.settings = lease.target();
                s.pac = cause == 0;
                s.reused_port = cause == 1;
                s.failed_port_check = cause == 2;
            }
            let mut client = store.client();
            assert!(client.recover().is_err());
            assert!(client.recover().is_err());
            assert_eq!(client.state(), ProxyState::RestorePending);
            drop(client);
            assert_eq!(store.0.lock().unwrap().writes, 0);
            assert!(store.load().unwrap().is_some());
            assert_eq!(store.read().unwrap(), lease.target());
            {
                let mut s = store.0.lock().unwrap();
                s.pac = false;
                s.reused_port = false;
                s.failed_port_check = false;
            }
            store.client().recover().unwrap();
            assert!(store.load().unwrap().is_none());
            assert_eq!(store.read().unwrap(), lease.original);
        }
    }

    #[test]
    fn never_overrides_external_changes_after_activation() {
        for external in [
            Settings {
                enabled: Some(1),
                server: Some("localhost:7000".into()),
                bypass: None,
            },
            Settings {
                enabled: Some(0),
                server: Some("127.0.0.1:7899".into()),
                bypass: None,
            },
        ] {
            let store = Memory::default();
            store.0.lock().unwrap().settings.enabled = Some(0);
            let mut proxy = store.client();
            proxy.enable(7899).unwrap();
            store.0.lock().unwrap().settings = external.clone();
            let count = store.0.lock().unwrap().writes;
            assert!(!proxy.is_active());
            assert!(proxy.disable().is_err());
            assert_eq!(proxy.state(), ProxyState::Off);
            assert_eq!(store.read().unwrap(), external);
            assert_eq!(store.0.lock().unwrap().writes, count);
            assert!(store.load().unwrap().is_none());
        }
    }

    #[test]
    fn failed_setup_restores_partial_changes() {
        let store = Memory::default();
        store.0.lock().unwrap().deny_enable = true;
        assert!(store.client().enable(8111).is_err());
        assert_eq!(store.read().unwrap(), Settings::default());
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn recovery_recognizes_interrupted_operation() {
        for transitioning in [false, true] {
            let store = Memory::default();
            let original = Settings {
                enabled: Some(0),
                server: Some("localhost:8080".into()),
                bypass: None,
            };
            let lease = Lease {
                original: original.clone(),
                port: 8111,
                transitioning,
                bypass: None,
            };
            let mut current = lease.target();
            if transitioning {
                current.enabled = Some(0);
            }
            store.save(Some(&lease)).unwrap();
            store.0.lock().unwrap().settings = current;
            store.client().recover().unwrap();
            assert_eq!(store.read().unwrap(), original);
            assert!(store.load().unwrap().is_none());
        }
    }

    #[test]
    fn no_writes_without_backup_or_with_pac_or_invalid_port() {
        let store = Memory::default();
        let mut proxy = store.client();
        assert!(proxy.enable(0).is_err());
        store.0.lock().unwrap().pac = true;
        assert!(proxy.enable(8888).is_err());
        store.0.lock().unwrap().pac = false;
        store.0.lock().unwrap().deny_backup = true;
        assert!(proxy.enable(8888).is_err());
        assert_eq!(store.0.lock().unwrap().writes, 0);
    }

    #[test]
    fn dpapi_round_trip_and_integrity() {
        let synthetic = "River 本地测试".as_bytes();
        let mut bytes = seal(synthetic).unwrap();
        assert_eq!(open_sealed(&bytes).unwrap(), synthetic);
        *bytes.last_mut().unwrap() ^= 1;
        assert!(open_sealed(&bytes).is_err());
    }
}
