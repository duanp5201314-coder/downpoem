#![windows_subsystem = "windows"]
mod activity;
#[path = "desktop_api.rs"]
mod api;
mod app;
mod archive;
mod bundle;
mod compat;
#[cfg(test)]
mod compat_tests;
mod design;
mod diagnostics;
#[cfg(test)]
mod e2e;
mod engine;
mod enhance;
mod extension_ui;
mod extensions;
mod fetchinfo;
#[cfg(test)]
mod file_tests;
mod frame_stats;
mod independence;
mod inline_files;
mod core_pin;
mod load_policy;
mod local_file;
mod security;
mod latency;
mod layers;
mod local_copy;
#[path = "desktop_loopback.rs"]
mod loopback;
mod manual_update;
mod merge;
mod meter;
mod migration;
#[cfg(test)]
mod migration_tests;
mod native;
mod node_links;
mod node_ss;
#[cfg(test)]
mod node_tests;
mod node_url;
mod node_vmess;
mod pages;
mod painter;
mod platform;
mod portable_config;
mod preferences;
#[cfg(feature = "preview")]
mod preview;
mod profiles;
mod provider_mrs;
mod refresh;
mod release_update;
#[cfg(not(feature = "preview"))]
mod render_check;
mod schedule;
mod selections;
mod settings_ui;
mod signal;
#[cfg(not(feature = "preview"))]
mod trial;
mod login_tun;
mod takeover;
mod tunnel;
mod user_data;
mod worker;
mod worker_wire;
mod continuity;

fn main() {
    // Check the token even when an elevated parent bypasses the UAC prompt.
    // No profile, command, IPC, or UI handling is permitted before this.
    if !load_policy::system_libraries_only() || !security::standard_user() {
        eprintln!("安全便携版只允许在普通权限下运行，未打开配置。");
        std::process::exit(3);
    }
    // Packaging diagnostics must never signal an existing desktop or load a
    // user's configuration, even when a required asset is missing.
    {
        let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    #[cfg(not(feature = "preview"))]
    if let Some(mode @ ("--check-cross" | "--check-cross-source" | "--check-cross-target" | "--check-cross-recover"))
        = args.first().and_then(|s| s.to_str())
    {
        if args.len() == 1 {
            match continuity::cross_check(mode) {
                Ok(()) => {
                    if mode == "--check-cross" { println!("River · offline cross OK"); }
                    std::process::exit(0);
                }
                Err(e) if mode == "--check-cross" => eprintln!("offline cross: {e:#}"),
                Err(_) => {}
            }
        }
        std::process::exit(2);
    }
    #[cfg(not(feature = "preview"))]
    if args.first().is_some_and(|v| v == "--check-seamless-files") {
        if args.len()==1 {
            match release_update::check_files() {
                Ok(())=>{println!("River · offline exchange OK");std::process::exit(0);}
                Err(e)=>eprintln!("offline exchange: {e:#}"),
            }
        }
        std::process::exit(2);
    }
    #[cfg(not(feature="preview"))]
    if args.first().is_some_and(|v| v == "--check-seamless") {
        if args.len()==1 {
            match continuity::offline_check() {
                Ok(()) => {println!("River · offline handover OK");std::process::exit(0);}
                Err(e) => eprintln!("offline handover: {e:#}"),
            }
        }
        std::process::exit(2);
    }
    #[cfg(not(feature="preview"))]
    if args.len()==1 && args[0].to_str().is_some_and(|v| matches!(v,"--check-seamless-peer"|"--check-seamless-reject"|"--check-seamless-link")) {
        std::process::exit(if continuity::lab_child(args[0].to_str().unwrap()).is_ok(){0}else{2});
    }
    #[cfg(not(feature = "preview"))]
    if args.first().is_some_and(|v| v == "--check-updater") {
        if args.len() == 1 && release_update::offline_check().is_ok() {
            println!("River · offline updater OK");
            std::process::exit(0);
        }
        std::process::exit(2);
    }
    if args.iter().any(|v| v == "--river-js-stdio") {
        eprintln!("此版本已停用 JavaScript 扩展。");
        std::process::exit(1);
    }
    if args.first().is_some_and(|v| v == "--check-private-storage") {
        if args.len() == 1 && user_data::isolated_check().is_ok() {
            println!("River · private storage OK");
            std::process::exit(0);
        }
        std::process::exit(2);
    }
    if args.first().is_some_and(|v| v == "--check-core-policy") {
        if args.len() == 1 && bundle::check_policy().is_ok() {
            println!("River · core policy OK");
            std::process::exit(0);
        }
        std::process::exit(2);
    }
    if args.first().is_some_and(|v| v == "--check-extension-safety") {
        if args.len() == 1 && extensions::offline_security_check().is_ok() {
            println!("River · extension safety OK");
            std::process::exit(0);
        }
        std::process::exit(2);
    }
        #[cfg(not(feature = "preview"))]
        if args.first().is_some_and(|v| v == "--check-tun-state") {
            if args.len() != 1 {
                std::process::exit(2);
            }
            let mut failed = false;
            for (name, check) in [
                (
                    "guard",
                    tunnel::guard::offline_check as fn() -> anyhow::Result<()>,
                ),
                ("worker", worker::check_start_state),
                ("session-end", platform::check_end_session),
                ("display", app::River::check_start_state),
                ("login-tun", login_tun::offline_check),
                ("takeover", takeover::offline_check),
                ("takeover-ui", app::River::check_takeover_panel),
                ("copy-shortcut", platform::check_copy_shortcut),
                ("protocol-ownership", platform::check_clash_scheme_policy),
                ("preview-redaction", engine::check_preview_redaction),
                ("proxy-guard", worker::check_proxy_guard),
            ] {
                if check().is_err() {
                    eprintln!("Offline TUN state check failed ({name})");
                    failed = true;
                }
            }
            if failed {
                std::process::exit(2);
            }
            println!("River {} · offline TUN state OK", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        #[cfg(not(feature = "preview"))]
        if args.first().is_some_and(|v| v == "--tun-status") {
            if args.len() != 1 {
                std::process::exit(2);
            }
            match tunnel::guard::report() {
                Ok((report, _)) => println!("{report}"),
                Err(_) => {
                    eprintln!("无法读取 TUN 状态。未更改网卡、服务或授权。");
                    std::process::exit(2);
                }
            }
            std::process::exit(0);
        }
        if args.first().is_some_and(|v| v == "--check-activity") {
            if args.len() == 1
                && activity::offline_check().is_ok()
                && meter::offline_check().is_ok()
                && frame_stats::offline_check().is_ok()
            {
                println!("River {} · offline activity OK", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            std::process::exit(2);
        }
        if let Some(code) = meter::diagnostic(&args) {
            std::process::exit(code);
        }
        #[cfg(not(feature = "preview"))]
        if let Some(code) = render_check::cli(&args) {
            std::process::exit(code);
        }
        if let Some(code) = independence::cli(&args).or_else(|| migration::save_cli(&args)) {
            std::process::exit(code);
        }
    }
    #[cfg(not(feature = "preview"))]
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from(continuity::DESKTOP)]) {
        std::process::exit(if continuity::desktop().is_ok() {0} else {2});
    }
    if let Some(code) = tunnel::bootstrap() {
        std::process::exit(code)
    }
    // A misspelled diagnostic must never wake an existing desktop, load a
    // profile library or run the proxy recovery path.
    #[cfg(not(feature = "preview"))]
    if std::env::args_os().nth(1).is_some()
        && trial_key(std::env::args_os().skip(1)).is_none()
        && !silent_arg(std::env::args_os().skip(1))
        && !login_tun::requested(std::env::args_os().skip(1))
        && !updated_launch()
        && clash_uri_arg(std::env::args_os().skip(1)).is_none()
    {
        eprintln!("River 参数无效，未启动桌面。");
        std::process::exit(2)
    }
    if let Err(e) = run() {
        #[cfg(not(feature = "preview"))]
        if release_update::awaiting_restart() {
            // The retiring desktop will observe EOF and perform rollback.
            std::process::exit(2);
        }
        #[cfg(not(feature = "preview"))]
        if trial_key(std::env::args_os().skip(1)).is_some() {
            // run() already returned, so all worker, service and tray owners were dropped.
            std::process::exit(trial::failure_code(&e));
        }

        let msg: Vec<u16> = format!("River 无法打开\n\n{e}\0").encode_utf16().collect();
        #[cfg(feature = "preview")]
        eprintln!("{e}");
        #[cfg(not(feature = "preview"))]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::*;
            MessageBoxW(
                std::ptr::null_mut(),
                msg.as_ptr(),
                windows_sys::w!("River"),
                MB_OK | MB_ICONWARNING,
            );
        }
        #[cfg(feature = "preview")]
        let _ = msg;
    }
}

fn run() -> Result<(), String> {
    #[cfg(not(feature = "preview"))]
    let normal = trial_key(std::env::args_os().skip(1)).is_none();
    #[cfg(not(feature = "preview"))]
    if login_tun::requested(std::env::args_os().skip(1)) && !platform::login_tun_enabled() {
        return Err("登录自动 TUN 未在当前账户为此程序启用。".into());
    }
    #[cfg(feature = "preview")]
    let normal = true;
    #[cfg(not(feature = "preview"))]
    let incoming_uri = clash_uri_arg(std::env::args_os().skip(1));
    #[cfg(not(feature = "preview"))]
    if let Some((url, name)) = &incoming_uri {
        if let Ok(dir) = profiles::data_dir() {
            let _ = platform::stage_pending_uri(&dir, url, name);
        }
    }
    let Some(owner) = platform::single_instance(normal)? else {
        return Ok(());
    };

    #[cfg(not(feature = "preview"))]
    let dir = profiles::data_dir().map_err(|e| e.to_string())?;
    #[cfg(feature = "preview")]
    let dir = preview::dir();
    // The single-instance mutex is per Windows session. The configuration
    // directory and proxy journal are shared by sessions of the same user.
    #[cfg(not(feature = "preview"))]
    let _directory_guard = platform::lock_library(&dir)?;
    #[cfg(not(feature = "preview"))]
    if normal {
        let image = std::env::current_exe().map_err(|_| "无法定位 River 程序")?;
        release_update::recover_startup(&image, updated_launch())
            .map_err(|_| "检测到中断的更新，未能安全恢复。请保留更新目录，在停核后使用 previous 中的完整备份或重新完整解压。")?;
        return continuity::start(dir, _directory_guard, owner, updated_launch(),
            silent_arg(std::env::args_os().skip(1)), incoming_uri.is_some());
    }
    let lib = profiles::Library::open_desktop(&dir).map_err(|e| e.to_string())?;
    let mut event_loop = native::event_loop()?;
    let mut client = app::River::new(dir, lib);
    // Explicit one-shot trial. Normal double-clicks never start networking
    // unless the user explicitly opted into auto-start ordinary proxy.
    #[cfg(not(feature = "preview"))]
    if let Some(key) = trial_key(std::env::args_os().skip(1)) {
        let gate = trial::Gate::open(&key).ok_or("未找到试用连接的保护进程")?;
        if !tunnel::available() {
            return Err("按需服务不可用".into());
        }
        gate.arm()?;
        client.tun = true;
        client.start();
        gate.confirm(&mut client)?;
    } else {
        client.enable_release_checks();
        if client.lib.auto_start_core && !updated_launch() {
            client.auto_start_on_launch();
        }
        let has_uri = incoming_uri.is_some();
        if has_uri {
            client.consume_pending_uri();
        }
        let silent = !updated_launch() && !has_uri && (silent_arg(std::env::args_os().skip(1)) || client.lib.silent_start);
        if silent && client.tray.is_some() {
            client.park = true;
            if !client.after_window(&owner)? {
                return Ok(());
            }
        }
    }
    loop {
        native::open(&mut event_loop, &mut client, &owner)?;
        #[cfg(not(feature = "preview"))]
        if let Some(plan) = client.take_release_update() {
            // Quiesce the tray and join the worker. Keep both locks through
            // the switch, then allow the new process to acquire them.
            drop(client);
            drop(event_loop);
            let installed = plan.install()?;
            drop(_directory_guard);
            drop(owner);
            return installed.restart();
        }
        if !client.after_window(&owner)? {
            return Ok(());
        }
    }
}

#[cfg(not(feature = "preview"))]
fn updated_launch() -> bool {
    std::env::args_os().skip(1).eq([std::ffi::OsString::from("--after-update")])
}

#[cfg(any(test, not(feature = "preview")))]
fn silent_arg(mut args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.next().as_deref() == Some(std::ffi::OsStr::new("--silent")) && args.next().is_none()
}

#[cfg(any(test, not(feature = "preview")))]
fn clash_uri_arg(mut args: impl Iterator<Item = std::ffi::OsString>) -> Option<(String, String)> {
    let raw = args.next()?.into_string().ok()?;
    if args.next().is_some() {
        return None;
    }
    platform::parse_clash_uri(&raw)
}

#[cfg(any(test, not(feature = "preview")))]
fn trial_key(mut args: impl Iterator<Item = std::ffi::OsString>) -> Option<String> {
    if args.next()?.as_os_str() != std::ffi::OsStr::new("--trial-tun") {
        return None;
    }
    let key = args.next()?.into_string().ok()?;
    (key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit()) && args.next().is_none())
        .then_some(key)
}

#[cfg(test)]
mod startup_tests {
    use super::trial_key;
    #[test]
    fn require_exact_trial_arguments() {
        let parse = |a: &[&str]| trial_key(a.iter().map(std::ffi::OsString::from));
        let key = "aaaabbbbccccdddd0123456789abcdef";
        assert!(parse(&[]).is_none());
        assert!(parse(&["--trial-tun"]).is_none());
        assert!(parse(&["--start-tun-once", key]).is_none());
        assert!(parse(&["--trial-tun", "invalid"]).is_none());
        assert!(parse(&["--trial-tun", &"x".repeat(32)]).is_none());
        assert!(parse(&["--trial-tun", key, "more"]).is_none());
        assert_eq!(parse(&["--trial-tun", key]).as_deref(), Some(key));
    }
}
