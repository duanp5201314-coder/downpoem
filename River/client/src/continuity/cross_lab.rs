//! Exercise the shipping owner supervisor, private pipe protocol and desktop
//! attachment using a single synthetic worker. The isolated children do not
//! run normal startup, signal a real instance or read the user's library.
use super::*;
use crate::{app::River, platform::ProxyState, profiles::Library, tunnel::ServiceCaps};
use std::{
    cell::{Cell, RefCell},
    os::windows::io::{AsHandle, OwnedHandle},
};

const SOURCE: &str = "--check-cross-source";
const TARGET: &str = "--check-cross-target";
const RECOVER: &str = "--check-cross-recover";
const LIMIT: Duration = Duration::from_secs(60);

fn library() -> Result<Library> {
    let mut lib = Library::default();
    lib.check_river_updates = false;
    lib.auto_start_core = true;
    lib.selected = 1;
    lib.profiles.push(serde_json::from_value(serde_json::json!({
        "name":"synthetic", "url":"https://example.invalid/offline-only",
        "yaml":"mode: global\n", "updated":123
    }))?);
    Ok(lib)
}

fn wait(handle: OwnedHandle, expected: u32) -> Result<()> {
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    ensure!(crate::signal::wait(&[handle.as_raw_handle()], 5000)?.is_some());
    let mut code = 0;
    // SAFETY: this process owns the duplicate through both checks.
    ensure!(
        unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut code) } != 0 && code == expected,
        "diagnostic desktop exited with {code}"
    );
    Ok(())
}

fn response(worker: &Worker, n: u64) -> Result<()> {
    ensure!(matches!(worker.rx.recv_timeout(LIMIT)?,Event::Memory(v) if v==n));
    Ok(())
}

fn desktop(source: &Path, target: &Path, mode: &str) -> Result<()> {
    let (boot, origin) = child::handshake(source)?;
    let lib = library()?;
    let id = library_id(&lib)?;
    ensure!((mode == TARGET) == origin.is_some());
    if mode == TARGET {
        ensure!(direct::guest_allowed(&boot) && boot.receiving_v1.as_ref() == Some(&id));
    } else if mode == SOURCE {
        ensure!(boot.directory_v1 && !boot.resume);
    } else {
        ensure!(mode == RECOVER && boot.resume && !boot.login_tun);
    }
    send(&mut io::stdout().lock(), READY, &PROTOCOL.to_le_bytes())?;
    if mode == TARGET {
        let (k, data) = recv(&mut io::stdin().lock())?;
        ensure!(k == PREPARE);
        let _: owner::Snapshot = serde_json::from_slice(&data)?;
        send(&mut io::stdout().lock(), ARMED, &PROTOCOL.to_le_bytes())?;
    }
    let (k, data) = recv(&mut io::stdin().lock())?;
    ensure!(k == BEGIN);
    let state: owner::Snapshot = serde_json::from_slice(&data)?;
    let (mut app, _) = River::offline_display(&egui::Context::default());
    app.lib = lib;
    app.enable_release_checks();
    app.directory_session(boot.directory_v1, origin);
    app.worker = Link::connect(Wake::for_host(|| {}));
    // Attach to the real IPC link before resuming to check every resulting
    // command, including Foreground, sampling and the first refresh.
    state.attach(&mut app);
    ensure!(
        app.running && app.mode == "global" && app.version == "lab" && app.proxy == ProxyState::On
    );
    ensure!(!app.tun || app.tun_caps == ServiceCaps::all());
    ensure!(app.login_wait.is_none() && library_id(&app.lib)? == id);
    let mut request = if mode == SOURCE {
        response(&app.worker, 1)?;
        let confirmed = app.probe_directory_panel(target)?;
        ensure!(confirmed.target == target && confirmed.tun == app.tun && confirmed.library == id);
        confirmed
    } else {
        DirectoryRequest {
            target: target.to_owned(),
            image: crate::release_update::cross::selected_hash(target)?,
            library: id.clone(),
            tun: app.tun,
        }
    };
    let link = app.worker.link.as_ref().context("link")?;
    if mode == SOURCE {
        ensure!(!link.retire().map_err(anyhow::Error::msg)?);
        let mut changed = app.lib.clone();
        changed.profiles[0].url = None;
        request.library = library_id(&changed)?;
        ensure!(request.library != id);
        let bytes = request.encode()?;
        ensure!(!String::from_utf8(bytes)?.contains("example.invalid"));
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        request.library = id.clone();
        let good_image = request.image.clone();
        request.image = "0".repeat(64);
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        request.image = good_image;
        request.tun = !app.tun;
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        request.tun = app.tun;
        ensure!(app.worker.send(Command::Refresh));
        response(&app.worker, 2)?;
        // First ready candidate loses its admission if the active session changed.
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        ensure!(matches!(app.worker.rx.recv_timeout(LIMIT)?,Event::Ready(_,_,t) if t==app.tun));
        if app.tun {
            ensure!(matches!(
                app.worker.rx.recv_timeout(LIMIT)?,
                Event::TunCaps(_)
            ));
        }
        ensure!(link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        return Ok(());
    }
    if mode == TARGET {
        ensure!(app.session_core() == source.parent().unwrap().join("runtime").join("mihomo.exe"));
        ensure!(
            app.lib.exe == crate::bundle::core()
                && app.lib.selected == 1
                && app.lib.profiles.len() == 1
        );
        response(&app.worker, 3)?;
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
        ensure!(!link.handover("invalid").map_err(anyhow::Error::msg)?);
        ensure!(!link.retire().map_err(anyhow::Error::msg)?);
        if app.tun {
            // Abrupt loss of this isolated test child only, with no EXIT.
            std::process::exit(0);
        }
    } else {
        ensure!(app.tun && app.session_core() == crate::bundle::core());
        response(&app.worker, 4)?;
        // Recovery is not another fresh source, even for a valid request.
        ensure!(!link
            .switch_directory(&request)
            .map_err(anyhow::Error::msg)?);
    }
    link.end_notifier()();
    ensure!(link.cleanup_confirmed());
    Ok(())
}

fn session(source: &Path, target: &Path, tun: bool) -> Result<()> {
    let f = File::open(source)?;
    let mut boot = Boot::initial(&f, false, false, false);
    boot.login_tun = true;
    let desktop = owner::Desktop::open(source, SOURCE, &boot, LIMIT)?;
    let handles = RefCell::new(vec![desktop.child.as_handle().try_clone_to_owned()?]);
    let (worker, commands) = Worker::disconnected();
    let mut state = owner::Snapshot::default();
    state.observe(&Event::Ready("lab".into(), "global".into(), tun));
    state.observe(&Event::Proxy(ProxyState::On));
    let incomplete = state.admission();
    if tun {
        ensure!(incomplete.is_none());
        state.observe(&Event::TunCaps(ServiceCaps::all()));
    }
    let valid = state.admission().context("no ready session")?;
    state.observe(&Event::Proxy(ProxyState::RestorePending));
    ensure!(state.admission().is_none());
    state.observe(&Event::Proxy(ProxyState::On));
    ensure!(state.admission() == Some(valid));
    let (tx, rx) = mpsc::channel();
    let signal = tx.clone();
    let wake = Wake::for_host(move || {
        let _ = signal.send(owner::Notice::Activity);
    });
    let (events, notify) = (worker.events.clone(), wake.clone());
    let core = thread::spawn(move || -> Result<()> {
        for n in 1..=if tun { 4 } else { 3 } {
            if n != 2 {
                ensure!(matches!(
                    commands.recv_timeout(LIMIT)?,
                    Command::Foreground(true, 0)
                ));
                ensure!(matches!(
                    commands.recv_timeout(LIMIT)?,
                    Command::WatchTraffic(crate::meter::Source::Core, 0)
                ));
                ensure!(matches!(
                    commands.recv_timeout(LIMIT)?,
                    Command::WatchGroups(true)
                ));
            }
            ensure!(matches!(commands.recv_timeout(LIMIT)?, Command::Refresh));
            events
                .send(Event::Memory(n))
                .map_err(|_| anyhow::anyhow!("events"))?;
            if n == 3 && !tun {
                for v in 100..228 {
                    events
                        .send(Event::Memory(v))
                        .map_err(|_| anyhow::anyhow!("burst"))?;
                }
            }
            notify.request_repaint();
        }
        // No stop/start/reload, proxy edits, login action or second worker.
        ensure!(matches!(commands.recv_timeout(LIMIT)?, Command::Quit));
        ensure!(commands.try_recv().is_err());
        Ok(())
    });
    let hash = crate::core_pin::sha256(&f)?;
    let late = tx.clone();
    let rejected = RefCell::new(None);
    let changed_session = worker.events.clone();
    let test = owner::Session {
        desktop,
        hash: hash.clone(),
        worker,
        wake,
        tx,
        rx,
        state,
        confirm_restart: false,
    };
    let attempts = Cell::new(0);
    let result = owner::supervise(
        test,
        |kind, body, state| {
            ensure!(kind == CROSS);
            let req: DirectoryRequest = serde_json::from_slice(body)?;
            ensure!(req.target == target);
            attempts.set(attempts.get() + 1);
            let ready = direct::stage(source, &hash, &boot, body, state, TARGET)?;
            if attempts.get() == 4 {
                // The very same port, selection, mode and version reconnected.
                // A newly observed session must invalidate the prepared B.
                *rejected.borrow_mut() = Some(ready.0.child.as_handle().try_clone_to_owned()?);
                changed_session
                    .send(Event::Ready("lab".into(), "global".into(), tun))
                    .map_err(|_| anyhow::anyhow!("session"))?;
                if tun {
                    changed_session
                        .send(Event::TunCaps(ServiceCaps::all()))
                        .map_err(|_| anyhow::anyhow!("caps"))?;
                }
                return Ok(ready);
            }
            // Simulate stale commands already queued by the original window.
            // A stale EXIT must not tear down the committed generation.
            late.send(owner::Notice::Message(1, (EXIT, EXIT_RECEIPT.to_vec())))
                .map_err(|_| anyhow::anyhow!("late exit"))?;
            handles
                .borrow_mut()
                .push(ready.0.child.as_handle().try_clone_to_owned()?);
            Ok(ready)
        },
        |expected, _, active| {
            ensure!(
                expected == hash && active && tun && handles.borrow().len() == 2,
                "unexpected recovery"
            );
            let peer = owner::Desktop::open(source, RECOVER, &boot.next(), LIMIT)?;
            handles
                .borrow_mut()
                .push(peer.child.as_handle().try_clone_to_owned()?);
            Ok(peer)
        },
        |_| anyhow::bail!("unexpected in-place update"),
    )?;
    ensure!(
        result.is_none()
            && attempts.get() == 5
            && handles.borrow().len() == if tun { 3 } else { 2 }
    );
    core.join()
        .map_err(|_| anyhow::anyhow!("synthetic core"))??;
    for handle in handles.into_inner() {
        wait(handle, 0)?;
    }
    wait(rejected.into_inner().context("missing rejected child")?, 2)?;
    Ok(())
}

pub(super) fn check(mode: &str) -> Result<()> {
    let image = std::env::current_exe()?;
    let base = image.parent().and_then(Path::parent).context("fixture")?;
    let source = base.join("A").join("River.exe");
    let target = base.join("B").join("River.exe");
    ensure!(
        image.as_path()
            == if mode == TARGET {
                target.as_path()
            } else {
                source.as_path()
            }
    );
    match mode {
        "--check-cross" => {
            crate::release_update::cross::verify(&source, &target)?;
            session(&source, &target, false).context("proxy")?;
            session(&source, &target, true).context("TUN")
        }
        SOURCE | TARGET | RECOVER => desktop(&source, &target, mode),
        _ => anyhow::bail!("unsupported fixture"),
    }
}
