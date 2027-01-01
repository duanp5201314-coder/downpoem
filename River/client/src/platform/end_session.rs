//! Receive Windows' final session-end notification on the tray's existing
//! top-level window. This module never owns a network or service handle.
use std::cell::RefCell;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    UI::{
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
        WindowsAndMessaging::{
            GetSystemMetrics, ENDSESSION_CLOSEAPP, SM_SHUTTINGDOWN, WM_ENDSESSION,
        },
    },
};

use std::{cell::Cell, rc::Rc, time::{Duration, Instant}};
use windows_sys::Win32::{
    System::Threading::{GetProcessShutdownParameters, SetProcessShutdownParameters},
    UI::WindowsAndMessaging::ENDSESSION_LOGOFF,
};
use winreg::{enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE}, RegKey};

pub(crate) const SHUTDOWN_WAIT_MS: u32 = 4_000;
const PATH: &str = r"Software\RiverMihomo";
const VALUE: &str = "ShutdownCleanup";

fn preference() -> bool {
    !cfg!(feature = "preview")
        && RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(PATH, KEY_QUERY_VALUE)
            .and_then(|k| k.get_value::<u32, _>(VALUE))
            .is_ok_and(|v| v == 1)
}

fn save(value: bool) -> Result<(), &'static str> {
    if cfg!(feature = "preview") {
        return Err("预览版不能更改关机设置。");
    }
    RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(PATH, KEY_SET_VALUE)
        .and_then(|(key, _)| key.set_value(VALUE, &u32::from(value)))
        .map_err(|_| "无法保存关机设置，已保留原选项。")
}

// Only our desktop asks to be notified one step ahead of the default
// owner. This never changes global policy, service timeouts or retry flags.
fn target_order(current: u32, enabled: bool, applied: bool) -> Option<u32> {
    const DEFAULT: u32 = 0x280;
    (enabled != applied && current == DEFAULT + u32::from(applied))
        .then_some(DEFAULT + u32::from(enabled))
}

fn set_order(enabled: bool, applied: &mut bool) {
    if enabled == *applied { return; }
    let (mut current, mut flags) = (0, 0);
    // SAFETY: both outputs are valid. Do not replace someone else's order.
    if unsafe { GetProcessShutdownParameters(&mut current, &mut flags) } == 0 {
        return;
    }
    let Some(target) = target_order(current, enabled, *applied) else { return; };
    // SAFETY: applies only to this process, retaining the current flags.
    if unsafe { SetProcessShutdownParameters(target, flags) } != 0 {
        *applied = enabled;
    }
}

#[derive(Default)]
struct Options {
    enabled: Cell<bool>,
    tun: Cell<bool>,
}
impl Options {
    fn store(&self, value: bool, persist: impl FnOnce(bool) -> Result<(), &'static str>)
        -> Result<(), &'static str>
    {
        persist(value)?;
        self.enabled.set(value);
        Ok(())
    }

    fn finish(&self, flags: LPARAM, notify: impl FnOnce(u32) -> bool,
              probe: impl FnOnce(Instant), now: impl Fn() -> Instant) {
        let enhanced = self.enabled.get() && (flags as u32 & ENDSESSION_LOGOFF) == 0;
        let limit = if enhanced { SHUTDOWN_WAIT_MS } else { crate::worker::END_BUDGET_MS };
        let until = now() + Duration::from_millis(u64::from(limit));
        if notify(limit) && enhanced && self.tun.get() && now() < until {
            probe(until);
        }
    }
}

// PnP may stall during teardown. Never put those calls or a blocking
// thread join on the window thread, and never renew the original budget.
fn wait_for_adapter(until: Instant) {
    let (tx, rx) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new()
        .name("River shutdown check".into())
        .spawn(move || {
            crate::tunnel::guard::observe_shutdown(until);
            let _ = tx.send(());
        });
    if started.is_ok() {
        let _ = rx.recv_timeout(until.saturating_duration_since(Instant::now()));
    }
}

type Finish = Box<dyn FnOnce(LPARAM)>;
type Slot = Option<(usize, Finish)>;

thread_local! {
    // One tray per UI thread. Nothing in ref_data can dangle after teardown.
    static ON_END: RefCell<Slot> = const { RefCell::new(None) };
}

fn confirmed(message: u32, accepted: WPARAM, flags: LPARAM, ending: impl FnOnce() -> bool) -> bool {
    message == WM_ENDSESSION
        && accepted != 0
        && (flags as u32 & ENDSESSION_CLOSEAPP) == 0
        && ending()
}

fn take_for(slot: &RefCell<Slot>, target: usize) -> Option<Finish> {
    let mut entry = slot.try_borrow_mut().ok()?;
    if entry.as_ref()?.0 != target {
        return None;
    }
    entry.take().map(|(_, finish)| finish)
}

unsafe extern "system" fn tray_proc(
    hwnd: HWND, message: u32, wp: WPARAM, lp: LPARAM, _: usize, _: usize,
) -> LRESULT {
    // Never act on a query, a vetoed shutdown, a Restart Manager update, a
    // normal window close, suspend, lock, or a message outside OS shutdown.
    if confirmed(message, wp, lp, || unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }) {
        let finish = ON_END.try_with(|s| take_for(s, hwnd as usize)).ok().flatten();
        if let Some(finish) = finish {
            // Take first: a duplicate notification cannot reset the budget.
            finish(lp);
        }
    }
    // SAFETY: always keep the tray library's original subclass chain intact.
    unsafe { DefSubclassProc(hwnd, message, wp, lp) }
}

pub(super) struct Watch {
    hwnd: HWND,
    options: Rc<Options>,
    ordered: bool,
}

impl Watch {
    pub(super) fn enabled(&self) -> bool { self.options.enabled.get() }

    pub(super) fn set_enabled(&mut self, enabled: bool) -> Result<(), &'static str> {
        self.options.store(enabled, save)?;
        set_order(enabled, &mut self.ordered);
        Ok(())
    }

    pub(super) fn set_tun(&self, active: bool) { self.options.tun.set(active); }

    pub(super) fn attach(hwnd: HWND, notify: crate::worker::EndNotice) -> Option<Self> {
        if hwnd.is_null() {
            return None;
        }
        ON_END.with(|slot| {
            let mut entry = slot.try_borrow_mut().ok()?;
            if entry.is_some() {
                return None;
            }
            // SAFETY: the owner thread has a live top-level tray HWND. The
            // callback has static lifetime and receives no user pointer.
            if unsafe { SetWindowSubclass(hwnd, Some(tray_proc), 1, 0) } == 0 {
                return None;
            }
            let options = Rc::new(Options::default());
            let enabled = preference();
            options.enabled.set(enabled);
            let mut ordered = false;
            set_order(enabled, &mut ordered);
            let live = options.clone();
            let finish: Finish = Box::new(move |flags| {
                live.finish(flags, notify, wait_for_adapter, Instant::now)
            });
            *entry = Some((hwnd as usize, finish));
            Some(Self { hwnd, options, ordered })
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: Watch is a field before TrayIcon and is removed on the same
        // thread before tray-icon destroys its HWND. A stale callback is inert.
        let _ = ON_END.try_with(|slot| take_for(slot, self.hwnd as usize));
        unsafe { RemoveWindowSubclass(self.hwnd, Some(tray_proc), 1) };
        set_order(false, &mut self.ordered);
    }
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> anyhow::Result<()> {
    use anyhow::ensure;
    use std::{cell::Cell, rc::Rc};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ENDSESSION_LOGOFF, WM_CLOSE, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_WTSSESSION_CHANGE,
    };
    for message in [WM_CLOSE, WM_QUERYENDSESSION, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE] {
        ensure!(!confirmed(message, 1, 0, || true));
    }
    for flags in [0, ENDSESSION_LOGOFF as LPARAM] {
        ensure!(!confirmed(WM_ENDSESSION, 0, flags, || true));
        ensure!(!confirmed(WM_ENDSESSION, 1, flags, || false));
        ensure!(!confirmed(WM_ENDSESSION, 1, flags | ENDSESSION_CLOSEAPP as LPARAM, || true));
        ensure!(confirmed(WM_ENDSESSION, 1, flags, || true));
    }
    // Test the same single-consumer slot, without creating a window or
    // delivering an OS message to any application.
    let count = Rc::new(Cell::new(0));
    let called = count.clone();
    let slot: RefCell<Slot> = RefCell::new(Some((7, Box::new(move |_| called.set(called.get() + 1)))));
    ensure!(take_for(&slot, 9).is_none());
    let once = take_for(&slot, 7).ok_or_else(|| anyhow::anyhow!("session-end slot"))?;
    ensure!(take_for(&slot, 7).is_none());
    once(0);
    ensure!(count.get() == 1);

    // The live toggle takes effect without replacing the callback. Errors
    // leave it untouched. No access to a real registry, signal or HWND here.
    ensure!(target_order(0x280, true, false) == Some(0x281));
    ensure!(target_order(0x281, false, true) == Some(0x280));
    ensure!(target_order(0x281, true, true).is_none());
    ensure!(target_order(0x290, true, false).is_none());
    ensure!(target_order(0x290, false, true).is_none());
    let opts = Options::default();
    ensure!(!opts.enabled.get());
    ensure!(opts.store(true, |_| Err("denied")).is_err() && !opts.enabled.get());
    for (on, flags, tun, ack, delay, budget, left) in [
        (false, 0, true, true, 100, 1800, 0),
        (true, ENDSESSION_LOGOFF as LPARAM, true, true, 100, 1800, 0),
        (true, 0, false, true, 100, 4000, 0),
        (true, 0, true, false, 100, 4000, 0),
        (true, 0, true, true, 2150, 4000, 1850),
        (true, 0, true, true, 3999, 4000, 1),
        (true, 0, true, true, 4000, 4000, 0),
        (true, 0, true, true, 4500, 4000, 0),
        (false, 0, true, true, 100, 1800, 0),
    ] {
        ensure!(opts.store(on, |v| { assert_eq!(v, on); Ok(()) }).is_ok());
        opts.tun.set(tun);
        let clock = Cell::new(Instant::now());
        let mut sent = 0;
        let mut remaining = 0;
        opts.finish(flags, |ms| {
            sent = ms;
            clock.set(clock.get() + Duration::from_millis(delay));
            ack
        }, |until| remaining = until.duration_since(clock.get()).as_millis(), || clock.get());
        ensure!(sent == budget && remaining == left);
    }
    Ok(())
}
