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

type Finish = Box<dyn FnOnce()>;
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
            finish();
        }
    }
    // SAFETY: always keep the tray library's original subclass chain intact.
    unsafe { DefSubclassProc(hwnd, message, wp, lp) }
}

pub(super) struct Watch(HWND);

impl Watch {
    pub(super) fn attach(hwnd: HWND, finish: Finish) -> Option<Self> {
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
            *entry = Some((hwnd as usize, finish));
            Some(Self(hwnd))
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: Watch is a field before TrayIcon and is removed on the same
        // thread before tray-icon destroys its HWND. A stale callback is inert.
        let _ = ON_END.try_with(|slot| take_for(slot, self.0 as usize));
        unsafe { RemoveWindowSubclass(self.0, Some(tray_proc), 1) };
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
    let slot: RefCell<Slot> = RefCell::new(Some((7, Box::new(move || called.set(called.get() + 1)))));
    ensure!(take_for(&slot, 9).is_none());
    let once = take_for(&slot, 7).ok_or_else(|| anyhow::anyhow!("session-end slot"))?;
    ensure!(take_for(&slot, 7).is_none());
    once();
    ensure!(count.get() == 1);
    Ok(())
}
