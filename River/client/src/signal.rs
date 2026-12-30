//! Kernel notifications, shared by the tray worker and the optional TUN host.
use anyhow::{bail, ensure, Result};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects},
};

pub struct Signal(OwnedHandle);
impl Signal {
    pub fn new(manual: bool) -> Result<Self> {
        let raw = unsafe { CreateEventW(null(), manual as i32, 0, null()) };
        ensure!(!raw.is_null(), "无法创建 Windows 事件");
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }
    pub fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }
    pub fn set(&self) {
        unsafe {
            SetEvent(self.raw());
        }
    }
    pub fn signaled(&self) -> bool {
        matches!(wait(&[self.raw()], 0), Ok(Some(0)))
    }
}
/// All handles must stay valid for the entire call. Timeout is expressed in milliseconds.
pub fn wait(handles: &[HANDLE], ms: u32) -> Result<Option<usize>> {
    ensure!(!handles.is_empty() && handles.len() <= 64, "无效的等待对象");
    let code = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, ms) };
    if code == WAIT_TIMEOUT {
        return Ok(None);
    }
    if let Some(i) = code
        .checked_sub(WAIT_OBJECT_0)
        .filter(|i| (*i as usize) < handles.len())
    {
        return Ok(Some(i as usize));
    }
    bail!(
        "Windows 等待失败，错误码 {}",
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default()
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simultaneous_signals_and_auto_reset() {
        let commands = Signal::new(false).unwrap();
        let exit = Signal::new(true).unwrap();
        let a = [commands.raw(), exit.raw()];
        assert_eq!(wait(&a, 0).unwrap(), None);
        exit.set();
        commands.set();
        assert_eq!(wait(&a, 0).unwrap(), Some(0));
        assert_eq!(wait(&a, 0).unwrap(), Some(1));
        assert!(exit.signaled());
        assert!(!commands.signaled());
    }
}
