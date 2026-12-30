//! A bounded test handoff, opt-in via --trial-tun plus four existing, per-run
//! local Windows events. The supervisor cannot send paths, URLs or configuration.
//! On cancel or timeout, returning from run() tears down the test session.
use crate::{app::River, signal};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};

const SYNCHRONIZE: u32 = 0x0010_0000;

pub struct Gate {
    ready: OwnedHandle,
    start: OwnedHandle,
    cancel: OwnedHandle,
    keep: OwnedHandle,
}

impl Gate {
    pub fn open(key: &str) -> Option<Self> {
        let open = |suffix: &str, access: u32| {
            let name: Vec<u16> = format!("Local\\River.Trial.{key}.{suffix}\0")
                .encode_utf16()
                .collect();
            let h = unsafe { OpenEventW(access, 0, name.as_ptr()) };
            (!h.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(h) })
        };
        Some(Self {
            ready: open("ready", EVENT_MODIFY_STATE)?,
            start: open("start", SYNCHRONIZE)?,
            cancel: open("cancel", SYNCHRONIZE)?,
            keep: open("keep", SYNCHRONIZE)?,
        })
    }
    fn wait(&self, next: &OwnedHandle, ms: u32) -> Result<bool, String> {
        let result = signal::wait(&[self.cancel.as_raw_handle(), next.as_raw_handle()], ms)
            .map_err(|_| "保护事件不可用")?;
        match result {
            Some(1) => Ok(true),
            None => Ok(false),
            _ => Err("试用已取消".into()),
        }
    }
    pub fn arm(&self) -> Result<(), String> {
        if self.wait(&self.keep, 0)? || unsafe { SetEvent(self.ready.as_raw_handle()) } == 0 {
            return Err("保护事件不可用".into());
        }
        self.wait(&self.start, 60_000)?
            .then_some(())
            .ok_or_else(|| "试用超时".into())
    }
    pub fn confirm(&self, client: &mut River) -> Result<(), String> {
        let end = Instant::now() + Duration::from_secs(35);
        // Only this short supervised startup waits on both the UI worker and
        // the tester. Once accepted, no test event, polling or thread remains.
        while Instant::now() < end {
            client.drain();
            if !client.busy && !client.running {
                return Err(client.startup_error().unwrap_or("启动失败").to_owned());
            }
            if self.wait(&self.keep, 100)? {
                client.drain();
                return (client.running && client.tun)
                    .then_some(())
                    .ok_or_else(|| "确认时内核未就绪".into());
            }
        }
        Err("试用超时".into())
    }
}

// Do not print potentially sensitive configuration errors or a controller secret.
pub fn failure_code(e: &str) -> i32 {
    match e {
        "试用已取消" => 20,
        "试用超时" => 21,
        "保护事件不可用" | "未找到试用连接的保护进程" => 22,
        "确认时内核未就绪" => 23,
        _ if e.contains("与授权不符") => 24,
        _ if e.contains("TUN 未生效") => 25,
        _ if e.contains("Meta") || e.contains("原版 TUN") => 26,
        _ if e.contains("服务") => 27,
        _ if e.contains("适配器") => 28,
        _ if e.contains("端口") => 29,
        _ => 30,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_gate_never_arms() {
        let key = crate::engine::random_secret().unwrap();
        assert!(Gate::open(&key[..32]).is_none());
        assert_eq!(failure_code("试用已取消"), 20);
        assert_eq!(failure_code("不认识的错误"), 30);
    }
    #[test]
    fn cancel_has_priority_over_acknowledgement() {
        let make = || unsafe {
            let h = windows_sys::Win32::System::Threading::CreateEventW(
                std::ptr::null(),
                1,
                0,
                std::ptr::null(),
            );
            assert!(!h.is_null());
            OwnedHandle::from_raw_handle(h)
        };
        let test = Gate {
            ready: make(),
            start: make(),
            cancel: make(),
            keep: make(),
        };
        assert!(!test.wait(&test.keep, 0).unwrap());
        unsafe {
            SetEvent(test.keep.as_raw_handle());
        }
        assert!(test.wait(&test.keep, 0).unwrap());
        unsafe {
            SetEvent(test.cancel.as_raw_handle());
        }
        assert_eq!(test.wait(&test.keep, 0).unwrap_err(), "试用已取消");
    }
}
