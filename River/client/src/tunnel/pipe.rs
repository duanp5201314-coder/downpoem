//! Local duplex IPC. Every frame has its own OVERLAPPED event. Cancelling
//! also waits for completion, so Windows cannot retain a pointer to a dead buffer.
use super::*;
use crate::signal::{wait, Signal};
use std::{
    mem::zeroed,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::*,
    System::{
        Pipes::*,
        Threading::ResetEvent,
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};
const DIRECTIONS: u32 = 0x0010_0083; // SYNCHRONIZE, FILE_READ_DATA, FILE_WRITE_DATA, FILE_READ_ATTRIBUTES. No instance creation.
                                     // Only the host can request one heap reclamation during an idle read.
                                     // The desktop reader must never pay this cost.
pub struct Channel(OwnedHandle, Option<u32>);
const IDLE_RECLAIM_MS: u32 = 4_000;

// Each frame has just one I/O in flight. A successful transfer has already
// reaped every operation before the event can be borrowed mutably again.
// Concurrent readers and writers never share this event.
struct FrameEvent {
    ready: Signal,
    used: bool,
    deadline: Option<Instant>,
}
impl FrameEvent {
    fn new() -> Result<Self> {
        Self::new_until(None)
    }
    fn new_until(deadline: Option<Instant>) -> Result<Self> {
        Ok(Self {
            ready: Signal::new(true)?,
            used: false,
            deadline,
        })
    }
    fn begin(&mut self) -> Result<HANDLE> {
        let event = self.ready.raw();
        if self.used {
            // SAFETY: ready owns the event. No earlier I/O remains pending.
            ensure!(unsafe { ResetEvent(event) } != 0, "本地传输事件重置失败");
        }
        self.used = true;
        Ok(event)
    }
}

// The initial header read can wait for hours. Charge only the time after the
// first bytes arrive to its short-transfer budget. Finite transfers keep their
// original deadline (including the remaining time on a streamed frame).
fn partial_ms(first_ms: u32, start: &mut Option<Instant>, now: Instant) -> u32 {
    let elapsed = now.saturating_duration_since(*start.get_or_insert(now));
    first_ms
        .min(10_000)
        .saturating_sub(elapsed.as_millis().min(u32::MAX as u128) as u32)
}

// Windows reserves u32::MAX for an unbounded wait. Round down so an
// incomplete millisecond never buys another millisecond of blocking I/O.
fn remaining_ms(end: Instant, now: Instant) -> u32 {
    end.saturating_duration_since(now)
        .as_millis()
        .min(u128::from(INFINITE - 1)) as u32
}

fn transfer_budget(timeout: u32, deadline: Option<Instant>, now: Instant) -> Result<u32> {
    let Some(end) = deadline else { return Ok(timeout) };
    let remaining = remaining_ms(end, now);
    ensure!(remaining > 0, "服务传输超时");
    Ok(timeout.min(remaining))
}

// The clock advances only through the samples below. No handles or waits.
pub(super) fn check_transfer_budget() -> Result<()> {
    use std::time::Duration;
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    for ms in [0, 10_000, 45_000, INFINITE] {
        ensure!(transfer_budget(ms, None, start)? == ms);
    }
    let end = Some(at(12_000));
    ensure!(transfer_budget(45_000, end, start)? == 12_000);
    ensure!(transfer_budget(10_000, end, start)? == 10_000);
    ensure!(transfer_budget(INFINITE, end, at(2_500))? == 9_500);
    // A header and a partially delivered body share the same end instant.
    let body = transfer_budget(10_000, end, at(9_000))?;
    ensure!(body == 3_000);
    let mut began = Some(at(9_000));
    ensure!(partial_ms(body, &mut began, at(11_000)) == 1_000);
    ensure!(partial_ms(body, &mut began, at(11_999)) == 1);
    ensure!(partial_ms(body, &mut began, at(12_000)) == 0);
    ensure!(transfer_budget(10_000, end, at(11_999))? == 1);
    ensure!(transfer_budget(INFINITE, end, at(11_999) + Duration::from_micros(500)).is_err());
    ensure!(transfer_budget(INFINITE, end, at(12_000)).is_err());
    ensure!(transfer_budget(10_000, end, at(12_001)).is_err());
    let distant = Some(at(u64::from(INFINITE) + 1));
    ensure!(transfer_budget(INFINITE, distant, start)? == INFINITE - 1);
    Ok(())
}

fn address(token: &str) -> Result<Vec<u16>> {
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "无效的服务会话标识"
    );
    Ok(wide(&format!(r"\\.\pipe\RiverTun-v1-{token}")))
}
impl Channel {
    pub fn server(token: &str, sid: &str) -> Result<Self> {
        access::validate_sid(sid)?;
        let desc = access::Security::new(&format!("D:P(A;;GA;;;SY)(A;;0x00100083;;;{sid})"))?;
        let attr = desc.attributes();
        let h = unsafe {
            CreateNamedPipeW(
                address(token)?.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_REJECT_REMOTE_CLIENTS | PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                &attr,
            )
        };
        ensure!(h != INVALID_HANDLE_VALUE, "无法创建 River 本地通道");
        Ok(Self(
            unsafe { OwnedHandle::from_raw_handle(h) },
            Some(IDLE_RECLAIM_MS),
        ))
    }
    pub fn client(token: &str, pid: u32) -> Result<Self> {
        ensure!(pid != 0, "服务未就绪");
        let raw = unsafe {
            CreateFileW(
                address(token)?.as_ptr(),
                DIRECTIONS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        ensure!(
            raw != INVALID_HANDLE_VALUE,
            "暂时无法连接 River 服务（{}）",
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or_default()
        );
        let pipe = Self(unsafe { OwnedHandle::from_raw_handle(raw) }, None);
        let mut actual = 0;
        ensure!(
            unsafe { GetNamedPipeServerProcessId(raw, &mut actual) } != 0 && actual == pid,
            "服务进程身份不匹配"
        );
        Ok(pipe)
    }
    /// Between the single launch frame and Ready there must be a live, idle
    /// peer. Never consume a byte or wait for another request in this phase.
    pub(super) fn check_start_peer(&self) -> Result<()> {
        let mut pending = 0u32;
        // This server handle is duplex and overlapped. All frame IO has finished.
        let attached = unsafe {
            PeekNamedPipe(
                self.0.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut pending,
                null_mut(),
            )
        };
        ensure!(attached != 0, "桌面端已断开，取消 TUN 启动");
        ensure!(pending == 0, "TUN 启动期间收到意外请求");
        Ok(())
    }
    pub fn accept(&self, cancel: &[HANDLE]) -> Result<()> {
        ensure!(cancel.len() < 64, "无效的等待对象");
        let e = Signal::new(true)?;
        let mut op: OVERLAPPED = unsafe { zeroed() };
        op.hEvent = e.raw();
        let h = self.0.as_raw_handle();
        let immediate = unsafe { ConnectNamedPipe(h, &mut op) };
        if immediate == 0 {
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => return Ok(()),
                ERROR_IO_PENDING => {
                    self.finish(&mut op, cancel, 15000)?;
                }
                _ => bail!("服务无法连接客户端"),
            }
        }
        Ok(())
    }
    fn finish(&self, op: &mut OVERLAPPED, cancel: &[HANDLE], timeout: u32) -> Result<usize> {
        let h = self.0.as_raw_handle();
        // Both callers enforce the Windows wait-set limit before starting I/O.
        // No heap allocation for the wait set while the operation is pending.
        let mut handles = [null_mut(); 64];
        handles[..cancel.len()].copy_from_slice(cancel);
        handles[cancel.len()] = op.hEvent;
        let signals = &handles[..=cancel.len()];
        let mut count = 0u32;
        // Never return, cancel or reissue the read on an idle transition.
        // Both the OVERLAPPED and its target stay alive during the non-panicking
        // Windows heap call. Cancellation handles always precede completion.
        let result = match (timeout, self.1) {
            (INFINITE, Some(ms)) => match wait(signals, ms) {
                Ok(None) => {
                    crate::api::traffic_pool::forget();
                    let _ = super::host::release_unused_heap();
                    wait(signals, INFINITE)
                }
                ready => ready,
            },
            _ => wait(signals, timeout),
        };
        if !matches!(result,Ok(Some(i)) if i==cancel.len()) {
            unsafe {
                CancelIoEx(h, op);
                GetOverlappedResult(h, op, &mut count, 1);
            }
            bail!("服务会话已停止或操作超时")
        }
        ensure!(
            unsafe { GetOverlappedResult(h, op, &mut count, 1) } != 0,
            "服务通道已关闭"
        );
        Ok(count as usize)
    }
    fn transfer(
        &self,
        event: &mut FrameEvent,
        mut buf: *mut u8,
        mut left: usize,
        write: bool,
        cancel: &[HANDLE],
        timeout: u32,
    ) -> Result<()> {
        let h = self.0.as_raw_handle();
        ensure!(cancel.len() < 64, "无效的等待对象");
        let mut limit = timeout;
        let mut start = (timeout != INFINITE).then(Instant::now);
        while left > 0 {
            let mut op: OVERLAPPED = unsafe { zeroed() };
            op.hEvent = event.begin()?;
            let n = u32::try_from(left)?;
            let mut bytes = 0;
            // Every fragment, including a synchronous one, must fit the
            // original frame deadline. No operation is pending at this point.
            if event.deadline.is_some() {
                limit = transfer_budget(limit, event.deadline, Instant::now())?;
            }
            let ok = unsafe {
                if write {
                    WriteFile(h, buf, n, &mut bytes, &mut op)
                } else {
                    ReadFile(h, buf, n, &mut bytes, &mut op)
                }
            };
            let size = if ok == 0 {
                ensure!(
                    unsafe { GetLastError() } == ERROR_IO_PENDING,
                    "服务通道已断开"
                );
                // A pending operation must be reaped even if the clock ran
                // out during submission. A zero wait still goes via finish.
                let wait_ms = event.deadline.map_or(limit, |end| {
                    limit.min(remaining_ms(end, Instant::now()))
                });
                self.finish(&mut op, cancel, wait_ms)?
            } else {
                ensure!(
                    unsafe { GetOverlappedResult(h, &op, &mut bytes, 1) } != 0,
                    "本地传输失败"
                );
                // A queued frame can complete synchronously, bypassing the
                // cancellation-first wait in finish(). Respect a pending stop.
                if (limit == INFINITE || event.deadline.is_some()) && !cancel.is_empty() {
                    ensure!(wait(cancel, 0)?.is_none(), "服务会话已停止");
                }
                bytes as usize
            };
            if let Some(end) = event.deadline {
                ensure!(Instant::now() < end, "服务传输超时");
            }
            ensure!(size != 0 && size <= left, "本地传输中止");
            left -= size;
            buf = unsafe { buf.add(size) };
            if left > 0 {
                limit = partial_ms(timeout, &mut start, Instant::now());
                ensure!(limit > 0, "服务传输超时");
            }
        }
        Ok(())
    }
    // The header is the exact protocol-1 length, computed before sending a
    // byte. A partial write terminates the session. There is no Drop flush or
    // automatic replay. One deadline covers every piece of the frame.
    pub(super) fn write_streamed(
        &self,
        size: usize,
        cancel: &[HANDLE],
        encode: impl FnOnce(&mut dyn std::io::Write) -> Result<()>,
    ) -> Result<()> {
        use std::io::{self, Write};
        struct Parts<'a> {
            channel: &'a Channel,
            event: FrameEvent,
            cancel: &'a [HANDLE],
            left: usize,
            data: Vec<u8>,
            start: Instant,
            failed: bool,
        }
        impl Write for Parts<'_> {
            fn write(&mut self, input: &[u8]) -> io::Result<usize> {
                if self.failed || input.len() > self.left {
                    self.failed = true;
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if self.data.len() == self.data.capacity() {
                    self.flush()?;
                }
                let len = input.len().min(self.data.capacity() - self.data.len());
                self.data.extend_from_slice(&input[..len]);
                self.left -= len;
                Ok(len)
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.failed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if self.data.is_empty() {
                    return Ok(());
                }
                // Even if a caller catches an error, never resend a partial
                // chunk or attempt to reuse its event after the failure.
                self.failed = true;
                let remaining = 10_000u128.saturating_sub(self.start.elapsed().as_millis());
                if remaining == 0 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                self.channel
                    .transfer(
                        &mut self.event,
                        self.data.as_mut_ptr(),
                        self.data.len(),
                        true,
                        self.cancel,
                        remaining as u32,
                    )
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                self.data.clear();
                self.failed = false;
                Ok(())
            }
        }
        ensure!((1..=MAX_REPLY).contains(&size), "服务消息过大");
        let mut body = Parts {
            channel: self,
            event: FrameEvent::new()?,
            cancel,
            left: size,
            data: Vec::with_capacity(4096),
            start: Instant::now(),
            failed: false,
        };
        body.data.extend_from_slice(&(size as u32).to_le_bytes());
        encode(&mut body)?;
        ensure!(body.left == 0, "服务消息长度不符");
        body.flush()?;
        Ok(())
    }

    pub fn write(&self, data: &[u8], cancel: &[HANDLE]) -> Result<()> {
        self.write_until(data, cancel, None)
    }
    pub(super) fn write_until(
        &self,
        data: &[u8],
        cancel: &[HANDLE],
        deadline: Option<Instant>,
    ) -> Result<()> {
        ensure!(!data.is_empty() && data.len() <= MAX_REPLY, "服务消息过大");
        let mut event = FrameEvent::new_until(deadline)?;
        // Byte-mode pipe. A small frame fits on the stack and needs only
        // one cancellable transfer. Large frames keep the original path.
        if data.len() <= 124 {
            let mut buf = [0u8; 128];
            let n = 4 + data.len();
            buf[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            buf[4..n].copy_from_slice(data);
            let timeout = transfer_budget(10_000, deadline, Instant::now())?;
            return self.transfer(&mut event, buf.as_mut_ptr(), n, true, cancel, timeout);
        }
        for b in [&(data.len() as u32).to_le_bytes()[..], data] {
            let timeout = transfer_budget(10_000, deadline, Instant::now())?;
            self.transfer(
                &mut event,
                b.as_ptr().cast_mut(),
                b.len(),
                true,
                cancel,
                timeout,
            )?;
        }
        Ok(())
    }
    pub fn read(&self, cap: usize, cancel: &[HANDLE], first_ms: u32) -> Result<Vec<u8>> {
        self.read_until(cap, cancel, first_ms, None)
    }
    pub(super) fn read_until(
        &self,
        cap: usize,
        cancel: &[HANDLE],
        first_ms: u32,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>> {
        let mut event = FrameEvent::new_until(deadline)?;
        let mut header = [0u8; 4];
        let timeout = transfer_budget(first_ms, deadline, Instant::now())?;
        self.transfer(&mut event, header.as_mut_ptr(), 4, false, cancel, timeout)?;
        let n = u32::from_le_bytes(header) as usize;
        ensure!(n != 0 && n <= cap, "本地消息大小错误");
        let mut buf = Vec::new();
        buf.try_reserve_exact(n)
            .map_err(|_| anyhow::anyhow!("服务内存不足"))?;
        buf.resize(n, 0u8);
        let timeout = transfer_budget(10_000, deadline, Instant::now())?;
        self.transfer(&mut event, buf.as_mut_ptr(), n, false, cancel, timeout)?;
        Ok(buf)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_budget_uses_one_absolute_deadline() {
        check_transfer_budget().unwrap();
    }
    #[test]
    fn startup_requires_a_live_quiet_peer_without_reading_its_data() {
        let token = crate::engine::random_secret().unwrap();
        let server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        server.check_start_peer().unwrap();
        client.write(b"pending", &[]).unwrap();
        assert!(server.check_start_peer().is_err());
        assert_eq!(server.read(32, &[], 1500).unwrap(), b"pending");
        server.check_start_peer().unwrap();
        drop(client);
        assert!(server.check_start_peer().is_err());
    }
    #[test]
    fn idle_reclaims_without_disconnecting_or_losing_a_frame() {
        let token = crate::engine::random_secret().unwrap();
        let mut server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        server.1 = Some(5);
        let client = Channel::client(&token, std::process::id()).unwrap();
        assert!(client.1.is_none());
        server.accept(&[]).unwrap();
        let task = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            client.write(b"first", &[]).unwrap();
            assert_eq!(client.read(16, &[], 3000).unwrap(), b"reply");
            std::thread::sleep(std::time::Duration::from_millis(60));
            client.write(b"second", &[]).unwrap();
            client
        });
        assert_eq!(server.read(16, &[], INFINITE).unwrap(), b"first");
        server.write(b"reply", &[]).unwrap();
        assert_eq!(server.read(16, &[], INFINITE).unwrap(), b"second");
        let client = task.join().unwrap();
        drop(client);
        assert!(server.read(16, &[], INFINITE).is_err());
    }
    #[test]
    fn idle_read_can_still_be_cancelled() {
        let token = crate::engine::random_secret().unwrap();
        let mut server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        server.1 = Some(5);
        let _client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        let stop = std::sync::Arc::new(Signal::new(true).unwrap());
        let trigger = stop.clone();
        let task = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            trigger.set();
        });
        assert!(server.read(16, &[stop.raw()], INFINITE).is_err());
        task.join().unwrap();
    }
    #[test]
    fn excessive_wait_set_rejected_before_io() {
        let token = crate::engine::random_secret().unwrap();
        let server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        let invalid = [null_mut(); 64];
        assert!(server.accept(&invalid).is_err());
        server.accept(&[]).unwrap();
        client.write(b"queued", &[]).unwrap();
        assert!(server.read(8, &invalid, 1000).is_err());
        assert_eq!(server.read(8, &[], 1000).unwrap(), b"queued");
    }
    #[test]
    fn tokens_are_fixed_hex_only() {
        assert!(address(&"a".repeat(64)).is_ok());
        assert!(address(r"..\test").is_err());
        assert!(address(&"0".repeat(65)).is_err());
    }
    #[test]
    fn small_boundary_consecutive_frames_are_byte_compatible() {
        let token = crate::engine::random_secret().unwrap();
        let sid = access::identity().unwrap();
        let server = Channel::server(&token, &sid).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        assert!(client.write(&[], &[]).is_err());
        let sizes = [1, 123, 124, 125, 128, 129, 4096, 124, 1];
        let writer = std::thread::spawn(move || {
            for (i, n) in sizes.into_iter().enumerate() {
                client.write(&vec![i as u8 + 1; n], &[]).unwrap();
            }
            assert_eq!(client.read(3, &[], 5000).unwrap(), b"end");
        });
        for (i, n) in sizes.into_iter().enumerate() {
            assert_eq!(server.read(n, &[], 5000).unwrap(), vec![i as u8 + 1; n]);
        }
        server.write(b"end", &[]).unwrap();
        writer.join().unwrap();
    }
    #[test]
    fn large_frame_chunks_exact_length_and_rejections() {
        let token = crate::engine::random_secret().unwrap();
        let sid = access::identity().unwrap();
        let server = Channel::server(&token, &sid).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        assert!(client
            .write_streamed(MAX_REPLY + 1, &[], |_| Ok(()))
            .is_err());
        assert!(client.write_streamed(0, &[], |_| Ok(())).is_err());
        assert!(client
            .write_streamed(2, &[], |out| Ok(out.write_all(&[0; 3])?))
            .is_err());
        assert!(client
            .write_streamed(7, &[], |out| Ok(out.write_all(&[0; 6])?))
            .is_err());
        assert!(client
            .write_streamed(2, &[], |out| {
                let _ = out.write_all(&[0; 3]);
                assert!(out.write_all(&[0; 2]).is_err());
                Ok(())
            })
            .is_err());
        let sizes = [
            1, 124, 125, 4091, 4092, 4093, 8187, 8188, 8189, 8192, 8193, 16384, 16385, 300000,
        ];
        let writer = std::thread::spawn(move || {
            for n in sizes {
                client
                    .write_streamed(n, &[], |out| {
                        for bytes in vec![7u8; n].chunks(117) {
                            out.write_all(bytes)?;
                        }
                        Ok(())
                    })
                    .unwrap();
            }
            assert_eq!(client.read(8, &[], 5000).unwrap(), b"ok");
        });
        for n in sizes {
            assert_eq!(server.read(n, &[], 5000).unwrap(), vec![7u8; n]);
        }
        server.write(b"ok", &[]).unwrap();
        writer.join().unwrap();
    }
    #[test]
    fn short_transfer_starts_after_idle_and_keeps_the_deadline() {
        use std::time::Duration;
        let opened = Instant::now();
        let first = opened + Duration::from_secs(60);
        let mut idle = None;
        assert_eq!(partial_ms(INFINITE, &mut idle, first), 10_000);
        let at = |n| first + Duration::from_millis(n);
        assert_eq!(partial_ms(INFINITE, &mut idle, at(9999)), 1);
        assert_eq!(partial_ms(INFINITE, &mut idle, at(10_001)), 0);
        let mut finite = Some(first);
        assert_eq!(partial_ms(500, &mut finite, at(300)), 200);
        assert_eq!(partial_ms(500, &mut finite, at(500)), 0);
    }
    #[test]
    fn queued_header_cannot_override_an_idle_read_cancel() {
        let token = crate::engine::random_secret().unwrap();
        let server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        client.write(b"queued", &[]).unwrap();
        let stop = Signal::new(true).unwrap();
        stop.set();
        assert!(server.read(6, &[stop.raw()], INFINITE).is_err());
    }
    #[test]
    fn frame_event_resets_before_the_next_piece() {
        let mut event = FrameEvent::new().unwrap();
        let h = event.begin().unwrap();
        event.ready.set();
        assert!(event.ready.signaled());
        assert_eq!(event.begin().unwrap(), h);
        assert!(!event.ready.signaled());
    }
    #[test]
    fn split_header_short_body_and_cancel() {
        let token = crate::engine::random_secret().unwrap();
        let server = Channel::server(&token, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        let task = std::thread::spawn(move || {
            let mut event = FrameEvent::new().unwrap();
            for mut byte in [3, 0, 0, 0, b'a', b'b', b'c', 1, 0, 0, 0] {
                client
                    .transfer(&mut event, &mut byte, 1, true, &[], 3000)
                    .unwrap();
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            client
        });
        assert_eq!(server.read(3, &[], 3000).unwrap(), b"abc");
        let _client = task.join().unwrap();
        let stop = Signal::new(true).unwrap();
        stop.set();
        assert!(server.read(1, &[stop.raw()], 3000).is_err());
    }
    #[test]
    fn frames_limits_and_cancel() {
        let token = crate::engine::random_secret().unwrap();
        let sid = access::identity().unwrap();
        let server = Channel::server(&token, &sid).unwrap();
        let client = Channel::client(&token, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        let writer = std::thread::spawn(move || {
            client.write(&vec![7; 300000], &[]).unwrap();
            assert_eq!(client.read(64, &[], 5000).unwrap(), b"ok");
            client
        });
        assert_eq!(server.read(300000, &[], 5000).unwrap(), vec![7; 300000]);
        server.write(b"ok", &[]).unwrap();
        let client = writer.join().unwrap();
        let stop = Signal::new(true).unwrap();
        stop.set();
        assert!(server.read(128, &[stop.raw()], 5000).is_err());
        client.write(b"oversize", &[]).unwrap();
        assert!(server.read(2, &[], 2000).is_err());
    }
}
