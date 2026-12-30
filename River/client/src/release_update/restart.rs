//! A cold update is complete only after the new owner has admitted a desktop.
//! The private stdout pipe goes to the retiring desktop, not the network API.
use anyhow::{anyhow, Result};
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{mpsc, Once},
    thread,
    time::Duration,
};

const MARK: &str = "RIVER_WAIT_FOR_UPDATED_DESKTOP_V1";
const READY: &[u8] = b"River-ready-v1\n";

pub(crate) fn wants_frame() -> bool {
    std::env::var_os(MARK).as_deref() == Some(std::ffi::OsStr::new("1"))
}

pub(crate) fn awaiting_restart() -> bool {
    wants_frame()
        && std::env::args_os().skip(1).eq([std::ffi::OsString::from("--after-update")])
}

pub(crate) fn restart_ready() {
    static SENT: Once = Once::new();
    if !awaiting_restart() { return; }
    SENT.call_once(|| {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(READY).and_then(|_| out.flush());
    });
}

fn read_ack(mut stream: impl Read) -> bool {
    let mut buf = [0u8; READY.len()];
    stream.read_exact(&mut buf).is_ok() && buf == READY
}

// Err is reserved for definite failure before spawn or a confirmed dead owner.
// If the owner may still be running, NEVER roll files back under that process.
fn decision(ack: bool, exited: Option<bool>) -> Result<bool> {
    match exited {
        Some(true) => Err(anyhow!("新版启动后提前退出")),
        Some(false) => Ok(ack),
        None => Ok(false),
    }
}

pub(super) fn restart_confirmed(path: &Path) -> Result<bool> {
    let dir = path.parent().ok_or_else(|| anyhow!("更新目录无效"))?;
    let mut child = Command::new(path).current_dir(dir)
        .arg("--after-update").env(MARK, "1")
        .stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let Some(stdout) = child.stdout.take() else { return Ok(false) };
    let (tx, rx) = mpsc::sync_channel(1);
    if thread::Builder::new().name("River restart".into()).spawn(move || {
        let _ = tx.send(read_ack(stdout));
    }).is_err() { return Ok(false); }
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut ack = false;
    while std::time::Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return decision(false, Some(true)),
            Err(_) => return Ok(false),
            Ok(None) => (),
        }
        if ack {
            // Catch a child that announced and immediately abandoned startup.
            thread::sleep(Duration::from_millis(350));
            break;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(true) => ack = true,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            _ => {
                // EOF often precedes process signalling by a few milliseconds.
                thread::sleep(Duration::from_millis(250));
                break;
            }
        }
    }
    decision(ack, child.try_wait().ok().map(|s| s.is_some()))
}

#[cfg(not(feature = "preview"))]
pub(super) fn check() -> Result<()> {
    use anyhow::ensure;
    ensure!(read_ack(READY) && !read_ack(&READY[..4]) && !read_ack(&[0u8; READY.len()][..]));
    ensure!(decision(true, Some(false))? && !decision(false, Some(false))?);
    ensure!(decision(false, Some(true)).is_err() && decision(true, Some(true)).is_err());
    ensure!(!decision(true, None)? && !decision(false, None)?);
    Ok(())
}
