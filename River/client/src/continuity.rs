//! One ordinary-user network owner, replaceable desktop processes.
//! A desktop inherits two anonymous pipe ends, never a socket, credential,
//! public command endpoint or authority to start an unverified executable.
//! A directory switch goes back to the same owner; no relay or new worker.
mod direct;
pub(crate) use direct::{DirectoryRequest, library_id};
#[cfg(not(feature="preview"))]
mod cross_lab;
#[cfg(not(feature="preview"))]
pub(crate) fn cross_check(mode:&str)->Result<()> { cross_lab::check(mode) }
mod child;
mod owner;
#[cfg(not(feature="preview"))]
mod lab;
pub(crate) use child::Link;
use crate::{worker::{Command, Event, Wake, Worker}, worker_wire};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File, io::{self, Read, Write}, os::windows::io::AsRawHandle,
    path::{Path,PathBuf}, process::{Child, ChildStdin, Command as Process, Stdio},
    sync::{mpsc::{self, Receiver, Sender}, Arc},
    thread, time::{Duration, Instant},
};

pub(crate) const DESKTOP: &str = "--river-desktop-v1";
const PROTOCOL: u32 = 1;
const MAX_FRAME: usize = 64 * 1024 * 1024;
const HELLO: u8 = 1;
const READY: u8 = 2;
const BEGIN: u8 = 3;
const EVENT: u8 = 4;
const ACTION: u8 = 5;
const UPGRADE: u8 = 6;
const ACCEPT: u8 = 7;
const REFUSE: u8 = 8;
const EXIT: u8 = 9;
// Optional EXIT payload. A v1 owner from Full.4 ignores the payload and
// closes the pipe as before. Never require an acknowledgement from that owner.
const EXIT_RECEIPT: &[u8] = b"cleanup";
const CANCEL: u8 = 10;
const PROGRESS: u8 = 11;
const ABORT_INSPECT: u8 = 12;
const RELEASE: u8 = 13;
const REPLACED: u8 = 14;
const PREPARE:u8=15;
const ARMED:u8=16;
const PAINTED:u8=17;
const CROSS:u8=18;
type Frame = (u8, Vec<u8>);

fn send(w: &mut impl Write, tag: u8, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= MAX_FRAME);
    w.write_all(&[tag])?;
    w.write_all(&(data.len() as u32).to_le_bytes())?;
    w.write_all(data)?;
    w.flush()?;
    Ok(())
}
fn recv(r: &mut impl Read) -> Result<Frame> {
    let mut header = [0; 5];
    r.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header[1..].try_into()?) as usize;
    ensure!(len <= MAX_FRAME);
    let mut bytes = vec![0; len];
    r.read_exact(&mut bytes)?;
    Ok((header[0],bytes))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    protocol: u32,
    pid: u32,
    lock: usize,
    after_update: bool,
    silent: bool,
    uri: bool,
    resume: bool,
    // Only a fresh, opted-in owner may send this to its own desktop. Don't
    // send extra fields to other builds during seamless handover or recovery.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    login_tun: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    directory_v1: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receiving_v1: Option<String>,
}
impl Boot {
    fn initial(lock: &File, after_update: bool, silent: bool, uri: bool) -> Self {
        Self { protocol: PROTOCOL, pid:std::process::id(), lock:lock.as_raw_handle() as usize,
            after_update, silent, uri, resume:false, login_tun:false, directory_v1:true, receiving_v1:None }
    }
    fn next(&self) -> Self {
        Self { after_update:true, silent:false, uri:false, resume:true, login_tun:false,
            directory_v1:false, receiving_v1:None, ..*self }
    }
}

#[cfg(not(feature="preview"))]
pub(crate) fn start(dir: PathBuf, lock: File, instance: crate::platform::Instance, updated: bool, silent: bool, uri: bool) -> Result<(),String> {
    let mut boot = Boot::initial(&lock, updated, silent, uri);
    boot.login_tun = !updated && !silent && !uri
        && crate::login_tun::requested(std::env::args_os().skip(1));
    let outcome = owner::run(dir,boot);
    // Both locks survive until the network worker has completed cleanup.
    drop(lock);
    drop(instance);
    if let Ok(Some(mut desktop)) = outcome {
        // Cold update: the old desktop still holds the validated transaction.
        // Grant restart only after both locks have been released.
        let _ = send(&mut desktop.input, RELEASE, &[]);
        return Ok(());
    }
    outcome.map(|_|()).map_err(|_| "网络进程无法与桌面完成握手，请检查安装是否完整。".into())
}
#[cfg(not(feature="preview"))]
pub(crate) fn desktop() -> Result<(),String> { child::run() }

#[cfg(not(feature="preview"))]
pub(crate) fn offline_check() -> Result<()> {
    worker_wire::offline_check()?;
    owner::check_transfer_resume()?;
    direct::check()?;
    lab::check()
}
#[cfg(not(feature="preview"))]
pub(crate) fn lab_child(mode:&str) -> Result<()> { lab::child(mode) }

