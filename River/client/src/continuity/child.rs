use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::tunnel::guard::LaunchCheck;

// The desktop never opens a broker endpoint by name. In particular, a bare
// --river-desktop-v1 cannot bypass the single-instance check or recover a proxy.
fn pipe_owner() -> Result<u32> {
    use windows_sys::Win32::{Foundation::{SetHandleInformation,HANDLE_FLAG_INHERIT},
        System::Pipes::GetNamedPipeServerProcessId};
    let mut owner=0;
    for h in [io::stdin().as_raw_handle(),io::stdout().as_raw_handle()] {
        let mut pid=0;
        ensure!(unsafe{GetNamedPipeServerProcessId(h,&mut pid)} != 0);
        ensure!(pid!=0 && pid!=std::process::id() && (owner==0 || owner==pid));
        ensure!(unsafe{SetHandleInformation(h,HANDLE_FLAG_INHERIT,0)} != 0);
        owner=pid;
    }
    Ok(owner)
}

fn owner_path(image:&Path,desktop:&Path)->bool {
    if image==desktop { return true; }
    let Some(displaced)=image.parent() else {return false;};
    let Some(work)=displaced.parent() else {return false;};
    let Some(suffix)=work.file_name().and_then(|x|x.to_str())
        .and_then(|x|x.strip_prefix("River-update-")) else {return false;};
    let Some((time,pid))=suffix.split_once('-') else {return false;};
    let numeric=|s:&str| !s.is_empty() && s.bytes().all(|x|x.is_ascii_digit());
    numeric(time) && numeric(pid) && work.parent()==desktop.parent()
        && displaced.file_name()==Some(std::ffi::OsStr::new("displaced"))
        && image.file_name()==desktop.file_name()
}

fn owner_lock(boot:&Boot, expected:&Path) -> Result<File> {
    use std::os::windows::io::{OwnedHandle,FromRawHandle};
    use windows_sys::Win32::{Foundation::{DuplicateHandle,DUPLICATE_SAME_ACCESS},
        Storage::FileSystem::GetFinalPathNameByHandleW,
        System::{RemoteDesktop::ProcessIdToSessionId,
            Threading::{QueryFullProcessImageNameW,OpenProcess,GetCurrentProcess,PROCESS_DUP_HANDLE,PROCESS_QUERY_LIMITED_INFORMATION}}};
    let (mut this_session,mut parent_session)=(0,0);
    ensure!(unsafe{ProcessIdToSessionId(std::process::id(),&mut this_session)}!=0);
    ensure!(unsafe{ProcessIdToSessionId(boot.pid,&mut parent_session)}!=0 && this_session==parent_session);
    let proc=unsafe{OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_LIMITED_INFORMATION,0,boot.pid)};
    ensure!(!proc.is_null());
    let process=unsafe{OwnedHandle::from_raw_handle(proc)};
    let mut image=vec![0u16;32768];
    let mut len=image.len() as u32;
    ensure!(unsafe{QueryFullProcessImageNameW(process.as_raw_handle(),0,image.as_mut_ptr(),&mut len)}!=0);
    let image=PathBuf::from(String::from_utf16(&image[..len as usize])?);
    ensure!(owner_path(&image,&std::env::current_exe()?));
    let mut handle=std::ptr::null_mut();
    ensure!(unsafe{DuplicateHandle(process.as_raw_handle(),boot.lock as _,GetCurrentProcess(),
        &mut handle,0,0,DUPLICATE_SAME_ACCESS)}!=0);
    let file=unsafe{File::from_raw_handle(handle)};
    ensure!(file.metadata()?.is_file());
    let mut name=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle(),name.as_mut_ptr(),name.len() as _,0)} as usize;
    ensure!(n!=0 && n<name.len());
    let path=String::from_utf16(&name[..n])?;
    ensure!(path.strip_prefix(r"\\?\").unwrap_or(&path).eq_ignore_ascii_case(expected.to_str().context("lock")?));
    Ok(file)
}

pub(super) fn hello(expected:&Path) -> Result<Boot> {
    let pid=pipe_owner()?;
    let (kind,bytes)=recv(&mut io::stdin().lock())?;
    ensure!(kind==HELLO && bytes.len()<1024);
    let boot:Boot=serde_json::from_slice(&bytes)?;
    ensure!(boot.protocol==PROTOCOL && pid==boot.pid);
    // Verify the sending process holds this user's exact library guard.
    // It owns the handle throughout all desktop generations.
    let guard=owner_lock(&boot,expected)?;
    drop(guard);
    Ok(boot)
}

enum Out { Action(Command), Control(u8,Vec<u8>) }
fn writer(queue:Receiver<Out>, local:Sender<Event>, wake:Wake) -> Result<()> {
    let mut cancel:Option<Box<dyn Fn() -> bool+Send>>=None;
    let mut out=io::stdout().lock();
    loop {
        let msg=if let Some(check)=&cancel {
            if check() {
                send(&mut out,ABORT_INSPECT,&[])?;
                cancel=None;
            }
            match queue.recv_timeout(Duration::from_millis(100)) {
                Ok(m)=>m,
                Err(mpsc::RecvTimeoutError::Timeout)=>continue,
                Err(_)=>break,
            }
        } else if let Ok(m)=queue.recv() { m } else { break };
        match msg {
            Out::Action(cmd)=>{
                if let Some(check)=worker_wire::cancelled(&cmd) {
                    if check() {
                        let _=local.send(Event::Done);
                        wake.request_repaint();
                        continue;
                    }
                    cancel=Some(check);
                }
                match worker_wire::encode_command(&cmd) {
                    Ok(bytes) if bytes.len()<=MAX_FRAME=>send(&mut out,ACTION,&bytes)?,
                    _=>{
                        let _=local.send(Event::Error("请求过大或不兼容，未发给网络进程。".into()));
                        let _=local.send(Event::Done);
                        wake.request_repaint();
                    }
                }
            }
            Out::Control(k,data)=>{
                send(&mut out,k,&data)?;
                if matches!(k,EXIT|RELEASE|REPLACED) { break; }
            }
        }
    }
    Ok(())
}

fn reader(events:Sender<Event>,wake:Wake,launch:Arc<LaunchCheck>,reply:Sender<u8>) -> Result<()> {
    let mut input=io::stdin().lock();
    loop {
        let (k,buf)=recv(&mut input)?;
        match k {
            EVENT=>{
                match worker_wire::decode_event(&buf) {
                    Ok(ev)=>events.send(ev).map_err(|_|anyhow::anyhow!("GUI 已关闭"))?,
                    Err(_)=>{
                        let _=events.send(Event::Error("网络进程返回了不兼容的数据。".into()));
                        let _=events.send(Event::Done);
                    }
                }
            }
            PROGRESS if buf.len()==3=>launch.display_update(buf[0]!=0,u16::from_le_bytes([buf[1],buf[2]])),
            ACCEPT|REFUSE|RELEASE=>{
                let _=reply.send(k);
                if k!=REFUSE {break;}
                continue;
            }
            _=>anyhow::bail!("协议不兼容"),
        }
        wake.request_repaint();
    }
    Ok(())
}

pub(crate) struct Link {
    tx:Sender<Out>,
    reply:Receiver<u8>,
    writer:Option<thread::JoinHandle<()>>,
    done:Arc<AtomicBool>,
}

impl Link {
    #[cfg(not(feature="preview"))]
    pub(super) fn connect(wake:Wake)->Worker {
        let (mut worker,_)=Worker::disconnected();
        let (tx,rx)=mpsc::channel();
        let (reply,ack)=mpsc::channel();
        let done=Arc::new(AtomicBool::new(false));
        let (ev,w,l,closed)=(worker.events.clone(),wake.clone(),worker.launch.clone(),done.clone());
        thread::spawn(move||{
            if reader(ev.clone(),w.clone(),l,reply).is_err() && !closed.load(Ordering::Acquire) {
                let _=ev.send(Event::Error("与网络进程的连接已断开，请退出后重新打开 River。".to_string()));
                let _=ev.send(Event::Done);
                w.request_repaint();
            }
        });
        let ev=worker.events.clone();
        let writer=thread::spawn(move||{let _=writer(rx,ev,wake);});
        worker.link=Some(Self{tx,reply:ack,writer:Some(writer),done});
        worker
    }
    pub(crate) fn send(&self,cmd:Command)->bool {
        !self.done.load(Ordering::Acquire) && self.tx.send(Out::Action(cmd)).is_ok()
    }
    pub(crate) fn cancel_launch(&self) { let _=self.tx.send(Out::Control(CANCEL,vec![])); }
    pub(crate) fn end_notifier(&self)->Box<dyn FnOnce()> {
        let (done,tx)=(self.done.clone(),self.tx.clone());
        Box::new(move||{
            if !done.swap(true,Ordering::AcqRel) {let _=tx.send(Out::Control(EXIT,vec![]));}
        })
    }
    pub(crate) fn handover(&self, manifest:&str)->bool {
        if self.tx.send(Out::Control(UPGRADE,manifest.as_bytes().to_vec())).is_err(){return false;}
        // Only the owner applies the startup timeout. Never roll back a
        // committed handover on a competing desktop-side timer.
        if self.reply.recv()!=Ok(ACCEPT) {return false;}
        self.done.store(true,Ordering::Release);
        let _=self.tx.send(Out::Control(REPLACED,vec![]));
        true
    }
    pub(crate) fn retire(&self)->bool {
        self.done.store(true,Ordering::Release);
        self.tx.send(Out::Control(RELEASE,vec![])).is_ok() && self.reply.recv()==Ok(RELEASE)
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        // Drop/panic or a native window error is a lost desktop, never a
        // request to stop networking. Only a normal user exit sends EXIT.
        if !self.done.swap(true,Ordering::AcqRel) {
            let _=self.tx.send(Out::Control(REPLACED,vec![]));
        }
        if let Some(t)=self.writer.take(){let _=t.join();}
    }
}

#[cfg(not(feature="preview"))]
pub(crate) fn run()->Result<(),String> {
    use crate::{app::River, native, platform::Instance, profiles};
    let invalid="缺少可信的网络进程，未打开用户配置。";
    let expected=PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(invalid)?)
        .join("RiverMihomo").join("library-016.lock");
    let boot=hello(&expected).map_err(|_|invalid)?;
    let owner=Instance::for_desktop()?;
    let dir=profiles::data_dir().map_err(|e|e.to_string())?;
    let lib=profiles::Library::open_desktop(&dir).map_err(|e|e.to_string())?;
    let mut events=native::event_loop()?;
    let mut reserved = if boot.resume {Some(native::prepare_desktop(&events)?)} else {None};
    // No worker, tray, proxy or configuration changes before admission.
    send(&mut io::stdout().lock(),READY,&PROTOCOL.to_le_bytes()).map_err(|_|invalid)?;
    let (mut kind,mut data)=recv(&mut io::stdin().lock()).map_err(|_|invalid)?;
    if kind==PREPARE && boot.resume {
        let _:owner::Snapshot=serde_json::from_slice(&data).map_err(|_|invalid)?;
        send(&mut io::stdout().lock(),ARMED,&PROTOCOL.to_le_bytes()).map_err(|_|invalid)?;
        (kind,data)=recv(&mut io::stdin().lock()).map_err(|_|invalid)?;
    }
    if kind!=BEGIN {return Err(invalid.into());}
    let snapshot:owner::Snapshot=serde_json::from_slice(&data).map_err(|_|invalid)?;
    let wake=Wake::new();
    let worker=Link::connect(wake.clone());
    let mut app=River::with_worker(dir,lib,wake,worker);
    app.enable_release_checks();
    if boot.resume {
        snapshot.attach(&mut app);
    } else if app.lib.auto_start_core && !boot.after_update {
        app.auto_start_on_launch();
    }
    if boot.uri {app.consume_pending_uri();}
    if !boot.after_update && !boot.uri && (boot.silent||app.lib.silent_start) && app.tray.is_some() {
        app.park=true;
        if !app.after_window(&owner)? {
            if let Some(link)=&app.worker.link {link.end_notifier()();}
            return Ok(());
        }
    }
    loop {
        native::open_prepared(&mut events,&mut app,&owner,reserved.take())?;
        if let Some(plan)=app.take_release_update() {
            if app.running {
                let live=plan.install_live().and_then(|plan|{
                    let checked=plan.check_live().is_ok();
                    if checked && app.worker.link.as_ref().is_some_and(|l|l.handover(plan.expected_manifest())) {
                        return Ok(());
                    }
                    plan.rollback()?;
                    Err("新版未能完成握手，已还原旧版并保留当前网络会话。".into())
                });
                match live {
                    Ok(())=>return Ok(()),
                    Err(message)=>{app.update_failed(message);continue;}
                }
            }
            let installed=match plan.install() {
                Ok(p)=>p,Err(e)=>{app.update_failed(e);continue;}
            };
            if !app.worker.link.as_ref().is_some_and(Link::retire) {
                installed.rollback()?;
                return Err("网络进程未确认退出，已取消重启。".into());
            }
            drop(app);
            drop(events);
            drop(owner);
            return installed.restart();
        }
        if app.updates.was_interrupted() {
            app.update_failed("状态发生变化，未切换版本。请稍后重试。".into());
            continue;
        }
        if !app.after_window(&owner)? {
            if let Some(link)=&app.worker.link {link.end_notifier()();}
            return Ok(());
        }
    }
}

