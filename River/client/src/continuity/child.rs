use super::*;
use std::sync::atomic::{AtomicU8, Ordering};
use crate::{signal::Signal, tunnel::guard::LaunchCheck};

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

fn owner_lock(boot:&Boot, expected:&Path) -> Result<(File,Option<PathBuf>)> {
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
    let current=std::env::current_exe()?;
    let source = if boot.receiving_v1.is_some() {
        ensure!(direct::guest_allowed(boot));
        crate::release_update::cross::trusted_predecessor(&image,&current)?;
        Some(image.parent().context("原目录")?.join("runtime").join("mihomo.exe"))
    } else {
        ensure!(owner_path(&image,&current));
        None
    };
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
    Ok((file,source))
}

pub(super) fn handshake(expected:&Path) -> Result<(Boot,Option<PathBuf>)> {
    let pid=pipe_owner()?;
    let (kind,bytes)=recv(&mut io::stdin().lock())?;
    ensure!(kind==HELLO && bytes.len()<1024);
    let boot:Boot=serde_json::from_slice(&bytes)?;
    ensure!(boot.protocol==PROTOCOL && pid==boot.pid);
    // Verify the sending process holds this user's exact library guard.
    // It owns the handle throughout all desktop generations.
    let (guard,source)=owner_lock(&boot,expected)?;
    drop(guard);
    Ok((boot,source))
}

#[cfg(not(feature="preview"))]
pub(super) fn hello(expected:&Path) -> Result<Boot> {
    let (boot,source)=handshake(expected)?;
    ensure!(source.is_none());
    Ok(boot)
}

enum Out { Action(Command), Control(u8,Vec<u8>), Abandon }

// Lifecycle is local to one desktop. Do not put a new Event on the wire:
// a Full.4 owner may remain active after a seamless desktop update.
const OPEN:u8=0;
const LOST:u8=1;
const EXITING:u8=2;
const EXITED:u8=3;
const RETIRED:u8=4;
const FAILED_REPLY:u8=0;
struct Transport {
    phase:AtomicU8,
    finished:Option<Signal>,
}
impl Transport {
    fn open(&self)->bool { self.phase.load(Ordering::Acquire)==OPEN }
    fn transition(&self,to:u8)->bool {
        self.phase.compare_exchange(OPEN,to,Ordering::AcqRel,Ordering::Acquire).is_ok()
    }
    fn notify(&self) {
        if let Some(s)=&self.finished { s.set(); }
    }
    fn fail(&self,events:&Sender<Event>,wake:&Wake,reply:&Sender<u8>,tx:&Sender<Out>) {
        // Interrupted pipes can fail simultaneously. Only one thread
        // invalidates the generation, clears requests and wakes the UI.
        if self.transition(LOST) {
            let _=tx.send(Out::Abandon);
            let _=reply.send(FAILED_REPLY);
            let _=events.send(Event::Done);
            wake.request_repaint();
        }
        // Full.4 closes its pipe instead of sending an EXIT receipt.
        // EOF releases the wait but never counts as a positive receipt.
        self.notify();
    }
}
fn writer(queue:Receiver<Out>, local:&Sender<Event>, wake:&Wake, transport:&Transport) -> Result<()> {
    let mut cancel:Option<Box<dyn Fn() -> bool+Send>>=None;
    let mut out=io::stdout().lock();
    loop {
        if !transport.open() {cancel=None;}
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
        if transport.phase.load(Ordering::Acquire)==LOST {break;}
        match msg {
            Out::Abandon=>break,
            Out::Action(_) if !transport.open()=>continue,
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
                // RELEASE can be refused if the owner has learned about an
                // active session since the desktop staged its cold update.
                if matches!(k,EXIT|REPLACED) { break; }
            }
        }
    }
    Ok(())
}

fn reader(events:&Sender<Event>,wake:&Wake,launch:Arc<LaunchCheck>,reply:&Sender<u8>,transport:&Transport) -> Result<()> {
    let mut input=io::stdin().lock();
    loop {
        let (k,buf)=recv(&mut input)?;
        if transport.phase.load(Ordering::Acquire)==LOST {break;}
        match k {
            EXIT if buf==EXIT_RECEIPT=>{
                ensure!(transport.phase.compare_exchange(EXITING,EXITED,Ordering::AcqRel,Ordering::Acquire).is_ok());
                transport.notify();
                break;
            }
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
    #[cfg(not(feature="preview"))]
    report_frame:std::cell::Cell<bool>,
    writer:Option<thread::JoinHandle<()>>,
    transport:Arc<Transport>,
}

impl Link {
    #[cfg(not(feature="preview"))]
    pub(super) fn connect(wake:Wake)->Worker {
        let (mut worker,_)=Worker::disconnected();
        let (tx,rx)=mpsc::channel();
        let (reply,ack)=mpsc::channel();
        let transport=Arc::new(Transport{
            phase:AtomicU8::new(OPEN),finished:Signal::new(true).ok(),
        });
        let (ev,w,l)=(worker.events.clone(),wake.clone(),worker.launch.clone());
        let (state,r,t)=(transport.clone(),reply.clone(),tx.clone());
        thread::spawn(move||{
            if reader(&ev,&w,l,&r,&state).is_err() {
                state.fail(&ev,&w,&r,&t);
            }
        });
        let ev=worker.events.clone();
        let (state,t)=(transport.clone(),tx.clone());
        let writer=thread::spawn(move||{
            if writer(rx,&ev,&wake,&state).is_err() {
                state.fail(&ev,&wake,&reply,&t);
            }
        });
        worker.link=Some(Self{tx,reply:ack,writer:Some(writer),transport,
            report_frame:std::cell::Cell::new(crate::release_update::wants_frame())});
        worker
    }
    #[cfg(not(feature="preview"))]
    pub(crate) fn first_frame(&self) {
        if self.report_frame.replace(false) && self.transport.open() {
            let _=self.tx.send(Out::Control(PAINTED,vec![]));
        }
    }
    pub(crate) fn lost(&self)->bool {
        self.transport.phase.load(Ordering::Acquire)==LOST
    }
    pub(crate) fn send(&self,cmd:Command)->bool {
        self.transport.open() && self.tx.send(Out::Action(cmd)).is_ok() && self.transport.open()
    }
    pub(crate) fn cancel_launch(&self) {
        if self.transport.open() {let _=self.tx.send(Out::Control(CANCEL,vec![]));}
    }
    pub(crate) fn end_notifier(&self)->Box<dyn FnOnce()> {
        let notify=self.session_notifier();
        Box::new(move||{ let _=notify(crate::worker::END_BUDGET_MS); })
    }
    pub(crate) fn session_notifier(&self)->crate::worker::EndNotice {
        let (state,tx)=(self.transport.clone(),self.tx.clone());
        Box::new(move|ms|{
            if !state.transition(EXITING) || tx.send(Out::Control(EXIT,EXIT_RECEIPT.to_vec())).is_err() {
                return false;
            }
            if let Some(s)=&state.finished {
                let _=crate::signal::wait(&[s.raw()],ms);
            }
            state.phase.load(Ordering::Acquire)==EXITED
        })
    }
    #[cfg(not(feature="preview"))]
    pub(super) fn cleanup_confirmed(&self)->bool {
        self.transport.phase.load(Ordering::Acquire)==EXITED
    }
    // Once a request was sent, missing acknowledgement is not a veto.
    // Preserve the journal and fence the stale desktop instead of racing
    // the owner with a rollback while a candidate might be admitted.
    pub(super) fn answer(&self,expected:u8,limit:Duration)->Result<bool,String> {
        match self.reply.recv_timeout(limit) {
            Ok(REFUSE)=>Ok(false),
            Ok(kind) if kind==expected=>Ok(true),
            _=>{
                self.transport.transition(LOST);
                let _=self.tx.send(Out::Abandon);
                Err("未确认网络进程的切换结果，已保留更新记录和备份。请关闭此窗口，勿强行结束后台进程。".into())
            }
        }
    }
    pub(super) fn switch_directory(&self,request:&DirectoryRequest)->Result<bool,String> {
        let Ok(body)=request.encode() else {return Ok(false);};
        if !self.transport.open() || self.tx.send(Out::Control(CROSS,body)).is_err() {
            return Ok(false);
        }
        if !self.answer(ACCEPT,Duration::from_secs(45))? {return Ok(false);}
        self.transport.transition(RETIRED);
        let _=self.tx.send(Out::Control(REPLACED,vec![]));
        Ok(true)
    }
    pub(crate) fn handover(&self, manifest:&str)->Result<bool,String> {
        if !self.transport.open() || self.tx.send(Out::Control(UPGRADE,manifest.as_bytes().to_vec())).is_err(){return Ok(false);}
        if !self.answer(ACCEPT,Duration::from_secs(45))? {return Ok(false);}
        self.transport.transition(RETIRED);
        let _=self.tx.send(Out::Control(REPLACED,vec![]));
        Ok(true)
    }
    pub(crate) fn retire(&self)->Result<bool,String> {
        if !self.transport.open() || self.tx.send(Out::Control(RELEASE,vec![])).is_err()
            || !self.answer(RELEASE,Duration::from_secs(45))? {return Ok(false);}
        self.transport.transition(RETIRED);
        let _=self.tx.send(Out::Abandon);
        Ok(true)
    }
}
#[cfg(not(feature="preview"))]
pub(super) fn check_reply_timeout()->Result<()> {
    for expected in [ACCEPT,RELEASE] {
        let (tx,out)=mpsc::channel();
        let (_silent,reply)=mpsc::channel();
        let transport=Arc::new(Transport{phase:AtomicU8::new(OPEN),finished:None});
        let link=Link{tx,reply,transport,writer:None,report_frame:std::cell::Cell::new(true)};
        link.first_frame();
        link.first_frame();
        ensure!(matches!(out.try_recv(),Ok(Out::Control(PAINTED,_))) && out.try_recv().is_err());
        ensure!(link.answer(expected,Duration::from_millis(10)).is_err());
        ensure!(link.lost() && matches!(out.try_recv(),Ok(Out::Abandon)));
        drop(link);
        ensure!(out.try_recv().is_err());
    }
    Ok(())
}
impl Drop for Link {
    fn drop(&mut self) {
        // Drop/panic or a native window error is a lost desktop, never a
        // request to stop networking. Only a normal user exit sends EXIT.
        if self.transport.transition(RETIRED) {
            let _=self.tx.send(Out::Control(REPLACED,vec![]));
        }
        if let Some(t)=self.writer.take() {
            // Do not turn a bounded end-session wait into an unbounded
            // pipe join. Process exit closes these private handles.
            if t.is_finished() { let _=t.join(); }
        }
    }
}

#[cfg(not(feature="preview"))]
pub(crate) fn run()->Result<(),String> {
    use crate::{app::River, native, platform::Instance, profiles};
    let invalid="缺少可信的网络进程，未打开用户配置。";
    let expected=PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(invalid)?)
        .join("RiverMihomo").join("library-016.lock");
    let (boot,source)=handshake(&expected).map_err(|_|invalid)?;
    let owner=Instance::for_desktop()?;
    let dir=profiles::data_dir().map_err(|e|e.to_string())?;
    let saved=if source.is_some() {
        profiles::Library::pin_for_handover(&dir).map_err(|_|invalid)?
    } else { None };
    let lib=profiles::Library::open_desktop(&dir).map_err(|e|e.to_string())?;
    if let Some(expected)=&boot.receiving_v1 {
        if &library_id(&lib).map_err(|_|invalid)?!=expected {
            return Err("两端的配置或订阅不一致，已取消交接。".into());
        }
    }
    let mut events=native::event_loop()?;
    let mut reserved = if boot.resume || boot.after_update {
        Some(native::prepare_desktop(&events)?)
    } else {None};
    // No worker, tray, proxy or configuration changes before admission.
    send(&mut io::stdout().lock(),READY,&PROTOCOL.to_le_bytes()).map_err(|_|invalid)?;
    let (mut kind,mut data)=recv(&mut io::stdin().lock()).map_err(|_|invalid)?;
    if source.is_some() && kind!=PREPARE {return Err(invalid.into());}
    if kind==PREPARE && boot.resume {
        let _:owner::Snapshot=serde_json::from_slice(&data).map_err(|_|invalid)?;
        send(&mut io::stdout().lock(),ARMED,&PROTOCOL.to_le_bytes()).map_err(|_|invalid)?;
        (kind,data)=recv(&mut io::stdin().lock()).map_err(|_|invalid)?;
    }
    if kind!=BEGIN {return Err(invalid.into());}
    let snapshot:owner::Snapshot=serde_json::from_slice(&data).map_err(|_|invalid)?;
    let wake=Wake::new();
    if source.is_some() {
        // Re-read after the old window has retired. An external edit must
        // return the desktop to the original directory, never be overwritten.
        let latest=profiles::Library::open_desktop(&dir).map_err(|_|invalid)?;
        if Some(&library_id(&latest).map_err(|_|invalid)?)!=boot.receiving_v1.as_ref() {
            return Err(invalid.into());
        }
    }
    let worker=Link::connect(wake.clone());
    if source.is_some() {
        if let Some(link)=&worker.link {link.report_frame.set(true);}
    }
    let mut app=River::with_worker(dir,lib,wake,worker,boot.resume && snapshot.active());
    drop(saved);
    app.enable_release_checks();
    app.directory_session(boot.directory_v1,source);
    if boot.resume {
        snapshot.attach(&mut app);
        app.resume_deferred_import();
    } else if boot.login_tun && !boot.after_update && !boot.uri && !boot.silent {
        app.arm_login_tun(std::time::Instant::now());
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
        if let Some(request)=app.take_directory_request() {
            // A lost reply is ambiguous. Retire this window without EXIT;
            // the owner will activate the admitted peer or reopen the source.
            if let Some(link)=&app.worker.link {
                match link.switch_directory(&request) {
                    Ok(true)|Err(_)=>return Ok(()),
                    Ok(false)=>{}
                }
            }
            app.update_failed("跨目录交接未完成。请核对完整包、版本、签名及已保存配置。原会话未被主动停止。".into());
            continue;
        }
        if let Some(plan)=app.take_release_update() {
            if app.running {
                let live=plan.install_live().and_then(|plan|{
                    let checked=plan.check_live().is_ok();
                    if checked && app.worker.link.as_ref().map_or(Ok(false),|l|l.handover(plan.expected_manifest()))? {
                        // The owner re-checks any pending journal after this
                        // desktop exits and warns the candidate on failure.
                        let _=plan.commit();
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
            let retired=match app.worker.link.as_ref().map_or(Ok(false),Link::retire) {
                Ok(retired)=>retired,
                Err(message)=>{app.update_failed(message);continue;}
            };
            if !retired {
                installed.rollback()?;
                app.update_failed("网络进程未确认退出，已取消重启。".into());
                continue;
            }
            drop(app);
            drop(events);
            drop(owner);
            let result=installed.restart();
            if let Err(message)=&result {
                if !owner::shutting_down() {
                    use windows_sys::Win32::UI::WindowsAndMessaging::*;
                    let text:Vec<u16>=message.encode_utf16().chain([0]).collect();
                    // SAFETY: the terminated UTF-16 buffer lives through this call.
                    unsafe {
                        MessageBoxW(std::ptr::null_mut(),text.as_ptr(),
                            windows_sys::w!("River · 更新未完成"),MB_OK|MB_ICONWARNING);
                    }
                }
            }
            return result;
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

