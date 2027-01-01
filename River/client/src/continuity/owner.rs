use super::*;
use crate::{local_file::Input, platform::ProxyState, tunnel::ServiceCaps};
use std::process::ChildStdout;
use crate::takeover::{Recovery, Status as TransferStatus};

// The copy for the next window has no API credentials, profile, subscription,
// raw connection list or web UI key. Those do not belong in a handover.
#[derive(Serialize,Deserialize,Default)]
pub(super) struct Snapshot {
    ready:Option<(String,String,bool)>,
    #[serde(default, skip_serializing_if="std::ops::Not::not")]
    launching:bool,
    caps:Option<ServiceCaps>,
    proxy:Option<ProxyState>,
    #[serde(skip)]
    since:Option<Instant>,
    elapsed:u64,
    #[serde(default, skip_serializing_if="Option::is_none")]
    transfer: Option<TransferStatus>,
    // Kept only until the receiving window has drawn its first frame.
    #[serde(default, skip_serializing_if="Option::is_none")]
    expected_library: Option<String>,
}
// Compare the actual session, not just the label displayed on the window.
// Reconnecting the same profile and port must invalidate an old admission.
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Admission {
    since: Instant,
    pub(super) tun: bool,
    proxy: ProxyState,
}
impl Snapshot {
    pub(super) fn active(&self)->bool { self.ready.is_some() || self.launching || self.transfer_pending() }
    // A window may disappear after a Start was queued and before the
    // corresponding Activity notice. Never lose a live worker simply
    // because two attempts to reopen the desktop both failed.
    fn recovery_guard(&mut self,worker:&Worker)->bool {
        while let Ok(event)=worker.rx.try_recv() {self.observe(&event);}
        self.active() || matches!(self.proxy,Some(ProxyState::On|ProxyState::RestorePending))
            || matches!(self.transfer,Some(TransferStatus::Failed(Recovery::Uncertain)))
    }
    pub(super) fn admission(&self) -> Option<Admission> {
        let tun = self.ready.as_ref()?.2;
        if self.launching || self.transfer_pending() || matches!(self.transfer, Some(TransferStatus::Failed(Recovery::Uncertain)))
            || self.proxy == Some(ProxyState::RestorePending) || (tun && self.caps.is_none()) {
            return None;
        }
        Some(Admission { since: self.since?, tun, proxy:self.proxy.unwrap_or(ProxyState::Off) })
    }
    pub(super) fn observe(&mut self,event:&Event) {
        match event {
            // Never forward a confirmation token or a probe message to a
            // replacement desktop. The existing worker owns any live attempt.
            Event::Takeover(status @ (TransferStatus::Rechecking | TransferStatus::Releasing | TransferStatus::Starting
                | TransferStatus::Verifying | TransferStatus::Recovering | TransferStatus::Connected
                | TransferStatus::Failed(Recovery::Uncertain))) => self.transfer=Some(status.clone()),
            Event::Takeover(TransferStatus::Failed(_)) => self.transfer=None,
            Event::Takeover(TransferStatus::Blocked(_)) if matches!(self.transfer, Some(TransferStatus::Rechecking)) =>
                self.transfer=None,
            Event::Done if self.transfer_pending() =>
                self.transfer=Some(TransferStatus::Failed(Recovery::Uncertain)),
            Event::StartFailed(..)|Event::StartCancelled=>self.launching=false,
            Event::Ready(v,m,t)=>{
                self.launching=false;
                if !self.transfer_pending() { self.transfer=None; }
                self.ready=Some((v.clone(),m.clone(),*t));
                self.since=Some(Instant::now());
                self.caps=None;
            }
            Event::Stopped(p)=>{*self=Self{proxy:Some(*p),launching:self.launching,..Default::default()};}
            Event::Proxy(p)=>self.proxy=Some(*p),
            Event::TunCaps(c)=>self.caps=Some(*c),
            Event::Reloaded(m,_) | Event::Mode(m)=>{
                if let Some(r)=self.ready.as_mut() {r.1=m.clone();}
            }
            Event::Details(v,m)=>{
                if let Some(r)=self.ready.as_mut(){
                    if let Some(v)=v {r.0=v.clone();}
                    if let Some(m)=m {r.1=m.clone();}
                }
            }
            _=>{}
        }
    }
    fn transfer_pending(&self) -> bool {
        matches!(self.transfer, Some(TransferStatus::Rechecking | TransferStatus::Releasing | TransferStatus::Starting
            | TransferStatus::Verifying | TransferStatus::Recovering))
    }
    pub(super) fn attach(self,app:&mut crate::app::River){
        // A former window may have minimized while the owner was idle.
        app.worker.send(Command::Foreground(true,0));
        if let Some((v,m,t))=self.ready {
            app.handle(Event::Ready(v,m,t));
            app.start_time=Instant::now().checked_sub(Duration::from_secs(self.elapsed));
            if let Some(c)=self.caps {app.handle(Event::TunCaps(c));}
            app.worker.send(Command::WatchTraffic(crate::meter::Source::Core,0));
            app.worker.send(Command::WatchGroups(true));
            app.command(Command::Refresh);
            if self.expected_library.as_ref().is_some_and(|id| library_id(&app.lib).as_ref().ok()!=Some(id)) {
                app.note("恢复窗口时发现配置库已变更，内核仍在运行。请先核对当前配置和订阅。",true);
            } else {
                app.note("已接管原网络会话，内核未重启。",false);
            }
        }
        if let Some(p)=self.proxy {app.handle(Event::Proxy(p));}
        if let Some(status)=self.transfer {app.resume_transfer(status);}
        if self.launching { app.busy=true; }
        app.sync_tray();
    }
}

#[cfg(not(feature="preview"))]
pub(super) fn check_transfer_resume() -> Result<()> {
    use crate::app::River;
    let (probe,_command)=Worker::disconnected();
    let mut guarded=Snapshot::default();
    ensure!(!guarded.recovery_guard(&probe));
    guarded.launching=true;
    ensure!(guarded.recovery_guard(&probe));
    guarded.observe(&Event::Stopped(ProxyState::Off));
    ensure!(guarded.recovery_guard(&probe));
    guarded.observe(&Event::StartCancelled);
    ensure!(!guarded.recovery_guard(&probe));
    guarded.observe(&Event::Takeover(TransferStatus::Rechecking));
    ensure!(guarded.recovery_guard(&probe));
    guarded.observe(&Event::Takeover(TransferStatus::Blocked("fixture".into())));
    ensure!(!guarded.recovery_guard(&probe));
    probe.events.send(Event::Ready("lab".into(),"global".into(),false)).map_err(|_|anyhow::anyhow!("fixture"))?;
    ensure!(guarded.recovery_guard(&probe) && guarded.active());
    guarded.observe(&Event::Stopped(ProxyState::Off));
    ensure!(!guarded.recovery_guard(&probe));
    let (mut changed,_)=River::offline_display(&egui::Context::default());
    let mut prior=Snapshot::default();
    prior.observe(&Event::Ready("lab".into(),"global".into(),false));
    prior.expected_library=Some(library_id(&changed.lib)?);
    changed.lib.port=changed.lib.port.wrapping_add(1);
    prior.attach(&mut changed);
    ensure!(changed.running && changed.startup_error().is_some_and(|e|e.contains("配置库已变更")));
    let mut snap=Snapshot::default();
    snap.observe(&Event::Takeover(TransferStatus::Eligible(37)));
    snap.observe(&Event::Takeover(TransferStatus::Blocked("private-marker".into())));
    let base=serde_json::to_value(&snap)?;
    ensure!(base.get("transfer").is_none());
    let mut snap:Snapshot=serde_json::from_value(base)?;
    snap.observe(&Event::Takeover(TransferStatus::Rechecking));
    ensure!(snap.transfer_pending());
    let mut queued:Snapshot=serde_json::from_slice(&serde_json::to_vec(&snap)?)?;
    queued.observe(&Event::Takeover(TransferStatus::Blocked("changed".into())));
    queued.observe(&Event::Done);
    ensure!(queued.transfer.is_none());
    let restored:Snapshot=serde_json::from_slice(&serde_json::to_vec(&snap)?)?;
    let (mut app,commands)=River::offline_display(&egui::Context::default());
    restored.attach(&mut app);
    ensure!(matches!(commands.try_recv(),Ok(Command::Foreground(true,0))));
    ensure!(commands.try_recv().is_err() && app.busy && !app.running);
    app.handle(Event::Takeover(TransferStatus::Releasing));
    snap.observe(&Event::Takeover(TransferStatus::Releasing));
    app.handle(Event::Takeover(TransferStatus::Failed(Recovery::Restored)));
    app.handle(Event::Done);
    ensure!(!app.busy && commands.try_recv().is_err());
    snap.observe(&Event::Done);
    ensure!(matches!(snap.transfer,Some(TransferStatus::Failed(Recovery::Uncertain))));
    let (mut app,commands)=River::offline_display(&egui::Context::default());
    let restored:Snapshot=serde_json::from_slice(&serde_json::to_vec(&snap)?)?;
    restored.attach(&mut app);
    ensure!(matches!(commands.try_recv(),Ok(Command::Foreground(true,0))));
    ensure!(!app.busy && !app.running && app.transfer.is_some() && commands.try_recv().is_err());
    snap.observe(&Event::Takeover(TransferStatus::Failed(Recovery::Restored)));
    ensure!(snap.transfer.is_none());
    Ok(())
}

pub(super) struct Desktop {
    pub(super) input:ChildStdin,
    pub(super) child:Child,
    pub(super) output:Option<ChildStdout>,
    can_cross:bool,
    pub(super) direct:Option<(crate::release_update::cross::Pins, Admission, String)>,
}

pub(super) enum Notice {
    Activity,
    WorkerEnded,
    Message(u64,Frame),
    Lost(u64),
}

pub(super) struct WorkerGuard(pub(super) Sender<Notice>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let _=self.0.send(Notice::WorkerEnded);
    }
}

impl Desktop {
    // No shell, URI or caller-defined arguments. Only the exact pinned desktop
    // image, and an immutable protocol selector, may be launched here.
    pub(super) fn open(path:&Path,mode:&str,boot:&Boot,limit:Duration)->Result<Self>{
        let mut child=Process::new(path)
            .arg(mode).current_dir(path.parent().context("目录")?)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        let mut input=child.stdin.take().context("input")?;
        let mut output=child.stdout.take().context("output")?;
        send(&mut input,HELLO,&serde_json::to_vec(boot)?)?;
        let (tx,rx)=mpsc::sync_channel(1);
        thread::Builder::new().spawn(move||{
            if let Ok((READY,bytes))=recv(&mut output) {
                if bytes==PROTOCOL.to_le_bytes(){let _=tx.send(output);}
            }
        })?;
        let output=match rx.recv_timeout(limit){
            Ok(output) if child.try_wait()?.is_none()=>output,
            _=>{
                // This is only our own unadmitted candidate. It has no
                // network handles, enabled controls or running worker.
                drop(input);
                if child.try_wait()?.is_none(){let _=child.kill();}
                let _=child.wait();
                anyhow::bail!("桌面未就绪")
            }
        };
        let can_cross=boot.directory_v1 && !boot.resume && boot.receiving_v1.is_none();
        Ok(Self{input,child,output:Some(output),direct:None,can_cross})
    }
    // A successful process creation alone is not a handover. Confirm the new
    // desktop can decode the snapshot while the previous desktop can roll back.
    pub(super) fn arm(&mut self,state:&Snapshot)->Result<()> {
        let result=self.prepare_snapshot(state);
        // Only an unadmitted child that we spawned and have never sent
        // BEGIN can be discarded. It may still hold the duplicated lock.
        if result.is_err() && matches!(self.child.try_wait(),Ok(None)) && self.child.kill().is_ok() {
            let _=self.child.wait();
        }
        result
    }
    fn prepare_snapshot(&mut self,state:&Snapshot)->Result<()> {
        let mut output=self.output.take().context("窗口已接管")?;
        send(&mut self.input,PREPARE,&serde_json::to_vec(state)?)?;
        let (tx,rx)=mpsc::sync_channel(1);
        thread::Builder::new().spawn(move||{
            if let Ok((ARMED,data))=recv(&mut output) {
                if data==PROTOCOL.to_le_bytes(){let _=tx.send(output);}
            }
        })?;
        self.output=Some(rx.recv_timeout(Duration::from_secs(5))?);
        ensure!(self.child.try_wait()?.is_none());
        Ok(())
    }
    pub(super) fn begin(&mut self,state:&mut Snapshot)->Result<()> {
        if let Some((pins, stamp, _)) = &self.direct {
            pins.recheck()?;
            ensure!(state.admission() == Some(*stamp) && !shutting_down());
            ensure!(self.child.try_wait()?.is_none());
        }
        state.elapsed=state.since.map(|i|i.elapsed().as_secs()).unwrap_or(0);
        send(&mut self.input,BEGIN,&serde_json::to_vec(state)?)
    }
    pub(super) fn out(&mut self)->&mut ChildStdout { self.output.as_mut().unwrap() }
    fn listen(&mut self,epoch:u64,tx:Sender<Notice>)->Result<()> {
        let mut out=self.output.take().context("重复的桌面订阅")?;
        thread::Builder::new().spawn(move||{
            while let Ok(frame)=recv(&mut out) {
                if tx.send(Notice::Message(epoch,frame)).is_err(){return;}
            }
            let _=tx.send(Notice::Lost(epoch));
        })?;
        Ok(())
    }
}

fn image_hash(path:&Path)->Result<String> {
    crate::core_pin::sha256(Input::open(path)?.file())
}
fn launch(path:&Path,expected:&str,boot:&Boot)->Result<Desktop>{
    let image=Input::open(path)?;
    ensure!(crate::core_pin::sha256(image.file())?==expected);
    Desktop::open(path,DESKTOP,boot,Duration::from_secs(15))
}
pub(super) fn shutting_down() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics,SM_SHUTTINGDOWN};
    // SAFETY: this system metric does not retain or accept any pointer.
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}
fn recover(path:&Path,hash:&str,boot:&Boot,attempts:&mut usize,active:bool)->Result<Desktop>{
    loop {
        ensure!(!shutting_down(), "系统正在结束会话");
        *attempts+=1;
        // Do not enter a tight crash loop. When a network session is still
        // active, waiting for an explicit user choice keeps it under control.
        if *attempts>2 {
            ensure!(active,"桌面反复异常退出");
            use windows_sys::Win32::UI::WindowsAndMessaging::*;
            let result=unsafe{MessageBoxW(std::ptr::null_mut(),
                windows_sys::w!("桌面未能恢复，网络进程仍在运行。点击“重试”重新打开窗口，点击“取消”停止内核并退出 River。"),
                windows_sys::w!("River · 恢复桌面"),MB_RETRYCANCEL|MB_ICONWARNING|MB_DEFBUTTON1)};
            if result==IDCANCEL {anyhow::bail!("已选择退出");}
            if result!=IDRETRY {thread::sleep(Duration::from_secs(10));}
            *attempts=1;
        }
        #[cfg(not(feature="preview"))]
        if crate::release_update::recover_owner(path,hash).is_err() { continue; }
        if !shutting_down() {
            if let Ok(next)=launch(path,hash,&boot.next()){return Ok(next);}
        }
    }
}

fn candidate(path:&Path,body:&[u8],boot:&Boot,state:&Snapshot)->Result<(Desktop,String)> {
    let digest=std::str::from_utf8(body)?;
    ensure!(digest.len()==64 && digest.bytes().all(|b|b.is_ascii_hexdigit()));
    let image=Input::open(path)?;
    crate::release_update::verify_handover(path.parent().context("目录")?,digest)?;
    let hash=crate::core_pin::sha256(image.file())?;
    let mut desktop=Desktop::open(path,DESKTOP,&boot.next(),Duration::from_secs(15))?;
    desktop.arm(state)?;
    Ok((desktop,hash))
}

pub(super) struct Binding {
    current:Arc<()>,
    scope:worker_wire::Bindings,
}
impl Default for Binding {
    fn default()->Self {Self{current:Arc::new(()),scope:Default::default()}}
}
impl Drop for Binding {
    fn drop(&mut self){self.scope.cancel();}
}

fn event(dst:&mut ChildStdin,e:&Event)->Result<()> {
    send(dst,EVENT,&worker_wire::encode_event(e)?)
}
#[derive(Default)]
pub(super) struct Queued { progress:bool, transfer:bool, start:bool }

pub(super) fn dispatch(worker:&Worker,scope:&mut Binding,wake:&Wake,body:&[u8],dst:&mut ChildStdin)->Result<Queued> {
    let mut cmd=worker_wire::decode_command(body)?;
    ensure!(!matches!(cmd,Command::Quit));
    let transfer=matches!(cmd,Command::Takeover{action:crate::takeover::Action::Confirm(_),..});
    let start=matches!(cmd,Command::Start{..});
    let progress=transfer || matches!(cmd,Command::Start{tun:true,..});
    if scope.scope.bind(&mut cmd,&worker.events,wake,&scope.current).is_err(){
        event(dst,&Event::Error("操作对象已经失效，请重新获取。".into()))?;
        event(dst,&Event::Done)?;
        return Ok(Queued::default())
    }
    ensure!(worker.send(cmd));
    Ok(Queued{progress,transfer,start})
}

#[cfg(not(feature="preview"))]
pub(super) fn run(dir:PathBuf,boot:Boot)->Result<Option<Desktop>> {
    let path=std::env::current_exe()?;
    let hash=image_hash(&path)?;
    let desktop=launch(&path,&hash,&boot)?;
    let (tx,rx)=mpsc::channel();
    let signal=tx.clone();
    let wake=Wake::for_host(move||{let _=signal.send(Notice::Activity);});
    // The only production worker. Its job handles, TUN session and Proxy live
    // for the entire session, outside all generations of desktop windows.
    let worker=Worker::monitored(dir,wake.clone(),WorkerGuard(tx.clone()));
    let session=Session{desktop,hash:hash.clone(),worker,wake,tx,rx,state:Snapshot::default(),
        confirm_restart:boot.after_update && crate::release_update::awaiting_restart()};
    supervise(session, |kind,body,state| match kind {
            CROSS=>direct::stage(&path,&hash,&boot,body,state,DESKTOP),
            UPGRADE=>candidate(&path,body,&boot,state),
            _=>anyhow::bail!("不支持的交接请求"),
        },
        |hash,attempts,active| recover(&path,hash,&boot,attempts,active),
        |hash| crate::release_update::recover_owner(&path,hash))
}

pub(super) struct Session {
    pub confirm_restart:bool,
    pub desktop:Desktop,
    pub hash:String,
    pub worker:Worker,
    pub wake:Wake,
    pub tx:Sender<Notice>,
    pub rx:Receiver<Notice>,
    pub state:Snapshot,
}

// Both the shipping owner and the synthetic process test run this loop.
// Only the launcher and the worker implementation differ.
pub(super) fn supervise(
    session:Session,
    mut stage:impl FnMut(u8,&[u8],&Snapshot)->Result<(Desktop,String)>,
    mut reopen:impl FnMut(&str,&mut usize,bool)->Result<Desktop>,
    mut settle:impl FnMut(&str)->Result<()>,
)->Result<Option<Desktop>> {
    let Session{mut desktop,mut hash,worker,wake,tx,rx,mut state,confirm_restart}=session;
    let mut warn_pending=false;
    let mut epoch=0u64;
    let mut recovery=0;
    'session:loop {
        epoch+=1;
        let mut scope=Binding::default();
        if desktop.listen(epoch,tx.clone()).and_then(|_|desktop.begin(&mut state)).is_err() {
            // The candidate failed between admission and activation. Never
            // drop the running worker just because its window went away.
            drop(desktop);
            if shutting_down() { return Ok(None); }
            desktop=reopen(&hash,&mut recovery,state.recovery_guard(&worker))?;
            continue;
        }
        if warn_pending {
            let warning=Event::Error("桌面已切换，但更新记录未归档。请保留更新目录，暂勿再次更新。".into());
            warn_pending=event(&mut desktop.input,&warning).is_err();
        }
        let mut tracking=false;
        let mut previous=(false,0u16);
        let mut standby:Option<(Desktop,String)>=None;
        'connected:loop {
            let notice=if tracking {
                let sample=worker.launch.display_sample();
                if previous!=sample {
                    let [lo,hi]=sample.1.to_le_bytes();
                    if send(&mut desktop.input,PROGRESS,&[sample.0 as u8,lo,hi]).is_err(){break;}
                    previous=sample;
                }
                match rx.recv_timeout(Duration::from_millis(150)) {
                    Ok(n)=>n,
                    Err(mpsc::RecvTimeoutError::Timeout)=>continue,
                    Err(_)=>break,
                }
            } else {rx.recv()?};
            match notice {
                // An ordinary shutdown drops the worker and immediately
                // returns. Reaching this arm means it vanished on its own.
                Notice::WorkerEnded=>return Ok(None),
                Notice::Lost(id) if id==epoch=>break,
                Notice::Activity if standby.is_none()=>{
                    while let Ok(mut e)=worker.rx.try_recv(){
                        if matches!(e,Event::Done|Event::StartFailed(..)|Event::StartCancelled) && tracking {
                            tracking=false;
                            if send(&mut desktop.input,PROGRESS,&[0,0,0]).is_err(){state.observe(&e);break 'connected;}
                            previous=(false,0);
                        }
                        state.observe(&e);
                        if !scope.scope.observe(&mut e){continue;}
                        if event(&mut desktop.input,&e).is_err(){break 'connected;}
                    }
                }
                Notice::Message(id,(k,body)) if id==epoch=>{
                    // ACCEPT commits the direct handover. A late EXIT from
                    // the retired desktop must never stop the network owner.
                    if standby.as_ref().is_some_and(|(peer,_)|peer.direct.is_some()) {
                        if k==REPLACED { break; }
                        continue;
                    }
                    if k==EXIT {
                        // Confirm completion of the worker's cleanup attempt,
                        // not success of any external proxy/service operation.
                        let receipt=body==EXIT_RECEIPT;
                        drop(scope);
                        drop(worker);
                        if receipt { let _=send(&mut desktop.input,EXIT,EXIT_RECEIPT); }
                        return Ok(None);
                    }
                    if standby.is_some() {
                        if k==REPLACED {break;}
                        continue;
                    }
                    match k {
                        PAINTED if body.is_empty()=>{
                            state.expected_library=None;
                            #[cfg(not(feature="preview"))]
                            if confirm_restart { crate::release_update::restart_ready(); }
                        }
                        ACTION=>{
                            match dispatch(&worker,&mut scope,&wake,&body,&mut desktop.input) {
                                Ok(Queued{progress,transfer,start})=>{
                                tracking|=progress;
                                state.launching|=start;
                                // Record the queued attempt before any window can be
                                // replaced, even if worker-side revalidation is slow.
                                if transfer {state.observe(&Event::Takeover(TransferStatus::Rechecking));}
                            }
                                Err(_)=>{
                                    let _=event(&mut desktop.input,&Event::Error("桌面与网络进程不兼容，请在方便时重新启动 River。".into()));
                                    let _=event(&mut desktop.input,&Event::Done);
                                }
                            }
                        }
                        CANCEL=>{worker.launch.cancel();}
                        ABORT_INSPECT=>scope.scope.cancel(),
                        RELEASE if desktop.direct.is_none() && !state.active() && !matches!(state.proxy,Some(ProxyState::On|ProxyState::RestorePending))=>{
                            drop(worker);
                            return Ok(Some(desktop))
                        }
                        RELEASE=>{let _=send(&mut desktop.input,REFUSE,&[]);}
                        UPGRADE|CROSS=>{
                            if desktop.direct.is_none() && (k!=CROSS || desktop.can_cross)
                                && state.ready.is_some() && !tracking && !state.launching && !state.transfer_pending()
                                && state.proxy!=Some(ProxyState::RestorePending) && !shutting_down() {
                                standby=stage(k,&body,&state).ok();
                            }
                            if k == CROSS && standby.is_some() {
                                // The worker keeps running during validation. Reconcile events
                                // before approving a change, including a late Stop or reconnect.
                                while let Ok(mut e)=worker.rx.try_recv() {
                                    state.observe(&e);
                                    if scope.scope.observe(&mut e) && event(&mut desktop.input,&e).is_err() {
                                        drop(standby.take());
                                        break 'connected;
                                    }
                                }
                                let valid=standby.as_mut().is_some_and(|(peer,_)| {
                                    peer.direct.as_ref().is_some_and(|(pins,stamp,_)| {
                                        state.admission()==Some(*stamp) && pins.recheck().is_ok()
                                    }) && matches!(peer.child.try_wait(),Ok(None)) && !shutting_down()
                                });
                                if !valid { drop(standby.take()); }
                            }
                            let result=if standby.is_some(){ACCEPT}else{REFUSE};
                            if send(&mut desktop.input,result,&[]).is_err(){
                                // The old desktop cannot commit without ACCEPT.
                                // An unadmitted candidate must not receive BEGIN
                                // while its files may be getting rolled back.
                                drop(standby.take());
                                break;
                            }
                        }
                        REPLACED=>break,
                        _=>{let _=event(&mut desktop.input,&Event::Error("已忽略不支持的桌面请求。".into()));}
                    }
                }
                _=>{}
            }
        }
        // All old generation messages, including late EOFs, are fenced out.
        // Never send Stop, release the job or run Proxy::recover here.
        drop(scope);
        drop(desktop.input);
        // If the last window is slow to exit, do not reopen it during logoff.
        // Once the handle is signalled it is safe to collect it without blocking.
        while !shutting_down() {
            if crate::signal::wait(&[desktop.child.as_raw_handle()],200)?.is_some() {
                let _=desktop.child.wait();
                break;
            }
            // A disconnected user may need time to read the warning. Keep
            // the latest snapshot without queuing an unbounded traffic log
            // or accepting further commands from a stale generation.
            if rx.try_iter().take(256).any(|n|matches!(n,Notice::WorkerEnded)) { return Ok(None); }
            for event in worker.rx.try_iter().take(256) {state.observe(&event);}
        }
        if shutting_down() { return Ok(None); }
        if let Some((next,next_hash))=standby {
            // The old UI may have exited between ACCEPT and archiving
            // pending. Only the owner knows this candidate was admitted.
            warn_pending=next.direct.is_none() && settle(&next_hash).is_err();
            state.expected_library=next.direct.as_ref().map(|(_,_,id)|id.clone());
            desktop=next;
            hash=next_hash;
            recovery=0;
        } else {
            desktop=reopen(&hash,&mut recovery,state.recovery_guard(&worker))?;
        }
        while let Ok(e)=worker.rx.try_recv(){state.observe(&e);}
        continue 'session;
    }
}

