//! Real anonymous handles, synthetic events. Never open a profile, UI,
//! service, controller, proxy journal, network adapter or listening socket.
use super::*;
use crate::{platform::ProxyState,tunnel::ServiceCaps};
const PEER:&str="--check-seamless-peer";
const REJECT:&str="--check-seamless-reject";

pub(super) fn child(mode:&str)->Result<()> {
    let boot=super::child::hello(&std::env::current_exe()?)?;
    if mode==LINK { return linked_desktop(boot); }
    let mut output=io::stdout().lock();
    let mut input=io::stdin().lock();
    if mode==REJECT {return send(&mut output,READY,&0u32.to_le_bytes());}
    ensure!(mode==PEER && boot.resume && boot.after_update);
    send(&mut output,READY,&PROTOCOL.to_le_bytes())?;
    let (k,bytes)=recv(&mut input)?;
    ensure!(k==PREPARE);
    let _:owner::Snapshot=serde_json::from_slice(&bytes)?;
    send(&mut output,ARMED,&PROTOCOL.to_le_bytes())?;
    let (k,bytes)=recv(&mut input)?;
    ensure!(k==BEGIN);
    let snapshot:owner::Snapshot=serde_json::from_slice(&bytes)?;
    let (mut app,commands)=crate::app::River::offline_display(&egui::Context::default());
    snapshot.attach(&mut app);
    ensure!(app.running && app.version=="lab" && app.mode=="global" && app.proxy==ProxyState::On);
    if app.tun {ensure!(app.tun_caps==ServiceCaps::all());}
    let mut refreshed=false;
    while let Ok(cmd)=commands.try_recv(){
        ensure!(matches!(cmd,Command::Foreground(..)|Command::WatchTraffic(..)|Command::WatchGroups(_)|Command::Refresh));
        refreshed|=matches!(cmd,Command::Refresh);
    }
    ensure!(refreshed);
    send(&mut output,ACTION,&worker_wire::encode_command(&Command::Refresh)?)?;
    loop {
        let (kind,bytes)=recv(&mut input)?;
        match kind {
            EVENT=>{
                let Event::Memory(counter)=worker_wire::decode_event(&bytes)? else {anyhow::bail!("event");};
                send(&mut output,EVENT,&counter.to_le_bytes())?;
            }
            ACCEPT=>{send(&mut output,REPLACED,&[])?;return Ok(());}
            _=>anyhow::bail!("frame"),
        }
    }
}
fn roundtrip(peer:&mut owner::Desktop,count:u64)->Result<()> {
    send(&mut peer.input,EVENT,&worker_wire::encode_event(&Event::Memory(count))?)?;
    let (k,data)=recv(peer.out())?;
    ensure!(k==EVENT && data==count.to_le_bytes());
    Ok(())
}
fn admit(peer:&mut owner::Desktop, state:&mut owner::Snapshot,worker:&Worker,commands:&Receiver<Command>)->Result<()> {
    peer.begin(state)?;
    let (k,bytes)=recv(peer.out())?;
    ensure!(k==ACTION);
    let mut binding=owner::Binding::default();
    owner::dispatch(worker,&mut binding,&Wake::for_host(||{}),&bytes,&mut peer.input)?;
    ensure!(matches!(commands.try_recv(),Ok(Command::Refresh)) && commands.try_recv().is_err());
    Ok(())
}
fn finish(mut peer:owner::Desktop)->Result<()>{
    send(&mut peer.input,ACCEPT,&[])?;
    ensure!(recv(peer.out())?.0==REPLACED && peer.child.wait()?.success());
    Ok(())
}
pub(super) fn check()->Result<()> {
    ensure!(recv(&mut &[1u8,255,255,255,255][..]).is_err());
    ensure!(recv(&mut &[1u8,2,0,0,0,1][..]).is_err());
    let path=std::env::current_exe()?;
    let file=File::open(&path)?;
    let mut first=Boot::initial(&file,false,false,false);
    ensure!(!first.login_tun);
    let old_wire=serde_json::to_vec(&first)?;
    ensure!(!serde_json::from_slice::<Boot>(&old_wire)?.login_tun);
    first.login_tun=true;
    ensure!(serde_json::from_slice::<Boot>(&serde_json::to_vec(&first)?)?.login_tun);
    let boot=first.next();
    ensure!(!boot.login_tun && serde_json::to_value(&boot)?.get("login_tun").is_none());
    let limit=Duration::from_secs(4);
    run_session(&path,&file).context("owner session")?;
    delayed_owner(&path,&file).context("delayed receipt")?;
    unresponsive_owner(&path,&file).context("exit timeout")?;
    ended_worker(&path,&file).context("worker exit")?;
    child::check_reply_timeout()?;
    for write_break in [false,true] {
        lost_session(&path,&file,write_break).context("disconnected desktop")?;
    }
    for tun in [false,true] {
        let (worker,commands)=Worker::disconnected();
        let mut state=owner::Snapshot::default();
        state.observe(&Event::Ready("lab".into(),"rule".into(),tun));
        state.observe(&Event::Mode("global".into()));
        state.observe(&Event::Proxy(ProxyState::On));
        if tun {state.observe(&Event::TunCaps(ServiceCaps::all()));}
        let mut old=owner::Desktop::open(&path,PEER,&boot,limit).context("initial")?;
        old.arm(&state)?;
        admit(&mut old,&mut state,&worker,&commands).context("admission")?;
        roundtrip(&mut old,1)?;
        ensure!(owner::Desktop::open(&path,REJECT,&boot,limit).is_err());
        roundtrip(&mut old,2)?;
        for n in 3..=4 {
            let mut next=owner::Desktop::open(&path,PEER,&boot,limit)?;
            next.arm(&state)?;
            ensure!(old.child.id()!=next.child.id());
            finish(old)?;
            old=next;
            admit(&mut old,&mut state,&worker,&commands)?;
            roundtrip(&mut old,n)?;
            ensure!(!worker.launch.closed() && commands.try_recv().is_err());
        }
        finish(old)?;
        ensure!(commands.try_recv().is_err());
        drop(worker);
        ensure!(matches!(commands.try_recv(),Ok(Command::Quit)) && commands.try_recv().is_err());
    }
    Ok(())
}

const LINK:&str="--check-seamless-link";

// Exercise the same asynchronous reader, writer and two-phase exchange as
// a real desktop. No code here opens the live instance or profile directory.
fn linked_desktop(boot:Boot)->Result<()> {
    send(&mut io::stdout().lock(),READY,&PROTOCOL.to_le_bytes())?;
    if boot.resume {
        let (k,buf)=recv(&mut io::stdin().lock())?;
        ensure!(k==PREPARE);
        let _:owner::Snapshot=serde_json::from_slice(&buf)?;
        send(&mut io::stdout().lock(),ARMED,&PROTOCOL.to_le_bytes())?;
    }
    let (k,buf)=recv(&mut io::stdin().lock())?;
    ensure!(k==BEGIN);
    let state:owner::Snapshot=serde_json::from_slice(&buf)?;
    if boot.silent && boot.after_update {
        let client=Link::connect(Wake::for_host(||{}));
        let link=client.link.as_ref().context("link")?;
        let before=Instant::now();
        if boot.uri {
            ensure!(link.session_notifier()(crate::platform::SHUTDOWN_WAIT_MS));
            ensure!(link.cleanup_confirmed() && before.elapsed() >= Duration::from_millis(2000));
            return Ok(());
        }
        link.end_notifier()();
        ensure!(before.elapsed().as_millis()>=u128::from(crate::worker::END_BUDGET_MS-50));
        ensure!(!link.cleanup_confirmed());
        return Ok(());
    }
    if boot.silent {return lost_desktop(boot.uri);}
    let (mut view,_)=crate::app::River::offline_display(&egui::Context::default());
    state.attach(&mut view);
    ensure!(view.running && view.tun && view.proxy==ProxyState::On);
    let client=Link::connect(Wake::for_host(||{}));
    let link=client.link.as_ref().context("link")?;
    let query=|n:u64|->Result<()> {
        ensure!(client.send(Command::Refresh));
        ensure!(matches!(client.rx.recv_timeout(Duration::from_secs(3))?,Event::Memory(x) if x==n));
        Ok(())
    };
    if !boot.resume {
        query(1)?;
        ensure!(!link.retire().map_err(anyhow::Error::msg)?); // active session vetoes a cold restart
        ensure!(!link.handover("reject").map_err(anyhow::Error::msg)?);
        query(2)?;
        ensure!(link.handover("admit").map_err(anyhow::Error::msg)?);
    } else {
        query(3)?;
        link.end_notifier()();
        ensure!(link.cleanup_confirmed());
        link.end_notifier()(); // dismissal and native shutdown may race
    }
    Ok(())
}

fn run_session(path:&Path,lock:&File)->Result<()> {
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    let boot=Boot::initial(lock,false,false,false);
    let open=|mode:&str,boot:&Boot| owner::Desktop::open(path,mode,boot,Duration::from_secs(4));
    let desktop=open(LINK,&boot)?;
    let mut state=owner::Snapshot::default();
    state.observe(&Event::Ready("lab".into(),"global".into(),true));
    state.observe(&Event::Proxy(ProxyState::On));
    let (worker,commands)=Worker::disconnected();
    let (tx,rx)=mpsc::channel();
    let signal=tx.clone();
    let wake=Wake::for_host(move||{let _=signal.send(owner::Notice::Activity);});
    let (results,notify)=(worker.events.clone(),wake.clone());
    let core=thread::spawn(move||->Result<()>{
        // Exactly three reads on this one worker. No Stop, Start, Restart,
        // proxy writes or Quit until the final desktop explicitly exits.
        for n in 1..=3 {
            ensure!(matches!(commands.recv_timeout(Duration::from_secs(6))?,Command::Refresh));
            results.send(Event::Memory(n)).map_err(|_|anyhow::anyhow!("receiver"))?;
            notify.request_repaint();
        }
        ensure!(matches!(commands.recv_timeout(Duration::from_secs(6))?,Command::Quit));
        ensure!(commands.try_recv().is_err());
        Ok(())
    });
    let session=owner::Session{desktop,hash:String::new(),worker,wake,tx,rx,state,confirm_restart:false};
    let mut attempts=0;
    let mut final_peer=None;
    let mut settled=false;
    let finish=owner::supervise(session,|kind,body,state|{
        ensure!(kind==UPGRADE);
        attempts+=1;
        let mode=match body { b"reject"=>REJECT,b"admit"=>LINK,_=>anyhow::bail!("unexpected request") };
        let mut next=open(mode,&boot.next())?;
        next.arm(state)?;
        final_peer=Some(next.child.as_handle().try_clone_to_owned()?);
        Ok((next,String::new()))
    },|_,_,_|anyhow::bail!("unexpected recovery"),|_|{ settled=true; Ok(()) })?;
    ensure!(settled);
    ensure!(finish.is_none() && attempts==2);
    core.join().map_err(|_|anyhow::anyhow!("synthetic core"))??;
    // Also check the desktop's own assertions about receipt of cleanup.
    let peer=final_peer.context("missing replacement desktop")?;
    ensure!(crate::signal::wait(&[peer.as_raw_handle()],4000)?.is_some());
    let mut code=0;
    // SAFETY: peer owns the process handle until both checks finish.
    ensure!(unsafe{GetExitCodeProcess(peer.as_raw_handle(),&mut code)}!=0 && code==0);
    Ok(())
}

fn ended_worker(path:&Path,lock:&File)->Result<()> {
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    let boot=Boot::initial(lock,false,true,false);
    let desktop=owner::Desktop::open(path,LINK,&boot,Duration::from_secs(4))?;
    let peer=desktop.child.as_handle().try_clone_to_owned()?;
    let (worker,_commands)=Worker::disconnected();
    let (tx,rx)=mpsc::channel();
    let wake=Wake::for_host(||{});
    drop(owner::WorkerGuard(tx.clone()));
    let session=owner::Session{desktop,hash:String::new(),worker,wake,tx,rx,
        state:owner::Snapshot::default(),confirm_restart:false};
    ensure!(owner::supervise(session,|_,_,_|anyhow::bail!("unexpected upgrade"),
        |_,_,_|anyhow::bail!("unexpected reopen"),|_|anyhow::bail!("unexpected commit"))?.is_none());
    ensure!(crate::signal::wait(&[peer.as_raw_handle()],5000)?.is_some());
    let mut code=0;
    // SAFETY: the duplicate process handle is held through this check.
    ensure!(unsafe{GetExitCodeProcess(peer.as_raw_handle(),&mut code)}!=0 && code==0);
    Ok(())
}

// A synthetic peer outlives the old 1.8 s wait. No real worker, registry,
// controller, adapter, service or Windows session is involved.
fn delayed_owner(path:&Path,lock:&File)->Result<()> {
    let boot=Boot::initial(lock,true,true,true);
    let mut peer=owner::Desktop::open(path,LINK,&boot,Duration::from_secs(4))?;
    peer.begin(&mut owner::Snapshot::default())?;
    let (k,body)=recv(peer.out())?;
    ensure!(k==EXIT && body==EXIT_RECEIPT);
    thread::sleep(Duration::from_millis(2150));
    send(&mut peer.input,EXIT,EXIT_RECEIPT)?;
    ensure!(crate::signal::wait(&[peer.child.as_raw_handle()],5000)?.is_some());
    ensure!(peer.child.wait()?.success() && peer.out().read(&mut [0u8;1])?==0);
    Ok(())
}

fn unresponsive_owner(path:&Path,lock:&File)->Result<()> {
    let boot=Boot::initial(lock,true,true,false);
    let mut peer=owner::Desktop::open(path,LINK,&boot,Duration::from_secs(4))?;
    peer.begin(&mut owner::Snapshot::default())?;
    // Hold both ends open without answering. The child must still be able
    // to exit, including if its reader remains blocked on the inherited pipe.
    ensure!(crate::signal::wait(&[peer.child.as_raw_handle()],5000)?.is_some());
    ensure!(peer.child.wait()?.success());
    let (k,body)=recv(peer.out())?;
    ensure!(k==EXIT && body==EXIT_RECEIPT && peer.out().read(&mut [0u8;1])?==0);
    Ok(())
}

// In LINK mode only, silent selects the loss check and uri selects the
// broken half of the anonymous pipe. Neither flag invokes startup handling.
fn lost_session(path:&Path,lock:&File,write_break:bool)->Result<()> {
    let boot=Boot::initial(lock,false,true,write_break);
    let mut peer=owner::Desktop::open(path,LINK,&boot,Duration::from_secs(4))?;
    if write_break {drop(peer.output.take());}
    peer.begin(&mut owner::Snapshot::default())?;
    if !write_break {drop(peer.input);}
    ensure!(crate::signal::wait(&[peer.child.as_raw_handle()],5000)?.is_some());
    ensure!(peer.child.wait()?.success());
    if let Some(mut out)=peer.output {
        // A failed reader must never turn Drop into EXIT, Stop or any other command.
        ensure!(out.read(&mut [0u8;1])?==0);
    }
    Ok(())
}

fn lost_desktop(write_break:bool)->Result<()> {
    let (mut view,_)=crate::app::River::offline_display(&egui::Context::default());
    view.worker=Link::connect(Wake::for_host(||{}));
    view.running=true;
    view.tun=true;
    view.proxy=ProxyState::On;
    view.busy=true;
    if write_break {let _=view.worker.send(Command::Refresh);}
    ensure!(matches!(view.worker.rx.recv_timeout(Duration::from_secs(3))?,Event::Done));
    view.drain();
    ensure!(view.worker.link_lost() && !view.busy && !view.running && !view.tun);
    view.handle(Event::Ready("stale".into(),"rule".into(),true));
    view.command(Command::Refresh);
    ensure!(!view.busy && !view.running && view.proxy==ProxyState::On);
    ensure!(view.schedule_tick()==u32::MAX && !view.worker.send(Command::Stop));
    let link=view.worker.link.as_ref().context("missing disconnected link")?;
    ensure!(!link.handover("reject").map_err(anyhow::Error::msg)? && !link.retire().map_err(anyhow::Error::msg)?);
    link.end_notifier()();
    ensure!(!link.cleanup_confirmed() && view.worker.rx.try_recv().is_err());
    Ok(())
}
