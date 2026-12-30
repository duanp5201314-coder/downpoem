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
    let boot=Boot::initial(&file,false,false,false).next();
    let limit=Duration::from_secs(4);
    run_session(&path,&file).context("owner session")?;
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
        ensure!(!link.handover("reject"));
        query(2)?;
        ensure!(link.handover("admit"));
    } else {
        query(3)?;
        link.end_notifier()();
    }
    Ok(())
}

fn run_session(path:&Path,lock:&File)->Result<()> {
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
    let session=owner::Session{desktop,hash:String::new(),worker,wake,tx,rx,state};
    let mut attempts=0;
    let finish=owner::supervise(session,|body,state|{
        attempts+=1;
        let mode=match body { b"reject"=>REJECT,b"admit"=>LINK,_=>anyhow::bail!("unexpected request") };
        let mut next=open(mode,&boot.next())?;
        next.arm(state)?;
        Ok((next,String::new()))
    },|_,_,_|anyhow::bail!("unexpected recovery"))?;
    ensure!(finish.is_none() && attempts==2);
    core.join().map_err(|_|anyhow::anyhow!("synthetic core"))??;
    Ok(())
}
