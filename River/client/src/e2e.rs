//! Historical desktop integration cases, retained for source-level type checking only.
//! Do not generate or run a desktop test executable. Use the release CLI and
//! the standalone, synthetic loopback checks for this build.
use crate::{api::Api, engine::Engine, platform::ProxyState};
use anyhow::{bail, ensure, Context, Result};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Component, PathBuf, Prefix},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const GROUP: &str = "测试 + 分组 🌊";

#[test]
#[ignore = "requires staged River.exe, bundled Mihomo, and a fresh non-elevated local work folder"]
fn portable_after_source_folder_disappears() -> Result<()> {
    use crate::{
        enhance::Enhancement,
        profiles::{self, Library, Source},
    };
    let (exe, dir) = fixture("detached")?;
    let origin = dir.join("source-synthetic-only");
    let folder = origin.join("profiles");
    fs::create_dir_all(&folder)?;
    fs::write(
        origin.join("profiles.yaml"),
        r#"items:
  - {uid: L, type: local, file: local.yaml, name: 本地导入, selected: [{name: "测试 + 分组 🌊", now: DIRECT}], option: {groups: G, rules: R, proxies: P, merge: M, script: S}}
  - {uid: G, type: groups, file: groups.yaml}
  - {uid: P, type: proxies, file: proxies.yaml}
  - {uid: R, type: rules, file: rules.yaml}
  - {uid: Merge, type: merge, file: global.yaml}
  - {uid: Script, type: script, file: global.js}
  - {uid: M, type: merge, file: overlay.yaml}
  - {uid: S, type: script, file: final.js}
"#,
    )?;
    fs::write(folder.join("local.yaml"),format!("{PROFILE}\nrule-providers:\n  fixture: {{type: file, path: ./entries.yaml, behavior: domain}}\n"))?;
    fs::write(
        folder.join("entries.yaml"),
        "payload: ['+.river-test.invalid']\n",
    )?;
    fs::write(
        folder.join("rules.yaml"),
        "prepend: ['RULE-SET,fixture,REJECT']",
    )?;
    fs::write(
        folder.join("proxies.yaml"),
        "append: [{name: dummy,type: http,server: 127.0.0.1,port: 9}]",
    )?;
    fs::write(
        folder.join("groups.yaml"),
        "append: [{name: demo, type: select, proxies: [DIRECT]}]",
    )?;
    fs::write(folder.join("global.yaml"), "mode: direct")?;
    fs::write(folder.join("global.js"),"function main(c){if(c.mode!=='direct'||c.proxies.length!==1||c['proxy-groups'].length!==2) throw 1; c.ipv6=false; return c;}")?;
    fs::write(folder.join("overlay.yaml"), "mode: rule")?;
    fs::write(folder.join("final.js"),"function main(c,n){if(n!=='本地导入'||c.mode!=='rule'||c.ipv6!==false) throw 2; c['tcp-concurrent']=true;return c;}")?;
    let mut item = profiles::list_verge(&origin)?.remove(0);
    ensure!(!item.include_extensions && item.choices.has(GROUP, "DIRECT"));
    item.include_extensions = true;
    let p = profiles::import(item.name.clone(), Source::Verge(item))?;
    ensure!(p.snapshots.len() == 7 && !p.enhancement.active() && p.choices.has(GROUP, "DIRECT"));
    ensure!(p.url.is_none() && !p.yaml.contains("entries.yaml"));
    let mut lib = Library::default();
    lib.port = TcpListener::bind(loopback(0))?.local_addr()?.port();
    let data = dir.join("private-data");
    lib.profiles.push(p);
    lib.selected = 1;
    ensure!(lib.effective_yaml()? == lib.profiles[0].yaml);
    lib.save(&data)?;
    drop(lib);
    // Move only our own synthetic fixture to an unused sibling. Nothing in
    // the existing installation or the real user's profile is accessed.
    let retired = dir.join("fixture-archived");
    ensure!(origin.starts_with(&dir) && retired.starts_with(&dir) && !retired.try_exists()?);
    fs::rename(&origin, &retired)?;
    ensure!(!origin.try_exists()?);
    let mut lib = Library::load(&data)?;
    let p = &mut lib.profiles[0];
    ensure!(p.snapshots.len() == 7 && !p.enhancement.active() && p.choices.has(GROUP, "DIRECT"));
    let mut draft = Enhancement {
        linked: p.snapshots.clone(),
        merge: "ipv6: false".into(),
        script: "function main(c){ if(!c['tcp-concurrent']) throw 3; c.mode='rule'; return c; }"
            .into(),
        rendered: None,
    };
    ensure!(draft.compile(&p.yaml, &p.name).is_err());
    draft.script.clear();
    ensure!(draft.compile(&p.yaml, &p.name).is_err());
    draft.linked.retain(|layer| !layer.kind.script());
    draft.merge.push_str("\ntcp-concurrent: true");
    p.enhancement = draft.compile(&p.yaml, &p.name)?;
    lib.save(&data)?;
    let expected = lib.effective_yaml()?;
    drop(lib);
    let lib = Library::load(&data)?;
    ensure!(lib.exe == exe && lib.hide_on_close && lib.use_bundle);
    let backup = dir.join("profiles.riverbak");
    let port = lib.port;
    crate::archive::write_file(&backup, lib.profiles)?;
    let crate::archive::Outcome::Read(items) = crate::archive::read_file(&backup)? else {
        bail!("backup unavailable")
    };
    let mut lib = Library::default();
    lib.profiles.extend(items);
    ensure!(lib.selected == 0 && lib.profiles.len() == 1);
    ensure!(lib.profiles[0].snapshots.len() == 7);
    lib.selected = 1;
    lib.port = port;
    ensure!(lib.selected_profile().unwrap().choices.has(GROUP, "DIRECT"));
    let yaml = lib.effective_yaml()?;
    ensure!(
        yaml == expected
            && yaml.contains("tcp-concurrent: true")
            && yaml.contains("RULE-SET,fixture,REJECT")
    );
    crate::tunnel::validate_service_profile(&yaml)?;
    let core = dir.join("portable-core");
    profiles::prepare_geo(&exe, &core)?;
    let mut engine = Engine::start(&exe, &core, &yaml, lib.port, false)?;
    ensure!(engine.alive());
    let api = Api::new(engine.api_port, &engine.secret)?;
    api.select(GROUP, "DIRECT")?;
    ensure!(api.mode()? == "rule");
    proxy_round_trip(lib.port, TcpListener::bind(loopback(0))?, &api)?;
    drop(api);
    drop(engine);
    Ok(())
}

const PROFILE: &str = r#"
mode: rule
log-level: warning
dns:
  enable: false
proxies: []
proxy-groups:
  - name: "测试 + 分组 🌊"
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - "IP-CIDR,127.0.0.1/32,测试 + 分组 🌊,no-resolve"
  - "MATCH,REJECT"
"#;

fn fixture(name: &str) -> Result<(PathBuf, PathBuf)> {
    // SAFETY: IsUserAnAdmin takes no arguments and only checks the current token.
    ensure!(
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0,
        "请使用普通权限运行回环测试"
    );
    let exe = crate::bundle::core();
    let test = std::env::current_exe().context("无法定位测试程序")?;
    let root = test.parent().context("无法定位测试目录")?;
    ensure!(
        exe.is_absolute()
            && matches!(
                exe.components().next(),
                Some(Component::Prefix(p))
                    if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            )
            && exe == root.join("runtime").join("mihomo.exe"),
        "内核必须位于测试程序旁的本地 runtime 目录"
    );
    crate::bundle::verified_core(&exe)?;
    // Never reuse a directory. The worker checks for a proxy recovery journal
    // at startup, and a previous run's state must never be restored here.
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = root.join(format!("e2e-{name}-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir).context("无法创建独立测试目录")?;
    Ok((exe, dir))
}

fn loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(5);
    while !ready() {
        ensure!(Instant::now() < end, "{what} timed out");
        thread::sleep(Duration::from_millis(40));
    }
    Ok(())
}

fn read_headers(r: &mut BufReader<&TcpStream>) -> Result<String> {
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        ensure!(r.read_line(&mut headers)? != 0, "incomplete HTTP response");
        ensure!(headers.len() <= 16_384, "oversized HTTP headers");
    }
    Ok(headers)
}

// The simulated browser and destination are separate sockets on this thread.
// Keep the response pending until we have observed the connection via REST.
fn proxy_round_trip(port: u16, origin: TcpListener, api: &Api) -> Result<()> {
    let before = api.traffic()?;
    let address = origin.local_addr()?;
    let timeout = Duration::from_secs(4);
    let mut browser = TcpStream::connect_timeout(&loopback(port), timeout)?;
    browser.set_read_timeout(Some(timeout))?;
    browser.set_write_timeout(Some(timeout))?;
    write!(
        browser,
        "GET http://{address}/river-e2e HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )?;
    origin.set_nonblocking(true)?;
    let end = Instant::now() + timeout;
    let mut server = loop {
        match origin.accept() {
            Ok((s, peer)) => {
                ensure!(peer.ip().is_loopback(), "unexpected peer");
                break s;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                ensure!(
                    Instant::now() < end,
                    "proxy did not reach the local HTTP server"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    };
    // Accepted sockets on Windows can inherit nonblocking mode.
    server.set_nonblocking(false)?;
    server.set_read_timeout(Some(timeout))?;
    server.set_write_timeout(Some(timeout))?;
    let request = read_headers(&mut BufReader::new(&server))?;
    ensure!(
        request.starts_with("GET /river-e2e HTTP/1."),
        "wrong proxy request target"
    );
    let active = api.traffic()?;
    ensure!(
        active.connections > before.connections,
        "missing live connection"
    );
    let details: crate::activity::Snapshot = api.connections()?;
    ensure!(
        details.has_loopback_port(address.port()),
        "missing loopback snapshot"
    );
    const PAYLOAD: &[u8] = b"River localhost OK";
    write!(
        server,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        PAYLOAD.len()
    )?;
    server.write_all(PAYLOAD)?;
    drop(server);
    let mut response = BufReader::new(&browser);
    let headers = read_headers(&mut response)?;
    ensure!(
        headers.starts_with("HTTP/1.1 200 "),
        "proxy returned an HTTP error"
    );
    let mut received = [0; PAYLOAD.len()];
    response.read_exact(&mut received)?;
    ensure!(&received == PAYLOAD, "body corrupted by proxy");
    drop(browser);
    wait_until("transfer counters", || {
        api.traffic().is_ok_and(|t| {
            t.down > before.down && t.up > before.up && t.connections <= before.connections
        })
    })
}

#[test]
#[ignore = "requires a staged River runtime and a non-elevated loopback test"]
fn isolated_mihomo() -> Result<()> {
    let (exe, dir) = fixture("http")?;
    let origin = TcpListener::bind(loopback(0))?;
    let port = TcpListener::bind(loopback(0))?.local_addr()?.port();
    let mut engine = Engine::start(&exe, &dir, PROFILE, port, false)?;
    let api_port = engine.api_port;
    ensure!(engine.alive() && api_port != port, "core startup failed");
    let api = Api::new(api_port, &engine.secret)?;
    ensure!(!api.version()?.is_empty(), "missing version");
    let unauthorized = Api::new(api_port, "incorrect-test-token")?;
    ensure!(
        unauthorized.version().is_err(),
        "controller did not enforce authentication"
    );
    for mode in ["global", "direct", "rule"] {
        api.set_mode(mode)?;
        ensure!(api.mode()? == mode, "mode switch did not persist");
    }
    for node in ["REJECT", "DIRECT"] {
        api.select(GROUP, node)?;
        let groups = api.groups()?;
        let group = groups
            .iter()
            .find(|g| g.name == GROUP)
            .context("group missing")?;
        ensure!(
            group.selectable && group.now == node,
            "selection did not persist"
        );
    }
    let rules = api.rules()?;
    ensure!(
        matches!(
            rules.as_slice(),
            [local, fallback]
                if local.payload == "127.0.0.1/32"
                    && local.proxy == GROUP
                    && fallback.kind.eq_ignore_ascii_case("match")
                    && fallback.proxy == "REJECT"
        ),
        "expected loopback and reject rules not loaded"
    );
    proxy_round_trip(port, origin, &api).context("mixed port HTTP test failed")?;
    drop(api);
    drop(unauthorized);
    drop(engine);
    wait_until("core shutdown", || {
        [port, api_port]
            .iter()
            .all(|&p| TcpStream::connect_timeout(&loopback(p), Duration::from_millis(150)).is_err())
    })?;
    Ok(())
}

#[test]
#[ignore = "requires a staged River runtime and a non-elevated loopback test"]
fn worker_rejects_port_conflict_then_proxies_socks() -> Result<()> {
    use crate::worker::{Command, Event, Worker};
    let (exe, dir) = fixture("socks")?;
    let worker = Worker::new(dir, crate::worker::Wake::new());
    let in_use = TcpListener::bind(loopback(0))?;
    let port = in_use.local_addr()?.port();
    let start = || Command::Start {
        slot: 0,
        choices: Default::default(),
        exe: exe.clone(),
        yaml: PROFILE.to_owned(),
        port,
        tun: false,
        lan_password: None,
    };
    let receive = || {
        worker
            .rx
            .recv_timeout(Duration::from_secs(25))
            .context("worker did not respond")
    };
    ensure!(worker.send(start()));
    match receive()? {
        Event::StartFailed(false, msg) => ensure!(
            msg.contains(&port.to_string()),
            "expected occupied port in error"
        ),
        _ => bail!("worker must refuse an occupied port"),
    }
    ensure!(matches!(receive()?, Event::Done));
    drop(in_use);
    ensure!(worker.send(start()));
    let mut ready = false;
    loop {
        match receive()? {
            Event::StartFailed(..) | Event::Error(_) => bail!("worker startup failed"),
            Event::Ready(_, mode, false) => {
                ensure!(mode == "rule");
                ready = true;
            }
            Event::Rules(_) => bail!("rules should not load until the page requests them"),
            Event::Done => break,
            _ => (),
        }
    }
    ensure!(ready);
    let owner = std::sync::Arc::new(());
    ensure!(worker.send(Command::Connections(73, std::sync::Arc::downgrade(&owner))));
    ensure!(matches!(receive()?, Event::Connections(73, Ok(_))));
    ensure!(matches!(receive()?, Event::Done));
    ensure!(worker.send(Command::LoadRules));
    ensure!(matches!(receive()?, Event::Rules(rows) if !rows.is_empty()));
    ensure!(matches!(receive()?, Event::Done));
    let server = TcpListener::bind(loopback(0))?;
    server.set_nonblocking(true)?;
    let origin = server.local_addr()?.port();
    let mut client = TcpStream::connect_timeout(&loopback(port), Duration::from_secs(3))?;
    client.set_read_timeout(Some(Duration::from_secs(4)))?;
    client.set_write_timeout(Some(Duration::from_secs(4)))?;
    client.write_all(&[5, 1, 0])?;
    let mut hello = [0u8; 2];
    client.read_exact(&mut hello)?;
    ensure!(hello == [5, 0]);
    let [hi, lo] = origin.to_be_bytes();
    client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])?;
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply)?;
    ensure!(reply[0..2] == [5, 0]);
    client.write_all(b"river")?;
    let mut accepted = None;
    wait_until("SOCKS5 origin connection", || {
        accepted = server.accept().ok();
        accepted.is_some()
    })?;
    let (mut stream, peer) = accepted.context("missing SOCKS connection")?;
    ensure!(peer.ip().is_loopback(), "unexpected SOCKS peer");
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut buf = [0; 5];
    stream.read_exact(&mut buf)?;
    ensure!(&buf == b"river");
    // A tray transition must neither restart the core nor break an existing stream.
    ensure!(worker.send(Command::Foreground(false, 1)));
    ensure!(worker.send(Command::Refresh));
    loop {
        match receive()? {
            Event::Done => break,
            Event::Error(_) => bail!("background refresh failed"),
            _ => (),
        }
    }
    ensure!(
        matches!(
            worker.rx.recv_timeout(Duration::from_millis(1500)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "background worker should not queue UI snapshots"
    );
    stream.write_all(b"reply")?;
    client.read_exact(&mut buf)?;
    ensure!(&buf == b"reply");
    ensure!(worker.send(Command::Foreground(true, 2)));
    ensure!(matches!(receive()?, Event::Traffic(_, _, 2)));
    ensure!(matches!(receive()?, Event::Groups(_)));
    ensure!(matches!(receive()?, Event::Proxy(ProxyState::Off)));
    // Hidden -> Home still samples traffic, but needs no proxy list. Entering
    // Nodes then triggers one immediate refresh without a busy marker.
    ensure!(worker.send(Command::Foreground(false, 3)));
    ensure!(worker.send(Command::WatchGroups(false)));
    ensure!(worker.send(Command::Foreground(true, 4)));
    ensure!(matches!(receive()?, Event::Traffic(_, _, 4)));
    ensure!(matches!(receive()?, Event::Proxy(ProxyState::Off)));
    ensure!(worker.send(Command::WatchGroups(true)));
    ensure!(matches!(receive()?, Event::Groups(_)));
    client.write_all(b"again")?;
    stream.read_exact(&mut buf)?;
    ensure!(&buf == b"again");
    drop((stream, client));
    ensure!(worker.send(Command::Stop));
    loop {
        match receive()? {
            Event::Stopped(ProxyState::Off) => break,
            Event::Error(_) => bail!("worker shutdown failed"),
            _ => (),
        }
    }
    wait_until("SOCKS shutdown", || {
        TcpStream::connect_timeout(&loopback(port), Duration::from_millis(200)).is_err()
    })?;
    ensure!(matches!(receive()?, Event::Done));
    Ok(())
}

#[test]
#[ignore = "synthetic, local-only worker and encrypted test library in a fresh directory"]
fn two_profiles_same_group_restore_independently() -> Result<()> {
    use crate::{
        profiles::{self, Library, Source},
        worker::{Command, Event, Worker},
    };
    let (exe, dir) = fixture("choices")?;
    let db = dir.join("test-store");
    let mut lib = Library::default();
    for label in ["第一份", "第二份"] {
        lib.profiles.push(profiles::import(
            label.to_owned(),
            Source::Text(PROFILE.to_owned()),
        )?);
    }
    lib.save(&db)?;
    let worker = Worker::new(dir, crate::worker::Wake::new());
    let next = || {
        worker
            .rx
            .recv_timeout(Duration::from_secs(20))
            .context("missing reply")
    };
    for (slot, initial, choose) in [
        (1, "DIRECT", Some("REJECT")),
        (2, "DIRECT", Some("DIRECT")),
        (1, "REJECT", None),
        (2, "DIRECT", None),
    ] {
        let mut lib = Library::load(&db)?;
        lib.selected = slot;
        let before = lib.effective_yaml()?;
        let port = TcpListener::bind(loopback(0))?.local_addr()?.port();
        ensure!(worker.send(Command::Start {
            exe: exe.clone(),
            yaml: before.clone(),
            port,
            tun: false,
            lan_password: None,
            slot,
            choices: lib.selected_profile().unwrap().choices.clone()
        }));
        let mut found = false;
        loop {
            match next()? {
                Event::Groups(g) => {
                    ensure!(g
                        .iter()
                        .any(|group| group.name == GROUP && group.now == initial));
                    found = true;
                }
                Event::Done => break,
                Event::StartFailed(..) | Event::SelectionSkipped(_) | Event::Error(_) => {
                    bail!("synthetic selection startup failed")
                }
                _ => {}
            }
        }
        ensure!(found);
        if let Some(node) = choose {
            ensure!(worker.send(Command::Select(
                GROUP.to_owned(),
                node.to_owned(),
                false
            )));
            ensure!(worker.send(Command::Foreground(false, 5)));
            let mut stored = false;
            loop {
                match next()? {
                    Event::Remember(idx, g, n) => {
                        ensure!(idx == slot && g == GROUP && n == node);
                        ensure!(lib.profiles[idx - 1].choices.remember(g, n));
                        lib.save(&db)?;
                        stored = true;
                    }
                    Event::Done => break,
                    Event::Error(_) => bail!("synthetic choice failed"),
                    _ => {}
                }
            }
            ensure!(stored && Library::load(&db)?.effective_yaml()? == before);
        }
        ensure!(worker.send(Command::Stop));
        loop {
            match next()? {
                Event::Done => break,
                Event::Error(_) => bail!("isolated stop failed"),
                _ => {}
            }
        }
        ensure!(worker.send(Command::Foreground(true, 6)));
    }
    Ok(())
}
