//! Release the session's own adapter while its controller and process are still alive.
//! All Windows adapter operations here are reads. Never stop a foreign process, remove
//! a device, change a route or call a controller discovered by name.
use super::*;
use std::os::windows::io::AsHandle;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Locate_DevNodeW, CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CR_NO_SUCH_DEVNODE,
};

const DEADLINE: Duration = Duration::from_secs(9);
const STEP: Duration = Duration::from_millis(150);
const RETRY: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(3),
];
const RPC: Duration = Duration::from_millis(1200);
const WARN: &str = "未能在结束内核前确认 River 网卡已释放，请在设置中检查残留网卡。";

// Only this outcome is eligible for read-only checks after dropping our own
// process. A changed adapter or a premature exit must remain a failure.
#[derive(Debug)]
struct ReleaseTimeout;
impl std::fmt::Display for ReleaseTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("等待 River 网卡释放超时，请在设置中检查 TUN 状态。")
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Observation {
    Attached,
    // A verified disconnected row belonging to our original device.
    // Never grants permission to start another TUN.
    Retiring,
    Gone,
    Unknown,
    Different,
}
trait Target {
    fn elapsed(&self) -> Duration;
    fn alive(&mut self) -> bool;
    fn observe(&self) -> Observation;
    fn disable(&mut self) -> bool;
    fn pause(&mut self);
}
fn release(t: &mut impl Target) -> Result<()> {
    let mut attempt = 0;
    let mut accepted = false;
    let mut clear = false;
    let mut changed = false;
    let mut retiring = 0;
    while t.elapsed() < DEADLINE {
        if !t.alive() {
            bail!(WARN)
        }
        let state = t.observe();
        // An alias rebound during shutdown is never a reason to touch its new owner.
        changed |= state == Observation::Different;
        // Holding the core alive can itself delay final interface teardown.
        // Leave the live phase only after an acknowledged disable and three
        // consistent reads. Success still requires a separate post-exit proof.
        if !changed && accepted && state == Observation::Retiring {
            retiring += 1;
            if retiring >= 3 && t.alive() {
                return Err(anyhow!(ReleaseTimeout));
            }
        } else {
            retiring = 0;
        }
        if !changed
            && !accepted
            && attempt < RETRY.len()
            && t.elapsed() >= RETRY[attempt]
            && t.elapsed() + RPC < DEADLINE
            && (attempt == 0 || state != Observation::Gone)
        {
            // Sending the request is not proof of release. If the response is lost,
            // still observe the OS. A delayed release can finish without a retry.
            accepted = t.disable();
            attempt += 1;
            clear = false;
        } else if state == Observation::Gone && !changed {
            if clear && t.alive() {
                return Ok(());
            }
            clear = true;
        } else {
            clear = false;
        }
        t.pause();
    }
    // Never leave a privileged proxy running indefinitely if a driver is stuck.
    if !changed && t.alive() {
        return Err(anyhow!(ReleaseTimeout));
    }
    bail!(WARN)
}
fn device_removed(g: &str) -> bool {
    // The identity originates from the OS row, never from an alias or user input.
    let dev: Vec<u16> = format!(r"SWD\Wintun\{g}").encode_utf16().chain([0]).collect();
    for mode in [CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM] {
        let mut node = 0;
        // SAFETY: dev and node remain live for this call.
        if unsafe { CM_Locate_DevNodeW(&mut node, dev.as_ptr(), mode) } != CR_NO_SUCH_DEVNODE {
            return false;
        }
    }
    let path = format!(r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{g}\Connection");
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(path)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

fn classify(row: Result<Option<LinkRow>>, guid: Option<&str>, luid: Option<u64>,
            removed: impl Fn(&str) -> bool) -> Observation {
    use Observation::*;
    match row {
        Err(e) => match e.downcast_ref::<PendingLink>() {
            Some(gap) if luid.is_some_and(|l| l != gap.luid)
                || guid.zip(gap.guid.as_deref()).is_some_and(|(a,b)| a != b) => Different,
            _ => Unknown,
        },
        Ok(Some(r)) if guid.is_some_and(|g| g != r.guid)
            || luid.is_some_and(|l| l != r.luid) => Different,
        Ok(Some(r)) if !r.up && r.inactive && guid.is_some() && luid.is_some()
            && removed(&r.guid) => Retiring,
        Ok(Some(_)) => Attached,
        Ok(None) => match guid {
            Some(g) if !removed(g) => Unknown,
            _ => Gone,
        },
    }
}

fn observe_guid(guid: Option<&str>, luid: Option<u64>) -> Observation {
    classify(adapter_row(TUN_DEVICE), guid, luid, |g| {
        device_removed(g) && adapter_row("Meta").is_ok_and(|m|
            m.is_none_or(|row| row.guid != g && Some(row.luid) != luid))
    })
}
struct Session<'a> {
    engine: &'a mut Engine,
    start: Instant,
}
impl Target for Session<'_> {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    fn alive(&mut self) -> bool {
        self.engine.alive()
    }
    fn observe(&self) -> Observation {
        observe_guid(self.engine.tun_guid.as_deref(), self.engine.tun_luid)
    }
    fn disable(&mut self) -> bool {
        let e = &mut self.engine;
        // Use only this child's authenticated loopback API. Validate both listener
        // PIDs anew for every attempt and recheck the process before sending.
        if !e.alive()
            || !owns_ports(e.process.child.id(), e.mixed, e.api_port).unwrap_or(false)
            || !e.alive()
        {
            return false;
        }
        e.config_request("PATCH", Some(br#"{"tun":{"enable":false}}"#))
            .is_ok()
    }
    fn pause(&mut self) {
        thread::sleep(STEP.min(DEADLINE.saturating_sub(self.elapsed())))
    }
}
pub(super) fn shutdown(engine: &mut Engine) -> Result<()> {
    let result = release(&mut Session {
        engine,
        start: Instant::now(),
    });
    // This is the same single-shot barrier on normal stop, cancellation,
    // startup error and pipe loss. Retire only the exact managed child that
    // would otherwise be dropped immediately by the caller.
    let (Some(guid), Some(luid)) = (engine.tun_guid.as_deref(), engine.tun_luid) else {
        return result;
    };
    if !result.as_ref().is_err_and(|e| e.is::<ReleaseTimeout>()) {
        return result;
    }
    let child = &mut engine.process.child;
    let Ok(witness) = child.as_handle().try_clone_to_owned() else { return result };
    // A premature exit or failed termination must not become a success.
    if !matches!(child.try_wait(), Ok(None)) || child.kill().is_err()
        || child.wait().is_err() || !exited(Some(&witness)) {
        return result;
    }
    after_owned_exit(result, Some(guid), |g| observe_guid(Some(g), Some(luid)),
                     || thread::sleep(STEP))
}

fn after_owned_exit(
    prior: Result<()>,
    guid: Option<&str>,
    mut sample: impl FnMut(&str) -> Observation,
    mut pause: impl FnMut(),
) -> Result<()> {
    let Some(guid) = guid else {
        return prior;
    };
    if !prior.as_ref().is_err_and(|e| e.is::<ReleaseTimeout>()) {
        return prior;
    }
    // Do not carry any pre-exit observation across the lifetime boundary.
    // At most 8 waits (1.2 s), within the existing stop response budget.
    let mut clear = false;
    let mut retiring = 0;
    for i in 0..=8 {
        let state = sample(guid);
        if state == Observation::Retiring { retiring += 1; } else { retiring = 0; }
        match state {
            Observation::Different => return prior,
            // This certifies only the owned session's teardown. The separate
            // startup gate continues to reject even a single remaining alias.
            Observation::Retiring if retiring >= 3 => return Ok(()),
            Observation::Gone if clear => return Ok(()),
            state => clear = state == Observation::Gone,
        }
        if i < 8 {
            pause();
        }
    }
    prior
}

fn exited(handle: Option<&OwnedHandle>) -> bool {
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};
    handle.is_some_and(|h| {
        // SAFETY: the duplicate handles only our original child and stays
        // owned for the duration of this non-blocking check.
        unsafe { WaitForSingleObject(h.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    })
}

impl Engine {
    pub(crate) fn finish_service_session(mut self) -> Result<()> {
        self.release_tun()
    }
}

// Exercised via the production desktop's isolated --check-tun-state branch.
// No handles, network calls, registry reads or sleeps in this simulation.
pub(super) fn offline_check() -> Result<()> {
    use Observation::*;
    let row = |guid: &str, luid, up, inactive| Ok(Some(LinkRow {
        guid: guid.into(), luid, up, inactive,
    }));
    let read = |r, gone| classify(r, Some("A"), Some(7), |_| gone);
    ensure!(read(row("A", 7, false, true), true) == Retiring);
    ensure!(read(row("A", 7, false, true), false) == Attached);
    ensure!(read(row("A", 7, false, false), true) == Attached);
    ensure!(read(row("A", 7, true, false), true) == Attached);
    ensure!(read(row("A", 8, false, true), true) == Different);
    ensure!(read(row("B", 7, false, true), true) == Different);
    ensure!(read(Ok(None), true) == Gone && read(Ok(None), false) == Unknown);
    ensure!(read(Err(anyhow!("denied")), true) == Unknown);
    ensure!(classify(row("A", 7, false, true), None, None, |_| true) == Attached);
    let gap = |luid| Err(anyhow!(PendingLink { guid: None, luid, code: ERROR_FILE_NOT_FOUND }));
    ensure!(read(gap(7), true) == Unknown && read(gap(8), true) == Different);
    struct Sim { ticks: usize, calls: usize, sample: Observation, ack: bool }
    impl Target for Sim {
        fn elapsed(&self) -> Duration { STEP * self.ticks as u32 }
        fn alive(&mut self) -> bool { true }
        fn observe(&self) -> Observation { self.sample }
        fn disable(&mut self) -> bool { self.calls += 1; self.ack }
        fn pause(&mut self) { self.ticks += 1; }
    }
    for (sample, ack, ticks, calls) in [
        (Attached, true, 60, 1), (Unknown, true, 60, 1),
        (Different, true, 60, 0), (Retiring, true, 3, 1),
        (Retiring, false, 60, 3), (Gone, true, 2, 1)
    ] {
        let mut s = Sim { ticks: 0, calls: 0, ack, sample };
        let res = release(&mut s);
        ensure!(s.ticks == ticks && s.calls == calls && res.is_ok() == (sample == Gone));
        ensure!(res.as_ref().is_err_and(|e| e.is::<ReleaseTimeout>()) ==
            matches!(sample, Attached | Unknown | Retiring));
    }
    // All 5^5 short histories. The independent reference accepts the first
    // consecutive pair of gone or triple of retiring before any replacement.
    for mut n in 0..3125 {
        let mut seq = [Unknown; 9];
        for v in &mut seq[..5] {
            *v = [Attached, Retiring, Gone, Unknown, Different][n % 5];
            n /= 5;
        }
        let end = seq.iter().position(|v| *v == Different).unwrap_or(seq.len());
        let expected = seq[..end].windows(2).any(|s| s == [Gone, Gone])
            || seq[..end].windows(3).any(|s| s == [Retiring; 3]);
        let mut iter = seq.into_iter();
        let result = after_owned_exit(Err(anyhow!(ReleaseTimeout)), Some("A"),
            |_| iter.next().unwrap(), || {});
        ensure!(result.is_ok() == expected);
    }
    for (err, guid) in [(anyhow!(WARN), Some("A")), (anyhow!(ReleaseTimeout), None)] {
        let mut called = false;
        let result = after_owned_exit(Err(err), guid, |_| { called = true; Gone }, || {});
        ensure!(result.is_err() && !called);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Observation::*;
    struct Sim {
        time: Duration,
        states: Vec<Observation>,
        calls: Vec<Duration>,
        lifetime: Duration,
        ack: bool,
    }
    impl Sim {
        fn new(states: &[Observation]) -> Self {
            Self {
                time: Duration::ZERO,
                states: states.to_vec(),
                calls: vec![],
                lifetime: Duration::MAX,
                ack: true,
            }
        }
    }
    impl Target for Sim {
        fn elapsed(&self) -> Duration {
            self.time
        }
        fn alive(&mut self) -> bool {
            self.time < self.lifetime
        }
        fn observe(&self) -> Observation {
            self.states
                .get((self.time.as_millis() / 150) as usize)
                .copied()
                .unwrap_or(*self.states.last().unwrap())
        }
        fn disable(&mut self) -> bool {
            self.calls.push(self.time);
            self.ack
        }
        fn pause(&mut self) {
            self.time += STEP
        }
    }
    #[test]
    fn ack_alone_does_not_release() {
        let mut s = Sim::new(&[Attached]);
        assert!(release(&mut s).is_err());
        assert_eq!(s.time, DEADLINE);
        assert_eq!(s.calls.len(), 1);
    }
    #[test]
    fn double_absence_after_a_transient_gap() {
        let mut s = Sim::new(&[Attached, Gone, Attached, Gone, Unknown, Gone, Gone]);
        release(&mut s).unwrap();
        assert_eq!(s.time, STEP * 6);
        assert_eq!(s.calls.len(), 1);
    }
    #[test]
    fn delayed_driver_outlasts_old_two_second_limit() {
        let mut states = vec![Attached; 32];
        states.push(Gone);
        let mut s = Sim::new(&states);
        s.ack = false;
        release(&mut s).unwrap();
        assert_eq!(s.time, STEP * 33);
        assert_eq!(s.calls.len(), 3);
    }
    #[test]
    fn lost_reply_still_waits_for_windows() {
        let mut s = Sim::new(&[Attached, Unknown, Gone, Gone]);
        s.ack = false;
        release(&mut s).unwrap();
        assert_eq!(s.time, STEP * 3);
    }
    #[test]
    fn foreign_alias_stops_retries() {
        let mut s = Sim::new(&[Different, Gone]);
        assert!(release(&mut s).is_err());
        assert!(s.calls.is_empty());
        let mut s = Sim::new(&[Attached, Different, Attached]);
        assert!(release(&mut s).is_err());
        assert_eq!(s.calls.len(), 1);
    }
    #[test]
    fn dead_child_is_never_contacted() {
        let mut s = Sim::new(&[Attached]);
        s.lifetime = Duration::ZERO;
        assert!(release(&mut s).is_err());
        assert!(s.calls.is_empty());
    }
    #[test]
    fn observation_failure_is_not_success() {
        let mut s = Sim::new(&[Unknown]);
        assert!(release(&mut s).is_err());
        assert_eq!(s.time, DEADLINE);
    }
    #[test]
    fn release_can_be_confirmed_only_after_owned_core_exit() {
        for initial in [Attached, Unknown] {
            let mut s = Sim::new(&[initial]);
            let result = release(&mut s);
            assert!(result.is_err());
            assert_eq!(s.time, DEADLINE);
            let mut rows = [Gone, Unknown, Gone, Attached, Gone, Gone].into_iter();
            let mut waits = 0;
            after_owned_exit(
                result,
                Some("original"),
                |g| {
                    assert_eq!(g, "original");
                    rows.next().unwrap()
                },
                || waits += 1,
            )
            .expect("two consecutive post-exit observations should settle a deadline");
            assert_eq!(waits, 5);
            assert_eq!(s.calls.len(), 1);
        }
    }
    #[test]
    fn post_exit_cannot_mask_a_foreign_adapter_missing_identity_or_early_death() {
        for (rows, lifetime, guid) in [
            (&[Different, Gone][..], Duration::MAX, Some("original")),
            (&[Attached][..], STEP, Some("original")),
            (&[Unknown][..], Duration::MAX, None),
            (&[Unknown][..], DEADLINE, Some("original")),
        ] {
            let mut s = Sim::new(rows);
            s.lifetime = lifetime;
            let result = release(&mut s);
            assert!(
                after_owned_exit(result, guid, |_| panic!("not eligible"), || panic!()).is_err()
            );
        }
        let mut s = Sim::new(&[Attached, Gone, Gone]);
        assert!(
            after_owned_exit(release(&mut s), Some("original"), |_| panic!(), || panic!()).is_ok()
        );
    }
    #[test]
    fn post_exit_never_accepts_transient_absence_or_unknown_identity() {
        for last in [Unknown, Attached, Different] {
            let mut s = Sim::new(&[Attached]);
            let mut calls = 0;
            let result = after_owned_exit(
                release(&mut s),
                Some("original"),
                |_| {
                    calls += 1;
                    match calls {
                        1 => Gone,
                        2 => last,
                        _ if last == Different => Gone,
                        _ => last,
                    }
                },
                || {},
            );
            assert!(result.is_err());
            assert_eq!(calls, if last == Different { 2 } else { 9 });
        }
    }
    // This subprocess has no access to an actual controller. Both ports are
    // ephemeral loopback listeners, and its adapter observations are synthetic.
    #[test]
    fn mock_controller_child() {
        if std::env::var("RIVER_MOCK_STOP").as_deref() != Ok("loopback") {
            return;
        }
        use std::io::Read;
        let mixed = TcpListener::bind((LOCAL, 0)).unwrap();
        let api = TcpListener::bind((LOCAL, 0)).unwrap();
        println!(
            "ports {} {}",
            mixed.local_addr().unwrap().port(),
            api.local_addr().unwrap().port()
        );
        // Simulate an adapter that Windows reports before /configs catches up.
        // This child owns both ephemeral listeners and has no real TUN.
        for body in [
            r#"{"tun":{"enable":false}}"#,
            r#"{"tun":{}}"#,
            r#"{"tun":{"enable":true}}"#,
            r#"{"tun":{"enable":true}}"#,
        ] {
            let mut stream = api.accept().unwrap().0;
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut data = Vec::new();
            while data.len() < 4096 && !data.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 512];
                let n = stream.read(&mut b).unwrap();
                assert!(n > 0);
                data.extend_from_slice(&b[..n]);
            }
            let request = String::from_utf8(data).unwrap();
            assert!(request.starts_with("GET /configs HTTP/1.1\r\n"));
            assert!(request.contains("\r\nAuthorization: Bearer test-only\r\n"));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        let mut stream = api.accept().unwrap().0;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut data = Vec::new();
        let body = br#"{"tun":{"enable":false}}"#;
        while data.len() < 4096 && !data.ends_with(body) {
            let mut b = [0u8; 512];
            let n = stream.read(&mut b).unwrap();
            assert!(n > 0);
            data.extend_from_slice(&b[..n]);
        }
        let request = String::from_utf8(data).unwrap();
        assert!(request.starts_with("PATCH /configs HTTP/1.1\r\n"));
        assert!(request.contains("\r\nAuthorization: Bearer test-only\r\n"));
        assert_eq!(request.split_once("\r\n\r\n").unwrap().1.as_bytes(), body);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        drop(stream);
        thread::sleep(Duration::from_secs(8));
    }
    #[test]
    fn real_loopback_checks_pid_then_patches_only_own_child() {
        use std::io::{BufRead, BufReader};
        let job = private_job().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine::release::tests::mock_controller_child",
                "--nocapture",
            ])
            .env("RIVER_MOCK_STOP", "loopback")
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut process = ManagedChild { child, _job: job };
        let lines = BufReader::new(process.child.stdout.take().unwrap()).lines();
        let ports = lines
            .map_while(Result::ok)
            .find_map(|s| s.split_once("ports ").map(|(_, p)| p.to_owned()))
            .unwrap();
        let (a, b) = ports.split_once(' ').unwrap();
        let mixed = a.parse().unwrap();
        let foreign = TcpListener::bind((LOCAL, 0)).unwrap();
        let mut e = Engine {
            api_port: b.parse().unwrap(),
            mixed: foreign.local_addr().unwrap().port(),
            secret: "test-only".into(),
            process,
            tun: false,
            tun_guid: None,
                tun_luid: None,
        };
        let mut t = Session {
            engine: &mut e,
            start: Instant::now(),
        };
        assert!(!t.disable(), "foreign mixed port must block the request");
        t.engine.mixed = mixed;
        assert!(owns_ports(t.engine.process.child.id(), mixed, t.engine.api_port).unwrap());
        let mut probe = TunProbe::default();
        for (i, expected) in [Some(false), None, Some(true), Some(true)]
            .into_iter()
            .enumerate()
        {
            let result = t.engine.tun_active();
            assert_eq!(result.as_ref().ok().copied(), expected);
            assert_eq!(probe.ready(result, false).unwrap(), i == 3);
        }
        assert!(
            t.disable(),
            "synthetic controller must receive the exact disable request"
        );
        assert!(t.alive());
        let witness = e.process.child.as_handle().try_clone_to_owned().unwrap();
        assert!(!exited(None) && !exited(Some(&witness)));
        drop(e);
        assert!(exited(Some(&witness)));
        assert!(foreign.local_addr().is_ok());
    }
}
