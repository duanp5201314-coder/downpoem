//! The only entry point for the SCM process. No user-supplied executable,
//! working directory, command line or API URL is accepted here.
use super::*;
use std::{ffi::c_void, sync::OnceLock};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
static STOP: OnceLock<Signal> = OnceLock::new();
pub fn dispatch() -> Result<()> {
    ensure!(
        std::env::current_exe()? == Path::new(access::IMAGE),
        "请通过服务管理器启动"
    );
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: access::NAME.cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    ensure!(
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0,
        "服务调度失败"
    );
    Ok(())
}
unsafe extern "system" fn control(
    code: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = STOP.get() {
                s.set()
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
fn status(h: SERVICE_STATUS_HANDLE, state: u32, error: u32) {
    let mut s: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    s.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    s.dwCurrentState = state;
    if state == SERVICE_RUNNING {
        s.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    }
    if matches!(state, SERVICE_STOP_PENDING | SERVICE_START_PENDING) {
        s.dwWaitHint = 15000;
        s.dwCheckPoint = 1
    }
    if error != 0 {
        s.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        s.dwServiceSpecificExitCode = error
    }
    unsafe {
        SetServiceStatus(h, &s);
    }
}
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    let h = RegisterServiceCtrlHandlerExW(access::NAME, Some(control), null());
    if h.is_null() {
        return;
    }
    status(h, SERVICE_START_PENDING, 0);
    let result = std::panic::catch_unwind(|| -> Result<()> {
        let _ = STOP.set(Signal::new(true)?);
        ensure!(argc == 2 && !argv.is_null(), "无效会话");
        let arg = *argv.add(1);
        ensure!(!arg.is_null(), "缺少会话标识");
        let mut n = 0;
        while n < 65 && *arg.add(n) != 0 {
            n += 1
        }
        ensure!(n == 64, "会话标识无效");
        let token = String::from_utf16(std::slice::from_raw_parts(arg, n))?;
        let grant = access::Grant::read().context(ServiceStage::Grant)?;
        let channel = Channel::server(&token, &grant.owner).context(ServiceStage::Pipe)?;
        drop(token);
        status(h, SERVICE_RUNNING, 0);
        let stop = STOP.get().unwrap();
        let result = serve(&channel, stop, &grant, h);
        service_result(result, stop.signaled())
    });
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => exit_stage(&error) as u32,
        Err(_) => ServiceStage::Internal as u32,
    };
    status(h, SERVICE_STOPPED, code);
}
fn service_result(result: Result<()>, cancelled: bool) -> Result<()> {
    // A cancelled handshake is expected on SCM stop. The same control signal
    // must not erase a failed teardown or a confirmed premature core exit.
    if cancelled
        && result.as_ref().is_err_and(|e| {
            matches!(
                exit_stage(e),
                ServiceStage::Accept
                    | ServiceStage::Input
                    | ServiceStage::Rejection
                    | ServiceStage::Ready
            )
        })
    {
        Ok(())
    } else {
        result
    }
}

fn exit_stage(error: &anyhow::Error) -> ServiceStage {
    error
        .downcast_ref::<ServiceStage>()
        .copied()
        .unwrap_or(ServiceStage::Session)
}
fn verified_start(
    raw: Vec<u8>,
    grant: &access::Grant,
    check: impl Fn() -> Result<()>,
) -> Result<(Engine, Api)> {
    check()?;
    ensure!(raw.len() > 2, "TUN 授权请求错误");
    let port = u16::from_le_bytes([raw[0], raw[1]]);
    let bytes = &raw[2..];
    // Authenticate the entire document before decoding YAML or invoking the core.
    ensure!(grant.accepts(port, bytes), GRANT_MISMATCH);
    ensure!(
        crate::engine::adapter_up("Meta")? != Some(true),
        META_IN_USE
    );
    let yaml = std::str::from_utf8(bytes).context("配置编码错误")?;
    let cfg = access::checked_profile(yaml)?;
    // The checked tree owns its data. Do not hold the original document
    // while encoding the sanitized config and waiting for core startup.
    drop(raw);
    let verified = crate::core_pin::verified_core(Path::new(access::CORE))?;
    check()?;
    let engine = Engine::from_config(
        verified.path(),
        &Path::new(access::HOME).join("core"),
        cfg,
        port,
        true,
        check,
    )?;
    let api = Api::new(engine.api_port, &engine.secret)?;
    Ok((engine, api))
}
/// Ask Windows to decommit unused heap storage. Does not evict working-set
/// pages, force garbage collection, or run in a timer loop.
pub(super) fn release_unused_heap() -> bool {
    use windows_sys::Win32::System::Memory::{
        GetProcessHeap, HeapOptimizeResources, HeapSetInformation,
    };
    // HEAP_OPTIMIZE_RESOURCES_INFORMATION { Version: 1, Flags: 0 }.
    let info = [1u32, 0u32];
    // SAFETY: Windows owns this process heap; info is valid for this synchronous call.
    unsafe {
        let heap = GetProcessHeap();
        !heap.is_null()
            && HeapSetInformation(
                heap,
                HeapOptimizeResources,
                info.as_ptr().cast(),
                std::mem::size_of_val(&info),
            ) != 0
    }
}
#[path = "group_wire.rs"]
mod group_wire;
#[path = "rule_wire.rs"]
mod rule_wire;
fn serve(
    ch: &Channel,
    stop: &Signal,
    grant: &access::Grant,
    h: SERVICE_STATUS_HANDLE,
) -> Result<()> {
    let cancel = [stop.raw()];
    ch.accept(&cancel).context(ServiceStage::Accept)?;
    let raw = ch
        .read(MAX_PROFILE + 2, &cancel, 15000)
        .context(ServiceStage::Input)?;
    // Budget includes parsing and all controller probes. Leave time for
    // single-shot shutdown and a failure frame inside the 45s handshake.
    let began = Instant::now();
    let session = verified_start(raw, grant, || {
        ensure!(!stop.signaled(), "已取消 TUN 启动");
        ensure!(began.elapsed().as_secs() < 33, "TUN 启动超时，已取消");
        ch.check_start_peer()
    });
    let (mut engine, api) = match session {
        Ok(pair) => pair,
        Err(e) => {
            ch.write(
                &serde_json::to_vec(&Reply::Failure(e.to_string()))
                    .context(ServiceStage::Rejection)?,
                &cancel,
            )
            .context(ServiceStage::Rejection)?;
            let _ = ch.read(16, &cancel, 1500);
            return Ok(());
        }
    };
    let api = api.for_polling();
    let _ = release_unused_heap();
    let caps = grant.caps();
    let ready_reply = if grant.protocol == PROTOCOL_V2 {
        Reply::ReadyV2(caps)
    } else {
        Reply::Ready
    };
    ch.write(
        &serde_json::to_vec(&ready_reply).context(ServiceStage::Ready)?,
        &cancel,
    )
    .context(ServiceStage::Ready)?;
    let mut stopped = false;
    let read_cap = if caps.reload {
        MAX_PROFILE + 1024
    } else {
        65536
    };
    let interrupt = [stop.raw(), engine.wait_handle()];
    while !stop.signaled() {
        let Ok(message) = ch.read(read_cap, &interrupt, INFINITE) else {
            break;
        };
        let Ok(request) = serde_json::from_slice::<Request>(&message) else {
            break;
        };
        drop(message);
        if matches!(&request, Request::Stop) {
            stopped = true;
            break;
        }
        let groups = matches!(&request, Request::Groups);
        let is_rules = matches!(&request, Request::Rules);
        let is_heavy = groups
            || is_rules
            || matches!(&request, Request::Reload(_) | Request::Connections);
        let frame = if is_rules {
            rule_wire::frame(&api).map(group_wire::ReplyFrame::from)
        } else if groups {
            group_wire::frame(&api)
        } else if let Request::Reload(yaml) = request {
            (|| -> Result<Reply> {
                ensure!(caps.reload, "当前 TUN 授权未开放热重载");
                ensure!(
                    grant.accepts(engine.mixed_port(), yaml.as_bytes()),
                    GRANT_MISMATCH
                );
                let cfg = access::checked_profile(&yaml)?;
                drop(yaml);
                let verified = crate::core_pin::verified_core(Path::new(access::CORE))?;
                let encoded = engine.prepare_tun_reload(
                    verified.path(),
                    &Path::new(access::HOME).join("core"),
                    cfg,
                )?;
                api.reload_config_raw(&encoded)?;
                Ok(Reply::Done)
            })()
            .and_then(|r| Ok(group_wire::ReplyFrame::from(serde_json::to_vec(&r)?)))
        } else {
            let allowed = match &request {
                Request::CloseAllConnections => caps.close_all,
                Request::FlushCache(_, _) => caps.flush_cache,
                Request::Memory => caps.memory,
                Request::Connections | Request::LogSample => caps.diagnostics,
                _ => true,
            };
            if !allowed {
                Ok(group_wire::ReplyFrame::from(serde_json::to_vec(
                    &Reply::Failure("当前 TUN 授权未开放此能力".into()),
                )?))
            } else {
                invoke(&api, request)
                    .and_then(|r| Ok(group_wire::ReplyFrame::from(serde_json::to_vec(&r)?)))
            }
        };
        let wire = match frame {
            Ok(data) => data,
            Err(e) => {
                group_wire::ReplyFrame::from(serde_json::to_vec(&Reply::Failure(e.to_string()))?)
            }
        };
        if wire.write(&ch, &interrupt).is_err() {
            break;
        }
        let moved = crate::api::traffic_pool::grew();
        if is_heavy || moved {
            drop(wire);
            let _ = release_unused_heap();
        }
    }
    status(h, SERVICE_STOP_PENDING, 0);
    crate::api::traffic_pool::forget();
    drop(api);
    // Release the exact adapter with the core still alive before dropping its job.
    let premature = !engine.alive();
    let release = engine.finish_service_session();
    if stopped {
        let reply = match &release {
            Ok(()) => Reply::Done,
            Err(e) => Reply::Failure(e.to_string()),
        };
        let _ = ch.write(
            &serde_json::to_vec(&reply).context(ServiceStage::Release)?,
            &cancel,
        );
    }
    if premature {
        return Err(anyhow::anyhow!("内核提前退出")).context(ServiceStage::CoreExited);
    }
    release.context(ServiceStage::Release)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_stop_preserves_a_failed_release_but_accepts_cancelled_handshakes() {
        for stage in [
            ServiceStage::Release,
            ServiceStage::CoreExited,
            ServiceStage::Ready,
            ServiceStage::Rejection,
            ServiceStage::Input,
            ServiceStage::Accept,
        ] {
            let result = || Err(anyhow::anyhow!("fixture").context(stage));
            assert_eq!(
                exit_stage(&service_result(result(), false).unwrap_err()),
                stage
            );
            let stopped = service_result(result(), true);
            if matches!(stage, ServiceStage::Release | ServiceStage::CoreExited) {
                assert_eq!(exit_stage(&stopped.unwrap_err()), stage);
            } else {
                assert!(stopped.is_ok());
            }
        }
        assert!(service_result(Ok(()), true).is_ok());
    }
    #[test]
    fn diagnostic_stage_keeps_the_first_cause_and_never_interprets_legacy_one() {
        assert_eq!(ServiceStage::decode(1066, 1), None);
        assert_eq!(ServiceStage::decode(1066, 0), None);
        assert_eq!(ServiceStage::decode(5, 1102), None);
        assert_eq!(ServiceStage::decode(1066, 9999), None);
        for n in 1101..=1110 {
            let stage = ServiceStage::decode(1066, n).unwrap();
            let e = anyhow::anyhow!("private-marker")
                .context(stage)
                .context("outer");
            assert_eq!(exit_stage(&e), stage);
            assert_eq!(stage as u32, n);
            assert!(!stage.to_string().contains("private-marker"));
        }
        assert_eq!(
            exit_stage(&anyhow::anyhow!("private-marker")),
            ServiceStage::Session
        );
    }
    #[test]
    fn reject_external_refs_even_with_mixed_case() {
        for field in [
            "CertIfIcate",
            "private-Key-File",
            "client-key",
            "COMMAND",
            "script",
            "ca",
        ] {
            let text = format!("proxies:\n  - {{name: node, type: http, {field}: test}}\n");
            assert!(access::checked_profile(&text).is_err());
        }
        assert!(access::checked_profile("proxies:\n  - {name: node, type: http}\n").is_ok());
    }
    #[test]
    fn grant_bytes_and_port_are_still_exact() {
        let body = b"rules: [MATCH]";
        let profile = access::digest(body).unwrap();
        let expected = access::digest(b"abc").unwrap();
        assert_eq!(
            expected,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let g = access::Grant {
            owner: String::new(),
            profile,
            protocol: PROTOCOL,
            port: 12345,
            allow_reload: false,
            allow_diagnostics: false,
            allow_profiles: Vec::new(),
        };
        assert!(g.accepts(12345, body));
        assert!(!g.accepts(12346, body));
        assert!(!g.accepts(12345, b"rules: [MATCH] "));
    }
    #[test]
    fn v2_reload_accepts_only_listed_profiles() {
        let (pinned, listed, other) = (b"rules: [A]", b"rules: [B]", b"rules: [C]");
        let mut g = access::Grant {
            owner: String::new(),
            profile: access::digest(pinned).unwrap(),
            protocol: PROTOCOL_V2,
            port: 12345,
            allow_reload: true,
            allow_diagnostics: false,
            allow_profiles: Vec::new(),
        };
        assert!(g.accepts(12345, pinned));
        assert!(!g.accepts(12345, listed) && !g.accepts(12345, other));
        g.allow_profiles = vec![access::digest(listed).unwrap().to_ascii_uppercase()];
        assert!(g.accepts(12345, pinned) && g.accepts(12345, listed));
        assert!(!g.accepts(12345, other) && !g.accepts(12346, listed));
        g.protocol = PROTOCOL;
        assert!(!g.accepts(12345, listed));
    }
    #[test]
    fn restricted_rpc() {
        for s in [
            r#""Exec""#,
            r#"{"SetConfig":"file"}"#,
            r#"{"Launch":"test.exe"}"#,
            r#"{"Url":"/configs"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(s).is_err())
        }
        assert!(matches!(
            serde_json::from_str::<Request>(r#""Traffic""#),
            Ok(Request::Traffic)
        ));
    }
}
