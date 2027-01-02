//! Owns a single, private Mihomo instance. Never contacts an existing controller.
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_yaml::{Mapping, Value};
use std::{
    io::Write,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
        NO_ERROR,
    },
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, FreeMibTable, GetIfEntry2, GetIfTable2, GetTcpTable2,
            MIB_IF_ROW2, MIB_TCPROW2, MIB_TCPTABLE2, MIB_TCP_STATE_LISTEN,
        },
        Ndis::IfOperStatusUp,
    },
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Threading::CREATE_NO_WINDOW,
    },
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const TUN_DEVICE: &str = "River";
mod readiness;
mod release;
pub(crate) type StartEvidence = readiness::StartEvidence;

/// Static shape checks used at import time. Never execute code or fetch remote resources here.
pub fn validate(yaml: &str) -> Result<()> {
    normalize(yaml).map(|_| ())
}

pub(crate) fn normalize(yaml: &str) -> Result<Value> {
    ensure!(
        yaml.len() <= MAX_BYTES,
        "配置过大，请选择小于 16 MiB 的 YAML 文件"
    );
    crate::yaml_guard::check(yaml)?;
    // serde_yaml errors sometimes include source lines with node passwords.
    let mut src: Value =
        serde_yaml::from_str(yaml.trim_start_matches('\u{feff}')).map_err(|e| {
            if let Some(p) = e.location() {
                anyhow!("YAML 格式错误，第 {} 行第 {} 列", p.line(), p.column())
            } else {
                anyhow!("无法解析 YAML，请检查文件编码和格式")
            }
        })?;
    src.apply_merge()
        .map_err(|_| anyhow!("无法展开 YAML 锚点"))?;
    let map = src
        .as_mapping_mut()
        .context("需要 Clash / Mihomo YAML 配置，无法直接读取节点链接列表")?;

    // Move only routing and outbound settings. Imported configs must not be able
    // to start listeners, install a UI, select a controller, run hooks or set TUN.
    let mut cfg = Value::Mapping(Mapping::new());
    for key in [
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rules",
        "sub-rules",
        "rule-providers",
        "hosts",
        "dns",
        "sniffer",
        "geodata-mode",
        "geodata-loader",
        "geosite-matcher",
        "ipv6",
        "tcp-concurrent",
        "unified-delay",
        "global-client-fingerprint",
        "find-process-mode",
        "keep-alive-idle",
        "keep-alive-interval",
        "disable-keep-alive",
        "mode",
    ] {
        if let Some(value) = map.remove(key).filter(|v| !v.is_null()) {
            cfg[key] = value;
        }
    }
    drop(src);
    if let Some(dns) = cfg.get_mut("dns") {
        dns.as_mapping_mut()
            .context("dns 应为键值表")?
            .remove("listen");
    }
    for key in ["proxy-providers", "rule-providers"] {
        if let Some(providers) = cfg.get_mut(key) {
            for (name, value) in providers.as_mapping_mut().context("提供者配置应为键值表")?
            {
                ensure!(
                    name.as_str().is_some_and(|s| !s.is_empty()),
                    "提供者名称应为非空字符串"
                );
                let entry = value.as_mapping_mut().context("提供者配置格式错误")?;
                // Let Mihomo derive its own cache path from the URL in its private home.
                entry.remove("path");
                match entry.get("type").and_then(|v| match v {
                    Value::String(text) => Some(text.as_str()),
                    _ => None,
                }) {
                    Some("http") => {
                        let url = entry.get("url").and_then(Value::as_str).unwrap_or_default();
                        ensure!(
                            url::Url::parse(url).is_ok_and(|u| {
                                matches!(u.scheme(), "http" | "https") && u.has_host()
                            }),
                            "远程规则或节点提供者需要有效的 HTTP(S) 地址"
                        );
                    }
                    Some("inline") => (),
                    _ => bail!("独立配置仅支持 http 或 inline 提供者，请将本地文件内容内嵌到 YAML"),
                }
            }
        }
    }
    // Validate every entry, but borrow the existing sequences. Most profiles
    // supply their own groups, so no name list is needed at all.
    fn entries<'a>(cfg: &'a Value, key: &str) -> Result<&'a [Value]> {
        let Some(items) = cfg.get(key) else {
            return Ok(&[]);
        };
        let seq = items
            .as_sequence()
            .with_context(|| format!("{key} 应为列表"))?;
        for item in seq {
            ensure!(
                item["name"].as_str().is_some_and(|s| !s.is_empty()),
                "节点或策略组缺少名称"
            );
            ensure!(item["type"].is_string(), "节点或策略组缺少 type");
        }
        Ok(seq)
    }
    let proxies = entries(&cfg, "proxies")?;
    let groups = entries(&cfg, "proxy-groups")?;
    let providers = cfg["proxy-providers"]
        .as_mapping()
        .filter(|m| !m.is_empty());
    let has_rules = cfg
        .get("rules")
        .map(|v| v.as_sequence().context("rules 应为规则列表"))
        .transpose()?
        .is_some_and(|r| !r.is_empty());
    ensure!(
        has_rules || !groups.is_empty() || !proxies.is_empty() || providers.is_some(),
        "配置中没有节点、策略组或规则，请使用 Clash / Mihomo 格式的订阅"
    );
    if groups.is_empty() && (!proxies.is_empty() || providers.is_some()) {
        let mut label = "节点选择".to_owned();
        while proxies.iter().any(|p| p["name"].as_str() == Some(&label)) {
            label.push('·');
        }
        let mut group = Value::Mapping(Mapping::new());
        group["name"] = Value::from(label);
        group["type"] = Value::from("select");
        if !proxies.is_empty() {
            let mut choices = Vec::with_capacity(proxies.len() + 1);
            choices.extend(proxies.iter().map(|p| p["name"].clone()));
            choices.push(Value::from("DIRECT"));
            group["proxies"] = Value::Sequence(choices);
        }
        if let Some(mapping) = providers {
            group["use"] = Value::Sequence(mapping.keys().cloned().collect());
        }
        cfg["proxy-groups"] = Value::Sequence(vec![group]);
    }
    if !has_rules {
        let group = cfg["proxy-groups"][0]["name"]
            .as_str()
            .context("需要至少一个可用策略组")?;
        ensure!(
            !group.contains(','),
            "自动生成规则时，策略组名称不能包含逗号"
        );
        cfg["rules"] = Value::Sequence(vec![Value::from(format!("MATCH,{group}"))]);
    }
    crate::portable_config::check_files(&cfg)?;
    Ok(cfg)
}

#[cfg(test)]
#[test]
fn every_import_path_checks_external_credentials_and_tagged_types() {
    for yaml in [
        "proxies: [{name: A, type: ssh, private-key: '../external-file'}]",
        "proxy-providers: {p: {type: inline, payload: [{name: A, type: hysteria2, ca: C:/external-file}]}}",
        "proxy-providers: {p: {type: !test inline, payload: []}}",
    ]{assert!(normalize(yaml).is_err());}
    assert!(normalize("proxies: [{name: A, type: vmess, ws-opts: {path: /foo}}]").is_ok());
}

#[cfg(test)]
#[test]
fn auto_choices_keep_order_collision_and_default() {
    let c=normalize("proxies:\n - {name: 节点选择, type: http}\n - {name: 节点选择·, type: http}\n - {name: a, type: http}\n").unwrap();
    let g = &c["proxy-groups"][0];
    assert_eq!(g["name"], "节点选择··");
    assert_eq!(
        g["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        ["节点选择", "节点选择·", "a", "DIRECT"]
    );
    assert_eq!(c["rules"][0], "MATCH,节点选择··");
    let p = normalize("proxy-providers:\n  one: {type: inline, payload: []}\n").unwrap();
    assert_eq!(p["proxy-groups"][0]["use"][0], "one");
}
#[cfg(test)]
#[test]
fn explicit_groups_still_validate_all_entries() {
    let prefix = "proxy-groups:\n - {name: g, type: select}\n";
    for item in [
        "{type: http}",
        "{name: bad}",
        "{name: '', type: http}",
        "{name: n, type: 1}",
    ] {
        assert!(normalize(&format!(
            "{prefix}proxies:\n - {{name: ok, type: http}}\n - {item}\n"
        ))
        .is_err());
    }
    let c = normalize(prefix).unwrap();
    assert_eq!(c["rules"][0], "MATCH,g");
    assert!(normalize("proxy-groups: [{name: 'a,b', type: select}]").is_err());
}
#[cfg(test)]
fn prepare(yaml: &str, port: u16, api_port: u16, secret: &str, tun: bool) -> Result<String> {
    encode_config(normalize(yaml)?, port, api_port, secret, tun)
}

#[cfg(test)]
fn encode_config(
    cfg: Value,
    port: u16,
    api_port: u16,
    secret: &str,
    tun: bool,
) -> Result<String> {
    encode_config_with(cfg, port, api_port, secret, tun, None)
}

fn encode_config_with(
    mut cfg: Value,
    port: u16,
    api_port: u16,
    secret: &str,
    tun: bool,
    lan_password: Option<&str>,
) -> Result<String> {
    let lan_password = lan_password.filter(|_| !tun);
    let lan = lan_password.is_some();
    cfg["mixed-port"] = Value::from(port);
    cfg["allow-lan"] = Value::from(lan);
    cfg["bind-address"] = Value::from(if lan { "*" } else { "127.0.0.1" });
    if let Some(password) = lan_password {
        ensure!(
            valid_lan_password(password),
            "局域网访问密码无效，请在设置中重新生成，或关闭局域网连接"
        );
        cfg["authentication"] =
            Value::Sequence(vec![Value::from(format!("{LAN_USER}:{password}"))]);
        // The Windows system proxy cannot carry credentials, so this computer
        // stays exempt. Every other client must sign in.
        cfg["skip-auth-prefixes"] =
            Value::Sequence(vec![Value::from("127.0.0.1/8"), Value::from("::1/128")]);
    }
    // Controller is ALWAYS bound strictly to loopback regardless of allow-lan.
    cfg["external-controller"] = Value::from(format!("{LOCAL}:{api_port}"));
    cfg["secret"] = Value::from(secret);
    cfg["log-level"] = Value::from("warning");
    cfg["geo-auto-update"] = Value::from(false);
    // The UI stores verified manual choices in each encrypted profile.
    // Never seed a new session from the previous profile's shared cache.
    cfg["profile"]["store-selected"] = Value::from(false);
    cfg["tun"]["enable"] = Value::from(tun);
    if tun {
        cfg["tun"]["device"] = Value::from(TUN_DEVICE);
        cfg["tun"]["stack"] = Value::from("mixed");
        cfg["tun"]["auto-route"] = Value::from(true);
        // Match the strict-route 0.1.6 build. Imported profiles cannot disable it.
        cfg["tun"]["strict-route"] = Value::from(true);
        cfg["tun"]["auto-detect-interface"] = Value::from(true);
        cfg["tun"]["dns-hijack"] = Value::Sequence(vec![Value::from("any:53")]);
        cfg["dns"]["enable"] = Value::from(true);
    }
    serde_yaml::to_string(&cfg).map_err(|_| anyhow!("生成内核运行配置失败"))
}

mod preview;
#[allow(unused_imports)] // The service shares engine.rs without the desktop preview.
pub(crate) use preview::{check_preview_redaction, preview_runtime_yaml};

pub(crate) const LAN_USER: &str = "river";
const LAN_PASSWORD_LEN: usize = 16;
// 32 symbols that are easy to tell apart, since the password is typed on phones.
const LAN_ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";

pub(crate) fn random_lan_password() -> Result<String> {
    Ok(random_bytes::<LAN_PASSWORD_LEN>()?
        .iter()
        .map(|b| LAN_ALPHABET[usize::from(b & 31)] as char)
        .collect())
}

pub(crate) fn valid_lan_password(password: &str) -> bool {
    password.len() == LAN_PASSWORD_LEN && password.bytes().all(|b| LAN_ALPHABET.contains(&b))
}

pub(crate) fn random_secret() -> Result<String> {
    Ok(hex_32(&random_bytes()?))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    // SAFETY: the buffer is live and exactly the size passed to CNG.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    ensure!(status >= 0, "Windows 无法生成随机密钥");
    Ok(bytes)
}

pub(crate) fn hex_32(bytes: &[u8; 32]) -> String {
    let mut key = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        key.push(HEX[(byte >> 4) as usize] as char);
        key.push(HEX[(byte & 15) as usize] as char);
    }
    key
}

/// A successful /configs response alone can reflect requested settings even
/// when Windows was unable to create the TUN adapter. Query the OS independently.
pub(crate) fn adapter_up(alias: &str) -> Result<Option<bool>> {
    Ok(adapter_identity(alias)?.map(|(_, up)| up))
}
fn alias_matches(entry: &[u16], target: &str) -> bool {
    let Some(n) = entry.iter().position(|c| *c == 0) else {
        return false;
    };
    // The production aliases are ASCII. Never accept a prefix or a non-ASCII lookalike.
    target.is_ascii()
        && n == target.len()
        && entry[..n]
            .iter()
            .zip(target.bytes())
            .all(|(&c, b)| c <= 127 && (c as u8).eq_ignore_ascii_case(&b))
}
struct LinkRow {
    guid: String,
    luid: u64,
    up: bool,
    inactive: bool,
}

// These are still hard errors in preflight, Meta checks and shutdown. Only
// readiness of our already-started child may resample a typed publication gap.
struct PendingLink {
    luid: u64,
    guid: Option<String>,
    code: u32,
}
impl std::fmt::Display for PendingLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.guid.is_some() {
            "两次网卡查询结果不一致，请稍后复查"
        } else {
            "Windows 无法读取 TUN 状态"
        })
    }
}
impl std::fmt::Debug for PendingLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for PendingLink {}

#[derive(Debug)]
struct WindowsRead(&'static str, u32);
impl std::fmt::Display for WindowsRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for WindowsRead {}

fn check_absence(alias: &str, code: u32, rows: &[MIB_IF_ROW2]) -> Result<()> {
    ensure!(!rows.is_empty(), "Windows 返回的接口表无法核实");
    let mut matches = rows.iter().filter(|row| alias_matches(&row.Alias, alias));
    let Some(row) = matches.next() else {
        return Ok(());
    };
    ensure!(
        alias == TUN_DEVICE && matches.next().is_none(),
        "两次网卡查询结果不一致，请稍后复查"
    );
    let link = extract_link(row)?;
    Err(PendingLink {
        luid: link.luid,
        guid: Some(link.guid),
        code,
    }
    .into())
}

fn confirm_absent(alias: &str, lookup_code: u32) -> Result<()> {
    let mut table = null_mut();
    // SAFETY: GetIfTable2 owns the returned allocation until FreeMibTable.
    // Use the actual Table field offset, including any alignment padding.
    let code = unsafe { GetIfTable2(&mut table) };
    if code != NO_ERROR || table.is_null() {
        return Err(WindowsRead("无法复核网络适配器列表，暂缓操作", code).into());
    }
    unsafe {
        let n = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
        let result = if (1..=65536).contains(&n) {
            check_absence(alias, lookup_code, std::slice::from_raw_parts(rows, n))
        } else {
            Err(anyhow!("Windows 返回的接口表无法核实"))
        };
        FreeMibTable(table.cast());
        result
    }
}
#[cfg(test)]
#[test]
fn adapter_alias_cannot_match_a_prefix_or_an_outdated_name() {
    let row = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    assert!(alias_matches(&row("META"), "Meta"));
    assert!(alias_matches(&row("River"), "River"));
    assert!(!alias_matches(&row("River 2"), "River"));
    assert!(!alias_matches(&row("River"), "Meta"));
    assert!(!alias_matches(&row("Ｍeta"), "Meta"));
    assert!(!alias_matches(&[77, 101, 116, 97], "Meta"));
}

#[cfg(test)]
#[test]
fn only_a_unique_new_river_row_or_a_missing_resolved_luid_can_be_pending() {
    let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
    row.Alias[..5].copy_from_slice(&[82, 105, 118, 101, 114]);
    row.InterfaceLuid.Value = 42;
    row.InterfaceGuid.data1 = 17;
    let absent = |name, rows: &[MIB_IF_ROW2]| check_absence(name, ERROR_INVALID_PARAMETER, rows);
    assert!(absent("Meta", &[row]).is_ok());
    let lag = absent("River", &[row]).unwrap_err();
    let gap = lag.downcast_ref::<PendingLink>().unwrap();
    assert!(gap.guid.is_some() && gap.luid == 42 && gap.code == ERROR_INVALID_PARAMETER);
    assert!(!absent("River", &[]).unwrap_err().is::<PendingLink>());
    assert!(!absent("River", &[row, row]).unwrap_err().is::<PendingLink>());
    let read = |name, luid, code| check_entry(name, luid, code, &row);
    assert!(read("River", 42, NO_ERROR).is_ok());
    for (name, luid, code) in [
        ("River", 42, ERROR_FILE_NOT_FOUND),
        ("Meta", 42, ERROR_FILE_NOT_FOUND),
        ("River", 0, ERROR_FILE_NOT_FOUND),
        ("River", 42, ERROR_INVALID_PARAMETER),
        ("River", 42, 5),
        ("River", 99, NO_ERROR),
        ("Meta", 42, NO_ERROR),
    ] {
        let error = read(name, luid, code).err().unwrap();
        assert_eq!(
            error.is::<PendingLink>(),
            name == "River" && luid == 42 && code == ERROR_FILE_NOT_FOUND
        );
    }
    row.InterfaceGuid.data1 = 0;
    assert!(!absent("River", &[row]).unwrap_err().is::<PendingLink>());
    row.InterfaceLuid.Value = 0;
    assert!(!absent("River", &[row]).unwrap_err().is::<PendingLink>());
}

#[cfg(test)]
#[test]
fn core_status_error_is_distinct_from_a_real_exit_and_does_not_echo_io_text() {
    use std::os::windows::process::ExitStatusExt;
    let stage = "等待 TUN 就绪时内核提前退出";
    assert!(check_launch_process(Ok(None), stage).is_ok());
    for code in [0, 1, 0xc0000005] {
        let status = std::process::ExitStatus::from_raw(code);
        let msg = check_launch_process(Ok(Some(status)), stage).unwrap_err().to_string();
        assert_eq!(msg, format!("{stage}（内核退出码 {code}）"));
    }
    let fault = std::io::Error::other("private-marker");
    let reason = check_launch_process(Err(fault), stage).unwrap_err().to_string();
    assert_eq!(reason, "启动期间无法读取内核进程状态");
}

#[cfg(test)]
#[test]
fn growing_port_table_is_not_a_negative_owner_observation() {
    let mut queries = 0;
    let result = ports_snapshot(42, 1001, 1002, |_, size| {
        queries += 1;
        *size += 64;
        ERROR_INSUFFICIENT_BUFFER
    });
    assert_eq!(queries, 4);
    assert!(result.unwrap_err().is::<PortTableChanging>());
    let denied = ports_snapshot(42, 1001, 1002, |_, _| 5).unwrap_err();
    assert!(!denied.is::<PortTableChanging>());
}
pub(crate) fn adapter_identity(alias: &str) -> Result<Option<(String, bool)>> {
    Ok(adapter_row(alias)?.map(|link| (link.guid, link.up)))
}
fn adapter_row(alias: &str) -> Result<Option<LinkRow>> {
    ensure!(
        alias.is_ascii() && !alias.is_empty() && !alias.contains('\0'),
        "无效网卡名"
    );
    let name: Vec<u16> = alias.encode_utf16().chain([0]).collect();
    // SAFETY: MIB_IF_ROW2 has plain, zero-initializable integer fields. The
    // input name is NUL terminated and the output pointer is valid throughout.
    let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
    match unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut row.InterfaceLuid) } {
        // Windows 11 reports ERROR_INVALID_PARAMETER for an unknown alias.
        missing @ (ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND) => {
            confirm_absent(alias, missing)?;
            return Ok(None);
        }
        NO_ERROR => (),
        code => return Err(WindowsRead("Windows 无法查询 TUN 适配器", code).into()),
    }
    let requested = unsafe { row.InterfaceLuid.Value };
    // SAFETY: row now holds the LUID resolved from the adapter alias.
    let status = unsafe { GetIfEntry2(&mut row) };
    check_entry(alias, requested, status, &row).map(Some)
}
fn check_entry(alias: &str, requested: u64, code: u32, row: &MIB_IF_ROW2) -> Result<LinkRow> {
    if code == ERROR_FILE_NOT_FOUND && requested != 0 && alias == TUN_DEVICE {
        return Err(PendingLink {
            luid: requested,
            guid: None,
            code,
        }
        .into());
    }
    if code != NO_ERROR {
        return Err(WindowsRead("Windows 无法读取 TUN 状态", code).into());
    }
    ensure!(
        requested != 0
            && requested == unsafe { row.InterfaceLuid.Value }
            && alias_matches(&row.Alias, alias),
        "读取期间网卡身份已变化，请稍后复查"
    );
    extract_link(row)
}
fn extract_link(row: &MIB_IF_ROW2) -> Result<LinkRow> {
    let luid = unsafe { row.InterfaceLuid.Value };
    let g = row.InterfaceGuid;
    let b = g.data4;
    ensure!(
        luid != 0 && (g.data1 != 0 || g.data2 != 0 || g.data3 != 0 || b != [0; 8]),
        "Windows 返回的接口表无法核实"
    );
    let id = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    );
    Ok(LinkRow {
        guid: id,
        luid,
        up: row.OperStatus == IfOperStatusUp,
        inactive: matches!(row.OperStatus,
            windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusDown
            | windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusNotPresent),
    })
}

/// Only our own child is assigned. Closing the last handle also covers crashes.
fn private_job() -> Result<OwnedHandle> {
    // SAFETY: create an unnamed, non-inheritable job and own the returned handle.
    let handle = unsafe { CreateJobObjectW(null(), null()) };
    ensure!(!handle.is_null(), "无法创建内核进程作业");
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: all fields in this structure are integers, pointers or POD structs.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    ensure!(ok != 0, "无法启用内核意外退出保护");
    Ok(job)
}

/// Both listeners must belong to the child before a credential or user traffic
/// is sent. A preflight bind on its own has a race after releasing the ports.
#[derive(Debug)]
struct PortTableChanging;
impl std::fmt::Display for PortTableChanging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Windows 监听端口表持续变化，未能核实归属。")
    }
}
impl std::error::Error for PortTableChanging {}

fn owns_ports(pid: u32, mixed: u16, api: u16) -> Result<bool> {
    owns_ports_with_lan(pid, mixed, api, false)
}

fn owns_ports_with_lan(pid: u32, mixed: u16, api: u16, allow_lan: bool) -> Result<bool> {
    ports_snapshot_lan(pid, mixed, api, allow_lan, |p, size| unsafe {
        GetTcpTable2(p, size, 0)
    })
}

#[cfg(test)]
fn ports_snapshot(
    pid: u32,
    mixed: u16,
    api: u16,
    query: impl FnMut(*mut MIB_TCPTABLE2, &mut u32) -> u32,
) -> Result<bool> {
    ports_snapshot_lan(pid, mixed, api, false, query)
}

fn ports_snapshot_lan(
    pid: u32,
    mixed: u16,
    api: u16,
    allow_lan: bool,
    mut query: impl FnMut(*mut MIB_TCPTABLE2, &mut u32) -> u32,
) -> Result<bool> {
    let mut size = 0u32;
    let mut words: Vec<u32> = Vec::new();
    for _ in 0..4 {
        let p = if words.is_empty() {
            null_mut()
        } else {
            words.as_mut_ptr().cast::<MIB_TCPTABLE2>()
        };
        // SAFETY: IP Helper reports the needed size on the first call. Its
        // flexible array is DWORD-aligned and we round storage up to DWORDs.
        let code = query(p, &mut size);
        if code == ERROR_INSUFFICIENT_BUFFER {
            words.resize((size as usize).div_ceil(size_of::<u32>()), 0);
            continue;
        }
        if code != NO_ERROR || words.is_empty() {
            return Err(WindowsRead("无法读取 Windows 监听端口信息", code).into());
        }
        let count = words[0] as usize;
        let offset = std::mem::offset_of!(MIB_TCPTABLE2, table);
        ensure!(
            count <= (words.len() * size_of::<u32>() - offset) / size_of::<MIB_TCPROW2>(),
            "Windows 监听端口信息不完整"
        );
        // SAFETY: the offset accounts for any table header padding and the
        // count was checked against the actual allocation above.
        let rows = unsafe {
            std::slice::from_raw_parts(words.as_ptr().byte_add(offset).cast::<MIB_TCPROW2>(), count)
        };
        let has_mixed = rows.iter().any(|row| {
            let octets = row.dwLocalAddr.to_ne_bytes();
            let addr_ok = octets == LOCAL.octets() || (allow_lan && octets == [0, 0, 0, 0]);
            row.dwOwningPid == pid
                && row.dwState == MIB_TCP_STATE_LISTEN as u32
                && u16::from_be(row.dwLocalPort as u16) == mixed
                && addr_ok
        });
        let has_api = rows.iter().any(|row| {
            row.dwOwningPid == pid
                && row.dwState == MIB_TCP_STATE_LISTEN as u32
                && u16::from_be(row.dwLocalPort as u16) == api
                && row.dwLocalAddr.to_ne_bytes() == LOCAL.octets()
        });
        return Ok(has_mixed && has_api);
    }
    Err(PortTableChanging.into())
}

struct ManagedChild {
    child: Child,
    _job: OwnedHandle,
}

impl ManagedChild {
    fn spawn(exe: &Path, dir: &Path, config: std::sync::Arc<String>, test: bool) -> Result<Self> {
        let mut cmd = Command::new(exe);
        cmd.current_dir(dir)
            .arg("-d")
            .arg(dir)
            .args(["-f", "-"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if test {
            cmd.arg("-t");
        }
        // Prevent inherited overrides, particularly CLASH_CONFIG_STRING,
        // CLASH_OVERRIDE_* and CLASH_POST_UP/DOWN, from bypassing normalization.
        for (key, _) in std::env::vars_os() {
            let name = key.to_string_lossy().to_ascii_uppercase();
            if name.starts_with("CLASH_")
                || name.starts_with("MIHOMO_")
                || matches!(name.as_str(), "SAFE_PATHS" | "SKIP_SAFE_PATH_CHECK")
            {
                cmd.env_remove(key);
            }
        }
        let job = private_job()?;
        let child = cmd.spawn().context("无法运行 Mihomo，请检查内核路径")?;
        let mut process = Self { child, _job: job };
        // SAFETY: both handles are live. Mihomo waits for stdin until the
        // watchdog is installed, including during its validation run.
        let ok = unsafe {
            AssignProcessToJobObject(process._job.as_raw_handle(), process.child.as_raw_handle())
        };
        ensure!(ok != 0, "无法将内核加入独立作业，启动已取消");
        let mut stdin = process.child.stdin.take().context("无法建立内核配置通道")?;
        // Deliver secrets via an anonymous pipe only. Separate writer keeps
        // the startup timeout effective even with an incompatible executable.
        thread::Builder::new()
            .name("mihomo-stdin".into())
            .spawn(move || {
                let _ = stdin.write_all(config.as_bytes());
            })?;
        Ok(process)
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn check_launch_process(
    state: std::io::Result<Option<std::process::ExitStatus>>,
    stage: &'static str,
) -> Result<()> {
    match state {
        Ok(None) => Ok(()),
        Ok(Some(status)) => match status.code() {
            Some(code) => bail!("{stage}（内核退出码 {}）", code as u32),
            None => bail!("{stage}"),
        },
        Err(_) => bail!("启动期间无法读取内核进程状态"),
    }
}

// Retry only WSAEADDRINUSE. A partial pair is dropped by the closure before
// sleeping. Never move to a different port or widen the requested bind scope.
fn bind_mixed<T>(
    port: u16,
    check: impl Fn() -> Result<()>,
    mut bind: impl FnMut() -> std::result::Result<T, (&'static str, std::io::Error)>,
    mut pause: impl FnMut(Duration),
) -> Result<T> {
    let mut delays = [50, 100, 200, 400, 500].into_iter();
    loop {
        check()?;
        let (proto, error) = match bind() {
            Ok(pair) => return Ok(pair),
            Err(failure) => failure,
        };
        match error.raw_os_error() {
            Some(10048) => {
                if let Some(ms) = delays.next() {
                    pause(Duration::from_millis(ms));
                    continue;
                }
                bail!("{proto} 端口 {port} 仍被占用，请检查混合端口");
            }
            Some(10013) => bail!("{proto} 端口 {port} 系统拒绝绑定，请检查端口保留或独占设置"),
            _ => bail!("{proto} 端口 {port} 不可用，请检查混合端口"),
        }
    }
}

pub(crate) fn offline_lifecycle() -> Result<()> {
    use std::cell::Cell;
    for proto in ["TCP", "UDP"] {
        for (code, failures, expected) in [(10048, 0, 1), (10048, 5, 6), (10048, 6, 6),
                                           (10013, 2, 1), (10049, 2, 1)] {
            let mut calls = 0;
            let mut slept = Duration::ZERO;
            let result = bind_mixed(17890, || Ok(()), || {
                calls += 1;
                if calls <= failures { Err((proto, std::io::Error::from_raw_os_error(code))) }
                else { Ok(()) }
            }, |d| slept += d);
            ensure!(calls == expected && result.is_ok() == (calls > failures));
            ensure!(slept <= Duration::from_millis(1250));
            if let Err(err) = result {
                ensure!(err.to_string().starts_with(proto));
                ensure!(err.to_string().contains(match code {
                    10048 => "仍被占用", 10013 => "系统拒绝绑定", _ => "不可用"
                }));
            }
        }
    }
    let cancelled = Cell::new(false);
    let mut calls = 0;
    let result: Result<()> = bind_mixed(17890, || {
        ensure!(!cancelled.get(), "cancelled");
        Ok(())
    }, || {
        calls += 1;
        Err(("TCP", std::io::Error::from_raw_os_error(10048)))
    }, |_| cancelled.set(true));
    ensure!(calls == 1 && result.is_err_and(|e| e.to_string() == "cancelled"));
    release::offline_check()
}

pub struct Engine {
    pub api_port: u16,
    pub secret: String,
    process: ManagedChild,
    mixed: u16,
    tun: bool,
    tun_guid: Option<String>,
    tun_luid: Option<u64>,
}

// Require JSON objects at both levels. Serde's ordinary struct visitor can
// accept positional arrays, which are not /configs responses.
fn tun_enabled(body: &[u8]) -> Result<bool> {
    use serde::{de, Deserialize, Deserializer};
    struct Object<T>(T);
    impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Visitor<T>(std::marker::PhantomData<T>);
            impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Visitor<T> {
                type Value = Object<T>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object")
                }
                fn visit_map<A: de::MapAccess<'de>>(
                    self,
                    map: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
                }
            }
            d.deserialize_map(Visitor(std::marker::PhantomData))
        }
    }
    #[derive(Deserialize)]
    struct Config {
        tun: Object<Tun>,
    }
    #[derive(Deserialize)]
    struct Tun {
        enable: bool,
    }
    let Object(Config { tun: Object(tun) }) =
        serde_json::from_slice(body).map_err(|_| anyhow!("未能读取内核 TUN 状态"))?;
    Ok(tun.enable)
}

// A gap breaks a streak, but never makes a previously enabled TUN safe to retry.
pub(crate) const TUN_CONFIRMED_OFF: &str = "TUN 未生效。等待就绪超时，内核连续报告 TUN 已关闭。";
#[derive(Default)]
struct TunProbe {
    previous: Option<bool>,
    ever_enabled: bool,
    confirmed_off: bool,
}
impl TunProbe {
    fn gap(&mut self) {
        self.previous = None;
        self.confirmed_off = false;
    }
    fn expired(&self) -> anyhow::Error {
        if self.ever_enabled {
            anyhow!("内核 TUN 状态未稳定，未自动重试。")
        } else if self.confirmed_off {
            anyhow!(TUN_CONFIRMED_OFF)
        } else {
            anyhow!("未能从本机控制器确认 TUN 状态，已停止本次启动")
        }
    }
    fn ready(&mut self, observation: Result<bool>, expired: bool) -> Result<bool> {
        let current = observation.ok();
        let repeated = self.previous == current;
        self.previous = current;
        self.confirmed_off = repeated && current == Some(false);
        self.ever_enabled |= current == Some(true);
        match current {
            Some(true) if repeated => Ok(true),
            _ if !expired => Ok(false),
            _ => Err(self.expired()),
        }
    }
}

#[cfg(test)]
#[test]
fn missing_or_invalid_tun_flag_is_never_a_retry_signal() {
    assert!(tun_enabled(br#"{"mode":"rule","tun":{"enable":true,"device":"River"}}"#).unwrap());
    assert!(!tun_enabled(br#"{"tun":{"enable":false}}"#).unwrap());
    for body in [
        "{}",
        "null",
        r#"{"tun":null}"#,
        r#"{"tun":{}}"#,
        r#"{"tun":{"enable":null}}"#,
        r#"{"tun":{"enable":"false"}}"#,
        r#"{"tun":{"enable":0}}"#,
        r#"{"tun":[false]}"#,
        r#"[{"enable":false}]"#,
        r#"{"tun":{"enable":true,"enable":false}}"#,
        r#"{"tun":{"enable":false},"tun":{"enable":false}}"#,
        r#"{"tun":{"enable":false}} private-marker"#,
    ] {
        let mut probe = TunProbe::default();
        assert!(!probe.ready(Ok(false), false).unwrap());
        let bad = tun_enabled(body.as_bytes());
        assert_eq!(
            bad.as_ref().unwrap_err().to_string(),
            "未能读取内核 TUN 状态"
        );
        assert!(!probe.ready(bad, false).unwrap());
        assert!(probe
            .ready(Ok(false), true)
            .unwrap_err()
            .to_string()
            .contains("未能从本机控制器"));
    }
}

#[cfg(test)]
#[test]
fn unambiguous_retry_signal_is_distinct_from_the_legacy_multi_cause_error() {
    let mut probe = TunProbe::default();
    assert!(!probe.ready(Ok(false), false).unwrap());
    let rejection = probe.ready(Ok(false), true).unwrap_err().to_string();
    assert_ne!(rejection, "TUN 未生效，已停止内核。请关闭 TUN 后重试");
    assert!(rejection.contains("连续") && rejection.contains("关闭"));
}
#[cfg(test)]
#[test]
fn tun_readiness_requires_consecutive_successes_and_redacts_errors() {
    let mut probe = TunProbe::default();
    assert!(!probe.ready(Err(anyhow!("private-marker")), false).unwrap());
    assert!(!probe.ready(Ok(false), false).unwrap());
    assert!(!probe.ready(Ok(true), false).unwrap());
    assert!(!probe.ready(Err(anyhow!("private-marker")), false).unwrap());
    assert!(!probe.ready(Ok(true), false).unwrap());
    assert!(probe.ready(Ok(true), true).unwrap());
    let failed = probe
        .ready(Err(anyhow!("private-marker")), true)
        .unwrap_err()
        .to_string();
    assert!(!failed.contains("private-marker"));
    assert!(failed.contains("未稳定"));
    assert!(!probe.ready(Ok(false), false).unwrap());
    assert!(probe
        .ready(Ok(false), true)
        .unwrap_err()
        .to_string()
        .contains("未稳定"));
}
#[cfg(test)]
#[test]
fn cancelled_start_cannot_reach_filesystem_or_process_launch() {
    let err = Engine::from_config(Path::new(""), Path::new(""), Value::Null, 0, true, || {
        Err(anyhow!("cancelled"))
    })
    .err()
    .unwrap();
    assert_eq!(err.to_string(), "cancelled");
}
impl Engine {
    #[allow(dead_code)]
    pub fn start(exe: &Path, dir: &Path, yaml: &str, port: u16, tun: bool) -> Result<Self> {
        Self::from_config_with_lan(exe, dir, normalize(yaml)?, port, tun, None, || Ok(()))
    }

    /// A LAN password opens the mixed port to the network. None keeps it on loopback.
    pub fn start_local(
        exe: &Path,
        dir: &Path,
        yaml: &str,
        port: u16,
        lan_password: Option<&str>,
    ) -> Result<Self> {
        Self::from_config_with_lan(exe, dir, normalize(yaml)?, port, false, lan_password, || Ok(()))
    }

    pub(crate) fn from_config(
        exe: &Path,
        dir: &Path,
        cfg: Value,
        port: u16,
        tun: bool,
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        Self::from_config_with_lan(exe, dir, cfg, port, tun, None, check)
    }

    fn from_config_with_lan(
        exe: &Path,
        dir: &Path,
        cfg: Value,
        port: u16,
        tun: bool,
        lan_password: Option<&str>,
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        let lan_password = lan_password.filter(|_| !tun);
        let lan = lan_password.is_some();
        ensure!(
            exe.is_file() && exe.is_absolute(),
            "请选择本机 Mihomo 内核可执行文件"
        );
        ensure!(dir.is_absolute(), "内核数据目录应为绝对路径");
        ensure!(port > 0, "混合端口不能为 0");
        std::fs::create_dir_all(dir).context("无法创建内核专用目录")?;
        let bind_ip = if lan { Ipv4Addr::UNSPECIFIED } else { LOCAL };
        let (tcp, udp) = bind_mixed(port, &check, || {
            let tcp = TcpListener::bind((bind_ip, port)).map_err(|e| ("TCP", e))?;
            let udp = UdpSocket::bind((bind_ip, port)).map_err(|e| ("UDP", e))?;
            Ok((tcp, udp))
        }, thread::sleep)?;
        let control = TcpListener::bind((LOCAL, 0)).context("无法分配本机控制器端口")?;
        let api_port = control.local_addr()?.port();
        let secret = random_secret()?;
        let config = std::sync::Arc::new(encode_config_with(
            cfg,
            port,
            api_port,
            &secret,
            tun,
            lan_password,
        )?);
        check()?;
        {
            let mut validator = ManagedChild::spawn(exe, dir, config.clone(), true)?;
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                check()?;
                if let Some(status) = validator.child.try_wait()? {
                    ensure!(
                        status.success(),
                        "Mihomo 校验未通过，请检查节点、规则引用和 GeoIP / GeoSite 数据文件"
                    );
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "Mihomo 校验超时，请检查地理数据库是否可用"
                );
                thread::sleep(Duration::from_millis(35));
            }
        }
        let api = crate::api::Api::new(api_port, &secret)?;
        if tun {
            ensure!(
                adapter_up("Meta")? != Some(true),
                "检测到原版 TUN 已开启，已取消启动"
            );
            ensure!(
                adapter_up(TUN_DEVICE)?.is_none(),
                "已存在同名 River 网络适配器，为避免冲突已取消启动"
            );
        }
        check()?;
        drop((tcp, udp, control));
        let process = ManagedChild::spawn(exe, dir, config, false)?;
        let mut core = Self {
            api_port,
            secret,
            process,
            mixed: port,
            tun,
            tun_guid: None,
            tun_luid: None,
        };
        let deadline = Instant::now() + Duration::from_secs(18);
        let within_budget = || -> Result<()> {
            ensure!(
                Instant::now() < deadline,
                "内核启动超时，请检查端口和配置提供者的可用性"
            );
            Ok(())
        };
        loop {
            check()?;
            within_budget()?;
            check_launch_process(core.process.child.try_wait(), "Mihomo 启动后退出")?;
            let listeners = match owns_ports_with_lan(core.process.child.id(), port, api_port, lan) {
                // Before ownership is established, keep waiting without contacting
                // the controller. Never conflate an unreadable table with a new PID.
                Err(e) if e.is::<PortTableChanging>() && Instant::now() < deadline => false,
                result => result?,
            };
            within_budget()?;
            if listeners && api.version().is_ok() {
                within_budget()?;
                if tun {
                    readiness::wait(&mut core, &check)?;
                }
                check()?;
                return Ok(core);
            }
            within_budget()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(Duration::from_millis(80).min(remaining));
        }
    }

    pub fn wait_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.process.child.as_raw_handle()
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.process.child.try_wait(), Ok(None))
    }
    #[allow(dead_code)]
    pub(crate) fn mixed_port(&self) -> u16 {
        self.mixed
    }

    pub(crate) fn prepare_reload_with(
        &self,
        exe: &Path,
        dir: &Path,
        yaml: &str,
        lan_password: Option<&str>,
    ) -> Result<String> {
        ensure!(!self.tun, "TUN 模式暂不支持热重载，请先停止 TUN");
        ensure!(
            exe.is_file() && exe.is_absolute(),
            "请选择本机 Mihomo 内核可执行文件"
        );
        ensure!(dir.is_absolute(), "内核数据目录应为绝对路径");
        std::fs::create_dir_all(dir).context("无法创建内核专用目录")?;
        let cfg = normalize(yaml)?;
        let encoded = encode_config_with(
            cfg,
            self.mixed,
            self.api_port,
            &self.secret,
            false,
            lan_password,
        )?;
        let config = std::sync::Arc::new(encoded.clone());
        let mut validator = ManagedChild::spawn(exe, dir, config, true)?;
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = validator.child.try_wait()? {
                ensure!(
                    status.success(),
                    "Mihomo 校验未通过，请检查节点、规则引用和 GeoIP / GeoSite 数据文件"
                );
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "Mihomo 校验超时，请检查地理数据库是否可用"
            );
            thread::sleep(Duration::from_millis(35));
        }
        Ok(encoded)
    }

    #[allow(dead_code)]
    pub(crate) fn prepare_tun_reload(&self, exe: &Path, dir: &Path, cfg: Value) -> Result<String> {
        ensure!(self.tun, "当前会话不是 TUN 模式");
        ensure!(
            exe.is_file() && exe.is_absolute(),
            "请选择本机 Mihomo 内核可执行文件"
        );
        ensure!(dir.is_absolute(), "内核数据目录应为绝对路径");
        std::fs::create_dir_all(dir).context("无法创建内核专用目录")?;
        let encoded =
            encode_config_with(cfg, self.mixed, self.api_port, &self.secret, true, None)?;
        let config = std::sync::Arc::new(encoded.clone());
        let mut validator = ManagedChild::spawn(exe, dir, config, true)?;
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = validator.child.try_wait()? {
                ensure!(
                    status.success(),
                    "Mihomo 校验未通过，请检查节点、规则引用和 GeoIP / GeoSite 数据文件"
                );
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "Mihomo 校验超时，请检查地理数据库是否可用"
            );
            thread::sleep(Duration::from_millis(35));
        }
        Ok(encoded)
    }

    fn config_request(&self, method: &str, body: Option<&[u8]>) -> Result<Vec<u8>> {
        let (status, data) = crate::loopback::request(
            self.api_port,
            &self.secret,
            method,
            "/configs",
            body,
            32 * 1024 * 1024,
            Duration::from_millis(1200),
        )?;
        ensure!((200..300).contains(&status), "本地内核配置请求失败");
        Ok(data)
    }
    fn tun_active(&self) -> Result<bool> {
        tun_enabled(&self.config_request("GET", None)?)
    }
}

impl Engine {
    // Both the normal stop path and unwinding use the same single-shot release barrier.
    // ManagedChild remains alive for the entire barrier and only then gets dropped.
    pub(crate) fn release_tun(&mut self) -> Result<()> {
        if !std::mem::take(&mut self.tun) {
            return Ok(());
        }
        release::shutdown(self)
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.release_tun();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
allow-lan: true
port: 7891
socks-port: 9900
mixed-port: 7777
external-controller: 0.0.0.0:9999
external-controller-tls: 0.0.0.0:9998
external-controller-pipe: arbitrary
external-ui: dashboard
secret: imported
tunnels: ["tcp,0.0.0.0:2000,127.0.0.1:22,DIRECT"]
listeners: [{type: http, port: 9000}]
dns: {enable: true, listen: "0.0.0.0:53"}
tun: {enable: true, device: ignored, auto-route: true, strict-route: false}
geox-url: {geoip: "http://localhost:8000/mock"}
post-up: ignored
proxies: [{name: 节点选择, type: direct}]
"#;

    #[test]
    fn imported_settings_cannot_control_listeners() {
        let cfg: Value =
            serde_yaml::from_str(&prepare(SAMPLE, 17968, 45678, "fresh", false).unwrap()).unwrap();
        for key in [
            "port",
            "socks-port",
            "external-controller-tls",
            "external-controller-pipe",
            "external-ui",
            "listeners",
            "tunnels",
            "geox-url",
            "post-up",
        ] {
            assert!(cfg.get(key).is_none(), "{key}");
        }
        assert!(cfg["dns"].get("listen").is_none());
        assert_eq!(cfg["tun"]["enable"], false);
        assert!(cfg["tun"].get("strict-route").is_none());
        assert_eq!(cfg["allow-lan"], false);
        assert_eq!(cfg["mixed-port"], 17968);
        assert_eq!(cfg["external-controller"], "127.0.0.1:45678");
        assert_eq!(cfg["secret"], "fresh");
        assert_eq!(cfg["proxy-groups"][0]["name"], "节点选择·");
        assert_eq!(cfg["rules"][0], "MATCH,节点选择·");
    }

    #[test]
    fn lan_listener_always_requires_a_generated_password() {
        let source = format!("{SAMPLE}authentication: ['guest:guest']\nskip-auth-prefixes: ['0.0.0.0/0']\n");
        let build = |tun, lan| -> Result<Value> {
            let text = encode_config_with(normalize(&source)?, 17890, 44444, "fresh", tun, lan)?;
            Ok(serde_yaml::from_str(&text)?)
        };
        let password = random_lan_password().unwrap();
        assert!(valid_lan_password(&password));
        assert_ne!(password, random_lan_password().unwrap());
        let open = build(false, Some(&password)).unwrap();
        assert_eq!(open["allow-lan"], true);
        assert_eq!(open["bind-address"], "*");
        assert_eq!(open["external-controller"], "127.0.0.1:44444");
        assert_eq!(
            open["authentication"],
            Value::Sequence(vec![Value::from(format!("river:{password}"))])
        );
        assert_eq!(
            open["skip-auth-prefixes"],
            Value::Sequence(vec![Value::from("127.0.0.1/8"), Value::from("::1/128")])
        );
        for bad in ["", "short", "river:password!!", "0000000000000000"] {
            let error = build(false, Some(bad)).unwrap_err().to_string();
            assert!(error.contains("密码无效"));
        }
        // Loopback and TUN sessions keep serving the system proxy without credentials.
        for local in [build(false, None).unwrap(), build(true, Some(&password)).unwrap()] {
            assert_eq!(local["allow-lan"], false);
            assert_eq!(local["bind-address"], "127.0.0.1");
            assert!(local.get("authentication").is_none());
            assert!(local.get("skip-auth-prefixes").is_none());
        }
    }

    #[test]
    fn explicit_tun_uses_private_preset() {
        let cfg: Value =
            serde_yaml::from_str(&prepare(SAMPLE, 17890, 44444, "fresh", true).unwrap()).unwrap();
        assert_eq!(cfg["tun"]["enable"], true);
        assert_eq!(cfg["tun"]["device"], "River");
        assert_eq!(cfg["tun"]["auto-route"], true);
        assert_eq!(cfg["tun"]["strict-route"], true);
        assert_eq!(cfg["tun"]["auto-detect-interface"], true);
        assert_eq!(cfg["tun"]["stack"], "mixed");
        assert_eq!(
            cfg["tun"]["dns-hijack"],
            Value::Sequence(vec![Value::from("any:53")])
        );
        assert_eq!(cfg["allow-lan"], false);
        assert_eq!(cfg["bind-address"], "127.0.0.1");
        assert_eq!(cfg["external-controller"], "127.0.0.1:44444");
        assert_eq!(cfg["dns"]["enable"], true);
    }

    #[test]
    fn refuse_bad_inputs_without_echoing_secrets() {
        for s in [
            "proxies: [",
            "not YAML",
            "{}",
            "dns: on",
            "proxies: [a]",
            "rules: other",
            "rules: [x]\nrule-providers: {p: {type: file, path: secrets}}",
            "proxy-providers: {p: {type: http, url: 'file:///user/private'}}",
            "proxy-providers: {p: {type: http, url: 'https://localhost/private'}}\nrules: x",
        ] {
            let err = validate(s).unwrap_err().to_string();
            assert!(!err.contains("private") && !err.contains("secrets"));
        }
    }

    #[test]
    fn providers_are_isolated_and_merge_keys_work() {
        let cfg = normalize(
            r#"
defaults: &defaults {type: http, path: ../../outside, interval: 3600}
proxy-providers:
  remote:
    <<: *defaults
    url: https://example.invalid/sub
"#,
        )
        .unwrap();
        assert!(cfg["proxy-providers"]["remote"].get("path").is_none());
        assert_eq!(cfg["proxy-providers"]["remote"]["interval"], 3600);
        assert_eq!(cfg["proxy-groups"][0]["use"][0], "remote");
        assert_eq!(cfg["rules"][0], "MATCH,节点选择");
        validate("rules: ['MATCH,DIRECT']").unwrap();
    }

    #[test]
    fn ports_belong_to_the_right_process() {
        let a = TcpListener::bind((LOCAL, 0)).unwrap();
        let b = TcpListener::bind((LOCAL, 0)).unwrap();
        let x = a.local_addr().unwrap().port();
        let y = b.local_addr().unwrap().port();
        assert!(owns_ports(std::process::id(), x, y).unwrap());
        assert!(!owns_ports(0, x, y).unwrap());
        assert_ne!(random_secret().unwrap(), random_secret().unwrap());
    }

    #[test]
    fn missing_adapter_is_not_reported_as_ready() {
        assert_eq!(adapter_up("River-Dummy-4CA7B67C558B").unwrap(), None);
    }
}
