//! Minimal, typed interface to a demand-start Windows service. Only the service
//! knows the privileged controller secret. No command line, raw HTTP method,
//! file name, arbitrary URL, or replacement config is accepted over the pipe.
use crate::{
    api::{Api, Group, Rule, Traffic},
    engine::Engine,
    signal::Signal,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    ptr::{null, null_mut},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{Services::*, Threading::INFINITE},
};

mod access;
pub(crate) mod guard;
#[allow(dead_code)]
mod host;
mod pipe;
mod takeover;
pub(crate) use takeover::Attempt as TakeoverAttempt;
pub use access::available;
pub(crate) use grant::{
    checked_profile as checked_service_profile, validate_profile as validate_service_profile,
};
use pipe::Channel;
mod grant;
pub(crate) use grant::{current_user_sid, Security};
include!("tunnel/protocol.rs");
/// Release free heap segments once when the renderer is destroyed.
/// No timer, no forced working-set eviction.
pub(crate) fn return_idle_memory() -> bool {
    host::release_unused_heap()
}
fn exit_description(win32: u32, detail: u32) -> String {
    match ServiceStage::decode(win32, detail) {
        Some(stage) => format!("Windows {win32} / 服务 {detail}（{stage}）"),
        None if win32 == 1066 => format!("Windows {win32} / 服务 {detail}（未标明失败阶段）"),
        None => format!("Windows {win32}"),
    }
}

// Older installed services return instructions that can interrupt the active
// connection. Keep the actual cause and use the same guidance as the new host.
const LEGACY_NOT_READY: &str = "TUN 未生效，已停止内核。请关闭 TUN 后重试";
const LEGACY_NO_LINK: &str = "River 网络适配器未就绪，已停止内核。请检查 TUN 权限或关闭 TUN 后重试";
const LINK_NOT_CONFIRMED: &str =
    "旧服务未确认 River 网卡可用，也可能是内核提前退出。未自动重试，请在设置中检查 TUN 状态。";
const AMBIGUOUS_START: &str =
    "旧服务未确认 TUN 就绪。网卡、端口或内核状态可能已变化，未自动重试。请在设置中检查 TUN 状态。";
pub(crate) const SERVICE_REQUIRED: &str =
    "未找到 RiverTun。便携版只能使用已授权的服务启动 TUN。普通代理可独立运行。";
fn start_rejection(message: &str) -> &str {
    match message {
        LEGACY_NOT_READY => AMBIGUOUS_START,
        LEGACY_NO_LINK => LINK_NOT_CONFIRMED,
        "配置或端口与授权不符。请在「设置」中重新授权当前配置。" => {
            GRANT_MISMATCH
        }
        "原版 TUN 正在工作，请先关闭它" => META_IN_USE,
        other => other,
    }
}

// The settings panel retains only fixed local text. Never retain arbitrary
// service replies, YAML errors, file names, subscription data or node names.
#[derive(Clone, Copy)]
pub(crate) struct TunIssue {
    pub label: &'static str,
    pub hint: &'static str,
    pub evidence: Option<crate::engine::StartEvidence>,
    pub exit_code: Option<u32>,
    service_codes: Option<(u32, u32)>,
    after_ready: Option<Loss>,
}
impl TunIssue {
    pub(crate) fn codes(&self) -> String {
        if let Some(loss) = self.after_ready {
            format!(" · {}", loss.message())
        } else if let Some(code) = self.exit_code {
            format!(" · 内核退出码 {code}")
        } else if let Some((system, detail)) = self.service_codes {
            format!(" · {}", exit_description(system, detail))
        } else {
            String::new()
        }
    }
}
fn bounded_code(digits: &str) -> Option<u32> {
    (digits.len() <= 10 && digits.bytes().all(|d| d.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}
fn launch_exit_code(message: &str) -> Option<u32> {
    let (stage, digits) = message.strip_suffix('）')?.rsplit_once("（内核退出码 ")?;
    if !matches!(stage, "等待 TUN 就绪时内核提前退出" | "Mihomo 启动后退出")
    {
        return None;
    }
    bounded_code(digits)
}
fn service_codes(message: &str) -> Option<(u32, u32)> {
    for prefix in ["Windows 未能启动 TUN 服务（", "账户无权使用 RiverTun 服务（"] {
        if let Some(digits) = message.strip_prefix(prefix) {
            return Some((bounded_code(digits.strip_suffix('）')?)?, 0));
        }
    }
    if !["TUN 连接服务失败，", "TUN 发送配置失败，", "TUN 等待就绪失败，"]
        .iter()
        .any(|prefix| message.starts_with(prefix))
    {
        return None;
    }
    let (_, suffix) = message.rsplit_once("。RiverTun 已停止，")?;
    let codes = suffix.strip_prefix("Windows ")?;
    let (system, detail) = match codes.split_once(" / 服务 ") {
        Some((system, rest)) => (bounded_code(system)?, bounded_code(rest.split_once('（')?.0)?),
        None => (bounded_code(codes)?, 0),
    };
    // Reconstruct the entire suffix from numbers and our own stage names.
    (exit_description(system, detail) == suffix).then_some((system, detail))
}
// Classify only exact, locally generated combinations. Never copy arbitrary
// service text into the history or confuse a cleanup code with this failure.
fn after_ready_issue(message: &str) -> Option<TunIssue> {
    let text = message.strip_suffix("，未能完成启动。")?;
    let (stage, detail) = text.split_once('时')?;
    let (label, hint) = match stage {
        "读取内核版本" => ("TUN 就绪后中断 · 内核版本", "服务已回复就绪，读取内核版本时中断。"),
        "读取路由模式" => ("TUN 就绪后中断 · 路由模式", "服务已回复就绪，读取路由模式时中断。"),
        "读取策略组" => ("TUN 就绪后中断 · 策略组", "服务已回复就绪，读取策略组时中断。"),
        "读取切换后的策略组" => ("TUN 就绪后中断 · 切换后的策略组", "服务已回复就绪，读取切换后的策略组时中断。"),
        "恢复节点选择" => ("TUN 就绪后中断 · 恢复节点选择", "服务已回复就绪，恢复节点选择时中断。"),
        _ => return None,
    };
    let loss = [Loss::Read, Loss::Write, Loss::Timeout, Loss::InvalidReply]
        .into_iter()
        .find(|v| v.message() == detail)?;
    Some(TunIssue {
        label, hint, evidence: None, exit_code: None, service_codes: None, after_ready: Some(loss),
    })
}

pub(crate) fn issue_summary(message: &str) -> TunIssue {
    if let Some(issue) = after_ready_issue(message) {
        return issue;
    }
    let (message, evidence) = crate::engine::StartEvidence::split(message);
    let final_cause = message
        .strip_prefix("首次启动 TUN 未生效，重试失败。")
        .or_else(|| {
            message
                .strip_prefix(crate::engine::TUN_CONFIRMED_OFF)?
                .strip_prefix(" 已取消重试。")
        })
        .unwrap_or(message);
    let (label, hint) = match start_rejection(final_cause) {
        SERVICE_REQUIRED => ("TUN 未启动 · 缺少服务", SERVICE_REQUIRED),
        "启动前未找到所选内核。" => (
            "TUN 未启动 · 缺少内核",
            "未找到 Mihomo，请在设置中选择内核文件。",
        ),
        crate::enhance::SCRIPT_DISABLED => (
            "TUN 未启动 · 旧脚本已停用",
            crate::enhance::SCRIPT_DISABLED,
        ),
        "生成配置失败，尚未请求启动服务。" => (
            "TUN 未启动 · 生成配置失败",
            "生成配置失败，尚未请求启动服务。请检查当前配置和扩展。",
        ),
        "按需服务使用已授权的独立内核，请在设置中恢复随附内核" => (
            "TUN 未启动 · 内核选择不符",
            "按需服务使用已授权的独立内核，请在设置中恢复随附内核。",
        ),
        m if m.starts_with("读取内核版本时") || m.starts_with("读取路由模式时") => (
            "TUN 未启动 · 读取状态中断",
            "确认内核版本或路由模式时与服务失去连接。",
        ),
        META_IN_USE | "检测到原版 TUN 已开启，已取消启动" => (
            "TUN 未启动 · Meta 在用",
            "启动时 Meta 已开启，River 保留了已有连接。",
        ),
        GRANT_MISMATCH => (
            "TUN 未启动 · 授权不符",
            "服务拒绝了配置或端口。请核对授权时使用的配置和混合端口。",
        ),
        AMBIGUOUS_START => ("TUN 未启动 · 旧服务未确认", AMBIGUOUS_START),
        LINK_NOT_CONFIRMED => ("TUN 未启动 · 网卡未就绪", LINK_NOT_CONFIRMED),
        guard::ALIAS_LEFT => ("TUN 未启动 · 网卡尚未释放", guard::ALIAS_LEFT),
        guard::ROW_LEFT => ("TUN 未启动 · 仅剩未连接的接口记录", guard::ROW_LEFT),
        guard::LINGER_ROW => (
            "启动前等待 120 秒 · 上次退出 1109 · 仅接口记录仍在 · 本轮未请求服务",
            guard::LINGER_ROW,
        ),
        guard::LINGER_ALIAS => (
            "启动前等待 120 秒 · 上次退出 1109 · 接口和设备或连接记录仍在 · 本轮未请求服务",
            guard::LINGER_ALIAS,
        ),
        guard::LINGER_RECORD => (
            "启动前等待 120 秒 · 上次退出 1109 · 设备或连接记录仍在 · 本轮未请求服务",
            guard::LINGER_RECORD,
        ),
        guard::EXIT_CHANGED => ("TUN 未启动 · 等待时服务记录已变化", guard::EXIT_CHANGED),
        guard::CHECK_LATE => ("TUN 未启动 · 最终复核超时", guard::CHECK_LATE),
        guard::CHECK_FAILED => ("TUN 未启动 · 网卡状态读取失败", "未能读取完整的 River 网卡状态。可只查网卡，不会启动服务。"),
        guard::LINK_LEFT => ("TUN 未启动 · 连接记录仍在", guard::LINK_LEFT),
        guard::DEVICE_LEFT => ("TUN 未启动 · 设备仍在", guard::DEVICE_LEFT),
        guard::GHOST_LEFT => ("TUN 未启动 · 离线设备仍在", guard::GHOST_LEFT),
        guard::ACTIVE => ("TUN 未启动 · 同名网卡已连接", guard::ACTIVE),
        guard::CHANGED => ("TUN 未启动 · 网卡身份变化", guard::CHANGED),
        guard::OTHER => ("TUN 未启动 · 归属未确认", guard::OTHER),
        "尚未确认 RiverTun 和网卡均已释放。" => (
            "TUN 未启动 · 已取消重试",
            "尚未确认服务和网卡均已释放，已取消重试。",
        ),
        "TUN 启动超时，已取消" => (
            "TUN 未启动 · 服务启动超时",
            "等待服务完成启动超时，本次启动已取消。",
        ),
        m if m.starts_with("未发现 River 网络适配器") => (
            "TUN 未启动 · 未发现网卡",
            "等待期间未发现 River 网卡，请在设置中检查 TUN 状态。",
        ),
        m if m.starts_with("River 网卡曾出现") => (
            "TUN 未启动 · 网卡消失",
            "River 网卡出现后又消失，未能确认 TUN 就绪。",
        ),
        m if m.starts_with("River 网卡已经出现") => (
            "TUN 未启动 · 网卡未连接",
            "已经发现 River 网卡，等待结束时仍未连接。",
        ),
        m if m.starts_with("River 网卡就绪过晚") => (
            "TUN 未启动 · 网卡就绪过晚",
            "River 网卡就绪过晚，未能稳定确认 TUN。",
        ),
        m if m.starts_with("等待 TUN 就绪时内核提前退出") => (
            "TUN 未启动 · 就绪检查时内核退出",
            "内核在网卡就绪检查期间提前退出。请查看运行记录。",
        ),
        m if m.starts_with("Mihomo 启动后退出") => (
            "TUN 未启动 · 内核启动后退出",
            "内核在就绪检查前提前退出。请查看运行记录。",
        ),
        "启动期间无法读取内核进程状态" => (
            "TUN 未启动 · 进程状态不明",
            "Windows 未返回内核进程状态，无法确认内核是否仍在运行。",
        ),
        m if m.starts_with("内核启动超时") => (
            "TUN 未启动 · 内核响应超时",
            "在期限内未能确认内核的监听端口和版本。",
        ),
        m if m.starts_with("TUN 启动期间内核端口归属") => (
            "TUN 未启动 · 端口归属变化",
            "启动期间无法确认内核端口归属，已停止本次启动。",
        ),
        "Windows 监听端口表持续变化，未能核实归属。" => (
            "TUN 未启动 · 端口表持续变化",
            "端口表连续扩容，未取得完整快照，无法确认归属。",
        ),
        "无法读取 Windows 监听端口信息" | "Windows 监听端口信息不完整" => (
            "TUN 未启动 · 端口表读取失败",
            "Windows 未返回完整端口表，无法确认内核监听状态。",
        ),
        "两次网卡查询结果不一致，请稍后复查" => (
            "TUN 未启动 · 网卡查询不一致",
            "网卡别名查询和接口表结果不一致，未确认网卡状态。",
        ),
        "River 网卡别名与接口表未在期限内同步。" => (
            "TUN 未启动 · 网卡登记超时",
            "等待 River 的网卡别名与接口表同步超时。",
        ),
        "River 网卡接口行未在期限内可读。" => (
            "TUN 未启动 · 接口行暂缺",
            "已解析 River 的网卡别名，但等待接口行可读超时。",
        ),
        "Windows 无法读取 TUN 状态" => (
            "TUN 未启动 · 网卡读取失败",
            "已解析网卡别名，Windows 未返回可用的接口行。",
        ),
        "Windows 无法查询 TUN 适配器" => (
            "TUN 未启动 · 别名查询失败",
            "Windows 未能解析网卡别名。",
        ),
        "无法复核网络适配器列表，暂缓操作" | "Windows 返回的接口表无法核实" => (
            "TUN 未启动 · 接口表异常",
            "无法通过接口表确认网卡状态，已停止本次启动。",
        ),
        "读取期间网卡身份已变化，请稍后复查" => (
            "TUN 未启动 · 网卡身份变化",
            "两次查询之间网卡身份发生变化，已停止本次启动。",
        ),
        "TUN 启动期间收到意外请求" | "桌面端已断开，取消 TUN 启动" => (
            "TUN 未启动 · 启动通道中断",
            "服务检测到桌面端断开或启动通道收到意外请求。",
        ),
        "TUN 握手无效" => (
            "TUN 未启动 · 握手无效",
            "未能解析服务的握手回复。",
        ),
        "TUN 服务版本不匹配" => (
            "TUN 未启动 · 服务版本不匹配",
            "客户端收到不兼容的服务回复，请核对版本。",
        ),
        m if m.starts_with("TUN 启动期间 River 网卡身份") => (
            "TUN 未启动 · 网卡身份变化",
            "River 网卡身份已变化，已停止本次启动。",
        ),
        m if m.starts_with("内核 TUN 状态未稳定") => (
            "TUN 未启动 · 状态未稳定",
            "内核曾报告开启，但状态未稳定，未自动重试。",
        ),
        m if m.starts_with("本机控制器回复超过 TUN 就绪期限") => (
            "TUN 未启动 · 控制器超时",
            "本机控制器回复超时，未能确认 TUN 就绪。",
        ),
        m if m.starts_with("上次 RiverTun 仍在退出") => (
            "TUN 未启动 · 等待退出超时",
            "上次服务未及时退出。请检查服务和网卡是否已释放。",
        ),
        m if m.starts_with("RiverTun 正在运行或启动中") => (
            "TUN 未启动 · 服务在用",
            "已有 RiverTun 会话正在运行或启动。",
        ),
        m if m.starts_with("TCP 端口 ") || m.starts_with("UDP 端口 ") => (
            "TUN 未启动 · 端口不可用",
            "混合端口不可用。请先检查端口占用。",
        ),
        m if m.starts_with("账户无权使用 RiverTun")
            || m.starts_with("Windows 未能启动 TUN 服务") =>
        {
            (
                "TUN 未启动 · 服务访问失败",
                "Windows 未能访问或启动服务，请在设置中检查 TUN 状态。",
            )
        }
        m if m.starts_with("TUN 连接服务失败")
            || m.starts_with("TUN 发送配置失败")
            || m.starts_with("TUN 等待就绪失败") =>
        {
            (
                "TUN 未启动 · 握手失败",
                "本机服务握手失败。请检查服务状态和退出记录。",
            )
        }
        m if m.starts_with(crate::engine::TUN_CONFIRMED_OFF) => (
            "TUN 未启动 · 内核报告关闭",
            "内核连续报告 TUN 已关闭。请检查网卡与服务状态。",
        ),
        m if m.starts_with("未能从本机控制器确认 TUN 状态") => (
            "TUN 未启动 · 控制器状态不明",
            "控制器没有返回可确认的 TUN 状态。",
        ),
        m if m.starts_with("Mihomo 校验") => {
            ("TUN 未启动 · 配置校验失败", "Mihomo 配置校验未通过或超时。")
        }
        m if m.starts_with("检测到其他 TUN") => (
            "TUN 未启动 · 其他 TUN 在用",
            "启动期间检测到其他 TUN，已保留现有连接。",
        ),
        m if [
            "River 网络适配器",
            "TUN 启动期间",
            "已存在同名 River",
            "同名网卡",
            "未能确认 River 网卡",
            "上次的 River 网卡",
            "River 网卡状态",
            "Windows 无法查询 TUN 适配器",
            "Windows 无法读取 TUN 状态",
            "两次网卡查询结果不一致",
            "读取期间网卡身份已变化",
            "无法复核网络适配器列表",
        ]
        .iter()
        .any(|prefix| m.starts_with(prefix)) =>
        {
            (
                "TUN 未启动 · 网卡状态不明",
                "未确认网卡或内核状态。请先检查 TUN 状态。",
            )
        }
        _ => {
            return TunIssue {
                label: "TUN 启动失败",
                hint: "启动失败原因未分类，请在设置中检查 TUN 状态。",
                evidence: None,
                exit_code: None,
                service_codes: None,
                after_ready: None,
            };
        }
    };
    TunIssue {
        label,
        hint,
        evidence,
        exit_code: launch_exit_code(final_cause),
        service_codes: service_codes(final_cause),
        after_ready: None,
    }
}

fn handshake_failure(
    step: &str,
    reason: &str,
    status: Option<&SERVICE_STATUS_PROCESS>,
) -> anyhow::Error {
    let suffix = status
        .filter(|s| s.dwCurrentState == SERVICE_STOPPED)
        .map(|s| {
            if s.dwWin32ExitCode == 0 {
                return "。RiverTun 已停止，未记录异常退出代码".to_owned();
            }
            format!(
                "。RiverTun 已停止，{}",
                exit_description(s.dwWin32ExitCode, s.dwServiceSpecificExitCode)
            )
        })
        .unwrap_or_default();
    anyhow::anyhow!("TUN {step}失败，{reason}{suffix}")
}

fn handshake_io(step: &str, error: anyhow::Error, svc: &access::Sc) -> anyhow::Error {
    // Keep launch errors independent of the reason for any older service stop.
    let status = svc.status().ok();
    handshake_failure(step, &error.to_string(), status.as_ref())
}

fn stop_reply(reply: Reply) -> Result<()> {
    ensure!(matches!(reply, Reply::Done), "TUN 服务未确认停止");
    Ok(())
}

// Fixed categories only. Preserve the first error across writer, reader and
// shutdown races without retaining any actual request or reply data.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    Read,
    Write,
    Timeout,
    InvalidReply,
}
impl Loss {
    fn message(self) -> &'static str {
        match self {
            Self::Read => "TUN 服务通道已断开",
            Self::Write => "向 TUN 服务写入请求失败",
            Self::Timeout => "等待 TUN 服务回复超时",
            Self::InvalidReply => "TUN 服务返回了无法解析的回复",
        }
    }
}
#[derive(Default)]
struct FirstLoss(std::sync::OnceLock<Loss>);
impl FirstLoss {
    fn record(&self, cause: Loss) -> &'static str {
        self.0.get_or_init(|| cause).message()
    }
    fn message(&self) -> &'static str {
        self.0.get().copied().unwrap_or(Loss::Read).message()
    }
}

/// The pipe reader blocks in Windows until a reply or an actual disconnect.
/// Only one request may be outstanding. A timeout permanently closes the session,
/// so a late reply can never be interpreted as a different response.
pub struct Session {
    pipe: Arc<Channel>,
    start_budget: takeover::Budget,
    receiver: Mutex<mpsc::Receiver<Reply>>,
    pub ended: Arc<Signal>,
    quit: Arc<Signal>,
    loss: Arc<FirstLoss>,
    pub caps: ServiceCaps,
    // Cancellation can also mean failed IO. Only a Stop/Done exchange is confirmation.
    stop_result: std::sync::OnceLock<std::result::Result<(), String>>,
    reader: Option<thread::JoinHandle<()>>,
}
// V1 binds the exact bytes. Keep this function pure for offline compatibility
// checks. No protocol negotiation is sent to an already installed service.
fn start_frame(yaml: &str, port: u16) -> Vec<u8> {
    let mut raw = Vec::with_capacity(yaml.len() + 2);
    raw.extend(port.to_le_bytes());
    raw.extend(yaml.as_bytes());
    raw
}

fn takeover_authorized(grant: &grant::Grant, user: &str, yaml: &str, port: u16) -> Result<()> {
    ensure!(grant.owner == user, "RiverTun 未授权当前账户。");
    ensure!(grant.port == port, "RiverTun 未授权当前端口。");
    ensure!(!yaml.is_empty() && yaml.len() <= MAX_PROFILE, "配置大小超出服务限制。");
    // Check the exact bytes destined for start_frame, before parsing or normalizing.
    ensure!(grant.accepts(port, yaml.as_bytes()), "无法确认当前配置已获 RiverTun 授权。");
    validate_service_profile(yaml).map_err(|_| anyhow::anyhow!("当前配置未通过 RiverTun 服务校验。"))
}

/// Read-only eligibility check while Meta is still active. Passing this neither
/// starts RiverTun nor replaces the checks made by Session::start and the host.
pub(crate) fn takeover_preflight(yaml: &str, port: u16) -> Result<()> {
    let grant = grant::Grant::read().map_err(|_| anyhow::anyhow!("无法读取有效的 RiverTun 授权。"))?;
    let user = grant::identity().map_err(|_| anyhow::anyhow!("无法确认当前 Windows 账户。"))?;
    takeover_authorized(&grant, &user, yaml, port)?;
    let svc = access::Sc::service(SERVICE_START | SERVICE_QUERY_STATUS)
        .map_err(|_| anyhow::anyhow!("无法确认 RiverTun 查询和启动权限。"))?
        .context("未找到 RiverTun 服务。")?;
    guard::takeover_check(&svc, false)
}

/// Require evidence of a stopped, existing service and a retired adapter
/// before the caller considers restoring Meta. No service control or IPC.
pub(crate) fn takeover_released(attempt: TakeoverAttempt) -> Result<()> {
    let svc = access::Sc::service(SERVICE_QUERY_STATUS)
        .map_err(|_| anyhow::anyhow!("无法查询 RiverTun 服务。"))?
        .context("未找到 RiverTun 服务。")?;
    use TakeoverAttempt::*;
    match attempt {
        Idle => {}
        Submitted => guard::takeover_wait_unconnected(&svc, None)?,
        Observed(pid) => guard::takeover_wait_unconnected(&svc, Some(pid))?,
        Connected(pid) => guard::takeover_wait_stopped(&svc, pid)?,
        Changed => bail!("RiverTun 服务进程已变化。"),
    }
    guard::takeover_check(&svc, true)
}

pub(crate) fn takeover_running(attempt: TakeoverAttempt) -> Result<()> {
    let svc = access::Sc::service(SERVICE_QUERY_STATUS)?.context(SERVICE_REQUIRED)?;
    let status = svc.status()?;
    ensure!(attempt.running(status.dwCurrentState, status.dwProcessId), "RiverTun 进程或状态已变化。");
    Ok(())
}

pub(crate) fn takeover_adapter_clear() -> Result<()> {
    let svc = access::Sc::service(SERVICE_QUERY_STATUS)?.context(SERVICE_REQUIRED)?;
    guard::takeover_check(&svc, false)
}

/// Last quick fence after the peer's potentially slow replies. Never initiate
/// a transition while the local service is running or changing state.
pub(crate) fn takeover_idle() -> Result<()> {
    let svc = access::Sc::service(SERVICE_QUERY_STATUS)?.context(SERVICE_REQUIRED)?;
    ensure!(svc.status()?.dwCurrentState == SERVICE_STOPPED, "RiverTun 服务状态已变化。");
    Ok(())
}

impl Session {
    fn start(yaml: &str, port: u16, check: &guard::LaunchCheck) -> Result<Arc<Self>> {
        Self::launch(yaml, port, check, None)
    }
    fn launch(
        yaml: &str,
        port: u16,
        check: &guard::LaunchCheck,
        mut attempt: Option<&mut TakeoverAttempt>,
    ) -> Result<Arc<Self>> {
        let start_budget = takeover::Budget::new(attempt.is_some(), Instant::now());
        let deadline = start_budget.pending();
        ensure!(
            !yaml.is_empty() && yaml.len() <= MAX_PROFILE,
            "配置大小超出服务限制"
        );
        let svc = access::Sc::service(SERVICE_START | SERVICE_QUERY_STATUS)?
            .context(SERVICE_REQUIRED)?;
        let token = crate::engine::random_secret()?;
        let nonce = wide(&token);
        let args = [nonce.as_ptr()];
        // Leave the complete two-second observation window available before
        // entering the atomic final preflight and SCM submission.
        if let Some(end) = deadline {
            ensure!(end.saturating_duration_since(Instant::now()) > Duration::from_secs(2),
                "接管服务预检已超时。");
        }
        // The last bounded read inside service_window checks Meta followed by
        // the full SCM tuple. Keep the commit directly adjacent to submission.
        check.preflight(|| guard::before_service_start(&svc, check))?;
        let ok = unsafe { StartServiceW(svc.0, 1, args.as_ptr()) };
        ensure!(
            ok != 0,
            "Windows 未能启动 TUN 服务（{}）",
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or_default()
        );
        if let Some(slot) = attempt.as_deref_mut() {
            *slot = TakeoverAttempt::Submitted;
        }
        let limit = Instant::now() + Duration::from_secs(12);
        let limit = deadline.map_or(limit, |end| end.min(limit));
        let mut last_connect = None;
        let channel = loop {
            if deadline.is_some() {
                ensure!(!check.closed() && Instant::now() < limit, "已取消接管或等待服务超时。");
            }
            let status = svc.status()?;
            if status.dwCurrentState == SERVICE_STOPPED {
                return Err(handshake_failure(
                    "连接服务",
                    last_connect.as_deref().unwrap_or("尚未建立本机通道"),
                    Some(&status),
                ));
            }
            if status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0 {
                if let Some(slot) = attempt.as_deref_mut() {
                    slot.observe(status.dwProcessId)?;
                }
                match Channel::client(&token, status.dwProcessId) {
                    Ok(c) => {
                        if let Some(slot) = attempt.as_deref_mut() {
                            *slot = TakeoverAttempt::Connected(status.dwProcessId);
                        }
                        break c;
                    }
                    Err(e) => last_connect = Some(e.to_string()),
                }
            }
            if Instant::now() >= limit {
                return Err(handshake_failure(
                    "连接服务",
                    last_connect.as_deref().unwrap_or("等待服务就绪超时"),
                    None,
                ));
            }
            thread::sleep(Duration::from_millis(50))
        };
        if deadline.is_some() {
            ensure!(!check.closed(), guard::Cancelled);
            guard::check_meta()?;
        }
        let raw = start_frame(yaml, port);
        channel
            .write_until(&raw, &[], deadline)
            .map_err(|e| handshake_io("发送配置", e, &svc))?;
        drop(raw);
        let handshake = channel
            .read_until(8192, &[], 45000, deadline)
            .map_err(|e| handshake_io("等待就绪", e, &svc))?;
        let caps = match serde_json::from_slice::<Reply>(&handshake).context("TUN 握手无效")? {
            Reply::Ready => ServiceCaps::default(),
            Reply::ReadyV2(caps) => caps,
            Reply::Failure(message) => {
                let _ = channel.write_until(b"ack", &[], deadline);
                bail!("{}", start_rejection(&message))
            }
            _ => bail!("TUN 服务版本不匹配"),
        };
        Self::connected_with_budget(channel, caps, start_budget)
    }
    #[cfg(test)]
    fn connected(channel: Channel, caps: ServiceCaps) -> Result<Arc<Self>> {
        Self::connected_with_budget(channel, caps, takeover::Budget::new(false, Instant::now()))
    }
    fn connected_with_budget(
        channel: Channel, caps: ServiceCaps, start_budget: takeover::Budget,
    ) -> Result<Arc<Self>> {
        let pipe = Arc::new(channel);
        let ended = Arc::new(Signal::new(true)?);
        let quit = Arc::new(Signal::new(true)?);
        let (send, rx) = mpsc::channel();
        let p = pipe.clone();
        let dead = ended.clone();
        let cancel = quit.clone();
        let loss = Arc::new(FirstLoss::default());
        let reader_loss = loss.clone();
        let reader = thread::Builder::new()
            .name("river-tun-events".into())
            .spawn(move || {
                while !cancel.signaled() {
                    let Ok(b) = p.read(MAX_REPLY, &[cancel.raw()], INFINITE) else {
                        if !cancel.signaled() {
                            reader_loss.record(Loss::Read);
                        }
                        break;
                    };
                    let Ok(response) = serde_json::from_slice::<Reply>(&b) else {
                        reader_loss.record(Loss::InvalidReply);
                        break;
                    };
                    if send.send(response).is_err() {
                        break;
                    }
                }
                dead.set();
            })?;
        Ok(Arc::new(Self {
            pipe,
            start_budget,
            receiver: Mutex::new(rx),
            ended,
            quit,
            loss,
            caps,
            stop_result: std::sync::OnceLock::new(),
            reader: Some(reader),
        }))
    }
    fn call(&self, r: Request) -> Result<Reply> {
        let is_reload = matches!(r, Request::Reload(_));
        let max_len = if is_reload { MAX_PROFILE + 1024 } else { 65536 };
        let timeout = if is_reload {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(18)
        };
        let buf = serde_json::to_vec(&r)?;
        ensure!(buf.len() <= max_len, "请求过长");
        let rx = self
            .receiver
            .lock()
            .map_err(|_| anyhow::anyhow!("无法访问 TUN 连接"))?;
        ensure!(self.usable(), "{}", self.loss.message());
        let deadline = self.start_budget.for_request(matches!(r, Request::Stop), Instant::now());
        if self.pipe.write_until(&buf, &[self.quit.raw()], deadline).is_err() {
            let reason = self.loss.record(Loss::Write);
            self.quit.set();
            bail!("{reason}")
        }
        let timeout = deadline.map_or(timeout, |end| {
            timeout.min(end.saturating_duration_since(Instant::now()))
        });
        let reply = match rx.recv_timeout(timeout) {
            Ok(b) => b,
            Err(reason) => {
                let first = self.loss.record(match reason {
                    mpsc::RecvTimeoutError::Timeout => Loss::Timeout,
                    mpsc::RecvTimeoutError::Disconnected => Loss::Read,
                });
                self.quit.set();
                bail!("{first}")
            }
        };
        if let Reply::Failure(message) = reply {
            bail!("{message}")
        }
        Ok(reply)
    }
    pub fn stop(&self) -> Result<()> {
        self.stop_result
            .get_or_init(|| self.stop_once().map_err(|e| e.to_string()))
            .clone()
            .map_err(anyhow::Error::msg)
    }
    fn usable(&self) -> bool {
        !self.ended.signaled() && !self.quit.signaled()
    }
    fn stop_once(&self) -> Result<()> {
        ensure!(self.usable(), "{}，未收到停止确认。", self.loss.message());
        let result = self.call(Request::Stop).and_then(stop_reply);
        self.quit.set();
        // A timed-out pipe must be dropped before the host can see EOF.
        // A failed takeover waits for its pinned SCM PID after every local
        // channel has dropped. Do not wait a second time with this pipe open.
        if result.is_err() || self.start_budget.pending().is_some() {
            return result;
        }
        let until = Instant::now() + Duration::from_secs(5);
        if let Ok(Some(svc)) = access::Sc::service(SERVICE_QUERY_STATUS) {
            while Instant::now() < until
                && svc
                    .status()
                    .is_ok_and(|s| s.dwCurrentState != SERVICE_STOPPED)
            {
                thread::sleep(Duration::from_millis(45))
            }
        }
        result
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.quit.set();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
pub enum Life {
    Local(Engine),
    Service(Arc<Session>),
}
impl Life {
    pub fn interruption(&mut self) -> Option<&'static str> {
        match self {
            Self::Local(e) => (!e.alive()).then_some("Mihomo 内核提前退出"),
            Self::Service(s) => (!s.usable()).then(|| s.loss.message()),
        }
    }
    pub fn stop_tun(&mut self) -> Result<()> {
        match self {
            Self::Local(e) => e.release_tun(),
            Self::Service(s) => s.stop(),
        }
    }
    pub fn wait_handle(&self) -> HANDLE {
        match self {
            Self::Local(e) => e.wait_handle(),
            Self::Service(s) => s.ended.raw(),
        }
    }
    pub fn alive(&mut self) -> bool {
        match self {
            Self::Local(e) => e.alive(),
            Self::Service(s) => s.usable(),
        }
    }
}
impl Drop for Life {
    fn drop(&mut self) {
        if let Self::Service(s) = self {
            let _ = s.stop();
        }
    }
}
#[derive(Clone)]
pub enum Control {
    Local(Api),
    Service(Arc<Session>),
}
// The 0.1.3 host checks /configs once, immediately after the adapter
// reports Up. It can return this precise startup failure during a transition.
// Retry only that response, after the host and its adapter are fully gone.
// Never repeat a denied grant, a port conflict, or an unknown error.
fn transitional_start_error(message: &str) -> bool {
    message == crate::engine::TUN_CONFIRMED_OFF
}

fn start_authorized_session(
    yaml: &str,
    port: u16,
    check: &guard::LaunchCheck,
    retrying: impl FnOnce(),
) -> Result<Arc<Session>> {
    let failure = match Session::start(yaml, port, check) {
        Ok(session) => return Ok(session),
        Err(e) if transitional_start_error(&e.to_string()) => e,
        Err(e) => return Err(e),
    };
    retrying();
    check
        .preflight(|| {
            for _ in 0..13 {
                check.checking()?;
                thread::sleep(Duration::from_millis(50));
            }
            guard::before_retry(check)
        })
        .map_err(|e| {
            if e.is::<guard::Cancelled>() {
                e
            } else {
                anyhow::anyhow!("{failure} 已取消重试。{e}")
            }
        })?;
    Session::start(yaml, port, check).map_err(|e| {
        if e.is::<guard::Cancelled>() {
            e
        } else {
            anyhow::anyhow!("首次启动 TUN 未生效，重试失败。{e}")
        }
    })
}

#[cfg(not(feature = "preview"))]
pub(crate) fn check_start_messages() -> Result<()> {
    pipe::check_transfer_budget()?;
    takeover::check()?;
    crate::activity::check_tun_history()?;
    for stage in ["读取内核版本", "读取路由模式", "读取策略组", "读取切换后的策略组", "恢复节点选择"] {
        for loss in [Loss::Read, Loss::Write, Loss::Timeout, Loss::InvalidReply] {
            let text = format!("{stage}时{}，未能完成启动。", loss.message());
            let issue = issue_summary(&text);
            ensure!(issue.hint.contains(stage) && issue.label.contains("就绪后"));
            ensure!(issue.codes().contains(loss.message()) && issue.service_codes.is_none());
            let bad = issue_summary(&text.replace('时', "时private-marker"));
            ensure!(bad.after_ready.is_none() && !bad.hint.contains("private-marker"));
            ensure!(bad.codes().is_empty() && !transitional_start_error(&text));
        }
    }
    // Known synthetic grant. Do not read anything from Program Files.
    let original = "# 保留原文\r\nrules: ['MATCH,DIRECT']\r\n";
    let mut library = crate::profiles::Library::default();
    let mut p = crate::profiles::import(
        "fixture".into(), crate::profiles::Source::Text(original.into()),
    )?;
    p.yaml = original.into();
    library.profiles.push(p);
    library.selected = 1;
    let grant = grant::Grant {
        owner: "S-1-5-21-1-2-3-1000".into(),
        protocol: PROTOCOL,
        port: 17890,
        profile: "7a59b2bb56ab8a1080f55aa5bb650eb02afa1a12cc292f1385f4fe0efb8e788b".into(),
        allow_reload: false,
        allow_diagnostics: false,
        allow_profiles: Vec::new(),
    };
    ensure!(grant.caps() == ServiceCaps::default());
    let grant_v2 = grant::Grant {
        owner: "S-1-5-21-1-2-3-1000".into(),
        protocol: PROTOCOL_V2,
        port: 17890,
        profile: "7a59b2bb56ab8a1080f55aa5bb650eb02afa1a12cc292f1385f4fe0efb8e788b".into(),
        allow_reload: true,
        allow_diagnostics: true,
        allow_profiles: Vec::new(),
    };
    ensure!(grant_v2.caps().reload && grant_v2.caps().diagnostics && grant_v2.caps().memory);
    takeover_authorized(&grant, &grant.owner, original, 17890)?;
    ensure!(takeover_authorized(&grant, "S-1-5-21-1-2-3-1001", original, 17890).is_err());
    ensure!(takeover_authorized(&grant, &grant.owner, original, 17891).is_err());
    let normalized = original.replace("\r\n", "\n");
    ensure!(takeover_authorized(&grant, &grant.owner, &normalized, 17890).is_err());
    takeover_authorized(&grant_v2, &grant_v2.owner, &normalized, 17890)?;
    // Even a broad V2 grant cannot bypass service validation or leak its input.
    let invalid = takeover_authorized(&grant_v2, &grant_v2.owner, "private-marker: [", 17890)
        .unwrap_err();
    ensure!(invalid.chain().count() == 1 && invalid.to_string() == "当前配置未通过 RiverTun 服务校验。");
    ensure!(grant_v2.accepts(17890, b"rules: ['MATCH,DIRECT']\n"));
    ensure!(!grant_v2.accepts(17891, b"rules: ['MATCH,DIRECT']\n"));
    let v2_wire = serde_json::to_vec(&Reply::ReadyV2(grant_v2.caps()))?;
    ensure!(matches!(
        serde_json::from_slice::<Reply>(&v2_wire)?,
        Reply::ReadyV2(c) if c == grant_v2.caps()
    ));
    for enabled in [false, true] {
        if enabled {
            let overlay = &mut library.profiles[0].enhancement;
            overlay.merge = "mode: rule".into();
            overlay.rendered = Some(original.into());
        }
        let yaml = library.effective_yaml()?;
        let frame = start_frame(&yaml, 17890);
        ensure!(PROTOCOL == 1 && frame[..2] == [0xe2, 0x45]);
        ensure!(frame[2..] == *original.as_bytes() && grant.accepts(17890, &frame[2..]));
        ensure!(!grant.accepts(17891, &frame[2..]));
        ensure!(!grant.accepts(17890, original.replace("\r\n", "\n").as_bytes()));
    }
    library.profiles[0].enhancement.script = "inactive marker".into();
    ensure!(library.effective_yaml().is_err());
    // Simulate the retired entry points without opening SCM or loading any
    // local profile, even for the old command shape with an account argument.
    for flag in ["--install-tun", "--authorize-tun", "--tun-service"] {
        for extra in [false, true] {
            ensure!(matches!(
                portable_command(flag, extra),
                Some(PortableCommand::Reject)
            ));
        }
    }
    ensure!(matches!(
        portable_command("--check-tun", false),
        Some(PortableCommand::LocalCheck)
    ));
    ensure!(matches!(
        portable_command("--check-tun", true),
        Some(PortableCommand::Reject)
    ));
    ensure!(portable_command("--other", false).is_none());
    for (legacy, current) in [
        (
            "配置或端口与授权不符。请在「设置」中重新授权当前配置。",
            GRANT_MISMATCH,
        ),
        ("原版 TUN 正在工作，请先关闭它", META_IN_USE),
        (LEGACY_NOT_READY, AMBIGUOUS_START),
        (LEGACY_NO_LINK, LINK_NOT_CONFIRMED),
    ] {
        ensure!(start_rejection(legacy) == current && start_rejection(current) == current);
        ensure!(!transitional_start_error(current));
    }
    ensure!(start_rejection("TCP 端口不可用") == "TCP 端口不可用");
    for (message, category) in [
        (META_IN_USE, "Meta"),
        (SERVICE_REQUIRED, "已授权"),
        (GRANT_MISMATCH, "授权"),
        (crate::enhance::SCRIPT_DISABLED, "脚本"),
        (LEGACY_NOT_READY, "未自动重试"),
        (
            "River 网络适配器未就绪，已停止内核。请检查 TUN 权限或关闭 TUN 后重试",
            "提前退出",
        ),
        ("未发现 River 网络适配器，未能启动 TUN。", "未发现"),
        ("River 网卡曾出现，随后消失，未能启动 TUN。", "消失"),
        ("River 网卡已经出现，但仍未连接，未能启动 TUN。", "未连接"),
        ("River 网卡就绪过晚，未能稳定确认 TUN。", "过晚"),
        ("等待 TUN 就绪时内核提前退出", "提前退出"),
        ("启动期间无法读取内核进程状态", "进程状态"),
        ("两次网卡查询结果不一致，请稍后复查", "别名"),
        ("Windows 无法读取 TUN 状态", "接口行"),
        ("读取期间网卡身份已变化，请稍后复查", "身份"),
        ("Windows 监听端口表持续变化，未能核实归属。", "端口表"),
        ("TUN 启动期间收到意外请求", "通道"),
        ("TUN 握手无效", "握手"),
        ("TUN 服务版本不匹配", "版本"),
        ("River 网卡别名与接口表未在期限内同步。", "别名"),
        ("River 网卡接口行未在期限内可读。", "接口行"),
        ("TUN 启动期间内核端口归属已变化", "端口归属"),
        (
            "TUN 启动期间 River 网卡身份已变化，已停止本次启动。",
            "网卡身份",
        ),
        ("内核 TUN 状态未稳定，未自动重试。", "未稳定"),
        ("本机控制器回复超过 TUN 就绪期限。", "超时"),
        ("TUN 启动超时，已取消", "启动超时"),
        ("未能从本机控制器确认 TUN 状态，已停止本次启动", "控制器"),
        (crate::engine::TUN_CONFIRMED_OFF, "连续"),
        ("TCP 端口 17890 不可用", "端口"),
        ("UDP 端口 private-marker", "端口"),
        ("TUN 连接服务失败，private-marker", "握手"),
        ("private-marker", "未分类"),
    ] {
        let summary = issue_summary(message);
        ensure!(transitional_start_error(message) == (message == crate::engine::TUN_CONFIRMED_OFF));
        ensure!(summary.hint.contains(category) && summary.label.contains("TUN"));
        ensure!(
            !summary.hint.contains("private-marker") && !summary.label.contains("private-marker")
        );
    }
    ensure!(
        issue_summary(&format!("首次启动 TUN 未生效，重试失败。{META_IN_USE}"))
            .label
            .contains("Meta")
    );
    for (cause, expected) in [
        ("检测到其他 TUN，已保留现有连接。", "其他 TUN"),
        ("尚未确认 RiverTun 和网卡均已释放。", "已取消重试"),
    ] {
        let cancelled = format!("{} 已取消重试。{cause}", crate::engine::TUN_CONFIRMED_OFF);
        ensure!(issue_summary(&cancelled).label.contains(expected));
        ensure!(!transitional_start_error(&cancelled));
    }
    for (reason, expected) in [
        ("等待 TUN 就绪时内核提前退出（内核退出码 3221225477） [R1|33|1|0|0|0|0|0|0]", Some(3221225477u32)),
        ("Mihomo 启动后退出（内核退出码 0）", Some(0)),
        ("Mihomo 启动后退出（内核退出码 private-marker）", None),
        ("Mihomo 启动后退出（内核退出码 4294967296）", None),
        ("TCP 端口 private-marker（内核退出码 86）", None),
    ] {
        let issue = issue_summary(reason);
        ensure!(issue.exit_code == expected);
        ensure!(!issue.label.contains("private-marker") && !issue.hint.contains("private-marker"));
        ensure!(!transitional_start_error(reason));
    }
    for cause in [Loss::Read, Loss::Write, Loss::Timeout, Loss::InvalidReply] {
        let first = FirstLoss::default();
        ensure!(first.record(cause) == cause.message());
        ensure!(first.record(Loss::Read) == cause.message());
        ensure!(first.record(Loss::Timeout) == cause.message());
        ensure!(first.message() == cause.message());
    }
    let mut status = SERVICE_STATUS_PROCESS {
        dwCurrentState: SERVICE_STOPPED,
        dwWin32ExitCode: 1066,
        dwServiceSpecificExitCode: 1,
        ..unsafe { std::mem::zeroed() }
    };
    let describe = |s: &SERVICE_STATUS_PROCESS| {
        handshake_failure("连接服务", "本机通道异常", Some(s)).to_string()
    };
    let legacy = describe(&status);
    ensure!(
        legacy.contains("1066")
            && legacy.contains("服务 1")
            && !legacy.contains("授权")
            && legacy.contains("未标明")
    );
    status.dwServiceSpecificExitCode = 1102;
    ensure!(describe(&status).contains("读取或校验授权文件"));
    let notice = issue_summary(&describe(&status)).codes();
    ensure!(notice.contains("1066") && notice.contains("1102") && !notice.contains("本机通道异常"));
    for invalid in [
        "TUN 连接服务失败，private-marker。RiverTun 已停止，Windows 1066 / 服务 1102（private-marker）",
        "Windows 未能启动 TUN 服务（5）private-marker",
        "账户无权使用 RiverTun 服务（4294967296）",
    ] {
        ensure!(issue_summary(invalid).codes().is_empty());
    }
    status.dwWin32ExitCode = 0;
    ensure!(describe(&status).contains("未记录异常退出代码"));
    status.dwWin32ExitCode = 1066;
    status.dwCurrentState = SERVICE_RUNNING;
    ensure!(!describe(&status).contains("1066"));
    ensure!(stop_reply(Reply::Done).is_ok());
    for bad in [
        Reply::Ready,
        Reply::Failure("private-marker".into()),
        Reply::Text("ok".into()),
    ] {
        ensure!(stop_reply(bad).is_err());
    }
    ensure!(transitional_start_error(crate::engine::TUN_CONFIRMED_OFF));
    for msg in [
        "TUN 未生效，已停止内核。请关闭 TUN 后重试",
        "",
        "启动超时",
        "与授权不符",
        "端口冲突",
        "TUN 未生效",
        "TUN 服务不可用",
        &legacy,
    ] {
        ensure!(!transitional_start_error(msg));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn only_known_adapter_transition_can_retry() {
    assert!(transitional_start_error(crate::engine::TUN_CONFIRMED_OFF));
    for message in [
        "TUN 未生效，已停止内核。请关闭 TUN 后重试",
        "",
        "TUN 已在运行",
        "与授权不符",
        "端口冲突",
        "TUN 未生效",
        "TUN 服务不可用",
    ] {
        assert!(!transitional_start_error(message));
    }
}

impl Control {
    fn check_tun(exe: &Path) -> Result<()> {
        ensure!(!cfg!(feature = "preview"), "预览模式禁止开启 TUN");
        guard::check_meta()?;
        ensure!(
            crate::bundle::bundled(exe),
            "按需服务使用已授权的独立内核，请在设置中恢复随附内核"
        );
        Ok(())
    }

    // Unlike an ordinary manual start, do not queue a second attempt while
    // another client's TUN is down. A rejected request goes to recovery.
    pub(crate) fn start_takeover(
        exe: &Path, yaml: &str, port: u16, check: &guard::LaunchCheck,
        attempt: &mut TakeoverAttempt,
    ) -> Result<(Life, Self)> {
        ensure!(*attempt == TakeoverAttempt::Idle && !check.closed(), guard::Cancelled);
        Self::check_tun(exe)?;
        let session = Session::launch(yaml, port, check, Some(attempt))?;
        Ok((Life::Service(session.clone()), Self::Service(session)))
    }
    pub(crate) fn commit_takeover(&self) -> Result<()> {
        let Self::Service(session) = self else { bail!("接管需要 RiverTun。") };
        ensure!(session.usable(), "TUN 服务已断开。");
        session.start_budget.commit(Instant::now())
    }

    pub fn start_with_lan(
        exe: &Path,
        dir: &Path,
        yaml: &str,
        port: u16,
        allow_lan: bool,
        launch: Option<&guard::LaunchCheck>,
        retrying: impl FnOnce(),
    ) -> Result<(Life, Self)> {
        if let Some(check) = launch {
            Self::check_tun(exe)?;
            // Only Session::launch can request a TUN. It must obtain a handle
            // to an existing service before submitting a start request.
            let session = start_authorized_session(yaml, port, check, retrying)?;
            return Ok((Life::Service(session.clone()), Self::Service(session)));
        }
        let verified = crate::bundle::verified_core(exe)?;
        crate::profiles::prepare_geo(verified.path(), dir)?;
        let e = Engine::start_local(verified.path(), dir, yaml, port, allow_lan)?;
        let api = Api::new(e.api_port, &e.secret)?.for_polling();
        Ok((Life::Local(e), Self::Local(api)))
    }
    fn request(&self, q: Request) -> Result<Reply> {
        match self {
            Self::Local(api) => invoke(api, q),
            Self::Service(session) => session.call(q),
        }
    }
    pub fn version(&self) -> Result<String> {
        match self.request(Request::Version)? {
            Reply::Text(s) => Ok(s),
            _ => bail!("版本响应不匹配"),
        }
    }
    pub fn mode(&self) -> Result<String> {
        match self.request(Request::Mode)? {
            Reply::Text(s) => Ok(s),
            _ => bail!("模式响应不匹配"),
        }
    }
    pub fn set_mode(&self, s: &str) -> Result<()> {
        ensure!(
            matches!(self.request(Request::SetMode(s.into()))?, Reply::Done),
            "切换模式失败"
        );
        Ok(())
    }
    pub fn select(&self, g: &str, n: &str) -> Result<()> {
        ensure!(
            matches!(
                self.request(Request::Select(g.into(), n.into()))?,
                Reply::Done
            ),
            "切换节点失败"
        );
        Ok(())
    }
    pub fn groups(&self) -> Result<Vec<Group>> {
        match self.request(Request::Groups)? {
            Reply::Groups(g) => Ok(g),
            _ => bail!("策略组响应不匹配"),
        }
    }
    pub fn rules(&self) -> Result<Vec<Rule>> {
        match self.request(Request::Rules)? {
            Reply::Rules(r) => Ok(r),
            _ => bail!("规则响应不匹配"),
        }
    }
    pub fn delay(&self, n: &str) -> Result<u64> {
        match self.request(Request::Delay(n.into()))? {
            Reply::Delay(t) => Ok(t),
            _ => bail!("测速响应不匹配"),
        }
    }
    pub fn traffic(&self) -> Result<Traffic> {
        match self.request(Request::Traffic)? {
            Reply::Traffic(up, down, connections) => Ok(Traffic {
                up,
                down,
                connections,
            }),
            _ => bail!("流量响应不匹配"),
        }
    }
    pub fn caps(&self) -> ServiceCaps {
        match self {
            Self::Local(_) => ServiceCaps::all(),
            Self::Service(s) => s.caps,
        }
    }
    pub fn reload_tun(&self, yaml: String) -> Result<()> {
        let Self::Service(session) = self else {
            bail!("当前不是 TUN 服务会话");
        };
        ensure!(session.caps.reload, "当前 TUN 服务未启用 v2 热重载授权");
        ensure!(
            matches!(session.call(Request::Reload(yaml))?, Reply::Done),
            "TUN 热重载响应不匹配"
        );
        Ok(())
    }
    pub fn close_all_connections(&self) -> Result<()> {
        match self {
            Self::Local(api) => api.close_all_connections(),
            Self::Service(session) => {
                ensure!(session.caps.close_all, "当前 TUN 服务未开放断开全部连接");
                ensure!(
                    matches!(session.call(Request::CloseAllConnections)?, Reply::Done),
                    "断开连接响应不匹配"
                );
                Ok(())
            }
        }
    }
    pub fn flush_cache(&self, fakeip: bool, dns: bool) -> Result<()> {
        match self {
            Self::Local(api) => {
                if fakeip {
                    api.flush_fakeip()?;
                }
                if dns {
                    api.flush_dns()?;
                }
                Ok(())
            }
            Self::Service(session) => {
                ensure!(session.caps.flush_cache, "当前 TUN 服务未开放清理缓存");
                ensure!(
                    matches!(session.call(Request::FlushCache(fakeip, dns))?, Reply::Done),
                    "清理缓存响应不匹配"
                );
                Ok(())
            }
        }
    }
    pub fn memory(&self) -> Result<(u64, u64)> {
        match self {
            Self::Local(api) => api.memory(),
            Self::Service(session) => {
                ensure!(session.caps.memory, "当前 TUN 服务不支持内存查询");
                match session.call(Request::Memory)? {
                    Reply::Memory(inuse, oslimit) => Ok((inuse, oslimit)),
                    _ => bail!("内存响应不匹配"),
                }
            }
        }
    }
    pub fn service_connections(&self) -> Result<Vec<u8>> {
        let Self::Service(session) = self else {
            bail!("当前不是 TUN 服务会话");
        };
        ensure!(session.caps.diagnostics, "当前 TUN 授权未开放连接诊断");
        match session.call(Request::Connections)? {
            Reply::Connections(json) => Ok(json.into_bytes()),
            _ => bail!("连接快照响应不匹配"),
        }
    }
    pub fn service_log_sample(&self) -> Result<(Vec<(String, String, String)>, usize, bool, bool)> {
        let Self::Service(session) = self else {
            bail!("当前不是 TUN 服务会话");
        };
        ensure!(session.caps.diagnostics, "当前 TUN 授权未开放日志采样");
        match session.call(Request::LogSample)? {
            Reply::Logs(events, skipped, capped, no_headers) => {
                Ok((events, skipped, capped, no_headers))
            }
            _ => bail!("日志采样响应不匹配"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GrantSummary {
    pub(crate) protocol: u32,
    pub(crate) port: u16,
    pub(crate) profile_prefix: String,
    pub(crate) allow_reload: bool,
    pub(crate) allow_diagnostics: bool,
    pub(crate) allow_profiles_count: usize,
}

pub(crate) fn inspect_grant() -> Result<GrantSummary> {
    let g = grant::Grant::read()?;
    Ok(GrantSummary {
        protocol: g.protocol,
        port: g.port,
        profile_prefix: g.profile.chars().take(12).collect(),
        allow_reload: g.allow_reload,
        allow_diagnostics: g.allow_diagnostics,
        allow_profiles_count: g.allow_profiles.len(),
    })
}

/// Service and installer modes never run GUI initialization or proxy recovery.
enum PortableCommand {
    Reject,
    LocalCheck,
}

fn portable_command(first: &str, extra: bool) -> Option<PortableCommand> {
    match first {
        "--check-tun" if !extra => Some(PortableCommand::LocalCheck),
        "--install-tun" | "--authorize-tun" | "--tun-service" | "--check-tun" => {
            Some(PortableCommand::Reject)
        }
        _ => None,
    }
}

pub fn bootstrap() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next()?;
    if cfg!(feature = "preview") {
        return Some(1);
    }
    match portable_command(first.to_str()?, args.next().is_some())? {
        PortableCommand::Reject => {
            eprintln!("便携版不提供服务安装、重新授权或服务进程入口。仅可单独使用 --check-tun 检查本地配置。");
            Some(2)
        }
        PortableCommand::LocalCheck if access::self_check().is_ok() => {
            println!("本地配置与随包内核检查通过。未核对服务内核、实际授权或联网状态。");
            Some(0)
        }
        PortableCommand::LocalCheck => {
            eprintln!("本地 TUN 配置或随包内核检查未通过。未更改服务或授权。");
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmed_peer_and_crash_notification() {
        let nonce = crate::engine::random_secret().unwrap();
        let server = Channel::server(&nonce, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&nonce, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        let session = Session::connected(client, ServiceCaps::default()).unwrap();
        let incoming = session.clone();
        let work = thread::spawn(move || {
            let reply = incoming.call(Request::Version).unwrap();
            assert!(matches!(reply,Reply::Text(v) if v=="v1.mock"));
        });
        let q = server.read(2048, &[], 3000).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Request>(&q),
            Ok(Request::Version)
        ));
        server
            .write(
                &serde_json::to_vec(&Reply::Text("v1.mock".into())).unwrap(),
                &[],
            )
            .unwrap();
        work.join().unwrap();
        assert!(!session.ended.signaled());
        drop(server);
        assert_eq!(
            crate::signal::wait(&[session.ended.raw()], 3000).unwrap(),
            Some(0)
        );
        assert!(session.call(Request::Traffic).is_err());
    }
    #[test]
    fn fake_server_pid_is_rejected() {
        let nonce = crate::engine::random_secret().unwrap();
        let _s = Channel::server(&nonce, &access::identity().unwrap()).unwrap();
        assert!(Channel::client(&nonce, u32::MAX).is_err());
    }
    #[test]
    fn client_drop_while_idle_does_not_deadlock() {
        let nonce = crate::engine::random_secret().unwrap();
        let server = Channel::server(&nonce, &access::identity().unwrap()).unwrap();
        let client = Channel::client(&nonce, std::process::id()).unwrap();
        server.accept(&[]).unwrap();
        let session = Session::connected(client, ServiceCaps::default()).unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            drop(session);
            let _ = tx.send(1);
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)), Ok(1));
        assert!(server.read(1024, &[], 2000).is_err());
    }
}

#[cfg(test)]
mod installed {
    use super::*;
    // Mutating this marker is not part of normal test runs. Send an invalid
    // port only. A grant can never authorize port 0.
    #[test]
    #[ignore = "opt in with RIVER_TEST_INSTALLED_SERVICE=1"]
    fn installed_service_rejects_unapproved_profile_before_tun() {
        if std::env::var_os("RIVER_TEST_INSTALLED_SERVICE").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            return;
        }
        let svc = access::Sc::service(SERVICE_START | SERVICE_QUERY_STATUS)
            .unwrap()
            .unwrap();
        assert_eq!(svc.status().unwrap().dwCurrentState, SERVICE_STOPPED);
        let result = Session::start(
            "not an authorized profile",
            0,
            &guard::LaunchCheck::default(),
        );
        let Err(e) = result else {
            panic!("invalid grant accepted")
        };
        assert!(
            e.to_string().contains("与授权不符"),
            "unexpected status {e}"
        );
        for _ in 0..100 {
            if svc.status().unwrap().dwCurrentState == SERVICE_STOPPED {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("service remained running");
    }
}
