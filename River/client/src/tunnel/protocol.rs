// Protocol 1 is shared by legacy services and desktop; Protocol 2 adds
// opt-in capability negotiation via ReadyV2(ServiceCaps) without breaking v1.
const MAX_PROFILE: usize = 16 * 1024 * 1024;
const MAX_REPLY: usize = 36 * 1024 * 1024;
const PROTOCOL: u32 = 1;
const PROTOCOL_V2: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCaps {
    #[serde(default)]
    pub reload: bool,
    #[serde(default)]
    pub diagnostics: bool,
    #[serde(default)]
    pub close_all: bool,
    #[serde(default)]
    pub memory: bool,
    #[serde(default)]
    pub flush_cache: bool,
}
impl ServiceCaps {
    #[allow(dead_code)]
    pub const fn all() -> Self {
        Self {
            reload: true,
            diagnostics: true,
            close_all: true,
            memory: true,
            flush_cache: true,
        }
    }
}
const GRANT_MISMATCH: &str =
    "当前配置或混合端口与授权不符，未启动 TUN。请核对所选配置、更新记录和端口。";
const META_IN_USE: &str = "检测到 Meta 正在使用，已保留现有连接并取消本次启动。";
// SCM diagnostics are independent of the pipe protocol. Publish only a fixed
// stage, never an error string, profile, account or session argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum ServiceStage {
    Session = 1101,
    Grant = 1102,
    Pipe = 1103,
    Accept = 1104,
    Input = 1105,
    Rejection = 1106,
    Ready = 1107,
    CoreExited = 1108,
    Release = 1109,
    Internal = 1110,
}
impl ServiceStage {
    fn label(self) -> &'static str {
        match self {
            Self::Session => "会话初始化",
            Self::Grant => "读取或校验授权文件",
            Self::Pipe => "创建本机服务通道",
            Self::Accept => "等待桌面端连接",
            Self::Input => "接收启动配置",
            Self::Rejection => "回传启动失败原因",
            Self::Ready => "发送就绪确认",
            Self::CoreExited => "内核提前退出",
            Self::Release => "确认网卡释放",
            Self::Internal => "服务内部异常",
        }
    }
    #[allow(dead_code)]
    fn decode(win32: u32, detail: u32) -> Option<Self> {
        use ServiceStage::*;
        if win32 != 1066 {
            return None;
        }
        [
            Session, Grant, Pipe, Accept, Input, Rejection, Ready, CoreExited, Release, Internal,
        ]
        .into_iter()
        .find(|stage| *stage as u32 == detail)
    }
}
impl std::fmt::Display for ServiceStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Version,
    Mode,
    SetMode(String),
    Groups,
    Select(String, String),
    Delay(String),
    Rules,
    Traffic,
    Stop,
    // Protocol v2 extensions (never sent unless ReadyV2 advertised support).
    Reload(String),
    CloseAllConnections,
    FlushCache(bool, bool),
    Memory,
    Connections,
    LogSample,
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Ready,
    ReadyV2(ServiceCaps),
    Text(String),
    Done,
    Groups(Vec<Group>),
    Rules(Vec<Rule>),
    Delay(u64),
    Traffic(u64, u64, usize),
    Memory(u64, u64),
    Connections(String),
    Logs(Vec<(String, String, String)>, usize, bool, bool),
    Failure(String),
}
fn invoke(api: &Api, req: Request) -> Result<Reply> {
    Ok(match req {
        Request::Version => Reply::Text(api.version()?),
        Request::Mode => Reply::Text(api.mode()?),
        Request::SetMode(mode) => {
            api.set_mode(&mode)?;
            Reply::Done
        }
        Request::Groups => Reply::Groups(api.groups()?),
        Request::Select(g, n) => {
            api.select(&g, &n)?;
            Reply::Done
        }
        Request::Delay(node) => Reply::Delay(api.delay(&node)?),
        Request::Rules => Reply::Rules(api.rules()?),
        Request::Traffic => {
            let t = api.traffic()?;
            Reply::Traffic(t.up, t.down, t.connections)
        }
        Request::CloseAllConnections => {
            api.close_all_connections_direct()?;
            Reply::Done
        }
        Request::FlushCache(fakeip, dns) => {
            api.flush_cache_direct(fakeip, dns)?;
            Reply::Done
        }
        Request::Memory => {
            let (inuse, oslimit) = api.memory()?;
            Reply::Memory(inuse, oslimit)
        }
        Request::Connections => Reply::Connections(api.connections_raw()?),
        Request::LogSample => {
            let (events, skipped, capped, no_headers) = api.log_sample_sanitized()?;
            Reply::Logs(events, skipped, capped, no_headers)
        }
        Request::Reload(_) | Request::Stop => bail!("无效的会话操作"),
    })
}
