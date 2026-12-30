//! Decode only a file the user supplied for this specific remote rule provider.
//! Never resolve a path or run a custom core from the imported document.
mod convert;
mod files;
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_yaml::Value;
use std::{
    net::IpAddr,
    path::Path,
    time::{Duration, Instant},
};

const LIMIT: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Domain,
    Ip,
}
impl Kind {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::Ip),
            _ => bail!("仅支持 domain 和 ipcidr 两种 MRS 规则"),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ipcidr",
        }
    }
}
pub(crate) const MAX_FILES: usize = 64;
const MAX_RULES: usize = 200_000;

fn lines(text: &str, kind: Kind) -> Result<usize> {
    ensure!(text.len() <= LIMIT, "规则文本超过 8 MiB");
    let mut count = 0usize;
    for s in text.lines() {
        ensure!(
            !s.is_empty()
                && s.len() <= 4096
                && !s.starts_with(['#', '/'])
                && !s.chars().any(|c| c.is_whitespace() || c.is_control()),
            "规则包含空行、空白或控制符"
        );
        match kind {
            Kind::Domain => ensure!(
                !s.contains(['/', ':', ',', '\\']) && !s.starts_with('\u{feff}'),
                "域名规则包含不支持的字符"
            ),
            Kind::Ip => {
                let (addr, size) = s
                    .split_once('/')
                    .ok_or_else(|| anyhow!("IP 规则缺少前缀长度"))?;
                let addr = addr
                    .parse::<IpAddr>()
                    .map_err(|_| anyhow!("IP 规则格式有误"))?;
                let len = size
                    .parse::<u8>()
                    .map_err(|_| anyhow!("IP 规则前缀长度无效"))?;
                ensure!(
                    size == len.to_string() && len <= if addr.is_ipv4() { 32 } else { 128 },
                    "IP 前缀长度越界"
                );
            }
        }
        count += 1;
        ensure!(count <= MAX_RULES, "规则数超过 20 万条");
    }
    ensure!(count != 0, "未解出任何规则");
    Ok(count)
}

/// One budget and one pinned converter per explicit user operation, across
/// all library entries. Ordinary YAML/text paths do not load the converter.
#[derive(Default)]
pub(crate) struct Batch {
    core: Option<files::Input>,
    start: Option<Instant>,
    count: usize,
    bytes: usize,
    rules: usize,
}

impl Batch {
    pub(crate) fn decode(
        &mut self,
        path: &Path,
        entry: &serde_yaml::Mapping,
        available: usize,
    ) -> Result<(String, usize)> {
        ensure!(
            matches!(entry.get("format"),Some(Value::String(s)) if s=="mrs")
                && path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("mrs")),
            "仅声明为 mrs 的规则可选择 MRS 文件"
        );
        let Some(Value::String(behavior)) = entry.get("behavior") else {
            bail!("缺少 MRS 规则类型")
        };
        let kind = Kind::parse(behavior)?;
        ensure!(self.count < MAX_FILES, "每批最多解码 64 份 MRS 文件");
        let deadline = *self.start.get_or_insert_with(Instant::now) + Duration::from_secs(45);
        ensure!(Instant::now() < deadline, "本批 MRS 转换已超时");
        let input = files::Input::open(path)?;
        let size = input.mrs()?;
        let cap = available.min(LIMIT - self.bytes);
        ensure!(size < cap, "MRS 压缩文件和展开文本合计超过剩余预算");
        if self.core.is_none() {
            convert::unelevated()?;
            let core = files::Input::open(&crate::bundle::core())?;
            crate::bundle::verified_core(core.path())?;
            self.core = Some(core);
        }
        let core = self.core.as_ref().context("无法核对随包内核")?;
        let text = convert::text(core, &input, kind, cap - size, deadline)?;
        let used = size + text.len();
        ensure!(used <= cap, "MRS 解码后超过剩余预算");
        let n = lines(&text, kind)?;
        ensure!(n <= MAX_RULES - self.rules, "每批 MRS 合计最多 20 万条规则");
        self.count += 1;
        self.bytes += used;
        self.rules += n;
        Ok((text, used))
    }
}
