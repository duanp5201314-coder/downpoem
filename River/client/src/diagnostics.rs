//! Opt-in on-demand network diagnostics routed through River's local proxy port:
//! 1) Website connectivity & latency checks
//! 2) Exit IP & geolocation lookup
//! 3) AI & streaming service unlock probes
//!
//! Never runs automatically at startup, in background, or in offline render checks.
use anyhow::{anyhow, ensure, Result};
use serde::Deserialize;
use std::{
    io::Read,
    time::{Duration, Instant},
};

const MAX_READ_BYTES: usize = 128 * 1024;
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WebResult {
    pub(crate) name: &'static str,
    pub(crate) ok: bool,
    pub(crate) status: u16,
    pub(crate) ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExitIpInfo {
    pub(crate) ip: String,
    pub(crate) country: String,
    pub(crate) region: String,
    pub(crate) city: String,
    pub(crate) org: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnlockStatus {
    Unlocked,
    OriginalsOnly,
    Blocked,
    Error,
}

impl UnlockStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unlocked => "已解锁",
            Self::OriginalsOnly => "仅自制剧",
            Self::Blocked => "未解锁",
            Self::Error => "探测失败",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnlockItem {
    pub(crate) service: &'static str,
    pub(crate) status: UnlockStatus,
    pub(crate) region: String,
    pub(crate) detail: String,
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    cleaned
}

fn build_client(port: u16, timeout_secs: u64) -> Result<reqwest::blocking::Client> {
    ensure!(port > 0, "代理端口无效");
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|_| anyhow!("无法配置本机诊断代理"))?;
    reqwest::blocking::Client::builder()
        .proxy(proxy)
        .user_agent(USER_AGENT)
        .referer(false)
        .connect_timeout(Duration::from_secs(timeout_secs.min(5)))
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|_| anyhow!("无法初始化诊断客户端"))
}

fn read_bounded(resp: reqwest::blocking::Response, limit: usize) -> Result<(u16, String, String)> {
    let status = resp.status().as_u16();
    let final_url = resp.url().as_str().to_owned();
    let mut buf = Vec::new();
    let _ = resp.take(limit as u64).read_to_end(&mut buf);
    let body = String::from_utf8_lossy(&buf).into_owned();
    Ok((status, final_url, body))
}

const WEB_TARGETS: [(&str, &str); 5] = [
    ("Apple", "https://www.apple.com/library/test/success.html"),
    ("GitHub", "https://github.com/robots.txt"),
    ("Google", "https://www.gstatic.com/generate_204"),
    ("YouTube", "https://www.youtube.com/generate_204"),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204"),
];

pub(crate) fn run_web_checks(port: u16) -> Result<Vec<WebResult>> {
    let client = build_client(port, 6)?;
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = WEB_TARGETS
            .iter()
            .map(|&(name, url)| {
                let c = client.clone();
                scope.spawn(move || {
                    let started = Instant::now();
                    match c.get(url).send() {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let ms = started.elapsed().as_millis().max(1) as u64;
                            let ok = (200..400).contains(&status);
                            WebResult {
                                name,
                                ok,
                                status,
                                ms: ok.then_some(ms),
                            }
                        }
                        Err(_) => WebResult {
                            name,
                            ok: false,
                            status: 0,
                            ms: None,
                        },
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or(WebResult {
                    name: "未知",
                    ok: false,
                    status: 0,
                    ms: None,
                })
            })
            .collect::<Vec<_>>()
    });
    Ok(results)
}

fn parse_exit_ip_ipsb(body: &str) -> Option<ExitIpInfo> {
    #[derive(Deserialize)]
    struct IpSb {
        ip: Option<String>,
        country: Option<String>,
        country_code: Option<String>,
        region: Option<String>,
        city: Option<String>,
        organization: Option<String>,
        isp: Option<String>,
    }
    let v: IpSb = serde_json::from_str(body).ok()?;
    let ip = sanitize_field(v.ip.as_deref()?, 64);
    if ip.is_empty() {
        return None;
    }
    let cc = sanitize_field(v.country_code.as_deref().unwrap_or(""), 8);
    let country_name = sanitize_field(v.country.as_deref().unwrap_or(""), 48);
    let country = match (country_name.is_empty(), cc.is_empty()) {
        (false, false) => format!("{country_name} ({cc})"),
        (false, true) => country_name,
        (true, false) => cc,
        (true, true) => "—".into(),
    };
    let org_raw = v.organization.as_deref().or(v.isp.as_deref()).unwrap_or("");
    Some(ExitIpInfo {
        ip,
        country,
        region: sanitize_field(v.region.as_deref().unwrap_or(""), 48),
        city: sanitize_field(v.city.as_deref().unwrap_or(""), 48),
        org: sanitize_field(org_raw, 80),
    })
}

fn parse_exit_ip_ipwhois(body: &str) -> Option<ExitIpInfo> {
    #[derive(Deserialize)]
    struct Conn {
        org: Option<String>,
        isp: Option<String>,
    }
    #[derive(Deserialize)]
    struct IpWhois {
        #[serde(default = "default_true")]
        success: bool,
        ip: Option<String>,
        country: Option<String>,
        country_code: Option<String>,
        region: Option<String>,
        city: Option<String>,
        connection: Option<Conn>,
    }
    fn default_true() -> bool {
        true
    }
    let v: IpWhois = serde_json::from_str(body).ok()?;
    if !v.success {
        return None;
    }
    let ip = sanitize_field(v.ip.as_deref()?, 64);
    if ip.is_empty() {
        return None;
    }
    let cc = sanitize_field(v.country_code.as_deref().unwrap_or(""), 8);
    let country_name = sanitize_field(v.country.as_deref().unwrap_or(""), 48);
    let country = match (country_name.is_empty(), cc.is_empty()) {
        (false, false) => format!("{country_name} ({cc})"),
        (false, true) => country_name,
        (true, false) => cc,
        (true, true) => "—".into(),
    };
    let org_raw = v
        .connection
        .as_ref()
        .and_then(|c| c.org.as_deref().or(c.isp.as_deref()))
        .unwrap_or("");
    Some(ExitIpInfo {
        ip,
        country,
        region: sanitize_field(v.region.as_deref().unwrap_or(""), 48),
        city: sanitize_field(v.city.as_deref().unwrap_or(""), 48),
        org: sanitize_field(org_raw, 80),
    })
}

pub(crate) fn check_exit_ip(port: u16) -> Result<ExitIpInfo> {
    let client = build_client(port, 7)?;
    if let Ok(resp) = client.get("https://api.ip.sb/geoip").send() {
        if let Ok((status, _, body)) = read_bounded(resp, 32 * 1024) {
            if status == 200 {
                if let Some(info) = parse_exit_ip_ipsb(&body) {
                    return Ok(info);
                }
            }
        }
    }
    if let Ok(resp) = client.get("https://ipwho.is/").send() {
        if let Ok((status, _, body)) = read_bounded(resp, 32 * 1024) {
            if status == 200 {
                if let Some(info) = parse_exit_ip_ipwhois(&body) {
                    return Ok(info);
                }
            }
        }
    }
    Err(anyhow!("未能获取出口 IP，请检查当前代理节点是否连通。"))
}

fn parse_trace_loc(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(loc) = line.trim().strip_prefix("loc=") {
            let code = sanitize_field(loc, 8).to_ascii_uppercase();
            if code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) {
                return Some(code);
            }
        }
    }
    None
}

fn is_openai_blocked_loc(loc: &str) -> bool {
    matches!(
        loc,
        "CN" | "HK" | "MO" | "RU" | "BY" | "IR" | "KP" | "SY" | "CU" | "VE"
    )
}

fn is_claude_blocked_loc(loc: &str) -> bool {
    matches!(
        loc,
        "CN" | "HK" | "MO" | "RU" | "BY" | "IR" | "KP" | "SY" | "CU"
    )
}

fn extract_json_code(body: &str, needle: &str) -> Option<String> {
    let idx = body.find(needle)?;
    let rest = &body[idx + needle.len()..];
    let end = rest.find('"')?;
    let val = sanitize_field(&rest[..end], 8).to_ascii_uppercase();
    if val.len() == 2 && val.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(val)
    } else {
        None
    }
}

fn parse_netflix_region(url_or_path: &str) -> String {
    // e.g. https://www.netflix.com/jp/title/81280792 -> JP, /title/... -> US
    let path = url::Url::parse(url_or_path)
        .map(|u| u.path().to_owned())
        .unwrap_or_else(|_| url_or_path.to_owned());
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    if let Some(first) = segs.next() {
        if first.eq_ignore_ascii_case("title") {
            return "US".into();
        }
        let code = first.split('-').next().unwrap_or(first);
        if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
            return code.to_ascii_uppercase();
        }
    }
    String::new()
}

fn probe_chatgpt(client: &reqwest::blocking::Client) -> UnlockItem {
    let loc = client
        .get("https://chatgpt.com/cdn-cgi/trace")
        .send()
        .ok()
        .and_then(|r| read_bounded(r, 8 * 1024).ok())
        .and_then(|(_, _, body)| parse_trace_loc(&body));
    let Some(loc) = loc else {
        return UnlockItem {
            service: "ChatGPT",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接超时或无法访问".into(),
        };
    };
    if is_openai_blocked_loc(&loc) {
        return UnlockItem {
            service: "ChatGPT",
            status: UnlockStatus::Blocked,
            region: loc,
            detail: "当前地区不在支持列表".into(),
        };
    }
    match client
        .get("https://ios.chat.openai.com/public-api/mobile/server_status/v1")
        .send()
    {
        Ok(resp) => {
            let (status, _, body) = read_bounded(resp, 16 * 1024).unwrap_or((0, String::new(), String::new()));
            let lower = body.to_ascii_lowercase();
            if status == 403 && (lower.contains("unsupported_country") || lower.contains("vpn")) {
                UnlockItem {
                    service: "ChatGPT",
                    status: UnlockStatus::Blocked,
                    region: loc,
                    detail: "IP 或地区受限".into(),
                }
            } else if status > 0 && status < 500 {
                UnlockItem {
                    service: "ChatGPT",
                    status: UnlockStatus::Unlocked,
                    region: loc,
                    detail: "地区支持且接口可达".into(),
                }
            } else {
                UnlockItem {
                    service: "ChatGPT",
                    status: UnlockStatus::Error,
                    region: loc,
                    detail: format!("HTTP {status}"),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "ChatGPT",
            status: UnlockStatus::Error,
            region: loc,
            detail: "API 探测超时".into(),
        },
    }
}

fn probe_claude(client: &reqwest::blocking::Client) -> UnlockItem {
    let loc = client
        .get("https://claude.ai/cdn-cgi/trace")
        .send()
        .ok()
        .and_then(|r| read_bounded(r, 8 * 1024).ok())
        .and_then(|(_, _, body)| parse_trace_loc(&body));
    let Some(loc) = loc else {
        return UnlockItem {
            service: "Claude",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接超时或无法访问".into(),
        };
    };
    if is_claude_blocked_loc(&loc) {
        return UnlockItem {
            service: "Claude",
            status: UnlockStatus::Blocked,
            region: loc,
            detail: "当前地区不受支持".into(),
        };
    }
    match client.get("https://claude.ai/").send() {
        Ok(resp) => {
            let (status, final_url, body) =
                read_bounded(resp, 32 * 1024).unwrap_or((0, String::new(), String::new()));
            let lower = body.to_ascii_lowercase();
            if final_url.contains("unavailable") || lower.contains("app unavailable") {
                UnlockItem {
                    service: "Claude",
                    status: UnlockStatus::Blocked,
                    region: loc,
                    detail: "服务提示地区不可用".into(),
                }
            } else if status > 0 && status < 500 {
                UnlockItem {
                    service: "Claude",
                    status: UnlockStatus::Unlocked,
                    region: loc,
                    detail: "地区支持".into(),
                }
            } else {
                UnlockItem {
                    service: "Claude",
                    status: UnlockStatus::Error,
                    region: loc,
                    detail: format!("HTTP {status}"),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "Claude",
            status: UnlockStatus::Error,
            region: loc,
            detail: "连接失败".into(),
        },
    }
}

fn probe_gemini(client: &reqwest::blocking::Client) -> UnlockItem {
    match client.get("https://gemini.google.com/").send() {
        Ok(resp) => {
            let (status, final_url, body) =
                read_bounded(resp, MAX_READ_BYTES).unwrap_or((0, String::new(), String::new()));
            if status == 0 || status >= 500 {
                return UnlockItem {
                    service: "Gemini",
                    status: UnlockStatus::Error,
                    region: String::new(),
                    detail: format!("HTTP {status}"),
                };
            }
            if final_url.contains("gemini.google.com/faq")
                || body.contains("Gemini isn't currently supported in your country")
            {
                return UnlockItem {
                    service: "Gemini",
                    status: UnlockStatus::Blocked,
                    region: String::new(),
                    detail: "当前地区不可用".into(),
                };
            }
            let unlocked = body.contains("45631641,null,true") || body.contains("WIZ_global_data");
            let region = extract_json_code(&body, r#""2,1,200,""#)
                .or_else(|| extract_json_code(&body, r#""gl":""#))
                .unwrap_or_default();
            if unlocked {
                UnlockItem {
                    service: "Gemini",
                    status: UnlockStatus::Unlocked,
                    region,
                    detail: "网页端可用".into(),
                }
            } else {
                UnlockItem {
                    service: "Gemini",
                    status: UnlockStatus::Blocked,
                    region,
                    detail: "未检测到可用标记".into(),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "Gemini",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接失败".into(),
        },
    }
}

fn probe_netflix(client: &reqwest::blocking::Client) -> UnlockItem {
    let check_title = |id: &str| -> Option<(u16, String)> {
        let resp = client
            .get(format!("https://www.netflix.com/title/{id}"))
            .send()
            .ok()?;
        let status = resp.status().as_u16();
        let origin = resp
            .headers()
            .get("x-originating-url")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| resp.url().as_str().to_owned());
        Some((status, origin))
    };
    let Some((non_orig_status, non_orig_url)) = check_title("81280792") else {
        return UnlockItem {
            service: "Netflix",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接超时".into(),
        };
    };
    if non_orig_status == 200 {
        return UnlockItem {
            service: "Netflix",
            status: UnlockStatus::Unlocked,
            region: parse_netflix_region(&non_orig_url),
            detail: "完整解锁（含非自制剧）".into(),
        };
    }
    if non_orig_status == 403 {
        return UnlockItem {
            service: "Netflix",
            status: UnlockStatus::Blocked,
            region: String::new(),
            detail: "IP 被拦截 (403)".into(),
        };
    }
    if let Some((orig_status, orig_url)) = check_title("80018499") {
        if orig_status == 200 {
            return UnlockItem {
                service: "Netflix",
                status: UnlockStatus::OriginalsOnly,
                region: parse_netflix_region(&orig_url),
                detail: "仅解锁自制剧".into(),
            };
        }
    }
    UnlockItem {
        service: "Netflix",
        status: UnlockStatus::Blocked,
        region: String::new(),
        detail: format!("HTTP {non_orig_status}"),
    }
}

fn probe_youtube(client: &reqwest::blocking::Client) -> UnlockItem {
    match client
        .get("https://www.youtube.com/premium")
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
    {
        Ok(resp) => {
            let (status, _, body) =
                read_bounded(resp, MAX_READ_BYTES).unwrap_or((0, String::new(), String::new()));
            if status != 200 {
                return UnlockItem {
                    service: "YouTube Premium",
                    status: UnlockStatus::Error,
                    region: String::new(),
                    detail: format!("HTTP {status}"),
                };
            }
            let region = extract_json_code(&body, r#""INNERTUBE_CONTEXT_GL":""#)
                .or_else(|| extract_json_code(&body, r#""GL":""#))
                .unwrap_or_default();
            if body.contains("YouTube Premium is not available in your country") {
                UnlockItem {
                    service: "YouTube Premium",
                    status: UnlockStatus::Blocked,
                    region,
                    detail: "当前地区不可用".into(),
                }
            } else {
                UnlockItem {
                    service: "YouTube Premium",
                    status: UnlockStatus::Unlocked,
                    region,
                    detail: "可访问送中检测正常".into(),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "YouTube Premium",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接失败".into(),
        },
    }
}

fn probe_disney(client: &reqwest::blocking::Client) -> UnlockItem {
    match client.get("https://www.disneyplus.com/").send() {
        Ok(resp) => {
            let (status, final_url, body) =
                read_bounded(resp, 64 * 1024).unwrap_or((0, String::new(), String::new()));
            let lower = body.to_ascii_lowercase();
            if status == 403 || final_url.contains("unavailable") || lower.contains("not available in your region") {
                UnlockItem {
                    service: "Disney+",
                    status: UnlockStatus::Blocked,
                    region: String::new(),
                    detail: "地区受限或被拦截".into(),
                }
            } else if (200..400).contains(&status) {
                let region = extract_json_code(&body, r#""countryCode":""#).unwrap_or_default();
                UnlockItem {
                    service: "Disney+",
                    status: UnlockStatus::Unlocked,
                    region,
                    detail: "主页可访问".into(),
                }
            } else {
                UnlockItem {
                    service: "Disney+",
                    status: UnlockStatus::Error,
                    region: String::new(),
                    detail: format!("HTTP {status}"),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "Disney+",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接失败".into(),
        },
    }
}

fn probe_spotify(client: &reqwest::blocking::Client) -> UnlockItem {
    match client
        .get("https://open.spotify.com/")
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
    {
        Ok(resp) => {
            let (status, _, body) =
                read_bounded(resp, 64 * 1024).unwrap_or((0, String::new(), String::new()));
            if body.contains("Spotify is currently not available in your country") || status == 403 {
                UnlockItem {
                    service: "Spotify",
                    status: UnlockStatus::Blocked,
                    region: String::new(),
                    detail: "地区不可用".into(),
                }
            } else if (200..400).contains(&status) {
                UnlockItem {
                    service: "Spotify",
                    status: UnlockStatus::Unlocked,
                    region: extract_json_code(&body, r#""market":""#).unwrap_or_default(),
                    detail: "网页版可访问".into(),
                }
            } else {
                UnlockItem {
                    service: "Spotify",
                    status: UnlockStatus::Error,
                    region: String::new(),
                    detail: format!("HTTP {status}"),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "Spotify",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接失败".into(),
        },
    }
}

fn probe_tiktok(client: &reqwest::blocking::Client) -> UnlockItem {
    match client
        .get("https://www.tiktok.com/api/v1/item_list/?aid=1988&count=1")
        .send()
    {
        Ok(resp) => {
            let (status, _, body) =
                read_bounded(resp, 32 * 1024).unwrap_or((0, String::new(), String::new()));
            let region = extract_json_code(&body, r#""region":""#).unwrap_or_default();
            if status == 403 || matches!(region.as_str(), "CN" | "HK") {
                UnlockItem {
                    service: "TikTok",
                    status: UnlockStatus::Blocked,
                    region,
                    detail: "地区或 IP 受限".into(),
                }
            } else if (200..400).contains(&status) {
                UnlockItem {
                    service: "TikTok",
                    status: UnlockStatus::Unlocked,
                    region,
                    detail: "接口可访问".into(),
                }
            } else {
                UnlockItem {
                    service: "TikTok",
                    status: UnlockStatus::Error,
                    region,
                    detail: format!("HTTP {status}"),
                }
            }
        }
        Err(_) => UnlockItem {
            service: "TikTok",
            status: UnlockStatus::Error,
            region: String::new(),
            detail: "连接失败".into(),
        },
    }
}

pub(crate) fn run_unlock_checks(port: u16) -> Result<Vec<UnlockItem>> {
    let client = build_client(port, 8)?;
    let probes: [fn(&reqwest::blocking::Client) -> UnlockItem; 8] = [
        probe_chatgpt,
        probe_claude,
        probe_gemini,
        probe_netflix,
        probe_youtube,
        probe_disney,
        probe_spotify,
        probe_tiktok,
    ];
    let items = std::thread::scope(|scope| {
        let handles: Vec<_> = probes
            .iter()
            .map(|&f| {
                let c = client.clone();
                scope.spawn(move || f(&c))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or(UnlockItem {
                    service: "未知",
                    status: UnlockStatus::Error,
                    region: String::new(),
                    detail: "任务异常".into(),
                })
            })
            .collect::<Vec<_>>()
    });
    Ok(items)
}

/// Pure offline unit verification called by `--check-activity`. Zero network.
pub(crate) fn offline_check() -> Result<()> {
    ensure!(parse_trace_loc("fl=1\nloc=JP\ntls=TLSv1.3\n").as_deref() == Some("JP"));
    ensure!(parse_trace_loc("loc=invalid\n").is_none());
    ensure!(is_openai_blocked_loc("CN") && is_openai_blocked_loc("HK") && !is_openai_blocked_loc("JP"));
    ensure!(is_claude_blocked_loc("HK") && !is_claude_blocked_loc("US"));
    ensure!(parse_netflix_region("https://www.netflix.com/jp/title/81280792") == "JP");
    ensure!(parse_netflix_region("https://www.netflix.com/title/81280792") == "US");
    ensure!(parse_netflix_region("https://www.netflix.com/sg-en/title/81280792") == "SG");
    ensure!(
        extract_json_code(r#"{"INNERTUBE_CONTEXT_GL":"TW"}"#, r#""INNERTUBE_CONTEXT_GL":""#)
            .as_deref()
            == Some("TW")
    );
    let sb = parse_exit_ip_ipsb(
        r#"{"ip":"203.0.113.5","country":"Japan","country_code":"JP","region":"Tokyo","city":"Tokyo","organization":"AS12345 Example\nNet"}"#,
    )
    .ok_or_else(|| anyhow!("ipsb"))?;
    ensure!(sb.ip == "203.0.113.5" && sb.country == "Japan (JP)" && !sb.org.contains('\n'));
    let whois = parse_exit_ip_ipwhois(
        r#"{"success":true,"ip":"198.51.100.7","country":"Singapore","country_code":"SG","region":"Central","city":"Singapore","connection":{"org":"Cloud Example"}}"#,
    )
    .ok_or_else(|| anyhow!("ipwhois"))?;
    ensure!(whois.ip == "198.51.100.7" && whois.country == "Singapore (SG)" && whois.org == "Cloud Example");
    ensure!(parse_exit_ip_ipwhois(r#"{"success":false,"ip":"1.1.1.1"}"#).is_none());
    Ok(())
}
