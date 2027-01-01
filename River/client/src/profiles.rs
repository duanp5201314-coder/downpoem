use crate::{engine, platform};
use anyhow::{anyhow, ensure, Context, Result};
use reqwest::{blocking::Client, Url};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
const CURRENT_LIBRARY: &str = "library-017.dat";
const PREVIOUS_LIBRARY: &str = "library-016.dat";
pub const DIRECT: &str = "mode: rule\nrules:\n  - MATCH,DIRECT\n";
const LIMIT: usize = 8 * 1024 * 1024;
pub const VERGE: &str = "io.github.clash-verge-rev.clash-verge-rev";
pub fn verge_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|p| p.join(VERGE))
}
#[cfg(not(feature = "preview"))]
pub fn data_dir() -> Result<PathBuf> {
    let p = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("找不到用户目录")?)
        .join("RiverMihomo");
    crate::user_data::directory(&p).context("无法安全打开应用目录")?;
    Ok(p)
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "crate::refresh::Hints::is_empty")]
    pub(crate) refresh: crate::refresh::Hints,
    #[serde(default, skip_serializing_if = "crate::selections::Choices::is_empty")]
    pub(crate) choices: crate::selections::Choices,
    // Optional, inactive snapshots. Never used to compile or route implicitly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<crate::layers::Layer>,
    #[serde(default)]
    pub enhancement: crate::enhance::Enhancement,
    #[serde(default)]
    pub schedule: crate::schedule::Schedule,
    #[serde(default)]
    pub usage: Option<crate::fetchinfo::Usage>,
    #[serde(default)]
    pub overrides: Vec<String>,
    pub name: String,
    pub url: Option<String>,
    pub yaml: String,
    pub updated: u64,
}
impl Profile {
    pub(crate) fn effective_yaml(&self) -> Result<String> {
        self.enhancement.ensure_safe()?;
        self.archival_yaml()
    }

    /// Static inspection/backup validation only. Running a profile or
    /// converting its cached result to an independent copy requires the guard.
    pub(crate) fn archival_yaml(&self) -> Result<String> {
        let p = self;
        // Never reserialize unmodified YAML. Protocol 1 binds the exact bytes.
        let base = p.base()?;
        if p.overrides.is_empty() {
            return Ok(base.to_owned());
        };
        let mut doc = engine::normalize(base)?;
        let mut rules: Vec<_> = p
            .overrides
            .iter()
            .cloned()
            .map(serde_yaml::Value::String)
            .collect();
        let base = doc["rules"].as_sequence().context("配置缺少基础规则")?;
        rules.extend_from_slice(base);
        doc["rules"] = serde_yaml::Value::Sequence(rules);
        serde_yaml::to_string(&doc).map_err(|_| anyhow!("合并规则失败"))
    }

    pub(crate) fn base(&self) -> Result<&str> {
        if self.enhancement.active() {
            self.enhancement
                .rendered
                .as_deref()
                .context("请重新预览并保存扩展配置")
        } else {
            Ok(&self.yaml)
        }
    }
    /// Freeze the result for rollback without duplicating a script or schedule.
    pub fn backup_copy(&self) -> Result<Self> {
        self.enhancement.ensure_safe()?;
        Ok(Self {
            refresh: Default::default(),
            name: format!("{} · 备份", self.name.chars().take(57).collect::<String>()),
            snapshots: Vec::new(),
            url: None,
            usage: None,
            schedule: Default::default(),
            updated: self.updated,
            yaml: self.base()?.to_owned(),
            overrides: self.overrides.clone(),
            choices: self.choices.clone(),
            enhancement: Default::default(),
        })
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Library {
    pub profiles: Vec<Profile>, // index from 1. Slot 0 is always the built-in profile.
    pub selected: usize,
    pub port: u16,
    pub exe: PathBuf,
    #[serde(default)]
    pub use_bundle: bool,
    pub dark: bool,
    #[serde(default)]
    pub follow_system: bool,
    #[serde(default)]
    pub default_by_latency: bool,
    #[serde(default)]
    pub core_on_tun_home: bool,
    pub hide_on_close: bool,
    #[serde(default = "default_true")]
    pub auto_close_connections: bool,
    #[serde(default)]
    pub silent_start: bool,
    #[serde(default)]
    pub auto_start_core: bool,
    #[serde(default)]
    pub global_hotkeys: bool,
    #[serde(default)]
    pub env_shell: u8,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub use_default_bypass: bool,
    #[serde(default)]
    pub custom_bypass: String,
    #[serde(default)]
    pub proxy_guard: bool,
    #[serde(default)]
    pub latency_url: String,
    #[serde(default)]
    pub latency_timeout_ms: u32,
    #[serde(default)]
    pub auto_backup_on_change: bool,
    #[serde(default = "default_true")]
    pub check_river_updates: bool,
}
impl Default for Library {
    fn default() -> Self {
        Self {
            profiles: vec![],
            selected: 0,
            port: 17890,
            exe: crate::bundle::core(),
            use_bundle: true,
            dark: false,
            follow_system: false,
            default_by_latency: false,
            core_on_tun_home: false,
            hide_on_close: true,
            auto_close_connections: true,
            silent_start: false,
            auto_start_core: false,
            global_hotkeys: false,
            env_shell: 0,
            allow_lan: false,
            use_default_bypass: true,
            custom_bypass: String::new(),
            proxy_guard: false,
            latency_url: String::new(),
            latency_timeout_ms: 0,
            auto_backup_on_change: false,
            check_river_updates: true,
        }
    }
}
impl Library {
    pub fn effective_bypass(&self) -> Option<String> {
        platform::normalize_bypass(self.use_default_bypass, &self.custom_bypass)
    }
    pub fn effective_latency_url(&self) -> &str {
        let trimmed = self.latency_url.trim();
        if !trimmed.is_empty() && valid_latency_url(trimmed) {
            trimmed
        } else {
            crate::api::DEFAULT_LATENCY_URL
        }
    }
    pub fn effective_latency_timeout(&self) -> u32 {
        if self.latency_timeout_ms == 0 {
            5000
        } else {
            self.latency_timeout_ms.clamp(1000, 15000)
        }
    }
    pub fn selected_profile(&self) -> Option<&Profile> {
        self.selected
            .checked_sub(1)
            .and_then(|i| self.profiles.get(i))
    }
    pub fn title(&self) -> &str {
        self.selected_profile()
            .map(|p| p.name.as_str())
            .unwrap_or("本机直连")
    }
    #[cfg(test)]
    pub fn yaml(&self) -> &str {
        self.selected_profile()
            .map(|p| p.yaml.as_str())
            .unwrap_or(DIRECT)
    }
    pub fn effective_yaml(&self) -> Result<String> {
        let Some(p) = self.selected_profile() else {
            return Ok(DIRECT.to_owned());
        };
        p.effective_yaml()
    }
    #[cfg(any(not(feature = "preview"), test))]
    pub fn load(dir: &Path) -> Result<Self> {
        Self::read(dir, false)
    }
    /// Only the desktop applies first-run UI defaults. Read-only inspection
    /// and grant preparation must see the literal preferences on disk.
    pub fn open_desktop(dir: &Path) -> Result<Self> {
        Self::read(dir, true)
    }
    /// Deny changes to the selected encrypted file until the incoming
    /// desktop has read it again after BEGIN. No writes or migration here.
    pub(crate) fn pin_for_handover(dir: &Path) -> Result<Option<crate::local_file::Input>> {
        for name in [CURRENT_LIBRARY, PREVIOUS_LIBRARY, "library.dat"] {
            let file = dir.join(name);
            if file.try_exists()? {
                return Ok(Some(crate::local_file::Input::open(&file)?));
            }
        }
        Ok(None)
    }
    fn read(dir: &Path, desktop: bool) -> Result<Self> {
        // A damaged newer library must never silently roll back to older
        // preferences, credentials, or an outdated subscription.
        for name in [CURRENT_LIBRARY, PREVIOUS_LIBRARY, "library.dat"] {
            let file = dir.join(name);
            if !file.try_exists()? {
                continue;
            }
            let data = fs::read(file).context("无法读取配置库")?;
            let mut library = Self::from_snapshot(&data, name == "library.dat", desktop)?;
            if desktop && name != CURRENT_LIBRARY {
                library.hide_on_close = true;
            }
            return Ok(library);
        }
        Ok(Self::default())
    }
    // Pure in-memory normalization. A named snapshot can be checked without
    // consulting any sibling files or opening a live library or proxy journal.
    pub(crate) fn from_snapshot(data: &[u8], legacy: bool, desktop: bool) -> Result<Self> {
        let raw = platform::open_sealed(data)
            .map_err(|_| anyhow!("当前 Windows 账户无法解密配置库，原文件已保留"))?;
        let mut library: Self =
            serde_json::from_slice(&raw).map_err(|_| anyhow!("配置库格式异常，原文件已保留"))?;
        ensure!(
            library.selected <= library.profiles.len() && library.port > 0,
            "配置库索引或端口无效"
        );
        ensure!(
            library.profiles.iter().all(|p| p.choices.sane()),
            "配置库的节点选择记录无效"
        );
        for p in &library.profiles {
            p.refresh.verify(p.url.is_some())?;
        }
        // Some copied libraries retain the old filename but already carry the
        // user's explicit core choice. Only infer a path for an unmarked file.
        // Deserialize a tiny projection on the legacy path so a normal launch
        // doesn't allocate a second copy of the profiles or their YAML.
        #[derive(Deserialize)]
        struct CoreChoice {
            use_bundle: Option<bool>,
        }
        if library.use_bundle {
            library.exe = crate::bundle::core();
        } else if legacy
            && serde_json::from_slice::<CoreChoice>(&raw)?
                .use_bundle
                .is_none()
        {
            library.exe = crate::bundle::migrate(&library.exe);
            library.use_bundle = crate::bundle::bundled(&library.exe);
        }
        // Keep the requested tray behavior even for a library saved before
        // the old client default was changed. Never write the old file.
        if legacy && desktop {
            library.hide_on_close = true;
        }
        Ok(library)
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        ensure!(
            self.port > 0 && self.selected <= self.profiles.len(),
            "无效的配置索引或端口"
        );
        ensure!(
            self.profiles.iter().all(|p| p.choices.sane()),
            "配置库的节点选择记录无效"
        );
        for p in &self.profiles {
            p.refresh.verify(p.url.is_some())?;
        }
        let encrypted = platform::seal(&serde_json::to_vec(self)?).map_err(anyhow::Error::msg)?;
        platform::write_atomic(&dir.join(CURRENT_LIBRARY), &encrypted).map_err(anyhow::Error::msg)
    }
    pub fn remove(&mut self, i: usize) {
        self.profiles.remove(i);
        match self.selected.cmp(&(i + 1)) {
            std::cmp::Ordering::Equal => self.selected = 0,
            std::cmp::Ordering::Greater => self.selected -= 1,
            _ => (),
        }
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn valid_latency_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() <= 256
        && trimmed.bytes().all(|b| b.is_ascii_graphic())
        && Url::parse(trimmed).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
        })
}

pub(crate) fn parse_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).map_err(|_| anyhow!("订阅地址格式无效"))?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "请使用 HTTPS 订阅地址，不支持在域名前嵌入用户名和密码"
    );
    Ok(url)
}
fn read_limited(reader: impl Read) -> Result<String> {
    let mut buf = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| anyhow!("读取配置失败"))?;
    ensure!(buf.len() <= LIMIT, "单份配置不能超过 8 MiB");
    String::from_utf8(buf).map_err(|_| anyhow!("请提供 UTF-8 文本格式的 Mihomo YAML 配置"))
}
fn check_response(status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap) -> Result<()> {
    ensure!(
        status.is_success(),
        "订阅服务器返回 HTTP {}",
        status.as_u16()
    );
    ensure!(
        status != reqwest::StatusCode::PARTIAL_CONTENT
            && !headers.contains_key(reqwest::header::CONTENT_RANGE),
        "订阅服务器仅返回部分内容，请稍后再试"
    );
    Ok(())
}
fn download(url: Url, custom: Option<&str>) -> Result<(String, Option<crate::fetchinfo::Usage>)> {
    let (agent, policy) = crate::refresh::request_settings(custom)?;
    let client = Client::builder()
        .user_agent(agent)
        .https_only(true)
        .referer(false)
        .redirect(policy)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| anyhow!("无法初始化订阅下载器"))?;
    let response = client.get(url).send().map_err(|e| {
        if e.is_timeout() {
            anyhow!("订阅请求超时，请检查网络连接")
        } else {
            anyhow!("获取订阅失败，请检查 HTTPS 地址、证书或网络连接")
        }
    })?;
    check_response(response.status(), response.headers())?;
    let usage = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|value| value.to_str().ok())
        .and_then(crate::fetchinfo::parse);
    Ok((read_limited(response)?, usage))
}
pub enum Source {
    File(PathBuf),
    Url(String, Option<String>),
    Text(String),
    Verge(VergeItem),
}
pub(crate) fn prepare_input(yaml: String, local_path: Option<&Path>) -> Result<String> {
    ensure!(yaml.len() <= LIMIT, "单份配置不能超过 8 MiB");
    let yaml = match crate::node_links::convert(&yaml)? {
        Some(text) => text,
        None => match local_path {
            Some(path) => crate::inline_files::expand(path, &yaml)?,
            None => yaml,
        },
    };
    ensure!(yaml.len() <= LIMIT, "转换后的配置不能超过 8 MiB");
    ensure!(
        !yaml.trim_start_matches('\u{feff}').trim().is_empty(),
        "配置内容为空"
    );
    Ok(yaml)
}
pub fn import(name: String, source: Source) -> Result<Profile> {
    import_with_document(name, source).map(|(profile, _)| profile)
}

pub(crate) fn import_with_document(name: String, source: Source) -> Result<(Profile, serde_yaml::Value)> {
    let mut choices = crate::selections::Choices::default();
    let mut refresh = crate::refresh::Hints::default();
    let mut usage = None;
    let mut snapshots = Vec::new();
    let mut local_path = None;
    let (yaml, url) = match source {
        Source::Url(raw, custom) => {
            let url = parse_url(&raw)?;
            let (yaml, info) = download(url, custom.as_deref())?;
            usage = info;
            (yaml, Some(raw.trim().to_owned()))
        }
        Source::File(p) => {
            let text = read_limited(fs::File::open(&p).context("无法打开配置文件")?)?;
            local_path = Some(p);
            (text, None)
        }
        Source::Text(text) => (text, None),
        Source::Verge(item) => {
            let text = read_limited(
                crate::inline_files::open_checked(&item.path)
                    .context("原版配置文件不存在或不可读")?,
            )?;
            choices = item.choices;
            refresh = item.refresh;
            refresh.verify(item.url.is_some())?;
            if item.include_extensions {
                let links = item
                    .links
                    .as_deref()
                    .context("无法读取扩展关联。可取消勾选后仅导入基本配置")?;
                snapshots = crate::compat::attached(&item.path, links)?;
                ensure!(
                    snapshots.len() <= 7 && snapshots.iter().all(|s| s.source.len() <= 256 * 1024),
                    "关联扩展超出限制。请先精简到每项 256 KiB 以内，或取消勾选后导入基本配置"
                );
            }
            if item.local {
                local_path = Some(item.path);
            }
            (text, item.url)
        }
    };
    let yaml = prepare_input(yaml, local_path.as_deref())?;
    ensure!(
        !name.trim().is_empty()
            && name.chars().count() <= 64
            && !name.chars().any(char::is_control),
        "请输入 1 至 64 个字符的名称"
    );
    let doc = engine::normalize(&yaml)?;
    let profile = Profile {
        refresh,
        choices,
        snapshots,
        enhancement: Default::default(),
        schedule: Default::default(),
        usage,
        overrides: vec![],
        name: name.trim().to_string(),
        url,
        yaml,
        updated: now(),
    };
    Ok((profile, doc))
}

#[derive(Clone)]
pub struct VergeItem {
    links: Option<std::sync::Arc<crate::compat::Index>>,
    pub(crate) refresh: crate::refresh::Hints,
    pub(crate) review_update: bool,
    pub(crate) choices: crate::selections::Choices,
    pub include_extensions: bool,
    pub local: bool,
    pub name: String,
    pub path: PathBuf,
    pub url: Option<String>,
}
// Import snapshots only on an explicit click. Do not execute profile scripts.
pub(crate) struct Catalog {
    pub items: Vec<VergeItem>,
    pub skipped: usize,
    pub local_only: usize,
}
#[cfg(test)]
pub fn list_verge(dir: &Path) -> Result<Vec<VergeItem>> {
    Ok(read_index(&dir.join("profiles.yaml"))?.items)
}

pub(crate) fn read_index(index: &Path) -> Result<Catalog> {
    ensure!(
        index
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("profiles.yaml")),
        "请选择原版数据目录或其副本中的 profiles.yaml"
    );
    let dir = index.parent().context("找不到索引所在目录")?;
    #[derive(Deserialize)]
    struct Item {
        #[serde(default)]
        selected: serde_yaml::Value,
        #[serde(default)]
        option: serde_yaml::Value,
        name: Option<String>,
        file: Option<String>,
        url: Option<String>,
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    #[derive(Deserialize)]
    struct Index {
        items: Vec<Item>,
    }
    let text = read_limited(
        crate::inline_files::open_checked(index)
            .context("未找到 Clash Verge 订阅索引，可改用本地文件导入")?,
    )?;
    let idx: Index = serde_yaml::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| anyhow!("原版索引格式不兼容，请用文件导入"))?;
    let folder = dir.join("profiles");
    let mut out = Vec::new();
    let mut skipped = 0;
    let mut local_only = 0;
    // The index is untrusted. Bound file opens even if aliases or duplicate
    // entries repeatedly request the same local file.
    ensure!(idx.items.len() <= 4096, "索引过大，请按单个 YAML 导入");
    // Parse only once per selected index. A broken extension mapping must not
    // prevent importing the basic profile when the extra option is off.
    let links = crate::compat::parse(&text).ok().map(std::sync::Arc::new);
    for item in idx.items {
        if !matches!(item.kind.as_deref(), Some("local" | "remote")) {
            continue;
        }
        let Some(file) = item.file.filter(|s| crate::compat::safe_file(s, false)) else {
            skipped += 1;
            continue;
        };
        let p = folder.join(file);
        if crate::inline_files::open_checked(&p).is_err() {
            skipped += 1;
            continue;
        }
        let name = item
            .name
            .filter(|n| {
                !n.trim().is_empty()
                    && !n.contains("://")
                    && !n.contains('?')
                    && !n.chars().any(char::is_control)
                    && n.chars().count() <= 64
            })
            .unwrap_or_else(|| format!("原版配置 {}", out.len() + 1));
        let local = item.kind.as_deref() == Some("local");
        let url = item.url.filter(|s| !local && parse_url(s).is_ok());
        if !local && url.is_none() {
            local_only += 1;
        }
        let (refresh, review_update) = if url.is_some() {
            crate::refresh::Hints::inspect(&item.option)
        } else {
            (Default::default(), false)
        };
        out.push(VergeItem {
            refresh,
            review_update,
            links: links.clone(),
            choices: crate::selections::Choices::import(&item.selected),
            name,
            path: p,
            url,
            local,
            include_extensions: false,
        });
    }
    ensure!(!out.is_empty(), "没有找到可导入的本地或远程 YAML 配置");
    Ok(Catalog {
        items: out,
        skipped,
        local_only,
    })
}

pub(crate) fn core_dir(dir: &Path, exe: &Path) -> PathBuf {
    // Separate cache, GEO files and profile state from custom and older cores.
    dir.join(if crate::bundle::bundled(exe) {
        "core-bundled-017-full5"
    } else {
        "core"
    })
}
fn existing_geo(dir: &Path, name: &str, expected: &str, bundled: bool) -> Result<bool> {
    let dest = dir.join(name);
    if !dest.try_exists()? {
        return Ok(false);
    }
    if bundled {
        let input = crate::inline_files::open_checked(&dest)
            .map_err(|_| anyhow!("无法读取独立缓存 {name}，原文件已保留"))?;
        crate::bundle::check_geo(name, expected, input).map_err(|_| {
            anyhow!("独立缓存 {name} 校验失败，原文件已保留。请检查本机独立缓存目录")
        })?;
    }
    Ok(true)
}
pub(crate) fn inspect_geo_cache(dir: &Path) -> Result<usize> {
    let mut count = 0;
    for (name, expected) in crate::bundle::GEO {
        count += usize::from(existing_geo(dir, name, expected, true)?);
    }
    Ok(count)
}
pub fn prepare_geo(exe: &Path, dir: &Path) -> Result<()> {
    use std::io::Seek;
    let _core_dir = crate::user_data::directory(dir).context("无法安全打开独立内核目录")?;
    let Some(parent) = exe.parent() else {
        return Ok(());
    };
    let bundled = crate::bundle::bundled(exe);
    for (name, expected) in crate::bundle::GEO {
        if existing_geo(dir, name, expected, bundled)? {
            continue;
        }
        let src = parent.join("resources").join(name);
        if bundled || src.is_file() {
            let file = if bundled {
                let mut input = crate::inline_files::open_checked(&src)
                    .map_err(|_| anyhow!("缺少内核地理数据 {name}"))?;
                crate::bundle::check_geo(name, expected, &mut input)?;
                input.rewind().context("无法读取已校验的地理数据")?;
                input
            } else {
                fs::File::open(src).with_context(|| format!("缺少内核地理数据 {name}"))?
            };
            platform::copy_resource(&dir.join(name), file).map_err(anyhow::Error::msg)?;
        }
    }
    Ok(())
}
pub fn pick_file(exe: bool) -> Option<PathBuf> {
    pick_with_filter(if exe {
        "Mihomo (*.exe)\0*.exe\0\0"
    } else {
        "Mihomo YAML 或节点列表\0*.yaml;*.yml;*.txt\0\0"
    })
}
pub fn pick_with_filter(spec: &str) -> Option<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let filter: Vec<u16> = spec.encode_utf16().collect();
    let mut buf = vec![0u16; 32768];
    let mut open: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    open.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    open.lpstrFilter = filter.as_ptr();
    open.lpstrFile = buf.as_mut_ptr();
    open.nMaxFile = buf.len() as u32;
    open.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    if unsafe { GetOpenFileNameW(&mut open) } == 0 {
        return None;
    }
    Some(OsString::from_wide(&buf[..buf.iter().position(|&c| c == 0)?]).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn importing_https_only() {
        for url in [
            "http://host/foo",
            "ftp://foo/",
            "https://a:b@example.com",
            "nope",
        ] {
            assert!(parse_url(url).is_err())
        }
        assert!(parse_url(" https://example.com/token?data=123 ").is_ok());
        assert!(read_limited(vec![0; LIMIT + 1].as_slice()).is_err());
    }
    #[test]
    fn priority_rules_do_not_change_subscription() {
        let mut p = import("test".into(), Source::Text(DIRECT.into())).unwrap();
        p.overrides = vec!["DOMAIN,example.org,REJECT".into()];
        let lib = Library {
            profiles: vec![p],
            selected: 1,
            ..Default::default()
        };
        let yaml = lib.effective_yaml().unwrap();
        assert!(yaml.find("DOMAIN,").unwrap() < yaml.find("MATCH,").unwrap());
        assert_eq!(lib.yaml(), DIRECT);
    }
    #[test]
    fn node_only_subscription_keeps_generated_catchall() {
        let mut p = import(
            "demo".into(),
            Source::Text("proxies:\n- { name: test, type: direct }".into()),
        )
        .unwrap();
        p.overrides = vec!["DOMAIN,example.org,REJECT".into()];
        let lib = Library {
            profiles: vec![p],
            selected: 1,
            ..Default::default()
        };
        let yaml = lib.effective_yaml().unwrap();
        let doc = engine::normalize(&yaml).unwrap();
        assert_eq!(doc["rules"][1], "MATCH,节点选择");
    }
    #[test]
    fn encrypted_round_trip() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rvtests")
            .join(format!("test-profiles-{}", std::process::id()));
        fs::create_dir_all(root.parent().unwrap()).unwrap();
        crate::user_data::directory(&root).unwrap();
        let mut lib = Library::default();
        let p = import("工作".to_string(), Source::Text(DIRECT.to_string())).unwrap();
        lib.profiles = vec![p.clone(), p];
        lib.profiles[1].url = Some("https://example.org/unique-private-placeholder".into());
        lib.selected = 2;
        lib.save(&root).unwrap();
        let sealed = fs::read(root.join(CURRENT_LIBRARY)).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("unique-private-placeholder"));
        let mut stored = Library::load(&root).unwrap();
        assert_eq!(stored.title(), "工作");
        assert!(stored.selected_profile().unwrap().url.is_some());
        stored.remove(0);
        assert_eq!(stored.selected, 1);
        stored.remove(0);
        assert_eq!(stored.selected, 0);
        stored.save(&root).unwrap();
        assert_eq!(Library::load(&root).unwrap().profiles.len(), 0)
    }
    #[test]
    fn migration_keeps_profile_grant_bytes_and_old_file_untouched() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rvtests")
            .join(format!("legacy-{}-{}", now(), std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let raw = "\u{feff}mode: rule\r\nrules: ['MATCH,DIRECT']\r\n";
        let old = serde_json::json!({
            "profiles":[{"name":"原有配置","overrides":[],"url":null,"yaml":raw,"updated":1000}],
            "selected":1,"port":18018,"dark":true,"hide_on_close":false,
            "exe":r"C:\Program Files\Clash Verge\verge-mihomo.exe"
        });
        let saved = platform::seal(&serde_json::to_vec(&old).unwrap()).unwrap();
        let previous = root.join("library.dat");
        fs::write(&previous, &saved).unwrap();
        assert!(!Library::load(&root).unwrap().hide_on_close);
        let mut current = Library::open_desktop(&root).unwrap();
        assert!(!root.join(CURRENT_LIBRARY).exists());
        assert_eq!(current.exe, crate::bundle::core());
        assert!(current.use_bundle && current.hide_on_close && current.dark);
        assert!(!current.follow_system);
        assert!(!current.default_by_latency);
        assert_eq!(current.port, 18018);
        assert_eq!(current.effective_yaml().unwrap(), raw);
        assert_eq!(current.selected_profile().unwrap().schedule.minutes, 0);
        crate::tunnel::validate_service_profile(&current.effective_yaml().unwrap()).unwrap();
        current.dark = false;
        current.follow_system = true;
        current.default_by_latency = true;
        current.hide_on_close = false;
        current.save(&root).unwrap();
        let next = Library::open_desktop(&root).unwrap();
        assert!(!next.hide_on_close);
        assert!(!next.dark);
        assert!(next.follow_system);
        assert!(next.default_by_latency);
        assert_eq!(next.effective_yaml().unwrap(), raw);
        assert_eq!(fs::read(previous).unwrap(), saved);
    }
    #[test]
    fn backup_refuses_script_results_and_preserves_safe_yaml() {
        let mut lib = Library::default();
        let mut p = import("测试".into(), Source::Text(DIRECT.into())).unwrap();
        p.url = Some("https://example.invalid".into());
        p.enhancement.merge = "mode: direct".into();
        p.enhancement.script = "throw 0".into();
        p.enhancement.rendered = Some("mode: direct\r\nrules: ['MATCH,DIRECT']\r\n".into());
        p.overrides.push("DOMAIN,local.invalid,REJECT".into());
        p.schedule.set_minutes(60, 100);
        p.schedule.pending = Some("rules: ['MATCH,REJECT']".into());
        lib.profiles.push(p);
        lib.selected = 1;
        assert!(lib.effective_yaml().is_err());
        assert!(lib.profiles[0].backup_copy().is_err());
        let p = &mut lib.profiles[0];
        p.enhancement.script.clear();
        p.enhancement = p.enhancement.compile(&p.yaml, &p.name).unwrap();
        let first = lib.effective_yaml().unwrap();
        let snap = lib.profiles[0].backup_copy().unwrap();
        assert!(
            snap.url.is_none()
                && !snap.enhancement.active()
                && snap.schedule.pending.is_none()
                && snap.schedule.minutes == 0
        );
        lib.profiles.push(snap);
        lib.selected = 2;
        assert_eq!(lib.effective_yaml().unwrap().as_bytes(), first.as_bytes());
    }
    #[test]
    fn forbid_partial_responses_and_keep_block_scalar_bytes() {
        use reqwest::{header::*, StatusCode};
        let mut h = HeaderMap::new();
        assert!(check_response(StatusCode::OK, &h).is_ok());
        assert!(check_response(StatusCode::PARTIAL_CONTENT, &h).is_err());
        h.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-20/500"));
        assert!(check_response(StatusCode::OK, &h).is_err());
        let raw =
            "\u{feff}rules: ['MATCH,DIRECT']\r\nnote: |+\r\n  https://example.invalid\r\n\r\n";
        assert_eq!(
            import("test".into(), Source::Text(raw.into()))
                .unwrap()
                .yaml,
            raw
        );
    }
    #[test]
    fn verge_read_only_index() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rvtests")
            .join(format!("test-index-{}", std::process::id()));
        fs::create_dir_all(root.join("profiles")).unwrap();
        fs::write(root.join("profiles/demo.yaml"), DIRECT).unwrap();
        fs::write(root.join("profiles.yaml"),"items:\n- {type: remote, file: demo.yaml, name: 线路, url: 'https://example.org/t'}\n- {type: script, file: demo.yaml}\n- {type: local, file: ../profiles.yaml}").unwrap();
        let mut items = list_verge(&root).unwrap();
        assert_eq!(items.len(), 1);
        let s = import("复制".into(), Source::Verge(items.remove(0))).unwrap();
        assert!(s.url.is_some());
        assert_eq!(s.yaml, DIRECT);
    }
}
