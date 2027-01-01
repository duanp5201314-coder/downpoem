//! Only trust stable Full releases from the fixed public GitHub repository.
//! A newer release also needs an independently verified publisher signature.
use crate::core_pin::sha256;
use anyhow::{anyhow, ensure, Result};
use reqwest::{blocking::{Client, Response}, redirect::Policy, StatusCode};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::{self, Read, Seek, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};
use url::Url;

const LATEST: &str = "https://api.github.com/repos/duanp5201314-coder/downpoem/releases/latest";
const DOWNLOAD: &str = "https://github.com/duanp5201314-coder/downpoem/releases/download";
const MAX_ZIP: u64 = 256 * 1024 * 1024;
const INVALID: &str = "GitHub 正式版信息不完整或格式不受支持。";
pub(super) const UNSIGNED: &str = "更新包缺少有效的发布签名，已停止更新。";
const NETWORK: &str = "无法从 GitHub 获取更新，请检查网络后重试。";
const CORRUPT: &str = "更新文件大小或 SHA-256 校验失败，已停止更新。";

#[derive(Clone)]
pub(super) struct Release {
    pub tag: String,
    pub name: String,
    pub size: u64,
    pub digest: String,
    checksum_size: u64,
    checksum_digest: String,
    signature_digest: Option<String>,
}

#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

// Reject aliases (leading zeroes, signs, extra components) before building URLs.
pub(super) fn version(tag: &str) -> Option<[u32; 4]> {
    let (base, full) = tag.strip_prefix("river-v")?.split_once("-full.")?;
    let number = |s: &str| {
        let n = s.parse::<u32>().ok()?;
        (n.to_string() == s).then_some(n)
    };
    let mut parts = base.split('.');
    let v = [number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?, number(full)?];
    (parts.next().is_none() && v[3] > 0).then_some(v)
}

fn parse(metadata: Metadata) -> Result<Release> {
    let tag = metadata.tag_name;
    ensure!(!metadata.draft && !metadata.prerelease, INVALID);
    let [x, y, z, n] = version(&tag).ok_or_else(|| anyhow!(INVALID))?;
    let name = format!("River-{x}.{y}.{z}-Full.{n}-Windows-x64.zip");
    let asset = |file: &str, limit: u64| -> Result<(u64, String)> {
        let mut matches = metadata.assets.iter().filter(|a| a.name == file);
        let a = matches.next().ok_or_else(|| anyhow!(INVALID))?;
        ensure!(
            matches.next().is_none() && a.state == "uploaded" && (1..=limit).contains(&a.size)
                && a.browser_download_url == format!("{DOWNLOAD}/{tag}/{file}"),
            INVALID
        );
        let hash = a.digest.as_deref().and_then(|d| d.strip_prefix("sha256:"))
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| anyhow!(INVALID))?;
        Ok((a.size, hash.to_ascii_lowercase()))
    };
    let (size, digest) = asset(&name, MAX_ZIP)?;
    let (checksum_size, checksum_digest) = asset(&format!("{name}.sha256"), 1024)?;
    // Previous releases remain readable for the version comparison only.
    let sig_name = format!("{name}.sig");
    let signature_digest = if metadata.assets.iter().any(|a| a.name == sig_name) {
        let (length, hash) = asset(&sig_name, 64)?;
        ensure!(length == 64, UNSIGNED);
        Some(hash)
    } else { None };
    Ok(Release { tag, name, size, digest, checksum_size, checksum_digest, signature_digest })
}

fn allowed_redirect(url: &Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some("release-assets.githubusercontent.com")
        && url.port().is_none() && url.username().is_empty() && url.password().is_none()
}

fn client(assets: bool) -> Result<Client> {
    let policy = if assets {
        Policy::custom(|attempt| {
            if attempt.previous().len() == 1 && allowed_redirect(attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    } else {
        Policy::none()
    };
    Client::builder()
        .https_only(true)
        .redirect(policy)
        .referer(false)
        .no_gzip()
        .user_agent("River-Desktop-Updater")
        .connect_timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| anyhow!(NETWORK))
}

// A blocking response can time out per read. Also bound the full transfer
// against a peer that keeps returning a few bytes just before each timeout.
struct Body(Response, Instant);
impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.1 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.read(buf)
    }
}

fn get(client: &Client, url: &str, limit: u64, seconds: u64) -> Result<impl Read> {
    let timeout = Duration::from_secs(seconds);
    let deadline = Instant::now() + timeout;
    let resp = client.get(url).timeout(timeout).send().map_err(|_| anyhow!(NETWORK))?;
    ensure!(resp.status() == StatusCode::OK, NETWORK);
    ensure!(resp.content_length().is_none_or(|n| n <= limit), CORRUPT);
    Ok(Body(resp, deadline).take(limit + 1))
}

pub(super) fn latest() -> Result<Release> {
    const LIMIT: u64 = 512 * 1024;
    let mut bytes = Vec::new();
    get(&client(false)?, LATEST, LIMIT, 15)?.read_to_end(&mut bytes).map_err(|_| anyhow!(NETWORK))?;
    ensure!(bytes.len() as u64 <= LIMIT, INVALID);
    parse(serde_json::from_slice(&bytes).map_err(|_| anyhow!(INVALID))?)
}

pub(super) fn check() -> Result<Option<Release>> {
    offer(latest()?, super::CURRENT_TAG)
}

fn offer(release: Release, current_tag: &str) -> Result<Option<Release>> {
    let current = version(current_tag).ok_or_else(|| anyhow!(INVALID))?;
    let newer = version(&release.tag).ok_or_else(|| anyhow!(INVALID))? > current;
    ensure!(!newer || release.signature_digest.is_some(), UNSIGNED);
    Ok(newer.then_some(release))
}

fn verify_checksum(release: &Release, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() as u64 == release.checksum_size
            && sha256(bytes).map_err(|_| anyhow!(CORRUPT))? == release.checksum_digest,
        CORRUPT
    );
    let line = bytes.strip_suffix(b"\r\n").or_else(|| bytes.strip_suffix(b"\n")).unwrap_or(bytes);
    ensure!(line == format!("{}  {}", release.digest, release.name).as_bytes(), CORRUPT);
    Ok(())
}

pub(super) fn download(release: &Release, destination: &Path, progress: impl Fn(u64)) -> Result<()> {
    let client = client(true)?;
    let url = format!("{DOWNLOAD}/{}/{}", release.tag, release.name);
    let mut sidecar = Vec::new();
    get(&client, &format!("{url}.sha256"), release.checksum_size, 20)?
        .read_to_end(&mut sidecar).map_err(|_| anyhow!(NETWORK))?;
    verify_checksum(release, &sidecar)?;
    let expected = release.signature_digest.as_deref().ok_or_else(|| anyhow!(UNSIGNED))?;
    let mut sig = Vec::with_capacity(64);
    get(&client, &format!("{url}.sig"), 64, 20)?
        .read_to_end(&mut sig).map_err(|_| anyhow!(NETWORK))?;
    ensure!(sig.len() == 64 && sha256(&sig[..])? == expected, UNSIGNED);
    super::signature::verify(&release.tag, &release.name, release.size, &release.digest, &sig)
        .map_err(|_| anyhow!(UNSIGNED))?;
    let mut response = get(&client, &url, release.size, 180)?;
    let mut file = OpenOptions::new().read(true).write(true).create_new(true)
        .share_mode(0).open(destination).map_err(|_| anyhow!("无法新建更新文件，请检查目录权限。"))?;
    let mut size = 0;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = response.read(&mut chunk).map_err(|_| anyhow!(NETWORK))?;
        if n == 0 { break; }
        size += n as u64;
        ensure!(size <= release.size, CORRUPT);
        file.write_all(&chunk[..n]).map_err(|_| anyhow!("无法保存更新文件。"))?;
        progress(size);
    }
    ensure!(size == release.size, CORRUPT);
    file.sync_all().and_then(|_| file.rewind()).map_err(|_| anyhow!("无法保存更新文件。"))?;
    ensure!(sha256(file).map_err(|_| anyhow!(CORRUPT))? == release.digest, CORRUPT);
    Ok(())
}

pub(super) fn offline_check() -> Result<()> {
    const TAG: &str = "river-v0.1.7-full.10";
    const NAME: &str = "River-0.1.7-Full.10-Windows-x64.zip";
    ensure!(version(super::CURRENT_TAG) == Some([0, 1, 7, 8]));
    ensure!(version(super::CURRENT_TAG) > version("river-v0.1.7-full.7"));
    ensure!(version(TAG) == Some([0, 1, 7, 10]));
    ensure!(version(TAG) > version("river-v0.1.7-full.9"));
    ensure!(version("river-v0.1.8-full.1") > version(TAG));
    for bad in ["river-v0.1.7-full.01", "river-v0.1.7-full.0", "river-v0.1.7-full.3-beta",
        "river-v0.1.7-full.3/x", "river-v0.1.7-desktop3", "river-v0.1.7-full.4294967296"] {
        ensure!(version(bad).is_none());
    }
    for url in ["http://release-assets.githubusercontent.com", "https://github.com.evil.invalid/",
        "https://release-assets.githubusercontent.com:8080/", "https://x@release-assets.githubusercontent.com/"] {
        ensure!(!allowed_redirect(&Url::parse(url)?));
    }
    ensure!(allowed_redirect(&Url::parse("https://release-assets.githubusercontent.com/path")?));
    let zip = b"synthetic zip";
    let sidecar = format!("{}  {NAME}\r\n", sha256(&zip[..])?);
    let asset = |name: &str, data: &[u8]| -> Result<Asset> {
        Ok(Asset {
            name: name.into(), size: data.len() as u64, state: "uploaded".into(),
            browser_download_url: format!("{DOWNLOAD}/{TAG}/{name}"),
            digest: Some(format!("sha256:{}",sha256(data)?)),
        })
    };
    let sample = || -> Result<Metadata> {
        Ok(Metadata { tag_name: TAG.into(), draft: false, prerelease: false,
            assets: vec![asset(NAME, zip)?, asset(&format!("{NAME}.sha256"), sidecar.as_bytes())?] })
    };
    let release = parse(sample()?)?;
    ensure!(release.signature_digest.is_none());
    ensure!(offer(release.clone(), "river-v0.1.7-full.9").is_err());
    ensure!(offer(release.clone(), TAG)?.is_none());
    ensure!(offer(release.clone(), "river-v0.1.7-full.11")?.is_none());
    let mut modern = sample()?;
    let sig = format!("{NAME}.sig");
    modern.assets.push(asset(&sig, &[0;64])?);
    let signed = parse(modern)?;
    ensure!(offer(signed.clone(), "river-v0.1.7-full.9")?.is_some());
    ensure!(offer(signed, TAG)?.is_none());
    let mut short = sample()?;
    short.assets.push(asset(&sig, &[0;63])?);
    ensure!(parse(short).is_err());
    let mut duplicate = sample()?;
    for _ in 0..2 { duplicate.assets.push(asset(&sig, &[0;64])?); }
    ensure!(parse(duplicate).is_err());
    verify_checksum(&release, sidecar.as_bytes())?;
    ensure!(verify_checksum(&release, &sidecar.as_bytes()[1..]).is_err());
    let mut wrong = release.clone();
    wrong.digest = "0".repeat(64);
    ensure!(verify_checksum(&wrong, sidecar.as_bytes()).is_err());
    for i in 0..7 {
        let mut m = sample()?;
        match i {
            0 => m.draft = true,
            1 => m.prerelease = true,
            2 => m.assets[0].size = MAX_ZIP + 1,
            3 => m.assets[0].digest = None,
            4 => m.assets[1].browser_download_url = "https://example.invalid/".into(),
            5 => m.assets.push(asset(NAME, zip)?),
            _ => m.assets.truncate(1),
        }
        ensure!(parse(m).is_err());
    }
    Ok(())
}
