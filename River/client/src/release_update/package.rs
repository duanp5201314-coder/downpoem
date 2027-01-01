//! Only the current River Full layout can be installed in place. A new
//! distribution layout (including a renamed Mihomo source archive) requires
//! a manual upgrade. Never use an archive-provided path as a write target.
use crate::{
    core_pin::sha256,
    local_file::{Input, Location},
    user_data,
};
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::{self, Read, Seek},
    path::Path,
};

pub(super) const FILES: [&str; 13] = [
    "runtime/mihomo.exe",
    "runtime/resources/ASN.mmdb",
    "runtime/resources/Country.mmdb",
    "runtime/resources/geoip.dat",
    "runtime/resources/geosite.dat",
    "licenses/Rust-and-fonts.txt",
    "licenses/Mihomo-GPL-3.0.txt",
    "licenses/V2Fly-domain-list-MIT.txt",
    "licenses/DB-IP-CC-BY-4.0.txt",
    "source/mihomo-1.19.35.zip",
    "README.txt",
    "SHA256SUMS.txt",
    "River.exe",
];
pub(super) const MANIFEST: &str = "SHA256SUMS.txt";
const MIB: u64 = 1024 * 1024;

fn account(name: &str, bytes: u64, total: &mut u64) -> Result<()> {
    let limit = if name == MANIFEST { 4096 } else { 160 * MIB };
    ensure!((1..=limit).contains(&bytes), "更新包文件大小异常");
    *total += bytes;
    ensure!(*total <= 512 * MIB, "更新包解压后过大");
    Ok(())
}

/// Apply the same per-file bound when the picker pins a desktop image.
pub(super) fn image_hash(file: &Input) -> Result<String> {
    account("River.exe", file.size()?, &mut 0)?;
    sha256(file.file())
}

fn index(name: &str) -> Result<usize> {
    FILES.iter().position(|&p| p == name).context("更新包包含未知路径")
}

fn manifest(text: &str) -> Result<[Option<&str>; FILES.len()]> {
    let mut hashes = [None; FILES.len()];
    for line in text.lines() {
        let (digest, name) = line.split_once("  ").context("校验清单格式错误")?;
        let i = index(name)?;
        ensure!(
            name != MANIFEST && hashes[i].is_none()
                && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "校验清单包含重复或无效记录"
        );
        hashes[i] = Some(digest);
    }
    ensure!(hashes.iter().flatten().count() == FILES.len() - 1, "校验清单缺项");
    Ok(hashes)
}

/// Pin local ancestors and reject reparse points and hard links on every open.
/// Unrelated files, including any user additions, are outside the update set.
pub(super) fn verify(dir: &Path) -> Result<()> {
    inventory(dir).map(drop)
}

// The manifest digest and all comparisons come from the same pinned read.
// Include SHA256SUMS.txt itself, which can change even when only case or
// newline conventions in the manifest differ.
pub(super) fn inventory(dir: &Path) -> Result<(String, [String; FILES.len()])> {
    let (digest, hashes, _) = pinned_inventory(dir)?;
    Ok((digest, hashes))
}

/// Carry the exact handles used to compute the inventory through handover.
pub(super) fn pinned_inventory(dir: &Path) -> Result<(String, [String; FILES.len()], Vec<Input>)> {
    let mut total = 0;
    let files = FILES.iter().map(|name| Input::open(&dir.join(name)))
        .collect::<Result<Vec<_>>>()?;
    let list = &files[index(MANIFEST)?];
    account(MANIFEST, list.size()?, &mut total)?;
    let mut text = String::new();
    list.file().read_to_string(&mut text)?;
    let digest = sha256(text.as_bytes())?;
    let mut hashes = std::array::from_fn(|_| String::new());
    for (i, (name, hash)) in FILES.into_iter().zip(manifest(&text)?).enumerate() {
        hashes[i] = if let Some(expected) = hash {
            let file = &files[i];
            account(name, file.size()?, &mut total)?;
            let measured = sha256(file.file())?;
            ensure!(measured.eq_ignore_ascii_case(expected), "发行文件校验失败");
            measured
        } else {
            digest.clone()
        };
    }
    Ok((digest, hashes, files))
}

fn entry_index(raw: &[u8], prefix: &str, mode: Option<u32>) -> Result<usize> {
    // Some Windows/Python archives encode permissions but omit the file type.
    let kind = mode.unwrap_or_default() & 0o170000;
    ensure!(matches!(kind, 0 | 0o100000), "更新包包含特殊文件");
    let name = std::str::from_utf8(raw)?.strip_prefix(prefix).context("更新包目录不匹配")?;
    index(name)
}

fn archive_layout(
    archive: &mut zip::ZipArchive<&fs::File>,
    root_name: &str,
) -> Result<Vec<(&'static str, u64)>> {
    ensure!(
        !root_name.is_empty() && root_name.len() <= 128
            && root_name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            && !matches!(root_name, "." | ".."),
        "更新包目录名无效"
    );
    ensure!(
        archive.len() == FILES.len() && archive.offset() == 0
            && !archive.has_duplicate_names() && !archive.has_overlapping_entries()?,
        "更新包结构无效"
    );
    let prefix = format!("{root_name}/");
    let mut seen = [false; FILES.len()];
    let mut total = 0;
    let mut entries = Vec::with_capacity(FILES.len());
    for i in 0..archive.len() {
        let member = archive.by_index(i)?;
        let slot = entry_index(member.name_raw(), &prefix, member.unix_mode())?;
        ensure!(
            member.is_file() && !member.encrypted() && !seen[slot]
                && member.name()?.as_bytes() == member.name_raw(),
            "更新包文件重复或类型无效"
        );
        seen[slot] = true;
        account(FILES[slot], member.size(), &mut total)?;
        entries.push((FILES[slot], member.size()));
    }
    Ok(entries)
}

/// Compare a publisher-authenticated, pinned ZIP with an existing installation.
/// Share the extractor's path, entry type and size rules. Never extract to disk.
pub(super) fn matches_archive(
    source: &Input,
    root_name: &str,
    hashes: &[String; FILES.len()],
) -> Result<()> {
    let mut file = source.file();
    file.rewind()?;
    let mut archive = zip::ZipArchive::new(file)?;
    for (i, (name, size)) in archive_layout(&mut archive, root_name)?.into_iter().enumerate() {
        let mut reader = archive.by_index(i)?.take(size + 1);
        let hash = sha256(&mut reader)?;
        ensure!(reader.limit() == 1 && hash == hashes[index(name)?], "本地目录与签名发行包不一致");
    }
    Ok(())
}

pub(super) fn extract(
    zip_path: &Path,
    expected_digest: &str,
    root_name: &str,
    out: &Path,
) -> Result<String> {
    let source = Input::open(zip_path)?;
    let mut file = source.file();
    ensure!(
        (1..=256 * MIB).contains(&source.size()?)
            && sha256(&mut file)?.eq_ignore_ascii_case(expected_digest),
        "下载文件校验失败"
    );
    file.rewind()?;
    let mut archive = zip::ZipArchive::new(file)?;
    let entries = archive_layout(&mut archive, root_name)?;

    // Create only fresh directories and files. Keep directory handles pinned
    // until the manifest and every extracted file have been checked.
    let mut dirs = Vec::new();
    for sub in ["", "runtime", "runtime/resources", "licenses", "source"] {
        let path = Location::pin(&out.join(sub))?;
        fs::create_dir(path.path())?;
        dirs.push(Location::pin_directory(path)?);
    }
    let mut trusted = None;
    for (i, (name, size)) in entries.into_iter().enumerate() {
        let dst = Location::pin(&out.join(name))?;
        let mut output = user_data::create_exclusive(dst.path(), false)?;
        let mut reader = archive.by_index(i)?.take(size + 1);
        ensure!(io::copy(&mut reader, &mut output)? == size, "更新包文件长度不符");
        output.sync_all()?;
        if name == MANIFEST {
            output.rewind()?;
            trusted = Some(sha256(output)?);
        }
    }
    verify(out)?;
    trusted.context("缺少更新清单")
}

pub(super) fn offline_check() -> Result<()> {
    let line = |name: &str| format!("{}  {name}\r\n", "a".repeat(64));
    let text: String = FILES.iter().filter(|&&s| s != MANIFEST).map(|s| line(s)).collect();
    manifest(&text)?;
    for invalid in [
        text.replace(&line("River.exe"), ""),
        text.replace("River.exe", "../River.exe"),
        text.replacen('a', "z", 1),
        text.clone() + &line("README.txt"),
        text.clone() + &line(MANIFEST),
    ] {
        ensure!(manifest(&invalid).is_err());
    }
    ensure!(entry_index(b"Full/River.exe", "Full/", Some(0o600)).is_ok());
    ensure!(entry_index(b"Full/River.exe", "Full/", Some(0o120777)).is_err());
    for bad in ["../River.exe", "River.exe:stream", "river.exe", "runtime\\mihomo.exe", "/River.exe"] {
        ensure!(entry_index(format!("Full/{bad}").as_bytes(), "Full/", None).is_err());
    }
    let mut total = 512 * MIB;
    ensure!(account("River.exe", 1, &mut total).is_err());
    ensure!(account("River.exe", 0, &mut 0).is_err());
    ensure!(account("River.exe", 160 * MIB + 1, &mut 0).is_err());
    ensure!(account(MANIFEST, 4097, &mut 0).is_err());
    Ok(())
}
