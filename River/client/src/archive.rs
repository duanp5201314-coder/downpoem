//! Explicit, local-only backups of River profiles. Never export settings that
//! control executable paths, ports, system proxy, TUN grants or scheduled work.
use crate::{
    app::River,
    engine, platform,
    profiles::{self, Profile},
    worker::Event,
};
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Seek, Write},
    path::{Component, Path, PathBuf, Prefix},
};

const MAGIC: &[u8] = b"RiverBackup\x01\r\n";
const MAX: usize = 64 * 1024 * 1024;
const FILTER: &str = "River 本机加密备份\0*.riverbak\0\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    format: String,
    profiles: Vec<Profile>,
}

pub enum Outcome {
    Written(usize),
    Read(Vec<Profile>),
    Reviewed(crate::extensions::ImportReview),
}

pub(crate) fn check_items(items: &mut [Profile]) -> Result<()> {
    check_items_inner(items, None)
}

fn check_items_inner(items: &mut [Profile], mut summaries: Option<&mut Vec<String>>) -> Result<()> {
    ensure!(!items.is_empty(), "备份没有可用配置");
    for p in items {
        // Neither importing nor activating a saved snapshot evaluates a script.
        p.schedule = Default::default();
        p.refresh.verify(p.url.is_some())?;
        ensure!(p.choices.sane(), "备份中的节点选择记录无效");
        ensure!(
            !p.name.trim().is_empty()
                && p.name.chars().count() <= 64
                && !p.name.chars().any(char::is_control),
            "备份含有异常的配置名称"
        );
        if let Some(s) = p.url.as_deref() {
            profiles::parse_url(s)?;
        }
        let e = &p.enhancement;
        ensure!(
            p.snapshots.len() <= 7
                && p.snapshots.iter().all(|l| l.source.len() <= 262144)
                && p.snapshots.windows(2).all(|w| w[0].kind < w[1].kind),
            "备份中的离线草稿异常"
        );
        ensure!(
            e.script.len() <= 262144
                && e.merge.len() <= 262144
                && e.linked.len() <= 7
                && e.linked.iter().all(|l| l.source.len() <= 262144)
                && e.linked.windows(2).all(|w| w[0].kind < w[1].kind),
            "备份中的扩展大小或顺序异常"
        );
        if let Some(out) = summaries.as_mut() {
            let original = engine::normalize(&p.yaml)?;
            let overlay = if e.active() { Some(engine::normalize(p.base()?)?) } else { None };
            out.push(crate::extensions::describe_import(p, &original, overlay.as_ref()));
        } else {
            engine::validate(&p.yaml)?;
            if e.active() {
                engine::validate(p.base()?)?;
            }
        }
        if !p.overrides.is_empty() {
            engine::validate(&p.archival_yaml()?)?;
        }
    }
    Ok(())
}

fn encode(mut items: Vec<Profile>) -> Result<Vec<u8>> {
    check_items(&mut items)?;
    for p in &mut items {
        p.refresh.set_enabled(false);
    }
    let pack = Pack {
        format: "river/profiles/v1".into(),
        profiles: items,
    };
    let mut raw = crate::inline_files::BoundedBytes::<{ MAX - 1 }>::default();
    serde_json::to_writer(&mut raw, &pack)
        .map_err(|_| anyhow!("无法整理备份内容或备份超过 64 MiB"))?;
    drop(pack);
    let protected = platform::seal(&raw.0).map_err(anyhow::Error::msg)?;
    ensure!(
        protected.len() + MAGIC.len() <= MAX,
        "加密备份不能超过 64 MiB"
    );
    Ok(protected)
}

fn decode(bytes: &[u8]) -> Result<Vec<Profile>> {
    decode_inner(bytes, None)
}

fn decode_inner(bytes: &[u8], summaries: Option<&mut Vec<String>>) -> Result<Vec<Profile>> {
    ensure!(bytes.len() <= MAX, "备份超过 64 MiB");
    let protected = bytes
        .strip_prefix(MAGIC)
        .context("请选择 River 加密备份文件")?;
    let raw = platform::open_sealed(protected)
        .map_err(|_| anyhow!("备份损坏或不属于本机当前 Windows 账户"))?;
    ensure!(raw.len() < MAX, "解密后的备份超过 64 MiB");
    let mut pack: Pack = serde_json::from_slice(&raw).map_err(|_| anyhow!("无效的 River 备份"))?;
    ensure!(pack.format == "river/profiles/v1", "不支持此版本的备份");
    drop(raw);
    check_items_inner(&mut pack.profiles, summaries)?;
    // Restoring a backup never resumes an outgoing custom header implicitly.
    for p in &mut pack.profiles {
        p.refresh.set_enabled(false);
    }
    Ok(pack.profiles)
}

fn local_path(path: &Path) -> Result<()> {
    let mut parts = path.components();
    ensure!(
        path.is_absolute()
            && matches!(parts.next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
            && matches!(parts.next(), Some(Component::RootDir))
            && parts
                .all(|c| matches!(c,Component::Normal(x) if !x.as_encoded_bytes().contains(&b':')))
            && path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("riverbak")),
        "请在本机选择扩展名为 .riverbak 的备份文件"
    );
    Ok(())
}

pub(crate) fn write_file(path: &Path, items: Vec<Profile>) -> Result<Outcome> {
    local_path(path)?;
    let count = items.len();
    let ciphertext = encode(items)?;
    // create_new refuses to overwrite an existing file even on a dialog race.
    let mut out = crate::inline_files::create_checked(path)
        .context("无法新建备份，请选取可写目录和未使用的文件名")?;
    out.write_all(MAGIC)
        .and_then(|_| out.write_all(&ciphertext))
        .and_then(|_| out.sync_all())
        .context("写入没有完成，请改用新文件名重新备份")?;
    // Read back this same exclusively open handle. A caller must never be
    // told that an incomplete or undecodable backup succeeded.
    out.rewind().context("无法复核加密备份")?;
    let mut stored = Vec::with_capacity(MAGIC.len() + ciphertext.len());
    out.take((MAX + 1) as u64)
        .read_to_end(&mut stored)
        .context("无法复核加密备份")?;
    ensure!(
        stored.strip_prefix(MAGIC) == Some(ciphertext.as_slice()),
        "复核备份时发现写入不完整，请保留原文件"
    );
    drop(ciphertext);
    ensure!(
        decode(&stored)?.len() == count,
        "复核备份时发现数量不匹配，请保留原文件"
    );
    Ok(Outcome::Written(count))
}

pub(crate) fn read_file(path: &Path) -> Result<Outcome> {
    let data = read_bytes(path)?;
    Ok(Outcome::Read(decode(&data)?))
}

fn read_for_review(path: &Path, revision: u64) -> Result<Outcome> {
    let data = read_bytes(path)?;
    let mut summaries = Vec::new();
    let items = decode_inner(&data, Some(&mut summaries))?;
    let review = crate::extensions::ImportReview::backup(items, summaries, revision)?;
    Ok(Outcome::Reviewed(review))
}

pub(crate) fn offline_review_check(mut p: Profile, overlay: crate::enhance::Enhancement) -> Result<()> {
    use crate::extensions::ImportReview;
    p.enhancement = overlay;
    p.schedule.set_minutes(60, 42);
    let mut legacy = p.clone();
    legacy.enhancement.script = "PRIVATE_SCRIPT".into();
    let mut items = vec![p, legacy];
    let mut summaries = Vec::new();
    check_items_inner(&mut items, Some(&mut summaries))?;
    ensure!(summaries.iter().all(|s| !s.contains("PRIVATE") && !s.contains("private.invalid")
        && !s.contains("https://") && !s.contains("192.0.2.")), "backup redaction");
    let before = items[0].yaml.clone();
    let after = items[0].base()?.to_owned();
    let mut early = ImportReview::backup(items.clone(), summaries.clone(), 7)?;
    early.confirmed = true;
    ensure!(early.approved(7).is_none(), "unseen backup profiles");
    let mut review = ImportReview::backup(items, summaries, 7)?;
    ensure!(review.is_backup() && review.append_only() && review.summary().contains("已启用 YAML")
        && review.summary().contains("4 → 4"), "backup overlay");
    review.turn(true);
    ensure!(review.last() && review.summary().contains("旧脚本和旧结果已停用")
        && !review.summary().contains("已启用 YAML"), "backup script");
    review.confirmed = true;
    review.turn(false);
    ensure!(!review.confirmed, "backup back");
    review.turn(true);
    review.confirmed = true;
    let saved = review.approved(7).context("backup approval")?;
    ensure!(saved.len() == 2 && saved[0].yaml == before && saved[0].base()? == after
        && saved[0].schedule.minutes == 0 && saved[1].enhancement.has_script()
        && saved[1].effective_yaml().is_err(), "unchanged backup contents");
    Ok(())
}

fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    local_path(path)?;
    let mut data = Vec::new();
    crate::inline_files::open_checked(path)
        .context("请在本地磁盘选择普通备份文件，不支持链接")?
        .take((MAX + 1) as u64)
        .read_to_end(&mut data)
        .context("无法读取备份")?;
    Ok(data)
}

pub(crate) fn destination() -> Option<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let filter: Vec<u16> = FILTER.encode_utf16().collect();
    let mut buf = vec![0u16; 32768];
    let name: Vec<_> = format!("River-{}.riverbak", profiles::now())
        .encode_utf16()
        .collect();
    buf[..name.len()].copy_from_slice(&name);
    let mut save: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    save.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    save.lpstrFilter = filter.as_ptr();
    save.lpstrDefExt = windows_sys::w!("riverbak");
    save.lpstrFile = buf.as_mut_ptr();
    save.nMaxFile = buf.len() as u32;
    save.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT | OFN_NOTESTFILECREATE;
    if unsafe { GetSaveFileNameW(&mut save) } == 0 {
        return None;
    }
    Some(OsString::from_wide(&buf[..buf.iter().position(|&c| c == 0)?]).into())
}

pub(crate) fn write_auto_backup(data_dir: &Path, items: Vec<Profile>) -> Result<()> {
    if items.is_empty() || cfg!(feature = "preview") {
        return Ok(());
    }
    let dir = data_dir.join("auto-backups");
    crate::user_data::directory(&dir).context("无法创建自动备份目录")?;
    let stamp = profiles::now();
    let mut target = None;
    for suffix in 0..16u32 {
        let name = if suffix == 0 {
            format!("auto-{stamp}.riverbak")
        } else {
            format!("auto-{stamp}-{suffix}.riverbak")
        };
        let path = dir.join(name);
        if !path.exists() {
            target = Some(path);
            break;
        }
    }
    let path = target.context("无法生成自动备份文件名")?;
    let _ = write_file(&path, items)?;
    // Keep only the 5 newest rolling backups.
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("auto-") && n.ends_with(".riverbak"))
        })
        .collect();
    files.sort();
    if files.len() > 5 {
        for old in &files[..files.len() - 5] {
            let _ = std::fs::remove_file(old);
        }
    }
    Ok(())
}

impl River {
    pub(crate) fn trigger_auto_backup(&self) {
        if !self.lib.auto_backup_on_change
            || self.lib.profiles.is_empty()
            || self.dir.as_os_str().is_empty()
            || cfg!(feature = "preview")
        {
            return;
        }
        let dir = self.dir.clone();
        let items = self.lib.profiles.clone();
        let _ = std::thread::Builder::new()
            .name("River auto-backup".into())
            .spawn(move || {
                let _ = write_auto_backup(&dir, items);
            });
    }
    pub(crate) fn archive(&mut self, export: bool) {
        self.archive_scope(export, None);
    }
    pub(crate) fn archive_one(&mut self, index: usize) {
        self.archive_scope(true, Some(index));
    }
    fn archive_scope(&mut self, export: bool, index: Option<usize>) {
        if self.importing || self.busy || (!export && self.running) || self.editor.is_some() {
            return;
        }
        let Some(path) = (if export {
            destination()
        } else {
            profiles::pick_with_filter(FILTER)
        }) else {
            return;
        };
        let items = if let Some(i) = index {
            let Some(single) = self.lib.profiles.get(i) else {
                self.note("待备份配置已改变", true);
                return;
            };
            Some(vec![single.clone()])
        } else {
            export.then(|| self.lib.profiles.clone())
        };
        let tx = self.worker.events.clone();
        let wake = self.wake.clone();
        let revision = self.library_revision;
        self.importing = true;
        if std::thread::Builder::new()
            .name("River backup".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(|| match items {
                    Some(profiles) => write_file(&path, profiles),
                    None => read_for_review(&path, revision),
                })
                .map_err(|_| "无法处理备份，原配置已保留".to_owned())
                .and_then(|r| r.map_err(|e| e.to_string()));
                let _ = tx.send(Event::Archive(result));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.note("无法启动备份任务", true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Profile {
        let mut p = profiles::import(
            "离线样例".into(),
            profiles::Source::Text(profiles::DIRECT.into()),
        )
        .unwrap();
        p.url = Some("https://example.invalid/only-a-fixture".into());
        p.schedule.minutes = 60;
        p.schedule.pending = Some("discarded".into());
        p.enhancement.script = "throw 'must not run'".into();
        p.enhancement.rendered = Some(profiles::DIRECT.into());
        p.overrides = vec!["DOMAIN,example.invalid,REJECT".into()];
        p
    }
    #[test]
    fn encrypted_roundtrip_never_arms_downloads_or_runs_scripts() {
        let mut data = MAGIC.to_vec();
        data.extend(encode(vec![sample()]).unwrap());
        assert!(!String::from_utf8_lossy(&data).contains("only-a-fixture"));
        let restored = decode(&data).unwrap();
        assert_eq!(restored.len(), 1);
        let p = &restored[0];
        assert_eq!(p.schedule.minutes, 0);
        assert!(p.schedule.pending.is_none());
        assert_eq!(p.base().unwrap(), profiles::DIRECT);
        assert_eq!(p.overrides, sample().overrides);
        assert_eq!(p.url, sample().url);
        assert_eq!(p.enhancement.script, sample().enhancement.script);
        assert!(p.effective_yaml().is_err());
        assert!(p.backup_copy().is_err());
        assert!(decode(&data[1..]).is_err());
        assert!(decode(&data[..data.len() / 2]).is_err());
    }
    #[test]
    fn existing_backup_is_preserved_and_only_profiles_are_appended() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rvtests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!(
            "archive-{}-{}.riverbak",
            profiles::now(),
            std::process::id()
        ));
        assert!(matches!(
            write_file(&path, vec![sample()]).unwrap(),
            Outcome::Written(1)
        ));
        let first = std::fs::read(&path).unwrap();
        assert!(write_file(&path, vec![sample(), sample()]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), first);
        let Outcome::Read(items) = read_file(&path).unwrap() else {
            panic!()
        };
        let mut lib = profiles::Library::default();
        lib.port = 18025;
        let prior = lib.effective_yaml().unwrap();
        lib.profiles.extend(items);
        assert_eq!(lib.effective_yaml().unwrap(), prior);
        assert_eq!(lib.profiles.len(), 1);
        assert_eq!(lib.selected, 0);
        assert_eq!(lib.port, 18025);
        assert!(lib.hide_on_close);
    }
    #[test]
    fn backup_rejects_invalid_data_and_paths() {
        for f in [
            r"\\example.invalid\demo\x.riverbak",
            r"c:\test\file:stream.riverbak",
            r"c:\test\file.exe",
            r"..\demo.riverbak",
        ] {
            assert!(local_path(Path::new(f)).is_err());
        }
        assert!(local_path(Path::new(r"C:\测试\副本.riverbak")).is_ok());
        let mut p = sample();
        p.enhancement.rendered = None;
        assert!(encode(vec![p]).is_err());
        let mut p = sample();
        p.url = Some("http://example.invalid/".into());
        assert!(encode(vec![p]).is_err());
        assert!(encode(vec![]).is_err());
    }
}
