//! Only the 13 files of a verified Full distribution are exchanged.
//! User data, additional files, services, shortcuts and registry entries are
//! deliberately outside this transaction. No shell, script or elevation.
use super::{feed, package};
use crate::{core_pin::sha256, local_file::{Input, Location}, user_data};
use anyhow::{ensure, Context, Result};
use std::{fs, io, os::windows::ffi::OsStrExt, path::{Path, PathBuf}, process::Command};
use windows_sys::Win32::Storage::FileSystem::MoveFileW;

const INVALID: &str = "当前目录不是完整的 River 发行包或文件已改动。请下载完整包到新目录。";
const FAILED: &str = "文件更新未完成，原版已保留。请检查磁盘空间、文件占用或校验结果后重试。";
const RECOVER: &str = "未能确认原版目录完整。请保留更新目录和个人配置，稍后将完整包解压到新目录。";
const RUNTIME_CHANGED: &str = "新版包含内核或 GEO 数据变化，已保留当前连接。请在方便断网时手动停止内核，确认系统代理已恢复后再更新。";
const DIRS: [&str; 4] = ["runtime", "runtime/resources", "licenses", "source"];

struct Change {
    name: &'static str,
    before: String,
    after: String,
}

type Hashes = [String; package::FILES.len()];

fn changes(before: Hashes, after: Hashes, live_update: bool) -> Result<Vec<Change>, &'static str> {
    let mut changed = Vec::new();
    for ((name, before), after) in package::FILES.into_iter().zip(before).zip(after) {
        if before == after {
            continue;
        }
        if live_update && name.starts_with("runtime/") {
            return Err(RUNTIME_CHANGED);
        }
        changed.push(Change { name, before, after });
    }
    Ok(changed)
}

// This diagnostic is intentionally pure, even when called in the same
// Windows session as a running user installation.
pub(crate) fn offline_check() -> Result<()> {
    let old: Hashes = std::array::from_fn(|i| format!("{i:064x}"));
    ensure!(matches!(changes(old.clone(), old.clone(), true), Ok(v) if v.is_empty()));
    let desktop: Hashes = std::array::from_fn(|i| {
        if matches!(package::FILES[i], "River.exe" | "README.txt" | package::MANIFEST) {
            "a".repeat(64)
        } else {
            old[i].clone()
        }
    });
    let delta = changes(old.clone(), desktop.clone(), true).map_err(anyhow::Error::msg)?;
    ensure!(delta.iter().map(|c| c.name).eq(["README.txt", package::MANIFEST, "River.exe"]));
    for (i, name) in package::FILES.iter().enumerate() {
        if name.starts_with("runtime/") {
            let mut modified = desktop.clone();
            modified[i] = "b".repeat(64);
            ensure!(matches!(changes(old.clone(), modified.clone(), true), Err(RUNTIME_CHANGED)));
            let cold = changes(old.clone(), modified, false).map_err(anyhow::Error::msg)?;
            ensure!(cold.len() == 4 && cold[0].name == *name);
        }
    }
    Ok(())
}

pub(crate) struct Plan {
    root: PathBuf,
    old: PathBuf,
    displaced: PathBuf,
    new: PathBuf,
    original: String,
    expected: String,
    moved: Vec<Change>,
    _pins: Vec<Location>,
}

fn matches_file(path: &Path, hash: &str) -> bool {
    Input::open(path).and_then(|f| sha256(f.file())).is_ok_and(|h| h == hash)
}

fn pin(dir: &Path) -> Result<Location> {
    Location::pin_directory(Location::pin(dir)?)
}

pub(super) fn prepare(release: &feed::Release, progress: impl Fn(u64)) -> Result<Plan, &'static str> {
    let exe = std::env::current_exe().map_err(|_| INVALID)?;
    if exe.file_name().and_then(|n| n.to_str()) != Some("River.exe") {
        return Err(INVALID);
    }
    let root = exe.parent().ok_or(INVALID)?;
    let _root = pin(root).map_err(|_| INVALID)?;
    let (original, _) = package::inventory(root).map_err(|_| INVALID)?;
    let work = root.join(format!("River-update-{}-{}", crate::profiles::now(), std::process::id()));
    fs::create_dir(&work).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => "本次更新目录已存在，未复用旧文件。请稍后重试。",
        _ => "无法新建更新目录，请检查安装目录的写入权限。",
    })?;
    let _work = pin(&work).map_err(|_| INVALID)?;
    let zip = work.join(&release.name);
    feed::download(release, &zip, progress).map_err(|_| "下载或 SHA-256 校验失败，未切换版本。请检查网络和可用空间。")?;
    let new = work.join("new");
    let folder = release.name.strip_suffix(".zip").ok_or(INVALID)?;
    let expected = package::extract(&zip, &release.digest, folder, &new)
        .map_err(|_| "更新包结构或校验不符，未切换版本。请从 GitHub 手动下载完整包。")?;
    Plan::stage(root, &work, original, expected).map_err(|_| FAILED)
}

// MoveFileW refuses an existing destination. Never overwrite a file that
// appeared between verification and the move, even on the rollback path.
fn move_new(from: &Path, to: &Path) -> Result<()> {
    let wide = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let (a, b) = (wide(from), wide(to));
    // SAFETY: both paths are owned, null-terminated and live for this call.
    if unsafe { MoveFileW(a.as_ptr(), b.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

impl Plan {
    fn stage(root: &Path, work: &Path, original: String, expected: String) -> Result<Self> {
        let new = work.join("new");
        let old = work.join("previous");
        let displaced = work.join("displaced");
        let mut pins = vec![pin(root)?, pin(work)?, pin(&new)?];
        for dir in [&old, &displaced] {
            fs::create_dir(dir)?;
            pins.push(pin(dir)?);
            for sub in DIRS {
                fs::create_dir(dir.join(sub))?;
                pins.push(pin(&dir.join(sub))?);
            }
        }
        for sub in DIRS {
            pins.push(pin(&root.join(sub))?);
            pins.push(pin(&new.join(sub))?);
        }
        Ok(Self {
            root: root.to_owned(), new, old, displaced, original, expected,
            moved: Vec::new(), _pins: pins,
        })
    }

    fn checked(folder: &Path, expected: &str) -> Result<Hashes> {
        let (manifest, hashes) = package::inventory(folder)?;
        ensure!(manifest == expected);
        Ok(hashes)
    }

    // An independent, complete copy must verify before the first rename.
    // The live executable may be mapped into a process; its original file
    // stays in displaced during handover. Never use hard links for backups.
    fn backup(&self) -> Result<()> {
        for name in package::FILES {
            let input = Input::open(&self.root.join(name))?;
            let size = input.size()?;
            ensure!(size <= 160 * 1024 * 1024);
            let mut output = user_data::create_exclusive(&self.old.join(name), false)?;
            ensure!(io::copy(&mut input.file(), &mut output)? == size);
            output.sync_all()?;
        }
        Self::checked(&self.old, &self.original)?;
        Ok(())
    }

    // Only undo our own successful exchanges. A foreign file appearing at
    // any of the three paths must not be overwritten, including on rollback.
    fn restore(&self) -> bool {
        let mut ok = true;
        for change in self.moved.iter().rev() {
            let live = self.root.join(change.name);
            let staged = self.new.join(change.name);
            let original = self.displaced.join(change.name);
            if !matches_file(&original, &change.before)
                || !matches_file(&live, &change.after)
                || move_new(&live, &staged).is_err() {
                ok = false;
                continue;
            }
            if move_new(&original, &live).is_err() {
                let _ = move_new(&staged, &live);
                ok = false;
            }
        }
        ok && Self::checked(&self.root, &self.original).is_ok()
    }

    pub(crate) fn install(self) -> Result<Self, String> {
        self.exchange(false)
    }

    pub(crate) fn install_live(self) -> Result<Self, String> {
        self.exchange(true)
    }

    fn exchange(mut self, live_update: bool) -> Result<Self, String> {
        let before = Self::checked(&self.root, &self.original).map_err(|_| INVALID.to_owned())?;
        let after = Self::checked(&self.new, &self.expected).map_err(|_| FAILED.to_owned())?;
        let changes = changes(before, after, live_update)?;
        self.backup().map_err(|_| FAILED.to_owned())?;
        for change in changes {
            let name = change.name;
            let live = self.root.join(name);
            let staged = self.new.join(name);
            let displaced = self.displaced.join(name);
            if !matches_file(&live, &change.before)
                || !matches_file(&staged, &change.after)
                || move_new(&live, &displaced).is_err() {
                return Err(if self.restore() { FAILED } else { RECOVER }.into());
            }
            if move_new(&staged, &live).is_err() {
                let put_back = move_new(&displaced, &live).is_ok();
                return Err(if self.restore() && put_back { FAILED } else { RECOVER }.into());
            }
            self.moved.push(change);
        }
        if self.check_live().is_err()
            || Self::checked(&self.old, &self.original).is_err()
        {
            return Err(if self.restore() { FAILED } else { RECOVER }.into());
        }
        Ok(self)
    }

    pub(crate) fn rollback(self) -> Result<(), String> {
        if self.restore() { Ok(()) } else { Err(RECOVER.into()) }
    }

    pub(crate) fn expected_manifest(&self) -> &str {
        &self.expected
    }

    pub(crate) fn check_live(&self) -> Result<(), String> {
        Self::checked(&self.root, &self.expected).map(drop).map_err(|_| INVALID.to_owned())
    }

    pub(crate) fn restart(self) -> Result<(), String> {
        let path = self.root.join("River.exe");
        let launched = (|| -> Result<()> {
            let _image = Input::open(&path)?;
            Self::checked(&self.root, &self.expected)?;
            Command::new(&path).current_dir(&self.root).arg("--after-update")
                .spawn().context("无法启动更新后的程序")?;
            Ok(())
        })();
        if launched.is_ok() {
            Ok(())
        } else if self.restore() {
            Err("新版无法启动，已还原旧版。请重新双击 River.exe。".into())
        } else {
            Err(RECOVER.into())
        }
    }
}

#[path = "install_tests.rs"]
mod tests;

pub(super) fn offline_files()->Result<()> {
    let here=std::env::current_dir()?;
    ensure!(["TEMP","TMP"].iter().all(|v|std::env::var_os(v).as_deref()==Some(here.as_os_str())));
    tests::check()
}
