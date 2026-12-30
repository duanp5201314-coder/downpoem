//! Only the 13 files of a verified Full distribution are exchanged.
//! User data, additional files, services, shortcuts and registry entries are
//! deliberately outside this transaction. No shell, script or elevation.
use super::{feed, package};
use crate::{core_pin::sha256, local_file::{Input, Location}, user_data};
use anyhow::{ensure, Context, Result};
use std::{fs, io, os::windows::ffi::OsStrExt, path::{Path, PathBuf}};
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
    // The whole delta, not the completed prefix. Recovery always obtains
    // progress from verified bytes on disk, including half-finished swaps.
    moved: Vec<Change>,
    journal: Option<recovery::Record>,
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
    feed::download(release, &zip, progress).map_err(|_| "下载、SHA-256 或发布签名校验失败，未切换版本。请检查网络、可用空间及官方发布信息。")?;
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
            moved: Vec::new(), journal: None, _pins: pins,
        })
    }

    fn checked(folder: &Path, expected: &str) -> Result<Hashes> {
        let (manifest, hashes) = package::inventory(folder)?;
        ensure!(manifest == expected);
        Ok(hashes)
    }

    // Copies have independent file identities. The backup remains complete
    // even after rollback. The image's second copy supplies atomic rollback.
    fn backup(&self) -> Result<()> {
        for name in package::FILES {
            self.copy_original(name, &self.old)?;
        }
        Self::checked(&self.old, &self.original)?;
        Ok(())
    }

    fn copy_original(&self, name: &str, folder: &Path) -> Result<()> {
        let input = Input::open(&self.root.join(name))?;
        let size = input.size()?;
        ensure!(size <= 160 * 1024 * 1024);
        let mut output = user_data::create_exclusive(&folder.join(name), false)?;
        ensure!(io::copy(&mut input.file(), &mut output)? == size);
        output.sync_all()?;
        Ok(())
    }

    fn restore(&self) -> bool {
        recovery::rollback(self).is_ok()
    }

    pub(crate) fn install(self) -> Result<Self, String> {
        self.exchange(false)
    }

    pub(crate) fn install_live(self) -> Result<Self, String> {
        self.exchange(true)
    }

    fn begin(&mut self, live_update: bool) -> Result<(), String> {
        let before = Self::checked(&self.root, &self.original).map_err(|_| INVALID.to_owned())?;
        let after = Self::checked(&self.new, &self.expected).map_err(|_| FAILED.to_owned())?;
        self.moved = changes(before.clone(), after.clone(), live_update)?;
        self.backup().map_err(|_| FAILED.to_owned())?;
        if let Some(image) = self.moved.iter().find(|entry| entry.name == "River.exe") {
            self.copy_original(image.name, &self.displaced).map_err(|_| FAILED.to_owned())?;
            if !matches_file(&self.displaced.join(image.name), &image.before) {
                return Err(FAILED.into());
            }
        }
        let record = recovery::Record::new(self, before, after, live_update)
            .map_err(|_| FAILED.to_owned())?;
        record.publish(&self.root).map_err(|_| RECOVER.to_owned())?;
        self.journal = Some(record);
        Ok(())
    }

    fn swap_one(&self, change: &Change) -> Result<()> {
        let live = self.root.join(change.name);
        let staged = self.new.join(change.name);
        let displaced = self.displaced.join(change.name);
        if change.name == "River.exe" {
            ensure!(matches_file(&displaced, &change.before));
            return recovery::replace_image(&staged, &live, &change.after, &change.before);
        }
        ensure!(matches_file(&live, &change.before) && matches_file(&staged, &change.after));
        move_new(&live, &displaced)?;
        move_new(&staged, &live)
    }

    fn exchange(mut self, live_update: bool) -> Result<Self, String> {
        self.begin(live_update)?;
        for change in &self.moved {
            if self.swap_one(change).is_err() {
                return Err(if self.restore() { FAILED } else { RECOVER }.into());
            }
        }
        if self.check_live().is_err() || Self::checked(&self.old, &self.original).is_err() {
            return Err(if self.restore() { FAILED } else { RECOVER }.into());
        }
        Ok(self)
    }

    pub(crate) fn commit(&self) -> Result<(), String> {
        self.check_live()?;
        self.journal.as_ref().ok_or_else(|| RECOVER.to_string())?
            .finish(&self.root, true).map_err(|_| RECOVER.to_owned())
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
        let launched = (|| -> Result<bool> {
            let _image = Input::open(&path)?;
            Self::checked(&self.root, &self.expected)?;
            super::restart_confirmed(&path)
        })();
        match launched {
            Ok(true) => self.commit(),
            Ok(false) => Err("未收到新版就绪确认。为避免改写仍在使用的文件，已保留更新记录和旧版备份。请确认进程状态。".into()),
            Err(_) if self.restore() => Err("新版未能就绪，已还原旧版。请重新双击 River.exe。".into()),
            Err(_) => Err(RECOVER.into()),
        }
    }
}

#[path = "recovery.rs"]
mod recovery;

pub(crate) fn recover_startup(exe: &Path, after_update: bool) -> Result<()> {
    let caller = if after_update {
        recovery::Caller::AfterUpdate
    } else {
        recovery::Caller::Startup
    };
    recovery::recover(exe, caller).context(RECOVER)
}

pub(crate) fn recover_owner(exe: &Path, expected_exe_sha: &str) -> Result<()> {
    recovery::recover(exe, recovery::Caller::Owner(expected_exe_sha)).context(RECOVER)
}

#[path = "install_tests.rs"]
mod tests;

pub(super) fn offline_files()->Result<()> {
    let here=std::env::current_dir()?;
    ensure!(["TEMP","TMP"].iter().all(|v|std::env::var_os(v).as_deref()==Some(here.as_os_str())));
    tests::check()
}
