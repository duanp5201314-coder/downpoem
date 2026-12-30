//! Only the 13 files of a verified Full distribution are exchanged.
//! User data, additional files, services, shortcuts and registry entries are
//! deliberately outside this transaction. No shell, script or elevation.
use super::{feed, package};
use crate::{core_pin::sha256, local_file::{Input, Location}};
use anyhow::{ensure, Context, Result};
use std::{fs, os::windows::ffi::OsStrExt, path::{Path, PathBuf}, process::Command};
use windows_sys::Win32::Storage::FileSystem::MoveFileW;

const INVALID: &str = "当前目录不是完整的 River 发行包或文件已改动。请下载完整包到新目录。";
const FAILED: &str = "更新未完成，原版已保留。请关闭占用文件的程序后重试。";
const RECOVER: &str = "更新被中断。请保留更新目录和个人配置，重新完整解压官方包。";
const DIRS: [&str; 4] = ["runtime", "runtime/resources", "licenses", "source"];

pub(crate) struct Plan {
    root: PathBuf,
    old: PathBuf,
    new: PathBuf,
    original: String,
    expected: String,
    _pins: Vec<Location>,
}

fn manifest_hash(dir: &Path) -> Result<String> {
    let file = Input::open(&dir.join("SHA256SUMS.txt"))?;
    ensure!(file.size()? <= 4096);
    sha256(file.file())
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
    package::verify(root).map_err(|_| INVALID)?;
    let original = manifest_hash(root).map_err(|_| INVALID)?;
    let work = root.join(format!("River-update-{}-{}", crate::profiles::now(), std::process::id()));
    fs::create_dir(&work).map_err(|_| "无法新建更新目录，请检查安装目录的写入权限。")?;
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
        let mut pins = vec![pin(root)?, pin(work)?, pin(&new)?];
        fs::create_dir(&old)?;
        pins.push(pin(&old)?);
        for sub in DIRS {
            pins.push(pin(&root.join(sub))?);
            pins.push(pin(&new.join(sub))?);
            fs::create_dir(old.join(sub))?;
            pins.push(pin(&old.join(sub))?);
        }
        Ok(Self { root: root.to_owned(), new, old, original, expected, _pins: pins })
    }

    fn checked(folder: &Path, expected: &str) -> Result<()> {
        let held = Input::open(&folder.join("SHA256SUMS.txt"))?;
        ensure!(held.size()? <= 4096 && sha256(held.file())? == expected);
        package::verify(folder)
    }

    fn restore(&self, count: usize) -> bool {
        let mut ok = true;
        for name in package::FILES[..count].iter().rev() {
            let live = self.root.join(name);
            if move_new(&live, &self.new.join(name)).is_err()
                || move_new(&self.old.join(name), &live).is_err()
            {
                ok = false;
            }
        }
        ok && Self::checked(&self.root, &self.original).is_ok()
    }

    pub(crate) fn install(self) -> Result<Self, String> {
        Self::checked(&self.root, &self.original).map_err(|_| INVALID.to_owned())?;
        Self::checked(&self.new, &self.expected).map_err(|_| FAILED.to_owned())?;
        for (i, name) in package::FILES.iter().enumerate() {
            let live = self.root.join(name);
            let backup = self.old.join(name);
            if move_new(&live, &backup).is_err() {
                return Err(if self.restore(i) { FAILED } else { RECOVER }.into());
            }
            if move_new(&self.new.join(name), &live).is_err() {
                let put_back = move_new(&backup, &live).is_ok();
                return Err(if self.restore(i) && put_back { FAILED } else { RECOVER }.into());
            }
        }
        if Self::checked(&self.root, &self.expected).is_err()
            || Self::checked(&self.old, &self.original).is_err()
        {
            return Err(if self.restore(package::FILES.len()) { FAILED } else { RECOVER }.into());
        }
        Ok(self)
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
        } else if self.restore(package::FILES.len()) {
            Err("新版无法启动，已还原旧版。请重新双击 River.exe。".into())
        } else {
            Err(RECOVER.into())
        }
    }
}
