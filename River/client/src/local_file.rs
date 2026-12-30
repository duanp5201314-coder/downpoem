//! Pin each local ancestor and the requested input. No UNC, ADS, junction,
//! symlink, hard-linked source or automatic discovery of profile locations.
use anyhow::{anyhow, bail, ensure, Result};
use std::{
    fs::{File, OpenOptions},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::Storage::FileSystem::*;

fn ordinary(s: &str) -> bool {
    if s.is_empty()
        || s.ends_with([' ', '.'])
        || s.chars()
            .any(|x| x.is_control() || r#"\/:*?"<>|"#.contains(x))
    {
        return false;
    }
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "NUL" | "CON" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p)
            .is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
    })
}

fn open_pinned(p: &Path, directory: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    if directory {
        opts.access_mode(FILE_READ_ATTRIBUTES);
    }
    let f = opts
        .open(p)
        .map_err(|_| anyhow!("无法读取本机文件，请检查位置与占用情况"))?;
    let h = f.as_raw_handle();
    // SAFETY: f owns this handle. The returned structure is a writable POD.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe {
            GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &mut info) != 0
        },
        "无法确认本机文件属性"
    );
    ensure!(
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
            && (directory || info.nNumberOfLinks == 1),
        "不允许使用链接、重解析点或特殊设备"
    );
    Ok(f)
}

pub(crate) struct Location {
    path: PathBuf,
    _ancestors: Vec<File>,
}
impl Location {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn pin_directory(mut folder: Self) -> Result<Self> {
        folder._ancestors.push(open_pinned(&folder.path, true)?);
        Ok(folder)
    }

    pub(crate) fn pin(input: &Path) -> Result<Self> {
        let mut parts = input.components();
        let drive = match (parts.next(), parts.next()) {
            (Some(Component::Prefix(p)), Some(Component::RootDir)) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
                _ => bail!("请选择本机文件"),
            },
            _ => bail!("需要本机盘符开头的绝对路径"),
        };
        let root = [drive as u16, 58, 92, 0];
        // SAFETY: root is a drive path with a nul terminator.
        ensure!(
            matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6),
            "只处理本地磁盘"
        );
        let mut dir = PathBuf::from(format!("{}:\\", char::from(drive)));
        let mut guards = vec![open_pinned(&dir, true)?];
        let mut parts = parts.peekable();
        ensure!(parts.peek().is_some(), "缺少文件名");
        while let Some(c) = parts.next() {
            ensure!(
                guards.len() <= 96
                    && matches!(c, Component::Normal(_))
                    && c.as_os_str().to_str().is_some_and(ordinary),
                "路径无效或层级过多"
            );
            dir.push(c.as_os_str());
            if parts.peek().is_some() {
                guards.push(open_pinned(&dir, true)?);
            }
        }
        ensure!(dir.as_os_str().len() <= 8192, "路径过长");
        Ok(Self {
            path: dir,
            _ancestors: guards,
        })
    }
}
pub struct Input {
    loc: Location,
    file: File,
}
impl Input {
    pub fn open(p: &Path) -> Result<Self> {
        let loc = Location::pin(p)?;
        let file = open_pinned(&loc.path, false)?;
        Ok(Self { loc, file })
    }
    pub fn path(&self) -> &Path {
        &self.loc.path
    }
    pub fn size(&self) -> Result<u64> {
        Ok(self
            .file
            .metadata()
            .map_err(|_| anyhow!("无法读取文件长度"))?
            .len())
    }
    pub(crate) fn file(&self) -> &File {
        &self.file
    }
}
