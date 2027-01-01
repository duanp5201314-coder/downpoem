//! Read-only admission for cross-directory handover. A local manifest proves
//! consistency, never authorship. The caller separately authenticates the peer.
use super::{feed, package, signature, CURRENT_TAG};
use crate::{
    core_pin::sha256,
    local_file::{Input, Location},
};
use anyhow::{ensure, Context, Result};
use std::{
    ffi::OsStr,
    fs,
    io::{ErrorKind, Read},
    os::windows::io::AsRawHandle,
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
};

const IMAGE: &str = "River.exe";
const PENDING: &str = "River-update.pending";
const DIRS: [&str; 5] = ["", "runtime", "runtime/resources", "licenses", "source"];
type Version = [u32; 4];
const FIX7: Version = [0, 1, 7, 7];
const FIX7_FOLDER: &str = "River-0.1.7-Full.7-Fix7-Windows-x64";
const FIX7_TAG: &str = "river-v0.1.7-full.7-fix7";

struct Distribution {
    root: Location,
    // Every Input also pins its ancestors, including all package subdirectories.
    files: Vec<Input>,
    hashes: [String; package::FILES.len()],
}

pub(crate) struct Pins {
    pub(crate) hash: String,
    from: Distribution,
    to: Distribution,
}

fn pin_root(exe: &Path) -> Result<Location> {
    ensure!(
        exe.file_name() == Some(OsStr::new(IMAGE))
            && exe
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(IMAGE.as_bytes()),
        "请选择完整包中的 River.exe"
    );
    // Validate the local drive and each parent before any filesystem probe.
    Location::pin_directory(Location::pin(exe.parent().context("缺少目录")?)?)
}

/// Bind the user's selection to a pinned local file. The caller must compare
/// the digest again with Pins::hash before launch.
pub(crate) fn selected_hash(target: &Path) -> Result<String> {
    let root = pin_root(target)?;
    let image = Input::open(&root.path().join(IMAGE))?;
    package::image_hash(&image)
}

fn absent(path: &Path) -> bool {
    matches!(path.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
}

fn no_pending(root: &Path) -> Result<()> {
    ensure!(
        absent(&root.join(PENDING)),
        "安装目录存在未完成的更新或无法确认更新状态"
    );
    Ok(())
}

// In-place updates leave a terminal recovery record under the running root.
// Match recovery.rs naming rules, and never follow a link to inspect a backup.
fn completed_update(root: &Path, name: &OsStr) -> Result<bool> {
    let Some((stamp, pid)) = name
        .to_str()
        .and_then(|s| s.strip_prefix("River-update-"))
        .and_then(|s| s.split_once('-'))
    else {
        return Ok(false);
    };
    if ![stamp, pid]
        .iter()
        .all(|n| (1..=20).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Ok(false);
    }
    let folder = Location::pin_directory(Location::pin(&root.join(name))?)?;
    let committed = folder.path().join("committed");
    let rolled_back = folder.path().join("rolled-back");
    let record = match (absent(&committed), absent(&rolled_back)) {
        (false, true) => committed,
        (true, false) => rolled_back,
        _ => return Ok(false),
    };
    Ok((1..=65536).contains(&Input::open(&record)?.size()?))
}

fn clean_layout(root: &Path, running: bool) -> Result<()> {
    // All required files and their directories are already pinned. Do not
    // descend into unrecognized entries, even if they claim to be directories.
    for dir in DIRS {
        for entry in fs::read_dir(root.join(dir))? {
            let name = entry?.file_name();
            let relative = Path::new(dir).join(&name);
            ensure!(
                package::FILES
                    .iter()
                    .chain(DIRS.iter())
                    .any(|p| Path::new(p) == relative)
                    || (running && dir.is_empty() && completed_update(root, &name)?),
                "安装目录含有额外文件或未完成的更新，请使用完整包"
            );
        }
    }
    Ok(())
}

fn release_tag(folder: &str) -> Result<(String, Version)> {
    if folder == FIX7_FOLDER {
        return Ok((FIX7_TAG.into(), FIX7));
    }
    let (base, full) = folder
        .strip_prefix("River-")
        .and_then(|s| s.strip_suffix("-Windows-x64"))
        .and_then(|s| s.split_once("-Full."))
        .context("请保留正式发行包的原始目录名")?;
    let tag = format!("river-v{base}-full.{full}");
    let version = feed::version(&tag).context("发行包版本号无效")?;
    ensure!(version > FIX7, "旧版不支持跨目录交接");
    Ok((tag, version))
}

// An unsigned local Fix7 can be admitted only by an exact digest
// explicitly named inside a *verified* successor archive. No side-loaded
// allowlist, executable-only hash, or earlier Full.7 build qualifies.
fn names_fix7(readme: &str, manifest: &str) -> bool {
    if manifest.len() != 64
        || !manifest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let line = format!("River-Handover-v1: {FIX7_TAG} {manifest}");
    readme.lines().any(|s| s == line)
}

impl Distribution {
    fn open(exe: &Path) -> Result<Self> {
        let root = pin_root(exe)?;
        no_pending(root.path())?;
        let (_, hashes, files) = package::pinned_inventory(root.path())?;
        Ok(Self {
            root,
            files,
            hashes,
        })
    }

    // Drive aliases, short names and different spellings of a single path
    // must not turn the running installation into its own target.
    fn identity(&self, image: usize) -> Result<(u32, u32, u32)> {
        let handle = self.files[image].file().as_raw_handle();
        // SAFETY: the file is pinned and the output is a writable POD.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        ensure!(unsafe { GetFileInformationByHandle(handle, &mut info) } != 0);
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }

    fn version(&self) -> Result<Version> {
        let folder = self
            .root
            .path()
            .file_name()
            .and_then(OsStr::to_str)
            .context("缺少发行包目录名")?;
        Ok(release_tag(folder)?.1)
    }

    // Only called on the target after signed() has matched the full ZIP.
    fn recognizes_fix7(&self, from: &Self) -> Result<bool> {
        use std::io::Seek;
        let slot = |n: &str| {
            package::FILES
                .iter()
                .position(|p| *p == n)
                .context("缺少交接元数据")
        };
        let mut file = self.files[slot("README.txt")?].file();
        if file.metadata()?.len() > 1024 * 1024 {
            return Ok(false);
        }
        file.rewind()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(names_fix7(&text, &from.hashes[slot(package::MANIFEST)?]))
    }

    fn signed(&self, allowed: impl FnOnce(Version) -> bool) -> Result<Version> {
        let root = self.root.path();
        let folder = root
            .file_name()
            .and_then(OsStr::to_str)
            .context("缺少发行包目录名")?;
        let (tag, version) = release_tag(folder)?;
        ensure!(allowed(version), "不允许降级或交接给不兼容的版本");
        let parent = root.parent().context("缺少发行包所在目录")?;
        let name = format!("{folder}.zip");
        let archive = Input::open(&parent.join(&name)).context("请将官方 ZIP 放在完整包目录旁")?;
        let sidecar = Input::open(&parent.join(format!("{name}.sig")))
            .context("请将官方 ZIP.sig 签名放在完整包目录旁")?;
        let size = archive.size()?;
        ensure!(
            (1..=256 * 1024 * 1024).contains(&size) && sidecar.size()? == 64,
            "发行文件大小异常"
        );
        let mut sig = [0u8; 64];
        sidecar.file().read_exact(&mut sig)?;
        signature::verify(&tag, &name, size, &sha256(archive.file())?, &sig)
            .context("本地发行包签名无效")?;
        package::matches_archive(&archive, folder, &self.hashes)?;
        Ok(version)
    }
}

fn image_slot() -> Result<usize> {
    package::FILES
        .iter()
        .position(|name| *name == IMAGE)
        .context("发行包未包含桌面程序")
}

enum Side {
    Sender,
    Receiver,
}

impl Pins {
    pub(crate) fn source_matches(&self, expected: &str) -> Result<()> {
        ensure!(
            self.from.hashes[image_slot()?] == expected,
            "原窗口映像已变化"
        );
        Ok(())
    }

    fn pair(current: &Path, target: &Path) -> Result<Self> {
        let from = Distribution::open(current)?;
        let to = Distribution::open(target)?;
        let image = image_slot()?;
        ensure!(
            from.identity(image)? != to.identity(image)?,
            "请选择另一个安装目录"
        );
        for (i, name) in package::FILES.iter().enumerate() {
            if name.starts_with("runtime/") {
                ensure!(
                    from.hashes[i] == to.hashes[i],
                    "内核或 GEO 数据不同，无法交接当前连接"
                );
            }
        }
        let pins = Self {
            hash: to.hashes[image].clone(),
            from,
            to,
        };
        pins.recheck()?;
        Ok(pins)
    }

    // Both peers authenticate both distributions. In particular, equal desktop
    // images alone do not exempt changed manifests, licenses or source files.
    fn admit(current: &Path, target: &Path, side: Side) -> Result<Self> {
        let pins = Self::pair(current, target)?;
        if pins.from.hashes != pins.to.hashes {
            let here = feed::version(CURRENT_TAG).context("当前版本号无效")?;
            let old = pins.from.version()?;
            // The current peer cannot claim a different version. A changed
            // target must always be newer and signed by the release key.
            ensure!(
                match side {
                    Side::Sender => old == here,
                    Side::Receiver => old < here,
                },
                "来源版本不匹配"
            );
            pins.to.signed(|v| {
                v > old
                    && match side {
                        Side::Sender => true,
                        Side::Receiver => v == here,
                    }
            })?;
            if old != FIX7 || !pins.to.recognizes_fix7(&pins.from)? {
                pins.from
                    .signed(|v| v == old)
                    .context("请保留旧版签名包，或选择明确支持此 Fix7 完整包的签名新版")?;
            }
            pins.recheck()?;
        }
        Ok(pins)
    }

    /// Run again immediately before launch/commit. Pinning files denies their
    /// replacement, but does not preclude new children in writable directories.
    pub(crate) fn recheck(&self) -> Result<()> {
        no_pending(self.from.root.path())?;
        no_pending(self.to.root.path())?;
        clean_layout(self.from.root.path(), true)?;
        clean_layout(self.to.root.path(), false)
    }
}

/// Called by the running desktop. Keep the result alive until peer confirmation.
pub(crate) fn verify(current: &Path, target: &Path) -> Result<Pins> {
    Pins::admit(current, target, Side::Sender)
}

/// Called by the receiver with the authenticated parent's image and its own.
pub(crate) fn trusted_predecessor(parent: &Path, current: &Path) -> Result<()> {
    Pins::admit(parent, current, Side::Receiver).map(drop)
}

/// File-only checks. The caller must select the disposable QA directory.
/// Synthetic "executables" are inert text and are never launched.
pub(crate) fn offline_check() -> Result<()> {
    use crate::user_data::create_exclusive;
    use std::{
        env,
        io::Write,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn fresh(path: &Path) -> Result<Location> {
        let dir = Location::pin(path)?;
        fs::create_dir(dir.path())?;
        Location::pin_directory(dir)
    }
    fn put(path: &Path, data: &[u8]) -> Result<()> {
        let path = Location::pin(path)?;
        create_exclusive(path.path(), false)?.write_all(data)?;
        Ok(())
    }
    fn fixture(dir: &Path, changed: &str) -> Result<PathBuf> {
        let _dirs = DIRS
            .iter()
            .map(|d| fresh(&dir.join(d)))
            .collect::<Result<Vec<_>>>()?;
        let mut list = String::new();
        let newline = if changed == package::MANIFEST {
            "\n"
        } else {
            "\r\n"
        };
        for name in package::FILES {
            if name != package::MANIFEST {
                let bytes = format!("synthetic {name} {}", name == changed);
                put(&dir.join(name), bytes.as_bytes())?;
                let digest = sha256(bytes.as_bytes())?;
                list.push_str(&format!("{digest}  {name}{newline}"));
            }
        }
        put(&dir.join(package::MANIFEST), list.as_bytes())?;
        Ok(dir.join(IMAGE))
    }

    let here = env::current_dir()?;
    ensure!(["TEMP", "TMP"]
        .iter()
        .all(|key| env::var_os(key).as_deref() == Some(here.as_os_str())));
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let sandbox = fresh(&here.join(format!("River-cross-{time}-{}", std::process::id())))?;
    let root = sandbox.path();
    let sample = fresh(&root.join("saved"))?;
    let (mut waiting, idle) = crate::app::River::offline_display(&egui::Context::default());
    waiting.dir = sample.path().to_owned();
    ensure!(!waiting.resume_deferred_import());
    let pending = waiting.dir.join("pending-uri.bin");
    put(&pending, b"synthetic encrypted-link placeholder")?;
    waiting.busy = true;
    ensure!(waiting.resume_deferred_import());
    ensure!(waiting.dialog.is_none() && idle.try_recv().is_err());
    ensure!(fs::read(&pending)? == b"synthetic encrypted-link placeholder");
    use crate::profiles::Library;
    ensure!(Library::pin_for_handover(sample.path())?.is_none());
    for name in ["library.dat", "library-016.dat", "library-017.dat"] {
        let path = sample.path().join(name);
        put(&path, b"synthetic pin probe")?;
        let guard = Library::pin_for_handover(sample.path())?.context("missing library pin")?;
        ensure!(fs::File::options().write(true).open(&path).is_err());
        drop(guard);
        ensure!(fs::File::options().write(true).open(&path).is_ok());
    }
    let current = fixture(&root.join("running"), "")?;
    let target = fixture(&root.join("copy"), "")?;
    let selected = selected_hash(&target)?;
    ensure!(selected == sha256(Input::open(&target)?.file())?);
    ensure!(selected_hash(Path::new("copy/River.exe")).is_err());
    ensure!(selected_hash(&target.with_file_name("README.txt")).is_err());
    ensure!(selected_hash(&target.with_file_name("river.exe")).is_err());
    let empty = fresh(&root.join("empty"))?;
    put(&empty.path().join(IMAGE), b"")?;
    ensure!(selected_hash(&empty.path().join(IMAGE)).is_err());
    ensure!(verify(&current, &current).is_err());
    ensure!(verify(&current, Path::new("copy/River.exe")).is_err());
    ensure!(verify(&current, &target.with_file_name("README.txt")).is_err());
    for (i, name) in ["committed", "rolled-back"].into_iter().enumerate() {
        let backup = fresh(&root.join(format!("running/River-update-123-{i}")))?;
        ensure!(verify(&current, &target).is_err());
        put(&backup.path().join(name), b"archived")?;
    }
    ensure!(verify(&target, &current).is_err());
    let pins = verify(&current, &target)?;
    ensure!(pins.hash == selected);
    pins.source_matches(&selected)?;
    ensure!(pins.source_matches("mismatch").is_err());
    trusted_predecessor(&current, &target)?;
    for dir in ["running", "copy"] {
        for name in package::FILES {
            ensure!(fs::File::options()
                .write(true)
                .open(root.join(dir).join(name))
                .is_err());
        }
    }
    put(&root.join("copy/runtime/resources/extra.txt"), b"unlisted")?;
    ensure!(pins.recheck().is_err());
    drop(pins);
    ensure!(verify(&current, &target).is_err());
    ensure!(trusted_predecessor(&current, &target).is_err());
    let extra = fixture(&root.join("extra"), "")?;
    let clean = fixture(&root.join("clean"), "")?;
    let held = verify(&extra, &clean)?;
    put(&root.join("extra/unlisted.txt"), b"unlisted")?;
    ensure!(held.recheck().is_err());
    drop(held);
    ensure!(verify(&extra, &clean).is_err());
    let changed = fixture(&root.join("different"), "README.txt")?;
    ensure!(selected_hash(&changed)? == selected);
    ensure!(verify(&current, &changed).is_err());
    ensure!(trusted_predecessor(&current, &changed).is_err());
    // A line-ending-only manifest change is a valid inventory, but a different package.
    let reformatted = fixture(&root.join("manifest"), package::MANIFEST)?;
    package::verify(reformatted.parent().context("缺少自检目录")?)?;
    ensure!(verify(&current, &reformatted).is_err());
    ensure!(trusted_predecessor(&current, &reformatted).is_err());
    for (i, item) in package::FILES
        .iter()
        .filter(|n| n.starts_with("runtime/"))
        .enumerate()
    {
        let other = fixture(&root.join(format!("runtime-{i}")), item)?;
        package::verify(other.parent().unwrap())?;
        ensure!(Pins::pair(&current, &other).is_err());
    }
    let damaged = fixture(&root.join("corrupt"), "")?;
    fs::File::options()
        .append(true)
        .open(&damaged)?
        .write_all(b"tampered")?;
    ensure!(verify(&current, &damaged).is_err());
    let linked = fixture(&root.join("linked"), "")?;
    fs::hard_link(&linked, root.join("duplicate.txt"))?;
    ensure!(selected_hash(&linked).is_err());
    ensure!(verify(&current, &linked).is_err());

    // Exercise the ZIP-to-directory comparison separately from the mandatory
    // signature gate. No signing keys or network operations are needed.
    let local = "a".repeat(64);
    let declaration = format!("River-Handover-v1: {FIX7_TAG} {local}");
    ensure!(release_tag(FIX7_FOLDER)? == (FIX7_TAG.to_string(), FIX7));
    ensure!(names_fix7(
        &format!("header\r\n{declaration}\r\nend"),
        &local
    ));
    ensure!(!names_fix7(&declaration, &"b".repeat(64)));
    ensure!(!names_fix7(&(declaration.clone() + "0"), &local));
    ensure!(!names_fix7(&(" ".to_owned() + &declaration), &local));
    ensure!(!names_fix7(&declaration.replace("fix7", "fix6"), &local));
    ensure!(!names_fix7(&declaration.to_uppercase(), &local));
    ensure!(!names_fix7(
        "River-Handover-v1: river-v0.1.7-full.7-fix7 ",
        ""
    ));
    let folder = "River-1.2.3-Full.10-Windows-x64";
    ensure!(release_tag(folder)?.1 == [1, 2, 3, 10]);
    for bad in [
        "River-0.1.7-Full.7-Windows-x64",
        "River-0.1.7-Full.7-Fix6-Windows-x64",
        "River-0.1.7-Full.07-Fix7-Windows-x64",
        "River-0.1.7-Full.7-Fix7-Windows-x64 (1)",
        "River-1.2.3-Full.01-Windows-x64",
        "River-1.2.3-Full.1-Windows-x64 (1)",
    ] {
        ensure!(release_tag(bad).is_err());
    }
    let unsigned = fixture(&root.join(folder), IMAGE)?;
    ensure!(verify(&current, &unsigned).is_err());
    let zip_path = root.join(format!("{folder}.zip"));
    let mut archive = zip::ZipWriter::new(create_exclusive(&zip_path, false)?);
    for name in package::FILES {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        archive.start_file(format!("{folder}/{name}"), options)?;
        let file = Input::open(&root.join(folder).join(name))?;
        std::io::copy(&mut file.file(), &mut archive)?;
    }
    drop(archive.finish()?);
    let input = Input::open(&zip_path)?;
    let pair = Pins::pair(&current, &unsigned)?;
    package::matches_archive(&input, folder, &pair.to.hashes)?;
    ensure!(package::matches_archive(&input, folder, &pair.from.hashes).is_err());
    ensure!(pair.to.signed(|_| true).is_err());
    put(&root.join(format!("{folder}.zip.sig")), &[0; 64])?;
    ensure!(pair.to.signed(|_| true).is_err());
    ensure!(verify(&current, &unsigned).is_err());
    ensure!(trusted_predecessor(&unsigned, &clean).is_err());
    drop(pair);

    let pending = fixture(&root.join("pending"), "")?;
    let held = verify(&current, &pending)?;
    put(&root.join("pending").join(PENDING), b"pending")?;
    ensure!(held.recheck().is_err());
    drop(held);
    ensure!(verify(&current, &pending).is_err());
    ensure!(trusted_predecessor(&current, &pending).is_err());
    let active = verify(&current, &clean)?;
    put(&root.join("running").join(PENDING), b"pending")?;
    ensure!(active.recheck().is_err());
    ensure!(verify(&current, &clean).is_err());
    Ok(())
}
