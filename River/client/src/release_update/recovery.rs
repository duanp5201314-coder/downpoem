//! Recover only a transaction for *this* directory, not the newest-looking
//! backup. The journal is published before any live file changes. A rename
//! archives it after verification. An interrupted rollback can itself resume.
use super::*;
use std::io::{Read, Write};

pub(super) const PENDING: &str = "River-update.pending";
const FORMAT: &str = "river-full-update-1";
const MAX_RECORD: u64 = 65536;
const IMAGE: &str = "River.exe";

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    format: String,
    root: PathBuf,
    work: String,
    live: bool,
    before: Hashes,
    after: Hashes,
}

fn absent(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(false),
    }
}

fn at(list: &Hashes, name: &str) -> Result<String> {
    let i = package::FILES.iter().position(|n| *n == name).context("发行文件缺失")?;
    Ok(list[i].clone())
}

impl Record {
    pub(super) fn new(plan: &Plan, before: Hashes, after: Hashes, live: bool) -> Result<Self> {
        let work = plan.old.parent().context("备份目录")?;
        ensure!(work.parent() == Some(plan.root.as_path()));
        let rec = Self {
            format: FORMAT.to_owned(),
            root: Location::pin(&plan.root)?.path().to_owned(),
            work: work.file_name().and_then(|s| s.to_str()).context("更新目录")?.to_owned(),
            live, before, after,
        };
        rec.validate(&plan.root)?;
        ensure!(at(&rec.before, package::MANIFEST)? == plan.original);
        ensure!(at(&rec.after, package::MANIFEST)? == plan.expected);
        Ok(rec)
    }

    fn validate(&self, root: &Path) -> Result<()> {
        ensure!(self.format == FORMAT && self.root == Location::pin(root)?.path());
        let name = self.work.strip_prefix("River-update-").context("更新目录")?;
        let (stamp, pid) = name.split_once('-').context("更新目录")?;
        for n in [stamp, pid] {
            ensure!((1..=20).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
        }
        // An archived record is terminal. Even an exact replay of the
        // original sealed bytes cannot reopen that work directory.
        let work = root.join(&self.work);
        let _work = pin(&work)?;
        ensure!(absent(&work.join("committed"))? && absent(&work.join("rolled-back"))?);
        for h in self.before.iter().chain(&self.after) {
            ensure!(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        changes(self.before.clone(), self.after.clone(), self.live).map_err(anyhow::Error::msg)?;
        Ok(())
    }

    fn read(root: &Path) -> Result<Self> {
        let input = Input::open(&root.join(PENDING))?;
        ensure!((1..=MAX_RECORD).contains(&input.size()?));
        let mut bytes = Vec::new();
        input.file().read_to_end(&mut bytes)?;
        let data = crate::platform::open_sealed(&bytes).map_err(anyhow::Error::msg)?;
        let rec: Self = serde_json::from_slice(&data)?;
        rec.validate(root)?;
        Ok(rec)
    }

    pub(super) fn publish(&self, root: &Path) -> Result<()> {
        // No profile data. DPAPI binds this recovery plan to the current
        // Windows account. Code running as that user must still be trusted.
        self.validate(root)?;
        let data = crate::platform::seal(&serde_json::to_vec(self)?).map_err(anyhow::Error::msg)?;
        ensure!(data.len() <= MAX_RECORD as usize);
        let temp = root.join(&self.work).join("transaction.tmp");
        let mut file = user_data::create_exclusive(&temp, false)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        move_new(&temp, &root.join(PENDING))?;
        ensure!(&Self::read(root)? == self);
        Ok(())
    }

    pub(super) fn finish(&self, root: &Path, committed: bool) -> Result<()> {
        ensure!(&Self::read(root)? == self);
        let name = if committed { "committed" } else { "rolled-back" };
        move_new(&root.join(PENDING), &root.join(&self.work).join(name))
    }
}

pub(super) enum Caller<'a> {
    Startup,
    AfterUpdate,
    Owner(&'a str),
}

pub(super) fn recover(exe: &Path, caller: Caller<'_>) -> Result<()> {
    let root = exe.parent().context("程序目录")?;
    if absent(&root.join(PENDING))? {
        return Ok(()); // Full.4 and fresh installations have no journal.
    }
    ensure!(exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case(IMAGE)));
    let _base = pin(root)?;
    let rec = Record::read(root)?;
    let work = root.join(&rec.work);
    let _work = pin(&work)?;
    let current = matches_file(exe, &at(&rec.after, IMAGE)?);
    let previous = at(&rec.before, IMAGE)?;
    let next = at(&rec.after, IMAGE)?;
    let original = at(&rec.before, package::MANIFEST)?;
    let expected = at(&rec.after, package::MANIFEST)?;
    let live_new = current && Plan::checked(root, &expected).is_ok_and(|list| list == rec.after);
    match caller {
        Caller::AfterUpdate => {
            // Only the launcher may decide whether the new UI became ready.
            ensure!(!rec.live && live_new);
            return Ok(());
        }
        Caller::Owner(hash) => {
            ensure!(hash == previous || hash == next);
            // A new cold owner may have to reopen its first window before
            // the retiring desktop sees a first-frame receipt. Do not
            // archive or roll back a still-unconfirmed cold restart.
            if !rec.live && hash == next && live_new { return Ok(()); }
            if rec.live && live_new && hash == next {
                return rec.finish(root, true);
            }
            // The old worker must never silently adopt an unadmitted UI.
            ensure!(hash == previous);
        }
        Caller::Startup if live_new => return rec.finish(root, true),
        Caller::Startup => ensure!(matches_file(exe, &previous)),
    }
    if Plan::checked(root, &original).is_ok_and(|list| list == rec.before) {
        return rec.finish(root, false);
    }
    let old = work.join("previous");
    let new = work.join("new");
    let displaced = work.join("displaced");
    let mut pins = Vec::new();
    for dir in [&old, &new, &displaced] {
        pins.push(pin(dir)?);
    }
    for dir in [root, &old, &new, &displaced] {
        for sub in DIRS {
            pins.push(pin(&dir.join(sub))?);
        }
    }
    let plan = Plan {
        root: root.to_owned(), old, new, displaced, original, expected,
        moved: changes(rec.before.clone(), rec.after.clone(), rec.live).map_err(anyhow::Error::msg)?,
        journal: Some(rec), _pins: pins,
    };
    rollback(&plan)
}

/// Classify every live file before writing, including unchanged files.
/// Only the two recorded byte sequences may be present. An absent ordinary
/// file is legitimate only between our two no-clobber renames.
pub(super) fn rollback(plan: &Plan) -> Result<()> {
    let rec = plan.journal.as_ref().context("缺少更新记录")?;
    ensure!(&Record::read(&plan.root)? == rec);
    ensure!(Plan::checked(&plan.old, &plan.original)? == rec.before);
    let mut undo = Vec::new();
    for ((name, before), after) in package::FILES.into_iter().zip(&rec.before).zip(&rec.after) {
        let live = plan.root.join(name);
        if matches_file(&live, before) {
            continue;
        }
        ensure!(before != after);
        let staged = plan.new.join(name);
        let displaced = plan.displaced.join(name);
        ensure!(matches_file(&displaced, before));
        let missing = absent(&live)?;
        if missing {
            ensure!(name != IMAGE && matches_file(&staged, after));
        } else {
            ensure!(matches_file(&live, after) && absent(&staged)?);
        }
        undo.push((name, before, after, missing));
    }
    for (name, before, after, missing) in undo.into_iter().rev() {
        let live = plan.root.join(name);
        let staged = plan.new.join(name);
        let displaced = plan.displaced.join(name);
        ensure!(matches_file(&displaced, before));
        if name == IMAGE {
            replace_image(&displaced, &live, before, after)?;
            continue;
        }
        if !missing {
            ensure!(matches_file(&live, after));
            move_new(&live, &staged)?;
        }
        if move_new(&displaced, &live).is_err() {
            if !missing && matches_file(&staged, after) {
                let _ = move_new(&staged, &live);
            }
            anyhow::bail!("原文件仍被占用");
        }
    }
    ensure!(Plan::checked(&plan.root, &plan.original)? == rec.before);
    rec.finish(&plan.root, false)
}

// A single same-volume replace keeps the named entry point present. Ordinary
// files retain no-clobber MoveFileW. Never emulate this operation on unsupported
// filesystems by moving River.exe away first.
pub(super) fn replace_image(from: &Path, to: &Path, source: &str, target: &str) -> Result<()> {
    use std::{
        mem::{offset_of, size_of},
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    };
    use windows_sys::Win32::{
        Foundation::GENERIC_READ,
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_TYPE_DISK, FileRenameInfoEx,
            GetFileInformationByHandle, GetFileType, SetFileInformationByHandle,
        },
    };

    fn checked(path: &Path, expected: &str, share: u32) -> Result<fs::File> {
        // Opening with DELETE first respects existing deny-delete readers.
        // Do not allow writes, hard links or special files during the swap.
        let file = fs::File::options()
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(share)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let h = file.as_raw_handle();
        // SAFETY: the open handle lives until after both calls and the buffer
        // is valid for the entire BY_HANDLE_FILE_INFORMATION structure.
        let mut metadata: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        ensure!(unsafe { GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &mut metadata) != 0 });
        ensure!(metadata.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0);
        ensure!(metadata.nNumberOfLinks == 1 && file.metadata()?.len() <= 160 * 1024 * 1024);
        ensure!(sha256(&file)? == expected);
        Ok(file)
    }

    let from = Location::pin(from)?;
    let to = Location::pin(to)?;
    let incoming = checked(from.path(), source, FILE_SHARE_READ)?;
    let _current = checked(to.path(), target, FILE_SHARE_READ | FILE_SHARE_DELETE)?;
    let name: Vec<u16> = to.path().as_os_str().encode_wide().chain([0]).collect();
    let offset = offset_of!(FILE_RENAME_INFO, FileName);
    let bytes = (name.len() - 1) * size_of::<u16>();
    let len = (offset + bytes + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    let mut storage = vec![0usize; len.div_ceil(size_of::<usize>())];
    let ptr = storage.as_mut_ptr().cast::<u8>();
    let info = ptr.cast::<FILE_RENAME_INFO>();
    const REPLACE_IF_EXISTS: u32 = 0x1;
    const POSIX_SEMANTICS: u32 = 0x2;
    // SAFETY: the aligned buffer holds the fixed fields and UTF-16 name.
    // RootDirectory remains null, and the absolute name excludes its final
    // NUL from FileNameLength. Both handles remain open through the rename.
    let ok = unsafe {
        (*info).Anonymous.Flags = REPLACE_IF_EXISTS | POSIX_SEMANTICS;
        (*info).FileNameLength = bytes.try_into()?;
        std::ptr::copy_nonoverlapping(name.as_ptr(), ptr.add(offset).cast(), name.len());
        SetFileInformationByHandle(
            incoming.as_raw_handle(), FileRenameInfoEx, ptr.cast(), len.try_into()?,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
