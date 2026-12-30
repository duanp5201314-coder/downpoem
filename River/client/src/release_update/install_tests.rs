//! File-only checks. Build small, fresh distributions inside the QA sandbox.
//! Every "executable" in the fixture is inert text. Never invoke restart.
use super::*;
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

fn distribution(folder: &Path, changed: &[&str]) -> Result<String> {
    fs::create_dir(folder)?;
    for dir in DIRS {
        fs::create_dir(folder.join(dir))?;
    }
    let mut manifest = String::new();
    for name in package::FILES {
        if name == package::MANIFEST {
            continue;
        }
        let bytes = format!("synthetic {name} {}", changed.contains(&name));
        let hash = sha256(bytes.as_bytes())?;
        fs::write(folder.join(name), bytes)?;
        manifest.push_str(&format!("{hash}  {name}\r\n"));
    }
    fs::write(folder.join(package::MANIFEST), &manifest)?;
    sha256(manifest.as_bytes())
}

fn fixture(extra: Option<&str>) -> Result<Plan> {
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::current_dir()?.join(format!("River-test-{time}-{id}"));
    let before = distribution(&root, &[])?;
    let work = root.join(format!("River-update-{time}-{}", std::process::id()));
    fs::create_dir(&work)?;
    let mut changed = vec!["README.txt", "River.exe"];
    changed.extend(extra);
    let after = distribution(&work.join("new"), &changed)?;
    Plan::stage(&root, &work, before, after)
}

#[cfg_attr(test, test)]
fn live_exchange_with_locked_runtime_and_rollback() -> Result<()> {
    let plan = fixture(None)?;
    let root = plan.root.clone();
    let old = plan.old.clone();
    let original = plan.original.clone();
    let extra = root.join("user-note.txt");
    fs::write(&extra, "untouched")?;
    // Input deliberately denies delete/rename sharing. The update must
    // succeed without moving even one runtime resource or the core.
    let _locked: Vec<_> = package::FILES.into_iter()
        .filter(|n| n.starts_with("runtime/"))
        .map(|n| Input::open(&root.join(n)))
        .collect::<Result<_>>()?;
    let installed = plan.install_live().map_err(anyhow::Error::msg)?;
    ensure!(installed.moved.len()==3);
    installed.check_live().map_err(anyhow::Error::msg)?;
    ensure!(package::inventory(&root)?.0 == installed.expected_manifest());
    Plan::checked(&old, &original)?;
    ensure!(!old.join("user-note.txt").exists());
    installed.rollback().map_err(anyhow::Error::msg)?;
    Plan::checked(&root, &original)?;
    Plan::checked(&old, &original)?;
    ensure!(fs::read_to_string(extra)?=="untouched");
    Ok(())
}

#[cfg_attr(test, test)]
fn changed_runtime_requires_stopped_session() -> Result<()> {
    for change in ["runtime/mihomo.exe", "runtime/resources/geoip.dat"] {
        let plan = fixture(Some(change))?;
        let root = plan.root.clone();
        let old = plan.old.clone();
        let original = plan.original.clone();
        ensure!(matches!(plan.install_live(), Err(e) if e == RUNTIME_CHANGED));
        Plan::checked(&root, &original)?;
        ensure!(!old.join("River.exe").exists());

        let cold = fixture(Some(change))?.install().map_err(anyhow::Error::msg)?;
        ensure!(cold.moved.iter().any(|entry| entry.name == change));
        cold.check_live().map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

#[cfg_attr(test, test)]
fn lock_on_last_file_restores_all_prior_exchanges() -> Result<()> {
    let plan = fixture(None)?;
    let root = plan.root.clone();
    let old = plan.old.clone();
    let original = plan.original.clone();
    let _locked = Input::open(&root.join("River.exe"))?;
    ensure!(matches!(plan.install_live(), Err(e) if e == FAILED));
    Plan::checked(&root, &original)?;
    Plan::checked(&old, &original)?;
    Ok(())
}

#[cfg_attr(test, test)]
fn unexpected_backup_does_not_overwrite_or_switch() -> Result<()> {
    let plan = fixture(None)?;
    let root = plan.root.clone();
    let original = plan.original.clone();
    let foreign = plan.old.join("README.txt");
    fs::write(&foreign, "foreign")?;
    ensure!(matches!(plan.install_live(), Err(e) if e == FAILED));
    ensure!(fs::read_to_string(foreign)?=="foreign");
    Plan::checked(&root, &original)?;
    Ok(())
}

/// The first two swaps have two no-clobber operations each. River.exe has
/// exactly one atomic operation. Drop the entire plan between writer and
/// reader so that recovery cannot use any in-memory progress information.
fn interrupted_exchanges() -> Result<()> {
    for cut in 0..=5 {
        let mut plan = fixture(None)?;
        let root = plan.root.clone();
        let exe = root.join("River.exe");
        let original = plan.original.clone();
        let old_hash = sha256(Input::open(&exe)?.file())?;
        plan.begin(true).map_err(anyhow::Error::msg)?;
        ensure!(plan.moved.iter().map(|c| c.name).eq(["README.txt", package::MANIFEST, "River.exe"]));
        for change in plan.moved.iter().take(cut / 2) {
            plan.swap_one(change)?;
        }
        if cut == 1 || cut == 3 {
            let name = plan.moved[cut / 2].name;
            move_new(&root.join(name), &plan.displaced.join(name))?;
        }
        if cut == 5 {
            plan.swap_one(&plan.moved[2])?;
            plan.check_live().map_err(anyhow::Error::msg)?;
        }
        ensure!(exe.is_file());
        drop(plan);
        ensure!(root.join(recovery::PENDING).is_file());
        if cut == 5 {
            // Candidate installed, old desktop lost before requesting admission.
            ensure!(recover_owner(&exe, &"0".repeat(64)).is_err());
            recover_owner(&exe, &old_hash)?;
        } else {
            recover_startup(&exe, false)?;
        }
        ensure!(!root.join(recovery::PENDING).exists());
        Plan::checked(&root, &original)?;
        recover_startup(&exe, false)?;
        ensure!(matches_file(&exe, &old_hash));
    }
    Ok(())
}

fn completed_and_interrupted_rollback() -> Result<()> {
    let plan = fixture(None)?.install().map_err(anyhow::Error::msg)?;
    let exe = plan.root.join("River.exe");
    let pending = plan.root.join(recovery::PENDING);
    let old = plan.original.clone();
    recover_startup(&exe, true)?;
    let current = sha256(Input::open(&exe)?.file())?;
    recover_owner(&exe, &current)?;
    ensure!(pending.is_file()); // reopening the desktop isn't first-frame confirmation
    let interrupted = fixture(None)?.install().map_err(anyhow::Error::msg)?;
    let prev = interrupted.moved.last().context("image")?.before.clone();
    let prev_manifest = interrupted.original.clone();
    let dir = interrupted.root.clone();
    drop(interrupted);
    recover_owner(&dir.join("River.exe"), &prev)?;
    Plan::checked(&dir, &prev_manifest)?;
    ensure!(!dir.join(recovery::PENDING).exists());
    let image = plan.moved.last().context("image")?;
    recovery::replace_image(&plan.displaced.join("River.exe"), &exe, &image.before, &image.after)?;
    let manifest = plan.root.join(package::MANIFEST);
    move_new(&manifest, &plan.new.join(package::MANIFEST))?;
    drop(plan);
    ensure!(recover_startup(&exe, true).is_err());
    recover_startup(&exe, false)?;
    Plan::checked(exe.parent().context("root")?, &old)?;
    ensure!(!pending.exists());

    let warm = fixture(None)?.install_live().map_err(anyhow::Error::msg)?;
    let root = warm.root.clone();
    let exe = root.join("River.exe");
    let expected = warm.expected.clone();
    let hash = sha256(Input::open(&exe)?.file())?;
    drop(warm);
    recover_owner(&exe, &hash)?;
    ensure!(!root.join(recovery::PENDING).exists());
    Plan::checked(&root, &expected)?;

    let ready = fixture(None)?.install().map_err(anyhow::Error::msg)?;
    let pending = ready.root.join(recovery::PENDING);
    ready.commit().map_err(anyhow::Error::msg)?;
    ensure!(!pending.exists());
    Ok(())
}

fn unknown_changes_are_left_alone() -> Result<()> {
    let mut plan = fixture(None)?;
    plan.begin(true).map_err(anyhow::Error::msg)?;
    plan.swap_one(&plan.moved[0])?;
    let root = plan.root.clone();
    let pending = root.join(recovery::PENDING);
    let exe = root.join("River.exe");
    let other = fixture(None)?;
    // Even the same user and same original files do not make a different
    // installation the owner of this recovery plan.
    fs::copy(&pending, other.root.join(recovery::PENDING))?;
    ensure!(recover_startup(&other.root.join("River.exe"), false).is_err());
    Plan::checked(&other.root, &other.original)?;

    let note = root.join("README.txt");
    fs::write(&note, "external change")?;
    drop(plan);
    ensure!(recover_startup(&exe, false).is_err());
    ensure!(pending.is_file() && fs::read_to_string(&note)? == "external change");
    fs::write(&pending, "unrecognized")?;
    ensure!(recover_startup(&exe, false).is_err());
    ensure!(fs::read_to_string(&pending)? == "unrecognized");
    Ok(())
}


fn archived_record_and_collision() -> Result<()> {
    for committed in [true, false] {
        let plan = fixture(None)?.install_live().map_err(anyhow::Error::msg)?;
        let root = plan.root.clone();
        let pending = root.join(recovery::PENDING);
        let record = fs::read(&pending)?;
        let work = plan.old.parent().context("work")?.to_owned();
        let original = plan.original.clone();
        let expected = plan.expected.clone();
        let previous_hash = sha256(Input::open(&plan.old.join("River.exe"))?.file())?;
        let terminal = if committed {
            plan.commit().map_err(anyhow::Error::msg)?;
            "committed"
        } else {
            plan.rollback().map_err(anyhow::Error::msg)?;
            "rolled-back"
        };
        ensure!(fs::read(work.join(terminal))? == record && !pending.exists());
        fs::write(&pending, &record)?;
        // A previously committed transaction would otherwise still be able
        // to roll back a healthy install when the old hash was supplied.
        ensure!(recover_owner(&root.join("River.exe"), &previous_hash).is_err());
        ensure!(fs::read(&pending)? == record);
        Plan::checked(&root, if committed { &expected } else { &original })?;
    }

    let plan = fixture(None)?;
    let root = plan.root.clone();
    let original = plan.original.clone();
    let pending = root.join(recovery::PENDING);
    fs::write(&pending, "unrelated")?;
    ensure!(plan.install_live().is_err());
    ensure!(fs::read_to_string(&pending)? == "unrelated");
    Plan::checked(&root, &original)?;

    let plan = fixture(None)?;
    let root = plan.root.clone();
    let original = plan.original.clone();
    let unexpected = plan.displaced.join(package::MANIFEST);
    fs::write(&unexpected, "existing bytes")?;
    ensure!(plan.install_live().is_err());
    ensure!(fs::read_to_string(&unexpected)? == "existing bytes");
    Plan::checked(&root, &original)?;
    Ok(())
}

// The fixtures are never mapped as executable images. Prove that ordinary
// readers sharing DELETE keep their old bytes through both atomic renames.
fn readers_keep_their_image() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
    let plan = fixture(None)?;
    let exe = plan.root.join("River.exe");
    let shared = || fs::File::options().read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE).open(&exe);
    let old = shared()?;
    let prior = sha256(Input::open(&exe)?.file())?;
    let updated = sha256(Input::open(&plan.new.join("River.exe"))?.file())?;
    ensure!(prior != updated);
    let switched = plan.install_live().map_err(anyhow::Error::msg)?;
    let next = shared()?;
    ensure!(matches_file(&exe, &updated) && sha256(&old)? == prior);
    switched.rollback().map_err(anyhow::Error::msg)?;
    ensure!(matches_file(&exe, &prior) && sha256(&next)? == updated);
    Ok(())
}


pub(super) fn check()->Result<()> {
    live_exchange_with_locked_runtime_and_rollback().context("runtime pin")?;
    changed_runtime_requires_stopped_session().context("runtime change")?;
    lock_on_last_file_restores_all_prior_exchanges().context("late lock")?;
    unexpected_backup_does_not_overwrite_or_switch().context("backup collision")?;
    interrupted_exchanges().context("interrupted file exchange")?;
    completed_and_interrupted_rollback().context("commit or rollback")?;
    unknown_changes_are_left_alone().context("recovery ownership")?;
    archived_record_and_collision().context("closed record or collision")?;
    readers_keep_their_image().context("long-lived reader")
}
