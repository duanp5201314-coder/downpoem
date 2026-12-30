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
    let work = root.join("work");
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

pub(super) fn check()->Result<()> {
    live_exchange_with_locked_runtime_and_rollback().context("runtime pin")?;
    changed_runtime_requires_stopped_session().context("runtime change")?;
    lock_on_last_file_restores_all_prior_exchanges().context("late lock")?;
    unexpected_backup_does_not_overwrite_or_switch().context("backup collision")
}
