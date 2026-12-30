//! Guard only a live River lease and only the enable bit. Re-read immediately
//! before writing: WinINet settings have no cross-process compare-and-set.
use super::{Lease, Proxy, Result, Settings};

impl Lease {
    pub(super) fn restore_target(&self, current: &Settings) -> Settings {
        let mut original = self.original.clone();
        // A changed bypass list belongs to its new author. Still retire our
        // own endpoint on exit so applications don't use a dead listener.
        if current.bypass != self.target().bypass {
            original.bypass.clone_from(&current.bypass);
        }
        original
    }
}

impl Proxy {
    pub(crate) fn can_guard(&self, port: u16) -> bool {
        !self.restore_pending
            && !self.from_disk
            && self.lease.as_ref().is_some_and(|lease| {
                !lease.transitioning && lease.port == port && port != 0
            })
    }

    pub(crate) fn guard_check(&self, port: u16, live: impl FnOnce() -> bool) -> Result<bool> {
        let Some(lease) = self.lease.as_ref().filter(|_| self.can_guard(port)) else {
            return Ok(false);
        };
        repair(
            lease.target(),
            || self.backend.has_pac(),
            || self.backend.read(),
            live,
            |expected| self.backend.guard_enable(expected),
            || self.backend.notify(),
        )
    }
}

fn repair(
    mut expected: Settings,
    mut pac: impl FnMut() -> Result<bool>,
    mut read: impl FnMut() -> Result<Settings>,
    live: impl FnOnce() -> bool,
    enable: impl FnOnce(&Settings) -> Result<()>,
    notify: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    expected.enabled = Some(0);
    for _ in 0..2 {
        if pac()? || read()? != expected {
            return Ok(false);
        }
    }
    if !live() {
        return Ok(false);
    }
    enable(&expected)?;
    expected.enabled = Some(1);
    if pac()? || read()? != expected {
        return Ok(false);
    }
    notify()?;
    Ok(!pac()? && read()? == expected)
}

#[cfg(not(feature = "preview"))]
pub(crate) fn offline_check() -> anyhow::Result<()> {
    use anyhow::ensure;
    let lease = Lease {
        original: Settings::default(),
        port: 7890,
        transitioning: false,
        bypass: Some("<local>".into()),
    };
    let target = lease.target();
    let mut off = target.clone();
    off.enabled = Some(0);
    let mut other = off.clone();
    other.server = Some("127.0.0.1:8888".into());
    let mut changed = off.clone();
    changed.bypass = Some("external".into());
    ensure!(lease.restore_target(&changed).bypass == changed.bypass);
    ensure!(lease.restore_target(&target) == lease.original);

    // Inject conflicts on either preflight, including a change between reads.
    for phase in 1..=2 {
        for case in 0..=12 {
            let (mut pacs, mut reads, mut writes, mut broadcasts) = (0, 0, 0, 0);
            let result = repair(
                target.clone(),
                || {
                    pacs += 1;
                    if pacs == phase && case == 1 {
                        return Err("PAC read failed".into());
                    }
                    Ok(pacs == phase && case == 2)
                },
                || {
                    reads += 1;
                    if reads == phase {
                        match case {
                            3 => return Err("settings unavailable".into()),
                            4 => return Ok(other.clone()),
                            5 => return Ok(changed.clone()),
                            6 => return Ok(Settings { enabled: None, ..off.clone() }),
                            7 => return Ok(target.clone()),
                            _ => {}
                        }
                    }
                    if reads <= 2 {
                        Ok(off.clone())
                    } else if reads == 3 && case == 9 || reads == 4 && case == 10 {
                        Ok(other.clone())
                    } else {
                        Ok(target.clone())
                    }
                },
                || case != 8,
                |expected| {
                    if case == 12 || *expected != off { return Err("commit conflict".into()); }
                    writes += 1;
                    Ok(())
                },
                || {
                    broadcasts += 1;
                    if case == 11 { return Err("notify failed".into()); }
                    Ok(())
                },
            );
            ensure!(result.is_err() == matches!(case, 1 | 3 | 11 | 12));
            ensure!(result.unwrap_or(false) == (case == 0));
            ensure!(writes == i32::from(matches!(case, 0 | 9..=11)));
            ensure!(broadcasts == i32::from(matches!(case, 0 | 10 | 11)));
        }
    }
    Ok(())
}
