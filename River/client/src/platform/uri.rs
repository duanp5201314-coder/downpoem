//! Only claim two vacant protocols together. Only release the exact HKCU
//! layouts written for this binary. No recursive deletes or UserChoice edits.
use super::Result;
use std::io;
use winreg::{enums::*, transaction::Transaction, types::ToRegValue, RegKey};

const SCHEMES: [&str; 2] = ["clash", "clash-verge"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeState {
    Free,
    Owned,
    Partial,
    Conflict,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Vacant,
    Mine,
    Other,
}

fn state(entries: [Entry; 2]) -> SchemeState {
    use Entry::*;
    match entries {
        [Mine, Mine] => SchemeState::Owned,
        [Vacant, Vacant] => SchemeState::Free,
        [Mine, _] | [_, Mine] => SchemeState::Partial,
        _ => SchemeState::Conflict,
    }
}

fn plan(entries: [Entry; 2], enable: bool) -> Result<[bool; 2]> {
    match (state(entries), enable) {
        (SchemeState::Free, true) => Ok([true, true]),
        (SchemeState::Owned | SchemeState::Partial, false) => Ok(entries.map(|e| e == Entry::Mine)),
        _ => Err("协议已被占用或状态已变化，未更改任何关联".into()),
    }
}

fn command() -> Result<String> {
    let exe = std::env::current_exe().map_err(|_| "无法定位当前程序路径")?;
    let path = exe.to_str().ok_or("程序路径无法用于协议关联")?;
    if path.is_empty() || path.contains(['"', '%']) || path.chars().any(char::is_control) {
        return Err("程序路径无法用于协议关联".into());
    }
    Ok(format!("\"{path}\" \"%1\""))
}

// Open each component as a link itself, so a link cannot masquerade as our tree.
fn open(key: &RegKey, path: &str, tx: Option<&Transaction>) -> io::Result<Option<RegKey>> {
    let result = match tx {
        Some(t) => key.open_subkey_transacted_with_options_flags(path, t, REG_OPTION_OPEN_LINK, KEY_READ),
        None => key.open_subkey_with_options_flags(path, REG_OPTION_OPEN_LINK, KEY_READ),
    };
    match result {
        Ok(k) => Ok(Some(k)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn exact(key: &RegKey, children: u32, values: &[(&str, &str)]) -> io::Result<bool> {
    let info = key.query_info()?;
    if info.sub_keys != children || info.values != values.len() as u32 {
        return Ok(false);
    }
    for &(name, expected) in values {
        match key.get_raw_value(name) {
            Ok(value) if value == expected.to_reg_value() => (),
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn mine(root: &RegKey, scheme: &str, cmd: &str, tx: Option<&Transaction>) -> io::Result<bool> {
    let title = format!("URL:{scheme} Protocol");
    if !exact(root, 1, &[("", &title), ("URL Protocol", "")])? {
        return Ok(false);
    }
    let Some(shell) = open(root, "shell", tx)? else { return Ok(false) };
    let Some(verb) = open(&shell, "open", tx)? else { return Ok(false) };
    let Some(launch) = open(&verb, "command", tx)? else { return Ok(false) };
    Ok(exact(&shell, 1, &[])? && exact(&verb, 1, &[])? && exact(&launch, 0, &[("", cmd)])?)
}

fn inspect(scheme: &str, cmd: &str, tx: Option<&Transaction>) -> io::Result<Entry> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let choices = format!(r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}");
    for choice in ["UserChoice", "UserChoiceLatest"] {
        if open(&hkcu, &format!(r"{choices}\{choice}"), tx)?.is_some() {
            return Ok(Entry::Other);
        }
    }
    let merged = open(&RegKey::predef(HKEY_CLASSES_ROOT), scheme, None)?;
    let path = format!(r"Software\Classes\{scheme}");
    if let Some(user) = open(&hkcu, &path, tx)? {
        if let Some(effective) = merged {
            if mine(&user, scheme, cmd, tx)? && mine(&effective, scheme, cmd, None)? {
                return Ok(Entry::Mine);
            }
        }
        return Ok(Entry::Other);
    }
    if merged.is_some() || open(&RegKey::predef(HKEY_LOCAL_MACHINE), &path, None)?.is_some() {
        return Ok(Entry::Other);
    }
    Ok(Entry::Vacant)
}

fn snapshot(cmd: &str, tx: Option<&Transaction>) -> Result<[Entry; 2]> {
    let [a, b] = SCHEMES.map(|s| inspect(s, cmd, tx));
    a.and_then(|x| b.map(|y| [x, y])).map_err(|_| "协议关联读取失败，已取消操作".into())
}

pub fn clash_scheme_state() -> SchemeState {
    if cfg!(feature = "preview") {
        return SchemeState::Free;
    }
    command().and_then(|cmd| snapshot(&cmd, None)).map(state).unwrap_or(SchemeState::Unknown)
}

fn create(hkcu: &RegKey, scheme: &str, cmd: &str, tx: &Transaction) -> io::Result<()> {
    let (root, status) = hkcu.create_subkey_transacted_with_flags(
        format!(r"Software\Classes\{scheme}"), tx, KEY_WRITE,
    )?;
    if status != REG_CREATED_NEW_KEY {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    root.set_value("", &format!("URL:{scheme} Protocol"))?;
    root.set_value("URL Protocol", &"")?;
    let (key, status) = root.create_subkey_transacted_with_flags(r"shell\open\command", tx, KEY_WRITE)?;
    if status != REG_CREATED_NEW_KEY {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    key.set_value("", &cmd)
}

pub fn set_clash_scheme(enabled: bool) -> Result<()> {
    if cfg!(feature = "preview") {
        return Ok(());
    }
    let cmd = command()?;
    let tx = Transaction::new().map_err(|_| "无法创建协议关联事务")?;
    let entries = snapshot(&cmd, Some(&tx))?;
    let change = plan(entries, enabled)?;
    let user = RegKey::predef(HKEY_CURRENT_USER);
    for (scheme, update) in SCHEMES.into_iter().zip(change) {
        if !update {
            continue;
        }
        if enabled {
            create(&user, scheme, &cmd, &tx).map_err(|_| "无法安全注册协议，已取消")?;
        } else {
            let path = format!(r"Software\Classes\{scheme}");
            for suffix in [r"\shell\open\command", r"\shell\open", r"\shell", ""] {
                user.delete_subkey_transacted(format!("{path}{suffix}"), &tx)
                    .map_err(|_| "无法安全解除关联，已取消")?;
            }
        }
    }
    // The merged view and UserChoice can change independently of HKCU\Classes.
    // Readers outside the transaction still see the previously committed keys.
    if snapshot(&cmd, None)? != entries {
        return Err("协议关联已变化，已取消操作".into());
    }
    tx.commit().map_err(|_| "协议关联事务提交失败".into())
}

pub fn check_clash_scheme_policy() -> anyhow::Result<()> {
    use Entry::*;
    for (entries, status, release) in [
        ([Vacant, Vacant], SchemeState::Free, None),
        ([Vacant, Other], SchemeState::Conflict, None),
        ([Other, Vacant], SchemeState::Conflict, None),
        ([Other, Other], SchemeState::Conflict, None),
        ([Mine, Mine], SchemeState::Owned, Some([true, true])),
        ([Mine, Other], SchemeState::Partial, Some([true, false])),
        ([Mine, Vacant], SchemeState::Partial, Some([true, false])),
        ([Other, Mine], SchemeState::Partial, Some([false, true])),
        ([Vacant, Mine], SchemeState::Partial, Some([false, true])),
    ] {
        if state(entries) != status
            || plan(entries, true).ok() != (status == SchemeState::Free).then_some([true, true])
            || plan(entries, false).ok() != release
        {
            anyhow::bail!("协议关联所有权检查失败");
        }
    }
    Ok(())
}
