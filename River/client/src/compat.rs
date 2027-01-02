//! Read only the extension drafts linked to an explicitly selected Verge profile.
use crate::layers::{Kind, Layer};
use anyhow::{anyhow, ensure, Result};
use serde::Deserialize;
use std::{fs, io::Read, path::Path};

const INDEX_LIMIT: usize = 8 * 1024 * 1024;
const DRAFT_LIMIT: usize = 1024 * 1024;

// Keep names, URLs, credentials and the active selection out of the import model.
#[derive(Deserialize)]
pub(crate) struct Index {
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    uid: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    file: Option<String>,
    option: Option<Links>,
}

#[derive(Deserialize)]
struct Links {
    rules: Option<String>,
    proxies: Option<String>,
    groups: Option<String>,
    merge: Option<String>,
    script: Option<String>,
}

struct Draft {
    kind: Kind,
    file: String,
}

pub(crate) fn safe_file(name: &str, js: bool) -> bool {
    let path = Path::new(name);
    if name != name.trim()
        || name
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
        || path.file_name() != Some(std::ffi::OsStr::new(name))
    {
        return false;
    }
    // A suffix does not prevent Windows from interpreting a device name.
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "" | "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s))
    {
        return false;
    }
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if js {
        ext.eq_ignore_ascii_case("js")
    } else {
        ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
    }
}

fn unique<'a>(mut candidates: impl Iterator<Item = &'a Item>) -> Result<Option<&'a Item>> {
    let first = candidates.next();
    ensure!(
        candidates.next().is_none(),
        "原版索引中存在重复的文件或标识"
    );
    Ok(first)
}

pub(crate) fn parse(text: &str) -> Result<Index> {
    crate::yaml_guard::check(text)?;
    serde_yaml::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| anyhow!("原版配置索引格式有误"))
}

#[cfg(test)]
fn drafts(text: &str, selected: &str) -> Result<Vec<Draft>> {
    linked(&parse(text)?, selected)
}

fn linked(index: &Index, selected: &str) -> Result<Vec<Draft>> {
    let by_file = |file: &str| {
        let folded = file.to_uppercase();
        unique(index.items.iter().filter(|i| {
            i.file
                .as_deref()
                .is_some_and(|f| f.to_uppercase() == folded)
        }))
    };
    let Some(profile) = by_file(selected)? else {
        return Ok(Vec::new());
    };
    if !matches!(profile.kind.as_deref(), Some("local" | "remote")) {
        return Ok(Vec::new());
    }

    let links = profile.option.as_ref();
    let mut result = Vec::new();
    // Match Verge's application order regardless of the order in profiles.yaml.
    for (kind, chosen, fallback) in [
        (
            Kind::Rules,
            links.and_then(|l| l.rules.as_deref()),
            Some("Rules"),
        ),
        (
            Kind::Proxies,
            links.and_then(|l| l.proxies.as_deref()),
            Some("Proxies"),
        ),
        (
            Kind::Groups,
            links.and_then(|l| l.groups.as_deref()),
            Some("Groups"),
        ),
        (Kind::GlobalMerge, None, Some("Merge")),
        (Kind::GlobalScript, None, Some("Script")),
        (Kind::Merge, links.and_then(|l| l.merge.as_deref()), None),
        (Kind::Script, links.and_then(|l| l.script.as_deref()), None),
    ] {
        let Some(uid) = chosen.or(fallback).filter(|u| !u.trim().is_empty()) else {
            continue;
        };
        let item = unique(index.items.iter().filter(|i| i.uid.as_deref() == Some(uid)))?;
        let Some(item) = item else {
            ensure!(chosen.is_none(), "原版配置关联的扩展不存在");
            continue;
        };
        ensure!(
            item.kind.as_deref() == Some(kind.expected()),
            "原版扩展类型不匹配"
        );
        let file = item
            .file
            .as_deref()
            .ok_or_else(|| anyhow!("原版扩展缺少文件名"))?;
        ensure!(safe_file(file, kind.script()), "原版扩展文件名无效");
        // A merge file must never alias a subscription or another index entry.
        let _ = by_file(file)?;
        if chosen.is_some() && matches!(uid, "Merge" | "Script") {
            continue;
        }
        result.push(Draft {
            kind,
            file: file.to_owned(),
        });
    }
    Ok(result)
}

fn read_text(path: &Path, limit: usize) -> Result<Option<String>> {
    let file = match crate::inline_files::open_checked(path) {
        Ok(file) => file,
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|s| s.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(_) => return Err(anyhow!("原版索引或扩展不是可读取的本地普通文件")),
    };
    let actual = fs::canonicalize(path).map_err(|_| anyhow!("无法确认原版文件名"))?;
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_uppercase());
    ensure!(name(&actual) == name(path), "不能使用原版文件的别名");
    let mut text = String::new();
    file.take(limit as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| anyhow!("无法以 UTF-8 读取原版索引或扩展文件"))?;
    ensure!(text.len() <= limit, "原版索引或扩展文件过大");
    ensure!(!text.contains('\0'), "原版文件包含无效字符");
    Ok(Some(text))
}

// The import dialog retains only the links from the same index snapshot as
// the displayed names. Opening a draft explicitly in the editor is separate.
pub fn extensions(profile_path: &Path) -> Result<Vec<Layer>> {
    let Some(folder) = profile_path.parent().filter(|p| {
        p.file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("profiles"))
    }) else {
        return Ok(Vec::new());
    };
    let Some(root) = folder.parent() else {
        return Ok(Vec::new());
    };
    let Some(text) = read_text(&root.join("profiles.yaml"), INDEX_LIMIT)? else {
        return Ok(Vec::new());
    };
    attached(profile_path, &parse(&text)?)
}

pub(crate) fn attached(profile_path: &Path, index: &Index) -> Result<Vec<Layer>> {
    let folder = profile_path
        .parent()
        .ok_or_else(|| anyhow!("原版配置目录无效"))?;
    ensure!(
        folder
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("profiles")),
        "请在原版 profiles 目录中选择配置文件"
    );
    let selected = profile_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    ensure!(safe_file(selected, false), "原版配置文件名无效");
    linked(index, selected)?
        .into_iter()
        .map(|draft| {
            let source = read_text(&folder.join(draft.file), DRAFT_LIMIT)?
                .ok_or_else(|| anyhow!("找不到原版扩展文件"))?;
            Ok(Layer {
                kind: draft.kind,
                source,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = r#"
current: other
items:
  - {uid: S1, type: script, file: S1.js}
  - {uid: Script, type: script, file: Script.js}
  - {uid: other, type: remote, file: other.yaml, option: {script: S2}}
  - {uid: M1, type: merge, file: M1.yaml}
  - {uid: target, type: local, file: target.yaml, option: {merge: M1, script: S1}}
  - {uid: Merge, type: merge, file: Merge.yaml}
  - {uid: S2, type: script, file: S2.js}
"#;

    #[test]
    fn selection_controls_links_and_order() {
        let found = drafts(INDEX, "TARGET.yaml").unwrap();
        let files: Vec<_> = found
            .iter()
            .map(|d| (d.file.as_str(), d.kind.script()))
            .collect();
        assert_eq!(
            files,
            [
                ("Merge.yaml", false),
                ("Script.js", true),
                ("M1.yaml", false),
                ("S1.js", true)
            ]
        );
        assert_eq!(drafts(INDEX, "other.yaml").unwrap()[2].file, "S2.js");
        assert!(drafts(INDEX, "missing.yaml").unwrap().is_empty());
        assert!(drafts(INDEX, "M1.yaml").unwrap().is_empty());
        let shared = INDEX.replace("merge: M1, script: S1", "merge: Merge, script: Script");
        assert_eq!(drafts(&shared, "target.yaml").unwrap().len(), 2);
    }

    #[test]
    fn also_matches_unicode_file_aliases_and_independent_sequences() {
        let index = INDEX
            .replace("target.yaml", "École.yaml")
            .replace("M1.yaml", "école.yaml");
        assert!(drafts(&index, "École.yaml").is_err());
        let index=INDEX.replace("merge: M1","rules: r1, groups: g1, merge: M1")
            + "  - {uid: r1, type: rules, file: rules.yml}\n  - {uid: Proxies, type: proxies, file: proxies.yaml}\n  - {uid: g1, type: groups, file: groups.yaml}\n";
        let items = drafts(&index, "target.yaml").unwrap();
        assert_eq!(items.len(), 7);
        assert_eq!(items[0].kind, Kind::Rules);
        assert_eq!(items[1].kind, Kind::Proxies);
        assert_eq!(items[2].kind, Kind::Groups);
    }
    #[test]
    fn rejects_ambiguous_or_unsafe_links() {
        for bad in [
            "../x.yaml",
            r"..\x.yaml",
            "C:x.yaml",
            "a:stream.yaml",
            "NUL.yaml",
            "x.js",
            "OTHER.yaml",
        ] {
            let index = INDEX.replace("M1.yaml", &format!("'{bad}'"));
            assert!(drafts(&index, "target.yaml").is_err(), "{bad}");
        }
        for bad in ["other", "missing", "S1"] {
            assert!(drafts(
                &INDEX.replace("merge: M1", &format!("merge: {bad}")),
                "target.yaml"
            )
            .is_err());
        }
        assert!(drafts(&INDEX.replace("uid: S2", "uid: S1"), "target.yaml").is_err());
        let error = drafts("items: [private_marker", "target.yaml")
            .err()
            .unwrap();
        assert!(!error.to_string().contains("private_marker"));
    }
}
