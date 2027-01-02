//! Snapshot file providers only when the user explicitly opens a local profile.
//! The resulting profile needs no filesystem access at reload or service startup.
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_yaml::Value;
use std::path::{Path, PathBuf};

const LIMIT: usize = 8 * 1024 * 1024;
const MAX_FILES: usize = 512;

pub fn expand(path: &Path, yaml: &str) -> Result<String> {
    expand_local(path, yaml, None)
}

/// CLI offline export only. A local MRS entry consumes the file explicitly
/// selected for that rule. Never use its YAML path as a decoder argument.
pub(crate) struct Supplied<'a> {
    pub(crate) files: &'a mut Vec<PathBuf>,
    pub(crate) batch: &'a mut crate::provider_mrs::Batch,
}

pub(crate) fn expand_local(
    path: &Path,
    yaml: &str,
    supplied: Option<Supplied<'_>>,
) -> Result<String> {
    let mut root = None;
    expand_selected(
        yaml,
        |relative, remaining| {
            if root.is_none() {
                root = Some(local::Root::open(path)?);
            }
            root.as_ref()
                .ok_or_else(|| anyhow!("本地配置目录不可用"))?
                .read(relative, remaining)
        },
        supplied,
    )
}

#[cfg(test)]
fn expand_with(yaml: &str, read: impl FnMut(&Path, usize) -> Result<String>) -> Result<String> {
    expand_selected(yaml, read, None)
}
fn expand_selected(
    yaml: &str,
    mut read: impl FnMut(&Path, usize) -> Result<String>,
    supplied: Option<Supplied<'_>>,
) -> Result<String> {
    ensure!(yaml.len() <= LIMIT, "配置不能超过 8 MiB");
    // Check both sections even if no literal "file" occurs. A quoted key
    // can include escapes, so only skip parsing when neither is possible.
    if !yaml.contains("-providers") && !yaml.contains('\\') {
        return Ok(yaml.to_owned());
    }
    crate::yaml_guard::check(yaml)?;
    let mut doc: Value = serde_yaml::from_str(yaml.trim_start_matches('\u{feff}'))
        .map_err(|_| anyhow!("无法解析本地 YAML 配置，请检查文件格式"))?;
    doc.apply_merge()
        .map_err(|_| anyhow!("无法展开配置中的 YAML 锚点"))?;
    let root = match &mut doc {
        Value::Mapping(root) => root,
        Value::Tagged(_) => bail!("配置根节点不支持 YAML 标签"),
        _ => return Ok(yaml.to_owned()),
    };
    // Validate every reference before opening any file. Value::as_str and
    // as_mapping_mut unwrap custom YAML tags, so match the variants directly.
    let mut pending = Vec::new();
    let mut compressed = Vec::new();
    let (mut node_slots, mut rule_slots) = (0usize, 0usize);
    for (section, providers) in root {
        let proxies = match section.as_str() {
            Some("proxy-providers") => true,
            Some("rule-providers") => false,
            _ => continue,
        };
        ensure!(
            matches!(section, Value::String(_)),
            "提供者配置键不支持 YAML 标签"
        );
        let providers = match providers {
            Value::Null => continue,
            Value::Mapping(map) => map,
            _ => bail!("提供者配置应为不带标签的键值表"),
        };
        for (name, value) in providers {
            ensure!(
                matches!(name, Value::String(s) if !s.trim().is_empty()),
                "提供者名称应为不带标签的非空字符串"
            );
            let Value::Mapping(entry) = value else {
                bail!("提供者配置应为不带标签的键值表");
            };
            ensure!(
                entry.keys().all(|key| matches!(key, Value::String(_))),
                "提供者字段名应为不带标签的字符串"
            );
            match entry.get("type") {
                Some(Value::String(kind)) if kind == "file" => (),
                Some(Value::String(kind)) if kind == "inline" => continue,
                Some(Value::String(kind)) if kind == "http" => {
                    if proxies {
                        node_slots += 1
                    } else {
                        rule_slots += 1
                    }
                    continue;
                }
                _ => bail!("提供者类型仅支持不带标签的 file、http 或 inline"),
            }
            ensure!(
                pending.len() + compressed.len() < MAX_FILES,
                "本地提供者数量不能超过 {MAX_FILES} 个"
            );
            let Some(Value::String(file)) = entry.get("path") else {
                bail!("本地提供者需要不带标签的相对文件路径");
            };
            let relative = relative_path(file)?;
            let text = match entry.get("format") {
                None => false,
                Some(Value::String(format)) if format == "yaml" => false,
                Some(Value::String(format)) if !proxies && format == "text" => true,
                Some(Value::String(format)) if !proxies && format == "mrs" => {
                    ensure!(
                        supplied.is_some(),
                        "请通过 --prepare-offline 明确提供本地 MRS 文件，或改用 YAML、文本"
                    );
                    compressed.push((rule_slots, entry));
                    rule_slots += 1;
                    continue;
                }
                _ => bail!("本地节点仅支持 YAML，规则支持 YAML 或 text 格式"),
            };
            pending.push((entry, relative, proxies, text));
        }
    }
    if pending.is_empty() && compressed.is_empty() {
        // Unchanged bytes matter for existing profile authorizations.
        return Ok(yaml.to_owned());
    }
    let mut remaining = LIMIT - yaml.len();
    if !compressed.is_empty() {
        let supplied = supplied.context("未提供 MRS 文件")?;
        ensure!(
            node_slots + rule_slots == supplied.files.len() && supplied.files.len() <= MAX_FILES,
            "提供者文件的数量不匹配"
        );
        // Remove from the end. Remaining indices still select their original
        // file even with interleaved file/http entries or reversed sections.
        for (index, entry) in compressed.into_iter().rev() {
            let selected = supplied.files.remove(node_slots + index);
            let (raw, used) = supplied.batch.decode(&selected, entry, remaining)?;
            remaining -= used;
            let payload = payload(&raw, false, true)?;
            strip_transport(entry);
            entry.insert(Value::from("type"), Value::from("inline"));
            entry.insert(Value::from("payload"), payload);
        }
    }
    for (entry, relative, proxies, text) in pending {
        ensure!(remaining > 0, "配置与引用文件合计不能超过 8 MiB");
        let raw = read(&relative, remaining)?;
        remaining = remaining
            .checked_sub(raw.len())
            .ok_or_else(|| anyhow!("配置与引用文件合计不能超过 8 MiB"))?;
        let payload = payload(raw.trim_start_matches('\u{feff}'), proxies, text)?;
        strip_transport(entry);
        entry.insert(Value::from("type"), Value::from("inline"));
        entry.insert(Value::from("payload"), payload);
    }
    encode_snapshot(&doc)
}

// A short input may expand after merging anchors, adding indentation or
// escaping strings. Enforce the output size while serializing YAML and JSON.
#[derive(Default)]
pub(crate) struct BoundedBytes<const MAX: usize>(pub(crate) Vec<u8>);
impl<const MAX: usize> std::io::Write for BoundedBytes<MAX> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX.saturating_sub(self.0.len()) {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(crate) fn encode_snapshot(doc: &Value) -> Result<String> {
    let mut buf = BoundedBytes::<LIMIT>::default();
    serde_yaml::to_writer(&mut buf, doc)
        .map_err(|_| anyhow!("内嵌后的配置超过 8 MiB 或无法编码"))?;
    String::from_utf8(buf.0).map_err(|_| anyhow!("内嵌后的配置不是有效的 UTF-8"))
}

// Clean only provider-level download metadata. Nested health checks, node
// headers, filters, overrides and rule behavior are runtime configuration.
pub(crate) fn strip_transport(entry: &mut serde_yaml::Mapping) {
    for key in [
        "path",
        "url",
        "format",
        "interval",
        "header",
        "headers",
        "size-limit",
        "proxy",
        "etag",
    ] {
        entry.remove(key);
    }
}

pub(crate) fn payload(raw: &str, proxies: bool, text: bool) -> Result<Value> {
    let items = if text {
        raw.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with("//"))
            .map(Value::from)
            .collect::<Vec<_>>()
    } else {
        crate::yaml_guard::check(raw)?;
        let mut doc: Value =
            serde_yaml::from_str(raw).map_err(|_| anyhow!("本地提供者文件不是有效的 YAML"))?;
        doc.apply_merge()
            .map_err(|_| anyhow!("无法展开提供者文件中的 YAML 锚点"))?;
        let key = if proxies { "proxies" } else { "payload" };
        match doc.as_mapping_mut().and_then(|m| m.remove(key)) {
            Some(Value::Sequence(items)) => items,
            _ => bail!("本地提供者文件缺少 {key} 列表"),
        }
    };
    ensure!(!items.is_empty(), "本地提供者的列表为空");
    if proxies {
        ensure!(
            items.iter().all(|item| item.is_mapping()
                && ["name", "type"]
                    .iter()
                    .all(|key| item[*key].as_str().is_some_and(|v| !v.trim().is_empty()))),
            "本地节点需要非空的名称和类型"
        );
    } else {
        ensure!(
            items
                .iter()
                .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())),
            "本地规则列表应由非空字符串组成"
        );
    }
    Ok(Value::Sequence(items))
}

fn valid_component(s: &str) -> bool {
    if s.is_empty()
        || s.ends_with(['.', ' '])
        || s.chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
    {
        return false;
    }
    // Win32 treats a device name as reserved even with an extension.
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(*prefix)
            .is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
    })
}

pub(crate) fn relative_path(s: &str) -> Result<PathBuf> {
    let mut path = PathBuf::new();
    ensure!(s.len() <= 4096, "本地提供者路径过长");
    for (depth, part) in s.split(['/', '\\']).enumerate() {
        ensure!(depth < 64, "本地提供者路径层级过多");
        if part == "." {
            continue;
        }
        ensure!(
            valid_component(part),
            "提供者仅可引用配置所在目录或子目录中的普通文件"
        );
        path.push(part);
    }
    ensure!(
        !path.as_os_str().is_empty() && !s.ends_with('.'),
        "本地提供者路径无效"
    );
    Ok(path)
}

/// A local regular file, with no fallback to UNC, devices or linked files.
pub(crate) fn open_checked(file: &Path) -> Result<std::fs::File> {
    local::Root::open(file)?.into_file()
}

// Hold the same directory handles during creation as during input validation.
// This deliberately accepts only a new regular file on a local drive.
pub(crate) fn create_checked(file: &Path) -> Result<std::fs::File> {
    local::Root::create(file)
}

mod local {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Read;
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileInformationByHandle, GetFileType, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_TYPE_DISK,
    };

    pub(super) struct Root {
        dir: PathBuf,
        _guards: Vec<File>,
    }

    // Inspect the handle actually opened. Keep all ancestors open without
    // write/delete sharing until the read completes to prevent path swaps.
    fn guarded(path: &Path, directory: bool) -> Result<File> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        if directory {
            options.access_mode(FILE_READ_ATTRIBUTES);
        }
        let file = options.open(path).map_err(|e| {
            anyhow::Error::new(e).context("无法打开本地配置或提供者，请检查文件和访问权限")
        })?;
        let handle = file.as_raw_handle();
        // SAFETY: file owns the handle and info is a writable Win32 output structure.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe {
                GetFileType(handle) == FILE_TYPE_DISK
                    && GetFileInformationByHandle(handle, &mut info) != 0
            },
            "无法核实本地提供者文件属性"
        );
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
                && (directory || info.nNumberOfLinks == 1),
            "本地配置和提供者不可使用链接、重解析点或特殊文件"
        );
        Ok(file)
    }

    impl Root {
        pub(super) fn into_file(mut self) -> Result<File> {
            self._guards
                .pop()
                .ok_or_else(|| anyhow!("无法核实本地文件"))
        }
        pub(super) fn open(source: &Path) -> Result<Self> {
            let (mut base, file) = Self::parent(source)?;
            base._guards.push(guarded(&file, false)?);
            Ok(base)
        }
        pub(super) fn create(source: &Path) -> Result<File> {
            let (_base, file) = Self::parent(source)?;
            crate::user_data::create_exclusive(&file, false)
        }
        fn parent(source: &Path) -> Result<(Self, PathBuf)> {
            let mut parts = source.components();
            let drive = match (parts.next(), parts.next()) {
                (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => {
                    match prefix.kind() {
                        // canonicalize() returns an extended-length local path.
                        // UNC, device paths and reparse points remain disallowed.
                        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
                        _ => bail!("请从本地磁盘打开包含文件提供者的配置"),
                    }
                }
                _ => bail!("请从本地磁盘打开包含文件提供者的配置"),
            };
            let wide = [drive as u16, b':' as u16, b'\\' as u16, 0];
            // SAFETY: wide is a terminated drive root. Allow removable, fixed, CD and RAM disks.
            ensure!(
                matches!(unsafe { GetDriveTypeW(wide.as_ptr()) }, 2 | 3 | 5 | 6),
                "包含文件提供者的配置必须位于本地磁盘"
            );
            let mut dir = PathBuf::from(format!("{}:\\", char::from(drive)));
            let mut guards = vec![guarded(&dir, true)?];
            let name = parts
                .next_back()
                .ok_or_else(|| anyhow!("缺少本地配置文件名"))?;
            for part in parts {
                ensure!(
                    matches!(part, Component::Normal(_))
                        && part.as_os_str().to_str().is_some_and(valid_component),
                    "本地配置目录无效"
                );
                dir.push(part.as_os_str());
                guards.push(guarded(&dir, true)?);
            }
            ensure!(
                matches!(name, Component::Normal(_))
                    && name.as_os_str().to_str().is_some_and(valid_component),
                "本地配置文件名无效"
            );
            let file = dir.join(name.as_os_str());
            Ok((
                Self {
                    dir,
                    _guards: guards,
                },
                file,
            ))
        }

        pub(super) fn read(&self, relative: &Path, remaining: usize) -> Result<String> {
            let mut path = self.dir.clone();
            let mut guards = Vec::new();
            let mut parts = relative.components();
            let name = parts
                .next_back()
                .ok_or_else(|| anyhow!("缺少提供者文件名"))?;
            for part in parts {
                path.push(part.as_os_str());
                guards.push(guarded(&path, true)?);
            }
            let file = guarded(&path.join(name.as_os_str()), false)?;
            let mut raw = String::new();
            file.take(remaining as u64 + 1)
                .read_to_string(&mut raw)
                .map_err(|_| anyhow!("无法读取提供者，请检查文件权限和 UTF-8 编码"))?;
            Ok(raw)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_file_preserves_bytes_and_never_reads() {
        let yaml = "\u{feff}# file 注释\r\nproxy-providers: {p: {type: http, path: ../cache}}\r\n\
                    rule-providers: {r: {type: inline, payload: [x]}}\r\n";
        assert_eq!(expand_with(yaml, |_, _| unreachable!()).unwrap(), yaml);
    }

    #[test]
    fn rejects_tagged_and_unknown_providers_before_reading() {
        for yaml in [
            "proxy-providers: {p: {type: !synthetic file, path: PRIVATE}}",
            "rule-providers: {r: {type: !synthetic http}}",
            "proxy-providers: {p: {type: !synthetic inline}}",
            "rule-providers: {r: {type: PRIVATE}}",
            "proxy-providers: {p: {path: PRIVATE}}",
            "proxy-providers: {p: {type: file, path: !synthetic PRIVATE}}",
            "rule-providers: {r: {type: file, path: PRIVATE, format: !synthetic text}}",
            "proxy-providers: {p: !synthetic {type: file, path: PRIVATE}}",
            "rule-providers: {r: {type: inline, !synthetic type: file, path: PRIVATE}}",
            "base: &a {type: !synthetic file}\nproxy-providers: {p: {<<: *a, path: PRIVATE}}",
            "proxy-providers: {p: {type: file, path: ok.yml}}\nrule-providers: {r: {type: PRIVATE}}",
            r#""rule\x2dproviders": {r: {type: PRIVATE}}"#,
        ] {
            let err = expand_with(yaml, |_, _| unreachable!()).unwrap_err();
            assert!(!format!("{err:#}").contains("PRIVATE"));
        }
    }

    #[test]
    fn escaped_plain_strings_still_snapshot() {
        let yaml =
            r#""rule\x2dproviders": {r: {type: "f\u0069le", path: rules.txt, format: text}}"#;
        let result = expand_with(yaml, |path, _| {
            assert_eq!(path, Path::new("rules.txt"));
            Ok("example.test".to_owned())
        })
        .unwrap();
        let doc: Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(doc["rule-providers"]["r"]["type"], "inline");
        assert_eq!(doc["rule-providers"]["r"]["payload"][0], "example.test");
    }

    #[test]
    fn file_limit_applies_to_both_sections_together_before_io() {
        let mut yaml = String::from("proxy-providers:\n");
        for i in 0..MAX_FILES {
            yaml.push_str(&format!("  p{i}: {{type: file, path: a}}\n"));
        }
        yaml.push_str("rule-providers: {r: {type: file, path: b}}\n");
        let err = expand_with(&yaml, |_, _| unreachable!()).unwrap_err();
        assert!(err.to_string().contains(&MAX_FILES.to_string()));
    }

    #[test]
    fn confines_paths_before_any_io() {
        for bad in [
            "",
            ".",
            "a/.",
            "..",
            "./../secret",
            r"a\..\b",
            "/dir",
            r"\root",
            r"C:\x",
            "D:relative",
            r"\\host\path",
            r"\\?\C:\x",
            "rules:stream",
            "a/.. /b",
            "a./b",
            "nul.yaml",
            "x/COM1.log",
            "LPT²",
            "conout$",
            "x/NUL .txt",
            "a\0b",
            "a?b",
        ] {
            assert!(relative_path(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            relative_path(r"./节点\p.yml").unwrap(),
            Path::new("节点").join("p.yml")
        );
        let yaml = "proxy-providers: {p: {type: file, path: ../PRIVATE}}";
        let err = expand_with(yaml, |_, _| unreachable!()).unwrap_err();
        assert!(!format!("{err:#}").contains("PRIVATE"));
    }

    #[test]
    fn merges_and_snapshots_both_provider_kinds() {
        let yaml = "
base: &base {type: file, interval: 100}
proxy-providers:
  p: {<<: *base, path: ./nodes.yaml, headers: {X-Test: demo}, etag: old, filter: abc, health-check: {interval: 60}}
rule-providers:
  a: {type: file, path: rules/a, behavior: domain}
  b: {type: file, path: rules/b, format: text, behavior: classical}
";
        let mut budget = LIMIT - yaml.len();
        let result = expand_with(yaml, |path, remaining| {
            assert_eq!(remaining, budget);
            let data = match path.file_name().unwrap().to_str().unwrap() {
                "nodes.yaml" => "proxies: [{name: abc, type: direct}]",
                "a" => "payload: ['+.example.test']",
                "b" => "\u{feff}# comment\r\n // comment\n DOMAIN,example.test \n",
                _ => unreachable!(),
            };
            budget -= data.len();
            Ok(data.to_owned())
        })
        .unwrap();
        let doc: Value = serde_yaml::from_str(&result).unwrap();
        let p = &doc["proxy-providers"]["p"];
        assert_eq!(p["type"], "inline");
        assert_eq!(p["payload"][0]["name"], "abc");
        assert_eq!(p["filter"], "abc");
        assert_eq!(p["health-check"]["interval"], 60);
        assert!(p.get("interval").is_none() && p.get("path").is_none());
        assert!(p.get("headers").is_none() && p.get("etag").is_none());
        let rules = &doc["rule-providers"];
        assert_eq!(rules["a"]["payload"][0], "+.example.test");
        assert_eq!(rules["b"]["behavior"], "classical");
        assert_eq!(
            rules["b"]["payload"],
            Value::Sequence(vec![Value::from("DOMAIN,example.test")])
        );
        assert!(rules["b"].get("format").is_none());
        assert_eq!(expand_with(&result, |_, _| unreachable!()).unwrap(), result);
    }

    #[test]
    fn rejects_invalid_providers_and_redacts_errors() {
        let yaml = "rule-providers: {p: {type: file, path: PRIVATE}}";
        for raw in [
            "payload: [PRIVATE",
            "payload: [{x: PRIVATE}]",
            "proxies: []",
            "payload: []",
        ] {
            let err = expand_with(yaml, |_, _| Ok(raw.to_owned())).unwrap_err();
            assert!(!format!("{err:#}").contains("PRIVATE"));
        }
        let binary = "rule-providers: {r: {type: file, path: secret, format: mrs}}";
        assert!(expand_with(binary, |_, _| unreachable!()).is_err());
        assert!(expand_with(yaml, |_, cap| Ok("x".repeat(cap + 1))).is_err());
    }
}
