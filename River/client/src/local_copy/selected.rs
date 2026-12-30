//! Explicit one-file-at-a-time alternative to ordinary local import.
//! A YAML path is a declaration only. Never resolve it against the main file,
//! pass it to a file picker, or use it as a backup input if a selection fails.
use super::{
    caption, check_snapshot, inline_files, input, profiles, Batch, Slot, ValueAndSize,
    LIMIT, MAX, PROXIES, RULES,
};
use anyhow::{bail, ensure, Context, Result};
use serde_yaml::Value;
use std::io::Read;
use std::path::{Path, PathBuf};

mod dialog;
pub(crate) use dialog::Session;
#[cfg(not(feature = "preview"))]
mod verify;
#[cfg(not(feature = "preview"))]
pub(crate) use verify::offline_check;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    LocalYaml,
    LocalText,
    LocalMrs,
    Remote,
}

struct Choice {
    slot: Slot,
    source: Source,
    behavior: &'static str,
}

fn suffix(path: &Path, one_of: &[&str]) -> bool {
    path.extension()
        .is_some_and(|ext| one_of.iter().any(|s| ext.eq_ignore_ascii_case(*s)))
}

impl Choice {
    fn is_mrs(&self) -> bool {
        self.slot
            .path
            .as_deref()
            .is_some_and(|p| suffix(p, &["mrs"]))
    }

    fn accepts(&self, path: &Path) -> bool {
        let yaml = suffix(path, &["yaml", "yml"]);
        let text = suffix(path, &["txt", "text", "list"]);
        let binary = self.slot.binary && suffix(path, &["mrs"]);
        match self.source {
            Source::LocalYaml => yaml,
            Source::LocalText => text,
            Source::LocalMrs => binary,
            Source::Remote => yaml || (self.slot.section == RULES && (text || binary)),
        }
    }

    fn choose(&mut self) {
        let filter = match self.source {
            Source::LocalYaml => "本地 YAML (*.yaml;*.yml)\0*.yaml;*.yml\0\0",
            Source::LocalText => "本地规则文本 (*.txt;*.text;*.list)\0*.txt;*.text;*.list\0\0",
            Source::LocalMrs => "本地 MRS 二进制规则 (*.mrs)\0*.mrs\0\0",
            Source::Remote => {
                self.slot.select_local_file();
                return;
            }
        };
        if let Some(path) = profiles::pick_with_filter(filter) {
            self.slot.path = Some(path);
        }
    }

    fn label(&self) -> &'static str {
        match self.source {
            Source::LocalYaml => "本地文件 · YAML",
            Source::LocalText => "本地文件 · 文本",
            Source::LocalMrs => "本地文件 · 仅 MRS",
            Source::Remote if self.slot.section == PROXIES => "远程提供者 · 手选 YAML",
            Source::Remote if self.slot.binary => "远程提供者 · 手选 MRS、YAML 或文本",
            Source::Remote => "远程提供者 · 手选 YAML 或文本",
        }
    }
}

struct Selection {
    name: String,
    raw: String,
    choices: Vec<Choice>,
    reviewed: bool,
}

impl Selection {
    // Keep only the bounded source and the ordered picker metadata across
    // frames. Reparse those same bytes at confirmation, never the disk path.
    fn plan(name: String, raw: String) -> Result<Self> {
        ensure!(
            raw.len() <= LIMIT && !raw.trim().is_empty(),
            "主配置大小无效"
        );
        let mut doc = crate::merge::parse_mapping(&raw)?;
        // Reject missing provider references before requesting any attachment.
        if doc["rules"].is_null() {
            doc["rules"] = Value::Sequence(Vec::new());
        }
        super::check_references(&doc, &[])?;
        let mut choices = Vec::new();
        for section in [PROXIES, RULES] {
            let Some(table) = doc.get(section).filter(|v| !v.is_null()) else {
                continue;
            };
            for (key, entry) in table.as_mapping().context("提供者表格式错误")? {
                let key = key
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .context("提供者名称无效")?;
                let kind = entry["type"].as_str().context("提供者类型无效")?;
                if kind == "inline" {
                    continue;
                }
                ensure!(choices.len() < MAX, "最多 512 个外部提供者");
                let behavior = match entry["behavior"].as_str() {
                    Some("domain") => "domain",
                    Some("ipcidr") => "ipcidr",
                    Some("classical") => "classical",
                    _ => "",
                };
                let binary = section == RULES
                    && entry["format"] == "mrs"
                    && matches!(behavior, "domain" | "ipcidr");
                let source = match kind {
                    "file" => {
                        let declared = entry["path"].as_str().context("缺少相对路径")?;
                        let _ = inline_files::relative_path(declared)?;
                        match entry.get("format") {
                            None => Source::LocalYaml,
                            Some(v) if v.as_str() == Some("yaml") => Source::LocalYaml,
                            Some(v) if section == RULES && v.as_str() == Some("text") => {
                                Source::LocalText
                            }
                            Some(_) if binary => Source::LocalMrs,
                            _ => bail!("本地规则的格式或 MRS 类型不支持"),
                        }
                    }
                    "http" => {
                        // Match the URL grammar of engine::normalize, but only
                        // parse it in memory. Neither URL nor cache path is used.
                        let address = entry["url"].as_str().context("无效的提供者地址")?;
                        ensure!(
                            url::Url::parse(address).is_ok_and(|url| {
                                matches!(url.scheme(), "http" | "https") && url.has_host()
                            }),
                            "无效的提供者地址"
                        );
                        Source::Remote
                    }
                    _ => bail!("未知提供者类型"),
                };
                choices.push(Choice {
                    slot: Slot {
                        section,
                        key: key.to_owned(),
                        binary,
                        path: None,
                    },
                    source,
                    behavior,
                });
            }
        }
        ensure!(!choices.is_empty(), "请使用普通导入");
        ensure!(
            choices
                .iter()
                .filter(|c| c.source == Source::LocalMrs)
                .count()
                <= crate::provider_mrs::MAX_FILES,
            "本地 MRS 数量超过单批上限"
        );
        Ok(Self {
            name,
            raw,
            choices,
            reviewed: false,
        })
    }

    fn binary_count(&self) -> usize {
        self.choices.iter().filter(|choice| choice.is_mrs()).count()
    }

    fn ready(&self) -> bool {
        self.reviewed
            && !self.choices.is_empty()
            && self.binary_count() <= crate::provider_mrs::MAX_FILES
            && self.choices.iter().all(|choice| {
                choice
                    .slot
                    .path
                    .as_deref()
                    .is_some_and(|path| choice.accepts(path))
            })
    }

    // An injected reader lets the release check prove positional binding and
    // preflight failure without opening files or instantiating the converter.
    fn resolve(
        &self,
        mut read: impl FnMut(&Path, &Slot, &Value, usize) -> Result<ValueAndSize>,
    ) -> Result<String> {
        ensure!(self.ready(), "未确认或文件尚未选齐");
        let mut doc = crate::merge::parse_mapping(&self.raw)?;
        let mut remaining = LIMIT.checked_sub(self.raw.len()).context("配置过大")?;
        // Resolve ordinary files first. Each binding is keyed by both its
        // section and its name, independently of the conversion order.
        let ordinary = self.choices.iter().filter(|c| !c.is_mrs());
        let binary = self.choices.iter().filter(|c| c.is_mrs());
        for choice in ordinary.chain(binary) {
            let slot = &choice.slot;
            let selected = slot.path.as_deref().context("尚未选择文件")?;
            let entry = doc
                .get_mut(slot.section)
                .and_then(Value::as_mapping_mut)
                .and_then(|map| map.get_mut(slot.key.as_str()))
                .context("提供者不匹配")?;
            ensure!(remaining > 0, "配置和提供者文件超过 8 MiB");
            let ValueAndSize(payload, used) = read(selected, slot, entry, remaining)?;
            remaining = remaining.checked_sub(used).context("超过 8 MiB")?;
            let map = entry.as_mapping_mut().context("提供者格式错误")?;
            inline_files::strip_transport(map);
            map.insert(Value::from("type"), Value::from("inline"));
            map.insert(Value::from("payload"), payload);
        }
        let embedded = inline_files::encode_snapshot(&doc)?;
        drop(doc);
        // No extra paths are passed here. The common validator must see only
        // inline data, check references and enforce the service format limit.
        check_snapshot(&embedded, &[], &mut Batch::default())
    }

    fn finish(
        self,
        cancelled: &std::sync::atomic::AtomicBool,
        revision: u64,
    ) -> Result<crate::extensions::ImportReview> {
        use std::sync::atomic::Ordering;
        let mut batch = Batch::default();
        let yaml = self.resolve(|path, slot, entry, left| {
            ensure!(!cancelled.load(Ordering::Acquire), "已取消");
            if suffix(path, &["yaml", "yml"]) {
                let mut raw = String::new();
                inline_files::open_checked(path)?
                    .take(left as u64 + 1)
                    .read_to_string(&mut raw)?;
                ensure!(raw.len() <= left, "提供者文件过大");
                return yaml_input(&raw, slot.section == PROXIES, left);
            }
            input(path, slot, entry, left, &mut batch)
        })?;
        ensure!(!cancelled.load(Ordering::Acquire), "已取消");
        let (profile, doc) = profiles::import_with_document(self.name, profiles::Source::Text(yaml))?;
        Ok(crate::extensions::ImportReview::offline(profile, &doc, revision))
    }
}

// Collapse aliases within the same bounds as the main document. Charge at
// least the expanded bytes, so repeated small YAML files cannot accumulate
// unbounded expanded payloads before the final snapshot-size check.
fn yaml_input(raw: &str, proxies: bool, remaining: usize) -> Result<ValueAndSize> {
    let normalized = inline_files::encode_snapshot(&crate::merge::parse_mapping(raw)?)?;
    let used = normalized.len().max(raw.len());
    ensure!(used <= remaining, "提供者展开后超过 8 MiB");
    let payload = inline_files::payload(&normalized, proxies, false)?;
    Ok(ValueAndSize(payload, used))
}
