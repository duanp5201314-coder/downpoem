//! Clash Verge Merge patches. Operations run in the order written in the YAML.
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;
use std::fmt;

const MAX_SOURCE: usize = 8 * 1024 * 1024;
const MAX_TEXT: usize = 16 * 1024 * 1024;
const MAX_NODES: usize = 512 * 1024;
const MAX_DEPTH: usize = 48;

pub fn apply(doc: &mut Value, source: &str) -> Result<()> {
    ensure!(source.len() <= MAX_SOURCE, "合并配置不能超过 8 MiB");
    let source = source.trim_start_matches('\u{feff}');
    if source.lines().all(|line| {
        let line = line.trim_start();
        line.is_empty() || line.starts_with('#')
    }) {
        return Ok(());
    }

    let Value::Mapping(patch) = parse_mapping(source)? else {
        bail!("合并配置的顶层必须是映射");
    };
    if patch.is_empty() {
        return Ok(());
    }

    // Stage only affected top-level fields. A late error must not leave a partial patch.
    Size::default().scan(doc, 0)?;
    let base = doc.as_mapping_mut().context("原配置的顶层必须是映射")?;
    let mut changes = Mapping::new();
    merge_map(&mut changes, Some(base), patch, MapKind::Root)?;

    let mut size = Size::default();
    size.node(0)?;
    for (key, value) in base
        .iter()
        .filter(|(k, _)| !changes.contains_key(*k))
        .chain(changes.iter())
    {
        size.scan(key, 1)?;
        size.scan(value, 1)?;
    }
    for (key, value) in changes {
        base.insert(key, value);
    }
    Ok(())
}

/// Shared bounded parser for a base profile and its Merge overrides.
pub(crate) fn parse_mapping(source: &str) -> Result<Value> {
    ensure!(source.len() <= MAX_TEXT, "配置不能超过 16 MiB");
    crate::yaml_guard::check_tags(source)?;
    let doc = Reader {
        size: &mut Size::default(),
        depth: 0,
    }
    .deserialize(serde_yaml::Deserializer::from_str(
        source.trim_start_matches('\u{feff}'),
    ))
    .map_err(|err| match err.location() {
        Some(p) => anyhow!(
            "配置格式无效或超出展开限制，第 {} 行第 {} 列",
            p.line(),
            p.column()
        ),
        None => anyhow!("配置格式无效、含不支持的标签或超出展开限制"),
    })?;
    ensure!(doc.is_mapping(), "配置的顶层必须是映射");
    Ok(doc)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Set,
    Prepend,
    Append,
    Delete,
}

fn action(key: &str) -> (Action, &str) {
    if let Some(name) = key.strip_prefix("prepend-") {
        (Action::Prepend, name)
    } else if let Some(name) = key.strip_prefix("append-") {
        (Action::Append, name)
    } else if let Some(name) = key.strip_prefix("delete-") {
        (Action::Delete, name)
    } else if key.starts_with("+.") {
        // A literal Mihomo wildcard, e.g. dns.nameserver-policy["+.example.org"].
        (Action::Set, key)
    } else if let Some(name) = key.strip_prefix('+') {
        (Action::Prepend, name)
    } else if let Some(name) = key.strip_suffix('+') {
        (Action::Append, name)
    } else {
        (Action::Set, key)
    }
}

// Names in these dictionaries are data, even when the value is a list and the
// stripped name already exists. Resume field operations inside each provider.
#[derive(Clone, Copy)]
enum MapKind {
    Root,
    Dns,
    Providers,
    Provider,
    Literal,
    Fields,
}

impl MapKind {
    fn child(self, name: &str) -> Self {
        match (self, name) {
            (Self::Root, "hosts" | "sub-rules") => Self::Literal,
            (Self::Root, "dns") => Self::Dns,
            (
                Self::Dns,
                "nameserver-policy" | "proxy-server-nameserver-policy" | "direct-nameserver-policy",
            ) => Self::Literal,
            (Self::Root, "proxy-providers" | "rule-providers") => Self::Providers,
            (Self::Providers, _) => Self::Provider,
            (Self::Provider, "header") => Self::Literal,
            _ => Self::Fields,
        }
    }
}

fn merge_map(
    out: &mut Mapping,
    base: Option<&Mapping>,
    patch: Mapping,
    kind: MapKind,
) -> Result<()> {
    for (raw, value) in patch {
        let raw = raw.as_str().context("合并配置的键必须是字符串")?;
        let (op, name) = if matches!(kind, MapKind::Literal | MapKind::Providers) {
            (Action::Set, raw)
        } else {
            let (op, name) = action(raw);
            ensure!(
                !name.trim().is_empty() && action(name).0 == Action::Set,
                "合并指令的键为空或包含多个操作"
            );
            (op, name)
        };
        if base.is_some() {
            check_list(name, op, &value)?;
        }
        let key = Value::String(name.to_owned());
        if op == Action::Set && !value.is_mapping() {
            // Scalar assignments and plain sequences replace the previous value.
            out.insert(key, value);
            continue;
        }
        if !out.contains_key(&key) {
            if let Some(old) = base.and_then(|m| m.get(&key)) {
                out.insert(key.clone(), old.clone());
            }
        }
        if op == Action::Set {
            let Value::Mapping(sub) = value else {
                bail!("合并配置映射无效");
            };
            let field = out.entry(key).or_insert(Value::Mapping(Mapping::new()));
            if !field.is_mapping() {
                *field = Value::Mapping(Mapping::new());
            }
            merge_map(
                field.as_mapping_mut().context("合并配置映射无效")?,
                None,
                sub,
                kind.child(name),
            )?;
            continue;
        }
        let Value::Sequence(mut items) = value else {
            bail!("前插、追加和删除指令需要列表");
        };
        if op == Action::Delete && !out.contains_key(&key) {
            continue;
        }
        let list = out
            .entry(key)
            .or_insert(Value::Sequence(Vec::new()))
            .as_sequence_mut()
            .context("合并指令的目标必须是列表")?;
        match op {
            Action::Prepend => {
                items.append(list);
                *list = items;
            }
            Action::Append => list.append(&mut items),
            Action::Delete => remove_items(list, &items),
            Action::Set => unreachable!(),
        }
    }
    Ok(())
}

fn item_name(item: &Value) -> Option<&str> {
    item.as_str().or_else(|| item.get("name")?.as_str())
}

fn check_list(name: &str, op: Action, value: &Value) -> Result<()> {
    if !matches!(name, "rules" | "proxies" | "proxy-groups") {
        return Ok(());
    }
    let list = value
        .as_sequence()
        .context("规则、节点和策略组必须是列表")?;
    for item in list {
        if name == "rules" {
            ensure!(
                item.as_str().is_some_and(|s| !s.trim().is_empty()),
                "规则必须是非空字符串"
            );
        } else {
            ensure!(
                (op == Action::Delete || item.is_mapping())
                    && item_name(item).is_some_and(|s| !s.trim().is_empty()),
                "节点或策略组需要有效的名称"
            );
        }
    }
    Ok(())
}

fn remove_items(list: &mut Vec<Value>, items: &[Value]) {
    let names: HashSet<_> = items.iter().filter_map(item_name).collect();
    let exact: HashSet<_> = items.iter().filter(|v| item_name(v).is_none()).collect();
    list.retain(|item| match item_name(item) {
        Some(name) => !names.contains(name),
        None => !exact.contains(item),
    });
}

// Count both mapping keys and values, including every use of an alias. The parser
// must charge a node before building it, since small inputs can expand enormously.
#[derive(Default)]
struct Size {
    nodes: usize,
    text: usize,
}

impl Size {
    fn node(&mut self, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "合并配置嵌套过深");
        ensure!(self.nodes < MAX_NODES, "合并配置展开后项目过多");
        self.nodes += 1;
        Ok(())
    }

    fn string(&mut self, value: &str) -> Result<()> {
        ensure!(
            value.len() <= MAX_TEXT - self.text,
            "合并配置展开后文本过大"
        );
        self.text += value.len();
        Ok(())
    }

    fn scan(&mut self, value: &Value, depth: usize) -> Result<()> {
        self.node(depth)?;
        match value {
            Value::Mapping(map) => {
                for (key, child) in map {
                    ensure!(
                        key.as_str().is_some_and(|s| !s.trim().is_empty()),
                        "配置映射需要非空字符串键"
                    );
                    self.scan(key, depth + 1)?;
                    self.scan(child, depth + 1)?;
                }
            }
            Value::Sequence(items) => {
                for child in items {
                    self.scan(child, depth + 1)?;
                }
            }
            Value::String(s) => self.string(s)?,
            Value::Tagged(_) => bail!("合并配置不支持自定义标签"),
            Value::Number(n) => ensure!(n.as_f64().is_some_and(f64::is_finite), "数值无效"),
            Value::Null | Value::Bool(_) => {}
        }
        Ok(())
    }
}

struct Reader<'a> {
    size: &'a mut Size,
    depth: usize,
}

impl Reader<'_> {
    fn child(&mut self) -> Reader<'_> {
        Reader {
            size: self.size,
            depth: self.depth + 1,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.size.node(self.depth).map_err(D::Error::custom)?;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("普通 YAML 配置")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Value, E> {
        if !value.is_finite() {
            return Err(E::custom("数值无效"));
        }
        Ok(Value::from(value))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Value, E> {
        self.size.string(value).map_err(E::custom)?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut input: A) -> Result<Value, A::Error> {
        let mut seq = Vec::new();
        while let Some(item) = input.next_element_seed(self.child())? {
            seq.push(item);
        }
        Ok(Value::Sequence(seq))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut input: A) -> Result<Value, A::Error> {
        let mut map = Mapping::new();
        while let Some(key) = input.next_key_seed(self.child())? {
            if !key.as_str().is_some_and(|s| !s.trim().is_empty()) || map.contains_key(&key) {
                return Err(A::Error::custom("配置键无效或重复"));
            }
            let value = input.next_value_seed(self.child())?;
            map.insert(key, value);
        }
        resolve_merges(map).map_err(A::Error::custom)
    }
}

// Resolve children first. Inherited fields belong at the position of the <<
// key, before any subsequent append/prepend operations. Explicit fields always
// win, and the first source in a YAML merge sequence has precedence.
fn resolve_merges(mut map: Mapping) -> Result<Value> {
    let Some(merge) = map.get_mut("<<") else {
        return Ok(Value::Mapping(map));
    };
    let sources = match std::mem::replace(merge, Value::Null) {
        Value::Sequence(items) => items,
        item => vec![item],
    };
    let mut inherited = Mapping::new();
    for source in sources {
        let Value::Mapping(fields) = source else {
            bail!("YAML 合并键需要映射或映射列表");
        };
        for (key, value) in fields {
            if !map.contains_key(&key) {
                inherited.entry(key).or_insert(value);
            }
        }
    }
    let mut merged = Mapping::new();
    for (key, value) in map {
        if key == "<<" {
            merged.extend(std::mem::take(&mut inherited));
        } else {
            merged.insert(key, value);
        }
    }
    Ok(Value::Mapping(merged))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(input: &str) -> Value {
        serde_yaml::from_str(input).unwrap()
    }

    #[test]
    fn merges_recursively_replaces_sequences_and_preserves_order() {
        let mut doc = yaml("dns: {enable: false, nameserver: [old]}\nrules: [old]\nport: 1");
        apply(
            &mut doc,
            "port: 2\ndns: {nameserver: [new], nameserver-policy: {'+.example.test': local}}\n\
             rules: [B]\nprepend-rules: [A]\nrules+: [D, E]\n+rules: [Z]\n\
             delete-rules: [B, E]\nappend-rules: [F]\nextra: true",
        )
        .unwrap();
        assert_eq!(doc["dns"]["enable"], false);
        assert_eq!(doc["dns"]["nameserver"], yaml("[new]"));
        assert_eq!(doc["dns"]["nameserver-policy"]["+.example.test"], "local");
        assert_eq!(doc["rules"], yaml("[Z, A, D, F]"));
        assert_eq!(doc["port"], 2);
        let keys: Vec<_> = doc
            .as_mapping()
            .unwrap()
            .keys()
            .map(|k| k.as_str().unwrap())
            .collect();
        assert_eq!(keys, ["dns", "rules", "port", "extra"]);
    }

    #[test]
    fn deletes_by_name_and_handles_nested_generic_lists() {
        let mut doc = yaml(
            "proxies: [{name: A}, {name: B}, {name: C}, {name: A}]\n\
             proxy-groups: [{name: B}, {name: Z}]\nother: {ports: [1, 2, 3]}",
        );
        apply(
            &mut doc,
            "delete-proxies: [A, {name: C}]\nappend-proxies: [{name: D}]\n\
             delete-proxy-groups: [B]\nother: {delete-ports: [2], prepend-ports: [0]}\n\
             delete-missing: [test]\nappend-new: [first]",
        )
        .unwrap();
        assert_eq!(doc["proxies"], yaml("[{name: B}, {name: D}]"));
        assert_eq!(doc["proxy-groups"], yaml("[{name: Z}]"));
        assert_eq!(doc["other"]["ports"], yaml("[0, 1, 3]"));
        assert!(doc.get("missing").is_none());
        assert_eq!(doc["new"], yaml("[first]"));
    }

    #[test]
    fn operator_like_host_and_policy_names_do_not_modify_other_entries() {
        let mut doc = yaml("hosts: {example.org: [192.0.2.1]}");
        let patch = "hosts: {delete-example.org: [192.0.2.1], append-example.org: 192.0.2.2}\n\
                     dns: {nameserver-policy: {prepend-example.org: [local]}, append-nameserver: [local]}";
        apply(&mut doc, patch).unwrap();
        assert_eq!(doc["hosts"]["example.org"], yaml("[192.0.2.1]"));
        assert_eq!(doc["hosts"]["delete-example.org"], yaml("[192.0.2.1]"));
        assert_eq!(doc["hosts"]["append-example.org"], "192.0.2.2");
        assert_eq!(
            doc["dns"]["nameserver-policy"]["prepend-example.org"],
            yaml("[local]")
        );
        assert_eq!(doc["dns"]["nameserver"], yaml("[local]"));
    }

    #[test]
    fn provider_names_are_literal_but_provider_fields_support_operations() {
        let mut doc = yaml("rule-providers: {delete-test: {payload: [A]}}");
        apply(
            &mut doc,
            "rule-providers: {delete-test: {append-payload: [B]}}",
        )
        .unwrap();
        assert_eq!(
            doc["rule-providers"]["delete-test"]["payload"],
            yaml("[A, B]")
        );
    }

    #[test]
    fn supports_merge_keys_and_empty_patches() {
        let mut doc = yaml("dns: {enable: false}");
        for input in ["", " \n\t", "\u{feff}# comment\n", "{}"] {
            apply(&mut doc, input).unwrap();
            assert_eq!(doc, yaml("dns: {enable: false}"));
        }
        apply(
            &mut doc,
            "defaults: &d {enable: true, x: 3}\ndns: {<<: *d, x: 4}",
        )
        .unwrap();
        assert_eq!(doc["dns"], yaml("{enable: true, x: 4}"));
        apply(
            &mut doc,
            "<<: [{rules: [A]}, {rules: [B]}]\nappend-rules: [C]",
        )
        .unwrap();
        assert_eq!(doc["rules"], yaml("[A, C]"));
    }

    #[test]
    fn rejects_invalid_inputs_atomically_without_echoing_content() {
        let original = yaml("port: 3\ndns: {enable: false}");
        for input in [
            "null",
            "[]",
            "port: 8\nappend-dns: [bad]",
            "rules: wrong",
            "rules: [3]",
            "append-proxies: [3]",
            "delete-proxies: [{key: a}]",
            "append-x: wrong",
            "dns: {a: !secret hidden}",
            "a: [hidden",
            "a: 1\na: 2",
            "a: 1\n---\nb: 2",
            "a: .nan",
            "1: bad",
            "append-: []",
            "+x+: []",
            "dns: {<<: 7}",
        ] {
            let mut doc = original.clone();
            let err = apply(&mut doc, input).unwrap_err();
            assert!(!format!("{err:#}").contains("hidden"));
            assert_eq!(doc, original);
        }
    }

    #[test]
    fn bounds_depth_alias_expansion_and_combined_size() {
        let mut doc = yaml("{}");
        let deep = format!("x: {}0{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(apply(&mut doc, &deep).is_err());
        let mut size = Size {
            nodes: 0,
            text: MAX_TEXT - 10,
        };
        let input = "x: &s abcdef\ny: *s";
        assert!(Reader {
            size: &mut size,
            depth: 0
        }
        .deserialize(serde_yaml::Deserializer::from_str(input))
        .is_err());
        let mut size = Size {
            nodes: MAX_NODES - 1,
            text: 0,
        };
        assert!(size.scan(&yaml("[1]"), 0).is_err());
        doc["x"] = Value::String("a".repeat(MAX_TEXT - 1));
        assert!(apply(&mut doc, "y: b").is_err());
        assert!(doc.get("y").is_none());
    }
}
