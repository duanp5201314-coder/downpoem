//! Compact only the service side. The desktop still receives the protocol 1
//! Vec<String> format. Large groups are stored in bounded blocks.
use super::{rule_wire::Frame, Api, Result, MAX_REPLY};
use crate::api::{Group, NodeNames};
use serde::{
    de::{DeserializeSeed, SeqAccess, Visitor},
    ser::SerializeSeq,
    Deserialize, Deserializer, Serialize, Serializer,
};
use std::{fmt, io::Write, rc::Rc};

use std::cell::RefCell;

// Serde constructs the lists independently. Each synchronous map decode owns
// exactly one pool. Nested or failed decodes restore the caller's context.
type Shared = Rc<RefCell<Pool>>;
thread_local! {
    static ACTIVE: RefCell<Option<Shared>> = const {RefCell::new(None)};
}
struct Scope(Option<Shared>);
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.replace(self.0.take());
    }
}

// Use UTF-8 storage so serializing a name needs no repeated validation.
// Two ASCII bytes record the length. Very long names occupy a whole
// block, with 16383 denoting the remainder. No sentinel inside the name.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Item(u32);
const STRIDE: usize = 1024;
#[derive(Default)]
struct Pool {
    parts: Vec<String>,
    index: Vec<u16>,
    // Set only by a newly stored string, never by an index hit.
    escaped: bool,
}
impl Pool {
    fn get(&self, item: Item) -> &str {
        let offset = item.0 as usize;
        let row = &self.parts[offset / STRIDE][offset % STRIDE..];
        let len = usize::from(row.as_bytes()[0]) | (usize::from(row.as_bytes()[1]) << 7);
        if len == 16383 {
            &row[2..]
        } else {
            &row[2..2 + len]
        }
    }

    fn intern<E: serde::de::Error>(&mut self, name: &str) -> std::result::Result<Item, E> {
        use std::hash::{DefaultHasher, Hasher};
        const CAP: usize = 2048;
        if self.index.is_empty() {
            self.index.try_reserve_exact(CAP).map_err(E::custom)?;
            self.index.resize(CAP, 0);
        }
        let mut hash = DefaultHasher::new();
        hash.write(name.as_bytes());
        let start = hash.finish() as usize;
        let mut pos = None;
        // Always compare actual bytes. Limit probing even for many collisions.
        // An unindexed string is still written and referenced without loss.
        for n in 0..12 {
            let slot = start.wrapping_add(n) & (CAP - 1);
            let value = self.index[slot];
            if value == 0 {
                pos = Some(slot);
                break;
            }
            let item = Item(u32::from(value) - 1);
            if self.get(item) == name {
                return Ok(item);
            }
        }
        // Compact serde_json escapes quotes, backslashes and ASCII controls.
        // Any such name keeps the whole pool on the exact serializer path.
        if !self.escaped {
            self.escaped = name.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\');
        }
        let bytes = name
            .len()
            .checked_add(2)
            .ok_or_else(|| E::custom("name overflow"))?;
        if self
            .parts
            .last()
            .is_none_or(|s| STRIDE.saturating_sub(s.len()) < bytes)
        {
            let mut next = String::new();
            next.try_reserve_exact(STRIDE.max(bytes))
                .map_err(E::custom)?;
            self.parts.try_reserve(1).map_err(E::custom)?;
            self.parts.push(next);
        }
        let part = self.parts.len() - 1;
        let data = &mut self.parts[part];
        let offset = part
            .checked_mul(STRIDE)
            .and_then(|v| v.checked_add(data.len()))
            .ok_or_else(|| E::custom("name overflow"))?;
        let item = Item(u32::try_from(offset).map_err(E::custom)?);
        let len = name.len().min(16383);
        data.push(char::from((len & 127) as u8));
        data.push(char::from((len >> 7) as u8));
        data.push_str(name);
        if let Some(slot) = pos {
            if item.0 < u32::from(u16::MAX) {
                self.index[slot] = item.0 as u16 + 1;
            }
        }
        Ok(item)
    }
}

struct Packed {
    blocks: Rc<Vec<Item>>,
    pool: Shared,
    sizing_plain: bool,
    estimate: usize,
}
impl Default for Packed {
    fn default() -> Self {
        Self {
            blocks: Default::default(),
            pool: ACTIVE.with(|a| a.borrow().clone()).unwrap_or_default(),
            sizing_plain: false,
            estimate: 0,
        }
    }
}
impl Packed {
    fn walk<E>(
        &self,
        mut visit: impl FnMut(&str) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let pool = self.pool.borrow();
        for &loc in self.blocks.iter() {
            visit(pool.get(loc))?;
        }
        Ok(())
    }
    fn push<E: serde::de::Error>(&mut self, name: &str) -> std::result::Result<(), E> {
        let blocks = Rc::get_mut(&mut self.blocks).ok_or_else(|| E::custom("immutable group"))?;
        let id = self.pool.borrow_mut().intern::<E>(name)?;
        // Keep geometric growth. Reserving 512 entries at the 33rd member
        // leaves 1.75 KiB unused in every independent 64-node group.
        blocks.try_reserve(1).map_err(E::custom)?;
        blocks.push(id);
        self.estimate = self.estimate.saturating_add(name.len()).saturating_add(3);
        Ok(())
    }
}
impl NodeNames for Packed {
    fn in_map<R>(read: impl FnOnce() -> R) -> R {
        let pool = Shared::default();
        let _scope = Scope(ACTIVE.replace(Some(Rc::clone(&pool))));
        let result = read();
        // All lists now point directly to names. Drop the temporary lookup
        // table before sorting or allocating the reply's 4 KiB pipe buffer.
        pool.borrow_mut().index = Vec::new();
        result
    }
    fn share<'a>(&mut self, others: impl Iterator<Item = &'a Self>) {
        if self.blocks.len() >= 32 {
            for other in others {
                if Rc::ptr_eq(&self.pool, &other.pool) && self.blocks == other.blocks {
                    self.blocks = Rc::clone(&other.blocks);
                    break;
                }
            }
        }
    }
    fn positions(&self, mut visit: impl FnMut(usize, &str)) {
        let pool = self.pool.borrow();
        for (i, &loc) in self.blocks.iter().enumerate() {
            visit(i, pool.get(loc));
        }
    }
}

struct Append<'a>(&'a mut Packed);

impl<'de> DeserializeSeed<'de> for Append<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<(), D::Error> {
        de.deserialize_str(self)
    }
}
impl<'de> Visitor<'de> for Append<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a node name")
    }
    fn visit_str<E: serde::de::Error>(self, name: &str) -> std::result::Result<(), E> {
        self.0.push(name)
    }
}
impl<'de> Deserialize<'de> for Packed {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct Names;
        impl<'de> Visitor<'de> for Names {
            type Value = Packed;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of node names")
            }
            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut seq: S,
            ) -> std::result::Result<Packed, S::Error> {
                let mut nodes = Packed::default();
                while seq.next_element_seed(Append(&mut nodes))?.is_some() {}
                Ok(nodes)
            }
        }
        de.deserialize_seq(Names)
    }
}
impl Serialize for Packed {
    fn serialize<S: Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        if self.sizing_plain {
            return ser.serialize_seq(Some(0))?.end();
        }
        let mut seq = ser.serialize_seq(Some(self.blocks.len()))?;
        self.walk(|node| seq.serialize_element(node))?;
        seq.end()
    }
}

fn emit<W: Write + ?Sized>(groups: &[Group<Packed>], out: &mut W) -> Result<()> {
    out.write_all(br#"{"Groups":"#)?;
    serde_json::to_writer(&mut *out, groups)?;
    out.write_all(b"}")?;
    Ok(())
}
fn encode<const LIMIT: usize>(groups: &[Group<Packed>]) -> Result<Vec<u8>> {
    let mut out = Frame::<LIMIT>(Vec::with_capacity(LIMIT.min(4 * 1024)));
    emit(groups, &mut out)?;
    Ok(out.0)
}
struct Count(usize);
impl Write for Count {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if b.len() > MAX_REPLY - self.0 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
enum Data {
    Ordinary(Vec<u8>),
    Large(Vec<Group<Packed>>, usize),
    Rules(super::rule_wire::PackedRules),
}
pub(super) struct ReplyFrame(Data);

impl From<super::rule_wire::PackedRules> for ReplyFrame {
    fn from(r: super::rule_wire::PackedRules) -> Self {
        Self(Data::Rules(r))
    }
}
impl From<Vec<u8>> for ReplyFrame {
    fn from(data: Vec<u8>) -> Self {
        Self(Data::Ordinary(data))
    }
}
impl ReplyFrame {
    fn new(mut groups: Vec<Group<Packed>>) -> Result<Self> {
        let mut estimate = 0usize;
        for group in &groups {
            estimate = estimate
                .saturating_add(group.name.len())
                .saturating_add(group.kind.len())
                .saturating_add(group.now.len())
                .saturating_add(64);
            estimate = estimate.saturating_add(group.nodes.estimate);
            if estimate >= 4096 {
                break;
            }
        }
        if estimate < 4096 {
            return Ok(Self::from(encode::<MAX_REPLY>(&groups)?));
        }
        // Only the length pass can skip plain members. The existing serializer
        // still measures all surrounding metadata, commas and array brackets.
        // A nonempty array has two quotes per name and one fewer comma than
        // names. Packed::push already added len + 3 for every occurrence.
        let mut content = 0usize;
        for group in &mut groups {
            let nodes = &mut group.nodes;
            if !nodes.pool.borrow().escaped {
                content = content.saturating_add(nodes.estimate.saturating_sub(1));
                nodes.sizing_plain = true;
            }
        }
        if content > MAX_REPLY {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        let mut count = Count(content);
        emit(&groups, &mut count)?;
        // On any earlier error the owned groups are dropped, never published.
        for group in &mut groups {
            group.nodes.sizing_plain = false;
        }
        Ok(Self(Data::Large(groups, count.0)))
    }
    pub(super) fn write(
        &self,
        channel: &super::Channel,
        cancel: &[windows_sys::Win32::Foundation::HANDLE],
    ) -> Result<()> {
        match &self.0 {
            Data::Ordinary(bytes) => channel.write(bytes, cancel),
            Data::Rules(rules) => {
                channel.write_streamed(rules.size(), cancel, |out| rules.emit(out))
            }
            Data::Large(groups, n) => channel.write_streamed(*n, cancel, |out| emit(groups, out)),
        }
    }
}
pub(super) fn frame(api: &Api) -> Result<ReplyFrame> {
    ReplyFrame::new(api.groups_as::<Packed>()?)
}

#[cfg(test)]
mod tests {
    use super::super::Reply;
    use super::*;
    use crate::api::ProxyList;
    use serde_json::json;
    fn compare(input: &[u8]) -> Vec<Group> {
        let original = serde_json::from_slice::<ProxyList>(input)
            .unwrap()
            .into_groups();
        let expected = serde_json::to_vec(&Reply::Groups(original.clone())).unwrap();
        let packed = serde_json::from_reader::<_, ProxyList<Packed>>(input)
            .unwrap()
            .into_groups();
        assert_eq!(encode::<MAX_REPLY>(&packed).unwrap(), expected);
        match ReplyFrame::new(packed).unwrap().0 {
            Data::Rules(_) => panic!("wrong reply variant"),
            Data::Ordinary(bytes) => assert_eq!(bytes, expected),
            Data::Large(groups, n) => {
                assert_eq!(n, expected.len());
                let mut out = Vec::new();
                emit(&groups, &mut out).unwrap();
                assert_eq!(out, expected);
            }
        }
        original
    }
    #[test]
    fn shared_members_keep_order_boundaries_and_request_scope() {
        let mut a = vec!["line"; 480];
        a[0] = "a";
        a[1] = "bc";
        let mut b = a.clone();
        b[0] = "ab";
        b[1] = "c";
        let payload = serde_json::to_vec(&json!({"proxies":{
          "A":{"type":"Selector","all":a},"B":{"type":"Selector","all":a},
          "C":{"type":"Selector","all":b}
        }}))
        .unwrap();
        compare(&payload);
        let load = || {
            serde_json::from_reader::<_, ProxyList<Packed>>(&payload[..])
                .unwrap()
                .into_groups()
        };
        let first = load();
        let second = load();
        assert_eq!(first.len(), 3);
        assert!(Rc::ptr_eq(&first[0].nodes.blocks, &first[1].nodes.blocks));
        assert!(!Rc::ptr_eq(&first[0].nodes.blocks, &first[2].nodes.blocks));
        assert!(!Rc::ptr_eq(&first[0].nodes.blocks, &second[0].nodes.blocks));
    }

    #[test]
    fn medium_lists_keep_order_without_a_resident_index() {
        for count in [31, 32, 33, 64, 65, 128, 129, 511, 512, 513] {
            let names = (0..count).map(|i| format!("线路-{i}")).collect::<Vec<_>>();
            let doc = serde_json::to_vec(&json!({"proxies":{
                "A":{"type":"Selector","all":names},
                "B":{"type":"Selector","all":names.iter().rev().collect::<Vec<_>>()}
            }}))
            .unwrap();
            let packed = serde_json::from_slice::<ProxyList<Packed>>(&doc)
                .unwrap()
                .into_groups();
            assert_eq!(packed[0].nodes.pool.borrow().index.capacity(), 0);
            assert_eq!(packed[0].nodes.blocks.len(), count);
            if count == 33 {
                assert!(packed[0].nodes.blocks.capacity() < 512);
            }
            assert_eq!(compare(&doc)[0].nodes, names);
        }
    }
    #[test]
    fn stored_lengths_cross_ascii_boundaries() {
        let mut names = vec![];
        for len in [
            0, 1, 126, 127, 128, 129, 1021, 1022, 1023, 1024, 16382, 16383, 16384, 65536,
        ] {
            names.push("x".repeat(len));
            names.push("水😀".to_owned());
        }
        compare(&serde_json::to_vec(&json!({"proxies":{"x":{"type":"Selector","all":names},"y":{"type":"Selector","all":names.iter().rev().collect::<Vec<_>>()}}})).unwrap());
    }
    #[test]
    fn nested_decodes_restore_the_outer_pool_even_on_error() {
        assert!(ACTIVE.with(|p| p.borrow().is_none()));
        Packed::in_map(|| {
            let first = Packed::default();
            let nested = Packed::in_map(Packed::default);
            assert!(!Rc::ptr_eq(&first.pool, &nested.pool));
            assert!(serde_json::from_str::<ProxyList<Packed>>(
                r#"{"proxies":{"x":{"type":"Selector","all":["x",1]}}}"#
            )
            .is_err());
            assert!(Rc::ptr_eq(&first.pool, &Packed::default().pool));
        });
        assert!(ACTIVE.with(|p| p.borrow().is_none()));
        let unique = (0..4500)
            .map(|i| format!("节点-{}", i))
            .chain(["y".repeat(70000), String::new(), "x".to_string()])
            .collect::<Vec<_>>();
        compare(&serde_json::to_vec(&json!({"proxies":{"x":{"type":"Selector","all":unique},"y":{"type":"Fallback","all":unique.iter().rev().collect::<Vec<_>>()}}})).unwrap());
    }
    #[test]
    fn utf8_prefix_suffix_and_random_roundtrip() {
        let mut seed = 160615u64;
        let mut names = vec![
            "中间相同😀".into(),
            "东方相同😀".into(),
            "a".repeat(4095),
            "💧".repeat(4096),
            "".into(),
            "\0".into(),
        ];
        let parts = [
            "🚤", "💧", "中", "东", "a", "ê", "ç", "é", "🦀", "", "线路", "\"", "\n", "\0", "\\",
            "XYZ",
        ];
        for i in 0..4096 {
            let mut segment = String::new();
            for _ in 0..i % 9 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                segment.push_str(parts[(seed >> 60) as usize]);
            }
            names.push(format!("测试区域-{segment}-线路{}", i % 3));
        }
        let src = serde_json::json!({"proxies":{
            "AB":{"type":"Selector","all":names},"CD":{"type":"Fallback","all":names},
            "GLOBAL":{"type":"Selector","all":["CD","AB","CD"]}
        }});
        let got = compare(&serde_json::to_vec(&src).unwrap());
        assert_eq!(got[0].nodes, names);
        assert_eq!(got[0].name, "AB");
    }
    #[test]
    fn all_sizes_same_wire() {
        for size in [0usize, 1, 150, 480, 960, 4096] {
            let names = (0..size)
                .map(|i| format!("线路❤\\\n\"{i}\0"))
                .collect::<Vec<_>>();
            compare(
                &serde_json::to_vec(&json!({"proxies":{
                    "N":{"type":"URLTest","all":names,"now":"X"},
                    "S":{"type":"Selector","all":names},
                    "X":{"type":"SSH"},
                    "GLOBAL":{"type":"Selector","all":names}
                }}))
                .unwrap(),
            );
        }
    }
    #[test]
    fn hidden_global_duplicate_and_escapes() {
        let groups = compare(
            br#"{"proxies":{
           "D":{"type":"Selector","all":[""]},
           "A":{"type":"Selector","all":["","\u0000",""]},
           "D":{"type":"direct"},
           "C":{"type":"LoadBalance","all":[]},
           "B":{"type":"fALLbAck","all":["\uD83D\uDE84"]},
           "Z":{"type":"Selector","all":["X"],"hidden":true},
           "GLOBAL":{"type":"Selector","hidden":true,"all":["C","Z","B","C"]}
        }}"#,
        );
        assert_eq!(
            groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            ["B", "C", "A"]
        );
        assert_eq!(groups[2].nodes, ["", "\0", ""]);
        assert!(groups[0].selectable && !groups[1].selectable);
    }
    #[test]
    fn rejects_wrong_types_even_when_discarded_and_limits_output() {
        for input in [
            r#"{"proxies":{"X":{"type":"ss","all":["A",1]}}}"#,
            r#"{"proxies":{"X":{"type":"ss","hidden":true,"all":[null]}}}"#,
            r#"{"proxies":{"X":{"type":"ss","all":"Y"}}}"#,
            r#"{"proxies":{"X":{"type":"ss","type":"ss","all":[]}}}"#,
            r#"{"proxies":{"X":{"all":[]}}}"#,
        ] {
            assert!(serde_json::from_reader::<_, ProxyList<Packed>>(input.as_bytes()).is_err());
        }
        assert_eq!(encode::<13>(&[]).unwrap(), br#"{"Groups":[]}"#);
        assert!(encode::<12>(&[]).is_err());
    }

    #[test]
    fn plain_header_and_mixed_unicode_lists_size_the_exact_reply() {
        let mut names = (0..2520)
            .map(|i| format!("🌐线路{}-\u{7f}-\u{2028}-{}", i % 913, i % 47))
            .collect::<Vec<_>>();
        names.push(String::new());
        names.push("é".repeat(8192));
        names.push(names[0].clone());
        let list = |items: &[String]| {
            serde_json::to_vec(&json!({"proxies": {
                "引号\"\\\n": {"type":"Selector", "now":"A\r\nB", "all":items},
                "other": {"type":"URLTest", "all":items},
                "empty": {"type":"Fallback", "all":[]},
                "single": {"type":"Selector", "all":[""]},
                "GLOBAL": {"type":"Selector", "all":["", "A"]}
            }}))
            .unwrap()
        };
        let plain = list(&names);
        let packed = serde_json::from_reader::<_, ProxyList<Packed>>(&plain[..])
            .unwrap()
            .into_groups();
        assert!(!packed.is_empty() && packed.iter().all(|g| !g.nodes.pool.borrow().escaped));
        compare(&plain);
        names.push("\u{1f}\u{001a}\\\"".to_owned());
        let special = list(&names);
        let packed = serde_json::from_reader::<_, ProxyList<Packed>>(&special[..])
            .unwrap()
            .into_groups();
        assert!(packed.iter().any(|g| g.nodes.pool.borrow().escaped));
        compare(&special);
    }
    #[test]
    fn oversized_plain_estimate_fails_before_serializing() {
        let j = br#"{"proxies":{"X":{"type":"Selector","all":["start"]}}}"#;
        let mut groups = serde_json::from_reader::<_, ProxyList<Packed>>(&j[..])
            .unwrap()
            .into_groups();
        assert_eq!(groups.len(), 1);
        groups[0].nodes.estimate = usize::MAX;
        assert!(ReplyFrame::new(groups).is_err());
    }
}
