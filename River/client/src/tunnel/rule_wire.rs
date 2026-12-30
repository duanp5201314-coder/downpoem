//! Preserve protocol 1 exactly. Consume a bounded HTTP body and project one
//! rule at a time. Intern recurring type and policy fields within this reply.
use super::{Api, Result, MAX_REPLY};
use serde::{
    de::{Error as _, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{
    borrow::Cow,
    fmt,
    io::{self, Write},
};

pub(super) fn frame(api: &Api) -> Result<PackedRules> {
    Ok(api.rule_response::<Envelope>()?.rules)
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(deserialize_with = "project")]
    rules: PackedRules,
}

#[derive(Serialize, Deserialize)]
struct WireRule<'a> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    #[serde(default, borrow)]
    payload: Cow<'a, str>,
    #[serde(borrow)]
    proxy: Cow<'a, str>,
}

// GROWTH caps spare capacity only. A single oversized write may use the
// entire wire budget. Other projections retain their original growth policy.
pub(super) struct Frame<const LIMIT: usize, const GROWTH: usize = LIMIT>(pub(super) Vec<u8>);
impl<const LIMIT: usize, const GROWTH: usize> Write for Frame<LIMIT, GROWTH> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > LIMIT.saturating_sub(self.0.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        let need = self.0.len() + data.len();
        if need > self.0.capacity() {
            let grow = self.0.capacity().saturating_mul(2).max(512).min(GROWTH);
            let cap = need.max(grow).min(LIMIT);
            self.0
                .try_reserve_exact(cap - self.0.len())
                .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
// Only the in-memory representation is compact. Each block starts on a row
// boundary. Type and proxy are either a single dictionary ID (1..=16), or a
// quoted JSON string followed by zero. A JSON string never contains a raw
// byte below 32. Use one such byte to end the payload prefix and indicate
// how many trailing bytes to reuse from the preceding payload in this block.
// Never decode the prefix as text: a cut can be inside UTF-8 or an escape.
const TAIL: usize = 31;
#[derive(Default)]
struct Tail {
    bytes: [u8; TAIL],
    len: usize,
}
impl Tail {
    fn common(&self, quoted: &[u8]) -> usize {
        self.bytes[TAIL - self.len..]
            .iter()
            .rev()
            .zip(quoted.iter().rev())
            .take_while(|(a, b)| a == b)
            .count()
    }
    fn advance(&mut self, prefix: &[u8], same: usize) {
        // Right aligned, so the shared bytes are already in position.
        let take = prefix.len().min(TAIL - same);
        self.len = take + same;
        self.bytes[TAIL - self.len..TAIL - same].copy_from_slice(&prefix[prefix.len() - take..]);
    }
}
const OPEN: &[u8] = br#"{"Rules":["#;
const KIND: &[u8] = br#"{"type":"#;
const PAYLOAD: &[u8] = br#","payload":"#;
const TARGET: &[u8] = br#","proxy":"#;
const CLOSE: &[u8] = b"]}";
pub(super) struct PackedRules {
    fields: Vec<Vec<u8>>,
    atoms: Vec<Vec<u8>>,
    size: usize,
}
impl PackedRules {
    fn atom<'a>(&'a self, row: &mut &'a [u8]) -> Result<&'a [u8]> {
        let bytes = *row;
        if let Some(id @ 1..=16) = bytes.first().copied() {
            *row = &bytes[1..];
            return self
                .atoms
                .get(usize::from(id - 1))
                .map(|s| s.as_slice())
                .ok_or_else(|| anyhow::anyhow!("invalid rule reference"));
        }
        let len = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| anyhow::anyhow!("missing rule field"))?;
        anyhow::ensure!(
            len >= 2 && bytes[0] == b'"' && bytes[len - 1] == b'"',
            "invalid rule field"
        );
        *row = &bytes[len + 1..];
        Ok(&bytes[..len])
    }
    pub(super) fn size(&self) -> usize {
        self.size
    }
    pub(super) fn emit(&self, out: &mut dyn Write) -> Result<()> {
        out.write_all(OPEN)?;
        let mut comma = false;
        for block in &self.fields {
            let mut tail = Tail::default();
            let mut row = block.as_slice();
            while !row.is_empty() {
                let kind = self.atom(&mut row)?;
                let proxy = self.atom(&mut row)?;
                let end = row
                    .iter()
                    .position(|&b| b <= TAIL as u8)
                    .ok_or_else(|| anyhow::anyhow!("missing payload"))?;
                let prefix = &row[..end];
                let same = usize::from(row[end]);
                anyhow::ensure!(same <= tail.len && end + same >= 2, "invalid payload");
                row = &row[end + 1..];
                if comma {
                    out.write_all(b",")?;
                }
                comma = true;
                let suffix = &tail.bytes[TAIL - same..];
                for bytes in [KIND, kind, PAYLOAD, prefix, suffix, TARGET, proxy, b"}"] {
                    out.write_all(bytes)?;
                }
                tail.advance(prefix, same);
            }
        }
        out.write_all(CLOSE)?;
        Ok(())
    }
    #[cfg(test)]
    fn unpack(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.emit(&mut out).unwrap();
        assert_eq!(self.size, out.len());
        out
    }
}
impl<const LIMIT: usize, const GROWTH: usize> Frame<LIMIT, GROWTH> {
    fn field(&mut self, value: &str, dict: &mut Book) -> io::Result<usize> {
        if value.len() <= 96 {
            let mut id = dict.raw.iter().position(|s| s == value);
            if id.is_none() && dict.raw.len() < 16 {
                id = Some(dict.raw.len());
                let mut literal = Vec::with_capacity(value.len() + 2);
                serde_json::to_writer(&mut literal, value)?;
                dict.raw.push(value.to_owned());
                dict.quoted.push(literal);
            }
            if let Some(i) = id {
                self.write_all(&[(i + 1) as u8])?;
                return Ok(dict.quoted[i].len());
            }
        }
        let start = self.0.len();
        serde_json::to_writer(&mut *self, value)?;
        let n = self.0.len() - start;
        self.write_all(&[0])?;
        Ok(n)
    }
    fn payload(&mut self, value: &str, tail: &mut Tail) -> io::Result<usize> {
        let start = self.0.len();
        serde_json::to_writer(&mut *self, value)?;
        let quoted = &self.0[start..];
        let n = quoted.len();
        let same = tail.common(quoted);
        tail.advance(&quoted[..n - same], same);
        self.0.truncate(start + n - same);
        self.write_all(&[same as u8])?;
        Ok(n)
    }
}
#[derive(Default)]
struct Book {
    raw: Vec<String>,
    quoted: Vec<Vec<u8>>,
}

// Large, escape-heavy rows can be much longer than their input strings.
// Count those rows without allocating or copying the quoted result first.
struct QuotedSize(usize);
impl Write for QuotedSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Project<const LIMIT: usize>;
impl<'de, const LIMIT: usize> Visitor<'de> for Project<LIMIT> {
    type Value = PackedRules;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of rules")
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<PackedRules, A::Error> {
        // Keep a block below 8 KiB. Fewer independent allocations than
        // 2 KiB blocks on long rule lists, with the same protocol limit.
        const CHUNK: usize = 8128;
        let mut fields = Frame::<LIMIT, CHUNK>(Vec::new());
        let mut oversized_block = false;
        let mut blocks = Vec::new();
        let mut book = Book::default();
        let mut tail = Tail::default();
        let mut size = OPEN.len() + CLOSE.len();
        let mut comma = 0usize;
        if size > LIMIT {
            return Err(A::Error::custom("frame too large"));
        }
        while let Some(r) = seq.next_element::<WireRule<'de>>()? {
            let mut room = r
                .kind
                .len()
                .saturating_add(r.proxy.len())
                .saturating_add(r.payload.len())
                .saturating_add(9);
            let syntax = comma + KIND.len() + PAYLOAD.len() + TARGET.len() + 1;
            // An escaped byte may take six bytes. Compare the worst case
            // against this block's remaining space, not its total capacity.
            if room > CHUNK.saturating_sub(fields.0.len()) / 6 {
                let mut quoted = QuotedSize(3);
                for value in [&r.kind, &r.proxy, &r.payload] {
                    serde_json::to_writer(&mut quoted, value).map_err(A::Error::custom)?;
                }
                room = quoted.0;
            }
            // Six quote bytes and three delimiters are in the estimate.
            // The external reply contains only the quotes, plus the syntax.
            if syntax.saturating_add(room - 3) > LIMIT - size {
                return Err(A::Error::custom("frame too large"));
            }
            if !fields.0.is_empty() && fields.0.len().saturating_add(room) > CHUNK {
                blocks.push(std::mem::take(&mut fields.0));
                tail.len = 0;
            }
            if fields.0.is_empty() {
                // The opening row can shrink below CHUNK after dictionary
                // encoding. Remember its request when sizing the next block.
                let capacity = if oversized_block {
                    room.max(128)
                } else {
                    room.max(CHUNK)
                };
                oversized_block = room > CHUNK;
                fields
                    .0
                    .try_reserve_exact(LIMIT.min(capacity))
                    .map_err(A::Error::custom)?;
            }
            let kind = fields.field(&r.kind, &mut book).map_err(A::Error::custom)?;
            let proxy = fields
                .field(&r.proxy, &mut book)
                .map_err(A::Error::custom)?;
            let data = fields
                .payload(&r.payload, &mut tail)
                .map_err(A::Error::custom)?;
            let extra = syntax + kind + proxy + data;
            if extra > LIMIT - size {
                return Err(A::Error::custom("frame too large"));
            }
            size += extra;
            comma = 1;
        }
        if !fields.0.is_empty() {
            blocks.push(fields.0);
        }
        Ok(PackedRules {
            fields: blocks,
            atoms: book.quoted,
            size,
        })
    }
}
fn project<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<PackedRules, D::Error> {
    d.deserialize_seq(Project::<MAX_REPLY>)
}

#[cfg(test)]
mod tests {
    use super::super::super::{Reply, Rule};
    use super::*;
    #[derive(Deserialize)]
    struct Baseline {
        rules: Vec<Rule>,
    }

    fn identical(src: &[u8]) {
        let old = serde_json::from_slice::<Baseline>(src)
            .map(|e| serde_json::to_vec(&Reply::Rules(e.rules)).unwrap());
        let new = serde_json::from_slice::<Envelope>(src).map(|e| e.rules);
        assert_eq!(old.is_ok(), new.is_ok());
        if let Ok(expect) = old {
            let bytes = new.unwrap().unpack();
            let via_stream = serde_json::from_reader::<_, Envelope>(src).unwrap();
            assert_eq!(via_stream.rules.unpack(), expect);
            assert_eq!(bytes, expect);
            assert!(!String::from_utf8(bytes).unwrap().contains("EXTRA_FIELD"));
        }
    }
    #[test]
    fn carried_fields_empty_strings_and_limit_are_exact() {
        use serde::Deserializer;
        let rows = serde_json::json!([
            {"type":"","proxy":"","payload":"\u{0}"},
            {"type":"","proxy":"组","payload":"💧"},
            {"type":"Domain","proxy":"组","payload":"\"\\\n"},
            {"type":"Domain","proxy":"组"},
            {"type":"Domain","proxy":"😀"},
            {"type":"Domain","proxy":"组".repeat(120),"payload":"\0"},
            {"type":"Domain","proxy":"组".repeat(120),"payload":"\0"},
            {"type":"Match","proxy":"DIRECT"}]);
        identical(&serde_json::to_vec(&serde_json::json!({"rules":rows})).unwrap());
        let seq = serde_json::to_vec(&rows).unwrap();
        let mut de = serde_json::Deserializer::from_slice(&seq);
        assert!(de.deserialize_seq(Project::<200>).is_err());
        let repeated = serde_json::json!({"rules":vec![serde_json::json!({"type":"Domain","proxy":"DIRECT","payload":"x"});400]});
        let reply = serde_json::from_slice::<Envelope>(&serde_json::to_vec(&repeated).unwrap())
            .unwrap()
            .rules;
        assert!(
            reply
                .fields
                .iter()
                .chain(reply.atoms.iter())
                .map(Vec::len)
                .sum::<usize>()
                < reply.size() / 4
        );
        identical(&serde_json::to_vec(&repeated).unwrap());
    }

    #[test]
    fn shared_byte_tails_survive_escapes_and_block_splits() {
        let mut rows = Vec::new();
        for i in 0..800 {
            let text = match i % 11 {
                0 => String::new(),
                1 | 2 => "a".repeat(30),
                3 => "x".to_string() + &"a".repeat(31),
                4 => "y".to_string() + &"a".repeat(32),
                5 => "\u{00bf}💧\t".into(),
                6 => "\u{00ff}💧\t".into(),
                7 => "\0\n\"\u{1f}".repeat(64),
                _ => format!("id-{i}.example.org"),
            };
            rows.push(serde_json::json!({"type":"T","proxy":"P","payload":text}));
        }
        let doc = serde_json::to_vec(&serde_json::json!({"rules":rows})).unwrap();
        identical(&doc);
        let split =
            ["n", "\n", "n"].map(|s| serde_json::json!({"type":"T","proxy":"P","payload":s}));
        let escaped = serde_json::json!({"rules":split});
        identical(&serde_json::to_vec(&escaped).unwrap());
        let same = serde_json::json!({"type":"T","proxy":"P","payload":"identical"});
        let repeated = serde_json::to_vec(&serde_json::json!({"rules":vec![same;400]})).unwrap();
        let compact = serde_json::from_slice::<Envelope>(&repeated).unwrap().rules;
        assert_eq!(compact.fields.len(), 1);
        // Three bytes per row after the initial dictionary and payload.
        assert_eq!(compact.fields[0].len(), 400 * 3 + b"\"identical\"".len());
        identical(&repeated);
    }
    #[test]
    fn escape_expansion_respects_the_remaining_block_space() {
        let doc = serde_json::to_vec(&serde_json::json!({"rules":[
            {"type":"K","proxy":"P","payload":"a".repeat(6000)},
            {"type":"K","proxy":"P","payload":"\0".repeat(1000)}
        ]}))
        .unwrap();
        identical(&doc);
        let reply = serde_json::from_reader::<_, Envelope>(&doc[..])
            .unwrap()
            .rules;
        assert_eq!(reply.fields.len(), 2);
        assert!(reply.fields.iter().all(|b| b.len() <= 8128));
    }
    #[test]
    fn oversized_reservation_survives_dictionary_compaction() {
        // K/P need 11 bytes of room beyond the escaped payload but only
        // five bytes in the first row's packed representation.
        for n in [8117, 8118, 8124, 8125] {
            let doc = serde_json::to_vec(&serde_json::json!({"rules":[
                {"type":"K","proxy":"P","payload":"a".repeat(n)},
                {"type":"K","proxy":"P","payload":"x"}
            ]}))
            .unwrap();
            identical(&doc);
            let reply = serde_json::from_reader::<_, Envelope>(&doc[..])
                .unwrap()
                .rules;
            assert_eq!(reply.fields.len(), 2);
            assert_eq!(reply.fields[0].len(), n + 5);
            assert_eq!(reply.fields[1].capacity() < 8128, n + 11 > 8128);
        }
    }
    #[test]
    fn oversized_reservation_still_allows_a_fitting_row() {
        let doc = serde_json::to_vec(&serde_json::json!({"rules":[
            {"type":"K".repeat(96),"proxy":"P".repeat(96),"payload":"a".repeat(7928)},
            {"type":"K","proxy":"P","payload":"x"}
        ]}))
        .unwrap();
        identical(&doc);
        let reply = serde_json::from_reader::<_, Envelope>(&doc[..])
            .unwrap()
            .rules;
        assert_eq!(reply.fields.len(), 1);
    }
    #[test]
    fn normal_block_growth_after_an_oversized_row_stays_bounded() {
        for lengths in [[9000, 0, 5000], [9000, 5000, 2000]] {
            let rows = lengths
                .map(|n| serde_json::json!({"type":"K","proxy":"P","payload":"a".repeat(n)}));
            let doc = serde_json::to_vec(&serde_json::json!({"rules":rows})).unwrap();
            identical(&doc);
            let reply = serde_json::from_reader::<_, Envelope>(&doc[..])
                .unwrap()
                .rules;
            assert_eq!(reply.fields.len(), 2);
            assert!(reply.fields[0].len() > 8128);
            assert!(reply.fields[1].capacity() <= 8128);
        }
    }
    #[test]
    fn invalid_dictionary_or_tail_is_rejected() {
        for row in [
            vec![0],
            vec![2, 1, 0],
            vec![1, 1],
            vec![1, 1, 31],
            vec![1, 1, 0],
        ] {
            let packed = PackedRules {
                fields: vec![row],
                atoms: vec![b"\"T\"".to_vec()],
                size: 12,
            };
            assert!(packed.emit(&mut Vec::new()).is_err());
        }
    }
    #[test]
    fn interleaved_dictionary_and_block_fallback() {
        let rows=(0..5000).map(|i| serde_json::json!({
            "type":format!("type{}",i%6),
            "proxy":format!("线路{}",(i*i)%37),
            "payload":if i==3333 {"\"😀\n\0".repeat(20000)}else{format!("域名{}-{}.invalid",i,i%17)}
        })).collect::<Vec<_>>();
        identical(&serde_json::to_vec(&serde_json::json!({"rules":rows})).unwrap());
    }
    #[test]
    fn rule_projection_same_bytes_at_all_sizes() {
        for n in [0, 1, 360, 1500, 4096] {
            let mut src = String::from(r#"{"ignored":null,"rules":["#);
            for i in 0..n {
                if i != 0 {
                    src.push(',');
                }
                src.push_str(&format!(r#"{{"proxy":"组-{i}","extra":"EXTRA_FIELD","type":"Domain","payload":"host{i}.invalid"}}"#));
            }
            src.push_str("]}");
            identical(src.as_bytes());
        }
    }
    #[test]
    fn unicode_escapes_missing_payload_and_untrusted_fields() {
        for src in [
            r#"{"rules":[{"type":"Match","proxy":"DIRECT","extra":{"key":"EXTRA_FIELD"}}]}"#,
            r#"{"rules":[{"payload":"a\"\\\/\t\r\n\u0000\u0001\uD83D\uDCA7","proxy":"测试","type":"\u6587"}]}"#,
            r#"{"rules":[{"proxy":"\"}]},\"Failure\":\"abc","type":"t","payload":"X"}]}"#,
        ] {
            identical(src.as_bytes())
        }
        let rule: WireRule<'_> =
            serde_json::from_str(r#"{"type":"Match","proxy":"DIRECT"}"#).unwrap();
        assert!(matches!(rule.kind, Cow::Borrowed(_)) && matches!(rule.proxy, Cow::Borrowed(_)));
    }
    #[test]
    fn malformed_or_ambiguous_fails_closed() {
        for src in [
            "null",
            "[]",
            "{}",
            r#"{"rules":null}"#,
            r#"{"rules":[{}]}"#,
            r#"{"rules":[],"rules":[]}"#,
            r#"{"rules":[{"type":"A","proxy":null}]}"#,
            r#"{"rules":[{"type":"A","proxy":"p","payload":{}}]}"#,
            r#"{"rules":[{"type":"A","proxy":"p","proxy":"x"}]}"#,
            r#"{"rules":[{"type":"A","proxy":"p"},{}]}"#,
            r#"{"rules":[{"type":"A","proxy":"\uD800"}]}"#,
            r#"{"rules":[]} trailing"#,
        ] {
            identical(src.as_bytes());
            assert!(serde_json::from_str::<Envelope>(src).is_err());
        }
    }
    #[test]
    fn limit_includes_header_array_and_final_delimiter() {
        use serde::Deserializer;
        let parse = |n: u8| {
            let mut d = serde_json::Deserializer::from_str("[]");
            match n {
                11 => d.deserialize_seq(Project::<11>),
                12 => d.deserialize_seq(Project::<12>),
                _ => d.deserialize_seq(Project::<13>),
            }
        };
        assert!(parse(11).is_err());
        assert_eq!(parse(12).unwrap().unpack(), br#"{"Rules":[]}"#);
        assert_eq!(parse(13).unwrap().unpack(), br#"{"Rules":[]}"#);
        const EXPECT: &[u8] = br#"{"Rules":[{"type":"X","payload":"","proxy":"Y"}]}"#;
        let row = r#"[{"type":"X","proxy":"Y"}]"#;
        let exact = serde_json::Deserializer::from_str(row)
            .deserialize_seq(Project::<{ EXPECT.len() }>)
            .unwrap();
        assert_eq!(exact.unpack(), EXPECT);
        assert!(serde_json::Deserializer::from_str(row)
            .deserialize_seq(Project::<{ EXPECT.len() - 1 }>)
            .is_err());
        let mut buf = Frame::<4>(Vec::new());
        buf.write_all(b"1234").unwrap();
        assert!(buf.write_all(b"5").is_err());
        assert_eq!(buf.0, b"1234");
    }
}
