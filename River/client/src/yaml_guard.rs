//! Bounds YAML alias and tag expansion before an untrusted document is built.
//! serde_yaml copies the anchored value at every alias, so a few kilobytes of
//! nested aliases can otherwise exhaust memory in the desktop or the service.
use anyhow::{ensure, Result};
use serde::de::{DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use std::fmt;

const EXTRA_NODES: usize = 512 * 1024;
const EXTRA_TEXT: usize = 16 * 1024 * 1024;

/// Syntax errors are left to the real parser, so callers keep their own messages.
pub(crate) fn check(source: &str) -> Result<()> {
    check_tags(source)?;
    // The parser fails on a BOM, so walk exactly what callers go on to parse.
    let source = source.trim_start_matches('\u{feff}');
    if !(source.contains('&') && source.contains('*')) {
        return Ok(());
    }
    // A document without aliases never has more nodes or text than bytes, apart
    // from implicit nulls. Only repeated content can use up the extra allowance.
    let mut budget = Budget {
        nodes: source.len() + EXTRA_NODES,
        text: source.len() + EXTRA_TEXT,
        exceeded: false,
    };
    let _ = Walk(&mut budget).deserialize(serde_yaml::Deserializer::from_str(source));
    ensure!(!budget.exceeded, "YAML 锚点展开后过大，已拒绝载入");
    Ok(())
}

/// The scanner copies a %TAG prefix into every tag that uses it, before any
/// visitor runs. Clash configurations have no use for the directive.
pub(crate) fn check_tags(source: &str) -> Result<()> {
    let declared = source.match_indices("%TAG").any(|(at, _)| {
        source[..at].chars().next_back().is_none_or(|c| {
            matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}')
        })
    });
    ensure!(!declared, "YAML 含不支持的 %TAG 指令，已拒绝载入");
    Ok(())
}

struct Budget {
    nodes: usize,
    text: usize,
    exceeded: bool,
}

impl Budget {
    fn take<E: serde::de::Error>(&mut self, nodes: usize, text: usize) -> Result<(), E> {
        match (self.nodes.checked_sub(nodes), self.text.checked_sub(text)) {
            (Some(nodes), Some(text)) => {
                self.nodes = nodes;
                self.text = text;
                Ok(())
            }
            _ => {
                self.exceeded = true;
                Err(E::custom("expansion limit"))
            }
        }
    }
}

struct Walk<'a>(&'a mut Budget);

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<(), D::Error> {
        self.0.take(1, 0)?;
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("YAML")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<(), E> {
        self.0.take(0, text.len())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        while items.next_element_seed(Walk(self.0))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        while fields.next_key_seed(Walk(self.0))?.is_some() {
            fields.next_value_seed(Walk(self.0))?;
        }
        Ok(())
    }
    fn visit_enum<A: EnumAccess<'de>>(self, tagged: A) -> Result<(), A::Error> {
        let (tag, value) = tagged.variant::<String>()?;
        self.0.take(0, tag.len())?;
        value.newtype_variant_seed(Walk(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_aliases(levels: usize) -> String {
        let mut text = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n".to_owned();
        for i in 1..=levels {
            let refs = vec![format!("*a{}", i - 1); 10].join(", ");
            text += &format!("a{i}: &a{i} [{refs}]\n");
        }
        text
    }

    #[test]
    fn rejects_nested_alias_expansion() {
        // serde_yaml only limits alias jumps relative to the event count, so
        // filler lets a small file reach millions of nodes without that error.
        let bomb = nested_aliases(5) + "pad: [" + &"1, ".repeat(40_000) + "1]\n";
        assert!(bomb.len() < 256 * 1024);
        for body in [bomb.clone(), format!("\u{feff}{bomb}"), format!("!x\n{bomb}")] {
            assert!(check(&body).unwrap_err().to_string().contains("展开后过大"));
        }
        let error = crate::engine::validate(&bomb).unwrap_err().to_string();
        assert!(error.contains("展开后过大"), "{error}");
    }

    #[test]
    fn rejects_a_long_scalar_or_tag_repeated_by_aliases() {
        let refs = "- *s\n".repeat(400);
        for (tag, body) in [("", 128 * 1024), ("!t", 128 * 1024)] {
            let text = format!("s: &s {tag} {}\nlist:\n{refs}", "a".repeat(body));
            assert!(check(&text).is_err());
        }
        let text = format!("s: &s !{} x\nlist:\n{refs}", "a".repeat(128 * 1024));
        assert!(check(&text).is_err());
    }

    #[test]
    fn rejects_tag_directives_at_any_line_break() {
        for start in ["", "\u{feff}", "# x\n", "# x\r", "%YAML 1.1\r\n", "# x\u{2028}"] {
            assert!(check(&format!("{start}%TAG !x! tag:example,2000:\n---\na: !x!b c\n")).is_err());
        }
        assert!(check("name: 100%TAG\nother: '%TAG'\n").is_ok());
    }

    #[test]
    fn keeps_ordinary_anchors_and_leaves_syntax_errors_to_the_parser() {
        let names = (0..2000).map(|i| format!("node-{i}")).collect::<Vec<_>>().join(", ");
        let groups = (0..100)
            .map(|i| format!("  - {{name: g{i}, type: select, proxies: *all}}\n"))
            .collect::<String>();
        let text = format!("all: &all [{names}]\nproxy-groups:\n{groups}");
        check(&text).unwrap();
        check("a: &a [*a]").unwrap();
        check("a: &a [\nb: *a").unwrap();
        check("a: *missing & x").unwrap();
        check("url: 'https://example.invalid/?a=1&b=*'").unwrap();
    }

    #[test]
    fn large_plain_documents_are_not_charged_as_expansion() {
        let text = format!("x: &x 1\ny: *x\nlist: [{}1]\n", "1,".repeat(1_500_000));
        check(&text).unwrap();
        let nulls = format!("x: &x 1\ny: *x\nmap: {{{}a}}\n", "a,".repeat(1_000_000));
        check(&nulls).unwrap();
    }
}
