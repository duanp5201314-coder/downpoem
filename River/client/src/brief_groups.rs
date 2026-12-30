use super::{mode_name, NodeNames, Proxy};
use anyhow::{anyhow, Result};
use serde::{
    de::{MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{borrow::Cow, collections::BTreeMap, fmt};

// Wrapping the Cow lets serde borrow the inner string in Option and map keys.
// JSON escapes and owned input (including from_value) still work.
#[derive(Deserialize)]
#[serde(transparent)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

#[derive(Deserialize)]
struct Entry<'a, N = Vec<String>> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    // Visible groups return these exact strings. Move the vector as-is.
    all: Option<N>,
    #[serde(borrow)]
    now: Option<Text<'a>>,
    #[serde(default)]
    hidden: bool,
}

pub(super) fn groups<'de, D: Deserializer<'de>, N: Deserialize<'de> + NodeNames>(
    de: D,
) -> Result<BTreeMap<String, Proxy<N>>, D::Error> {
    struct Groups<N>(std::marker::PhantomData<N>);
    impl<'de, N: Deserialize<'de> + NodeNames> Visitor<'de> for Groups<N> {
        type Value = BTreeMap<String, Proxy<N>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a proxy map")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut out = BTreeMap::<String, Proxy<N>>::new();
            while let Some(Text(name)) = map.next_key::<Text<'de>>()? {
                let mut p = map.next_value::<Entry<'de, N>>()?;
                // Validate even discarded records. A later duplicate that ceases
                // to be a group must also remove any previously retained entry.
                if p.all.is_none() || (p.hidden && name != "GLOBAL") {
                    out.remove(name.as_ref());
                    continue;
                }
                if let Some(nodes) = &mut p.all {
                    nodes.share(out.values().take(8).filter_map(|p| p.all.as_ref()));
                }
                out.insert(
                    name.into_owned(),
                    Proxy {
                        kind: p.kind.into_owned(),
                        all: p.all,
                        now: p.now.map(|Text(s)| s.into_owned()),
                        hidden: p.hidden,
                    },
                );
            }
            Ok(out)
        }
    }
    N::in_map(|| de.deserialize_map(Groups(std::marker::PhantomData)))
}

pub(super) fn mode(bytes: Vec<u8>) -> Result<String> {
    #[derive(Deserialize)]
    struct Config<'a> {
        #[serde(borrow)]
        mode: Cow<'a, str>,
    }
    let config: Config<'_> =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("内核返回的数据格式异常"))?;
    mode_name(&config.mode)
}

#[cfg(test)]
mod tests {
    use super::super::ProxyList;
    use super::*;

    #[test]
    fn ordinary_fields_borrow_and_escapes_decode() {
        let p: Entry<'_> = serde_json::from_slice(br#"{"type":"SS","now":"x"}"#).unwrap();
        assert!(matches!(p.kind, Cow::Borrowed("SS")));
        assert!(matches!(p.now, Some(Text(Cow::Borrowed("x")))));
        let list: ProxyList = serde_json::from_slice(
            br#"{"proxies":{
          "GLOBAL":{"type":"Selector","hidden":true,"all":["Z","A","Z"]},
          "A":{"type":"Selector","all":[],"now":null},
          "\u005a":{"type":"\u0055RLTest","all":["\u8282"],"now":"\u8282"},
          "B":{"type":"Selector","all":[]}, "B":{"type":"SS","all":null},
          "C":{"type":"Director","all":[]}, "C":{"type":"SS","hidden":true,"all":[]},
          "D":{"type":"SS","history":[{"irrelevant":true}]}
        }}"#,
        )
        .unwrap();
        assert_eq!(list.proxies.len(), 3);
        let g = list.into_groups();
        assert_eq!(g.len(), 2);
        assert_eq!((&*g[0].name, &*g[1].name), ("A", "Z"));
        assert!(g[0].now.is_empty() && g[1].selectable);
        assert_eq!(g[1].nodes, ["节"]);
        assert_eq!(g[1].now, "节");
        for bad in [
            r#"{"proxies":{"ignored":{"hidden":true}}}"#,
            r#"{"proxies":{"ignored":{"type":"SS","now":7}}}"#,
        ] {
            assert!(serde_json::from_str::<ProxyList>(bad).is_err());
        }
    }

    #[test]
    fn mode_preserves_errors_and_escapes() {
        assert_eq!(mode(br#"{"mode":"R\u0075Le"}"#.to_vec()).unwrap(), "rule");
        assert_eq!(
            mode(br#"{"mode":"bad"}"#.to_vec()).unwrap_err().to_string(),
            "内核模式无效"
        );
        for bytes in [r#"{}"#, r#"{"mode":null}"#, r#"{"mode":"rule"}x"#] {
            assert_eq!(
                mode(bytes.as_bytes().to_vec()).unwrap_err().to_string(),
                "内核返回的数据格式异常"
            );
        }
    }
}
