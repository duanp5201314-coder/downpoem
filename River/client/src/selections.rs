//! Preferences belong to one River profile. Never infer choices for automatic groups.
use crate::api::Group;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const MAX_COUNT: usize = 96;
const MAX_NAME: usize = 512;
const START_BUDGET: Duration = Duration::from_secs(3);

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
#[serde(transparent)]
pub(crate) struct Choices(BTreeMap<String, String>);

fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_NAME && !s.chars().any(char::is_control)
}

fn manual<'a>(groups: &'a [Group], name: &str, node: &str) -> Option<&'a Group> {
    if !valid(name) || !valid(node) || name == node {
        return None;
    }
    let mut matches = groups.iter().filter(|g| g.name == name);
    let g = matches.next()?;
    if matches.next().is_some()
        || !g.selectable
        || !g.kind.eq_ignore_ascii_case("selector")
        || g.nodes.iter().filter(|s| s.as_str() == node).count() != 1
    {
        return None;
    }
    Some(g)
}

impl Choices {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn sane(&self) -> bool {
        self.len() <= MAX_COUNT && self.0.iter().all(|(k, v)| valid(k) && valid(v) && k != v)
    }
    pub(crate) fn import(rows: &serde_yaml::Value) -> Self {
        let mut result = Self::default();
        let Some(rows) = rows.as_sequence() else {
            return result;
        };
        if rows.len() > MAX_COUNT {
            return result;
        }
        let mut seen = BTreeSet::new();
        for row in rows {
            let Some(g) = row
                .get("name")
                .and_then(|s| s.as_str())
                .filter(|s| valid(s))
            else {
                continue;
            };
            if !seen.insert(g) {
                result.0.remove(g);
                continue;
            }
            if let Some(node) = row
                .get("now")
                .and_then(|s| s.as_str())
                .filter(|s| valid(s) && *s != g)
            {
                result.0.insert(g.into(), node.into());
            }
        }
        result
    }
    pub(crate) fn has(&self, g: &str, n: &str) -> bool {
        self.0.get(g).is_some_and(|s| s == n)
    }
    pub(crate) fn remember(&mut self, g: String, n: String) -> bool {
        if !valid(&g)
            || !valid(&n)
            || g == n
            || (!self.0.contains_key(&g) && self.len() >= MAX_COUNT)
        {
            return false;
        }
        self.0.insert(g, n);
        true
    }
    pub(crate) fn confirmed(groups: &[Group], g: &str, n: &str) -> bool {
        manual(groups, g, n).is_some_and(|item| item.now == n)
    }
    /// Validate against the live group list from this exact new session. Never
    /// replay a command following a failed response. Stop scheduling if slow.
    pub(crate) fn apply(
        &self,
        groups: &[Group],
        mut select: impl FnMut(&str, &str) -> bool,
    ) -> Applied {
        let started = Instant::now();
        let mut result = Applied::default();
        if !self.sane() {
            result.skipped = self.len();
            return result;
        }
        let mut failed = false;
        for (g, n) in &self.0 {
            let Some(actual) = manual(groups, g, n) else {
                result.skipped += 1;
                continue;
            };
            if actual.now == *n {
                continue;
            }
            if failed || started.elapsed() >= START_BUDGET {
                result.skipped += 1;
                continue;
            }
            if select(g, n) {
                result.changed += 1
            } else {
                failed = true;
                result.skipped += 1
            }
        }
        result
    }
}

#[derive(Default, Debug, PartialEq)]
pub(crate) struct Applied {
    pub changed: usize,
    pub skipped: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn group(g: &str, now: &str) -> Group {
        Group {
            name: g.into(),
            kind: "Selector".into(),
            selectable: true,
            now: now.into(),
            nodes: vec!["A".into(), "B".into()],
        }
    }
    #[test]
    fn verge_import_skips_ambiguous_rows_and_invalid_types() {
        let data=serde_yaml::from_str("[{name: main, now: A},{name: bad, now: AB},{name: bad, now: CD},{name: bad, now: EF},{name: missing},{name: nope, now: 1},null,{name: same, now: same}]").unwrap();
        let m = Choices::import(&data);
        assert_eq!(m.len(), 1);
        assert!(m.has("main", "A"));
        assert!(Choices::import(&serde_yaml::Value::Null).is_empty());
        let too_many = serde_yaml::Value::Sequence(vec![data; MAX_COUNT + 1]);
        assert!(Choices::import(&too_many).is_empty());
    }
    #[test]
    fn fresh_group_checked_and_only_manual_selection_confirmed() {
        let mut choices = Choices::default();
        assert!(choices.remember("Main".into(), "B".into()));
        let group1 = group("Main", "A");
        let mut sent = 0;
        let applied = choices.apply(std::slice::from_ref(&group1), |g, n| {
            sent += 1;
            assert_eq!((g, n), ("Main", "B"));
            true
        });
        assert_eq!(sent, 1);
        assert_eq!(
            applied,
            Applied {
                changed: 1,
                skipped: 0
            }
        );
        assert_eq!(
            choices.apply(&[group("Main", "B")], |_, _| panic!()),
            Applied::default()
        );
        assert!(Choices::confirmed(&[group("Main", "B")], "Main", "B"));
        assert!(!Choices::confirmed(&[group("Main", "A")], "Main", "B"));
        assert!(!Choices::confirmed(&[group1.clone(), group1], "Main", "B"));
        for kind in ["URLTest", "LoadBalance", "Fallback", "Relay"] {
            let mut g = group("Main", "B");
            g.kind = kind.into();
            assert_eq!(choices.apply(&[g], |_, _| panic!()).skipped, 1);
        }
        let mut g = group("Main", "A");
        g.nodes.pop();
        assert_eq!(choices.apply(&[g], |_, _| panic!()).skipped, 1);
    }
    #[test]
    fn independent_choices_are_bounded_and_errors_are_not_replayed() {
        let mut a = Choices::default();
        let mut b = Choices::default();
        for k in ["a", "b", "c"] {
            assert!(a.remember(k.into(), "A".into()));
        }
        assert!(b.remember("a".into(), "B".into()));
        assert!(a.has("a", "A") && b.has("a", "B"));
        let mut calls = 0;
        let r = a.apply(
            &[group("a", "B"), group("b", "B"), group("c", "B")],
            |_, _| {
                calls += 1;
                false
            },
        );
        assert_eq!((r.changed, r.skipped, calls), (0, 3, 1));
        assert!(!b.remember("\n".into(), "B".into()));
        assert!(!b.remember("a".into(), "x".repeat(MAX_NAME + 1)));
        assert_eq!(
            serde_json::from_slice::<Choices>(&serde_json::to_vec(&a).unwrap()).unwrap(),
            a
        );
    }
}
