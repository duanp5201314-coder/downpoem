//! Batch tests are user-initiated, foreground-only, and share the same
//! one-request protocol as a single node test. No polling thread or timer
//! exists while idle, minimized to tray, or on another page.
use crate::{api::Group, app::River, worker::Command};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

pub struct Batch {
    pub group: String,
    queue: VecDeque<String>,
    total: usize,
    completed: usize,
    success: usize,
    next: Instant,
}

impl Batch {
    pub fn filtered(group: &str, visible: &[&String], groups: &[Group]) -> Self {
        let mut skip: HashSet<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        skip.extend([
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
            "GLOBAL",
            "COMPATIBLE",
            "BLOCK",
        ]);
        let queue: VecDeque<String> = visible
            .iter()
            .filter_map(|name| {
                if name.is_empty() || !skip.insert(name.as_str()) {
                    None
                } else {
                    Some((*name).clone())
                }
            })
            .collect();
        Self {
            group: group.to_owned(),
            total: queue.len(),
            queue,
            completed: 0,
            success: 0,
            next: Instant::now(),
        }
    }
    pub fn len(&self) -> usize {
        self.total
    }
    pub fn progress(&self) -> String {
        format!("{}/{} · 取消", self.completed, self.total)
    }
    fn complete(&mut self, ok: bool, now: Instant) {
        self.completed += 1;
        self.success += usize::from(ok);
        self.next = now + Duration::from_millis(250);
    }
}

fn rank(delay: Option<&Option<u64>>) -> (u8, u64) {
    match delay {
        Some(Some(ms)) => (0, *ms),
        None => (1, 0),
        Some(None) => (2, 0),
    }
}

/// The unfiltered subscription order borrows the original slice directly.
/// For a filtered or ranked list, keep indices into the current group only.
#[derive(Default)]
pub(crate) struct NodeOrder {
    slot: Option<usize>,
    query: String,
    ranked: bool,
    indices: Vec<usize>,
}

pub(crate) struct VisibleNodes<'a> {
    nodes: &'a [String],
    order: Option<&'a [usize]>,
}
impl<'a> VisibleNodes<'a> {
    pub(crate) fn len(&self) -> usize {
        self.order.map_or(self.nodes.len(), |v| v.len())
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub(crate) fn get(&self, row: usize) -> Option<&'a String> {
        let source = match self.order {
            Some(indices) => *indices.get(row)?,
            None => row,
        };
        self.nodes.get(source)
    }
}
impl NodeOrder {
    pub(crate) fn release(&mut self) {
        *self = Self::default();
    }
    /// Before replacing a group snapshot, compare the cached source exactly.
    /// A new 'now' selection alone cannot change the subscription order.
    pub(crate) fn replacing(&mut self, old: &[Group], new: &[Group]) {
        if let Some(slot) = self.slot {
            if !matches!((old.get(slot), new.get(slot)),
                (Some(a), Some(b)) if a.name == b.name && a.nodes == b.nodes)
            {
                self.release();
            }
        }
    }
    fn delay_changed(&mut self) {
        if self.ranked {
            self.slot = None;
        }
    }
    pub(crate) fn visible<'a>(
        &'a mut self,
        slot: usize,
        nodes: &'a [String],
        query: &str,
        by_latency: bool,
        delays: &HashMap<String, Option<u64>>,
    ) -> VisibleNodes<'a> {
        let ranked = by_latency && !delays.is_empty();
        if !ranked && query.is_empty() {
            if self.indices.capacity() > 0 || self.slot.is_some() {
                self.release();
            }
            return VisibleNodes { nodes, order: None };
        }
        if self.slot != Some(slot) || self.query != query || self.ranked != ranked {
            let needle = query.to_lowercase();
            if self.slot != Some(slot) && self.indices.capacity() > nodes.len().saturating_mul(2) {
                self.indices = Vec::new();
            } else {
                self.indices.clear();
            }
            if needle.is_empty() {
                self.indices.extend(0..nodes.len());
            } else {
                self.indices.extend(
                    nodes
                        .iter()
                        .enumerate()
                        .filter_map(|(i, name)| name.to_lowercase().contains(&needle).then_some(i)),
                );
            }
            // The source position is the final tie-breaker, so an in-place
            // sort preserves subscription order even for failures or ties.
            if ranked {
                self.indices
                    .sort_unstable_by_key(|&i| (rank(delays.get(&nodes[i])), i));
            }
            self.slot = Some(slot);
            self.query.clear();
            self.query.push_str(query);
            self.ranked = ranked;
        }
        VisibleNodes {
            nodes,
            order: Some(&self.indices),
        }
    }
}

impl River {
    pub(crate) fn probe(&mut self, name: String) {
        if self.busy
            || !self.running
            || self.measuring.is_some()
            || self.group_measuring.is_some()
            || self.park
        {
            return;
        }
        self.probe_id = self.probe_id.wrapping_add(1);
        let url = self.lib.effective_latency_url().to_owned();
        let timeout_ms = self.lib.effective_latency_timeout();
        self.command(Command::Delay {
            node: name.clone(),
            id: self.probe_id,
            url,
            timeout_ms,
        });
        if self.busy {
            self.measuring = Some(name)
        } else {
            self.batch = None;
        }
    }
    pub(crate) fn probe_group(&mut self, group: String) {
        if self.busy
            || !self.running
            || self.tun
            || self.measuring.is_some()
            || self.group_measuring.is_some()
            || self.batch.is_some()
            || self.park
        {
            return;
        }
        self.probe_id = self.probe_id.wrapping_add(1);
        let url = self.lib.effective_latency_url().to_owned();
        let timeout_ms = self.lib.effective_latency_timeout();
        self.command(Command::GroupDelay {
            group: group.clone(),
            id: self.probe_id,
            url,
            timeout_ms,
        });
        if self.busy {
            self.group_measuring = Some(group);
        }
    }
    pub(crate) fn group_probe_done(
        &mut self,
        group: String,
        id: u64,
        result: Result<std::collections::BTreeMap<String, u64>, String>,
    ) {
        if id != self.probe_id || self.group_measuring.as_ref() != Some(&group) {
            return;
        }
        self.group_measuring = None;
        if self.park || !self.running {
            return;
        }
        match result {
            Ok(map) => {
                let mut ok = 0usize;
                let mut changed = false;
                if let Some(g) = self.groups.iter().find(|g| g.name == group) {
                    for node in &g.nodes {
                        if matches!(
                            node.as_str(),
                            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "GLOBAL" | "COMPATIBLE"
                        ) || self.groups.iter().any(|other| other.name == *node)
                        {
                            continue;
                        }
                        let val = map.get(node).copied().filter(|&ms| ms > 0);
                        if val.is_some() {
                            ok += 1;
                        }
                        if self.delays.insert(node.clone(), val) != Some(val) {
                            changed = true;
                        }
                    }
                }
                for (name, ms) in map {
                    if ms > 0 {
                        if self.delays.insert(name, Some(ms)) != Some(Some(ms)) {
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.node_order.delay_changed();
                }
                self.note(format!("分组并发测速完成，{ok} 个节点可达"), false);
            }
            Err(e) => self.note(format!("分组并发测速失败：{e}"), true),
        }
    }
    pub(crate) fn probe_done(&mut self, name: String, id: u64, d: Option<u64>) {
        if id != self.probe_id || self.measuring.as_ref() != Some(&name) {
            return;
        }
        self.measuring = None;
        if self.park || !self.running {
            return;
        }
        if self.delays.insert(name, d) != Some(d) {
            self.node_order.delay_changed();
        }
        if let Some(batch) = self.batch.as_mut() {
            batch.complete(d.is_some(), Instant::now());
            if batch.queue.is_empty() {
                let note = format!(
                    "测试完成，{} 个成功，{} 个失败",
                    batch.success,
                    batch.total - batch.success
                );
                self.batch = None;
                self.note(note, false);
            }
        }
    }
    pub(crate) fn advance_probes(&mut self, ctx: &egui::Context) {
        let Some(batch) = self.batch.as_mut() else {
            return;
        };
        if !self.running
            || self.park
            || self.page != crate::app::Page::Nodes
            || self
                .groups
                .get(self.group)
                .is_none_or(|g| g.name != batch.group)
        {
            self.batch = None;
            return;
        }
        if self.measuring.is_some() || self.busy || self.dialog.is_some() {
            return;
        }
        let now = Instant::now();
        if batch.next > now {
            ctx.request_repaint_after(batch.next - now);
            return;
        }
        if let Some(node) = batch.queue.pop_front() {
            self.probe(node)
        } else {
            self.batch = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_queue_excludes_controls_groups_and_repeats() {
        let group = Group {
            name: "策略".into(),
            kind: "Selector".into(),
            now: "DIRECT".into(),
            nodes: vec![],
            selectable: true,
        };
        let items = [
            "策略",
            "DIRECT",
            "A",
            "A",
            "B",
            "REJECT",
            "REJECT-DROP",
            "GLOBAL",
            "PASS",
            "",
        ]
        .map(String::from);
        let visible = items.iter().collect::<Vec<_>>();
        let mut batch = Batch::filtered("策略", &visible, &[group]);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.queue.pop_front().unwrap(), "A");
        let now = Instant::now();
        batch.complete(true, now);
        assert_eq!(batch.next - now, Duration::from_millis(250));
        assert_eq!(batch.success, 1);
        assert_eq!(batch.queue.pop_front().unwrap(), "B");
        batch.complete(false, now);
        assert_eq!(batch.completed, 2);
        assert_eq!(batch.success, 1);
    }
    #[test]
    fn order_delay_ties_untested_then_failed() {
        let items = ["err", "tie1", "none", "slow", "tie2", "fast"].map(String::from);
        let delays = HashMap::from([
            ("tie1".into(), Some(42)),
            ("tie2".into(), Some(42)),
            ("slow".into(), Some(99)),
            ("fast".into(), Some(8)),
            ("err".into(), None),
        ]);
        let mut cache = NodeOrder::default();
        let visible = cache.visible(0, &items, "", true, &delays);
        assert_eq!(
            (0..visible.len())
                .map(|i| visible.get(i).unwrap().as_str())
                .collect::<Vec<_>>(),
            ["fast", "tie1", "tie2", "slow", "none", "err"]
        );
    }
    #[test]
    fn cached_positions_follow_edits_without_copying_unfiltered_lists() {
        let old = [Group {
            name: "sample".into(),
            nodes: vec!["alpha".into(), "beta".into(), "gamma".into()],
            now: "alpha".into(),
            kind: "Selector".into(),
            selectable: true,
        }];
        let mut new = old.clone();
        let mut cache = NodeOrder::default();
        let mut delays = HashMap::new();
        let nodes = &old[0].nodes;
        let plain = cache.visible(0, nodes, "", true, &delays);
        assert!(plain.order.is_none());
        assert!(plain.get(3).is_none());
        let matches = cache.visible(0, nodes, "ET", false, &delays);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches.get(0), nodes.get(1));
        delays.insert("gamma".into(), Some(7));
        cache.delay_changed();
        assert_eq!(
            cache.visible(0, nodes, "", true, &delays).get(0),
            nodes.get(2)
        );
        new[0].now = "beta".into();
        cache.replacing(&old, &new);
        assert_eq!(cache.slot, Some(0));
        new[0].nodes.swap(0, 2);
        cache.replacing(&old, &new);
        assert_eq!(cache.slot, None);
        let updated = &new[0].nodes;
        assert_eq!(
            cache.visible(0, updated, "", true, &delays).get(0),
            updated.first()
        );
        delays.insert("alpha".into(), Some(2));
        cache.delay_changed();
        assert_eq!(
            cache.visible(0, updated, "", true, &delays).get(0),
            updated.last()
        );
        assert_eq!(
            cache.visible(1, nodes, "mm", true, &delays).get(0),
            nodes.get(2)
        );
        cache.replacing(&new, &[]);
        assert!(cache.indices.is_empty() && cache.slot.is_none());
    }
}
