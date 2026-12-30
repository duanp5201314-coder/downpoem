#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Schedule {
    pub minutes: u32,
    pub last_attempt: u64,
    pub pending: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    local_file: bool,
    pub received: u64,
    pub failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adjusted_update: Option<u64>,
}

const MIN_MINUTES: u32 = 15;
const MAX_MINUTES: u32 = 7 * 24 * 60;

fn interval(minutes: u32) -> u32 {
    match minutes {
        0 => 0,
        n => n.clamp(MIN_MINUTES, MAX_MINUTES),
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub(crate) fn same_content(a: &str, b: &str) -> bool {
    a.trim_start_matches('\u{feff}')
        .lines()
        .eq(b.trim_start_matches('\u{feff}').lines())
}

impl Schedule {
    pub(crate) fn is_file_review(&self) -> bool {
        self.local_file && self.pending.is_some()
    }

    pub(crate) fn stage_file(&mut self, yaml: String, now: u64) -> bool {
        if self.minutes != 0 || self.pending.is_some() || yaml.trim().is_empty() {
            return false;
        }
        self.pending = Some(yaml);
        self.local_file = true;
        self.received = now;
        true
    }

    /// 返回下次允许检查的 Unix 秒数。已到期的时间不随轮询向后移动。
    pub fn due_at(&mut self, updated: u64, now: u64) -> Option<u64> {
        if self.minutes == 0 || self.pending.is_some() {
            return None;
        }
        // Rebase once on clock rollback. Don't rewrite the timestamp shown to
        // the user, and don't keep pushing the deadline ahead on each poll.
        if self.adjusted_update != Some(updated) {
            self.adjusted_update = None;
            if updated > now {
                self.adjusted_update = Some(updated);
                self.last_attempt = now;
            }
        }
        let updated = if self.adjusted_update.is_some() {
            0
        } else {
            updated
        };
        self.last_attempt = self.last_attempt.min(now);
        let mut minutes = interval(self.minutes);
        if self.failed && self.last_attempt >= updated {
            minutes = (minutes * 2).min(MAX_MINUTES);
        }
        let anchor = updated.max(self.last_attempt);
        anchor.checked_add(u64::from(minutes) * 60)
    }

    pub fn set_minutes(&mut self, minutes: u32, now: u64) {
        let minutes = interval(minutes);
        if minutes != self.minutes {
            self.minutes = minutes;
            self.last_attempt = now;
            self.failed = false;
        }
    }

    /// 定时开关只控制发起检查。手动或已在途的检查同样可以产生待审版本。
    pub fn finish(&mut self, now: u64, base: &str, result: Option<String>) -> bool {
        if self.pending.is_some() {
            return false;
        }
        self.last_attempt = now;
        self.received = 0;
        let Some(candidate) = result else {
            self.failed = true;
            return false;
        };
        let content = candidate.trim_start_matches('\u{feff}');
        self.failed = content.trim().is_empty();
        if self.failed || same_content(base, &candidate) {
            return false;
        }
        self.local_file = false;
        self.pending = Some(candidate);
        self.received = now;
        true
    }

    /// 接受或忽略后保留检查时间，避免马上再次获取。
    pub fn clear(&mut self) {
        self.pending = None;
        self.local_file = false;
        self.received = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_limits_and_editing() {
        let mut s = Schedule::default();
        assert_eq!(s.due_at(0, 100), None);
        s.set_minutes(1, 100);
        assert_eq!(s.minutes, 15);
        s.set_minutes(15, 150);
        assert_eq!(s.due_at(10, 1_001), Some(1_000));
        assert_eq!(s.due_at(200, 1_001), Some(1_100));
        s.set_minutes(u32::MAX, 200);
        assert_eq!(s.due_at(100, 200), Some(605_000));
        s.set_minutes(0, 300);
        assert_eq!(s.due_at(100, 400), None);
    }

    #[test]
    fn failure_backs_off_until_success() {
        let mut s = Schedule::default();
        s.set_minutes(15, 100);
        assert!(!s.finish(1_000, "a", None));
        assert!(s.failed);
        assert_eq!(s.due_at(100, 1_000), Some(2_800));
        assert!(!s.finish(2_800, "a", Some("  ".into())));
        assert!(s.failed);
        assert!(!s.finish(4_600, "a\nb", Some("\u{feff}a\r\nb\r\n".into())));
        assert!(!s.failed);
        assert_eq!(s.due_at(100, 4_600), Some(5_500));
    }

    #[test]
    fn pending_survives_late_results_and_pausing() {
        let mut s = Schedule::default();
        s.set_minutes(15, 100);
        assert!(s.finish(1_000, "a", Some("b".into())));
        assert_eq!(s.due_at(100, 2_000), None);
        assert!(!s.finish(2_000, "a", Some("c".into())));
        s.set_minutes(0, 2_100);
        assert_eq!(s.pending.as_deref(), Some("b"));
        assert_eq!(s.received, 1_000);
        s.set_minutes(15, 2_200);
        s.clear();
        assert!(s.pending.is_none());
        assert_eq!(s.received, 0);
        assert_eq!(s.due_at(100, 2_200), Some(3_100));
    }

    #[test]
    fn rollback_and_out_of_range_stored_values_cannot_trigger_a_loop() {
        let mut s = Schedule {
            minutes: 1,
            last_attempt: 5_000,
            ..Schedule::default()
        };
        assert_eq!(s.due_at(100, 2_000), Some(2_900));
        assert_eq!(s.due_at(100, 2_900), Some(2_900));
        assert_eq!(s.due_at(100, 5_900), Some(2_900));
        assert_eq!(s.due_at(25_000, 3_000), Some(3_900));
        assert_eq!(s.due_at(25_000, 3_900), Some(3_900));
        s.finish(3_900, "x", Some("x".into()));
        assert_eq!(s.due_at(25_000, 4_800), Some(4_800));
        assert_eq!(s.due_at(u64::MAX, u64::MAX), None);
    }
}
