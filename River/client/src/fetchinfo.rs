use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

// Unix seconds up to and including 9999-12-31 UTC. Millisecond timestamps
// and sentinel values outside the supported calendar must not wrap.
const LAST_SECOND: u64 = 253_402_300_799;

pub fn parse(raw: &str) -> Option<Usage> {
    if raw.len() > 8192 || raw.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return None;
    }
    let raw = match raw.split_once(':') {
        Some((key, value)) if key.trim().eq_ignore_ascii_case("subscription-userinfo") => value,
        _ => raw,
    };
    let mut usage = Usage::default();
    for field in raw.split([';', ',']) {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(n) = value.parse::<u64>() else {
            continue;
        };
        // Keep the first valid value if a proxy has joined duplicate headers.
        if key.eq_ignore_ascii_case("upload") {
            usage.upload.get_or_insert(n);
        } else if key.eq_ignore_ascii_case("download") {
            usage.download.get_or_insert(n);
        } else if key.eq_ignore_ascii_case("total") {
            usage.total.get_or_insert(n);
        } else if key.eq_ignore_ascii_case("expire") && n <= LAST_SECOND {
            usage.expire.get_or_insert(n);
        }
    }
    (usage != Usage::default()).then_some(usage)
}

fn bytes(n: u128) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut scale = 1;
    let mut unit = 0;
    while unit + 1 < UNITS.len() && n >= scale * 1024 {
        scale *= 1024;
        unit += 1;
    }
    // Input is at most the sum of two u64 counters.
    let rounded = (n * 100 + scale / 2) / scale;
    let whole = rounded / 100;
    let fraction = rounded % 100;
    let label = UNITS[unit];
    match fraction {
        0 => format!("{whole} {label}"),
        f if f % 10 == 0 => format!("{whole}.{} {label}", f / 10),
        f => format!("{whole}.{f:02} {label}"),
    }
}

fn utc_date(seconds: u64) -> Option<String> {
    if !(1..=LAST_SECOND).contains(&seconds) {
        return None;
    }
    fn before_year(year: u64) -> u64 {
        let y = year - 1;
        365 * y + y / 4 - y / 100 + y / 400
    }
    let day = before_year(1970) + seconds / 86_400;
    let (mut year, mut end) = (1970, 10_000);
    while year + 1 < end {
        let mid = (year + end) / 2;
        if before_year(mid) <= day {
            year = mid;
        } else {
            end = mid;
        }
    }
    let mut ordinal = day - before_year(year) + 1;
    let feb = if before_year(year + 1) - before_year(year) == 366 {
        29
    } else {
        28
    };
    let months = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (i, days) in months.into_iter().enumerate() {
        if ordinal <= days {
            return Some(format!("{year}-{:02}-{ordinal:02}", i + 1));
        }
        ordinal -= days;
    }
    None
}

pub fn display(u: &Usage) -> String {
    // A missing counter is unknown. Providers also differ on whether a zero
    // quota or expiry represents an unlimited plan.
    let used = u.upload.zip(u.download).map(|(a, b)| a as u128 + b as u128);
    let traffic = match (u.total, used) {
        (Some(0), _) => "剩余流量未知（总量标为 0）".to_owned(),
        (Some(total), Some(used)) => {
            let total = total as u128;
            format!(
                "剩余 {} / {}",
                bytes(total.saturating_sub(used)),
                bytes(total)
            )
        }
        (Some(total), None) => format!("剩余流量未知（总量 {}）", bytes(total as u128)),
        (None, Some(used)) => format!("已用 {}（总量未知）", bytes(used)),
        (None, None) => "剩余流量未知".to_owned(),
    };
    match u.expire.and_then(utc_date) {
        Some(date) => format!("{traffic} · 到期 {date}（UTC）"),
        None => format!("{traffic} · 到期日未知"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_headers_and_formats_remaining_bytes() {
        let u = parse(
            "Subscription-Userinfo: Upload = 512;\tdownload=1024; total=3072, EXPIRE=1709164800;",
        )
        .unwrap();
        assert_eq!(display(&u), "剩余 1.5 KiB / 3 KiB · 到期 2024-02-29（UTC）");
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1024 * 1024 * 1024), "1 GiB");
        assert_eq!(bytes(1035), "1.01 KiB");
    }

    #[test]
    fn ignores_malformed_values_and_unknown_fields() {
        for raw in [
            "",
            "upload=-1; download=+1; total=1.5; expire=none",
            "download=18446744073709551616; expire=1709164800000",
            "ignored=10; total=; upload=１２",
            "total=1\r\ndownload=2",
            "upload=2\0",
        ] {
            assert!(parse(raw).is_none());
        }
        assert!(parse(&format!("total=8;{}", "x".repeat(8192))).is_none());
        let u = parse("upload=bad; upload=8; upload=9; other=untrusted; download=3").unwrap();
        assert_eq!((u.upload, u.download, u.total), (Some(8), Some(3), None));
        assert_eq!(display(&u), "已用 11 B（总量未知） · 到期日未知");
    }

    #[test]
    fn handles_partial_metadata_zero_and_counter_overflow() {
        let u: Usage = serde_json::from_str(r#"{"total":512,"upload":0}"#).unwrap();
        assert_eq!(display(&u), "剩余流量未知（总量 512 B） · 到期日未知");
        assert_eq!(parse("total=512;upload=0"), Some(u));
        let zero = parse("total=0;expire=0").unwrap();
        assert_eq!(display(&zero), "剩余流量未知（总量标为 0） · 到期日未知");
        let mut huge = Usage {
            upload: Some(u64::MAX),
            download: Some(u64::MAX),
            total: Some(1024),
            expire: Some(u64::MAX),
        };
        assert_eq!(display(&huge), "剩余 0 B / 1 KiB · 到期日未知");
        huge.total = None;
        assert_eq!(display(&huge), "已用 32 EiB（总量未知） · 到期日未知");
    }

    #[test]
    fn utc_calendar_boundaries() {
        for (timestamp, expected) in [
            (1, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (951_782_400, "2000-02-29"),
            (4_107_542_399, "2100-02-28"),
            (4_107_542_400, "2100-03-01"),
            (LAST_SECOND, "9999-12-31"),
        ] {
            assert_eq!(utc_date(timestamp).as_deref(), Some(expected));
        }
        assert!(utc_date(0).is_none());
        assert!(utc_date(LAST_SECOND + 1).is_none());
    }
}
