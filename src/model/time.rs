//! Time handling without external crates.
//!
//! All timestamps in the model are Unix seconds (UTC). AD uses
//! - FILETIME (100 ns since 1601-01-01) for pwdLastSet, lastLogonTimestamp, ...
//! - negative 100 ns intervals for maxPwdAge, lockoutDuration, ...
//! - GeneralizedTime ("20230115083012.0Z") for whenCreated.

use serde::{Deserialize, Serialize};

pub const SECS_PER_DAY: i64 = 86_400;
const FILETIME_TICKS_PER_SEC: i64 = 10_000_000;
const FILETIME_UNIX_EPOCH_DIFF_SECS: i64 = 11_644_473_600;

/// FILETIME → Unix seconds. 0 and i64::MAX mean "never" in AD.
pub fn filetime_to_unix(ft: i64) -> Option<i64> {
    if ft <= 0 || ft == i64::MAX {
        return None;
    }
    Some(ft / FILETIME_TICKS_PER_SEC - FILETIME_UNIX_EPOCH_DIFF_SECS)
}

/// Duration as stored in AD interval attributes (maxPwdAge etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdInterval {
    /// 0x8000000000000000: unlimited / never.
    Never,
    Seconds(u64),
}

impl AdInterval {
    /// Raw values are negative (relative time). `i64::MIN` = never.
    /// Zero is returned as `Seconds(0)`; its meaning depends on the attribute.
    pub fn from_raw(raw: i64) -> Self {
        if raw == i64::MIN {
            return AdInterval::Never;
        }
        AdInterval::Seconds(raw.unsigned_abs() / FILETIME_TICKS_PER_SEC.unsigned_abs())
    }

    pub fn days(self) -> Option<u64> {
        match self {
            AdInterval::Never => None,
            AdInterval::Seconds(s) => Some(s / SECS_PER_DAY.unsigned_abs()),
        }
    }

    pub fn minutes(self) -> Option<u64> {
        match self {
            AdInterval::Never => None,
            AdInterval::Seconds(s) => Some(s / 60),
        }
    }
}

/// Parses GeneralizedTime as returned by AD ("YYYYMMDDHHMMSS.0Z").
pub fn parse_generalized_time(s: &str) -> Option<i64> {
    let digits = s.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |r: std::ops::Range<usize>| digits.get(r).and_then(|p| p.parse::<u32>().ok());
    let year = i64::from(num(0..4)?);
    let (month, day) = (num(4..6)?, num(6..8)?);
    let (hour, min, sec) = (num(8..10)?, num(10..12)?, num(12..14)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * SECS_PER_DAY + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: (year, month, day).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    // d in 1..=31, m in 1..=12 by construction.
    (year, u32::try_from(m).unwrap_or(1), u32::try_from(d).unwrap_or(1))
}

/// "YYYY-MM-DD" (UTC).
pub fn format_date(unix: i64) -> String {
    let (y, m, d) = civil_from_days(unix.div_euclid(SECS_PER_DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

/// "YYYY-MM-DD HH:MM UTC".
pub fn format_datetime(unix: i64) -> String {
    let secs = unix.rem_euclid(SECS_PER_DAY);
    format!(
        "{} {:02}:{:02} UTC",
        format_date(unix),
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Whole days between two Unix timestamps (`later - earlier`, floored).
pub fn days_between(earlier: i64, later: i64) -> i64 {
    (later - earlier).div_euclid(SECS_PER_DAY)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion() {
        // 2022-06-18 04:26:40 UTC
        assert_eq!(filetime_to_unix(133_000_000_000_000_000), Some(1_655_526_400));
        assert_eq!(format_datetime(1_655_526_400), "2022-06-18 04:26 UTC");
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(i64::MAX), None);
        assert_eq!(filetime_to_unix(-1), None);
    }

    #[test]
    fn interval_conversion() {
        // 42 days = default maxPwdAge
        let i = AdInterval::from_raw(-36_288_000_000_000);
        assert_eq!(i, AdInterval::Seconds(3_628_800));
        assert_eq!(i.days(), Some(42));
        assert_eq!(AdInterval::from_raw(i64::MIN), AdInterval::Never);
        assert_eq!(AdInterval::from_raw(0), AdInterval::Seconds(0));
        // 30 minutes lockout
        assert_eq!(AdInterval::from_raw(-18_000_000_000).minutes(), Some(30));
    }

    #[test]
    fn generalized_time() {
        assert_eq!(parse_generalized_time("20230115083012.0Z"), Some(1_673_771_412));
        assert_eq!(parse_generalized_time("19700101000000.0Z"), Some(0));
        assert_eq!(parse_generalized_time("2023011508"), None);
        assert_eq!(parse_generalized_time("20231315083012.0Z"), None);
        assert_eq!(parse_generalized_time("2023x115083012.0Z"), None);
    }

    #[test]
    fn civil_roundtrip() {
        for days in [-1_000_000, -1, 0, 1, 11_016, 19_372, 20_819, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(format_date(-1), "1969-12-31");
    }

    #[test]
    fn days_between_floor() {
        assert_eq!(days_between(0, SECS_PER_DAY * 90), 90);
        assert_eq!(days_between(0, SECS_PER_DAY * 90 - 1), 89);
    }
}
