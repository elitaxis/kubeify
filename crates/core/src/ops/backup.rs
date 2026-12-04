//! Backup retention (Phase 7): grandfather-father-son selection.
//!
//! A backup is kept when **any** rule keeps it:
//!
//! - `keep_last = n`: the newest `n` backups;
//! - `keep_daily = n`: for each of the newest `n` calendar days that have
//!   backups, the newest backup of that day;
//! - `keep_weekly = n`: the same per ISO week;
//! - `keep_monthly = n`: the same per calendar month.
//!
//! Days, weeks and months are taken in the policy's time zone (the caller
//! supplies the civil date of each backup). Everything else is pruned from
//! every destination. Only successful backups are candidates: failed and
//! running ones are never counted (and never pruned by retention).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Retention rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Retention {
    /// Keep the newest N.
    pub keep_last: u32,
    /// Keep the newest backup per day for N days.
    pub keep_daily: u32,
    /// Keep the newest backup per ISO week for N weeks.
    pub keep_weekly: u32,
    /// Keep the newest backup per month for N months.
    pub keep_monthly: u32,
}

/// Largest value of each rule.
pub const MAX_KEEP: u32 = 1000;

impl Retention {
    /// The rules with each value capped at [`MAX_KEEP`] (values read from
    /// storage or computed elsewhere).
    #[must_use]
    pub fn bounded(self) -> Self {
        Self {
            keep_last: self.keep_last.min(MAX_KEEP),
            keep_daily: self.keep_daily.min(MAX_KEEP),
            keep_weekly: self.keep_weekly.min(MAX_KEEP),
            keep_monthly: self.keep_monthly.min(MAX_KEEP),
        }
    }

    /// Sum of the rules (saturating: never overflows).
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.keep_last
            .saturating_add(self.keep_daily)
            .saturating_add(self.keep_weekly)
            .saturating_add(self.keep_monthly)
    }

    /// Field errors (`(field, message)`).
    #[must_use]
    pub fn validate(&self) -> Vec<(&'static str, &'static str)> {
        let mut e = Vec::new();
        for (f, v) in [
            ("keep_last", self.keep_last),
            ("keep_daily", self.keep_daily),
            ("keep_weekly", self.keep_weekly),
            ("keep_monthly", self.keep_monthly),
        ] {
            if v > MAX_KEEP {
                e.push((f, "at most 1000"));
            }
        }
        if self.total() == 0 {
            e.push((
                "keep_last",
                "keep at least one backup (all retention rules are 0)",
            ));
        }
        e
    }
}

/// A backup's civil date in the policy's time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CivilDate {
    /// Year.
    pub year: i32,
    /// Month (1-12).
    pub month: u8,
    /// Day (1-31).
    pub day: u8,
    /// ISO week-numbering year.
    pub iso_year: i32,
    /// ISO week (1-53).
    pub iso_week: u8,
}

/// Which backups to keep. `items` are `(sort key, civil date)` pairs in any
/// order; a larger sort key is newer (e.g. Unix time). Returns one flag per
/// item (true = keep).
#[must_use]
pub fn select(items: &[(i64, CivilDate)], r: &Retention) -> Vec<bool> {
    let r = &r.bounded();
    let mut order: Vec<usize> = (0..items.len()).collect();
    // Newest first; ties keep input order.
    order.sort_by(|a, b| items[*b].0.cmp(&items[*a].0).then(a.cmp(b)));
    let mut keep = vec![false; items.len()];
    for &i in order.iter().take(r.keep_last as usize) {
        keep[i] = true;
    }
    let mut bucket = |n: u32, key: &dyn Fn(&CivilDate) -> (i32, u32)| {
        let mut seen: HashSet<(i32, u32)> = HashSet::new();
        for &i in &order {
            if seen.len() >= n as usize {
                break;
            }
            if seen.insert(key(&items[i].1)) {
                keep[i] = true;
            }
        }
    };
    bucket(r.keep_daily, &|d| {
        (d.year, u32::from(d.month) * 100 + u32::from(d.day))
    });
    bucket(r.keep_weekly, &|d| (d.iso_year, u32::from(d.iso_week)));
    bucket(r.keep_monthly, &|d| (d.year, u32::from(d.month)));
    keep
}

/// Days since 1970-01-01 → (year, month, day) (proleptic Gregorian).
const fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u8, d as u8)
}

/// (year, month, day) → days since 1970-01-01.
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a Unix timestamp shifted by `offset_seconds` (callers
/// with a time zone database pass the zone's offset at that instant).
#[must_use]
pub fn civil_date(unix: i64, offset_seconds: i32) -> Option<CivilDate> {
    let local = unix.checked_add(i64::from(offset_seconds))?;
    let days = local.div_euclid(86_400);
    let (y, month, day) = civil_from_days(days);
    // ISO weekday: Monday = 1 ... Sunday = 7 (1970-01-01 was a Thursday).
    let wd = (days + 3).rem_euclid(7) + 1;
    // The ISO week belongs to the year of its Thursday.
    let thursday = days - (wd - 1) + 3;
    let (iso_year, _, _) = civil_from_days(thursday);
    let week = (thursday - days_from_civil(iso_year, 1, 1)) / 7 + 1;
    Some(CivilDate {
        year: i32::try_from(y).ok()?,
        month,
        day,
        iso_year: i32::try_from(iso_year).ok()?,
        iso_week: u8::try_from(week).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L7: huge rule values never overflow (validation reports them).
    #[test]
    fn huge_values_do_not_overflow() {
        let r = Retention {
            keep_last: u32::MAX,
            keep_daily: u32::MAX,
            keep_weekly: u32::MAX,
            keep_monthly: u32::MAX,
        };
        assert_eq!(r.total(), u32::MAX);
        let e = r.validate();
        assert_eq!(e.len(), 4, "{e:?}");
        assert_eq!(r.bounded().keep_last, MAX_KEEP);
        let d = CivilDate {
            year: 2026,
            month: 1,
            day: 1,
            iso_year: 2026,
            iso_week: 1,
        };
        assert_eq!(select(&[(1, d), (2, d)], &r), vec![true, true]);
    }

    const DAY: i64 = 86_400;
    /// 2026-12-01 00:00:00 UTC (a Tuesday).
    const T0: i64 = 1_796_083_200;

    fn at(unix: i64) -> (i64, CivilDate) {
        (unix, civil_date(unix, 0).unwrap())
    }

    fn kept(items: &[(i64, CivilDate)], r: Retention) -> Vec<i64> {
        let k = select(items, &r);
        let mut v: Vec<i64> = items
            .iter()
            .zip(k)
            .filter(|(_, k)| *k)
            .map(|(x, _)| (x.0 - T0) / 3600)
            .collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn civil_dates() {
        let d = civil_date(T0, 0).unwrap();
        assert_eq!((d.year, d.month, d.day), (2026, 12, 1));
        assert_eq!((d.iso_year, d.iso_week), (2026, 49));
        // UTC+2 moves 23:00 UTC to the next day.
        let d = civil_date(T0 - 3600, 7200).unwrap();
        assert_eq!(d.day, 1);
        let d = civil_date(T0 - 3600, 0).unwrap();
        assert_eq!((d.month, d.day), (11, 30));
        // 2027-01-01 is in ISO week 53 of 2026.
        let d = civil_date(T0 + 31 * DAY, 0).unwrap();
        assert_eq!((d.iso_year, d.iso_week), (2026, 53));
    }

    #[test]
    fn keep_last_only() {
        let items: Vec<_> = (0..10).map(|h| at(T0 + h * 3600)).collect();
        let r = Retention {
            keep_last: 3,
            ..Retention::default()
        };
        assert_eq!(kept(&items, r), vec![7, 8, 9]);
    }

    #[test]
    fn daily_keeps_newest_of_each_day() {
        // Four backups a day (00, 06, 12, 18) for 5 days, shuffled.
        let mut items: Vec<_> = (0..5)
            .flat_map(|d| (0..4).map(move |q| at(T0 + d * DAY + q * 6 * 3600)))
            .collect();
        items.reverse();
        items.swap(0, 7);
        let r = Retention {
            keep_daily: 3,
            ..Retention::default()
        };
        // Days 2, 3, 4 at 18:00 → hours 66, 90, 114.
        assert_eq!(kept(&items, r), vec![66, 90, 114]);
    }

    #[test]
    fn gfs_union_and_gaps() {
        // One backup a day for 70 days, with a gap (days 60-64 missing).
        let items: Vec<_> = (0..70)
            .filter(|d| !(60..65).contains(d))
            .map(|d| at(T0 + d * DAY + 2 * 3600))
            .collect();
        let r = Retention {
            keep_last: 2,
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 3,
        };
        let k = kept(&items, r);
        let days: Vec<i64> = k.iter().map(|h| h / 24).collect();
        // Daily counts days that have backups: 69..=65 and 59, 58.
        for d in [69, 68, 67, 66, 65, 59, 58] {
            assert!(days.contains(&d), "day {d}: {days:?}");
        }
        // Monthly: the newest backup of February 2027 (day 69), January
        // 2027 (day 59: 60-61 are missing) and December 2026 (day 30).
        assert!(days.contains(&30), "{days:?}");
        // The oldest days are gone.
        assert!(!days.contains(&0));
        assert!(!days.contains(&10));
        // Weekly: 4 distinct ISO weeks of the newest backups.
        let weeks: HashSet<_> = items
            .iter()
            .zip(select(&items, &r))
            .filter(|(_, k)| *k)
            .map(|(x, _)| (x.1.iso_year, x.1.iso_week))
            .collect();
        assert!(weeks.len() >= 4);
    }

    #[test]
    fn nothing_and_validation() {
        assert!(select(&[], &Retention::default()).is_empty());
        let items = vec![at(T0)];
        assert_eq!(select(&items, &Retention::default()), vec![false]);
        assert!(!Retention::default().validate().is_empty());
        let ok = Retention {
            keep_last: 1,
            ..Retention::default()
        };
        assert!(ok.validate().is_empty());
        let big = Retention {
            keep_daily: 1001,
            ..Retention::default()
        };
        assert!(!big.validate().is_empty());
    }
}
