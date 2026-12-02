//! Scheduled jobs: next fire times in wall-clock (civil) time, the
//! missed-run policy and the concurrency policy.
//!
//! Time zones are applied by the caller (the control plane maps civil
//! times to instants with the IANA database): this module works on civil
//! minutes only, so it has no time-zone data and is exhaustively testable.

use serde::{Deserialize, Serialize};

use crate::validate::CronSchedule;

/// A wall-clock minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Civil {
    /// Year.
    pub year: i32,
    /// Month 1–12.
    pub month: u8,
    /// Day 1–31.
    pub day: u8,
    /// Hour 0–23.
    pub hour: u8,
    /// Minute 0–59.
    pub minute: u8,
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days in a month.
#[must_use]
pub fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        _ => 28,
    }
}

/// Day of week, Sunday = 0 (Sakamoto).
#[must_use]
pub fn day_of_week(year: i32, month: u8, day: u8) -> u8 {
    const T: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let y = if month < 3 { year - 1 } else { year };
    let m = usize::from(month.clamp(1, 12)) - 1;
    let d = (y + y / 4 - y / 100 + y / 400 + T[m] + i32::from(day)).rem_euclid(7);
    u8::try_from(d).unwrap_or(0)
}

impl Civil {
    fn next_day(mut self) -> Self {
        self.hour = 0;
        self.minute = 0;
        if self.day < days_in_month(self.year, self.month) {
            self.day += 1;
        } else {
            self.day = 1;
            if self.month == 12 {
                self.month = 1;
                self.year += 1;
            } else {
                self.month += 1;
            }
        }
        self
    }

    fn next_month(mut self) -> Self {
        self.day = 1;
        self.hour = 0;
        self.minute = 0;
        if self.month == 12 {
            self.month = 1;
            self.year += 1;
        } else {
            self.month += 1;
        }
        self
    }

    fn next_hour(mut self) -> Self {
        self.minute = 0;
        if self.hour == 23 {
            return self.next_day();
        }
        self.hour += 1;
        self
    }

    /// The following minute.
    #[must_use]
    pub fn next_minute(mut self) -> Self {
        if self.minute == 59 {
            return self.next_hour();
        }
        self.minute += 1;
        self
    }
}

/// The first minute strictly after `after` that matches `schedule`
/// (searching at most eight years ahead: `0 0 29 2 *` needs up to eight
/// years across a non-leap century, e.g. 2096 → 2104).
#[must_use]
pub fn next_after(schedule: &CronSchedule, after: Civil) -> Option<Civil> {
    let mut c = after.next_minute();
    let limit = after.year + 9;
    while c.year <= limit {
        if !schedule.matches_month(c.month) {
            c = c.next_month();
            continue;
        }
        if !schedule.matches_day(c.day, day_of_week(c.year, c.month, c.day)) {
            c = c.next_day();
            continue;
        }
        if !schedule.matches_hour(c.hour) {
            c = c.next_hour();
            continue;
        }
        if !schedule.matches_minute(c.minute) {
            c = c.next_minute();
            continue;
        }
        return Some(c);
    }
    None
}

/// What to do when a run starts while another run of the same job is
/// still running.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Concurrency {
    /// Skip the new run (recorded as `skipped`).
    #[default]
    Forbid,
    /// Run both.
    Allow,
    /// Cancel the running one(s), then run.
    Replace,
}

impl Concurrency {
    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forbid => "forbid",
            Self::Allow => "allow",
            Self::Replace => "replace",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "forbid" => Self::Forbid,
            "allow" => Self::Allow,
            "replace" => Self::Replace,
            _ => return None,
        })
    }

    /// The decision for a run that finds `running` other runs.
    #[must_use]
    pub const fn decide(self, running: usize) -> Decision {
        match (self, running) {
            (_, 0) | (Self::Allow, _) => Decision::Run,
            (Self::Forbid, _) => Decision::Skip,
            (Self::Replace, _) => Decision::ReplaceThenRun,
        }
    }
}

/// See [`Concurrency::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Start the run.
    Run,
    /// Record it as skipped.
    Skip,
    /// Cancel the running ones, then start.
    ReplaceThenRun,
}

/// What the scheduler does with a due job (times in Unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    /// The slot to run now, if any.
    pub run: Option<i64>,
    /// Slots that are skipped (too late).
    pub missed: u32,
    /// The next slot after `now`.
    pub next: Option<i64>,
}

/// Missed-run policy: of the slots from `next_run_at` up to `now`, only the
/// **latest** may still run, and only if it is at most `deadline` seconds
/// late; every other slot counts as missed. (After downtime a job runs at
/// most once, not once per missed slot.) `next_after(t)` gives the slot
/// after instant `t`. At most 10 000 slots are walked; beyond that the
/// remainder counts as missed without being enumerated.
pub fn plan_due(
    next_run_at: i64,
    now: i64,
    deadline: i64,
    mut next_after: impl FnMut(i64) -> Option<i64>,
) -> Due {
    if next_run_at > now {
        return Due {
            run: None,
            missed: 0,
            next: Some(next_run_at),
        };
    }
    let mut latest = next_run_at;
    let mut count: u32 = 1;
    let mut next = next_after(latest);
    let mut walked = 0;
    while let Some(n) = next {
        if n > now {
            break;
        }
        latest = n;
        count = count.saturating_add(1);
        walked += 1;
        if walked >= 10_000 {
            // Jump: whatever comes after `now` is the next slot.
            next = next_after(now);
            break;
        }
        next = next_after(n);
    }
    let on_time = now - latest <= deadline;
    Due {
        run: on_time.then_some(latest),
        missed: if on_time { count - 1 } else { count },
        next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(year: i32, month: u8, day: u8, hour: u8, minute: u8) -> Civil {
        Civil {
            year,
            month,
            day,
            hour,
            minute,
        }
    }

    fn s(e: &str) -> CronSchedule {
        CronSchedule::parse(e).unwrap()
    }

    #[test]
    fn calendar() {
        assert_eq!(day_of_week(2026, 12, 2), 3); // Wednesday
        assert_eq!(day_of_week(2000, 1, 1), 6);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
    }

    #[test]
    fn next_fire_times() {
        let t = c(2026, 12, 2, 10, 7);
        assert_eq!(next_after(&s("* * * * *"), t), Some(c(2026, 12, 2, 10, 8)));
        assert_eq!(
            next_after(&s("*/15 * * * *"), t),
            Some(c(2026, 12, 2, 10, 15))
        );
        assert_eq!(next_after(&s("0 * * * *"), t), Some(c(2026, 12, 2, 11, 0)));
        assert_eq!(next_after(&s("@daily"), t), Some(c(2026, 12, 3, 0, 0)));
        // Year rollover.
        assert_eq!(next_after(&s("30 2 1 1 *"), t), Some(c(2027, 1, 1, 2, 30)));
        // Weekdays: Friday 2026-12-04.
        assert_eq!(next_after(&s("0 9 * * fri"), t), Some(c(2026, 12, 4, 9, 0)));
        // Either-or rule: 15th or Mondays → Monday 2026-12-07.
        assert_eq!(
            next_after(&s("0 0 15 * mon"), t),
            Some(c(2026, 12, 7, 0, 0))
        );
        // Leap day.
        assert_eq!(next_after(&s("0 0 29 2 *"), t), Some(c(2028, 2, 29, 0, 0)));
        // Strictly after.
        assert_eq!(
            next_after(&s("8 10 2 12 *"), c(2026, 12, 2, 10, 8)),
            Some(c(2027, 12, 2, 10, 8))
        );
        // Month-end edge: day 31 skips short months.
        assert_eq!(
            next_after(&s("0 0 31 * *"), c(2027, 4, 1, 0, 0)),
            Some(c(2027, 5, 31, 0, 0))
        );
        // Never (Feb 30).
        assert_eq!(next_after(&s("0 0 30 2 *"), t), None);
    }

    #[test]
    fn missed_runs_run_once_or_not_at_all() {
        let minute = |t: i64| Some(t + 60);
        // On time.
        let d = plan_due(1000, 1010, 300, minute);
        assert_eq!(
            d,
            Due {
                run: Some(1000),
                missed: 0,
                next: Some(1060)
            }
        );
        // Not due yet.
        let d = plan_due(2000, 1010, 300, minute);
        assert_eq!(
            d,
            Due {
                run: None,
                missed: 0,
                next: Some(2000)
            }
        );
        // Down for 10 minutes: the latest slot runs, 10 are missed.
        let d = plan_due(1000, 1000 + 630, 300, minute);
        assert_eq!(d.run, Some(1600));
        assert_eq!(d.missed, 10);
        assert_eq!(d.next, Some(1660));
        // Latest slot too late (deadline 0, hourly job, 30 min late).
        let hourly = |t: i64| Some(t + 3600);
        let d = plan_due(0, 1800, 0, hourly);
        assert_eq!(
            d,
            Due {
                run: None,
                missed: 1,
                next: Some(3600)
            }
        );
        // Huge gaps are bounded.
        let d = plan_due(0, 60 * 100_000, 300, minute);
        assert!(d.run.is_none());
        assert!(d.next.unwrap() > 60 * 100_000);
    }

    #[test]
    fn concurrency_policies() {
        use Decision::*;
        assert_eq!(Concurrency::Forbid.decide(0), Run);
        assert_eq!(Concurrency::Forbid.decide(1), Skip);
        assert_eq!(Concurrency::Allow.decide(3), Run);
        assert_eq!(Concurrency::Replace.decide(1), ReplaceThenRun);
        assert_eq!(Concurrency::Replace.decide(0), Run);
        for p in [
            Concurrency::Forbid,
            Concurrency::Allow,
            Concurrency::Replace,
        ] {
            assert_eq!(Concurrency::parse(p.as_str()), Some(p));
        }
    }
}
