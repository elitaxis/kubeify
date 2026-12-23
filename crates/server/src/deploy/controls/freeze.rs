//! Deploy freeze windows (spec §4): one-off windows (`starts_at` →
//! `ends_at`) and recurring ones (weekdays + local start time + duration
//! in an IANA time zone). While a window is active, new releases into the
//! environment (deploy, redeploy, rollback) are refused with `frozen`,
//! naming the window and when the freeze ends.
//!
//! Recurring windows: each listed weekday starts an occurrence at
//! `start_time` local time; it lasts `duration_minutes` of real time
//! (1 minute to 7 days), so overnight and weekend windows are one entry
//! (`fri 18:00` for 62 hours). Daylight-saving changes: a start time that
//! does not exist (spring forward) starts at the first instant after the
//! gap; an ambiguous one (fall back) starts at the earlier instant
//! (`jiff`'s "compatible" disambiguation). Overlapping or back-to-back
//! windows are chained: the reported end is when no window is active any
//! more.

use jiff::tz::TimeZone;
use kubeify_core::FieldError;
use kubeify_db::deploy_controls::{self as dc, FreezeWindow};
use kubeify_db::tenancy::Environment;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::error::ApiError;
use crate::state::AppState;

/// Longest recurring occurrence (7 days).
pub const MAX_RECURRING_MINUTES: u32 = 7 * 24 * 60;
/// Longest one-off window (366 days).
pub const MAX_ONE_OFF_SECONDS: i64 = 366 * 24 * 3600;

/// A day of the week.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Weekday {
    const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    /// The weekday of a day number (days since 1970-01-01, a Thursday).
    fn of_day(days: i64) -> Self {
        let i = usize::try_from((days + 3).rem_euclid(7)).unwrap_or(0);
        Self::ALL[i]
    }
}

/// When a freeze window applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FreezeSchedule {
    /// A single period.
    OneOff {
        /// Start (RFC 3339).
        #[serde(with = "time::serde::rfc3339")]
        #[schema(value_type = String, format = DateTime)]
        starts_at: OffsetDateTime,
        /// End, exclusive (RFC 3339).
        #[serde(with = "time::serde::rfc3339")]
        #[schema(value_type = String, format = DateTime)]
        ends_at: OffsetDateTime,
    },
    /// Every listed weekday, from a local time, for a duration.
    Recurring {
        /// IANA time zone, e.g. `Europe/Berlin`.
        timezone: String,
        /// Days an occurrence starts on.
        weekdays: Vec<Weekday>,
        /// Local start time, `HH:MM` (24-hour).
        start_time: String,
        /// Length of each occurrence in minutes (1–10080); may run past
        /// midnight and over several days.
        duration_minutes: u32,
    },
}

/// One occurrence: `[start, end)` in Unix seconds.
pub type Span = (i64, i64);

fn parse_hhmm(s: &str) -> Option<(i8, i8)> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: i8 = h.parse().ok()?;
    let m: i8 = m.parse().ok()?;
    ((0..24).contains(&h) && (0..60).contains(&m)).then_some((h, m))
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day number.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The local day number of an instant in `tz`.
fn local_day(tz: &TimeZone, at: i64) -> Option<i64> {
    let ts = jiff::Timestamp::from_second(at).ok()?;
    let dt = ts.to_zoned_datetime(tz.clone()).datetime();
    Some(days_from_civil(
        i64::from(dt.year()),
        i64::from(dt.month()),
        i64::from(dt.day()),
    ))
}

/// The instant a local time on a day number starts (DST: compatible).
fn local_start(tz: &TimeZone, day: i64, h: i8, m: i8) -> Option<i64> {
    let (y, mo, d) = civil_from_days(day);
    let dt = jiff::civil::DateTime::new(
        i16::try_from(y).ok()?,
        i8::try_from(mo).ok()?,
        i8::try_from(d).ok()?,
        h,
        m,
        0,
        0,
    )
    .ok()?;
    Some(
        tz.to_ambiguous_zoned_datetime(dt)
            .compatible()
            .ok()?
            .timestamp()
            .as_second(),
    )
}

impl FreezeSchedule {
    /// Recurring occurrences whose start day lies within `days` of the
    /// local day of `at` (both directions), in order.
    fn occurrences(&self, at: i64, back: i64, forward: i64) -> Vec<Span> {
        match self {
            Self::OneOff { starts_at, ends_at } => {
                vec![(starts_at.unix_timestamp(), ends_at.unix_timestamp())]
            }
            Self::Recurring {
                timezone,
                weekdays,
                start_time,
                duration_minutes,
            } => {
                let (Ok(tz), Some((h, m))) = (TimeZone::get(timezone), parse_hhmm(start_time))
                else {
                    return Vec::new();
                };
                let Some(today) = local_day(&tz, at) else {
                    return Vec::new();
                };
                let len = i64::from(*duration_minutes) * 60;
                (today - back..=today + forward)
                    .filter(|d| weekdays.contains(&Weekday::of_day(*d)))
                    .filter_map(|d| local_start(&tz, d, h, m))
                    .map(|s| (s, s + len))
                    .collect()
            }
        }
    }

    /// The occurrence active at `at`, if any (the one ending last).
    #[must_use]
    pub fn active_at(&self, at: i64) -> Option<Span> {
        // An occurrence lasts at most 7 days: 8 local days back suffice.
        self.occurrences(at, 8, 0)
            .into_iter()
            .filter(|(s, e)| *s <= at && at < *e)
            .max_by_key(|(_, e)| *e)
    }

    /// The next occurrence starting after `at` (within 8 days for
    /// recurring windows).
    #[must_use]
    pub fn next_after(&self, at: i64) -> Option<Span> {
        self.occurrences(at, 0, 8)
            .into_iter()
            .filter(|(s, _)| *s > at)
            .min_by_key(|(s, _)| *s)
    }

    /// Field errors (empty = valid), under `prefix`.
    #[must_use]
    pub fn validate(&self, prefix: &str) -> Vec<FieldError> {
        let mut out = Vec::new();
        let mut push = |field: &str, code: &str, message: String| {
            out.push(FieldError {
                field: format!("{prefix}/{field}"),
                code: code.to_owned(),
                message,
            });
        };
        match self {
            Self::OneOff { starts_at, ends_at } => {
                let len = ends_at.unix_timestamp() - starts_at.unix_timestamp();
                if len <= 0 {
                    push(
                        "ends_at",
                        "window_empty",
                        "Choose an end time after the start time.".into(),
                    );
                } else if len > MAX_ONE_OFF_SECONDS {
                    push(
                        "ends_at",
                        "window_too_long",
                        "A one-time deploy freeze can last up to 366 days.".into(),
                    );
                }
            }
            Self::Recurring {
                timezone,
                weekdays,
                start_time,
                duration_minutes,
            } => {
                if timezone.is_empty() || timezone.len() > 64 || TimeZone::get(timezone).is_err() {
                    push(
                        "timezone",
                        "timezone_unknown",
                        "Enter a time zone such as Europe/Berlin or UTC.".into(),
                    );
                }
                let mut seen = weekdays.clone();
                seen.sort();
                seen.dedup();
                if weekdays.is_empty() {
                    push(
                        "weekdays",
                        "required",
                        "Choose at least one day of the week.".into(),
                    );
                } else if seen.len() != weekdays.len() {
                    push("weekdays", "duplicate", "Choose each day only once.".into());
                }
                if parse_hhmm(start_time).is_none() {
                    push(
                        "start_time",
                        "time_invalid",
                        "Enter a local time between 00:00 and 23:59.".into(),
                    );
                }
                if !(1..=MAX_RECURRING_MINUTES).contains(duration_minutes) {
                    push(
                        "duration_minutes",
                        "out_of_range",
                        format!(
                            "Choose a duration from 1 to {MAX_RECURRING_MINUTES} minutes (7 days)."
                        ),
                    );
                }
            }
        }
        out
    }
}

/// An active freeze: the window active now and when the (chained) freeze
/// ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frozen<K> {
    /// The active window (the one ending last at `now`).
    pub window: K,
    /// When no window is active any more.
    pub until: i64,
}

/// Whether any window is active at `now`, and until when (overlapping and
/// back-to-back windows are chained).
pub fn frozen_until<K: Copy>(windows: &[(K, &FreezeSchedule)], now: i64) -> Option<Frozen<K>> {
    let (window, (_, mut until)) = windows
        .iter()
        .filter_map(|(k, s)| s.active_at(now).map(|span| (*k, span)))
        .max_by_key(|(_, (_, e))| *e)?;
    // A window active at the boundary keeps the freeze going (bounded:
    // each round moves `until` forward by at least a minute).
    for _ in 0..64 {
        let next = windows
            .iter()
            .filter_map(|(_, s)| s.active_at(until))
            .map(|(_, e)| e)
            .max();
        match next {
            Some(e) if e > until => until = e,
            _ => break,
        }
    }
    Some(Frozen { window, until })
}

/// The schedule of a stored window (`None` when the stored JSON no longer
/// parses; such a window is ignored and flagged in its view).
#[must_use]
pub fn schedule_of(w: &FreezeWindow) -> Option<FreezeSchedule> {
    serde_json::from_value(w.schedule.clone()).ok()
}

/// The freeze in force for an environment now (enabled windows only).
pub async fn status(
    state: &AppState,
    env: &Environment,
    now: i64,
) -> Result<(Vec<FreezeWindow>, Option<Frozen<usize>>), ApiError> {
    let windows = dc::list_freeze_windows(&state.pool, env.id).await?;
    let parsed: Vec<(usize, FreezeSchedule)> = windows
        .iter()
        .enumerate()
        .filter(|(_, w)| w.enabled)
        .filter_map(|(i, w)| schedule_of(w).map(|s| (i, s)))
        .collect();
    let refs: Vec<(usize, &FreezeSchedule)> = parsed.iter().map(|(i, s)| (*i, s)).collect();
    let frozen = frozen_until(&refs, now);
    Ok((windows, frozen))
}

/// Refuses with `frozen` while a freeze window of `env` is active.
pub async fn enforce(state: &AppState, env: &Environment) -> Result<(), ApiError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (windows, frozen) = status(state, env, now).await?;
    match frozen.and_then(|f| windows.get(f.window).map(|w| (w, f.until))) {
        None => Ok(()),
        Some((w, until)) => Err(super::frozen(env, w, until)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> i64 {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .unwrap()
            .unix_timestamp()
    }

    fn recurring(tz: &str, days: &[Weekday], start: &str, minutes: u32) -> FreezeSchedule {
        FreezeSchedule::Recurring {
            timezone: tz.into(),
            weekdays: days.to_vec(),
            start_time: start.into(),
            duration_minutes: minutes,
        }
    }

    #[test]
    fn civil_round_trip_and_weekdays() {
        for d in [-800_000, -1, 0, 1, 19_000, 20_454, 2_000_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(Weekday::of_day(0), Weekday::Thu); // 1970-01-01
        assert_eq!(Weekday::of_day(days_from_civil(2026, 12, 2)), Weekday::Wed);
        assert_eq!(Weekday::of_day(days_from_civil(2024, 2, 29)), Weekday::Thu);
    }

    #[test]
    fn one_off_windows() {
        let w = FreezeSchedule::OneOff {
            starts_at: OffsetDateTime::from_unix_timestamp(at("2026-12-24T00:00:00Z")).unwrap(),
            ends_at: OffsetDateTime::from_unix_timestamp(at("2026-12-27T00:00:00Z")).unwrap(),
        };
        let cases = [
            ("2026-12-23T23:59:59Z", false),
            ("2026-12-24T00:00:00Z", true),
            ("2026-12-26T23:59:59Z", true),
            ("2026-12-27T00:00:00Z", false),
        ];
        for (t, active) in cases {
            assert_eq!(w.active_at(at(t)).is_some(), active, "{t}");
        }
        assert_eq!(
            w.next_after(at("2026-12-01T00:00:00Z")),
            Some((at("2026-12-24T00:00:00Z"), at("2026-12-27T00:00:00Z")))
        );
    }

    #[test]
    fn recurring_windows_table() {
        use Weekday::*;
        // (schedule, instant, active?, expected end when active)
        let nightly_berlin =
            recurring("Europe/Berlin", &[Mon, Tue, Wed, Thu, Fri], "22:00", 8 * 60);
        let weekend_ny = recurring("America/New_York", &[Fri], "18:00", 62 * 60);
        let utc_lunch = recurring("UTC", &[Wed], "12:00", 60);
        let cases: Vec<(&FreezeSchedule, &str, Option<&str>)> = vec![
            // Overnight: Friday 22:00 CET → Saturday 06:00 CET.
            (&nightly_berlin, "2026-12-04T20:59:59Z", None),
            (
                &nightly_berlin,
                "2026-12-04T21:00:00Z",
                Some("2026-12-05T05:00:00Z"),
            ),
            (
                &nightly_berlin,
                "2026-12-05T04:59:59Z",
                Some("2026-12-05T05:00:00Z"),
            ),
            (&nightly_berlin, "2026-12-05T05:00:00Z", None),
            // Saturday night: no occurrence starts on Saturday.
            (&nightly_berlin, "2026-12-05T22:30:00Z", None),
            // Weekend in New York (EST, UTC-5): Fri 18:00 → Mon 08:00.
            (&weekend_ny, "2026-12-04T22:59:00Z", None),
            (
                &weekend_ny,
                "2026-12-04T23:00:00Z",
                Some("2026-12-07T13:00:00Z"),
            ),
            (
                &weekend_ny,
                "2026-12-06T12:00:00Z",
                Some("2026-12-07T13:00:00Z"),
            ),
            (&weekend_ny, "2026-12-07T13:00:00Z", None),
            (
                &utc_lunch,
                "2026-12-02T12:30:00Z",
                Some("2026-12-02T13:00:00Z"),
            ),
            (&utc_lunch, "2026-12-03T12:30:00Z", None),
        ];
        for (s, t, end) in cases {
            assert_eq!(
                s.active_at(at(t)).map(|(_, e)| e),
                end.map(at),
                "{s:?} at {t}"
            );
        }
    }

    #[test]
    fn dst_transitions() {
        use Weekday::*;
        // Europe/Berlin springs forward on 2026-03-29 at 02:00 → 03:00.
        let in_gap = recurring("Europe/Berlin", &[Sun], "02:30", 60);
        // The nonexistent 02:30 starts after the gap: 03:30 CEST = 01:30Z.
        assert_eq!(
            in_gap.active_at(at("2026-03-29T01:45:00Z")),
            Some((at("2026-03-29T01:30:00Z"), at("2026-03-29T02:30:00Z")))
        );
        // Falls back on 2026-10-25 at 03:00 → 02:00: 02:30 happens twice;
        // the earlier (CEST, 00:30Z) is used.
        let ambiguous = recurring("Europe/Berlin", &[Sun], "02:30", 30);
        assert_eq!(
            ambiguous.active_at(at("2026-10-25T00:40:00Z")),
            Some((at("2026-10-25T00:30:00Z"), at("2026-10-25T01:00:00Z")))
        );
        assert_eq!(ambiguous.active_at(at("2026-10-25T01:40:00Z")), None);
        // Durations are real time: a nightly 8 h window across the spring
        // change ends 8 hours later, i.e. at 07:00 local.
        let nightly = recurring("Europe/Berlin", &[Sat], "22:00", 8 * 60);
        assert_eq!(
            nightly
                .active_at(at("2026-03-29T04:00:00Z"))
                .map(|(_, e)| e),
            Some(at("2026-03-29T05:00:00Z"))
        );
    }

    #[test]
    fn chained_windows_report_the_final_end() {
        use Weekday::*;
        let a = recurring("UTC", &[Wed], "10:00", 60);
        let b = recurring("UTC", &[Wed], "11:00", 30);
        let c = FreezeSchedule::OneOff {
            starts_at: OffsetDateTime::from_unix_timestamp(at("2026-12-02T11:15:00Z")).unwrap(),
            ends_at: OffsetDateTime::from_unix_timestamp(at("2026-12-02T12:00:00Z")).unwrap(),
        };
        let windows = [(0_usize, &a), (1, &b), (2, &c)];
        let f = frozen_until(&windows, at("2026-12-02T10:30:00Z")).unwrap();
        assert_eq!(f.window, 0);
        assert_eq!(f.until, at("2026-12-02T12:00:00Z"));
        assert!(frozen_until(&windows, at("2026-12-02T12:00:00Z")).is_none());
        assert!(frozen_until::<usize>(&[], at("2026-12-02T10:30:00Z")).is_none());
    }

    #[test]
    fn validation() {
        use Weekday::*;
        let fields = |s: &FreezeSchedule| -> Vec<String> {
            s.validate("schedule").into_iter().map(|e| e.code).collect()
        };
        assert!(fields(&recurring("UTC", &[Mon], "00:00", 1)).is_empty());
        assert!(fields(&recurring("Asia/Kolkata", &[Sun], "23:59", 10_080)).is_empty());
        assert_eq!(
            fields(&recurring("Mars/Olympus", &[], "24:00", 0)),
            vec![
                "timezone_unknown",
                "required",
                "time_invalid",
                "out_of_range"
            ]
        );
        assert_eq!(
            fields(&recurring("UTC", &[Mon, Mon], "9:00", 10_081)),
            vec!["duplicate", "time_invalid", "out_of_range"]
        );
        let t = OffsetDateTime::from_unix_timestamp(at("2026-12-02T00:00:00Z")).unwrap();
        assert_eq!(
            fields(&FreezeSchedule::OneOff {
                starts_at: t,
                ends_at: t
            }),
            vec!["window_empty"]
        );
        assert_eq!(
            fields(&FreezeSchedule::OneOff {
                starts_at: t,
                ends_at: t + time::Duration::days(400)
            }),
            vec!["window_too_long"]
        );
        // Wire format.
        let v: FreezeSchedule = serde_json::from_value(serde_json::json!({
            "kind": "recurring", "timezone": "UTC", "weekdays": ["sat", "sun"],
            "start_time": "00:00", "duration_minutes": 1440
        }))
        .unwrap();
        assert_eq!(v, recurring("UTC", &[Sat, Sun], "00:00", 1440));
    }
}
