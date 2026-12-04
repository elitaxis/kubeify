//! Weekly maintenance windows.
//!
//! A window is a set of ISO weekdays, a local start time and a length, in
//! an IANA time zone. Occurrences are computed in the zone's civil time and
//! then fixed to instants:
//!
//! - **Spring forward**: a start inside the skipped hour moves to the
//!   first valid instant after it (`02:30` on the day clocks jump from
//!   02:00 to 03:00 starts at `03:00` local, by RFC 5545 "compatible"
//!   disambiguation).
//! - **Fall back**: a start inside the repeated hour uses its first
//!   occurrence.
//! - **Length** is elapsed time: a 120-minute window is two real hours
//!   even across a DST change.
//!
//! A run scheduled for "the maintenance window" starts in the first
//! occurrence that is open when a slot in its concurrency group is free; a
//! started run is never interrupted when the window closes.

use time::OffsetDateTime;

use crate::ops::cron::time_zone;

/// One weekly window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyWindow {
    /// ISO weekdays (1 = Monday .. 7 = Sunday).
    pub weekdays: Vec<i16>,
    /// Local start hour.
    pub hour: u8,
    /// Local start minute.
    pub minute: u8,
    /// Length in minutes.
    pub duration_minutes: u32,
    /// IANA time zone.
    pub timezone: String,
}

/// An occurrence: `[start, end)`.
pub type Slot = (OffsetDateTime, OffsetDateTime);

/// Parses `HH:MM`.
#[must_use]
pub fn parse_start(s: &str) -> Option<(u8, u8)> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: u8 = h.parse().ok()?;
    let m: u8 = m.parse().ok()?;
    (h < 24 && m < 60).then_some((h, m))
}

impl WeeklyWindow {
    /// From stored fields (`None`: invalid).
    #[must_use]
    pub fn new(
        weekdays: &[i16],
        start: &str,
        duration_minutes: i32,
        timezone: &str,
    ) -> Option<Self> {
        let (hour, minute) = parse_start(start)?;
        let duration_minutes = u32::try_from(duration_minutes).ok()?;
        if weekdays.is_empty() || weekdays.iter().any(|d| !(1..=7).contains(d)) {
            return None;
        }
        time_zone(timezone)?;
        Some(Self {
            weekdays: weekdays.to_vec(),
            hour,
            minute,
            duration_minutes,
            timezone: timezone.to_owned(),
        })
    }

    /// Occurrences starting between 8 days before and 8 days after `at`.
    fn occurrences(&self, at: OffsetDateTime) -> Vec<Slot> {
        let Some(tz) = time_zone(&self.timezone) else {
            return Vec::new();
        };
        let Ok(ts) = jiff::Timestamp::from_second(at.unix_timestamp()) else {
            return Vec::new();
        };
        let today = ts.to_zoned_datetime(tz.clone()).date();
        let Ok(time) = jiff::civil::Time::new(
            i8::try_from(self.hour).unwrap_or(0),
            i8::try_from(self.minute).unwrap_or(0),
            0,
            0,
        ) else {
            return Vec::new();
        };
        let mut day = today;
        for _ in 0..8 {
            match day.yesterday() {
                Ok(d) => day = d,
                Err(_) => return Vec::new(),
            }
        }
        let mut out = Vec::new();
        for _ in 0..17 {
            let wd = i16::from(day.weekday().to_monday_one_offset());
            if self.weekdays.contains(&wd)
                && let Ok(start) = tz
                    .to_ambiguous_zoned_datetime(day.to_datetime(time))
                    .compatible()
                && let Ok(start) =
                    OffsetDateTime::from_unix_timestamp(start.timestamp().as_second())
            {
                let end = start + time::Duration::minutes(i64::from(self.duration_minutes));
                out.push((start, end));
            }
            match day.tomorrow() {
                Ok(d) => day = d,
                Err(_) => break,
            }
        }
        out
    }
}

/// The open occurrence at `at` (the one ending last when several overlap).
#[must_use]
pub fn open_at(windows: &[WeeklyWindow], at: OffsetDateTime) -> Option<Slot> {
    windows
        .iter()
        .flat_map(|w| w.occurrences(at))
        .filter(|(s, e)| *s <= at && at < *e)
        .max_by_key(|(_, e)| *e)
}

/// The next occurrence starting after `at`.
#[must_use]
pub fn next_after(windows: &[WeeklyWindow], at: OffsetDateTime) -> Option<Slot> {
    windows
        .iter()
        .flat_map(|w| w.occurrences(at))
        .filter(|(s, _)| *s > at)
        .min_by_key(|(s, _)| *s)
}

/// The open occurrence, or else the next one.
#[must_use]
pub fn current_or_next(windows: &[WeeklyWindow], at: OffsetDateTime) -> Option<Slot> {
    open_at(windows, at).or_else(|| next_after(windows, at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn w(days: &[i16], start: &str, minutes: i32, tz: &str) -> WeeklyWindow {
        WeeklyWindow::new(days, start, minutes, tz).unwrap()
    }

    #[test]
    fn validation() {
        assert!(WeeklyWindow::new(&[1], "24:00", 60, "UTC").is_none());
        assert!(WeeklyWindow::new(&[0], "02:00", 60, "UTC").is_none());
        assert!(WeeklyWindow::new(&[], "02:00", 60, "UTC").is_none());
        assert!(WeeklyWindow::new(&[1], "2:00", 60, "UTC").is_none());
        assert!(WeeklyWindow::new(&[1], "02:00", 60, "Mars/Olympus").is_none());
        assert_eq!(parse_start("23:59"), Some((23, 59)));
    }

    #[test]
    fn weekly_slots_in_utc() {
        // Sunday 2026-12-06 02:00 UTC, two hours.
        let ws = [w(&[7], "02:00", 120, "UTC")];
        let before = datetime!(2026-12-03 12:00 UTC); // Thursday
        let (s, e) = next_after(&ws, before).unwrap();
        assert_eq!(s, datetime!(2026-12-06 02:00 UTC));
        assert_eq!(e, datetime!(2026-12-06 04:00 UTC));
        assert!(open_at(&ws, before).is_none());
        assert_eq!(open_at(&ws, datetime!(2026-12-06 03:59 UTC)), Some((s, e)));
        assert!(open_at(&ws, datetime!(2026-12-06 04:00 UTC)).is_none());
        // After it, the next is a week later.
        assert_eq!(
            next_after(&ws, datetime!(2026-12-06 04:00 UTC)).unwrap().0,
            datetime!(2026-12-13 02:00 UTC)
        );
    }

    #[test]
    fn local_time_follows_the_zone() {
        // 03:00 in New York on weekdays: 08:00 UTC in winter, 07:00 in summer.
        let ws = [w(&[1, 2, 3, 4, 5], "03:00", 60, "America/New_York")];
        assert_eq!(
            next_after(&ws, datetime!(2027-01-11 00:00 UTC)).unwrap().0,
            datetime!(2027-01-11 08:00 UTC)
        );
        assert_eq!(
            next_after(&ws, datetime!(2027-07-12 00:00 UTC)).unwrap().0,
            datetime!(2027-07-12 07:00 UTC)
        );
        // Friday → Monday skips the weekend.
        assert_eq!(
            next_after(&ws, datetime!(2027-01-15 09:00 UTC)).unwrap().0,
            datetime!(2027-01-18 08:00 UTC)
        );
    }

    #[test]
    fn spring_forward_moves_a_skipped_start() {
        // Europe/Berlin jumps 02:00 → 03:00 on Sunday 2027-03-28.
        let ws = [w(&[7], "02:30", 60, "Europe/Berlin")];
        let (s, e) = next_after(&ws, datetime!(2027-03-27 12:00 UTC)).unwrap();
        // 02:30 does not exist: compatible → 03:30 CEST = 01:30 UTC.
        assert_eq!(s, datetime!(2027-03-28 01:30 UTC));
        // Length is elapsed time.
        assert_eq!(e - s, time::Duration::hours(1));
    }

    #[test]
    fn fall_back_uses_the_first_occurrence() {
        // Europe/Berlin repeats 02:00–03:00 on Sunday 2027-10-31.
        let ws = [w(&[7], "02:30", 120, "Europe/Berlin")];
        let (s, e) = next_after(&ws, datetime!(2027-10-30 12:00 UTC)).unwrap();
        // First 02:30 is CEST (UTC+2) = 00:30 UTC.
        assert_eq!(s, datetime!(2027-10-31 00:30 UTC));
        assert_eq!(e, datetime!(2027-10-31 02:30 UTC));
        // A window across the change stays open for its full elapsed length.
        assert!(open_at(&ws, datetime!(2027-10-31 02:00 UTC)).is_some());
    }

    #[test]
    fn overlapping_windows_and_midnight() {
        let ws = [w(&[6], "23:00", 180, "UTC"), w(&[7], "01:00", 60, "UTC")];
        // Saturday 23:00 → Sunday 02:00 overlaps Sunday 01:00–02:00.
        let at = datetime!(2026-12-06 01:30 UTC);
        let (s, e) = open_at(&ws, at).unwrap();
        assert_eq!(e, datetime!(2026-12-06 02:00 UTC));
        assert!(s <= at);
        assert_eq!(current_or_next(&ws, at), Some((s, e)));
    }
}
