//! The optional automatic update window: weekly, in an IANA time zone.
//! A window starts at a local `HH:MM` on the chosen ISO weekdays (all days
//! when none are chosen) and lasts `window_minutes` of real time. A start
//! time that does not exist on a DST day moves past the gap; an ambiguous
//! one takes the earlier instant (jiff's "compatible" rule).

use kubeify_core::Error;
use kubeify_db::self_update as db;
use time::OffsetDateTime;

use super::{discovery, run};
use crate::state::AppState;

/// A validated window.
#[derive(Debug, Clone)]
pub struct Window {
    weekdays: Vec<i16>,
    start_h: i8,
    start_m: i8,
    minutes: i64,
    tz: jiff::tz::TimeZone,
}

impl Window {
    /// Parses settings; `None` when invalid.
    #[must_use]
    pub fn parse(weekdays: &[i16], start: &str, minutes: i32, timezone: &str) -> Option<Self> {
        let (h, m) = start.split_once(':')?;
        let start_h: i8 = h.parse().ok().filter(|h| (0..24).contains(h))?;
        let start_m: i8 = m.parse().ok().filter(|m| (0..60).contains(m))?;
        if !(15..=1440).contains(&minutes) || weekdays.iter().any(|d| !(1..=7).contains(d)) {
            return None;
        }
        Some(Self {
            weekdays: weekdays.to_vec(),
            start_h,
            start_m,
            minutes: i64::from(minutes),
            tz: crate::ops::cron::time_zone(timezone)?,
        })
    }

    /// Whether `now` is inside a window.
    #[must_use]
    pub fn contains(&self, now: OffsetDateTime) -> bool {
        let Ok(ts) = jiff::Timestamp::from_second(now.unix_timestamp()) else {
            return false;
        };
        let today = ts.to_zoned_datetime(self.tz.clone()).datetime().date();
        // The window that contains `now` started today or yesterday (it
        // lasts at most 24 h).
        for day in [Ok(today), today.yesterday()] {
            let Ok(day) = day else { continue };
            let weekday = i16::from(day.weekday().to_monday_one_offset());
            if !self.weekdays.is_empty() && !self.weekdays.contains(&weekday) {
                continue;
            }
            let Ok(time) = jiff::civil::Time::new(self.start_h, self.start_m, 0, 0) else {
                continue;
            };
            let Ok(start) = self
                .tz
                .to_ambiguous_zoned_datetime(day.to_datetime(time))
                .compatible()
            else {
                continue;
            };
            let start = start.timestamp().as_second();
            let n = now.unix_timestamp();
            if n >= start && n < start + self.minutes * 60 {
                return true;
            }
        }
        false
    }
}

/// One pass: starts an automatic update when one is offered, allowed, and
/// the window is open. Returns the run started, if any.
pub async fn tick(state: &AppState, now: OffsetDateTime) -> Result<Option<uuid::Uuid>, Error> {
    let s = db::settings(&state.pool).await?;
    if !s.auto_update {
        return Ok(None);
    }
    let Some(w) = Window::parse(
        &s.window_weekdays,
        &s.window_start,
        s.window_minutes,
        &s.timezone,
    ) else {
        return Ok(None);
    };
    if !w.contains(now) || db::active_run(&state.pool).await?.is_some() {
        return Ok(None);
    }
    let Some((m, _)) = discovery::available(state).await? else {
        return Ok(None);
    };
    let version = m.version.to_string();
    // A release whose update failed or rolled back is not retried
    // automatically (an administrator decides).
    if db::last_run_to(&state.pool, &version).await?.is_some() {
        return Ok(None);
    }
    match run::start_update(
        state,
        run::StartRequest {
            version: version.clone(),
            trigger: "auto",
            requested_by: None,
            backup_override_reason: None,
        },
    )
    .await
    {
        Ok(id) => {
            tracing::info!(%version, run = %id, "started an automatic update");
            Ok(Some(id))
        }
        Err(e) => {
            tracing::warn!(%version, error = %e, "automatic update not started");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    #[test]
    fn weekly_windows_in_a_time_zone() {
        // Mondays and Thursdays 02:30 Berlin time for 2 h.
        let w = Window::parse(&[1, 4], "02:30", 120, "Europe/Berlin").unwrap();
        // 2026-12-07 is a Monday; Berlin is UTC+1 in December.
        assert!(!w.contains(at("2026-12-07T01:29:00Z")));
        assert!(w.contains(at("2026-12-07T01:30:00Z")));
        assert!(w.contains(at("2026-12-07T03:29:59Z")));
        assert!(!w.contains(at("2026-12-07T03:30:00Z")));
        assert!(!w.contains(at("2026-12-08T01:45:00Z")), "Tuesday");
        assert!(w.contains(at("2026-12-10T02:00:00Z")), "Thursday");
    }

    #[test]
    fn windows_cross_midnight_and_every_day() {
        let w = Window::parse(&[], "23:00", 180, "UTC").unwrap();
        assert!(w.contains(at("2026-12-09T23:30:00Z")));
        assert!(w.contains(at("2026-12-10T01:59:00Z")));
        assert!(!w.contains(at("2026-12-10T02:00:00Z")));
        // Saturday only: Sunday 00:30 is still Saturday's window.
        let sat = Window::parse(&[6], "23:00", 120, "UTC").unwrap();
        assert!(sat.contains(at("2026-12-13T00:30:00Z")));
        assert!(!sat.contains(at("2026-12-14T00:30:00Z")));
    }

    #[test]
    fn invalid_windows() {
        assert!(Window::parse(&[], "24:00", 60, "UTC").is_none());
        assert!(Window::parse(&[], "03:00", 10, "UTC").is_none());
        assert!(Window::parse(&[8], "03:00", 60, "UTC").is_none());
        assert!(Window::parse(&[], "03:00", 60, "Mars/Base").is_none());
        assert!(Window::parse(&[], "3", 60, "UTC").is_none());
    }
}
