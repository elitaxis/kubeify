//! Standard 5-field cron expressions.
//!
//! Format: `minute hour day-of-month month day-of-week`, fields separated by
//! whitespace. Each field is a comma-separated list of items; an item is `*`,
//! `N`, `A-B`, optionally followed by `/STEP` (`*/5`, `1-30/2`, `5/15` meaning
//! `5-max/15`).
//!
//! | field         | range | names                 |
//! |---------------|-------|-----------------------|
//! | minute        | 0–59  |                       |
//! | hour          | 0–23  |                       |
//! | day of month  | 1–31  |                       |
//! | month         | 1–12  | `jan`–`dec`           |
//! | day of week   | 0–7   | `sun`–`sat` (0 and 7 = Sunday) |
//!
//! Names are case-insensitive. The macros `@yearly`, `@annually`, `@monthly`,
//! `@weekly`, `@daily`, `@midnight` and `@hourly` are accepted and expanded.
//! `@reboot` and 6/7-field (seconds/years) forms are rejected with an
//! explicit message. As in Vixie cron, when both day-of-month and day-of-week
//! are restricted (neither starts with `*`), a time matches if *either*
//! matches.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationFailure;

/// Why a cron expression was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CronError {
    /// Empty input.
    #[error("Enter a schedule, such as 0 9 * * * for every day at 09:00.")]
    Empty,
    /// Wrong number of fields.
    #[error(
        "This schedule has {0} parts. Use five in order: minute, hour, day of month, month and day of week. For example, 0 9 * * * runs daily at 09:00."
    )]
    FieldCount(usize),
    /// Unknown `@macro`.
    #[error("Kubeify doesn’t recognize “{0}”. Use @hourly, @daily, @weekly, @monthly or @yearly.")]
    UnknownMacro(String),
    /// `@reboot`.
    #[error("Choose a time to run this job. Kubeify doesn’t support @reboot.")]
    Reboot,
    /// Unparseable value inside a field.
    #[error("Enter a valid {field} instead of “{value}”.")]
    InvalidValue {
        /// Field name.
        field: &'static str,
        /// Offending token.
        value: String,
    },
    /// Value outside the field's range.
    #[error("For {field}, replace {value} with a number from {min} to {max}.")]
    OutOfRange {
        /// Field name.
        field: &'static str,
        /// Offending value.
        value: u32,
        /// Minimum.
        min: u8,
        /// Maximum.
        max: u8,
    },
    /// `A-B` with `A > B`.
    #[error("For {field}, put the smaller number first in {start}–{end}.")]
    ReversedRange {
        /// Field name.
        field: &'static str,
        /// Start.
        start: u8,
        /// End.
        end: u8,
    },
    /// Step of 0 or larger than the field span.
    #[error("For {field}, replace the interval {step} with a number from 1 to {max}.")]
    InvalidStep {
        /// Field name.
        field: &'static str,
        /// Offending step.
        step: u32,
        /// Largest allowed step.
        max: u8,
    },
}

impl ValidationFailure for CronError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "cron_empty",
            Self::FieldCount(_) => "cron_field_count",
            Self::UnknownMacro(_) => "cron_unknown_macro",
            Self::Reboot => "cron_reboot_unsupported",
            Self::InvalidValue { .. } => "cron_invalid_value",
            Self::OutOfRange { .. } => "cron_out_of_range",
            Self::ReversedRange { .. } => "cron_range_reversed",
            Self::InvalidStep { .. } => "cron_invalid_step",
        }
    }
}

#[derive(Clone, Copy)]
struct FieldSpec {
    name: &'static str,
    min: u8,
    max: u8,
    names: &'static [&'static str],
}

const MINUTE: FieldSpec = FieldSpec {
    name: "minute",
    min: 0,
    max: 59,
    names: &[],
};
const HOUR: FieldSpec = FieldSpec {
    name: "hour",
    min: 0,
    max: 23,
    names: &[],
};
const DOM: FieldSpec = FieldSpec {
    name: "day of month",
    min: 1,
    max: 31,
    names: &[],
};
const MONTH: FieldSpec = FieldSpec {
    name: "month",
    min: 1,
    max: 12,
    names: &[
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ],
};
const DOW: FieldSpec = FieldSpec {
    name: "day of week",
    min: 0,
    max: 7,
    names: &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
};

/// A parsed, validated cron schedule.
///
/// Fields are stored as bitsets so later phases can evaluate schedules
/// cheaply. The original (normalized) expression is kept for display.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CronSchedule {
    expr: String,
    minutes: u64,
    hours: u64,
    days_of_month: u64,
    months: u64,
    /// Bits 0–6, Sunday = 0 (7 is folded into 0).
    days_of_week: u64,
    dom_restricted: bool,
    dow_restricted: bool,
}

impl CronSchedule {
    /// Parses and validates a cron expression.
    pub fn parse(input: &str) -> Result<Self, CronError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CronError::Empty);
        }
        let expanded = if let Some(mac) = trimmed.strip_prefix('@') {
            match mac.to_ascii_lowercase().as_str() {
                "yearly" | "annually" => "0 0 1 1 *",
                "monthly" => "0 0 1 * *",
                "weekly" => "0 0 * * 0",
                "daily" | "midnight" => "0 0 * * *",
                "hourly" => "0 * * * *",
                "reboot" => return Err(CronError::Reboot),
                _ => return Err(CronError::UnknownMacro(trimmed.to_owned())),
            }
        } else {
            trimmed
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        let [mi, h, dom, mo, dow] = fields.as_slice() else {
            return Err(CronError::FieldCount(fields.len()));
        };

        let mut days_of_week = parse_field(dow, DOW)?;
        if days_of_week & (1 << 7) != 0 {
            days_of_week = (days_of_week & !(1 << 7)) | 1;
        }
        Ok(Self {
            expr: fields.join(" "),
            minutes: parse_field(mi, MINUTE)?,
            hours: parse_field(h, HOUR)?,
            days_of_month: parse_field(dom, DOM)?,
            months: parse_field(mo, MONTH)?,
            days_of_week,
            dom_restricted: !dom.starts_with('*'),
            dow_restricted: !dow.starts_with('*'),
        })
    }

    /// The normalized 5-field expression (macros expanded, single spaces).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.expr
    }

    /// Whether the schedule fires at the given wall-clock minute.
    ///
    /// `day_of_week` is 0–6 with Sunday = 0; `month` and `day_of_month` are
    /// 1-based.
    #[must_use]
    pub fn matches(
        &self,
        minute: u8,
        hour: u8,
        day_of_month: u8,
        month: u8,
        day_of_week: u8,
    ) -> bool {
        let bit = |set: u64, v: u8| v < 64 && set & (1u64 << v) != 0;
        if !(bit(self.minutes, minute) && bit(self.hours, hour) && bit(self.months, month)) {
            return false;
        }
        let dom_ok = bit(self.days_of_month, day_of_month);
        let dow_ok = bit(self.days_of_week, day_of_week % 7);
        if self.dom_restricted && self.dow_restricted {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }
}

fn parse_value(token: &str, spec: FieldSpec) -> Result<u8, CronError> {
    let lower = token.to_ascii_lowercase();
    if let Some(idx) = spec.names.iter().position(|n| *n == lower) {
        // Month names are 1-based, weekday names 0-based.
        let base = if spec.min == 1 { 1 } else { 0 };
        return u8::try_from(idx + base).map_err(|_| CronError::InvalidValue {
            field: spec.name,
            value: token.to_owned(),
        });
    }
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CronError::InvalidValue {
            field: spec.name,
            value: token.to_owned(),
        });
    }
    let n: u32 = token.parse().unwrap_or(u32::MAX);
    if n < u32::from(spec.min) || n > u32::from(spec.max) {
        return Err(CronError::OutOfRange {
            field: spec.name,
            value: n,
            min: spec.min,
            max: spec.max,
        });
    }
    // Bounded by spec.max (<= 59) above.
    u8::try_from(n).map_err(|_| CronError::OutOfRange {
        field: spec.name,
        value: n,
        min: spec.min,
        max: spec.max,
    })
}

fn parse_field(field: &str, spec: FieldSpec) -> Result<u64, CronError> {
    let mut set = 0u64;
    for item in field.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((r, s)) => {
                let max_step = spec.max - spec.min + 1;
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CronError::InvalidValue {
                        field: spec.name,
                        value: item.to_owned(),
                    });
                }
                let step: u32 = s.parse().unwrap_or(u32::MAX);
                if step == 0 || step > u32::from(max_step) {
                    return Err(CronError::InvalidStep {
                        field: spec.name,
                        step,
                        max: max_step,
                    });
                }
                (r, Some(step))
            }
            None => (item, None),
        };
        let (start, end) = if range == "*" {
            (spec.min, spec.max)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (parse_value(a, spec)?, parse_value(b, spec)?);
            if a > b {
                return Err(CronError::ReversedRange {
                    field: spec.name,
                    start: a,
                    end: b,
                });
            }
            (a, b)
        } else {
            let v = parse_value(range, spec)?;
            // `N/step` means "from N to max every step".
            if step.is_some() {
                (v, spec.max)
            } else {
                (v, v)
            }
        };
        let step = step.unwrap_or(1);
        let mut v = u32::from(start);
        while v <= u32::from(end) {
            set |= 1u64 << v;
            v += step;
        }
    }
    Ok(set)
}

/// Field-level matching (used to compute the next fire time without
/// scanning every minute; see `kubeify_core::ops::cron`).
impl CronSchedule {
    fn has(set: u64, v: u8) -> bool {
        v < 64 && set & (1u64 << v) != 0
    }

    /// Whether the month (1–12) matches.
    #[must_use]
    pub fn matches_month(&self, month: u8) -> bool {
        Self::has(self.months, month)
    }

    /// Whether the day matches (day of month 1–31, day of week 0–6 with
    /// Sunday = 0), with Vixie cron's either-or rule when both are
    /// restricted.
    #[must_use]
    pub fn matches_day(&self, day_of_month: u8, day_of_week: u8) -> bool {
        let dom_ok = Self::has(self.days_of_month, day_of_month);
        let dow_ok = Self::has(self.days_of_week, day_of_week % 7);
        if self.dom_restricted && self.dow_restricted {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    /// Whether the hour (0–23) matches.
    #[must_use]
    pub fn matches_hour(&self, hour: u8) -> bool {
        Self::has(self.hours, hour)
    }

    /// Whether the minute (0–59) matches.
    #[must_use]
    pub fn matches_minute(&self, minute: u8) -> bool {
        Self::has(self.minutes, minute)
    }
}

impl FromStr for CronSchedule {
    type Err = CronError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.expr)
    }
}

impl Serialize for CronSchedule {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.expr)
    }
}

impl<'de> Deserialize<'de> for CronSchedule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_table() {
        let cases: &[(&str, &str)] = &[
            ("* * * * *", "* * * * *"),
            ("  */5   *  * * *  ", "*/5 * * * *"),
            ("0 0 1 1 *", "0 0 1 1 *"),
            ("0,15,30,45 9-17 * * mon-fri", "0,15,30,45 9-17 * * mon-fri"),
            ("30 2 * JAN,Jul SUN", "30 2 * JAN,Jul SUN"),
            ("5/15 * * * *", "5/15 * * * *"),
            ("0 0 * * 7", "0 0 * * 7"),
            ("0 0 * * 0-7", "0 0 * * 0-7"),
            ("59 23 31 12 6", "59 23 31 12 6"),
            ("1-30/2 */6 1,15 */3 *", "1-30/2 */6 1,15 */3 *"),
            ("@daily", "0 0 * * *"),
            ("@HOURLY", "0 * * * *"),
            ("@weekly", "0 0 * * 0"),
            ("@monthly", "0 0 1 * *"),
            ("@yearly", "0 0 1 1 *"),
            ("@annually", "0 0 1 1 *"),
            ("@midnight", "0 0 * * *"),
        ];
        for (input, normalized) in cases {
            let s = CronSchedule::parse(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(s.as_str(), *normalized, "{input:?}");
        }
    }

    #[test]
    fn invalid_table() {
        let cases: &[(&str, &str)] = &[
            ("", "cron_empty"),
            ("   ", "cron_empty"),
            ("* * * *", "cron_field_count"),
            ("0 * * * * *", "cron_field_count"),
            ("0 0 * * * 2026", "cron_field_count"),
            ("@reboot", "cron_reboot_unsupported"),
            ("@every 5m", "cron_unknown_macro"),
            ("60 * * * *", "cron_out_of_range"),
            ("* 24 * * *", "cron_out_of_range"),
            ("* * 0 * *", "cron_out_of_range"),
            ("* * 32 * *", "cron_out_of_range"),
            ("* * * 13 *", "cron_out_of_range"),
            ("* * * 0 *", "cron_out_of_range"),
            ("* * * * 8", "cron_out_of_range"),
            ("*/0 * * * *", "cron_invalid_step"),
            ("*/61 * * * *", "cron_invalid_step"),
            ("*/ * * * *", "cron_invalid_value"),
            ("10-5 * * * *", "cron_range_reversed"),
            ("a * * * *", "cron_invalid_value"),
            ("-1 * * * *", "cron_invalid_value"),
            ("1,,2 * * * *", "cron_invalid_value"),
            ("* * * foo *", "cron_invalid_value"),
            ("* * * * jan", "cron_invalid_value"),
            ("* * * mon *", "cron_invalid_value"),
            ("? * * * *", "cron_invalid_value"),
            ("* * L * *", "cron_invalid_value"),
        ];
        for (input, code) in cases {
            let err = CronSchedule::parse(input).expect_err(input);
            assert_eq!(err.code(), *code, "{input:?}: {err}");
        }
    }

    #[test]
    fn matching_semantics() {
        let s = CronSchedule::parse("*/15 9-17 * * mon-fri").unwrap();
        assert!(s.matches(0, 9, 3, 6, 1));
        assert!(s.matches(45, 17, 3, 6, 5));
        assert!(!s.matches(5, 9, 3, 6, 1));
        assert!(!s.matches(0, 9, 3, 6, 0));

        // Sunday as 7 is folded to 0.
        let sun = CronSchedule::parse("0 0 * * 7").unwrap();
        assert!(sun.matches(0, 0, 10, 1, 0));

        // DOM and DOW both restricted -> OR.
        let either = CronSchedule::parse("0 0 13 * fri").unwrap();
        assert!(either.matches(0, 0, 13, 2, 2));
        assert!(either.matches(0, 0, 7, 2, 5));
        assert!(!either.matches(0, 0, 7, 2, 4));

        // Only DOM restricted -> AND with "*" DOW.
        let first = CronSchedule::parse("0 0 1 * *").unwrap();
        assert!(first.matches(0, 0, 1, 2, 3));
        assert!(!first.matches(0, 0, 2, 2, 3));

        let offset = CronSchedule::parse("5/20 * * * *").unwrap();
        assert!(offset.matches(5, 0, 1, 1, 0));
        assert!(offset.matches(25, 0, 1, 1, 0));
        assert!(offset.matches(45, 0, 1, 1, 0));
        assert!(!offset.matches(0, 0, 1, 1, 0));
    }

    #[test]
    fn serde_roundtrip() {
        let s: CronSchedule = serde_json::from_str("\"@daily\"").unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"0 0 * * *\"");
        assert!(serde_json::from_str::<CronSchedule>("\"bad\"").is_err());
    }
}
