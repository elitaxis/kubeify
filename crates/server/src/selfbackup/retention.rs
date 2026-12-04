//! Retention of Kubeify self-backups: which stored backups to remove.
//!
//! A backup is kept when **any** rule keeps it:
//!
//! - `keep_last`: the newest N;
//! - `keep_daily`: the newest backup of each of the N most recent UTC days
//!   that have a backup;
//! - `keep_weekly`: likewise per ISO week (UTC);
//! - `keep_monthly`: likewise per calendar month (UTC).
//!
//! `keep_last` is at least 1, so the newest backup is never removed.

use std::collections::{BTreeSet, HashSet};

use time::OffsetDateTime;
use uuid::Uuid;

/// The retention policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Newest N.
    pub keep_last: u32,
    /// Daily.
    pub keep_daily: u32,
    /// Weekly.
    pub keep_weekly: u32,
    /// Monthly.
    pub keep_monthly: u32,
}

/// IDs to remove from `backups` (any order; the function sorts newest
/// first itself).
#[must_use]
pub fn to_prune(backups: &[(Uuid, OffsetDateTime)], policy: Policy) -> Vec<Uuid> {
    let mut sorted: Vec<(Uuid, OffsetDateTime)> = backups.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
    let mut keep: HashSet<Uuid> = HashSet::new();
    for (id, _) in sorted.iter().take(policy.keep_last.max(1) as usize) {
        keep.insert(*id);
    }
    let mut bucket = |n: u32, key: &dyn Fn(OffsetDateTime) -> (i32, u32)| {
        let mut seen: BTreeSet<(i32, u32)> = BTreeSet::new();
        for (id, at) in &sorted {
            if seen.len() >= n as usize {
                break;
            }
            let k = key(at.to_offset(time::UtcOffset::UTC));
            if seen.insert(k) {
                keep.insert(*id);
            }
        }
    };
    bucket(policy.keep_daily, &|t| (t.year(), u32::from(t.ordinal())));
    bucket(policy.keep_weekly, &|t| {
        let (y, w, _) = t.to_iso_week_date();
        (y, u32::from(w))
    });
    bucket(policy.keep_monthly, &|t| {
        (t.year(), u32::from(u8::from(t.month())))
    });
    sorted
        .into_iter()
        .filter(|(id, _)| !keep.contains(id))
        .map(|(id, _)| id)
        .collect()
}

/// Retention per destination copy: on each destination the policy keeps
/// the newest copies *stored there*, so `partial` backups that reached one
/// destination never push the last copies off another. Returns, per
/// backup, the destinations whose copy goes (all of them: prune it).
#[must_use]
pub fn to_prune_per_destination(
    backups: &[(Uuid, OffsetDateTime, Vec<Uuid>)],
    policy: Policy,
) -> Vec<(Uuid, Vec<Uuid>)> {
    use std::collections::BTreeMap;
    let mut by_dest: BTreeMap<Uuid, Vec<(Uuid, OffsetDateTime)>> = BTreeMap::new();
    for (id, at, dests) in backups {
        for d in dests {
            by_dest.entry(*d).or_default().push((*id, *at));
        }
    }
    let mut drop: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    for (d, items) in by_dest {
        for id in to_prune(&items, policy) {
            drop.entry(id).or_default().push(d);
        }
    }
    backups
        .iter()
        .filter_map(|(id, _, _)| drop.remove(id).map(|d| (*id, d)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    /// M4 (self-backups): partial runs on A do not prune B's last copies.
    #[test]
    fn per_destination_copies() {
        let a = Uuid::from_u128(0xA);
        let b = Uuid::from_u128(0xB);
        let t = datetime!(2026-12-02 12:00 UTC);
        let h = |n: i64| t - time::Duration::hours(n);
        let id = |n: u128| Uuid::from_u128(n);
        let backups = vec![
            (id(1), h(1), vec![a]),
            (id(2), h(2), vec![a]),
            (id(3), h(3), vec![a, b]),
            (id(4), h(4), vec![a, b]),
        ];
        let p = Policy {
            keep_last: 2,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        let plan = to_prune_per_destination(&backups, p);
        assert_eq!(plan, vec![(id(3), vec![a]), (id(4), vec![a])]);
    }

    fn ids(n: usize) -> Vec<Uuid> {
        (0..n).map(|_| Uuid::now_v7()).collect()
    }

    const ONLY_LAST: Policy = Policy {
        keep_last: 2,
        keep_daily: 0,
        keep_weekly: 0,
        keep_monthly: 0,
    };

    #[test]
    fn keeps_the_newest_n() {
        let i = ids(4);
        let b = vec![
            (i[0], datetime!(2026-12-01 03:00 UTC)),
            (i[1], datetime!(2026-12-02 03:00 UTC)),
            (i[2], datetime!(2026-12-03 03:00 UTC)),
            (i[3], datetime!(2026-12-04 03:00 UTC)),
        ];
        let mut p = to_prune(&b, ONLY_LAST);
        p.sort();
        let mut want = vec![i[0], i[1]];
        want.sort();
        assert_eq!(p, want);
    }

    #[test]
    fn never_prunes_the_newest_even_with_zero() {
        let i = ids(2);
        let b = vec![
            (i[0], datetime!(2026-12-01 03:00 UTC)),
            (i[1], datetime!(2026-12-02 03:00 UTC)),
        ];
        let p = to_prune(
            &b,
            Policy {
                keep_last: 0,
                ..ONLY_LAST
            },
        );
        assert_eq!(p, vec![i[0]]);
        assert!(to_prune(&[], ONLY_LAST).is_empty());
    }

    #[test]
    fn daily_weekly_monthly_keep_the_newest_per_bucket() {
        let i = ids(6);
        let b = vec![
            // Two on Dec 10: only the later one counts for "daily".
            (i[0], datetime!(2026-12-10 01:00 UTC)),
            (i[1], datetime!(2026-12-10 23:00 UTC)),
            (i[2], datetime!(2026-12-09 03:00 UTC)),
            // Another ISO week (Mon 2026-11-30 .. Sun 12-06).
            (i[3], datetime!(2026-12-02 03:00 UTC)),
            // November.
            (i[4], datetime!(2026-11-15 03:00 UTC)),
            (i[5], datetime!(2026-10-15 03:00 UTC)),
        ];
        let p = |policy| {
            let mut v = to_prune(&b, policy);
            v.sort();
            v
        };
        let sorted = |mut v: Vec<Uuid>| {
            v.sort();
            v
        };
        let base = Policy {
            keep_last: 1,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        // daily 2: Dec 10 (i1, also newest) and Dec 9 (i2).
        assert_eq!(
            p(Policy {
                keep_daily: 2,
                ..base
            }),
            sorted(vec![i[0], i[3], i[4], i[5]])
        );
        // weekly 2: week of Dec 10 (i1) and week of Dec 2 (i3).
        assert_eq!(
            p(Policy {
                keep_weekly: 2,
                ..base
            }),
            sorted(vec![i[0], i[2], i[4], i[5]])
        );
        // monthly 3: Dec (i1), Nov (i4), Oct (i5).
        assert_eq!(
            p(Policy {
                keep_monthly: 3,
                ..base
            }),
            sorted(vec![i[0], i[2], i[3]])
        );
    }
}
