//! Package version ordering: Debian (`dpkg --compare-versions`) and RPM
//! (`rpmvercmp` with epochs), plus a loose ordering for upstream release
//! names (`29.1.3`, `v1.33.4+k3s1`).

use std::cmp::Ordering;

/// Splits `[epoch:]rest` (missing epoch = 0).
fn epoch(v: &str) -> (u64, &str) {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse().unwrap_or(0), rest)
        }
        _ => (0, v),
    }
}

/// Debian character order: `~` before everything (even the end), then the
/// end of the string, then letters, then everything else.
fn deb_order(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

/// `verrevcmp` of dpkg.
fn deb_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        // Non-digit prefix.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = deb_order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = deb_order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        // Numeric part (leading zeros ignored).
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

/// Compares two Debian versions (`[epoch:]upstream[-revision]`) like
/// `dpkg --compare-versions`.
#[must_use]
pub fn compare_deb(a: &str, b: &str) -> Ordering {
    let (ea, ra) = epoch(a.trim());
    let (eb, rb) = epoch(b.trim());
    if ea != eb {
        return ea.cmp(&eb);
    }
    let split = |s: &str| -> (String, String) {
        match s.rsplit_once('-') {
            Some((u, r)) => (u.to_owned(), r.to_owned()),
            None => (s.to_owned(), String::new()),
        }
    };
    let (ua, va) = split(ra);
    let (ub, vb) = split(rb);
    deb_part(&ua, &ub).then_with(|| deb_part(&va, &vb))
}

/// `rpmvercmp` on one of version or release.
fn rpm_part(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        // Tilde sorts before everything.
        let at = a.get(i) == Some(&b'~');
        let bt = b.get(j) == Some(&b'~');
        if at || bt {
            if !at {
                return Ordering::Greater;
            }
            if !bt {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        // Caret sorts after the end, before anything else.
        let ac = a.get(i) == Some(&b'^');
        let bc = b.get(j) == Some(&b'^');
        if ac || bc {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if !ac {
                return Ordering::Greater;
            }
            if !bc {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let take = |s: &[u8], mut k: usize| {
            let start = k;
            while k < s.len()
                && (if numeric {
                    s[k].is_ascii_digit()
                } else {
                    s[k].is_ascii_alphabetic()
                })
            {
                k += 1;
            }
            (start, k)
        };
        let (sa, ea) = take(a, i);
        let (sb, eb) = take(b, j);
        if sb == eb {
            // Different segment types: numeric is newer.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let seg_a = &a[sa..ea];
        let seg_b = &b[sb..eb];
        let ord = if numeric {
            let ta = trim_zeros(seg_a);
            let tb = trim_zeros(seg_b);
            ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb))
        } else {
            seg_a.cmp(seg_b)
        };
        if ord != Ordering::Equal {
            return ord;
        }
        i = ea;
        j = eb;
    }
    let a_left = i < a.len();
    let b_left = j < b.len();
    match (a_left, b_left) {
        (false, false) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (true, true) => Ordering::Equal,
    }
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|c| **c == b'0').count();
    &s[n..]
}

/// Compares two RPM `[epoch:]version[-release]` strings like `rpm`.
#[must_use]
pub fn compare_rpm(a: &str, b: &str) -> Ordering {
    let (ea, ra) = epoch(a.trim());
    let (eb, rb) = epoch(b.trim());
    if ea != eb {
        return ea.cmp(&eb);
    }
    let split = |s: &str| -> (String, String) {
        match s.rsplit_once('-') {
            Some((v, r)) => (v.to_owned(), r.to_owned()),
            None => (s.to_owned(), String::new()),
        }
    };
    let (va, la) = split(ra);
    let (vb, lb) = split(rb);
    rpm_part(&va, &vb).then_with(|| {
        if la.is_empty() || lb.is_empty() {
            Ordering::Equal
        } else {
            rpm_part(&la, &lb)
        }
    })
}

/// Which package format a version comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Debian/Ubuntu (`dpkg`).
    Deb,
    /// RHEL family (`rpm`).
    Rpm,
}

/// Compares in the given format.
#[must_use]
pub fn compare(format: Format, a: &str, b: &str) -> Ordering {
    match format {
        Format::Deb => compare_deb(a, b),
        Format::Rpm => compare_rpm(a, b),
    }
}

/// Upstream release names (`v1.33.4+k3s1`, `29.1.3`, `v3.5.1`): numeric
/// fields compared as numbers; the rest as by [`compare_deb`].
#[must_use]
pub fn compare_release(a: &str, b: &str) -> Ordering {
    let norm = |s: &str| s.trim().trim_start_matches('v').replace('+', ".");
    compare_deb(&norm(a), &norm(b))
}

/// The upstream part of a package version (`5:29.1.3-1~debian.13~trixie`
/// → `29.1.3`; `1.7.28-1.el9` → `1.7.28`), for changelog links.
#[must_use]
pub fn upstream(v: &str) -> String {
    let (_, rest) = epoch(v.trim());
    let u = rest.split_once('-').map_or(rest, |(u, _)| u);
    u.split(['~', '+']).next().unwrap_or(u).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_ordering_matches_dpkg() {
        let less = [
            ("1.0", "1.1"),
            ("1.0~rc1", "1.0"),
            ("1.0~~", "1.0~"),
            ("1.0", "1.0a"),
            ("1.0", "1:0.5"),
            ("2.36-9", "2.36-9+deb12u1"),
            ("3.5.1-1", "3.5.1-1+deb13u1"),
            ("5:29.0.0-1~debian.13~trixie", "5:29.1.3-1~debian.13~trixie"),
            ("1.2.3-1", "1.2.10-1"),
            ("6.12.38-1", "6.12.48-1"),
            ("0.9", "0.10"),
            ("1.0-1", "1.0-1.1"),
            ("1.0+b1", "1.0+b2"),
        ];
        for (a, b) in less {
            assert_eq!(compare_deb(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare_deb(b, a), Ordering::Greater, "{b} > {a}");
        }
        assert_eq!(compare_deb("1.0-1", "1.0-1"), Ordering::Equal);
        assert_eq!(compare_deb("0:1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_deb("1.00", "1.0"), Ordering::Equal);
    }

    #[test]
    fn rpm_ordering_matches_rpmvercmp() {
        let less = [
            ("1.0", "1.1"),
            ("1.0~rc1", "1.0"),
            ("1.0", "1.0^git1"),
            ("1.0^git1", "1.0.1"),
            ("2.0.1", "2.0.1a"),
            ("1.0", "1:0.9"),
            ("3.0.7-24.el9", "3.0.7-25.el9_3"),
            ("1.7.28-1.el9", "1.7.29-1.el9"),
            ("5.14.0-427.13.1.el9_4", "5.14.0-427.16.1.el9_4"),
            ("a", "1"),
            ("1.9", "1.10"),
        ];
        for (a, b) in less {
            assert_eq!(compare_rpm(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare_rpm(b, a), Ordering::Greater, "{b} > {a}");
        }
        assert_eq!(compare_rpm("1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_rpm("1.01", "1.1"), Ordering::Equal);
        assert_eq!(compare_rpm("1.0-1", "1.0"), Ordering::Equal);
    }

    #[test]
    fn release_names() {
        assert_eq!(
            compare_release("v1.33.4+k3s1", "v1.34.1+k3s1"),
            Ordering::Less
        );
        assert_eq!(
            compare_release("v1.33.4+k3s1", "v1.33.4+k3s2"),
            Ordering::Less
        );
        assert_eq!(compare_release("29.1.3", "v29.1.3"), Ordering::Equal);
        assert_eq!(compare_release("3.5.10", "3.5.9"), Ordering::Greater);
    }

    #[test]
    fn upstream_parts() {
        assert_eq!(upstream("5:29.1.3-1~debian.13~trixie"), "29.1.3");
        assert_eq!(upstream("1.7.28-1.el9"), "1.7.28");
        assert_eq!(upstream("1.0.20210914-1+b2"), "1.0.20210914");
        assert_eq!(upstream("1.90.6"), "1.90.6");
    }
}
