//! Container logs: secret scrubbing, level heuristic, search input.

use std::borrow::Cow;
use std::collections::HashMap;

use zeroize::Zeroize;

/// Replacement for scrubbed secret values.
pub const REDACTED: &str = "[redacted]";
/// Shortest secret value scrubbed (shorter values would mask too much).
pub const MIN_SECRET_LEN: usize = 4;

/// Log levels (stored as `SMALLINT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// No hint in the line.
    Unknown = 0,
    /// Debug/trace.
    Debug = 1,
    /// Info.
    Info = 2,
    /// Warning.
    Warn = 3,
    /// Error/fatal/panic.
    Error = 4,
}

impl Level {
    /// Stored value.
    #[must_use]
    pub const fn as_i16(self) -> i16 {
        self as i16
    }

    /// From a stored value.
    #[must_use]
    pub const fn from_i16(v: i16) -> Self {
        match v {
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            4 => Self::Error,
            _ => Self::Unknown,
        }
    }

    fn from_word(w: &str) -> Option<Self> {
        Some(match w {
            "trace" | "debug" | "dbug" | "verbose" => Self::Debug,
            "info" | "information" | "notice" | "inf" => Self::Info,
            "warn" | "warning" | "wrn" => Self::Warn,
            "error" | "err" | "fatal" | "panic" | "critical" | "crit" | "emerg" | "alert"
            | "severe" => Self::Error,
            _ => return None,
        })
    }
}

/// Guesses a line's level: a JSON `level`/`severity`/`lvl` field first,
/// then `level=...` (logfmt), then the first level word among the first
/// few tokens (`[ERROR]`, `WARN:`, ...). Nothing found: `Unknown`.
#[must_use]
pub fn level_of(line: &str) -> Level {
    let head: String = line
        .chars()
        .take(200)
        .collect::<String>()
        .to_ascii_lowercase();
    for key in [
        "\"level\"",
        "\"severity\"",
        "\"lvl\"",
        "level=",
        "lvl=",
        "severity=",
    ] {
        if let Some(i) = head.find(key) {
            let rest = &head[i + key.len()..];
            let rest = rest.trim_start_matches([':', ' ', '"', '=']);
            let word: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
            if let Some(l) = Level::from_word(&word) {
                return l;
            }
        }
    }
    for token in head
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|t| !t.is_empty())
        .take(6)
    {
        if let Some(l) = Level::from_word(token) {
            // "info" and friends are too common as plain words beyond the
            // prefix; accept them only as leading tokens (checked above by
            // `take(6)`).
            return l;
        }
    }
    Level::Unknown
}

/// Most bytes of secret values one set masks, counted as [`secret_values`]
/// lists them (a multi-line value counts once whole and again for its
/// lines). Far above real use (a release's variables and secret files come
/// to kilobytes, rarely a few hundred), it bounds the automaton's memory
/// (some 25 bytes per byte of values once built, about twice that while
/// building) and build time (about a second at the bound). Past it no
/// automaton is built and [`scrub`] masks every line whole.
pub const MAX_SECRET_BYTES: usize = 4 * 1024 * 1024;

/// Secret values prepared for [`scrub`] by [`prepare_secrets`]: the values
/// and an automaton over them, built once per set (keep it for as long as
/// the same set masks lines). The values are zeroized when dropped; the
/// automaton's transition table, which holds a copy of their bytes, is
/// freed without being wiped.
#[derive(Default)]
pub struct Secrets {
    values: Vec<String>,
    matcher: Option<Matcher>,
    /// Values that could not be prepared (past [`MAX_SECRET_BYTES`]): every
    /// line is masked whole.
    closed: bool,
}

/// An Aho-Corasick automaton that keeps, for each state, only the longest
/// value ending there: from its own value, or else from its failure state.
/// Building it and its memory are linear in the values' bytes, unlike an
/// automaton listing every value that ends in each state (which grows with
/// the product of the values' sizes when they overlap, e.g. runs of one
/// byte).
struct Matcher {
    /// Children of the root by byte (0: none; the root is state 0).
    root: Box<[u32; 256]>,
    /// Other transitions, keyed `state << 8 | byte`.
    next: HashMap<u32, u32>,
    /// Failure state of each state.
    fail: Vec<u32>,
    /// The longest value ending in each state (0: none).
    longest: Vec<u32>,
}

impl Matcher {
    /// `None` past the size bound (state numbers must fit in 24 bits).
    fn new(values: &[String]) -> Option<Self> {
        let total: usize = values.iter().map(String::len).sum();
        if total > MAX_SECRET_BYTES || total >= 1 << 24 {
            return None;
        }
        let mut m = Self {
            root: Box::new([0; 256]),
            next: HashMap::new(),
            fail: vec![0],
            longest: vec![0],
        };
        // The trie; each state's parent, byte and depth, to fill in failure
        // states in order of depth.
        let mut parent: Vec<(u32, u8)> = vec![(0, 0)];
        let mut depth: Vec<u32> = vec![0];
        for v in values {
            let mut s = 0u32;
            for (i, &b) in v.as_bytes().iter().enumerate() {
                s = match m.child(s, b) {
                    Some(c) => c,
                    None => {
                        let c = u32::try_from(m.fail.len()).ok()?;
                        m.fail.push(0);
                        m.longest.push(0);
                        parent.push((s, b));
                        depth.push(u32::try_from(i + 1).ok()?);
                        if s == 0 {
                            m.root[usize::from(b)] = c;
                        } else {
                            m.next.insert(s << 8 | u32::from(b), c);
                        }
                        c
                    }
                };
            }
            m.longest[s as usize] = u32::try_from(v.len()).ok()?;
        }
        let mut order: Vec<u32> = (1..u32::try_from(m.fail.len()).ok()?).collect();
        order.sort_unstable_by_key(|&c| depth[c as usize]);
        drop(depth);
        for c in order {
            let (p, b) = parent[c as usize];
            let f = if p == 0 {
                0
            } else {
                m.step(m.fail[p as usize], b)
            };
            m.fail[c as usize] = f;
            if m.longest[c as usize] == 0 {
                // A shallower state: already final.
                m.longest[c as usize] = m.longest[f as usize];
            }
        }
        Some(m)
    }

    fn child(&self, s: u32, b: u8) -> Option<u32> {
        let c = if s == 0 {
            self.root[usize::from(b)]
        } else {
            self.next
                .get(&(s << 8 | u32::from(b)))
                .copied()
                .unwrap_or(0)
        };
        (c != 0).then_some(c)
    }

    /// The state after `b` from `s`, following failure states as needed.
    fn step(&self, mut s: u32, b: u8) -> u32 {
        loop {
            if let Some(c) = self.child(s, b) {
                return c;
            }
            if s == 0 {
                return 0;
            }
            s = self.fail[s as usize];
        }
    }
}

static NO_SECRETS: Secrets = Secrets {
    values: Vec::new(),
    matcher: None,
    closed: false,
};

impl Secrets {
    /// An empty set: [`scrub`] leaves every line as it is.
    #[must_use]
    pub fn none() -> &'static Self {
        &NO_SECRETS
    }

    /// The values masked, unique, longest first (none when the set is past
    /// [`MAX_SECRET_BYTES`]).
    #[must_use]
    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Whether every line is masked whole: the values were past
    /// [`MAX_SECRET_BYTES`].
    #[must_use]
    pub fn masks_everything(&self) -> bool {
        self.closed
    }

    /// Marks in `reach` every match in `line` (see [`scrub_all`]); `false`:
    /// mask the whole line.
    fn mark(&self, line: &str, reach: &mut Vec<usize>) -> bool {
        if self.closed {
            return false;
        }
        let Some(m) = &self.matcher else {
            return true;
        };
        let mut s = 0;
        for (i, &b) in line.as_bytes().iter().enumerate() {
            s = m.step(s, b);
            let len = m.longest[s as usize] as usize;
            if len > 0 {
                let end = i + 1;
                if reach.is_empty() {
                    *reach = vec![0; line.len() + 1];
                }
                let start = end - len;
                reach[start] = reach[start].max(end);
            }
        }
        true
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.values.zeroize();
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secrets({} values)", self.values.len())
    }
}

/// Replaces every occurrence of a secret value (at least
/// [`MIN_SECRET_LEN`] bytes) with [`REDACTED`]. Occurrences that overlap
/// (one secret's end inside another's) become one masked span, as in the
/// build scrubber, so no part of either is left in clear; touching ones
/// stay two spans.
///
/// Time and memory are linear in the line whatever the secrets: one
/// automaton step per byte (amortized), and at each end position only the
/// longest value ending there (every shorter one lies inside it, so the
/// masked spans are the same). Values and lines are UTF-8, so every match starts
/// and ends on a character boundary.
#[must_use]
pub fn scrub<'a>(line: &'a str, secrets: &Secrets) -> Cow<'a, str> {
    scrub_all(line, [secrets])
}

/// [`scrub`] with several sets at once, as if they were one: matches of
/// every set are found in the original line before anything is replaced,
/// so a value of one set overlapping a value of another is masked as one
/// span too.
#[must_use]
pub fn scrub_all<'a, 's>(
    line: &'a str,
    sets: impl IntoIterator<Item = &'s Secrets>,
) -> Cow<'a, str> {
    // reach[i]: the furthest end of a match starting at byte i (0: none).
    let mut reach: Vec<usize> = Vec::new();
    for s in sets {
        if !s.mark(line, &mut reach) {
            return Cow::Owned(REDACTED.to_owned());
        }
    }
    if reach.is_empty() {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    let mut i = 0;
    while i < line.len() {
        if reach[i] == 0 {
            i += 1;
            continue;
        }
        // Extend over every match that starts inside the span.
        let mut end = reach[i];
        let mut j = i + 1;
        while j < end {
            end = end.max(reach[j]);
            j += 1;
        }
        out.push_str(&line[at..i]);
        out.push_str(REDACTED);
        at = end;
        i = end;
    }
    out.push_str(&line[at..]);
    Cow::Owned(out)
}

/// Secret values as [`scrub`] masks them: unique by value, longest first,
/// short ones dropped, multi-line values split into their lines as well
/// (with the same minimum: output arrives a line at a time, so each line
/// must be masked on its own; a line padded with spaces is kept as printed
/// and trimmed). The values given and the duplicates dropped are zeroized.
#[must_use]
pub fn secret_values(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for mut given in values {
        let v = given.trim_end_matches(['\n', '\r']);
        if v.contains('\n') {
            for raw in v.lines() {
                let raw = raw.trim_end_matches('\r');
                for l in [raw, raw.trim()] {
                    if l.len() >= MIN_SECRET_LEN {
                        out.push(l.to_owned());
                    }
                }
            }
        }
        if v.len() >= MIN_SECRET_LEN {
            out.push(v.to_owned());
        }
        given.zeroize();
    }
    // By length, then value: equal values end up next to each other.
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup_by(|later, kept| {
        let same = later == kept;
        if same {
            later.zeroize();
        }
        same
    });
    out
}

/// [`secret_values`] with the automaton [`scrub`] runs. Building takes time
/// and memory linear in the values: call it off async workers and keep the
/// result for as long as the same set masks lines. Past
/// [`MAX_SECRET_BYTES`] the set masks every line whole.
#[must_use]
pub fn prepare_secrets(values: impl IntoIterator<Item = String>) -> Secrets {
    prepare_exact(secret_values(values))
}

/// [`prepare_secrets`] over `values` exactly as given (no minimum length,
/// no splitting into lines): for callers that choose their own values,
/// like the build log [`crate::deploy::build::Scrubber`]. Sorted longest
/// first and made unique; duplicates are zeroized.
#[must_use]
pub fn prepare_exact(mut values: Vec<String>) -> Secrets {
    values.retain(|v| !v.is_empty());
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values.dedup_by(|later, kept| {
        let same = later == kept;
        if same {
            later.zeroize();
        }
        same
    });
    if values.is_empty() {
        return Secrets::default();
    }
    match Matcher::new(&values) {
        Some(m) => Secrets {
            values,
            matcher: Some(m),
            closed: false,
        },
        None => {
            values.zeroize();
            Secrets {
                values: Vec::new(),
                matcher: None,
                closed: true,
            }
        }
    }
}

/// Escapes `%`, `_` and `\` for a `LIKE ... ESCAPE '\'` pattern.
#[must_use]
pub fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_guessed() {
        let cases = [
            (r#"{"level":"error","msg":"x"}"#, Level::Error),
            (r#"{"severity": "WARNING"}"#, Level::Warn),
            ("time=1 level=debug msg=hi", Level::Debug),
            ("[ERROR] boom", Level::Error),
            ("WARN: disk", Level::Warn),
            ("2026-12-02 10:00:00 INFO started", Level::Info),
            ("panic: runtime error", Level::Error),
            ("GET / 200", Level::Unknown),
            ("", Level::Unknown),
        ];
        for (line, want) in cases {
            assert_eq!(level_of(line), want, "{line}");
        }
        assert_eq!(Level::from_i16(Level::Warn.as_i16()), Level::Warn);
    }

    #[test]
    fn secrets_are_scrubbed() {
        let secrets = prepare_secrets(vec![
            "hunter22".into(),
            "abc".into(),
            "hunter22-long".into(),
            "-----BEGIN KEY-----\nAAAABBBBCCCC\n-----END KEY-----\n".into(),
        ]);
        let values = secrets.values();
        assert_eq!(
            values[0].len(),
            values.iter().map(String::len).max().unwrap()
        );
        assert_eq!(
            scrub("pw=hunter22-long or hunter22 abc", &secrets),
            "pw=[redacted] or [redacted] abc"
        );
        assert_eq!(
            scrub("key line AAAABBBBCCCC", &secrets),
            "key line [redacted]"
        );
        assert!(matches!(scrub("nothing", &secrets), Cow::Borrowed(_)));
    }

    #[test]
    fn repetitive_secrets_stay_bounded() {
        let file: String = (0..32)
            .map(|i| if i % 2 == 0 { "aaaa\n" } else { "bbbb\n" })
            .collect();
        let secrets = prepare_secrets(vec![file.clone(), file]);
        // The file itself, then each distinct line once.
        assert_eq!(secrets.values().len(), 3, "{:?}", secrets.values());
        let line = "a".repeat(64 * 1024);
        let out = scrub(&line, &secrets);
        assert_eq!(out, REDACTED);
        let mixed = "xaaaabbbb".repeat(8 * 1024);
        // Touching matches stay two spans, both masked.
        assert_eq!(
            scrub(&mixed, &secrets),
            "x[redacted][redacted]".repeat(8 * 1024)
        );
    }

    /// Preparing a set and scrubbing with it stay fast whatever the
    /// secrets: runs of one byte (a secret file whose lines are `aaaa` up to
    /// 259 `a`s) and many distinct values that overlap one another
    /// everywhere (each state of the automaton then holds hundreds of
    /// matches).
    #[test]
    fn overlapping_secret_sets_stay_linear() {
        let started = std::time::Instant::now();
        let file: String = (4..260).map(|n| "a".repeat(n) + "\n").collect();
        let secrets = prepare_secrets(vec![file]);
        let runs_prepare = started.elapsed();
        let line = "a".repeat(16 * 1024);
        let started = std::time::Instant::now();
        assert_eq!(scrub(&line, &secrets), REDACTED);
        let runs_scan = started.elapsed();

        let values: Vec<String> = (4..132)
            .flat_map(|n| {
                let ab: String = "ab".repeat(n).chars().take(n).collect();
                let ba: String = "ba".repeat(n).chars().take(n).collect();
                [ab, ba]
            })
            .collect();
        assert_eq!(values.len(), 256);
        let started = std::time::Instant::now();
        let secrets = prepare_secrets(values);
        let distinct_prepare = started.elapsed();
        let line = "ab".repeat(8 * 1024);
        let started = std::time::Instant::now();
        assert_eq!(scrub(&line, &secrets), REDACTED);
        assert_eq!(
            scrub(&format!("x{line}y"), &secrets),
            format!("x{REDACTED}y")
        );
        let distinct_scan = started.elapsed();
        // Many values ending in the same long run: an automaton listing
        // every value that ends in each state would hold about
        // 512 * 256 * 126 entries here (16 million).
        let mut values: Vec<String> = (4..257).map(|n| "a".repeat(n)).collect();
        values.extend((0..512).map(|i| format!("{i:04}{}", "a".repeat(256))));
        let started = std::time::Instant::now();
        let secrets = prepare_secrets(values);
        let fan_prepare = started.elapsed();
        let started = std::time::Instant::now();
        let line = format!("x 0042{} y", "a".repeat(300));
        assert_eq!(scrub(&line, &secrets), "x [redacted] y");
        let fan_scan = started.elapsed();
        let timings = format!(
            "runs: prepare {runs_prepare:?}, scan {runs_scan:?}; \
             distinct: prepare {distinct_prepare:?}, scan {distinct_scan:?}; \
             fan: prepare {fan_prepare:?}, scan {fan_scan:?}"
        );
        for t in [
            runs_prepare,
            runs_scan,
            distinct_prepare,
            distinct_scan,
            fan_prepare,
            fan_scan,
        ] {
            assert!(t.as_secs_f64() < 1.0, "{timings}");
        }
        assert!(std::env::var_os("SCRUB_TIMINGS").is_none(), "{timings}");
    }

    /// The automaton masks exactly what every occurrence of every value
    /// covers, merged as before: checked against a direct search over
    /// small alphabets, where overlaps are everywhere.
    #[test]
    fn scrub_matches_a_direct_search() {
        fn direct(line: &str, values: &[String]) -> String {
            let mut reach = vec![0; line.len() + 1];
            for v in values {
                for start in 0..line.len() {
                    if line.is_char_boundary(start) && line[start..].starts_with(v.as_str()) {
                        reach[start] = reach[start].max(start + v.len());
                    }
                }
            }
            let (mut out, mut at, mut i) = (String::new(), 0, 0);
            while i < line.len() {
                if reach[i] == 0 {
                    i += 1;
                    continue;
                }
                let mut end = reach[i];
                let mut j = i + 1;
                while j < end {
                    end = end.max(reach[j]);
                    j += 1;
                }
                out.push_str(&line[at..i]);
                out.push_str(REDACTED);
                at = end;
                i = end;
            }
            out.push_str(&line[at..]);
            out
        }
        fn next(seed: &mut u64, n: usize) -> usize {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            usize::try_from(*seed % n as u64).unwrap()
        }
        fn word(seed: &mut u64, alphabet: &[&str], len: usize) -> String {
            (0..len)
                .map(|_| alphabet[next(seed, alphabet.len())])
                .collect()
        }
        let seed = &mut 0x9e37_79b9_7f4a_7c15_u64;
        for alphabet in [&["a", "b"][..], &["a", "b", "c"], &["a", "é"]] {
            for _ in 0..300 {
                let values: Vec<String> = (0..1 + next(seed, 6))
                    .map(|_| {
                        let len = 4 + next(seed, 5);
                        word(seed, alphabet, len)
                    })
                    .collect();
                let len = next(seed, 48);
                let line = word(seed, alphabet, len);
                let secrets = prepare_secrets(values);
                assert_eq!(
                    scrub(&line, &secrets),
                    direct(&line, secrets.values()),
                    "{line:?} {:?}",
                    secrets.values()
                );
            }
        }
    }

    /// Past the size bound no automaton is built and every line is masked
    /// whole; at the bound it is built as usual.
    #[test]
    fn oversized_secret_sets_mask_every_line() {
        let big: Vec<String> = (0..9u8)
            .map(|i| format!("{i}{}", "x".repeat(1024 * 1024)))
            .collect();
        let secrets = prepare_secrets(big);
        assert!(secrets.masks_everything());
        assert!(secrets.values().is_empty());
        assert_eq!(scrub("nothing secret here", &secrets), REDACTED);
        assert_eq!(scrub_all("plain", [Secrets::none(), &secrets]), REDACTED);

        // Runs of one byte reach the bound in a few thousand states.
        let mut runs: Vec<String> = Vec::new();
        let mut total = 0;
        for n in 4.. {
            if total + n > MAX_SECRET_BYTES - 16 {
                break;
            }
            total += n;
            runs.push("y".repeat(n));
        }
        runs.push("token-0123456789".into());
        let at_bound = prepare_secrets(runs.clone());
        assert!(!at_bound.masks_everything());
        assert_eq!(scrub("a token-0123456789 b", &at_bound), "a [redacted] b");
        // One byte past the bound.
        runs.push("z".repeat((MAX_SECRET_BYTES - total - 16 + 1).max(MIN_SECRET_LEN)));
        assert!(prepare_secrets(runs).masks_everything());
        assert!(!Secrets::none().masks_everything());
        assert_eq!(scrub("plain", Secrets::none()), "plain");
    }

    /// Sets scrubbed together mask a value of one overlapping a value of
    /// the other as one span, as one combined set would.
    #[test]
    fn sets_scrubbed_together_merge_overlaps() {
        let own = prepare_secrets(vec!["abcdefgh".into()]);
        let current = prepare_secrets(vec!["efgh1234".into()]);
        assert_eq!(
            scrub_all("x abcdefgh1234 y", [&own, &current]),
            "x [redacted] y"
        );
        assert_eq!(
            scrub_all("efgh1234abcdefgh", [&own, &current]),
            "[redacted][redacted]"
        );
        assert!(matches!(
            scrub_all("nothing", [&own, &current]),
            Cow::Borrowed(_)
        ));
    }

    /// Prepares sets of realistic shape at 1 MiB and at the bound (release
    /// build: `cargo test --release -- --ignored large_sets`).
    #[test]
    #[ignore = "timing report, run by hand"]
    #[allow(clippy::print_stderr)]
    fn large_sets_prepare_in_bounded_time() {
        for total in [1024 * 1024, MAX_SECRET_BYTES - 64 * 1024] {
            // Base64-looking tokens of 32-4096 bytes.
            let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
            let mut values = Vec::new();
            let mut size = 0;
            while size < total {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let len = 32 + usize::try_from(seed % 4064).unwrap();
                let v: String = (0..len)
                    .map(|i| {
                        let x = seed.rotate_left(u32::try_from(i % 64).unwrap()) as usize + i;
                        char::from(
                            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                                [x % 64],
                        )
                    })
                    .collect();
                size += v.len();
                values.push(v);
            }
            let started = std::time::Instant::now();
            let secrets = prepare_secrets(values);
            assert!(!secrets.masks_everything());
            eprintln!("{total} bytes: prepared in {:?}", started.elapsed());
        }
    }

    #[test]
    fn padded_lines_of_multiline_secrets_are_kept() {
        let secrets = prepare_secrets(vec!["  abc\nother-line\n".into()]);
        assert_eq!(scrub("value:  abc", &secrets), "value:[redacted]");
    }

    #[test]
    fn overlapping_secrets_are_masked_as_one_span() {
        let secrets = prepare_secrets(vec!["abcdefgh".into(), "efgh1234".into()]);
        assert_eq!(scrub("x abcdefgh1234 y", &secrets), "x [redacted] y");
        assert_eq!(scrub("efgh1234abcdefgh", &secrets), "[redacted][redacted]");
        assert_eq!(scrub("ééabcdefgh", &secrets), "éé[redacted]");
        assert!(matches!(scrub("nothing here", &secrets), Cow::Borrowed(_)));
    }

    #[test]
    fn short_lines_of_multiline_secrets_are_scrubbed() {
        // A secret file whose lines are short, printed one line at a time.
        let secrets = prepare_secrets(vec!["q7z9k1\nm4w8p2\nab\n".into()]);
        assert_eq!(scrub("q7z9k1", &secrets), REDACTED);
        assert_eq!(scrub("line m4w8p2 end", &secrets), "line [redacted] end");
        // Below the minimum stays (as for single-line values).
        assert_eq!(scrub("ab", &secrets), "ab");
    }

    #[test]
    fn like_patterns_are_escaped() {
        assert_eq!(escape_like(r"50%_off\x"), r"50\%\_off\\x");
    }
}
