//! Container logs: secret scrubbing, level heuristic, search input.

use std::borrow::Cow;
use std::collections::HashMap;

use aho_corasick::Anchored;
use aho_corasick::automaton::{Automaton, StateID};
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

/// Secret values prepared for [`scrub`] by [`prepare_secrets`]: the values
/// and an Aho-Corasick automaton over them, built once per set. The values
/// are zeroized when dropped (the automaton's tables are freed, not wiped).
#[derive(Default)]
pub struct Secrets {
    values: Vec<String>,
    matcher: Option<Matcher>,
}

struct Matcher {
    nfa: aho_corasick::nfa::noncontiguous::NFA,
    /// The longest value ending in each match state.
    longest: HashMap<StateID, usize>,
}

static NO_SECRETS: Secrets = Secrets {
    values: Vec::new(),
    matcher: None,
};

impl Secrets {
    /// An empty set: [`scrub`] leaves every line as it is.
    #[must_use]
    pub fn none() -> &'static Self {
        &NO_SECRETS
    }

    /// The values masked, unique, longest first.
    #[must_use]
    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Whether there is nothing to mask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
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

/// The longest value matching in `sid`.
fn longest_at(nfa: &impl Automaton, sid: StateID) -> usize {
    (0..nfa.match_len(sid))
        .map(|i| nfa.pattern_len(nfa.match_pattern(sid, i)))
        .max()
        .unwrap_or(0)
}

impl Matcher {
    fn new(values: &[String]) -> Option<Self> {
        let nfa = aho_corasick::nfa::noncontiguous::NFA::builder()
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(values)
            .ok()?;
        let start = nfa.start_state(Anchored::No).ok()?;
        // A search only ever stands in a state that spells a prefix of some
        // value, and walking each value from the start goes through exactly
        // those: the longest match of every match state is known up front,
        // so a scan costs one step per byte however many values match there.
        let mut longest = HashMap::new();
        for v in values {
            let mut sid = start;
            for &b in v.as_bytes() {
                sid = nfa.next_state(Anchored::No, sid, b);
                if nfa.is_match(sid) {
                    longest.entry(sid).or_insert_with(|| longest_at(&nfa, sid));
                }
            }
        }
        Some(Self { nfa, longest })
    }
}

/// Replaces every occurrence of a secret value (at least
/// [`MIN_SECRET_LEN`] bytes) with [`REDACTED`]. Occurrences that overlap
/// (one secret's end inside another's) become one masked span, as in the
/// build scrubber, so no part of either is left in clear; touching ones
/// stay two spans.
///
/// Time and memory are linear in the line whatever the secrets: one
/// automaton step per byte, and at each end position only the longest
/// value ending there (every shorter one lies inside it, so the masked
/// spans are the same). Values and lines are UTF-8, so every match starts
/// and ends on a character boundary.
#[must_use]
pub fn scrub<'a>(line: &'a str, secrets: &Secrets) -> Cow<'a, str> {
    let Some(m) = &secrets.matcher else {
        // No automaton for a non-empty set (past the builder's size
        // limits, far beyond any real set): mask the whole line.
        return if secrets.values.is_empty() {
            Cow::Borrowed(line)
        } else {
            Cow::Owned(REDACTED.to_owned())
        };
    };
    let Ok(mut sid) = m.nfa.start_state(Anchored::No) else {
        return Cow::Owned(REDACTED.to_owned());
    };
    // reach[i]: the furthest end of a match starting at byte i (0: none).
    let mut reach: Vec<usize> = Vec::new();
    for (i, &b) in line.as_bytes().iter().enumerate() {
        sid = m.nfa.next_state(Anchored::No, sid, b);
        if !m.nfa.is_special(sid) {
            continue;
        }
        if m.nfa.is_dead(sid) {
            // Never with standard semantics; fail closed if it were.
            return Cow::Owned(REDACTED.to_owned());
        }
        if m.nfa.is_match(sid) {
            let len = m
                .longest
                .get(&sid)
                .copied()
                .unwrap_or_else(|| longest_at(&m.nfa, sid));
            let end = i + 1;
            if reach.is_empty() {
                reach = vec![0; line.len() + 1];
            }
            let start = end - len;
            reach[start] = reach[start].max(end);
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
/// and trimmed). Sets of values combine by concatenating them and calling
/// this again.
#[must_use]
pub fn secret_values(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        let v = v.trim_end_matches(['\n', '\r']).to_owned();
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
            out.push(v);
        }
    }
    // By length, then value: equal values end up next to each other.
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// [`secret_values`] with the automaton [`scrub`] runs, built once: keep
/// the result for as long as the same set masks lines.
#[must_use]
pub fn prepare_secrets(values: impl IntoIterator<Item = String>) -> Secrets {
    let values = secret_values(values);
    let matcher = if values.is_empty() {
        None
    } else {
        Matcher::new(&values)
    };
    Secrets { values, matcher }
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

    /// Scrubbing time stays linear in the line, whatever the secrets: runs
    /// of one byte (a secret file whose lines are `aaaa` up to 259 `a`s)
    /// and many distinct values that overlap one another everywhere.
    #[test]
    fn overlapping_secret_sets_stay_linear() {
        let line = "a".repeat(16 * 1024);
        let file: String = (4..260).map(|n| "a".repeat(n) + "\n").collect();
        let secrets = prepare_secrets(vec![file]);
        let started = std::time::Instant::now();
        assert_eq!(scrub(&line, &secrets), REDACTED);
        let runs = started.elapsed();

        let line = "ab".repeat(8 * 1024);
        let values: Vec<String> = (4..132)
            .flat_map(|n| {
                let ab: String = "ab".repeat(n).chars().take(n).collect();
                let ba: String = "ba".repeat(n).chars().take(n).collect();
                [ab, ba]
            })
            .collect();
        assert_eq!(values.len(), 256);
        let secrets = prepare_secrets(values);
        let started = std::time::Instant::now();
        assert_eq!(scrub(&line, &secrets), REDACTED);
        assert_eq!(
            scrub(&format!("x{line}y"), &secrets),
            format!("x{REDACTED}y")
        );
        let distinct = started.elapsed();
        assert!(runs.as_secs_f64() < 1.0, "runs took {runs:?}");
        assert!(distinct.as_secs_f64() < 1.0, "distinct took {distinct:?}");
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
