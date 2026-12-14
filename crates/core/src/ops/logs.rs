//! Container logs: secret scrubbing, level heuristic, search input.

use std::borrow::Cow;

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

/// Replaces every occurrence of a secret value (at least
/// [`MIN_SECRET_LEN`] bytes) with [`REDACTED`]. Occurrences that overlap
/// (one secret's end inside another's) become one masked span, as in the
/// build scrubber, so no part of either is left in clear.
#[must_use]
pub fn scrub<'a>(line: &'a str, secrets: &[String]) -> Cow<'a, str> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for s in secrets {
        if s.len() < MIN_SECRET_LEN {
            continue;
        }
        // Every start, overlapping ones included.
        let mut from = 0;
        while let Some(i) = line[from..].find(s.as_str()) {
            let start = from + i;
            spans.push((start, start + s.len()));
            from = start + line[start..].chars().next().map_or(1, char::len_utf8);
        }
    }
    if spans.is_empty() {
        return Cow::Borrowed(line);
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    let mut i = 0;
    while i < spans.len() {
        let (start, mut end) = spans[i];
        i += 1;
        while i < spans.len() && spans[i].0 < end {
            end = end.max(spans[i].1);
            i += 1;
        }
        out.push_str(&line[at..start]);
        out.push_str(REDACTED);
        at = end;
    }
    out.push_str(&line[at..]);
    Cow::Owned(out)
}

/// Orders secrets for [`scrub`]: unique, longest first, short ones dropped,
/// multi-line values split into their lines as well (with the same minimum:
/// output arrives a line at a time, so each line must be masked on its own).
#[must_use]
pub fn prepare_secrets(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        let v = v.trim_end_matches(['\n', '\r']).to_owned();
        if v.contains('\n') {
            for l in v.lines() {
                let l = l.trim();
                if l.len() >= MIN_SECRET_LEN {
                    out.push(l.to_owned());
                }
            }
        }
        if v.len() >= MIN_SECRET_LEN {
            out.push(v);
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out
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
        assert_eq!(
            secrets[0].len(),
            secrets.iter().map(String::len).max().unwrap()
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
