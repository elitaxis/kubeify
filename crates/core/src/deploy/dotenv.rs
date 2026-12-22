//! `.env` import and export.
//!
//! Accepted input, one variable per line:
//!
//! ```text
//! # comment
//! NAME=value                  # trailing comments after unquoted values
//! export NAME=value
//! NAME="double quoted: \n \t \" \\ \$ escapes, may span lines"
//! NAME='single quoted, literal'
//! NAME=                       # empty value
//! ```
//!
//! Export writes `NAME=value` unquoted when the value is "simple" and
//! double-quoted with escapes otherwise, so import(export(x)) == x.

use crate::validate::EnvVarName;

/// A parse failure (1-based line).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Line {line}: {message}")]
pub struct DotenvError {
    /// Line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

/// Most variables in one import.
pub const MAX_ENTRIES: usize = 1000;

/// Parses a `.env` document into `(name, value)` pairs in order. Names are
/// validated with the user rules (reserved `KUBEIFY_` prefix refused).
pub fn parse(input: &str) -> Result<Vec<(String, String)>, DotenvError> {
    let mut out = Vec::new();
    let mut lines = input.lines().enumerate().peekable();
    while let Some((idx, raw)) = lines.next() {
        let line_no = idx + 1;
        let err = |m: &str| DotenvError {
            line: line_no,
            message: m.to_owned(),
        };
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let (name, rest) = line
            .split_once('=')
            .ok_or_else(|| err("Enter the variable as NAME=value."))?;
        let name = name.trim();
        EnvVarName::parse_user(name).map_err(|e| err(&e.to_string()))?;
        let rest = rest.trim_start();
        let value = if let Some(body) = rest.strip_prefix('"') {
            let mut buf = body.to_owned();
            loop {
                if let Some((v, tail)) = take_double_quoted(&buf) {
                    let tail = tail.trim();
                    if !(tail.is_empty() || tail.starts_with('#')) {
                        return Err(err("Remove the extra text after the closing quote."));
                    }
                    break v;
                }
                match lines.next() {
                    Some((_, more)) => {
                        buf.push('\n');
                        buf.push_str(more);
                    }
                    None => return Err(err("Add the closing double quote.")),
                }
            }
        } else if let Some(body) = rest.strip_prefix('\'') {
            let end = body
                .find('\'')
                .ok_or_else(|| err("Add the closing single quote."))?;
            let tail = body[end + 1..].trim();
            if !(tail.is_empty() || tail.starts_with('#')) {
                return Err(err("Remove the extra text after the closing quote."));
            }
            body[..end].to_owned()
        } else {
            let v = match rest.find(" #") {
                Some(i) => &rest[..i],
                None => rest,
            };
            v.trim_end().to_owned()
        };
        out.push((name.to_owned(), value));
        if out.len() > MAX_ENTRIES {
            return Err(err(&format!(
                "Import up to {MAX_ENTRIES} variables at a time."
            )));
        }
    }
    Ok(out)
}

/// Reads a double-quoted body up to the closing quote; `None` if the quote
/// is not closed yet.
fn take_double_quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, other)) => out.push(other),
                None => return None,
            },
            other => out.push(other),
        }
    }
    None
}

fn is_simple(v: &str) -> bool {
    v.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'+' | b',' | b'=' | b'%'
            )
    })
}

/// Formats one `NAME=value` line.
#[must_use]
pub fn format_line(name: &str, value: &str) -> String {
    if is_simple(value) {
        return format!("{name}={value}");
    }
    let mut q = String::with_capacity(value.len() + 2);
    q.push('"');
    for c in value.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            '\n' => q.push_str("\\n"),
            '\r' => q.push_str("\\r"),
            '\t' => q.push_str("\\t"),
            other => q.push(other),
        }
    }
    q.push('"');
    format!("{name}={q}")
}

/// Formats a document (one line per pair, trailing newline).
#[must_use]
pub fn format<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut out = String::new();
    for (n, v) in pairs {
        out.push_str(&format_line(n, v));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_forms() {
        let doc = "# header\n\nA=1\nexport B = two words # comment\nC=\"line1\\nline2 \\\"q\\\"\"\nD='lit $X \\n'\nE=\nF=\"multi\nline\"\nG=a#b\n";
        let got = parse(doc).unwrap();
        assert_eq!(
            got,
            vec![
                ("A".into(), "1".into()),
                ("B".into(), "two words".into()),
                ("C".into(), "line1\nline2 \"q\"".into()),
                ("D".into(), "lit $X \\n".into()),
                ("E".into(), String::new()),
                ("F".into(), "multi\nline".into()),
                ("G".into(), "a#b".into()),
            ]
        );
    }

    #[test]
    fn rejects_bad_input() {
        for (doc, line) in [
            ("NOEQUALS", 1),
            ("A=1\n1BAD=x", 2),
            ("KUBEIFY_X=1", 1),
            ("A=\"open", 1),
            ("A='open", 1),
            ("A=\"x\" trailing", 1),
        ] {
            assert_eq!(parse(doc).unwrap_err().line, line, "{doc}");
        }
    }

    #[test]
    fn round_trips() {
        let pairs = [
            ("A", "simple-value_1.2:3/x@y"),
            ("B", "has space"),
            ("C", "quote \" and \\ and \n newline\ttab"),
            ("D", ""),
            ("E", "${{ shared.db.URL }}"),
            ("F", "#notacomment"),
        ];
        let doc = format(pairs.iter().map(|(a, b)| (*a, *b)));
        let back = parse(&doc).unwrap();
        let want: Vec<(String, String)> = pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        assert_eq!(back, want, "{doc}");
    }
}
