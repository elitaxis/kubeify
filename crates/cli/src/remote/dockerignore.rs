//! `.dockerignore`, with Docker's rules (moby `patternmatcher`): one
//! pattern per line, `#` comments, `!` re-includes, `*` / `?` / `[...]`
//! within one path component, `**` across components, a leading `/` and
//! `./` ignored, and a pattern matching a directory excludes everything
//! under it (unless a later `!` pattern re-includes a path). The last
//! matching pattern decides.

use regex::Regex;

/// One compiled pattern.
#[derive(Debug)]
struct Pattern {
    re: Regex,
    exclusion: bool,
}

/// A parsed `.dockerignore`.
#[derive(Debug, Default)]
pub struct DockerIgnore {
    patterns: Vec<Pattern>,
}

/// Cleans a pattern like Go's `filepath.Clean` and drops a leading `/`.
fn clean(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !p.starts_with('/') {
                    parts.push("..");
                }
            }
            c => parts.push(c),
        }
    }
    parts.join("/")
}

/// Translates a cleaned pattern into an anchored regular expression.
fn to_regex(p: &str) -> Result<Regex, String> {
    let chars: Vec<char> = p.chars().collect();
    let mut re = String::from("^");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '*' => {
                if chars.get(i + 1) == Some(&'*') {
                    i += 1;
                    // `**/` matches zero or more directories.
                    if chars.get(i + 1) == Some(&'/') {
                        i += 1;
                        re.push_str("(.*/)?");
                    } else {
                        re.push_str(".*");
                    }
                } else {
                    re.push_str("[^/]*");
                }
            }
            '?' => re.push_str("[^/]"),
            '\\' => {
                i += 1;
                let next = chars
                    .get(i)
                    .ok_or_else(|| "a pattern ends with '\\'".to_owned())?;
                re.push_str(&regex::escape(&next.to_string()));
            }
            '[' => {
                let mut j = i + 1;
                let mut class = String::from("[");
                if chars.get(j) == Some(&'!') || chars.get(j) == Some(&'^') {
                    class.push('^');
                    j += 1;
                }
                let start = j;
                while j < chars.len() && (chars[j] != ']' || j == start) {
                    let ch = chars[j];
                    if ch == '\\' && j + 1 < chars.len() {
                        j += 1;
                        class.push_str(&regex::escape(&chars[j].to_string()));
                    } else if ch == '[' || ch == '&' || ch == '~' {
                        class.push('\\');
                        class.push(ch);
                    } else {
                        class.push(ch);
                    }
                    j += 1;
                }
                if j >= chars.len() {
                    return Err(format!("unclosed '[' in {p:?}"));
                }
                class.push(']');
                re.push_str(&class);
                i = j;
            }
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re.push('$');
    Regex::new(&re).map_err(|e| format!("invalid pattern {p:?}: {e}"))
}

impl DockerIgnore {
    /// Parses a `.dockerignore`.
    ///
    /// # Errors
    /// An invalid pattern (unclosed `[`, trailing `\`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut patterns = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (exclusion, raw) = match line.strip_prefix('!') {
                Some(r) => (true, r.trim()),
                None => (false, line),
            };
            let cleaned = clean(raw);
            if cleaned.is_empty() {
                continue;
            }
            patterns.push(Pattern {
                re: to_regex(&cleaned)?,
                exclusion,
            });
        }
        Ok(Self { patterns })
    }

    /// Whether any `!` pattern exists (then excluded directories are still
    /// walked: something under them may be re-included).
    #[must_use]
    pub fn has_exclusions(&self) -> bool {
        self.patterns.iter().any(|p| p.exclusion)
    }

    /// Whether `path` (relative, `/`-separated) is left out of the context.
    #[must_use]
    pub fn excludes(&self, path: &str) -> bool {
        // The path itself and each parent directory, as moby's
        // `MatchesOrParentMatches`.
        let mut candidates = vec![path];
        let mut p = path;
        while let Some((parent, _)) = p.rsplit_once('/') {
            candidates.push(parent);
            p = parent;
        }
        let mut excluded = false;
        for pat in &self.patterns {
            if candidates.iter().any(|c| pat.re.is_match(c)) {
                excluded = !pat.exclusion;
            }
        }
        excluded
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn di(t: &str) -> DockerIgnore {
        DockerIgnore::parse(t).unwrap()
    }

    #[test]
    fn basic_patterns_and_directories() {
        let d = di("# comment\n\nnode_modules\n*.log\n/build\n./tmp/\n");
        assert!(d.excludes("node_modules"));
        assert!(d.excludes("node_modules/a/b.js"));
        assert!(d.excludes("debug.log"));
        // `*` stays in one component: `*.log` is only top level.
        assert!(!d.excludes("logs/debug.log"));
        assert!(d.excludes("build/out.o"));
        assert!(d.excludes("tmp/x"));
        assert!(!d.excludes("src/main.rs"));
        assert!(!d.excludes("src/node_modules_x"));
    }

    #[test]
    fn double_star_and_exceptions() {
        let d = di("**/*.log\n!keep/important.log\n");
        assert!(d.excludes("a/b/c.log"));
        assert!(d.excludes("top.log"));
        assert!(!d.excludes("keep/important.log"));
        assert!(d.has_exclusions());
        let d = di("*\n!src\n!Dockerfile\n");
        assert!(d.excludes("README.md"));
        assert!(!d.excludes("Dockerfile"));
        assert!(!d.excludes("src/lib.rs"));
        // The last match wins.
        let d = di("!a.txt\na.txt\n");
        assert!(d.excludes("a.txt"));
    }

    #[test]
    fn character_classes_and_escapes() {
        let d = di("file[0-9].txt\n[!a]x\nq?.md\nliteral\\*star\n");
        assert!(d.excludes("file3.txt"));
        assert!(!d.excludes("filex.txt"));
        assert!(d.excludes("bx"));
        assert!(!d.excludes("ax"));
        assert!(d.excludes("q1.md"));
        assert!(!d.excludes("q/.md"));
        assert!(d.excludes("literal*star"));
        assert!(!d.excludes("literalXstar"));
        assert!(DockerIgnore::parse("bad[").is_err());
    }

    #[test]
    fn cleaning() {
        assert_eq!(clean("/a/./b/../c/"), "a/c");
        assert_eq!(clean("./x"), "x");
        let d = di("a/../b\n");
        assert!(d.excludes("b"));
    }
}
