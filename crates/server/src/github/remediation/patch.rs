//! Plans a dependency update for one manifest from image scan findings.
//!
//! Pure and conservative: only a dependency pinned to exactly the scanned
//! version is changed, only its version text is replaced, and whatever
//! cannot be read with certainty is left alone. No change is `None`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use kubeify_core::vulnscan::Finding;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};

/// Options of a requirements file that change neither which files are read
/// nor how a pin is checked. Any other option (`-r`, `-c`,
/// `--require-hashes`, …) leaves the file alone.
const PIP_OPTIONS: [&str; 7] = [
    "-i",
    "--index-url",
    "--extra-index-url",
    "--trusted-host",
    "--prefer-binary",
    "--only-binary",
    "--no-binary",
];

pub(super) struct Patch {
    pub(super) content: String,
    ecosystem: Ecosystem,
    // Original pins that changed, keyed by normalized package name.
    updated: HashMap<String, String>,
}

impl Patch {
    pub(super) fn addresses(&self, f: &Finding) -> bool {
        f.fixed.is_some()
            && self.ecosystem.has(&f.source)
            && self.updated.get(&self.ecosystem.name(&f.package)) == Some(&f.installed)
    }
}

/// `content` of the repository's root manifest `path` (`requirements.txt`
/// or `package.json`) with vulnerable exact pins raised to a fixed version;
/// `None` when nothing can be changed safely.
///
/// A new version is always one the findings name, and it fixes every given
/// finding of the pinned version that has a fix. It can be a new major
/// version when no lower one does. Lockfiles are the caller's concern.
pub(super) fn patch(
    path: &str,
    content: &str,
    findings: &[Finding],
    current: &[(Finding, bool)],
) -> Option<Patch> {
    // Python also ends lines at some of these, so they could hide one.
    let unsafe_char = |c: char| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')
    };
    if content.replace("\r\n", "\n").contains(unsafe_char) {
        return None;
    }
    let (ecosystem, dependencies) = match path {
        "requirements.txt" => (Ecosystem::Python, requirements(content)?),
        "package.json" => (Ecosystem::Npm, package_json(content)?),
        _ => return None,
    };
    let mut packages = HashMap::<String, Vec<&Finding>>::new();
    let candidates: HashSet<_> = findings
        .iter()
        .filter(|f| f.fixed.is_some() && ecosystem.has(&f.source))
        .map(|f| (ecosystem.name(&f.package), f.installed.as_str()))
        .collect();
    // Older reports still constrain which versions are safe to choose.
    for (f, _) in current
        .iter()
        .filter(|(f, root)| *root && ecosystem.has(&f.source))
    {
        packages
            .entry(ecosystem.name(&f.package))
            .or_default()
            .push(f);
    }
    let mut seen = HashSet::new();
    let mut updated = HashMap::new();
    let mut edits = Vec::new();
    for d in &dependencies {
        if !seen.insert(&d.name) {
            packages.remove(&d.name);
        }
    }
    for d in &dependencies {
        if !candidates.contains(&(d.name.clone(), d.version)) {
            continue;
        }
        let Some(fixed) = packages
            .get(&d.name)
            .and_then(|fs| upgrade(ecosystem, d, fs))
        else {
            continue;
        };
        // Both parsers borrow the original pin directly from the manifest.
        let at = d.version.as_ptr().addr() - content.as_ptr().addr();
        edits.push((at, d.version, fixed));
        updated.insert(d.name.clone(), d.version.to_owned());
    }
    if edits.is_empty() {
        return None;
    }
    // Last first, so earlier offsets stay valid.
    edits.sort_unstable_by_key(|e| std::cmp::Reverse(e.0));
    let mut out = content.to_owned();
    for (at, old, new) in edits {
        out.replace_range(at..at + old.len(), new);
    }
    Some(Patch {
        content: out,
        ecosystem,
        updated,
    })
}

/// A dependency the manifest declares.
struct Dependency<'a> {
    /// Name, as [`Ecosystem::name`] writes it.
    name: String,
    /// The declared version, a slice of the manifest; empty when it must
    /// not be changed (kept to notice duplicates).
    version: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Python,
    Npm,
}

/// Group advisories that can change the same version pin.
pub(in crate::github) fn pin(f: &Finding) -> (&str, String, &str) {
    let (kind, name) = if Ecosystem::Python.has(&f.source) {
        ("pip", Ecosystem::Python.name(&f.package))
    } else if Ecosystem::Npm.has(&f.source) {
        ("npm", f.package.clone())
    } else {
        (f.source.as_str(), f.package.clone())
    };
    (kind, name, &f.installed)
}

impl Ecosystem {
    /// Whether Trivy's result type is of this ecosystem.
    fn has(self, source: &str) -> bool {
        match self {
            Self::Python => matches!(source, "python-pkg" | "pip"),
            Self::Npm => matches!(source, "node-pkg" | "npm"),
        }
    }

    /// A package name in its comparable form (PEP 503 for Python).
    fn name(self, name: &str) -> String {
        match self {
            Self::Python => name
                .split(['-', '_', '.'])
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("-")
                .to_ascii_lowercase(),
            Self::Npm => name.to_owned(),
        }
    }

    /// A final release's numbers without trailing zeros (`2.0` is `2`).
    /// Pre-releases, ranges and anything else are `None`.
    fn version(self, text: &str) -> Option<Vec<u64>> {
        if self == Self::Npm && semver::Version::parse(text).is_err() {
            return None;
        }
        let number = |part: &str| {
            let digits = part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        };
        let mut parts = text.split('.').map(number).collect::<Option<Vec<u64>>>()?;
        while parts.last() == Some(&0) {
            parts.pop();
        }
        Some(parts)
    }
}

/// The lowest version that fixes every fixable finding of `dependency`.
/// `None` when there is none, or when a finding's fix cannot be read.
fn upgrade<'f>(
    ecosystem: Ecosystem,
    dependency: &Dependency<'_>,
    findings: &[&'f Finding],
) -> Option<&'f str> {
    let current = ecosystem.version(dependency.version)?;
    // The fixed versions of each finding (one per maintained release line).
    let mut fixes = Vec::new();
    // Other copies in the image: versions known to be vulnerable too.
    let mut vulnerable = Vec::new();
    for finding in findings {
        if finding.installed != dependency.version {
            vulnerable.extend(ecosystem.version(&finding.installed));
        } else if let Some(fixed) = &finding.fixed {
            let versions = fixed.split(',').map(str::trim);
            fixes.push(
                versions
                    .map(|v| Some((ecosystem.version(v)?, v)))
                    .collect::<Option<Vec<_>>>()?,
            );
        }
    }
    fixes
        .iter()
        .flatten()
        .filter(|(v, _)| *v > current && !vulnerable.contains(v))
        .filter(|(v, _)| fixes.iter().all(|fixed| is_fixed(v, fixed)))
        .min()
        .map(|(_, text)| *text)
}

/// Whether `version` has the fix released in `fixed`: it is one of them,
/// newer than all of them, or newer than all those of its own
/// `major.minor` line. `5.0.1` does not have a fix made in `4.2.8` and
/// `5.0.2`.
fn is_fixed(version: &[u64], fixed: &[(Vec<u64>, &str)]) -> bool {
    let line = |v: &[u64]| [0, 1].map(|i| v.get(i).copied().unwrap_or(0));
    let older = |v: &Vec<u64>| v.as_slice() <= version;
    let mut same_line = fixed
        .iter()
        .map(|(v, _)| v)
        .filter(|v| line(v) == line(version))
        .peekable();
    fixed.iter().any(|(v, _)| v == version)
        || fixed.iter().all(|(v, _)| older(v))
        || (same_line.peek().is_some() && same_line.all(older))
}

/// The requirements of a pip requirements file. `None` when it is generated
/// (its source would undo the change), checks hashes, reads other files or
/// continues lines.
fn requirements(content: &str) -> Option<Vec<Dependency<'_>>> {
    if content.contains("--hash") || content.contains("autogenerated by") {
        return None;
    }
    let mut out = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.ends_with('\\') {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('-') {
            let mut words = line.split_whitespace();
            let option = words.next()?.split('=').next()?;
            if !PIP_OPTIONS.contains(&option) || words.any(|w| w.starts_with('-')) {
                return None;
            }
            continue;
        }
        let end = line
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
            .unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        out.push(Dependency {
            name: Ecosystem::Python.name(name),
            version: pinned(rest).unwrap_or_default(),
        });
    }
    Some(out)
}

/// The version in what follows a requirement's name, when it is one exact
/// pin: `[extras] == 1.2.3`, then nothing, a marker or a comment.
fn pinned(rest: &str) -> Option<&str> {
    let mut rest = rest.trim_start();
    if let Some(extras) = rest.strip_prefix('[') {
        rest = extras.split_once(']')?.1.trim_start();
    }
    let rest = rest.strip_prefix("==")?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(rest.len());
    let (version, tail) = rest.split_at(end);
    let after = tail.trim_start();
    // pip needs a space before a comment.
    let comment = after.starts_with('#') && after.len() < tail.len();
    (after.is_empty() || after.starts_with(';') || comment).then_some(version)
}

/// The parts of a `package.json` that decide a direct dependency's version.
/// Serde refuses a repeated section.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest<'a> {
    #[serde(borrow, default)]
    dependencies: Entries<'a>,
    #[serde(borrow, default)]
    dev_dependencies: Entries<'a>,
    #[serde(borrow, default)]
    optional_dependencies: Entries<'a>,
    #[serde(borrow, default)]
    peer_dependencies: Entries<'a>,
    overrides: Option<IgnoredAny>,
    resolutions: Option<IgnoredAny>,
    pnpm: Option<IgnoredAny>,
}

/// A JSON object of strings: repeated keys are kept, and strings are slices
/// of the input (one with an escape is an error).
#[derive(Default)]
struct Entries<'a>(Vec<(&'a str, &'a str)>);

impl<'de: 'a, 'a> Deserialize<'de> for Entries<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;

        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = Entries<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }

        deserializer.deserialize_map(EntriesVisitor)
    }
}

/// The direct dependencies of a `package.json`. `None` when it is not valid
/// or also sets versions another way (`overrides`, `resolutions`, `pnpm`).
fn package_json(content: &str) -> Option<Vec<Dependency<'_>>> {
    let manifest: Manifest<'_> = serde_json::from_str(content).ok()?;
    if manifest.overrides.is_some() || manifest.resolutions.is_some() || manifest.pnpm.is_some() {
        return None;
    }
    let installed = [
        manifest.dependencies,
        manifest.dev_dependencies,
        manifest.optional_dependencies,
    ];
    let peers = manifest.peer_dependencies.0.into_iter();
    Some(
        installed
            .into_iter()
            .flat_map(|section| section.0)
            // A peer dependency is the consumer's choice: never changed.
            .chain(peers.map(|(name, _)| (name, "")))
            .map(|(name, version)| Dependency {
                name: Ecosystem::Npm.name(name),
                version,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use kubeify_core::vulnscan::{Finding, Severity};

    fn patch(path: &str, content: &str, findings: &[Finding]) -> Option<String> {
        let current: Vec<_> = findings.iter().cloned().map(|f| (f, true)).collect();
        super::patch(path, content, findings, &current).map(|p| p.content)
    }

    fn finding(source: &str, package: &str, installed: &str, fixed: &str) -> Finding {
        Finding {
            id: "CVE-2026-0001".to_owned(),
            severity: Severity::High,
            package: package.to_owned(),
            installed: installed.to_owned(),
            fixed: (!fixed.is_empty()).then(|| fixed.to_owned()),
            source: source.to_owned(),
            title: None,
            url: None,
        }
    }

    fn pip(content: &str, findings: &[(&str, &str, &str)]) -> Option<String> {
        let findings: Vec<_> = findings
            .iter()
            .map(|(p, i, f)| finding("python-pkg", p, i, f))
            .collect();
        patch("requirements.txt", content, &findings)
    }

    fn npm(content: &str, findings: &[(&str, &str, &str)]) -> Option<String> {
        let findings: Vec<_> = findings
            .iter()
            .map(|(p, i, f)| finding("node-pkg", p, i, f))
            .collect();
        patch("package.json", content, &findings)
    }

    #[test]
    fn requirements_keep_their_formatting() {
        let content = "--index-url https://pypi.org/simple\r\n# web\r\n\
                       Zope_Interface[test] == 5.0  # keep\r\nflask>=2\r\n\
                       jinja2==3.1.2 ; python_version > \"3.8\"";
        let findings = [
            ("zope.interface", "5.0", "5.0.1"),
            ("Jinja2", "3.1.2", "3.1.10"),
            ("flask", "2.0.0", "2.2.5"),
        ];
        let expected = content.replace("5.0 ", "5.0.1 ").replace("3.1.2", "3.1.10");
        assert_eq!(pip(content, &findings), Some(expected));
    }

    #[test]
    fn requirements_that_are_not_one_exact_pin_are_left_alone() {
        for content in [
            "a>=1.0",
            "a===1.0",
            "a==1.0.*",
            "a==1.0,<2",
            "a==1.0rc1",
            "a==1.0#x",
            "a==1.0.0",
            "a @ https://example.com/a-1.0.whl",
            "a==1.0\nA==1.0",
            "a==1.0\na>=0.9",
            "a==1.0 \\\n",
            "a==1.0 --hash=sha256:00",
            "--require-hashes\na==1.0",
            "-r base.txt\na==1.0",
            "-i https://example.com -c c.txt\na==1.0",
            "# This file is autogenerated by pip-compile\na==1.0",
            "a==1.0\rb==1.0",
            "a==1.0\u{2028}a==1.0",
        ] {
            assert_eq!(pip(content, &[("a", "1.0", "1.1")]), None, "{content:?}");
        }
    }

    #[test]
    fn picks_the_lowest_version_with_every_fix() {
        let fixed = |findings: &[(&str, &str)]| {
            let findings: Vec<_> = findings.iter().map(|(i, f)| ("a", *i, *f)).collect();
            pip("a==4.2.1", &findings).map(|s| s.replace("a==", ""))
        };
        let some = |v: &str| Some(v.to_owned());
        assert_eq!(fixed(&[("4.2.1", "5.0.2, 4.2.8")]), some("4.2.8"));
        let two_lines = [("4.2.1", "4.2.8, 5.0.2"), ("4.2.1", "4.2.10, 5.0.4")];
        assert_eq!(fixed(&two_lines), some("4.2.10"));
        // 5.0.1 has the second fix but not the first.
        let none_common = [("4.2.1", "4.2.8, 5.0.2"), ("4.2.1", "5.0.1")];
        assert_eq!(fixed(&none_common), some("5.0.2"));
        // A finding without a fix does not hold back the others.
        assert_eq!(fixed(&[("4.2.1", ""), ("4.2.1", "4.2.2")]), some("4.2.2"));
        // Another copy in the image shows 4.2.2 is vulnerable.
        assert_eq!(fixed(&[("4.2.2", ""), ("4.2.1", "4.2.2")]), None);
        for refused in [
            "", "4.2.1", "4.2.1.0", "4.1.9", "5.0rc1", ">=4.2.2", "4.2.2, x", "4.2.2\nb",
        ] {
            assert_eq!(fixed(&[("4.2.1", refused)]), None, "{refused:?}");
        }
        assert_eq!(fixed(&[("4.2.1", "4.2.2"), ("4.2.1", "unknown")]), None);
        assert_eq!(fixed(&[("4.2.0", "4.2.2")]), None);
    }

    #[test]
    fn package_json_changes_only_the_versions() {
        let content = "{\n\t\"version\": \"1.0.0\",\n\t\"devDependencies\": { \"b\":\"1.0.0\" },\n\
                       \t\"dependencies\": {\"@x/a\" : \"1.0.0\", \"c\": \"^1.0.0\"}\n}\n";
        let findings = [
            ("@x/a", "1.0.0", "1.0.10"),
            ("b", "1.0.0", "1.2.0"),
            ("c", "1.0.0", "1.0.1"),
        ];
        let expected = content
            .replace("\"b\":\"1.0.0\"", "\"b\":\"1.2.0\"")
            .replace("\"@x/a\" : \"1.0.0\"", "\"@x/a\" : \"1.0.10\"");
        assert_eq!(npm(content, &findings), Some(expected));
    }

    #[test]
    fn ambiguous_package_json_is_left_alone() {
        for content in [
            r#"{"dependencies":{"a":"1.0.0","a":"1.0.0"}}"#,
            r#"{"dependencies":{"a":"1.0.0"},"dependencies":{}}"#,
            r#"{"dependencies":{"a":"1.0.0"},"devDependencies":{"a":"1.0.0"}}"#,
            r#"{"dependencies":{"a":"1.0.0"},"peerDependencies":{"a":"1"}}"#,
            r#"{"peerDependencies":{"a":"1.0.0"}}"#,
            r#"{"dependencies":{"a":"1.0.0"},"overrides":{"a":"1.0.0"}}"#,
            r#"{"dependencies":{"\u0061":"1.0.0"}}"#,
            r#"{"dependencies":{"a":"npm:b@1.0.0"}}"#,
            r#"{"dependencies":{"a":"1.0.0"}"#,
        ] {
            assert_eq!(npm(content, &[("a", "1.0.0", "1.0.1")]), None, "{content}");
        }
        let content = r#"{"dependencies":{"a":"1.0.0"}}"#;
        for refused in [
            "1.1",
            "1.0.1-rc.1",
            "1.0.1+build",
            "01.0.1",
            "1.0.1\",\"x\":\"",
        ] {
            assert_eq!(
                npm(content, &[("a", "1.0.0", refused)]),
                None,
                "{refused:?}"
            );
        }
    }

    #[test]
    fn other_ecosystems_and_files_do_not_match() {
        let findings = [finding("os", "a", "1.0", "1.1")];
        assert_eq!(patch("requirements.txt", "a==1.0", &findings), None);
        let findings = [finding("pip", "a", "1.0", "1.1")];
        let patched = patch("requirements.txt", "a==1.0", &findings);
        assert_eq!(patched.as_deref(), Some("a==1.1"));
    }
}
