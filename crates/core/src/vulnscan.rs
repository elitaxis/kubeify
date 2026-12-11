//! Image vulnerability scanning: the pinned scanner, and the summary
//! Kubeify keeps of a scanner report.
//!
//! The agent runs Trivy (pinned by digest) against an image saved from the
//! server's Docker Engine and reduces Trivy's JSON report to a [`Summary`]
//! with [`summarize_trivy`]: counts by severity (all and fixable), and the
//! most severe findings with package, installed and fixed version. Only the
//! summary leaves the server; the control plane stores it per image digest.
//!
//! Counting: a vulnerability counts once per image even when several
//! packages carry it (`openssl` and `libssl3`); it is fixable when at least
//! one of them has a fixed version. Findings are per package.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

/// Trivy, pinned by digest (multi-arch index). `ghcr.io` is Aqua's own
/// registry: no Docker Hub rate limit. Bumping it: pick a release at least
/// two weeks old, copy the index digest from
/// `docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<v>`.
pub const TRIVY_IMAGE: &str = "ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb";

/// Capability an agent announces when it runs `ImageScan`.
pub const CAPABILITY: &str = "image_scan";

/// Capability an agent announces when its `ImageScan` reports verify and
/// name the platform image scanned (`platform_digest`): the image the
/// server's containers use, exported alone. Scans run only on agents
/// announcing it; others show `unavailable` (`agent_outdated`).
pub const VERIFIED_CAPABILITY: &str = "image_scan_platform";

/// Findings kept per image (most severe first).
pub const TOP_FINDINGS: usize = 50;

/// The Docker platform (`linux/amd64`) of a server reporting `arch` (the
/// agent's `std::env::consts::ARCH`, stored as `servers.arch`): the image a
/// multi-platform digest resolves to there. `None` for an unknown one.
#[must_use]
pub fn docker_platform(arch: &str) -> Option<&'static str> {
    Some(match arch {
        "x86_64" | "amd64" => "linux/amd64",
        "aarch64" | "arm64" => "linux/arm64",
        "arm" => "linux/arm",
        "x86" | "i386" | "i686" => "linux/386",
        "riscv64" => "linux/riscv64",
        "s390x" => "linux/s390x",
        "powerpc64" | "ppc64le" => "linux/ppc64le",
        _ => return None,
    })
}

/// Whether an image's `os`/`architecture` (as the Engine reports them) is
/// `platform` (`linux/arm64`; a variant in either is ignored).
#[must_use]
pub fn platform_matches(platform: &str, os: &str, architecture: &str) -> bool {
    let mut p = platform.split('/');
    let (want_os, want_arch) = (p.next().unwrap_or_default(), p.next().unwrap_or_default());
    want_os == os && want_arch == architecture
}

/// A vulnerability's severity (Trivy's scale).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = VulnerabilitySeverity))]
pub enum Severity {
    /// Not rated.
    #[default]
    Unknown,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// From Trivy's upper-case names (anything else is `unknown`).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "CRITICAL" => Self::Critical,
            "HIGH" => Self::High,
            "MEDIUM" => Self::Medium,
            "LOW" => Self::Low,
            _ => Self::Unknown,
        }
    }

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }
}

/// Vulnerability counts by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = SeverityCounts))]
pub struct Counts {
    /// Critical.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub critical: u32,
    /// High.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub high: u32,
    /// Medium.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub medium: u32,
    /// Low.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub low: u32,
    /// Not rated.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub unknown: u32,
}

impl Counts {
    /// Adds one of `severity`.
    pub fn add(&mut self, severity: Severity) {
        let slot = match severity {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Unknown => &mut self.unknown,
        };
        *slot = slot.saturating_add(1);
    }

    /// Adds another set of counts.
    pub fn merge(&mut self, o: &Self) {
        self.critical = self.critical.saturating_add(o.critical);
        self.high = self.high.saturating_add(o.high);
        self.medium = self.medium.saturating_add(o.medium);
        self.low = self.low.saturating_add(o.low);
        self.unknown = self.unknown.saturating_add(o.unknown);
    }

    /// All of them.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.critical
            .saturating_add(self.high)
            .saturating_add(self.medium)
            .saturating_add(self.low)
            .saturating_add(self.unknown)
    }

    /// Critical plus high: what raises a badge when fixable.
    #[must_use]
    pub const fn critical_high(&self) -> u32 {
        self.critical.saturating_add(self.high)
    }
}

/// One vulnerable package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = VulnerabilityFinding))]
pub struct Finding {
    /// `CVE-…`, `GHSA-…`, `DLA-…`.
    pub id: String,
    /// Severity.
    pub severity: Severity,
    /// Package name.
    pub package: String,
    /// Installed version.
    pub installed: String,
    /// The first version with the fix (`null`: no fix yet).
    pub fixed: Option<String>,
    /// Where it was found: `os` (the distribution's packages) or the
    /// language ecosystem (`python-pkg`, `jar`, `gobinary`, `npm`, …).
    pub source: String,
    /// One-line title, when the database has one.
    pub title: Option<String>,
    /// Advisory page.
    pub url: Option<String>,
}

/// What Kubeify keeps of one image's scan.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Summary {
    /// The scanned image's operating system (`debian 12.1`), if detected.
    #[serde(default)]
    pub os: Option<String>,
    /// Distinct vulnerabilities by severity.
    #[serde(default)]
    pub counts: Counts,
    /// Of those, the ones with a fixed version available.
    #[serde(default)]
    pub fixable: Counts,
    /// The most severe findings (fixable first within a severity), at most
    /// [`TOP_FINDINGS`].
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Findings left out of `findings`.
    #[serde(default)]
    pub more_findings: u32,
}

/// The report could not be read.
#[derive(Debug, thiserror::Error)]
#[error("cannot read the scanner report: {0}")]
pub struct ParseError(String);

// Only the fields Kubeify uses; everything else is skipped while parsing
// (reports of large images are tens of megabytes).
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyReport {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    metadata: Option<TrivyMetadata>,
    #[serde(default)]
    results: Option<Vec<TrivyResult>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyMetadata {
    #[serde(default, rename = "OS")]
    os: Option<TrivyOs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyOs {
    #[serde(default)]
    family: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyResult {
    #[serde(default)]
    class: String,
    #[serde(default, rename = "Type")]
    kind: String,
    #[serde(default)]
    vulnerabilities: Option<Vec<TrivyVuln>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyVuln {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(default)]
    pkg_name: String,
    #[serde(default)]
    installed_version: String,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, rename = "PrimaryURL")]
    primary_url: Option<String>,
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Reduces a Trivy JSON report (`trivy image --format json`, schema 2) to
/// a [`Summary`] keeping at most `top` findings.
///
/// # Errors
///
/// Not JSON, or not a Trivy report of a supported schema.
pub fn summarize_trivy(json: &[u8], top: usize) -> Result<Summary, ParseError> {
    let report: TrivyReport =
        serde_json::from_slice(json).map_err(|e| ParseError(e.to_string()))?;
    if report.schema_version != 2 {
        return Err(ParseError(format!(
            "unsupported report schema {}",
            report.schema_version
        )));
    }
    let os = report
        .metadata
        .and_then(|m| m.os)
        .filter(|o| !o.family.is_empty())
        .map(|o| format!("{} {}", o.family, o.name).trim().to_owned());

    // Per vulnerability: highest severity seen and whether any package has
    // a fix. Per (vulnerability, package): one finding.
    let mut by_id: HashMap<String, (Severity, bool)> = HashMap::new();
    let mut findings: BTreeMap<(String, String, String), Finding> = BTreeMap::new();
    for r in report.results.unwrap_or_default() {
        let source = if r.class == "os-pkgs" {
            "os".to_owned()
        } else {
            clip(&r.kind, 32)
        };
        for v in r.vulnerabilities.unwrap_or_default() {
            if v.id.is_empty() {
                continue;
            }
            let severity = Severity::parse(&v.severity);
            let fixed = v
                .fixed_version
                .map(|f| f.trim().to_owned())
                .filter(|f| !f.is_empty());
            let e = by_id.entry(v.id.clone()).or_insert((severity, false));
            e.0 = e.0.max(severity);
            e.1 |= fixed.is_some();
            findings
                .entry((
                    v.id.clone(),
                    v.pkg_name.clone(),
                    v.installed_version.clone(),
                ))
                .or_insert_with(|| Finding {
                    id: clip(&v.id, 64),
                    severity,
                    package: clip(&v.pkg_name, 128),
                    installed: clip(&v.installed_version, 128),
                    fixed: fixed.map(|f| clip(&f, 256)),
                    source: source.clone(),
                    title: v
                        .title
                        .map(|t| clip(t.trim(), 200))
                        .filter(|t| !t.is_empty()),
                    url: v
                        .primary_url
                        .filter(|u| u.starts_with("https://"))
                        .map(|u| clip(&u, 300)),
                });
        }
    }
    let mut counts = Counts::default();
    let mut fixable = Counts::default();
    for (severity, has_fix) in by_id.values() {
        counts.add(*severity);
        if *has_fix {
            fixable.add(*severity);
        }
    }
    let mut list: Vec<Finding> = findings.into_values().collect();
    // Most severe first; within a severity, fixable first; then by ID.
    list.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.fixed.is_some().cmp(&a.fixed.is_some()))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.package.cmp(&b.package))
    });
    let more = list.len().saturating_sub(top);
    list.truncate(top);
    Ok(Summary {
        os,
        counts,
        fixable,
        findings: list,
        more_findings: u32::try_from(more).unwrap_or(u32::MAX),
    })
}

/// The vulnerability database's dates, from `trivy version --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbInfo {
    /// Trivy's version.
    pub version: String,
    /// When the database was built (RFC 3339), empty when there is none.
    pub updated_at: String,
    /// When this server downloaded it (RFC 3339).
    pub downloaded_at: String,
}

/// Reads `trivy version --format json`.
#[must_use]
pub fn parse_trivy_version(json: &[u8]) -> DbInfo {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct V {
        #[serde(default)]
        version: String,
        #[serde(default, rename = "VulnerabilityDB")]
        db: Option<Db>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Db {
        #[serde(default)]
        updated_at: String,
        #[serde(default)]
        downloaded_at: String,
    }
    let Ok(v) = serde_json::from_slice::<V>(json) else {
        return DbInfo::default();
    };
    DbInfo {
        version: v.version,
        updated_at: v
            .db
            .as_ref()
            .map(|d| d.updated_at.clone())
            .unwrap_or_default(),
        downloaded_at: v.db.map(|d| d.downloaded_at).unwrap_or_default(),
    }
}

/// Trivy's message when an image has Java archives and the Java database
/// was never downloaded (the scan runs with `--skip-java-db-update`).
#[must_use]
pub fn needs_java_db(stderr: &str) -> bool {
    stderr.contains("Java DB") || stderr.contains("java-db")
}

#[cfg(test)]
mod tests {

    #[test]
    fn platforms_of_servers() {
        assert_eq!(docker_platform("x86_64"), Some("linux/amd64"));
        assert_eq!(docker_platform("aarch64"), Some("linux/arm64"));
        assert_eq!(docker_platform(""), None);
        assert!(platform_matches("linux/arm64", "linux", "arm64"));
        assert!(!platform_matches("linux/arm64", "linux", "amd64"));
        assert!(!platform_matches("linux/amd64", "windows", "amd64"));
    }

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../testdata/trivy/python-slim-and-jar.json");

    #[test]
    fn summarizes_the_recorded_report() {
        let s = summarize_trivy(FIXTURE, TOP_FINDINGS).unwrap();
        assert_eq!(s.os.as_deref(), Some("debian 12.1"));
        // 48 findings, 46 distinct vulnerabilities (one CVE is in two
        // Kerberos packages, counted once).
        assert_eq!(
            s.counts,
            Counts {
                critical: 8,
                high: 9,
                medium: 17,
                low: 8,
                unknown: 4
            }
        );
        assert_eq!(s.counts.total(), 46);
        assert_eq!(
            s.fixable,
            Counts {
                critical: 5,
                high: 3,
                medium: 12,
                low: 2,
                unknown: 2
            }
        );
        assert_eq!(s.findings.len() + s.more_findings as usize, 48);
        assert_eq!(s.findings.len(), TOP_FINDINGS.min(48));
        // Most severe first, fixable first within a severity.
        let first = &s.findings[0];
        assert_eq!(first.severity, Severity::Critical);
        assert!(first.fixed.is_some());
        for w in s.findings.windows(2) {
            assert!(w[0].severity >= w[1].severity);
        }
        // Language packages keep their ecosystem; OS packages say `os`.
        assert!(
            s.findings
                .iter()
                .any(|f| f.source == "jar" && f.package.contains("log4j"))
        );
        assert!(s.findings.iter().any(|f| f.source == "python-pkg"));
        assert!(s.findings.iter().any(|f| f.source == "os"));
        let dup: Vec<_> = s
            .findings
            .iter()
            .filter(|f| f.id == "CVE-2024-37371")
            .collect();
        assert_eq!(dup.len(), 2);
        assert!(
            s.findings
                .iter()
                .all(|f| f.url.as_deref().is_none_or(|u| u.starts_with("https://")))
        );
    }

    #[test]
    fn keeps_the_most_severe_when_truncating() {
        let s = summarize_trivy(FIXTURE, 3).unwrap();
        assert_eq!(s.findings.len(), 3);
        assert_eq!(s.more_findings, 45);
        assert!(s.findings.iter().all(|f| f.severity == Severity::Critical));
        // Counts are of the whole report.
        assert_eq!(s.counts.total(), 46);
    }

    #[test]
    fn clean_and_bad_reports() {
        let clean = br#"{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Target":"x","Class":"os-pkgs","Type":"alpine"}]}"#;
        let s = summarize_trivy(clean, 10).unwrap();
        assert_eq!(s.counts.total(), 0);
        assert!(s.findings.is_empty());
        assert!(s.os.is_none());
        assert!(summarize_trivy(b"not json", 10).is_err());
        assert!(summarize_trivy(br#"{"SchemaVersion":1}"#, 10).is_err());
    }

    #[test]
    fn severity_round_trip() {
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "weird"] {
            let p = Severity::parse(s);
            assert_eq!(
                Severity::parse(p.as_str()),
                p,
                "{s} parses back from its API name"
            );
        }
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Unknown);
    }

    #[test]
    fn reads_the_database_dates() {
        let v = br#"{"Version":"0.76.2","VulnerabilityDB":{"Version":2,"NextUpdate":"2026-12-11T00:00:00Z","UpdatedAt":"2026-12-10T13:32:00Z","DownloadedAt":"2026-12-10T17:21:00Z"}}"#;
        let d = parse_trivy_version(v);
        assert_eq!(d.version, "0.76.2");
        assert_eq!(d.updated_at, "2026-12-10T13:32:00Z");
        assert_eq!(d.downloaded_at, "2026-12-10T17:21:00Z");
        assert_eq!(
            parse_trivy_version(br#"{"Version":"0.76.2"}"#).updated_at,
            ""
        );
        assert!(needs_java_db(
            "post analysis error: Unable to initialize the Java DB: Java DB update failed"
        ));
    }

    #[test]
    fn pinned_scanner() {
        assert!(TRIVY_IMAGE.contains("@sha256:"));
        assert!(!TRIVY_IMAGE.starts_with("docker.io"));
    }
}
