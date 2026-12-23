//! Railpack, the zero-config builder (spec §5 "Builds"): the pinned release,
//! which builder a Git source resolves to, and reading what
//! `railpack prepare` detected.
//!
//! Railpack (<https://github.com/railwayapp/railpack>, MIT) analyses a
//! checkout and writes a build plan; its BuildKit frontend turns the plan
//! into an image. Kubeify runs both on a builder server: the CLI inside the
//! build container (downloaded by the agent and checked against
//! [`DOWNLOADS`]), the frontend as a BuildKit gateway image pinned by
//! digest ([`FRONTEND_IMAGE`]). The plan names Railpack's builder and
//! runtime base images by tag; [`rewrite_plan_images`] pins them to digests
//! before the build.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::spec::Builder;

/// Railpack release Kubeify builds with.
pub const VERSION: &str = "0.43.1";
/// mise release this Railpack version shells out to (it would otherwise
/// download it unchecked on first use).
pub const MISE_VERSION: &str = "2026.11.12";
/// Where `railpack` looks for its mise binary (`<dir>/mise-<version>`).
pub const MISE_INSTALL_DIR: &str = "/tmp/railpack/mise";

/// The BuildKit frontend of [`VERSION`] (`railpack-frontend:v0.43.1`).
pub const FRONTEND_IMAGE: &str = "ghcr.io/railwayapp/railpack-frontend@sha256:1f0bb3015946a77d33555756abdceb31885025763c63363ccfb27d83ad919ff9";

/// Base images a plan of [`VERSION`] names by tag, and the digests they are
/// pinned to.
pub const IMAGE_PINS: &[(&str, &str)] = &[
    (
        "ghcr.io/railwayapp/railpack-builder:mise-2026.11.12",
        "ghcr.io/railwayapp/railpack-builder@sha256:30c9216b884dc2f92aa5a9f864b83fbbaf974c1c93e1a3c462547111a644af54",
    ),
    (
        "ghcr.io/railwayapp/railpack-runtime:mise-2026.11.12",
        "ghcr.io/railwayapp/railpack-runtime@sha256:62ff669fb66a0d830adef1a99009716aa6af45c1f59d78526d184dbb680cb882",
    ),
];

/// A pinned tool download (a `.tar.gz` holding one binary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Download {
    /// `railpack` or `mise`.
    pub tool: &'static str,
    /// `amd64` or `arm64` (Docker's names).
    pub arch: &'static str,
    /// HTTPS URL.
    pub url: &'static str,
    /// SHA-256 of the archive (lowercase hex).
    pub sha256: &'static str,
    /// Path of the binary inside the archive.
    pub member: &'static str,
}

/// The CLI and mise archives for each build server architecture.
pub const DOWNLOADS: &[Download] = &[
    Download {
        tool: "railpack",
        arch: "amd64",
        url: "https://github.com/railwayapp/railpack/releases/download/v0.43.1/railpack-v0.43.1-x86_64-unknown-linux-musl.tar.gz",
        sha256: "7a3849a68b2f142dcd9cfae68c91c5d5cb3bab4b1e749fc796cd9190a3811ea0",
        member: "railpack",
    },
    Download {
        tool: "railpack",
        arch: "arm64",
        url: "https://github.com/railwayapp/railpack/releases/download/v0.43.1/railpack-v0.43.1-arm64-unknown-linux-musl.tar.gz",
        sha256: "54b50c7ee1cbf2598a41db1e60652d66f9cd19864580a10457dcb533bb848d5a",
        member: "railpack",
    },
    Download {
        tool: "mise",
        arch: "amd64",
        url: "https://github.com/jdx/mise/releases/download/v2026.11.12/mise-v2026.11.12-linux-x64-musl.tar.gz",
        sha256: "4c15d9027d11e85c03c10341cc56d70d8ef31f03db6f82737d7117aec30edb05",
        member: "mise/bin/mise",
    },
    Download {
        tool: "mise",
        arch: "arm64",
        url: "https://github.com/jdx/mise/releases/download/v2026.11.12/mise-v2026.11.12-linux-arm64-musl.tar.gz",
        sha256: "bd5adc3eaaaa886eac1be7a9f68c722c691ed05177b0169fe1ac944d0b47d177",
        member: "mise/bin/mise",
    },
];

/// Container port of a Railpack app when the resource declares none; the
/// app learns it from [`PORT_VARIABLE`].
pub const DEFAULT_PORT: u16 = 8080;
/// The variable Railpack apps listen on.
pub const PORT_VARIABLE: &str = "PORT";
/// Most bytes of a plan or info file read back from `railpack prepare`.
pub const MAX_OUTPUT_BYTES: usize = 512 * 1024;
/// Most bytes of a Railpack config file (`railpack.json`) Kubeify lets
/// `railpack prepare` read.
pub const MAX_CONFIG_BYTES: usize = 512 * 1024;
/// The config file Railpack reads from the root directory.
pub const CONFIG_FILE: &str = "railpack.json";
/// The build variable that names another config file.
pub const CONFIG_FILE_VARIABLE: &str = "RAILPACK_CONFIG_FILE";

/// What an agent able to build with Railpack and run `SourceDetect`
/// announces in its `Hello` capabilities. Agents of earlier releases
/// ignore the builder of a build and do not know `SourceDetect`.
pub const CAPABILITY: &str = "railpack";

/// The value `railpack prepare` sees for a build variable that does not
/// reach its process environment ([`reaches_planner`]): the variable is
/// still declared in the plan (by name; an empty value would drop it) and
/// the build gets its real value as a BuildKit secret, but the planner
/// runs with Kubeify's fixed environment.
pub const PLACEHOLDER_VALUE: &str = "kubeify-build-variable";

/// Whether a build variable's value may be placed in the environment of
/// `railpack prepare` (which `--env NAME` reads it from). An allowlist:
/// only Railpack's own settings (`RAILPACK_*`: build and start commands,
/// packages, language versions, the config file, ...), which are what
/// planning reads. Every other variable reaches the plan by name with
/// [`PLACEHOLDER_VALUE`] (the build gets its real value as a secret), so
/// no build variable can change how the planner, mise or a program they
/// start runs (`PATH`, `LD_PRELOAD`, `NODE_OPTIONS`, proxies, CA
/// bundles, ...). Checked against v0.43.1: with placeholders for every
/// other name (`NODE_ENV`, `NODE_VERSION`, `PYTHON_VERSION`, `PORT`,
/// `NPM_CONFIG_*`, ...) its plan and resolved versions are byte-identical.
#[must_use]
pub fn reaches_planner(name: &str) -> bool {
    name.starts_with("RAILPACK_") && name != "RAILPACK_VERBOSE" && name.len() > "RAILPACK_".len()
}

/// Whether a plan has a step that lists some, not all (`*`), of the
/// build's secrets. Railpack's frontend (v0.43.1,
/// `buildkit/build_llb/build_graph.go`) hashes the listed secrets for
/// such a step in an `alpine:latest` container: an image no plan names,
/// so Kubeify cannot pin it.
#[must_use]
pub fn uses_partial_secrets(plan: &serde_json::Value) -> bool {
    plan["steps"].as_array().into_iter().flatten().any(|s| {
        s["secrets"]
            .as_array()
            .is_some_and(|l| !l.is_empty() && !l.iter().any(|x| x == "*"))
    })
}

/// The builder a source actually uses for one checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolved {
    /// The Dockerfile.
    Dockerfile,
    /// Railpack.
    Railpack,
}

impl Resolved {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Railpack => "railpack",
        }
    }

    /// Parses a stable name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dockerfile" => Some(Self::Dockerfile),
            "railpack" => Some(Self::Railpack),
            _ => None,
        }
    }
}

/// The builder `builder` resolves to for a checkout in which the configured
/// Dockerfile does (`true`) or does not exist. `None`: a `dockerfile`
/// builder without a Dockerfile (the build fails).
#[must_use]
pub const fn resolve(builder: Builder, dockerfile_exists: bool) -> Option<Resolved> {
    match (builder, dockerfile_exists) {
        (Builder::Dockerfile | Builder::Auto, true) => Some(Resolved::Dockerfile),
        (Builder::Dockerfile, false) => None,
        (Builder::Auto, false) | (Builder::Railpack, _) => Some(Resolved::Railpack),
    }
}

/// Pins the tagged base images of a plan to digests ([`IMAGE_PINS`]).
/// Returns the images left as they were (named by a provider, e.g. PHP's
/// `composer`), sorted and deduplicated.
pub fn rewrite_plan_images(plan: &mut serde_json::Value) -> Vec<String> {
    fn walk(v: &mut serde_json::Value, left: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if k == "image"
                        && let serde_json::Value::String(s) = x
                    {
                        match IMAGE_PINS.iter().find(|(tag, _)| tag == s) {
                            Some((_, pinned)) => *s = (*pinned).to_owned(),
                            None if s.contains("@sha256:") => {}
                            None => left.push(s.clone()),
                        }
                    } else {
                        walk(x, left);
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, left)),
            _ => {}
        }
    }
    let mut left = Vec::new();
    walk(plan, &mut left);
    left.sort();
    left.dedup();
    left
}

/// What Railpack detected in a checkout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detected {
    /// Providers (languages), e.g. `node`.
    pub providers: Vec<String>,
    /// Framework, e.g. `next`, `django`, `rails`.
    pub framework: Option<String>,
    /// Resolved version of the main language, e.g. `22.23.5`.
    pub language_version: Option<String>,
    /// Package manager, e.g. `npm`, `uv`, `gradle`.
    pub package_manager: Option<String>,
    /// Commands of the build step, joined with ` && `.
    pub build_command: Option<String>,
    /// Command the container starts with.
    pub start_command: Option<String>,
}

/// The result of `railpack prepare`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrepareOutcome {
    /// Railpack produced a plan.
    pub success: bool,
    /// What it detected (also on failure, as far as it got).
    pub detected: Detected,
    /// Its error messages (first paragraph each, at most 300 characters).
    pub errors: Vec<String>,
}

#[derive(Deserialize)]
struct Info {
    #[serde(default)]
    success: bool,
    #[serde(default, rename = "detectedProviders")]
    detected_providers: Vec<String>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    #[serde(default, rename = "resolvedPackages")]
    resolved_packages: BTreeMap<String, Package>,
    #[serde(default)]
    logs: Vec<LogMsg>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default, rename = "resolvedVersion")]
    resolved_version: Option<String>,
}

#[derive(Deserialize)]
struct LogMsg {
    #[serde(default, rename = "Level")]
    level: String,
    #[serde(default, rename = "Msg")]
    msg: String,
}

/// A short, single-paragraph form of a message from Railpack.
fn first_paragraph(s: &str) -> String {
    let p = s.trim().split("\n\n").next().unwrap_or_default();
    let one: String = p
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if one.chars().count() > 300 {
        format!("{}…", one.chars().take(299).collect::<String>())
    } else {
        one
    }
}

fn package_name(provider: &str) -> &str {
    match provider {
        "golang" => "go",
        other => other,
    }
}

/// Reads `railpack prepare`'s info file and (on success) its plan.
///
/// # Errors
///
/// When the info file is not Railpack's JSON.
pub fn parse_prepare(info: &[u8], plan: Option<&[u8]>) -> Result<PrepareOutcome, String> {
    let info: Info = serde_json::from_slice(info).map_err(|e| {
        format!("Kubeify couldn’t read the automatic build details. Details from Railpack: {e}")
    })?;
    let m = &info.metadata;
    let flag = |k: &str| m.get(k).is_some_and(|v| v == "true");
    let framework = m
        .get("javaFramework")
        .or_else(|| m.get("phpFramework"))
        .cloned()
        .or_else(|| {
            m.get("nodeRuntime")
                .filter(|r| !matches!(r.as_str(), "node" | "bun" | "static"))
                .cloned()
        })
        .or_else(|| {
            m.get("pythonRuntime")
                .filter(|r| r.as_str() != "python")
                .cloned()
        })
        .or_else(|| flag("rubyRails").then(|| "rails".to_owned()))
        .or_else(|| flag("goGin").then(|| "gin".to_owned()))
        .filter(|f| !f.is_empty());
    let mut language_version = None;
    for p in &info.detected_providers {
        let name = if p == "node" && m.get("nodeRuntime").is_some_and(|r| r == "bun") {
            "bun"
        } else {
            package_name(p)
        };
        if let Some(v) = info
            .resolved_packages
            .get(name)
            .and_then(|x| x.resolved_version.clone())
        {
            language_version = Some(v);
            break;
        }
    }
    let package_manager = [
        "nodePackageManager",
        "pythonPackageManager",
        "javaPackageManager",
    ]
    .iter()
    .find_map(|k| m.get(*k).cloned())
    .filter(|x| !x.is_empty());
    let mut detected = Detected {
        providers: info.detected_providers.clone(),
        framework,
        language_version,
        package_manager,
        build_command: None,
        start_command: None,
    };
    if let Some(plan) = plan
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(plan)
    {
        let cmds: Vec<String> = v["steps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["name"] == "build")
            .flat_map(|s| s["commands"].as_array().cloned().unwrap_or_default())
            .filter_map(|c| c["cmd"].as_str().map(str::to_owned))
            .collect();
        detected.build_command = (!cmds.is_empty()).then(|| cmds.join(" && "));
        detected.start_command = v["deploy"]["startCommand"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
    }
    let errors = info
        .logs
        .iter()
        .filter(|l| l.level == "error")
        .map(|l| first_paragraph(&l.msg))
        .filter(|s| !s.is_empty())
        .collect();
    Ok(PrepareOutcome {
        success: info.success,
        detected,
        errors,
    })
}

/// A problem detection found, in plain language with what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Stable code: `dockerfile_missing`, `nothing_to_build`,
    /// `railpack_failed`.
    pub code: &'static str,
    /// What is wrong.
    pub message: String,
    /// What to do.
    pub hint: String,
}

/// What a source would build with, from the facts detection gathered:
/// whether the Dockerfile at `dockerfile` exists and, when Railpack ran,
/// its outcome. `None` with problems: nothing would build.
#[must_use]
pub fn summarize(
    builder: Builder,
    dockerfile: &str,
    dockerfile_found: bool,
    railpack: Option<&PrepareOutcome>,
) -> (Option<Resolved>, Vec<Problem>) {
    let mut problems = Vec::new();
    let resolved = resolve(builder, dockerfile_found);
    match resolved {
        Some(Resolved::Dockerfile) => return (resolved, problems),
        None => {
            let hint = match railpack {
                Some(r) if r.success && !r.detected.providers.is_empty() => format!(
                    "Check the Dockerfile path and folder to build from, or choose Automatic (Railpack) to build this {} app without a Dockerfile.",
                    r.detected.providers.join(" + ")
                ),
                _ => "Check the Dockerfile path and folder to build from, or choose Automatic (Railpack) to try building without a Dockerfile.".to_owned(),
            };
            problems.push(Problem {
                code: "dockerfile_missing",
                message: format!("There is no Dockerfile at {dockerfile}."),
                hint,
            });
            return (None, problems);
        }
        Some(Resolved::Railpack) => {}
    }
    let no_dockerfile = if builder == Builder::Auto {
        format!("There is no Dockerfile at {dockerfile}, and Railpack")
    } else {
        "Railpack".to_owned()
    };
    match railpack {
        Some(r) if r.success => (resolved, problems),
        Some(r) if r.detected.providers.is_empty() => {
            problems.push(Problem {
                code: "nothing_to_build",
                message: format!(
                    "{no_dockerfile} couldn’t identify the programming language."
                ),
                hint: "Choose the app’s folder, which contains package.json, requirements.txt, go.mod, Gemfile, composer.json or a similar file, or add a Dockerfile.".to_owned(),
            });
            (None, problems)
        }
        Some(r) => {
            let why = r
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "it reported no reason".to_owned());
            problems.push(Problem {
                code: "railpack_failed",
                message: format!(
                    "Automatic builds (Railpack) detected {} but couldn’t build it. Details: {why}",
                    r.detected.providers.join(" + ")
                ),
                hint: "Set a build or start command for it, add a railpack.json to the repository, or add a Dockerfile.".to_owned(),
            });
            (None, problems)
        }
        None => {
            problems.push(Problem {
                code: "railpack_failed",
                message: "Kubeify couldn’t check how to build this code because Railpack didn’t run.".to_owned(),
                hint: "Try again. If it keeps failing, check the build server’s logs or add a Dockerfile.".to_owned(),
            });
            (None, problems)
        }
    }
}

/// Railpack's `secrets-hash` build argument, which invalidates cached
/// layers when a build variable changes: the SHA-256 (lowercase hex) of the
/// sorted `NAME=TOKEN` lines of `tokens`. A token must change whenever the
/// variable's value does **without being derived from the value** (the
/// hash is on the `buildctl` command line and in the image's build
/// metadata, where an unsalted hash of a secret could be brute-forced):
/// the control plane passes each variable's revision fingerprint
/// ([`variable_token`]), and literal build arguments from the spec as they
/// are ([`literal_token`]).
#[must_use]
pub fn secrets_hash(tokens: &BTreeMap<String, String>) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for (k, v) in tokens {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The [`secrets_hash`] token of a variable: its revision fingerprint (new
/// on every write, random, unrelated to the value).
#[must_use]
pub fn variable_token(fingerprint: &str) -> String {
    format!("rev:{fingerprint}")
}

/// The [`secrets_hash`] token of a literal build argument from the spec or
/// a compose file (not secret: it is stored in plain text there).
#[must_use]
pub fn literal_token(value: &str) -> String {
    format!("val:{value}")
}

/// The first TCP port a Dockerfile's `EXPOSE` names in the stage that is
/// built (`target`, else the last one), for suggesting a container port.
/// Variables (`$PORT`) and ranges are skipped.
#[must_use]
pub fn dockerfile_port(text: &str, target: Option<&str>) -> Option<u16> {
    // Joined continuation lines, comments dropped.
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let l = raw.trim();
        if cur.is_empty() && l.starts_with('#') {
            continue;
        }
        if let Some(head) = l.strip_suffix('\\') {
            cur.push_str(head);
            cur.push(' ');
            continue;
        }
        cur.push_str(l);
        lines.push(std::mem::take(&mut cur));
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    let mut stages: Vec<(Option<String>, Option<u16>)> = Vec::new();
    for l in &lines {
        let mut words = l.split_whitespace();
        let Some(ins) = words.next() else { continue };
        if ins.eq_ignore_ascii_case("FROM") {
            let rest: Vec<&str> = words.collect();
            let name = rest
                .iter()
                .position(|w| w.eq_ignore_ascii_case("AS"))
                .and_then(|i| rest.get(i + 1))
                .map(|n| n.to_ascii_lowercase());
            stages.push((name, None));
        } else if ins.eq_ignore_ascii_case("EXPOSE")
            && let Some(stage) = stages.last_mut()
            && stage.1.is_none()
        {
            stage.1 = words.find_map(|w| {
                let (port, proto) = w.split_once('/').unwrap_or((w, "tcp"));
                if !proto.eq_ignore_ascii_case("tcp") {
                    return None;
                }
                port.parse::<u16>().ok().filter(|p| *p > 0)
            });
        }
    }
    let stage = match target {
        Some(t) => stages
            .iter()
            .find(|(n, _)| n.as_deref() == Some(t.to_ascii_lowercase().as_str())),
        None => stages.last(),
    };
    stage.and_then(|(_, p)| *p)
}

/// The pinned download of `tool` for a Docker architecture name
/// (`x86_64`/`aarch64` are accepted too).
#[must_use]
pub fn download(tool: &str, arch: &str) -> Option<&'static Download> {
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    DOWNLOADS.iter().find(|d| d.tool == tool && d.arch == arch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_INFO: &str = include_str!("../../testdata/railpack/node-info.json");
    const NODE_PLAN: &str = include_str!("../../testdata/railpack/node-plan.json");
    const EMPTY_INFO: &str = include_str!("../../testdata/railpack/empty-info.json");

    #[test]
    fn builder_resolution() {
        use Builder::{Auto, Dockerfile, Railpack};
        assert_eq!(resolve(Auto, true), Some(Resolved::Dockerfile));
        assert_eq!(resolve(Auto, false), Some(Resolved::Railpack));
        assert_eq!(resolve(Dockerfile, true), Some(Resolved::Dockerfile));
        assert_eq!(resolve(Dockerfile, false), None);
        // An explicit railpack ignores a Dockerfile in the repository.
        assert_eq!(resolve(Railpack, true), Some(Resolved::Railpack));
        assert_eq!(resolve(Railpack, false), Some(Resolved::Railpack));
        for r in [Resolved::Dockerfile, Resolved::Railpack] {
            assert_eq!(Resolved::parse(r.as_str()), Some(r));
        }
        for b in [Auto, Dockerfile, Railpack] {
            assert_eq!(Builder::parse(b.as_str()), Some(b));
        }
        assert_eq!(Builder::default(), Dockerfile);
    }

    #[test]
    fn parses_a_node_detection() {
        let o = parse_prepare(NODE_INFO.as_bytes(), Some(NODE_PLAN.as_bytes())).unwrap();
        assert!(o.success);
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        assert_eq!(o.detected.providers, ["node"]);
        assert_eq!(o.detected.framework, None);
        assert_eq!(o.detected.language_version.as_deref(), Some("22.23.5"));
        assert_eq!(o.detected.package_manager.as_deref(), Some("npm"));
        assert_eq!(o.detected.build_command.as_deref(), Some("npm run build"));
        assert_eq!(
            o.detected.start_command.as_deref(),
            Some("node server.js --x")
        );
        let (r, p) = summarize(Builder::Auto, "Dockerfile", false, Some(&o));
        assert_eq!(r, Some(Resolved::Railpack));
        assert!(p.is_empty());
    }

    #[test]
    fn frameworks_from_metadata() {
        let info = |meta: &str| {
            format!(
                r#"{{"success":true,"detectedProviders":["x"],"metadata":{meta},"resolvedPackages":{{}}}}"#
            )
        };
        let fw = |meta: &str| {
            parse_prepare(info(meta).as_bytes(), None)
                .unwrap()
                .detected
                .framework
        };
        assert_eq!(fw(r#"{"nodeRuntime":"next"}"#).as_deref(), Some("next"));
        assert_eq!(fw(r#"{"nodeRuntime":"node"}"#), None);
        assert_eq!(
            fw(r#"{"pythonRuntime":"django"}"#).as_deref(),
            Some("django")
        );
        assert_eq!(fw(r#"{"pythonRuntime":"python"}"#), None);
        assert_eq!(fw(r#"{"rubyRails":"true"}"#).as_deref(), Some("rails"));
        assert_eq!(
            fw(r#"{"phpFramework":"laravel"}"#).as_deref(),
            Some("laravel")
        );
        let go = parse_prepare(
            br#"{"success":true,"detectedProviders":["golang"],"resolvedPackages":{"go":{"name":"go","resolvedVersion":"1.25.1"}}}"#,
            None,
        )
        .unwrap();
        assert_eq!(go.detected.language_version.as_deref(), Some("1.25.1"));
        assert!(parse_prepare(b"not json", None).is_err());
    }

    #[test]
    fn nothing_to_build_is_explained() {
        let o = parse_prepare(EMPTY_INFO.as_bytes(), None).unwrap();
        assert!(!o.success);
        assert!(o.detected.providers.is_empty());
        assert!(
            o.errors[0].starts_with("Railpack could not determine how to build the app."),
            "{:?}",
            o.errors
        );
        assert!(!o.errors[0].contains('\n'));
        let (r, p) = summarize(Builder::Auto, "Dockerfile", false, Some(&o));
        assert_eq!(r, None);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].code, "nothing_to_build");
        assert!(
            p[0].message.contains("no Dockerfile at Dockerfile"),
            "{p:?}"
        );
        assert!(p[0].hint.contains("package.json"));
        let (_, p) = summarize(Builder::Railpack, "Dockerfile", true, Some(&o));
        assert_eq!(p[0].code, "nothing_to_build");
        assert!(!p[0].message.contains("Dockerfile"), "{p:?}");
    }

    #[test]
    fn dockerfile_paths() {
        let node = parse_prepare(NODE_INFO.as_bytes(), Some(NODE_PLAN.as_bytes())).unwrap();
        // Found: Railpack's outcome does not matter.
        let (r, p) = summarize(Builder::Auto, "Dockerfile", true, None);
        assert_eq!((r, p.len()), (Some(Resolved::Dockerfile), 0));
        // An explicit Dockerfile builder without one, Railpack could do it.
        let (r, p) = summarize(Builder::Dockerfile, "web/Dockerfile", false, Some(&node));
        assert_eq!(r, None);
        assert_eq!(p[0].code, "dockerfile_missing");
        assert_eq!(p[0].message, "There is no Dockerfile at web/Dockerfile.");
        assert!(
            p[0].hint
                .contains("Automatic (Railpack) to build this node app"),
            "{p:?}"
        );
        let (_, p) = summarize(Builder::Dockerfile, "Dockerfile", false, None);
        assert!(p[0].hint.contains("choose Automatic (Railpack)"));
    }

    #[test]
    fn railpack_failure_with_a_provider() {
        let o = PrepareOutcome {
            success: false,
            detected: Detected {
                providers: vec!["python".into()],
                ..Detected::default()
            },
            errors: vec!["No start command was found".into()],
        };
        let (r, p) = summarize(Builder::Railpack, "Dockerfile", false, Some(&o));
        assert_eq!(r, None);
        assert_eq!(p[0].code, "railpack_failed");
        assert!(p[0].message.contains("python"));
        assert!(p[0].message.contains("No start command was found"));
        assert!(p[0].hint.contains("start command"));
    }

    #[test]
    fn plan_images_are_pinned() {
        let mut plan: serde_json::Value = serde_json::from_str(NODE_PLAN).unwrap();
        let left = rewrite_plan_images(&mut plan);
        assert!(left.is_empty(), "{left:?}");
        let text = plan.to_string();
        assert!(!text.contains("railpack-builder:mise"));
        assert!(text.contains(IMAGE_PINS[0].1));
        let mut other = serde_json::json!({"steps": [{"commands": [{"image": "composer:latest", "src": "/usr/bin/composer"}]}],
            "deploy": {"base": {"image": IMAGE_PINS[1].0}}});
        assert_eq!(rewrite_plan_images(&mut other), ["composer:latest"]);
        assert_eq!(other["deploy"]["base"]["image"], IMAGE_PINS[1].1);
    }

    #[test]
    fn pins_are_well_formed() {
        for d in DOWNLOADS {
            assert!(d.url.starts_with("https://"), "{d:?}");
            assert_eq!(d.sha256.len(), 64);
            assert!(
                d.sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(d.url.contains(VERSION) || d.url.contains(MISE_VERSION));
        }
        for tool in ["railpack", "mise"] {
            assert!(download(tool, "x86_64").is_some());
            assert!(download(tool, "arm64").is_some());
        }
        assert!(download("railpack", "riscv64").is_none());
        for img in std::iter::once(FRONTEND_IMAGE).chain(IMAGE_PINS.iter().map(|p| p.1)) {
            assert!(
                crate::validate::ImageRef::parse(img).is_ok_and(|r| r.is_pinned()),
                "{img}"
            );
        }
        for (tag, _) in IMAGE_PINS {
            assert!(tag.ends_with(&format!("mise-{MISE_VERSION}")));
        }
    }

    #[test]
    fn dockerfile_ports() {
        let df = "FROM busybox AS base\n# EXPOSE 1\nEXPOSE 9000\nFROM base AS prod\nEXPOSE $PORT 8080/tcp 53/udp\nFROM base AS broken\nRUN false\n";
        assert_eq!(dockerfile_port(df, Some("prod")), Some(8080));
        assert_eq!(dockerfile_port(df, Some("base")), Some(9000));
        assert_eq!(dockerfile_port(df, None), None);
        assert_eq!(dockerfile_port(df, Some("missing")), None);
        assert_eq!(
            dockerfile_port("FROM node\nEXPOSE \\\n  3000\nCMD x", None),
            Some(3000)
        );
        assert_eq!(dockerfile_port("EXPOSE 80", None), None);
        assert_eq!(dockerfile_port("from x\nexpose 53/udp\n", None), None);
    }

    #[test]
    fn planner_environment_is_fixed() {
        for n in [
            "PATH",
            "path",
            "HOME",
            "LD_PRELOAD",
            "MISE_PARANOID",
            "GODEBUG",
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
            "TMPDIR",
            "IFS",
            "NODE_OPTIONS",
            "NPM_CONFIG_USERCONFIG",
            "PYTHONPATH",
            "PYTHONHOME",
            "RUBYOPT",
            "PERL5OPT",
            "JAVA_TOOL_OPTIONS",
            "BUNDLE_GEMFILE",
            "NODE_ENV",
            "DATABASE_URL",
            "API_KEY",
            "RAILPACK_VERBOSE",
            "RAILPACK_",
            "railpack_node_version",
        ] {
            assert!(!reaches_planner(n), "{n}");
        }
        for n in [
            "RAILPACK_NODE_VERSION",
            "RAILPACK_CONFIG_FILE",
            "RAILPACK_BUILD_CMD",
            "RAILPACK_PACKAGES",
        ] {
            assert!(reaches_planner(n), "{n}");
        }
    }

    #[test]
    fn partial_secret_steps() {
        let plan =
            serde_json::json!({"steps": [{"name": "install", "secrets": ["*"]}, {"name": "x"}]});
        assert!(!uses_partial_secrets(&plan));
        let plan = serde_json::json!({"steps": [{"name": "build", "secrets": ["NPM_TOKEN"]}]});
        assert!(uses_partial_secrets(&plan));
        let plan = serde_json::json!({"steps": [{"name": "build", "secrets": []}]});
        assert!(!uses_partial_secrets(&plan));
        assert!(!uses_partial_secrets(&serde_json::json!({})));
    }

    #[test]
    fn secrets_hash_changes_with_values() {
        let mut a = BTreeMap::new();
        a.insert("A".to_owned(), "1".to_owned());
        let h1 = secrets_hash(&a);
        a.insert("A".to_owned(), "2".to_owned());
        assert_ne!(h1, secrets_hash(&a));
        assert_eq!(secrets_hash(&BTreeMap::new()).len(), 64);
    }
}
