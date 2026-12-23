//! Docker Compose stacks (spec §5 source 3): parsing a compose file into
//! per-service workloads, with a strict allowlist of supported keys.
//!
//! Every service of a `compose` resource becomes a sub-workload of that
//! resource (its own image or build, command, environment, ports,
//! volumes, health check, replicas, limits). Keys Kubeify does not support
//! are rejected with a clear error instead of being silently ignored, and
//! every service passes the same runtime policy check as any other
//! workload ([`super::policy::check`]): `privileged`, `network_mode: host`
//! and host path binds (the Docker socket included) are mapped to the
//! corresponding spec fields and refused by the default policy. Keys that
//! are unsafe regardless of policy (`pid`/`ipc`/`userns_mode: host`,
//! `devices`, `security_opt`, `cap_add` beyond a safe list, ...) are
//! refused outright.
//!
//! Variable interpolation (`${VAR}`, `${VAR:-default}`, `${VAR-default}`,
//! `$VAR`, `$$`) uses the resource's resolved variables. A secret variable
//! may only be interpolated into `environment` values (which are then
//! treated as secret); anywhere else it is refused, so secrets never land
//! in plaintext configuration.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::build::{check_repo_path, valid_arg_name, valid_target};
use super::policy::{self, RuntimePolicy};
use super::spec::{
    HealthCheck, HostMount, Limits, PortConfig, Probe, Publish, ResourceKind, ResourceSpec,
    RestartPolicy, Source, VolumeMount,
};
use crate::error::FieldError;
use crate::validate::Slug;

/// Largest compose file accepted.
pub const MAX_COMPOSE_BYTES: usize = 256 * 1024;
/// Most services per stack.
pub const MAX_SERVICES: usize = 20;
/// Image placeholder for services built from the repository (replaced by
/// the pushed digest at deploy time).
pub const BUILT_IMAGE_PLACEHOLDER: &str = "registry.kubeify.internal/build/pending:latest";

/// Capabilities `cap_add` may name: Docker's default set (adding them is a
/// no-op unless the service also drops them).
pub const SAFE_CAPS: &[&str] = &[
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

/// Every capability name `cap_drop` may name.
const ALL_CAPS: &[&str] = &[
    "ALL",
    "AUDIT_CONTROL",
    "AUDIT_READ",
    "AUDIT_WRITE",
    "BLOCK_SUSPEND",
    "BPF",
    "CHECKPOINT_RESTORE",
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "IPC_LOCK",
    "IPC_OWNER",
    "KILL",
    "LEASE",
    "LINUX_IMMUTABLE",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "MKNOD",
    "NET_ADMIN",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_RAW",
    "PERFMON",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYSLOG",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_CHROOT",
    "SYS_MODULE",
    "SYS_NICE",
    "SYS_PACCT",
    "SYS_PTRACE",
    "SYS_RAWIO",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "WAKE_ALARM",
];

/// Top-level keys that are accepted (besides `x-*` extensions).
const TOP_KEYS: &[&str] = &["version", "name", "services", "volumes"];
/// Service keys that are accepted.
const SERVICE_KEYS: &[&str] = &[
    "image",
    "container_name",
    "build",
    "command",
    "entrypoint",
    "environment",
    "ports",
    "expose",
    "volumes",
    "healthcheck",
    "depends_on",
    "restart",
    "working_dir",
    "user",
    "labels",
    "deploy",
    "cpus",
    "mem_limit",
    "stop_grace_period",
    "cap_add",
    "cap_drop",
    "privileged",
    "network_mode",
    "read_only",
    "init",
    "pull_policy",
];
/// Keys refused because they weaken isolation, with the reason.
const UNSAFE_KEYS: &[(&str, &str)] = &[
    (
        "pid",
        "Apps can’t share access to each other’s running processes through pid.",
    ),
    (
        "ipc",
        "Apps can’t share the same system messaging and memory settings through ipc.",
    ),
    (
        "userns_mode",
        "You can’t change how Docker matches app users to users on the server.",
    ),
    (
        "uts",
        "You can’t share the server’s system name with the app through uts.",
    ),
    (
        "cgroup",
        "You can’t change which resource groups the app can see.",
    ),
    (
        "cgroup_parent",
        "You can’t choose a parent group for the app’s resource limits.",
    ),
    ("devices", "Apps can’t use the server’s devices directly."),
    (
        "device_cgroup_rules",
        "You can’t change which devices the app can access.",
    ),
    (
        "security_opt",
        "You can’t change the server’s security settings for this app (seccomp or AppArmor).",
    ),
    (
        "sysctls",
        "You can’t change the server’s kernel settings here.",
    ),
    (
        "volumes_from",
        "You can’t use another app’s storage volumes here.",
    ),
    ("runtime", "You can’t choose which program runs the app."),
    (
        "isolation",
        "You can’t change how Docker separates the app from the server.",
    ),
    ("gpus", "Apps can’t use a GPU here."),
    (
        "oom_kill_disable",
        "You can’t prevent the server from stopping apps when it runs out of memory.",
    ),
    ("links", "Use service names instead of links."),
    (
        "external_links",
        "Remove external_links. External links aren’t supported.",
    ),
];

/// How a compose service is built from the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ComposeBuild {
    /// Build context (relative to the repository root).
    pub context: String,
    /// Dockerfile (relative to the repository root).
    pub dockerfile: String,
    /// Build arguments (literal values from the compose file).
    pub args: BTreeMap<String, String>,
    /// Target stage.
    pub target: Option<String>,
}

/// One environment entry of a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEnv {
    /// Name.
    pub name: String,
    /// Value after interpolation.
    pub value: String,
    /// A secret variable was interpolated into it.
    pub secret: bool,
}

/// A parsed, validated compose service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComposeService {
    /// Service name (its host name inside the stack).
    pub name: String,
    /// Image to pull (services without `build`).
    pub image: Option<String>,
    /// Build instructions (services with `build`).
    pub build: Option<ComposeBuild>,
    /// Runtime configuration (the source is the image, or
    /// [`BUILT_IMAGE_PLACEHOLDER`] for built services).
    pub spec: ResourceSpec,
    /// `environment` (after interpolation).
    pub environment: Vec<ServiceEnv>,
    /// Services started before this one.
    pub depends_on: Vec<String>,
    /// Added capabilities (Docker's default set only).
    pub cap_add: Vec<String>,
    /// Dropped capabilities.
    pub cap_drop: Vec<String>,
    /// Read-only root filesystem.
    pub read_only: bool,
    /// Run an init process.
    pub init: bool,
    /// `container_name`: another host name the service answers to on the
    /// stack's network. Kubeify still names the containers itself (each
    /// rollout starts new replicas next to the old ones, so two containers
    /// of a service exist for a moment and cannot share one name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
}

/// A parsed, validated compose stack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComposeStack {
    /// Services in start order (dependencies first).
    pub services: Vec<ComposeService>,
    /// Named volumes declared at the top level (normalized names).
    pub volumes: Vec<String>,
    /// Variables referenced but not defined (interpolated as empty).
    pub unknown_variables: Vec<String>,
}

impl ComposeStack {
    /// Services that are built from the repository.
    pub fn built(&self) -> impl Iterator<Item = &ComposeService> {
        self.services.iter().filter(|s| s.build.is_some())
    }
}

/// A variable available to interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpolationVar {
    /// Value.
    pub value: String,
    /// Secret.
    pub secret: bool,
}

/// Parsing context.
#[derive(Debug, Clone, Default)]
pub struct ParseContext {
    /// Directory of the compose file inside the repository (`""` for the
    /// root or an inline file); build contexts are relative to it.
    pub base_dir: String,
    /// Whether the stack comes with a repository (`build` needs one).
    pub has_repository: bool,
    /// Variables for interpolation.
    pub variables: BTreeMap<String, InterpolationVar>,
    /// Runtime policy every service is checked against.
    pub policy: RuntimePolicy,
}

struct Errors {
    list: Vec<FieldError>,
}

impl Errors {
    fn push(&mut self, field: &str, code: &str, message: impl Into<String>) {
        let field = if field.is_empty() {
            "compose".to_owned()
        } else {
            format!("compose/{field}")
        };
        self.list.push(FieldError {
            field,
            code: code.to_owned(),
            message: message.into(),
        });
    }
}

/// Parses YAML text into JSON (merge keys applied; alias expansion and
/// nesting are bounded by the parser).
pub fn yaml_to_json(text: &str) -> Result<Value, String> {
    if text.len() > MAX_COMPOSE_BYTES {
        return Err(format!(
            "Use a Compose file no larger than {} KiB.",
            MAX_COMPOSE_BYTES / 1024
        ));
    }
    let mut v: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
        .map_err(|e| format!("Check the YAML in the Compose file. Details: {e}"))?;
    v.apply_merge()
        .map_err(|e| format!("Check the YAML merge key. Details: {e}"))?;
    let json = serde_json::to_value(&v)
        .map_err(|e| format!("Kubeify can’t read this YAML. Details: {e}"))?;
    // Bound the expanded size too (aliases can multiply a small file).
    if json.to_string().len() > MAX_COMPOSE_BYTES * 8 {
        return Err(
            "The Compose file is too large after expanding references. Reduce repeated sections."
                .into(),
        );
    }
    Ok(json)
}

/// Splits a command string like a POSIX shell would (quotes and
/// backslashes; no expansion).
pub fn shell_split(s: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => cur.push(x),
                        None => return Err("Add the closing single quote."),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(x @ ('"' | '\\' | '$' | '`')) => cur.push(x),
                            Some('\n') => {}
                            Some(x) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => return Err("Add the closing double quote."),
                        },
                        Some(x) => cur.push(x),
                        None => return Err("Add the closing double quote."),
                    }
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some('\n') | None => {}
                    Some(x) => cur.push(x),
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Ok(out)
}

/// Parses a compose duration (`30s`, `1m30s`, `1h`, `500ms`, a number of
/// seconds) into whole seconds, rounding up.
#[must_use]
pub fn parse_duration_secs(v: &Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    let s = v.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    let mut total_ms: u128 = 0;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        if matches!(c, 'm' | 'u' | 'µ' | 'n') && chars.peek() == Some(&'s') {
            unit.push('s');
            chars.next();
        }
        let n: f64 = num.parse().ok()?;
        num.clear();
        let ms = match unit.as_str() {
            "h" => n * 3_600_000.0,
            "m" => n * 60_000.0,
            "s" => n * 1000.0,
            "ms" => n,
            "us" | "µs" | "ns" => 0.0,
            _ => return None,
        };
        if !ms.is_finite() || ms < 0.0 {
            return None;
        }
        total_ms += ms.ceil() as u128;
        any = true;
    }
    if !num.is_empty() {
        // A bare number without a unit means seconds.
        let n: f64 = num.parse().ok()?;
        total_ms += (n * 1000.0).ceil() as u128;
        any = true;
    }
    if !any {
        return None;
    }
    u32::try_from(total_ms.div_ceil(1000)).ok()
}

/// Parses a memory size (`512m`, `1g`, `1024k`, `268435456`) into MiB
/// (rounded up).
#[must_use]
pub fn parse_memory_mb(v: &Value) -> Option<u32> {
    let bytes: u128 = if let Some(n) = v.as_u64() {
        u128::from(n)
    } else {
        let s = v.as_str()?.trim().to_ascii_lowercase();
        let s = s.trim_end_matches('b');
        let (num, mult): (&str, u128) = match s.chars().last()? {
            'k' => (&s[..s.len() - 1], 1024),
            'm' => (&s[..s.len() - 1], 1024 * 1024),
            'g' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
            't' => (&s[..s.len() - 1], 1024 * 1024 * 1024 * 1024),
            _ => (s, 1),
        };
        let n: f64 = num.trim().parse().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        (n * mult as f64).ceil() as u128
    };
    u32::try_from(bytes.div_ceil(1024 * 1024)).ok()
}

/// Parses `cpus` (`0.5`, `"2"`) into millicores.
#[must_use]
pub fn parse_cpus(v: &Value) -> Option<u32> {
    let n = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    u32::try_from((n * 1000.0).round() as u64).ok()
}

/// Normalizes a compose volume name into a Kubeify volume name.
#[must_use]
pub fn volume_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_owned();
    if out.starts_with(|c: char| c.is_ascii_lowercase()) {
        out
    } else {
        format!("v-{out}")
    }
}

/// Joins a compose-relative path onto the compose file's directory and
/// normalizes it; `None` if it leaves the repository.
#[must_use]
pub fn join_repo_path(base: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') || rel.contains("://") || rel.starts_with('~') {
        return None;
    }
    let mut parts: Vec<&str> = base
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    })
}

/// The result of interpolating one string.
struct Interpolated {
    value: String,
    secret: bool,
}

fn interpolate(
    s: &str,
    vars: &BTreeMap<String, InterpolationVar>,
    unknown: &mut BTreeSet<String>,
) -> Result<Interpolated, String> {
    let mut out = String::new();
    let mut secret = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('$') => {
                chars.next();
                out.push('$');
            }
            Some('{') => {
                chars.next();
                let mut inner = String::new();
                let mut closed = false;
                for x in chars.by_ref() {
                    if x == '}' {
                        closed = true;
                        break;
                    }
                    inner.push(x);
                }
                if !closed {
                    return Err(format!(
                        "Close the variable reference starting with “${{” in “{s}”."
                    ));
                }
                let (name, default, use_default_if_empty) =
                    if let Some((n, d)) = inner.split_once(":-") {
                        (n, Some(d), true)
                    } else if let Some((n, d)) = inner.split_once('-') {
                        (n, Some(d), false)
                    } else if let Some((n, _)) =
                        inner.split_once(":?").or_else(|| inner.split_once('?'))
                    {
                        (n, None, false)
                    } else {
                        (inner.as_str(), None, false)
                    };
                if !valid_arg_name(name) {
                    return Err(format!(
                        "Check the variable reference “${{{inner}}}”. Kubeify can’t read this format."
                    ));
                }
                match vars.get(name) {
                    Some(v) if !(use_default_if_empty && v.value.is_empty()) => {
                        secret |= v.secret;
                        out.push_str(&v.value);
                    }
                    _ => match default {
                        Some(d) => out.push_str(d),
                        None => {
                            unknown.insert(name.to_owned());
                        }
                    },
                }
            }
            Some(c2) if c2.is_ascii_alphabetic() || *c2 == '_' => {
                let mut name = String::new();
                while let Some(&x) = chars.peek() {
                    if x.is_ascii_alphanumeric() || x == '_' {
                        name.push(x);
                        chars.next();
                    } else {
                        break;
                    }
                }
                match vars.get(&name) {
                    Some(v) => {
                        secret |= v.secret;
                        out.push_str(&v.value);
                    }
                    None => {
                        unknown.insert(name);
                    }
                }
            }
            _ => out.push('$'),
        }
    }
    Ok(Interpolated { value: out, secret })
}

/// Interpolates every string in `v` (not keys), returning whether a secret
/// was used.
fn interpolate_value(
    v: &mut Value,
    vars: &BTreeMap<String, InterpolationVar>,
    unknown: &mut BTreeSet<String>,
) -> Result<bool, String> {
    match v {
        Value::String(s) => {
            let r = interpolate(s, vars, unknown)?;
            *s = r.value;
            Ok(r.secret)
        }
        Value::Array(a) => {
            let mut secret = false;
            for x in a {
                secret |= interpolate_value(x, vars, unknown)?;
            }
            Ok(secret)
        }
        Value::Object(o) => {
            let mut secret = false;
            for x in o.values_mut() {
                secret |= interpolate_value(x, vars, unknown)?;
            }
            Ok(secret)
        }
        _ => Ok(false),
    }
}

fn scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

/// A map given as `{K: V}` or `["K=V", "K"]`.
fn string_map(v: &Value) -> Option<Vec<(String, Option<String>)>> {
    match v {
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| {
                let val = match v {
                    Value::Null => None,
                    other => Some(scalar_string(other)?),
                };
                Some((k.clone(), val))
            })
            .collect(),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                let s = x.as_str()?;
                Some(match s.split_once('=') {
                    Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
                    None => (s.to_owned(), None),
                })
            })
            .collect(),
        _ => None,
    }
}

fn command_list(v: &Value) -> Result<Vec<String>, &'static str> {
    match v {
        Value::String(s) => shell_split(s),
        Value::Array(a) => a
            .iter()
            .map(|x| scalar_string(x).ok_or("Use text for each command argument."))
            .collect(),
        Value::Null => Ok(Vec::new()),
        _ => Err("Enter text or a list of text values."),
    }
}

fn valid_service_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !n.ends_with('-')
}

struct Port {
    container: u16,
    protocol: String,
    host: Option<u16>,
}

fn parse_port_short(s: &str) -> Result<Port, String> {
    let (spec, protocol) = match s.rsplit_once('/') {
        Some((p, proto)) => (p, proto.to_ascii_lowercase()),
        None => (s, "tcp".to_owned()),
    };
    if protocol != "tcp" && protocol != "udp" {
        return Err(format!("Use tcp or udp for “{s}”."));
    }
    let parts: Vec<&str> = if spec.starts_with('[') {
        return Err(format!(
            "“{s}” can’t use a specific server IP for a public port. The web router handles public ports."
        ));
    } else {
        spec.split(':').collect()
    };
    let num = |p: &str| -> Result<u16, String> {
        if p.contains('-') {
            return Err(format!(
                "List each port separately instead of using the range “{s}”."
            ));
        }
        p.trim()
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                format!("“{p}” in “{s}” isn’t a port number. Use a number from 1 to 65535.")
            })
    };
    match parts.as_slice() {
        [c] => Ok(Port {
            container: num(c)?,
            protocol,
            host: None,
        }),
        [h, c] => Ok(Port {
            container: num(c)?,
            protocol,
            host: if h.is_empty() { Some(0) } else { Some(num(h)?) },
        }),
        [_, _, _] => Err(format!(
            "“{s}” can’t use a specific server IP for a public port. The web router handles public ports."
        )),
        _ => Err(format!(
            "Check the port settings in “{s}”. Use a port number or a pair such as 8080:80."
        )),
    }
}

/// Parses and validates a compose file. Errors are reported under
/// `compose/...` (every problem at once).
pub fn parse(text: &str, ctx: &ParseContext) -> Result<ComposeStack, Vec<FieldError>> {
    let mut e = Errors { list: Vec::new() };
    let root = match yaml_to_json(text) {
        Ok(v) => v,
        Err(m) => {
            e.push("", "compose_invalid", m);
            return Err(e.list);
        }
    };
    let Some(top) = root.as_object() else {
        e.push("", "compose_invalid", "the compose file must be a mapping");
        return Err(e.list);
    };
    for k in top.keys() {
        if k.starts_with("x-") || TOP_KEYS.contains(&k.as_str()) {
            continue;
        }
        let msg = match k.as_str() {
            "networks" => {
                "Remove custom networks. All services share a private network and can reach each other by name."
            }
            "secrets" | "configs" => {
                "Replace Compose secrets and configs with secret variables and files on the resource."
            }
            _ => "Remove this setting from the top level of the Compose file.",
        };
        e.push(k, "compose_key_unsupported", msg);
    }
    // Volumes.
    let mut volumes = BTreeMap::new();
    if let Some(vs) = top.get("volumes") {
        match vs {
            Value::Object(o) => {
                for (name, def) in o {
                    let ok = match def {
                        Value::Null => true,
                        Value::Object(d) => d.keys().all(|k| k == "name" || k.starts_with("x-")),
                        _ => false,
                    };
                    if !ok {
                        e.push(
                            &format!("volumes/{name}"),
                            "compose_volume_unsupported",
                            "Declare the storage volume without options. Custom drivers and external storage volumes aren’t supported.",
                        );
                    }
                    let norm = volume_name(name);
                    if let Err(err) = Slug::parse(&norm) {
                        e.push(
                            &format!("volumes/{name}"),
                            "compose_volume_name",
                            format!("Choose another storage volume name instead of “{name}”. Details: {err}"),
                        );
                    }
                    if volumes.values().any(|n: &String| *n == norm) {
                        e.push(
                            &format!("volumes/{name}"),
                            "duplicate",
                            format!("Two storage volumes would have the same name, “{norm}”. Rename one."),
                        );
                    }
                    volumes.insert(name.clone(), norm);
                }
            }
            Value::Null => {}
            _ => e.push(
                "volumes",
                "compose_invalid",
                "Enter settings as key-value pairs.",
            ),
        }
    }
    let Some(services) = top.get("services").and_then(Value::as_object) else {
        e.push(
            "services",
            "required",
            "Add a services section with each service name and its settings.",
        );
        return Err(e.list);
    };
    if services.is_empty() {
        e.push("services", "required", "Add at least one service.");
    }
    if services.len() > MAX_SERVICES {
        e.push(
            "services",
            "too_many",
            format!("Use up to {MAX_SERVICES} services."),
        );
    }
    let mut unknown = BTreeSet::new();
    let mut out = Vec::new();
    for (name, raw) in services {
        let path = format!("services/{name}");
        if !valid_service_name(name) {
            e.push(
                &path,
                "compose_service_name",
                "Use 1 to 40 lowercase letters, digits, hyphens or underscores. Other services connect using this name.",
            );
        }
        let Some(obj) = raw.as_object() else {
            e.push(
                &path,
                "compose_invalid",
                "Enter the service settings as key-value pairs.",
            );
            continue;
        };
        if let Some(s) = parse_service(name, obj, &path, ctx, &volumes, &mut unknown, &mut e) {
            out.push(s);
        }
    }
    // Dependencies.
    let names: BTreeSet<String> = out.iter().map(|s| s.name.clone()).collect();
    for s in &out {
        for d in &s.depends_on {
            if !names.contains(d) {
                e.push(
                    &format!("services/{}/depends_on", s.name),
                    "compose_unknown_service",
                    format!("There’s no service named “{d}”. Check the name in depends_on."),
                );
            }
        }
    }
    // Host names (service names and `container_name`s) must not repeat.
    let mut hosts: BTreeMap<&str, &str> = out
        .iter()
        .map(|s| (s.name.as_str(), s.name.as_str()))
        .collect();
    for s in &out {
        if let Some(c) = &s.container_name
            && let Some(other) = hosts.insert(c.as_str(), s.name.as_str())
        {
            e.push(
                &format!("services/{}/container_name", s.name),
                "duplicate",
                if other == c {
                    format!("A service already uses the name “{c}”. Choose a different name.")
                } else {
                    format!("“{other}” already uses “{c}” as its container_name. Choose a different name.")
                },
            );
        }
    }
    // Published host ports must not repeat across services.
    let mut published = BTreeMap::new();
    for s in &out {
        for p in &s.spec.ports {
            if let Some(Publish { host_port: Some(h) }) = p.publish
                && let Some(other) = published.insert((h, p.protocol.clone()), s.name.clone())
            {
                e.push(
                    &format!("services/{}/ports", s.name),
                    "duplicate",
                    format!(
                        "“{other}” already uses server port {h}/{}. Choose another port.",
                        p.protocol
                    ),
                );
            }
        }
    }
    let ordered = match order(&out) {
        Ok(o) => o,
        Err(cycle) => {
            e.push(
                "services",
                "compose_dependency_cycle",
                format!(
                    "These services depend on each other. Change depends_on to break the loop: {}",
                    cycle.join(" → ")
                ),
            );
            out
        }
    };
    if !e.list.is_empty() {
        return Err(e.list);
    }
    Ok(ComposeStack {
        services: ordered,
        volumes: volumes.into_values().collect(),
        unknown_variables: unknown.into_iter().collect(),
    })
}

/// Topological order (dependencies first; ties by name). `Err` names a
/// cycle.
fn order(services: &[ComposeService]) -> Result<Vec<ComposeService>, Vec<String>> {
    let by_name: BTreeMap<&str, &ComposeService> =
        services.iter().map(|s| (s.name.as_str(), s)).collect();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    fn visit<'a>(
        n: &'a str,
        by_name: &BTreeMap<&'a str, &'a ComposeService>,
        done: &mut BTreeSet<&'a str>,
        stack: &mut Vec<&'a str>,
        out: &mut Vec<ComposeService>,
    ) -> Result<(), Vec<String>> {
        if done.contains(n) {
            return Ok(());
        }
        if let Some(i) = stack.iter().position(|s| *s == n) {
            let mut cycle: Vec<String> = stack[i..].iter().map(|s| (*s).to_owned()).collect();
            cycle.push(n.to_owned());
            return Err(cycle);
        }
        let Some(s) = by_name.get(n) else {
            return Ok(());
        };
        stack.push(n);
        for d in &s.depends_on {
            visit(d, by_name, done, stack, out)?;
        }
        stack.pop();
        done.insert(n);
        out.push((*s).clone());
        Ok(())
    }
    for n in by_name.keys() {
        let mut stack = Vec::new();
        visit(n, &by_name, &mut done, &mut stack, &mut out)?;
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn parse_service(
    name: &str,
    obj: &serde_json::Map<String, Value>,
    path: &str,
    ctx: &ParseContext,
    volumes: &BTreeMap<String, String>,
    unknown: &mut BTreeSet<String>,
    e: &mut Errors,
) -> Option<ComposeService> {
    let start = e.list.len();
    for k in obj.keys() {
        if k.starts_with("x-") || SERVICE_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some((_, why)) = UNSAFE_KEYS.iter().find(|(u, _)| u == k) {
            e.push(&format!("{path}/{k}"), "compose_key_unsafe", *why);
        } else {
            let msg = match k.as_str() {
                "env_file" => "Add the variables to the resource instead of using env_file.",
                "networks" => {
                    "Remove the network settings for this service. All services share one network and can connect by name."
                }
                "hostname" | "domainname" => {
                    "Use the service name to connect. Custom server names aren’t supported."
                }
                "secrets" | "configs" => "Add secret variables and files to the resource instead.",
                "extra_hosts" | "dns" | "dns_search" | "dns_opt" => {
                    "Remove custom DNS settings and server addresses."
                }
                "platform" => "Choose the platforms on the resource using build.platforms.",
                "profiles" => {
                    "Remove profiles or remove the service. Kubeify doesn’t support Compose profiles."
                }
                "tmpfs" => "Remove tmpfs. Kubeify can’t use memory as temporary storage here.",
                "logging" => "Remove this setting. Kubeify manages how logs are collected.",
                "stop_signal" => "Remove stop_signal. Kubeify uses the stop signal from the image.",
                _ => "Remove this setting. Kubeify doesn’t support it.",
            };
            e.push(&format!("{path}/{k}"), "compose_key_unsupported", msg);
        }
    }
    // Interpolate a copy; secrets may only flow into `environment`.
    let mut obj = Value::Object(obj.clone());
    let mut env_secret = BTreeMap::new();
    if let Some(o) = obj.as_object_mut() {
        for (k, v) in o.iter_mut() {
            if k == "environment" {
                continue;
            }
            match interpolate_value(v, &ctx.variables, unknown) {
                Ok(true) => e.push(
                    &format!("{path}/{k}"),
                    "compose_secret_outside_environment",
                    "Use secrets only in values under environment.",
                ),
                Ok(false) => {}
                Err(m) => e.push(&format!("{path}/{k}"), "compose_interpolation", m),
            }
        }
    }
    let obj = obj.as_object().cloned().unwrap_or_default();
    let field = |k: &str| format!("{path}/{k}");
    let mut spec = ResourceSpec::default();

    // Environment.
    let mut environment = Vec::new();
    if let Some(v) = obj.get("environment") {
        match string_map(v) {
            Some(list) => {
                for (k, val) in list {
                    if crate::validate::EnvVarName::parse_user(&k).is_err() {
                        e.push(
                            &format!("{path}/environment/{k}"),
                            "env_name_invalid",
                            "Use letters, digits and underscores. Don’t start with a digit or KUBEIFY_.",
                        );
                        continue;
                    }
                    let (value, secret) = match val {
                        Some(raw) => match interpolate(&raw, &ctx.variables, unknown) {
                            Ok(r) => (r.value, r.secret),
                            Err(m) => {
                                e.push(
                                    &format!("{path}/environment/{k}"),
                                    "compose_interpolation",
                                    m,
                                );
                                continue;
                            }
                        },
                        // `KEY` alone: the resource variable of that name.
                        None => match ctx.variables.get(&k) {
                            Some(v) => (v.value.clone(), v.secret),
                            None => {
                                unknown.insert(k.clone());
                                (String::new(), false)
                            }
                        },
                    };
                    env_secret.insert(k.clone(), secret);
                    environment.push(ServiceEnv {
                        name: k,
                        value,
                        secret,
                    });
                }
            }
            None => e.push(
                &field("environment"),
                "compose_invalid",
                "Use key-value pairs or a list of KEY=VALUE entries.",
            ),
        }
    }

    // Image or build.
    let image = obj.get("image").and_then(Value::as_str).map(str::to_owned);
    if obj.get("image").is_some_and(|v| !v.is_string()) {
        e.push(&field("image"), "compose_invalid", "Enter text.");
    }
    let build = match obj.get("build") {
        None => None,
        Some(b) => {
            if !ctx.has_repository {
                e.push(
                    &field("build"),
                    "compose_build_needs_repository",
                    "To build from source, choose a repository that contains the Compose file. Otherwise, choose an image.",
                );
            }
            parse_build(b, &field("build"), &ctx.base_dir, e)
        }
    };
    if image.is_none() && build.is_none() {
        e.push(path, "required", "Set image or build.");
    }
    spec.source = Some(Source::Image {
        image: if build.is_some() {
            BUILT_IMAGE_PLACEHOLDER.to_owned()
        } else {
            image.clone().unwrap_or_default()
        },
    });

    // Command and entrypoint.
    for (k, target) in [
        ("command", &mut spec.command),
        ("entrypoint", &mut spec.entrypoint),
    ] {
        if let Some(v) = obj.get(k) {
            match command_list(v) {
                Ok(c) => *target = Some(c),
                Err(m) => e.push(&field(k), "compose_invalid", m),
            }
        }
    }
    if let Some(v) = obj.get("working_dir") {
        match v.as_str() {
            Some(s) => spec.working_dir = Some(s.to_owned()),
            None => e.push(&field("working_dir"), "compose_invalid", "Enter text."),
        }
    }
    if let Some(v) = obj.get("user") {
        match scalar_string(v) {
            Some(s) if !s.is_empty() => spec.user = Some(s),
            _ => e.push(&field("user"), "compose_invalid", "Enter text."),
        }
    }

    // Ports.
    let mut ports: Vec<Port> = Vec::new();
    if let Some(v) = obj.get("ports") {
        let Some(list) = v.as_array() else {
            e.push(&field("ports"), "compose_invalid", "Enter a list.");
            return None;
        };
        for (i, p) in list.iter().enumerate() {
            let f = format!("{path}/ports/{i}");
            match p {
                Value::String(_) | Value::Number(_) => {
                    let s = scalar_string(p).unwrap_or_default();
                    match parse_port_short(&s) {
                        Ok(port) => ports.push(port),
                        Err(m) => e.push(&f, "compose_port", m),
                    }
                }
                Value::Object(o) => {
                    for k in o.keys() {
                        if !matches!(
                            k.as_str(),
                            "target" | "published" | "protocol" | "mode" | "name" | "app_protocol"
                        ) {
                            let code = if k == "host_ip" {
                                "compose_port"
                            } else {
                                "compose_key_unsupported"
                            };
                            e.push(
                                &format!("{f}/{k}"),
                                code,
                                "Remove this setting. The web router handles public ports.",
                            );
                        }
                    }
                    let target = o
                        .get("target")
                        .and_then(Value::as_u64)
                        .and_then(|n| u16::try_from(n).ok());
                    let published = match o.get("published") {
                        None | Some(Value::Null) => None,
                        Some(v) => match scalar_string(v).and_then(|s| s.parse::<u16>().ok()) {
                            Some(n) => Some(n),
                            None => {
                                e.push(
                                    &format!("{f}/published"),
                                    "compose_port",
                                    "Enter one port number.",
                                );
                                None
                            }
                        },
                    };
                    let protocol = o
                        .get("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or("tcp")
                        .to_ascii_lowercase();
                    match target {
                        Some(t) if t > 0 => ports.push(Port {
                            container: t,
                            protocol,
                            host: published,
                        }),
                        _ => e.push(
                            &format!("{f}/target"),
                            "compose_port",
                            "Enter the port the app listens on.",
                        ),
                    }
                }
                _ => e.push(
                    &f,
                    "compose_port",
                    "Enter the ports as text or as key-value pairs.",
                ),
            }
        }
    }
    if let Some(v) = obj.get("expose") {
        match v.as_array() {
            Some(list) => {
                for (i, p) in list.iter().enumerate() {
                    match scalar_string(p).map(|s| parse_port_short(&s)) {
                        Some(Ok(port)) if port.host.is_none() => ports.push(port),
                        _ => e.push(
                            &format!("{path}/expose/{i}"),
                            "compose_port",
                            "Enter the port the app listens on.",
                        ),
                    }
                }
            }
            None => e.push(&field("expose"), "compose_invalid", "Enter a list."),
        }
    }
    let mut seen_ports = BTreeSet::new();
    for p in ports {
        // A port both exposed and published: keep the published one.
        if !seen_ports.insert((p.container, p.protocol.clone())) {
            if p.host.is_some()
                && let Some(existing) = spec
                    .ports
                    .iter_mut()
                    .find(|x| x.container_port == p.container && x.protocol == p.protocol)
            {
                existing.publish = Some(Publish {
                    host_port: p.host.filter(|h| *h != 0),
                });
            }
            continue;
        }
        spec.ports.push(PortConfig {
            container_port: p.container,
            protocol: p.protocol,
            publish: p.host.map(|h| Publish {
                host_port: (h != 0).then_some(h),
            }),
            defaulted: false,
        });
    }

    // Volumes.
    if let Some(v) = obj.get("volumes") {
        match v.as_array() {
            Some(list) => {
                for (i, m) in list.iter().enumerate() {
                    parse_mount(m, &format!("{path}/volumes/{i}"), volumes, &mut spec, e);
                }
            }
            None => e.push(&field("volumes"), "compose_invalid", "Enter a list."),
        }
    }

    // Health check.
    if let Some(h) = obj.get("healthcheck") {
        spec.health_check = parse_healthcheck(h, &field("healthcheck"), e);
    }

    // Dependencies.
    let mut depends_on = Vec::new();
    match obj.get("depends_on") {
        None => {}
        Some(Value::Array(a)) => {
            for d in a {
                match d.as_str() {
                    Some(s) => depends_on.push(s.to_owned()),
                    None => e.push(
                        &field("depends_on"),
                        "compose_invalid",
                        "Use service names.",
                    ),
                }
            }
        }
        Some(Value::Object(o)) => {
            for (d, cond) in o {
                depends_on.push(d.clone());
                if let Some(c) = cond.get("condition").and_then(Value::as_str)
                    && c != "service_started"
                    && c != "service_healthy"
                {
                    e.push(
                        &format!("{path}/depends_on/{d}/condition"),
                        "compose_key_unsupported",
                        "Use service_started or service_healthy. Kubeify waits for each service to be healthy before starting services that depend on it.",
                    );
                }
            }
        }
        Some(_) => e.push(
            &field("depends_on"),
            "compose_invalid",
            "Enter a list or key-value pairs.",
        ),
    }

    // Restart.
    if let Some(r) = obj.get("restart") {
        spec.restart = match r.as_str() {
            Some("no") => RestartPolicy::No,
            Some("always") => RestartPolicy::Always,
            Some("unless-stopped") => RestartPolicy::UnlessStopped,
            Some(s) if s == "on-failure" || s.starts_with("on-failure:") => {
                RestartPolicy::OnFailure
            }
            _ => {
                e.push(
                    &field("restart"),
                    "compose_invalid",
                    "Choose no, always, unless-stopped or on-failure.",
                );
                RestartPolicy::default()
            }
        };
    }

    // Labels.
    if let Some(l) = obj.get("labels") {
        match string_map(l) {
            Some(list) => {
                for (k, v) in list {
                    spec.labels.insert(k, v.unwrap_or_default());
                }
            }
            None => e.push(
                &field("labels"),
                "compose_invalid",
                "Use key-value pairs or a list of KEY=VALUE entries.",
            ),
        }
    }

    // Resources and replicas.
    let mut limits = Limits::default();
    if let Some(c) = obj.get("cpus") {
        match parse_cpus(c) {
            Some(m) => limits.cpu_millicores = Some(m),
            None => e.push(
                &field("cpus"),
                "compose_invalid",
                "Enter the number of CPUs, for example 0.5.",
            ),
        }
    }
    if let Some(m) = obj.get("mem_limit") {
        match parse_memory_mb(m) {
            Some(m) => limits.memory_mb = Some(m),
            None => e.push(
                &field("mem_limit"),
                "compose_invalid",
                "Enter a size such as 512m.",
            ),
        }
    }
    if let Some(d) = obj.get("deploy") {
        match d.as_object() {
            Some(o) => {
                for (k, v) in o {
                    match k.as_str() {
                        "replicas" => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                            Some(n) => spec.replicas = n,
                            None => e.push(
                                &format!("{path}/deploy/replicas"),
                                "compose_invalid",
                                "Enter a whole number.",
                            ),
                        },
                        "resources" => {
                            let Some(r) = v.as_object() else {
                                e.push(
                                    &format!("{path}/deploy/resources"),
                                    "compose_invalid",
                                    "Enter key-value pairs.",
                                );
                                continue;
                            };
                            for (rk, rv) in r {
                                match rk.as_str() {
                                    "limits" => {
                                        if let Some(c) = rv.get("cpus") {
                                            match parse_cpus(c) {
                                                Some(m) => limits.cpu_millicores = Some(m),
                                                None => e.push(
                                                    &format!("{path}/deploy/resources/limits/cpus"),
                                                    "compose_invalid",
                                                    "Enter the number of CPUs.",
                                                ),
                                            }
                                        }
                                        if let Some(m) = rv.get("memory") {
                                            match parse_memory_mb(m) {
                                                Some(m) => limits.memory_mb = Some(m),
                                                None => e.push(
                                                    &format!(
                                                        "{path}/deploy/resources/limits/memory"
                                                    ),
                                                    "compose_invalid",
                                                    "Enter a size such as 512M.",
                                                ),
                                            }
                                        }
                                        if let Some(o) = rv.as_object() {
                                            for k in
                                                o.keys().filter(|k| *k != "cpus" && *k != "memory")
                                            {
                                                e.push(
                                                    &format!("{path}/deploy/resources/limits/{k}"),
                                                    "compose_key_unsupported",
                                                    "Set limits only for cpus and memory.",
                                                );
                                            }
                                        }
                                    }
                                    // Reservations only inform schedulers.
                                    "reservations" => {}
                                    other => e.push(
                                        &format!("{path}/deploy/resources/{other}"),
                                        "compose_key_unsupported",
                                        "Set only limits here.",
                                    ),
                                }
                            }
                        }
                        other => e.push(
                            &format!("{path}/deploy/{other}"),
                            "compose_key_unsupported",
                            "Use deploy.replicas for the number of copies or deploy.resources for limits. Remove other deploy settings.",
                        ),
                    }
                }
            }
            None => e.push(
                &field("deploy"),
                "compose_invalid",
                "Enter key-value pairs.",
            ),
        }
    }
    spec.limits = limits;
    if let Some(g) = obj.get("stop_grace_period") {
        match parse_duration_secs(g) {
            Some(s) => spec.stop_grace_seconds = s.max(1),
            None => e.push(
                &field("stop_grace_period"),
                "compose_invalid",
                "Enter a duration such as 10s.",
            ),
        }
    }

    // Capabilities.
    let caps = |k: &str, allowed: &[&str], e: &mut Errors| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(v) = obj.get(k) {
            let Some(list) = v.as_array() else {
                e.push(
                    &field(k),
                    "compose_invalid",
                    "Enter a list of Docker permissions.",
                );
                return out;
            };
            for c in list {
                let name = c
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_uppercase()
                    .trim_start_matches("CAP_")
                    .to_owned();
                if allowed.contains(&name.as_str()) {
                    out.push(name);
                } else if k == "cap_add" {
                    e.push(
                        &field(k),
                        "compose_key_unsafe",
                        format!("You can’t add the “{name}” permission. Choose from Docker’s default permissions: {}", SAFE_CAPS.join(", ")),
                    );
                } else {
                    e.push(
                        &field(k),
                        "compose_invalid",
                        format!("Docker permission “{name}” isn’t recognized. Check its name."),
                    );
                }
            }
        }
        out
    };
    let cap_add = caps("cap_add", SAFE_CAPS, e);
    let cap_drop = caps("cap_drop", ALL_CAPS, e);

    // Policy-gated keys.
    match obj.get("privileged") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => spec.privileged = true,
        Some(_) => e.push(
            &field("privileged"),
            "compose_invalid",
            "Choose true or false.",
        ),
    }
    match obj.get("network_mode").and_then(Value::as_str) {
        None => {}
        Some("host") => spec.host_network = true,
        Some(_) => e.push(
            &field("network_mode"),
            "compose_key_unsupported",
            "Use the Compose project’s network. Using the server’s network directly (network_mode: host) depends on the safety rules.",
        ),
    }
    let read_only = obj
        .get("read_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let init = obj.get("init").and_then(Value::as_bool).unwrap_or(false);
    if let Some(p) = obj.get("pull_policy").and_then(Value::as_str)
        && !matches!(p, "always" | "missing" | "if_not_present" | "build")
    {
        e.push(
            &field("pull_policy"),
            "compose_key_unsupported",
            "Kubeify always downloads images and keeps the exact version.",
        );
    }

    // `container_name` becomes a host name on the stack's network.
    let container_name = match obj.get("container_name") {
        None | Some(Value::Null) => None,
        Some(Value::String(c)) if valid_service_name(c) => (c != name).then(|| c.clone()),
        Some(_) => {
            e.push(
                &field("container_name"),
                "compose_container_name",
                "Use 1 to 40 lowercase letters, digits, hyphens or underscores. Other services can connect using this name.",
            );
            None
        }
    };

    // The same validation and runtime policy as any resource.
    for fe in spec.validate(ResourceKind::Service, "") {
        let f = format!("{path}/{}", fe.field);
        e.push(f.trim_end_matches('/'), &fe.code, fe.message);
    }
    for v in policy::check(&ctx.policy, &spec) {
        let f = v.field.strip_prefix("spec/").unwrap_or(&v.field);
        e.push(
            &format!("{path}/{f}"),
            &format!("policy_violation:{}", v.rule),
            v.message,
        );
    }
    if e.list.len() > start {
        return None;
    }
    Some(ComposeService {
        container_name,
        name: name.to_owned(),
        image: if build.is_some() { None } else { image },
        build,
        spec,
        environment,
        depends_on,
        cap_add,
        cap_drop,
        read_only,
        init,
    })
}

fn parse_build(b: &Value, field: &str, base: &str, e: &mut Errors) -> Option<ComposeBuild> {
    let (context, dockerfile, args, target) = match b {
        Value::String(s) => (s.clone(), None, BTreeMap::new(), None),
        Value::Object(o) => {
            for k in o.keys() {
                if !matches!(k.as_str(), "context" | "dockerfile" | "args" | "target")
                    && !k.starts_with("x-")
                {
                    e.push(
                        &format!("{field}/{k}"),
                        "compose_key_unsupported",
                        "Use only context, dockerfile, args and target here. Set secrets in secret build variables and platforms in build.platforms.",
                    );
                }
            }
            let context = o
                .get("context")
                .and_then(Value::as_str)
                .unwrap_or(".")
                .to_owned();
            let dockerfile = o
                .get("dockerfile")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let mut args = BTreeMap::new();
            if let Some(a) = o.get("args") {
                match string_map(a) {
                    Some(list) => {
                        for (k, v) in list {
                            if valid_arg_name(&k) {
                                args.insert(k, v.unwrap_or_default());
                            } else {
                                e.push(
                                    &format!("{field}/args/{k}"),
                                    "build_arg_invalid",
                                    "Use letters, digits and underscores.",
                                );
                            }
                        }
                    }
                    None => e.push(
                        &format!("{field}/args"),
                        "compose_invalid",
                        "Use key-value pairs or a list of KEY=VALUE entries.",
                    ),
                }
            }
            let target = o.get("target").and_then(Value::as_str).map(str::to_owned);
            (context, dockerfile, args, target)
        }
        _ => {
            e.push(
                field,
                "compose_invalid",
                "Enter a folder to build from or use key-value pairs.",
            );
            return None;
        }
    };
    let Some(ctx_path) = join_repo_path(base, &context) else {
        e.push(
            &format!("{field}/context"),
            "compose_build_context",
            "Choose a folder inside the repository to build from.",
        );
        return None;
    };
    let df = dockerfile.unwrap_or_else(|| "Dockerfile".to_owned());
    let Some(df_path) = join_repo_path(&ctx_path, &df) else {
        e.push(
            &format!("{field}/dockerfile"),
            "compose_build_context",
            "Choose a Dockerfile inside the repository.",
        );
        return None;
    };
    if check_repo_path(&df_path).is_err() {
        e.push(
            &format!("{field}/dockerfile"),
            "compose_build_context",
            "Choose a path inside the repository.",
        );
    }
    if let Some(t) = &target
        && !valid_target(t)
    {
        e.push(
            &format!("{field}/target"),
            "build_target_invalid",
            "Enter the build stage name.",
        );
    }
    Some(ComposeBuild {
        context: ctx_path,
        dockerfile: df_path,
        args,
        target,
    })
}

fn parse_mount(
    m: &Value,
    field: &str,
    volumes: &BTreeMap<String, String>,
    spec: &mut ResourceSpec,
    e: &mut Errors,
) {
    let (kind, source, target, read_only) = match m {
        Value::String(s) => {
            let parts: Vec<&str> = s.split(':').collect();
            let (src, dst, mode) = match parts.as_slice() {
                [dst] => (None, *dst, None),
                [src, dst] => (Some(*src), *dst, None),
                [src, dst, mode] => (Some(*src), *dst, Some(*mode)),
                _ => {
                    e.push(
                        field,
                        "compose_volume",
                        "Use name:/path[:ro] to name the storage volume and its folder in the app.",
                    );
                    return;
                }
            };
            let ro = match mode {
                None | Some("rw") => false,
                Some("ro") => true,
                Some(other) => {
                    e.push(
                        field,
                        "compose_volume",
                        format!(
                            "Replace “{other}” with ro for read-only access or rw to allow changes."
                        ),
                    );
                    return;
                }
            };
            let kind = match src {
                Some(s) if s.starts_with('/') => "bind",
                Some(s) if s.starts_with('.') || s.starts_with('~') => "relative",
                Some(_) => "volume",
                None => "anonymous",
            };
            (kind, src.map(str::to_owned), dst.to_owned(), ro)
        }
        Value::Object(o) => {
            for k in o.keys() {
                if !matches!(
                    k.as_str(),
                    "type" | "source" | "target" | "read_only" | "volume"
                ) {
                    e.push(
                        &format!("{field}/{k}"),
                        "compose_key_unsupported",
                        "Use only type, source, target and read_only here.",
                    );
                }
            }
            let kind = o.get("type").and_then(Value::as_str).unwrap_or("volume");
            let src = o.get("source").and_then(Value::as_str).map(str::to_owned);
            let kind = match (kind, &src) {
                ("bind", Some(s)) if s.starts_with('/') => "bind",
                ("bind", _) => "relative",
                ("volume", Some(_)) => "volume",
                ("volume", None) => "anonymous",
                _ => "other",
            };
            (
                kind,
                src,
                o.get("target")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                o.get("read_only").and_then(Value::as_bool).unwrap_or(false),
            )
        }
        _ => {
            e.push(
                field,
                "compose_volume",
                "Enter storage volume settings as text or key-value pairs.",
            );
            return;
        }
    };
    match kind {
        "volume" => {
            let src = source.unwrap_or_default();
            match volumes.get(&src) {
                Some(norm) => spec.volumes.push(VolumeMount {
                    name: norm.clone(),
                    path: target,
                    read_only,
                    shared: false,
                }),
                None => e.push(
                    field,
                    "compose_volume_undeclared",
                    format!("Declare storage volume “{src}” under volumes at the top of the Compose file."),
                ),
            }
        }
        "bind" => spec.host_mounts.push(HostMount {
            host_path: source.unwrap_or_default(),
            path: target,
            read_only,
        }),
        "relative" => e.push(
            field,
            "compose_bind_relative",
            "Use a named storage volume or add a file to the resource. Relative paths and repository folders aren’t supported.",
        ),
        "anonymous" => e.push(
            field,
            "compose_volume_anonymous",
            "Give the storage volume a name (name:/path) and declare it.",
        ),
        _ => e.push(
            field,
            "compose_volume",
            "Choose a named storage volume. Other storage types such as tmpfs aren’t supported.",
        ),
    }
}

fn parse_healthcheck(h: &Value, field: &str, e: &mut Errors) -> Option<HealthCheck> {
    let Some(o) = h.as_object() else {
        e.push(field, "compose_invalid", "Enter key-value pairs.");
        return None;
    };
    for k in o.keys() {
        if !matches!(
            k.as_str(),
            "test"
                | "interval"
                | "timeout"
                | "retries"
                | "start_period"
                | "disable"
                | "start_interval"
        ) {
            e.push(
                &format!("{field}/{k}"),
                "compose_key_unsupported",
                "Remove this setting. Kubeify doesn’t support it for health checks.",
            );
        }
    }
    if o.get("disable").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let command = match o.get("test") {
        None => return None,
        Some(Value::String(s)) => vec!["/bin/sh".to_owned(), "-c".to_owned(), s.clone()],
        Some(Value::Array(a)) => {
            let items: Vec<String> = a.iter().filter_map(scalar_string).collect();
            match items.split_first() {
                Some((first, rest)) if first == "CMD" => rest.to_vec(),
                Some((first, rest)) if first == "CMD-SHELL" => {
                    vec!["/bin/sh".to_owned(), "-c".to_owned(), rest.join(" ")]
                }
                Some((first, _)) if first == "NONE" => return None,
                _ => {
                    e.push(
                        &format!("{field}/test"),
                        "compose_invalid",
                        "Use [\"CMD\", ...], [\"CMD-SHELL\", \"...\"] or text.",
                    );
                    return None;
                }
            }
        }
        Some(_) => {
            e.push(
                &format!("{field}/test"),
                "compose_invalid",
                "Enter a list or text.",
            );
            return None;
        }
    };
    let dur = |k: &str, default: u32, e: &mut Errors| -> u32 {
        match o.get(k) {
            None => default,
            Some(v) => parse_duration_secs(v).unwrap_or_else(|| {
                e.push(
                    &format!("{field}/{k}"),
                    "compose_invalid",
                    "Enter a duration such as 10s.",
                );
                default
            }),
        }
    };
    // Compose defaults: 30 s interval and timeout, 3 retries.
    let interval = dur("interval", 30, e).clamp(1, 300);
    let timeout = dur("timeout", 30, e).clamp(1, 60);
    let start = dur("start_period", 0, e).min(600);
    let retries = o
        .get("retries")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(3)
        .clamp(1, 20);
    Some(HealthCheck {
        probe: Probe::Command { command },
        interval_seconds: interval,
        timeout_seconds: timeout,
        retries,
        start_period_seconds: start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ParseContext {
        ParseContext {
            base_dir: String::new(),
            has_repository: true,
            variables: BTreeMap::from([
                (
                    "TAG".to_owned(),
                    InterpolationVar {
                        value: "1.2".into(),
                        secret: false,
                    },
                ),
                (
                    "DB_PASSWORD".to_owned(),
                    InterpolationVar {
                        value: "s3cret-pw".into(),
                        secret: true,
                    },
                ),
            ]),
            policy: RuntimePolicy::default(),
        }
    }

    /// `container_name` is another host name on the stack's network; the
    /// containers keep Kubeify's per-rollout names (two replicas of a
    /// service exist during a rolling update).
    #[test]
    fn container_name_is_an_alias() {
        let stack = parse(
            "services: {db: {image: postgres, container_name: my-db}, web: {image: nginx, container_name: web}}",
            &ctx(),
        )
        .unwrap();
        let db = stack.services.iter().find(|s| s.name == "db").unwrap();
        assert_eq!(db.container_name.as_deref(), Some("my-db"));
        let web = stack.services.iter().find(|s| s.name == "web").unwrap();
        assert_eq!(
            web.container_name, None,
            "the service's own name adds nothing"
        );
    }

    fn codes(errs: &[FieldError]) -> Vec<(String, String)> {
        errs.iter()
            .map(|e| (e.field.clone(), e.code.clone()))
            .collect()
    }

    const STACK: &str = r#"
version: "3.9"
x-common: &common
  restart: unless-stopped
services:
  web:
    <<: *common
    build:
      context: ./web
      args:
        NODE_ENV: production
      target: prod
    ports: ["8080:80", "9090"]
    environment:
      DATABASE_URL: "postgres://app:${DB_PASSWORD}@db:5432/app"
      MODE: "${MODE:-prod}"
      TAG: $TAG
    depends_on:
      db:
        condition: service_healthy
    deploy:
      replicas: 2
      resources:
        limits: {cpus: "0.5", memory: 256M}
  db:
    image: "mirror.gcr.io/library/postgres:${TAG}"
    volumes: ["pgdata:/var/lib/postgresql/data"]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U app"]
      interval: 5s
      retries: 10
    command: postgres -c 'max_connections=50'
    cap_drop: [ALL]
    cap_add: [CHOWN, SETUID]
volumes:
  pgdata:
"#;

    #[test]
    fn parses_a_stack() {
        let s = parse(STACK, &ctx()).unwrap_or_else(|e| panic!("{e:?}"));
        let names: Vec<&str> = s.services.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["db", "web"], "dependencies first");
        let db = &s.services[0];
        assert_eq!(
            db.image.as_deref(),
            Some("mirror.gcr.io/library/postgres:1.2")
        );
        assert_eq!(
            db.spec.command.clone().unwrap(),
            vec!["postgres", "-c", "max_connections=50"]
        );
        assert_eq!(db.spec.volumes[0].name, "pgdata");
        assert_eq!(db.cap_drop, vec!["ALL"]);
        let hc = db.spec.health_check.as_ref().unwrap();
        assert_eq!(hc.interval_seconds, 5);
        assert_eq!(hc.retries, 10);
        let web = &s.services[1];
        let b = web.build.as_ref().unwrap();
        assert_eq!(b.context, "web");
        assert_eq!(b.dockerfile, "web/Dockerfile");
        assert_eq!(b.target.as_deref(), Some("prod"));
        assert_eq!(b.args["NODE_ENV"], "production");
        assert_eq!(web.spec.replicas, 2);
        assert_eq!(web.spec.limits.cpu_millicores, Some(500));
        assert_eq!(web.spec.limits.memory_mb, Some(256));
        assert_eq!(web.spec.restart, RestartPolicy::UnlessStopped);
        assert_eq!(web.spec.ports.len(), 2);
        assert_eq!(
            web.spec.ports[0].publish,
            Some(Publish {
                host_port: Some(8080)
            })
        );
        assert_eq!(web.spec.ports[1].publish, None);
        let env: BTreeMap<_, _> = web
            .environment
            .iter()
            .map(|e| (e.name.as_str(), (e.value.as_str(), e.secret)))
            .collect();
        assert_eq!(
            env["DATABASE_URL"],
            ("postgres://app:s3cret-pw@db:5432/app", true)
        );
        assert_eq!(env["MODE"], ("prod", false));
        assert_eq!(env["TAG"], ("1.2", false));
        assert_eq!(s.volumes, vec!["pgdata"]);
        assert!(s.unknown_variables.is_empty());
        assert_eq!(s.built().count(), 1);
    }

    #[test]
    fn rejects_unsafe_and_unsupported() {
        let cases: Vec<(&str, &str, &str)> = vec![
            (
                "services: {a: {image: nginx, privileged: true}}",
                "compose/services/a/privileged",
                "policy_violation:block_privileged",
            ),
            (
                "services: {a: {image: nginx, network_mode: host}}",
                "compose/services/a/host_network",
                "policy_violation:block_host_network",
            ),
            (
                "services: {a: {image: nginx, volumes: ['/var/run/docker.sock:/var/run/docker.sock']}}",
                "compose/services/a/host_mounts/0/host_path",
                "policy_violation:block_docker_socket_mounts",
            ),
            (
                "services: {a: {image: nginx, volumes: ['/srv:/data']}}",
                "compose/services/a/host_mounts/0/host_path",
                "policy_violation:block_host_path_mounts",
            ),
            (
                "services: {a: {image: nginx, volumes: ['./data:/data']}}",
                "compose/services/a/volumes/0",
                "compose_bind_relative",
            ),
            (
                "services: {a: {image: nginx, volumes: ['/data']}}",
                "compose/services/a/volumes/0",
                "compose_volume_anonymous",
            ),
            (
                "services: {a: {image: nginx, volumes: ['x:/data']}}",
                "compose/services/a/volumes/0",
                "compose_volume_undeclared",
            ),
            (
                "services: {a: {image: nginx, pid: host}}",
                "compose/services/a/pid",
                "compose_key_unsafe",
            ),
            (
                "services: {a: {image: nginx, devices: ['/dev/kvm']}}",
                "compose/services/a/devices",
                "compose_key_unsafe",
            ),
            (
                "services: {a: {image: nginx, security_opt: ['seccomp:unconfined']}}",
                "compose/services/a/security_opt",
                "compose_key_unsafe",
            ),
            (
                "services: {a: {image: nginx, cap_add: [SYS_ADMIN]}}",
                "compose/services/a/cap_add",
                "compose_key_unsafe",
            ),
            (
                "services: {a: {image: nginx, container_name: X}}",
                "compose/services/a/container_name",
                "compose_container_name",
            ),
            (
                "services: {a: {image: nginx, container_name: b}, b: {image: nginx}}",
                "compose/services/a/container_name",
                "duplicate",
            ),
            (
                "services: {a: {image: nginx, container_name: db}, b: {image: nginx, container_name: db}}",
                "compose/services/b/container_name",
                "duplicate",
            ),
            (
                "services: {a: {image: nginx, ports: ['127.0.0.1:80:80']}}",
                "compose/services/a/ports/0",
                "compose_port",
            ),
            (
                "services: {a: {image: nginx, ports: ['3000-3005:3000-3005']}}",
                "compose/services/a/ports/0",
                "compose_port",
            ),
            (
                "services: {a: {image: nginx, command: \"x ${DB_PASSWORD}\"}}",
                "compose/services/a/command",
                "compose_secret_outside_environment",
            ),
            (
                "services: {a: {image: nginx, depends_on: [b]}}",
                "compose/services/a/depends_on",
                "compose_unknown_service",
            ),
            (
                "services: {a: {image: nginx, depends_on: [b]}, b: {image: nginx, depends_on: [a]}}",
                "compose/services",
                "compose_dependency_cycle",
            ),
            (
                "services: {A: {image: nginx}}",
                "compose/services/A",
                "compose_service_name",
            ),
            ("services: {a: {}}", "compose/services/a", "required"),
            (
                "services: {a: {image: nginx, build: {context: ../..}}}",
                "compose/services/a/build/context",
                "compose_build_context",
            ),
            (
                "services: {a: {image: 'Bad Image'}}",
                "compose/services/a/source/image",
                "",
            ),
            (
                "networks: {x: {}}\nservices: {a: {image: nginx}}",
                "compose/networks",
                "compose_key_unsupported",
            ),
            (
                "secrets: {x: {file: ./x}}\nservices: {a: {image: nginx}}",
                "compose/secrets",
                "compose_key_unsupported",
            ),
            (
                "volumes: {d: {driver: nfs}}\nservices: {a: {image: nginx}}",
                "compose/volumes/d",
                "compose_volume_unsupported",
            ),
            (
                "services: {a: {image: nginx, labels: {kubeify.x: y}}}",
                "compose/services/a/labels/kubeify.x",
                "label_key_invalid",
            ),
            ("services: [a]", "compose/services", "required"),
            (
                "services: {a: {image: nginx, ports: ['8080:80']}, b: {image: nginx, ports: ['8080:8081']}}",
                "compose/services/b/ports",
                "duplicate",
            ),
            (": : :", "compose", "compose_invalid"),
        ];
        for (yaml, field, code) in cases {
            let errs = parse(yaml, &ctx()).expect_err(yaml);
            let c = codes(&errs);
            assert!(
                c.iter()
                    .any(|(f, k)| f == field && (code.is_empty() || k == code)),
                "{yaml}: expected {field} {code}, got {c:?}"
            );
        }
        // Builds need a repository.
        let no_repo = ParseContext {
            has_repository: false,
            ..ctx()
        };
        let errs = parse("services: {a: {build: .}}", &no_repo).unwrap_err();
        assert_eq!(errs[0].code, "compose_build_needs_repository");
    }

    #[test]
    fn interpolation_and_helpers() {
        let mut unknown = BTreeSet::new();
        let vars = ctx().variables;
        let r = interpolate("a-$$-${TAG}-$TAG-${NOPE:-d}-${NOPE}", &vars, &mut unknown).unwrap();
        assert_eq!(r.value, "a-$-1.2-1.2-d-");
        assert!(!r.secret);
        assert!(unknown.contains("NOPE"));
        assert!(interpolate("${", &vars, &mut unknown).is_err());
        assert!(interpolate("${a b}", &vars, &mut unknown).is_err());
        assert_eq!(
            shell_split(r#"sh -c "echo \"hi there\"" 'a b' c\ d"#).unwrap(),
            vec!["sh", "-c", "echo \"hi there\"", "a b", "c d"]
        );
        assert!(shell_split("'open").is_err());
        assert_eq!(parse_duration_secs(&Value::from("1m30s")), Some(90));
        assert_eq!(parse_duration_secs(&Value::from("500ms")), Some(1));
        assert_eq!(parse_duration_secs(&Value::from("2h")), Some(7200));
        assert_eq!(parse_duration_secs(&Value::from("x")), None);
        assert_eq!(parse_memory_mb(&Value::from("512m")), Some(512));
        assert_eq!(parse_memory_mb(&Value::from("1G")), Some(1024));
        assert_eq!(parse_memory_mb(&Value::from(1_048_576u64)), Some(1));
        assert_eq!(parse_cpus(&Value::from("0.25")), Some(250));
        assert_eq!(volume_name("db_data"), "db-data");
        assert_eq!(volume_name("1x"), "v-1x");
        assert_eq!(join_repo_path("deploy", "../web"), Some("web".into()));
        assert_eq!(join_repo_path("", "."), Some(".".into()));
        assert_eq!(join_repo_path("", "../x"), None);
        assert_eq!(join_repo_path("", "/abs"), None);
    }

    #[test]
    fn alias_bombs_are_bounded() {
        let mut y = String::from("a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        let mut prev = 'a';
        for c in 'b'..='k' {
            y.push_str(&format!(
                "{c}: &{c} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"
            ));
            prev = c;
        }
        y.push_str("services: {}\n");
        assert!(yaml_to_json(&y).is_err());
    }
}
