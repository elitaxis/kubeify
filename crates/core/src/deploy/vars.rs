//! Environment variables: reference syntax and resolution.
//!
//! # Where variables live
//!
//! - **environment** variables apply to every resource in the environment;
//! - **shared groups** (org- or project-level) apply to the resources they
//!   are attached to, in attachment order;
//! - **resource** variables apply to one resource.
//!
//! A resource's effective set is, later winning: built-ins (`KUBEIFY_*`) <
//! environment < attached groups (in order) < the resource's own.
//!
//! # References
//!
//! A value may embed other variables with `${{ ... }}` (spaces inside the
//! braces are optional):
//!
//! | Syntax | Meaning |
//! |---|---|
//! | `${{ NAME }}` | `NAME` in the effective set of the resource being resolved (falling back to the defining group or environment when that resource has no `NAME`) |
//! | `${{ environment.NAME }}` | the environment-level `NAME` (bypasses overrides) |
//! | `${{ shared.GROUP.NAME }}` | `NAME` from the shared group with slug `GROUP` (project group first, then org group); the group must be attached to the resource being resolved |
//! | `${{ RESOURCE.NAME }}` | `NAME` in the effective set of another resource of the environment, e.g. `${{ api.PORT }}` or `${{ api.KUBEIFY_HOSTNAME }}` |
//!
//! `$${{` produces a literal `${{`. References are resolved at deploy time
//! (and in the API's "resolved" view) in the context of the resource being
//! deployed: an environment or group value that says `${{ NAME }}` sees the
//! deploying resource's `NAME`. Cycles (`A=${{ B }}`, `B=${{ A }}`), unknown
//! names and references to unknown resources or groups are errors that
//! name the chain. A value that uses a secret becomes secret itself.
//!
//! `${{ shared.GROUP.NAME }}` resolves only when `GROUP` is attached to the
//! resource being resolved: attaching is what checks that the person
//! wiring the group in may read it, so a reference alone never reaches a
//! group (`reference_group_not_attached` otherwise).
//!
//! `${{ RESOURCE.NAME }}` to another resource is checked against a
//! [`RefPolicy`] when the scope carries one (deploys do): the definition's
//! author (its last writer) or the deploy initiator must be able to read
//! the target resource's variables, and its secrets when the referenced
//! value is secret (`reference_resource_forbidden` otherwise). Built-ins
//! (`${{ api.KUBEIFY_HOSTNAME }}`) are not sensitive and need no access.
//!
//! Built-ins every resource has: `KUBEIFY_RESOURCE` (slug),
//! `KUBEIFY_HOSTNAME` (the name other resources in the environment reach it
//! by), `KUBEIFY_ENVIRONMENT`, `KUBEIFY_PROJECT`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Longest value a resolution may produce.
pub const MAX_RESOLVED_LEN: usize = 64 * 1024;
/// Deepest reference chain.
pub const MAX_DEPTH: usize = 32;

/// A parsed reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reference {
    /// `${{ NAME }}`.
    Own(String),
    /// `${{ environment.NAME }}`.
    Environment(String),
    /// `${{ shared.GROUP.NAME }}`.
    Shared {
        /// Group slug.
        group: String,
        /// Variable.
        name: String,
    },
    /// `${{ RESOURCE.NAME }}`.
    Resource {
        /// Resource slug.
        resource: String,
        /// Variable.
        name: String,
    },
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Own(n) => write!(f, "${{{{ {n} }}}}"),
            Self::Environment(n) => write!(f, "${{{{ environment.{n} }}}}"),
            Self::Shared { group, name } => write!(f, "${{{{ shared.{group}.{name} }}}}"),
            Self::Resource { resource, name } => write!(f, "${{{{ {resource}.{name} }}}}"),
        }
    }
}

/// A piece of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Literal text.
    Literal(String),
    /// A reference.
    Ref(Reference),
}

/// Why a template could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateError {
    /// `${{` without `}}`.
    #[error("Close the variable reference that starts with ${{{{ by adding }}}}.")]
    Unterminated,
    /// Malformed reference body.
    #[error(
        "Check the reference “{0}”. Use NAME, environment.NAME, shared.GROUP.NAME or RESOURCE.NAME."
    )]
    Invalid(String),
}

impl crate::error::ValidationFailure for TemplateError {
    fn code(&self) -> &'static str {
        match self {
            Self::Unterminated => "reference_unterminated",
            Self::Invalid(_) => "reference_invalid",
        }
    }
}

fn is_name(s: &str) -> bool {
    crate::validate::EnvVarName::parse(s).is_ok()
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
}

fn parse_ref(body: &str) -> Result<Reference, TemplateError> {
    let b = body.trim();
    let bad = || TemplateError::Invalid(b.to_owned());
    let parts: Vec<&str> = b.split('.').collect();
    match parts.as_slice() {
        [name] if is_name(name) => Ok(Reference::Own((*name).to_owned())),
        ["environment", name] if is_name(name) => Ok(Reference::Environment((*name).to_owned())),
        ["shared", group, name] if is_slug(group) && is_name(name) => Ok(Reference::Shared {
            group: (*group).to_owned(),
            name: (*name).to_owned(),
        }),
        [resource, name]
            if is_slug(resource)
                && *resource != "shared"
                && *resource != "environment"
                && is_name(name) =>
        {
            Ok(Reference::Resource {
                resource: (*resource).to_owned(),
                name: (*name).to_owned(),
            })
        }
        _ => Err(bad()),
    }
}

/// Splits a value into literal text and references.
pub fn parse_template(s: &str) -> Result<Vec<Segment>, TemplateError> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${{") {
        // `$${{` escapes.
        if i > 0 && rest.as_bytes()[i - 1] == b'$' {
            lit.push_str(&rest[..i - 1]);
            lit.push_str("${{");
            rest = &rest[i + 3..];
            continue;
        }
        lit.push_str(&rest[..i]);
        let after = &rest[i + 3..];
        let end = after.find("}}").ok_or(TemplateError::Unterminated)?;
        if !lit.is_empty() {
            out.push(Segment::Literal(std::mem::take(&mut lit)));
        }
        out.push(Segment::Ref(parse_ref(&after[..end])?));
        rest = &after[end + 2..];
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        out.push(Segment::Literal(lit));
    }
    Ok(out)
}

/// The references a value makes (for validation and dependency views).
pub fn references(s: &str) -> Result<Vec<Reference>, TemplateError> {
    Ok(parse_template(s)?
        .into_iter()
        .filter_map(|seg| match seg {
            Segment::Ref(r) => Some(r),
            Segment::Literal(_) => None,
        })
        .collect())
}

/// Where a variable is defined.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VarSource {
    /// Injected by Kubeify.
    Builtin,
    /// The environment.
    Environment,
    /// A shared group.
    Group {
        /// Group slug.
        slug: String,
    },
    /// The resource itself.
    Resource,
}

/// A stored variable, before resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarDef {
    /// Name.
    pub name: String,
    /// Raw value (may contain references).
    pub value: String,
    /// Secret.
    pub secret: bool,
    /// Available to builds.
    pub build: bool,
    /// Injected into running containers.
    pub runtime: bool,
    /// Changes whenever the value or flags change (for config hashes that
    /// must not reveal secret values).
    pub revision: Uuid,
    /// Who last wrote it (whose access `${{ RESOURCE.NAME }}` references
    /// resolve with under a [`RefPolicy`]); `None` for built-ins and
    /// definitions whose author is gone.
    pub author: Option<Uuid>,
}

impl VarDef {
    /// A runtime, non-secret variable (tests, built-ins).
    #[must_use]
    pub fn plain(name: &str, value: &str) -> Self {
        Self {
            name: name.to_owned(),
            value: value.to_owned(),
            secret: false,
            build: false,
            runtime: true,
            revision: Uuid::nil(),
            author: None,
        }
    }
}

/// What one principal may read of a resource's variables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefAccess {
    /// `env:read`: non-secret values.
    pub read: bool,
    /// `env:read_secret`: secret values too.
    pub read_secret: bool,
}

/// Who may read which resource's variables, for `${{ RESOURCE.NAME }}`
/// references to another resource. Access is the union of the
/// definition author's and the initiator's; anything missing is denied.
#[derive(Debug, Clone, Default)]
pub struct RefPolicy {
    /// Access by (author, target resource slug).
    pub authors: BTreeMap<(Uuid, String), RefAccess>,
    /// The deploy initiator's access by target resource slug.
    pub initiator: BTreeMap<String, RefAccess>,
}

impl RefPolicy {
    /// The access a definition by `author` has to `resource`.
    #[must_use]
    pub fn access(&self, author: Option<Uuid>, resource: &str) -> RefAccess {
        let a = author
            .and_then(|a| self.authors.get(&(a, resource.to_owned())))
            .copied()
            .unwrap_or_default();
        let i = self.initiator.get(resource).copied().unwrap_or_default();
        RefAccess {
            read: a.read || i.read,
            read_secret: (a.read && a.read_secret) || (i.read && i.read_secret),
        }
    }
}

/// One resource's variables.
#[derive(Debug, Clone, Default)]
pub struct ResourceVars {
    /// Attached group slugs, in order.
    pub groups: Vec<String>,
    /// Its own variables.
    pub own: Vec<VarDef>,
    /// Built-ins.
    pub builtins: Vec<VarDef>,
}

/// Everything resolution can see: one environment.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// Environment-level variables.
    pub environment: Vec<VarDef>,
    /// Shared groups visible from the environment by slug (a project group
    /// shadows an org group with the same slug).
    pub groups: BTreeMap<String, Vec<VarDef>>,
    /// Resources of the environment by slug.
    pub resources: BTreeMap<String, ResourceVars>,
    /// Access checks for cross-resource references (`None`: unchecked, for
    /// write-time cycle checks that run their own access checks).
    pub ref_policy: Option<RefPolicy>,
}

/// A resolved variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Name.
    pub name: String,
    /// Final value.
    pub value: String,
    /// Secret (itself or through a reference).
    pub secret: bool,
    /// Available to builds.
    pub build: bool,
    /// Injected into containers.
    pub runtime: bool,
    /// Where the winning definition lives.
    pub source: VarSource,
    /// Revisions of every definition the value depends on (itself
    /// included).
    pub revisions: BTreeSet<Uuid>,
}

/// Why a variable could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// Malformed template.
    #[error("{name}: {error}")]
    Template {
        /// Variable.
        name: String,
        /// Parse error.
        error: TemplateError,
    },
    /// A reference names nothing.
    #[error("{name} refers to {reference}, which doesn’t exist. Check the variable name.")]
    Unknown {
        /// Variable.
        name: String,
        /// The reference.
        reference: String,
    },
    /// A `shared.GROUP.NAME` reference to a group that is not attached to
    /// the resource being resolved.
    #[error(
        "{name} refers to {reference}. To use this variable, attach the shared group “{group}” to {resource}."
    )]
    NotAttached {
        /// Variable.
        name: String,
        /// The reference.
        reference: String,
        /// Group slug.
        group: String,
        /// The resource being resolved.
        resource: String,
    },
    /// A `RESOURCE.NAME` reference to a resource whose variables (or
    /// secrets) neither the definition's author nor the initiator may read.
    #[error(
        "{name} uses {reference}. Neither the person who set the variable nor the person who started the deploy can read the {what} of {resource}."
    )]
    Forbidden {
        /// Variable.
        name: String,
        /// The reference.
        reference: String,
        /// The referenced resource.
        resource: String,
        /// `variables` or `secrets`.
        what: &'static str,
    },
    /// A reference cycle.
    #[error("{name} refers back to itself. Change one of these references: {}", .chain.join(" → "))]
    Cycle {
        /// Variable.
        name: String,
        /// The chain, ending where it started.
        chain: Vec<String>,
    },
    /// The chain is too deep or the value too long.
    #[error("{name}: {reason}")]
    TooLarge {
        /// Variable.
        name: String,
        /// Why.
        reason: String,
    },
}

impl ResolveError {
    /// Stable machine code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Template { .. } => "reference_invalid",
            Self::Unknown { .. } => "reference_unknown",
            Self::NotAttached { .. } => "reference_group_not_attached",
            Self::Forbidden { .. } => "reference_resource_forbidden",
            Self::Cycle { .. } => "reference_cycle",
            Self::TooLarge { .. } => "reference_too_large",
        }
    }

    /// The variable the error is about.
    #[must_use]
    pub fn variable(&self) -> &str {
        match self {
            Self::Template { name, .. }
            | Self::Unknown { name, .. }
            | Self::NotAttached { name, .. }
            | Self::Forbidden { name, .. }
            | Self::Cycle { name, .. }
            | Self::TooLarge { name, .. } => name,
        }
    }
}

/// Built-in variables of a resource.
#[must_use]
pub fn builtins(project: &str, environment: &str, resource: &str) -> Vec<VarDef> {
    vec![
        VarDef::plain("KUBEIFY_RESOURCE", resource),
        VarDef::plain("KUBEIFY_HOSTNAME", resource),
        VarDef::plain("KUBEIFY_ENVIRONMENT", environment),
        VarDef::plain("KUBEIFY_PROJECT", project),
    ]
}

/// A definition located in the scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Loc<'a> {
    Env(usize),
    Group(&'a str, usize),
    Res(&'a str, usize, bool),
}

/// The node being evaluated: a definition in the context of a resource.
type Key<'a> = (&'a str, Loc<'a>);

struct Resolver<'a> {
    scope: &'a Scope,
    done: BTreeMap<Key<'a>, Result<Resolved, ResolveError>>,
    stack: Vec<(Key<'a>, String)>,
}

impl<'a> Resolver<'a> {
    fn def(&self, loc: Loc<'a>) -> Option<&'a VarDef> {
        match loc {
            Loc::Env(i) => self.scope.environment.get(i),
            Loc::Group(g, i) => self.scope.groups.get(g).and_then(|v| v.get(i)),
            Loc::Res(r, i, builtin) => self.scope.resources.get(r).and_then(|rv| {
                if builtin {
                    rv.builtins.get(i)
                } else {
                    rv.own.get(i)
                }
            }),
        }
    }

    fn source(loc: Loc<'_>) -> VarSource {
        match loc {
            Loc::Env(_) => VarSource::Environment,
            Loc::Group(g, _) => VarSource::Group { slug: g.to_owned() },
            Loc::Res(_, _, true) => VarSource::Builtin,
            Loc::Res(_, _, false) => VarSource::Resource,
        }
    }

    /// The winning definition of `name` in `resource`'s effective set.
    fn effective(&self, resource: &'a str, name: &str) -> Option<Loc<'a>> {
        let (rkey, rv) = self.scope.resources.get_key_value(resource)?;
        let rkey = rkey.as_str();
        if let Some(i) = rv.own.iter().rposition(|d| d.name == name) {
            return Some(Loc::Res(rkey, i, false));
        }
        for g in rv.groups.iter().rev() {
            if let Some((gkey, defs)) = self.scope.groups.get_key_value(g.as_str())
                && let Some(i) = defs.iter().rposition(|d| d.name == name)
            {
                return Some(Loc::Group(gkey.as_str(), i));
            }
        }
        if let Some(i) = self.scope.environment.iter().rposition(|d| d.name == name) {
            return Some(Loc::Env(i));
        }
        rv.builtins
            .iter()
            .rposition(|d| d.name == name)
            .map(|i| Loc::Res(rkey, i, true))
    }

    /// `name` in the layer `loc` is defined in (a group or the
    /// environment), for `${{ NAME }}` that the consuming resource does not
    /// define: a group's `URL=${{ PASSWORD }}` finds its own `PASSWORD`.
    fn same_layer(&self, loc: Loc<'a>, name: &str) -> Option<Loc<'a>> {
        match loc {
            Loc::Env(_) => self
                .scope
                .environment
                .iter()
                .rposition(|d| d.name == name)
                .map(Loc::Env),
            Loc::Group(g, _) => self
                .scope
                .groups
                .get(g)
                .and_then(|defs| defs.iter().rposition(|d| d.name == name))
                .map(|i| Loc::Group(g, i)),
            Loc::Res(..) => None,
        }
    }

    fn label(ctx: &str, loc: Loc<'_>, name: &str) -> String {
        match loc {
            Loc::Env(_) => format!("environment.{name}"),
            Loc::Group(g, _) => format!("shared.{g}.{name}"),
            Loc::Res(r, _, _) if r == ctx => name.to_owned(),
            Loc::Res(r, _, _) => format!("{r}.{name}"),
        }
    }

    fn eval(&mut self, ctx: &'a str, loc: Loc<'a>, top: &str) -> Result<Resolved, ResolveError> {
        let key = (ctx, loc);
        if let Some(r) = self.done.get(&key) {
            return r.clone();
        }
        let Some(def) = self.def(loc) else {
            return Err(ResolveError::Unknown {
                name: top.to_owned(),
                reference: "?".to_owned(),
            });
        };
        let label = Self::label(ctx, loc, &def.name);
        if let Some(pos) = self.stack.iter().position(|(k, _)| *k == key) {
            let mut chain: Vec<String> = self.stack[pos..].iter().map(|(_, l)| l.clone()).collect();
            chain.push(label);
            return Err(ResolveError::Cycle {
                name: top.to_owned(),
                chain,
            });
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(ResolveError::TooLarge {
                name: top.to_owned(),
                reason: format!("references nest deeper than {MAX_DEPTH} levels"),
            });
        }
        self.stack.push((key, label));
        let r = self.eval_def(ctx, loc, def, top);
        self.stack.pop();
        // Cycle errors depend on the path taken; cache only successes and
        // errors that do not.
        if !matches!(r, Err(ResolveError::Cycle { .. })) {
            self.done.insert(key, r.clone());
        }
        r
    }

    fn eval_def(
        &mut self,
        ctx: &'a str,
        loc: Loc<'a>,
        def: &'a VarDef,
        top: &str,
    ) -> Result<Resolved, ResolveError> {
        let segments = parse_template(&def.value).map_err(|error| ResolveError::Template {
            name: top.to_owned(),
            error,
        })?;
        let mut out = Resolved {
            name: def.name.clone(),
            value: String::new(),
            secret: def.secret,
            build: def.build,
            runtime: def.runtime,
            source: Self::source(loc),
            revisions: BTreeSet::from([def.revision]),
        };
        for seg in segments {
            match seg {
                Segment::Literal(l) => out.value.push_str(&l),
                Segment::Ref(r) => {
                    let unknown = || ResolveError::Unknown {
                        name: top.to_owned(),
                        reference: r.to_string(),
                    };
                    // Access to check for a cross-resource reference.
                    let mut guard: Option<(&'a str, RefAccess)> = None;
                    let (next_ctx, next_loc) = match &r {
                        Reference::Own(n) => (
                            ctx,
                            self.effective(ctx, n)
                                .or_else(|| self.same_layer(loc, n))
                                .ok_or_else(unknown)?,
                        ),
                        Reference::Environment(n) => (
                            ctx,
                            self.scope
                                .environment
                                .iter()
                                .rposition(|d| d.name == *n)
                                .map(Loc::Env)
                                .ok_or_else(unknown)?,
                        ),
                        Reference::Shared { group, name } => {
                            let attached = self
                                .scope
                                .resources
                                .get(ctx)
                                .is_some_and(|rv| rv.groups.iter().any(|g| g == group));
                            if !attached && self.scope.groups.contains_key(group.as_str()) {
                                return Err(ResolveError::NotAttached {
                                    name: top.to_owned(),
                                    reference: r.to_string(),
                                    group: group.clone(),
                                    resource: ctx.to_owned(),
                                });
                            }
                            if !attached {
                                return Err(unknown());
                            }
                            let (gkey, defs) = self
                                .scope
                                .groups
                                .get_key_value(group.as_str())
                                .ok_or_else(unknown)?;
                            let i = defs
                                .iter()
                                .rposition(|d| d.name == *name)
                                .ok_or_else(unknown)?;
                            (ctx, Loc::Group(gkey.as_str(), i))
                        }
                        Reference::Resource { resource, name } => {
                            let (rkey, _) = self
                                .scope
                                .resources
                                .get_key_value(resource.as_str())
                                .ok_or_else(unknown)?;
                            let rkey = rkey.as_str();
                            let target = self.effective(rkey, name).ok_or_else(unknown)?;
                            // Its own values flow into its own containers anyway.
                            let own = rkey == ctx
                                || matches!(loc, Loc::Res(owner, _, _) if owner == rkey);
                            let builtin = matches!(target, Loc::Res(_, _, true));
                            if let Some(p) = &self.scope.ref_policy
                                && !own
                                && !builtin
                            {
                                let access = p.access(def.author, rkey);
                                if !access.read {
                                    return Err(ResolveError::Forbidden {
                                        name: top.to_owned(),
                                        reference: r.to_string(),
                                        resource: rkey.to_owned(),
                                        what: "variables",
                                    });
                                }
                                guard = Some((rkey, access));
                            }
                            (rkey, target)
                        }
                    };
                    let v = self.eval(next_ctx, next_loc, top)?;
                    if let Some((rkey, access)) = guard
                        && v.secret
                        && !access.read_secret
                    {
                        return Err(ResolveError::Forbidden {
                            name: top.to_owned(),
                            reference: r.to_string(),
                            resource: rkey.to_owned(),
                            what: "secrets",
                        });
                    }
                    out.value.push_str(&v.value);
                    out.secret |= v.secret;
                    out.revisions.extend(v.revisions);
                }
            }
            if out.value.len() > MAX_RESOLVED_LEN {
                return Err(ResolveError::TooLarge {
                    name: top.to_owned(),
                    reason: format!("the resolved value exceeds {MAX_RESOLVED_LEN} bytes"),
                });
            }
        }
        Ok(out)
    }
}

/// Resolves the effective variables of `resource` (sorted by name).
/// Returns every error found, not just the first.
pub fn resolve(scope: &Scope, resource: &str) -> Result<Vec<Resolved>, Vec<ResolveError>> {
    let (out, errors) = resolve_partial(scope, resource);
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// Resolves what can be resolved and reports the rest (for previews).
#[must_use]
pub fn resolve_partial(scope: &Scope, resource: &str) -> (Vec<Resolved>, Vec<ResolveError>) {
    let Some((rkey, rv)) = scope.resources.get_key_value(resource) else {
        return (
            Vec::new(),
            vec![ResolveError::Unknown {
                name: String::new(),
                reference: resource.to_owned(),
            }],
        );
    };
    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.extend(rv.builtins.iter().map(|d| d.name.as_str()));
    names.extend(scope.environment.iter().map(|d| d.name.as_str()));
    for g in &rv.groups {
        if let Some(defs) = scope.groups.get(g) {
            names.extend(defs.iter().map(|d| d.name.as_str()));
        }
    }
    names.extend(rv.own.iter().map(|d| d.name.as_str()));
    let mut r = Resolver {
        scope,
        done: BTreeMap::new(),
        stack: Vec::new(),
    };
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for name in names {
        let Some(loc) = r.effective(rkey, name) else {
            continue;
        };
        match r.eval(rkey, loc, name) {
            Ok(v) => out.push(v),
            Err(e) => errors.push(e),
        }
    }
    (out, errors)
}

/// Checks every resource in the scope (used before saving a change, so a
/// cycle or dangling reference is reported where it is introduced).
#[must_use]
pub fn check_scope(scope: &Scope) -> Vec<(String, ResolveError)> {
    let mut out = Vec::new();
    for slug in scope.resources.keys() {
        if let Err(errs) = resolve(scope, slug) {
            out.extend(errs.into_iter().map(|e| (slug.clone(), e)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(name: &str, value: &str) -> VarDef {
        VarDef {
            secret: true,
            revision: Uuid::from_u128(name.len() as u128 + 7),
            ..VarDef::plain(name, value)
        }
    }

    fn res(own: Vec<VarDef>, groups: &[&str], slug: &str) -> ResourceVars {
        ResourceVars {
            groups: groups.iter().map(|s| (*s).to_owned()).collect(),
            own,
            builtins: builtins("shop", "production", slug),
        }
    }

    fn get<'a>(v: &'a [Resolved], name: &str) -> &'a Resolved {
        v.iter().find(|r| r.name == name).unwrap()
    }

    #[test]
    fn parse_templates() {
        assert_eq!(
            parse_template("a${{ B }}c").unwrap(),
            vec![
                Segment::Literal("a".into()),
                Segment::Ref(Reference::Own("B".into())),
                Segment::Literal("c".into())
            ]
        );
        assert_eq!(
            references("${{environment.X}}${{ shared.db.URL }}${{ api.PORT }}").unwrap(),
            vec![
                Reference::Environment("X".into()),
                Reference::Shared {
                    group: "db".into(),
                    name: "URL".into()
                },
                Reference::Resource {
                    resource: "api".into(),
                    name: "PORT".into()
                }
            ]
        );
        assert_eq!(
            parse_template("cost: $${{ x }}").unwrap(),
            vec![Segment::Literal("cost: ${{ x }}".into())]
        );
        assert_eq!(parse_template("${{ A"), Err(TemplateError::Unterminated));
        for bad in [
            "${{ }}",
            "${{ a b }}",
            "${{ 1A }}",
            "${{ x.y.z }}",
            "${{ API.PORT }}",
            "${{ shared.X }}",
        ] {
            assert!(
                matches!(parse_template(bad), Err(TemplateError::Invalid(_))),
                "{bad}"
            );
        }
        assert_eq!(
            Reference::Shared {
                group: "g".into(),
                name: "N".into()
            }
            .to_string(),
            "${{ shared.g.N }}"
        );
    }

    #[test]
    fn layering_and_references() {
        let mut scope = Scope {
            environment: vec![
                VarDef::plain("LOG", "info"),
                VarDef::plain("URL", "http://${{ KUBEIFY_HOSTNAME }}:${{ PORT }}"),
            ],
            ..Scope::default()
        };
        scope.groups.insert(
            "db".into(),
            vec![
                secret("PASSWORD", "s3cret"),
                VarDef::plain("DATABASE_URL", "postgres://app:${{ PASSWORD }}@db/app"),
                VarDef::plain("LOG", "warn"),
            ],
        );
        scope.resources.insert(
            "api".into(),
            res(
                vec![
                    VarDef::plain("PORT", "8080"),
                    VarDef::plain("LOG", "debug-${{ environment.LOG }}"),
                ],
                &["db"],
                "api",
            ),
        );
        scope.resources.insert(
            "web".into(),
            res(
                vec![
                    VarDef::plain("PORT", "3000"),
                    VarDef::plain("API", "http://api:${{ api.PORT }}"),
                    VarDef::plain("API_URL", "${{ api.URL }}"),
                ],
                &[],
                "web",
            ),
        );
        let api = resolve(&scope, "api").unwrap();
        assert_eq!(get(&api, "LOG").value, "debug-info");
        assert_eq!(get(&api, "LOG").source, VarSource::Resource);
        assert_eq!(get(&api, "URL").value, "http://api:8080");
        assert_eq!(get(&api, "URL").source, VarSource::Environment);
        let db = get(&api, "DATABASE_URL");
        assert_eq!(db.value, "postgres://app:s3cret@db/app");
        assert!(db.secret, "secret taint");
        assert!(db.revisions.contains(&Uuid::from_u128(8 + 7)));
        assert_eq!(get(&api, "KUBEIFY_ENVIRONMENT").value, "production");
        assert_eq!(get(&api, "KUBEIFY_ENVIRONMENT").source, VarSource::Builtin);

        let web = resolve(&scope, "web").unwrap();
        assert_eq!(get(&web, "API").value, "http://api:8080");
        // Another resource's variable is evaluated in that resource's context.
        assert_eq!(get(&web, "API_URL").value, "http://api:8080");
        // web's own URL: its own hostname and port.
        assert_eq!(get(&web, "URL").value, "http://web:3000");
        assert_eq!(get(&web, "LOG").value, "info", "group not attached to web");
        assert!(web.windows(2).all(|w| w[0].name < w[1].name), "sorted");
    }

    #[test]
    fn shared_references_need_the_group_attached() {
        let mut scope = Scope::default();
        scope
            .groups
            .insert("db".into(), vec![secret("PASSWORD", "s3cret")]);
        scope.environment = vec![VarDef::plain("ENV_PW", "${{ shared.db.PASSWORD }}")];
        scope.resources.insert(
            "api".into(),
            res(
                vec![VarDef::plain("PW", "${{ shared.db.PASSWORD }}")],
                &["db"],
                "api",
            ),
        );
        scope.resources.insert(
            "web".into(),
            res(
                vec![VarDef::plain("PW", "${{ shared.db.PASSWORD }}")],
                &[],
                "web",
            ),
        );
        let api = resolve(&scope, "api").unwrap();
        assert_eq!(get(&api, "PW").value, "s3cret");
        assert_eq!(get(&api, "ENV_PW").value, "s3cret");
        let errs = resolve(&scope, "web").unwrap_err();
        assert_eq!(errs.len(), 2, "{errs:?}");
        assert!(
            errs.iter()
                .all(|e| e.code() == "reference_group_not_attached"),
            "{errs:?}"
        );
        // Another resource's variable is evaluated in that resource's
        // context, so web reaching api's PW goes through api's attachment.
        scope.resources.insert(
            "web".into(),
            res(vec![VarDef::plain("VIA", "${{ api.PW }}")], &[], "web"),
        );
        scope.environment.clear();
        let web = resolve(&scope, "web").unwrap();
        assert_eq!(get(&web, "VIA").value, "s3cret");
    }

    #[test]
    fn errors_are_reported() {
        let mut scope = Scope::default();
        scope.resources.insert(
            "a".into(),
            res(
                vec![
                    VarDef::plain("X", "${{ Y }}"),
                    VarDef::plain("Y", "${{ Z }}"),
                    VarDef::plain("Z", "${{ X }}"),
                    VarDef::plain("SELF", "${{ SELF }}"),
                    VarDef::plain("MISSING", "${{ NOPE }}"),
                    VarDef::plain("OTHER", "${{ ghost.X }}"),
                    VarDef::plain("GROUP", "${{ shared.none.X }}"),
                    VarDef::plain("BAD", "${{ oops"),
                    VarDef::plain("OK", "fine"),
                ],
                &[],
                "a",
            ),
        );
        let errs = resolve(&scope, "a").unwrap_err();
        let by: BTreeMap<&str, &ResolveError> = errs.iter().map(|e| (e.variable(), e)).collect();
        assert_eq!(by["X"].code(), "reference_cycle");
        assert_eq!(
            by["X"].to_string(),
            "X refers back to itself. Change one of these references: X → Y → Z → X",
            "names the chain"
        );
        assert_eq!(by["SELF"].code(), "reference_cycle");
        assert_eq!(by["MISSING"].code(), "reference_unknown");
        assert_eq!(by["OTHER"].code(), "reference_unknown");
        assert_eq!(by["GROUP"].code(), "reference_unknown");
        assert_eq!(by["BAD"].code(), "reference_invalid");
        assert!(!by.contains_key("OK"));
        assert_eq!(check_scope(&scope).len(), errs.len());
    }

    #[test]
    fn cross_resource_cycle_and_size_limits() {
        let mut scope = Scope::default();
        scope.resources.insert(
            "a".into(),
            res(vec![VarDef::plain("P", "${{ b.Q }}")], &[], "a"),
        );
        scope.resources.insert(
            "b".into(),
            res(vec![VarDef::plain("Q", "${{ a.P }}")], &[], "b"),
        );
        let errs = resolve(&scope, "a").unwrap_err();
        assert_eq!(errs[0].code(), "reference_cycle");

        // Exponential growth is cut off.
        let mut defs = vec![VarDef::plain("V0", &"x".repeat(1000))];
        for i in 1..20 {
            defs.push(VarDef::plain(
                &format!("V{i}"),
                &format!("${{{{ V{p} }}}}${{{{ V{p} }}}}", p = i - 1),
            ));
        }
        let mut scope = Scope::default();
        scope.resources.insert("big".into(), res(defs, &[], "big"));
        let errs = resolve(&scope, "big").unwrap_err();
        assert!(errs.iter().all(|e| e.code() == "reference_too_large"));
        assert!(!errs.is_empty());
    }

    #[test]
    fn resource_references_follow_the_ref_policy() {
        let alice = Uuid::from_u128(1);
        let mallory = Uuid::from_u128(2);
        let by = |d: VarDef, who: Uuid| VarDef {
            author: Some(who),
            ..d
        };
        let mut scope = Scope::default();
        scope.resources.insert(
            "db".into(),
            res(
                vec![secret("PASSWORD", "s3cret"), VarDef::plain("USER", "app")],
                &[],
                "db",
            ),
        );
        scope.resources.insert(
            "web".into(),
            res(
                vec![
                    by(VarDef::plain("PW", "${{ db.PASSWORD }}"), mallory),
                    by(VarDef::plain("U", "${{ db.USER }}"), mallory),
                    by(VarDef::plain("HOST", "${{ db.KUBEIFY_HOSTNAME }}"), mallory),
                    by(VarDef::plain("OK", "${{ db.PASSWORD }}"), alice),
                ],
                &[],
                "web",
            ),
        );
        // Unchecked scope (write-time cycle checks): everything resolves.
        assert!(resolve(&scope, "web").is_ok());
        // Mallory may read db's variables but not its secrets; Alice both.
        let mut p = RefPolicy::default();
        p.authors.insert(
            (mallory, "db".into()),
            RefAccess {
                read: true,
                read_secret: false,
            },
        );
        p.authors.insert(
            (alice, "db".into()),
            RefAccess {
                read: true,
                read_secret: true,
            },
        );
        scope.ref_policy = Some(p.clone());
        let errs = resolve(&scope, "web").unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].code(), "reference_resource_forbidden");
        assert_eq!(errs[0].variable(), "PW");
        let (ok, _) = resolve_partial(&scope, "web");
        assert_eq!(get(&ok, "OK").value, "s3cret");
        assert_eq!(get(&ok, "U").value, "app");
        assert_eq!(get(&ok, "HOST").value, "db", "built-ins need no access");
        // No access at all: even non-secret values are refused.
        p.authors.remove(&(mallory, "db".into()));
        scope.ref_policy = Some(p.clone());
        let errs = resolve(&scope, "web").unwrap_err();
        let mut names: Vec<&str> = errs.iter().map(ResolveError::variable).collect();
        names.sort_unstable();
        assert_eq!(names, ["PW", "U"]);
        // The initiator's access is enough on its own.
        p.initiator.insert(
            "db".into(),
            RefAccess {
                read: true,
                read_secret: true,
            },
        );
        scope.ref_policy = Some(p);
        assert!(resolve(&scope, "web").is_ok());
        // db resolving its own variables is never checked.
        assert!(resolve(&scope, "db").is_ok());
    }
}
