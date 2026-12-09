//! Deployment snapshots: what a deployment runs, frozen when it is
//! created.
//!
//! - `config` (JSON, stored in plaintext): the spec, the placement, the
//!   published ports, the volumes, every variable's name, flags, source and
//!   a fingerprint (non-secret values in clear), file paths with content
//!   fingerprints, the registry user. Deploy history diffs compare these.
//! - `config_hash`: SHA-256 of the canonical `config`. Secret values never
//!   enter it: secret variables are fingerprinted by the revisions of the
//!   definitions they resolve from (new on every write), secret files by
//!   the hash of their ciphertext.
//! - the secret bundle (resolved runtime environment and file contents),
//!   encrypted with the org's data key and bound to the resource, so a
//!   rollback or redeploy reuses it unchanged.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::deploy::vars::{self, ResourceVars, Scope, VarDef, VarSource};
use kubeify_core::deploy::{ResourceKind, naming};
use kubeify_core::{Error as CoreError, FieldError, OrgId, ResourceId, VariableId};
use kubeify_db::deploy::{self as db, Resource, Variable};
use kubeify_db::tenancy::{Environment, Project};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::ApiError;
use crate::secrets::{Keyring, SecretContext};
use crate::state::AppState;

/// Encryption context of a secret variable value.
#[must_use]
pub fn variable_context(org: OrgId, id: VariableId) -> SecretContext {
    SecretContext::org(org, "variable.value").for_object(id)
}

/// Encryption context of a secret file's content.
#[must_use]
pub fn file_context(org: OrgId, resource: ResourceId, path: &str) -> SecretContext {
    SecretContext::org(org, "resource.file").for_object(format!("{resource}:{path}"))
}

/// Encryption context of registry credentials.
#[must_use]
pub fn registry_context(org: OrgId, resource: ResourceId) -> SecretContext {
    SecretContext::org(org, "resource.registry_auth").for_object(resource)
}

/// Encryption context of a deployment's secret bundle.
#[must_use]
pub fn bundle_context(org: OrgId, resource: ResourceId) -> SecretContext {
    SecretContext::org(org, "deployment.secrets").for_object(resource)
}

/// Registry credentials (stored encrypted).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct RegistryAuth {
    /// Registry host.
    pub server: String,
    /// User.
    pub username: String,
    /// Password or token.
    pub password: String,
}

/// A file in the bundle.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct BundleFile {
    /// Container path.
    pub path: String,
    /// Content (base64 in JSON).
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    /// Permission bits.
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Secret.
    pub secret: bool,
}

mod b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// The environment of one compose service (values wiped on drop).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceEnv {
    /// `environment` of the service (after interpolation).
    pub env: BTreeMap<String, String>,
    /// Names in `env` that are secret.
    pub secret_env: Vec<String>,
}

impl Drop for ServiceEnv {
    fn drop(&mut self) {
        for v in self.env.values_mut() {
            v.zeroize();
        }
    }
}

/// The secret part of a snapshot (values wiped on drop).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretBundle {
    /// Runtime environment.
    pub env: BTreeMap<String, String>,
    /// Names in `env` that are secret.
    pub secret_env: Vec<String>,
    /// File mounts.
    pub files: Vec<BundleFile>,
    /// Build-time variables (build arguments, or BuildKit secrets when
    /// secret).
    #[serde(default)]
    pub build_env: BTreeMap<String, String>,
    /// Names in `build_env` that are secret.
    #[serde(default)]
    pub build_secret: Vec<String>,
    /// Compose services' own environments.
    #[serde(default)]
    pub services: BTreeMap<String, ServiceEnv>,
}

impl SecretBundle {
    /// Every secret value in the bundle (secret runtime and build
    /// variables, secret files, compose services' secret variables), for
    /// scrubbing output.
    #[must_use]
    pub fn secret_values(&self) -> Vec<Zeroizing<String>> {
        let pick = |env: &BTreeMap<String, String>, names: &[String]| -> Vec<Zeroizing<String>> {
            names
                .iter()
                .filter_map(|n| env.get(n))
                .map(|v| Zeroizing::new(v.clone()))
                .collect()
        };
        let mut out = pick(&self.env, &self.secret_env);
        out.extend(pick(&self.build_env, &self.build_secret));
        for svc in self.services.values() {
            out.extend(pick(&svc.env, &svc.secret_env));
        }
        out.extend(
            self.files
                .iter()
                .filter(|f| f.secret)
                .map(|f| Zeroizing::new(String::from_utf8_lossy(&f.content).into_owned())),
        );
        out
    }
}

impl Drop for SecretBundle {
    fn drop(&mut self) {
        for v in self.env.values_mut() {
            v.zeroize();
        }
        for v in self.build_env.values_mut() {
            v.zeroize();
        }
    }
}

/// Seals a bundle for a resource.
pub async fn seal_bundle(
    keyring: &Keyring,
    org: OrgId,
    resource: ResourceId,
    bundle: &SecretBundle,
) -> Result<Vec<u8>, CoreError> {
    let plain = Zeroizing::new(serde_json::to_vec(bundle).map_err(CoreError::internal)?);
    keyring
        .encrypt(&bundle_context(org, resource), &plain)
        .await
        .map_err(CoreError::from)
}

/// The non-secret description of a source (for history and diffs).
#[must_use]
pub fn source_summary(spec: &ResourceSpec) -> Value {
    use kubeify_core::deploy::spec::Repository;
    let repo = |r: &Repository| match r {
        Repository::Git { url, git_ref } => json!({"type": "git", "url": url, "ref": git_ref}),
        Repository::Github(g) => json!({
            "type": "github", "installation_id": g.installation_id, "repository": g.repository,
            "repository_id": g.repository_id, "url": g.url, "ref": g.git_ref,
        }),
    };
    match &spec.source {
        None => Value::Null,
        Some(Source::Image { image }) => json!({"type": "image", "image": image}),
        Some(Source::Git(g)) => json!({
            "type": "git", "repository": {"type": "git", "url": g.url, "ref": g.git_ref},
            "dockerfile": g.dockerfile, "context": g.context, "target": g.target,
            "build_args": g.build_args,
        }),
        Some(Source::Dockerfile(d)) => json!({
            "type": "dockerfile", "repository": repo(&d.repository),
            "dockerfile": d.dockerfile, "context": d.context, "target": d.target,
            "build_args": d.build_args,
        }),
        Some(Source::Compose(c)) => json!({
            "type": "compose",
            "repository": c.repository.as_ref().map(repo),
            "path": c.path,
            "inline_sha256": c.inline.as_ref().map(|t| hex::encode(Sha256::digest(t.as_bytes()))),
        }),
    }
}

/// A built snapshot.
#[derive(Debug)]
pub struct Snapshot {
    /// Non-secret configuration.
    pub config: Value,
    /// Its hash.
    pub config_hash: String,
    /// Encrypted [`SecretBundle`].
    pub secrets: Vec<u8>,
    /// An inline compose file's services as parsed now (name, image,
    /// spec, variable names; for previews). `None` for other sources and
    /// repository compose files (read when the build runs).
    pub compose_services: Option<Vec<Value>>,
}

/// SHA-256 of a JSON value (objects are key-sorted).
#[must_use]
pub fn hash_config(config: &Value) -> String {
    hex::encode(Sha256::digest(config.to_string().as_bytes()))
}

fn fingerprint(revisions: &BTreeSet<uuid::Uuid>) -> String {
    let mut h = Sha256::new();
    for r in revisions {
        h.update(r.as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

fn unprocessable(errors: Vec<FieldError>) -> ApiError {
    CoreError::InvalidInput(errors).into()
}

/// Decrypts a stored variable's value.
pub async fn variable_value(
    keyring: &Keyring,
    v: &Variable,
) -> Result<Zeroizing<String>, ApiError> {
    match (&v.value, &v.ciphertext) {
        (Some(plain), _) => Ok(Zeroizing::new(plain.clone())),
        (None, Some(ct)) => {
            let s = keyring
                .decrypt_str(&variable_context(v.org_id, v.id), ct)
                .await
                .map_err(|e| ApiError::from(CoreError::from(e)))?;
            Ok(Zeroizing::new(s.expose().to_owned()))
        }
        (None, None) => Ok(Zeroizing::new(String::new())),
    }
}

/// Everything variable resolution needs for one environment.
#[derive(Debug)]
pub struct LoadedScope {
    /// The resolution scope (secret values decrypted).
    pub scope: Scope,
    /// Live resources of the environment.
    pub resources: Vec<Resource>,
}

/// Loads (and decrypts) every variable visible in an environment.
pub async fn load_scope(
    state: &AppState,
    project: &Project,
    env: &Environment,
) -> Result<LoadedScope, ApiError> {
    let pool = &state.pool;
    let resources = db::list_resources(pool, env.id, false).await?;
    let all = db::scope_variables(pool, env.org_id, env.id).await?;
    let groups = db::list_groups(pool, env.org_id).await?;
    let attachments = db::environment_attachments(pool, env.id).await?;
    // Visible groups by slug: project groups shadow org groups.
    let mut visible: BTreeMap<String, kubeify_core::VariableGroupId> = BTreeMap::new();
    for g in groups.iter().filter(|g| g.project_id.is_none()) {
        visible.insert(g.slug.clone(), g.id);
    }
    for g in groups.iter().filter(|g| g.project_id == Some(project.id)) {
        visible.insert(g.slug.clone(), g.id);
    }
    let slug_of: BTreeMap<kubeify_core::VariableGroupId, String> =
        groups.iter().map(|g| (g.id, g.slug.clone())).collect();
    let mut scope = Scope::default();
    let mut by_resource: BTreeMap<ResourceId, Vec<VarDef>> = BTreeMap::new();
    let mut by_group: BTreeMap<kubeify_core::VariableGroupId, Vec<VarDef>> = BTreeMap::new();
    for v in &all {
        let value = variable_value(&state.keyring, v).await?;
        let def = VarDef {
            name: v.name.clone(),
            value: value.as_str().to_owned(),
            secret: v.secret,
            build: v.build,
            runtime: v.runtime,
            revision: v.revision,
            author: v.updated_by.map(|u| u.as_uuid()),
        };
        if v.environment_id == Some(env.id) {
            scope.environment.push(def);
        } else if let Some(r) = v.resource_id {
            by_resource.entry(r).or_default().push(def);
        } else if let Some(g) = v.group_id {
            by_group.entry(g).or_default().push(def);
        }
    }
    for (slug, id) in &visible {
        scope
            .groups
            .insert(slug.clone(), by_group.remove(id).unwrap_or_default());
    }
    for r in &resources {
        let attached: Vec<String> = attachments
            .iter()
            .filter(|(res, _)| *res == r.id)
            .filter_map(|(_, g)| slug_of.get(g).cloned())
            .collect();
        scope.resources.insert(
            r.slug.clone(),
            ResourceVars {
                groups: attached,
                own: by_resource.remove(&r.id).unwrap_or_default(),
                builtins: vars::builtins(&project.slug, &env.slug, &r.slug),
            },
        );
    }
    Ok(LoadedScope { scope, resources })
}

/// What `actor` may read of each live resource's variables.
fn access_of(
    actor: &kubeify_core::authz::Actor,
    resources: &[Resource],
) -> BTreeMap<String, vars::RefAccess> {
    use kubeify_core::authz::{Permission, authorize};
    resources
        .iter()
        .map(|r| {
            let t = crate::api::resources::resource_target(r);
            (
                r.slug.clone(),
                vars::RefAccess {
                    read: authorize(actor, Permission::EnvRead, &t).is_ok(),
                    read_secret: authorize(actor, Permission::EnvReadSecret, &t).is_ok(),
                },
            )
        })
        .collect()
}

/// Puts the access checks for `${{ RESOURCE.NAME }}` references into a
/// loaded scope: each definition that references another resource resolves
/// with its author's access (an active user's current grants) or the
/// initiator's (`None` or the system actor: authors only, e.g. GitHub
/// pushes). In a pull request preview environment, references between its
/// own resources resolve (see below).
pub async fn apply_ref_policy(
    state: &AppState,
    loaded: &mut LoadedScope,
    initiator: Option<&kubeify_core::authz::Actor>,
) -> Result<(), ApiError> {
    use kubeify_core::authz::{Actor, Identity, Principal};
    let scope = &loaded.scope;
    let refs_other = |d: &VarDef| {
        vars::references(&d.value)
            .unwrap_or_default()
            .iter()
            .any(|r| matches!(r, vars::Reference::Resource { .. }))
    };
    let mut authors: BTreeSet<uuid::Uuid> = BTreeSet::new();
    let defs = scope
        .environment
        .iter()
        .chain(scope.groups.values().flatten())
        .chain(scope.resources.values().flat_map(|r| r.own.iter()));
    for d in defs {
        if let Some(a) = d.author
            && refs_other(d)
        {
            authors.insert(a);
        }
    }
    let mut policy = vars::RefPolicy::default();
    if let Some(actor) = initiator
        && matches!(actor.principal(), Principal::Identity(_))
    {
        policy.initiator = access_of(actor, &loaded.resources);
    }
    // A pull request preview environment: its resources' contents were
    // copied under the preview's secret policy (a fork's preview got no
    // secret values), so references between them resolve — copied
    // definitions have no author, and the GitHub event no person. The
    // scope is this environment only; nothing outside it becomes readable.
    if let Some(env) = loaded.resources.first().map(|r| r.environment_id)
        && kubeify_db::github::is_preview_environment(&state.pool, env).await?
    {
        for r in &loaded.resources {
            policy.initiator.insert(
                r.slug.clone(),
                vars::RefAccess {
                    read: true,
                    read_secret: true,
                },
            );
        }
    }
    for a in authors {
        let id = kubeify_core::UserId::from_uuid(a);
        let Some(user) = kubeify_db::tenancy::get_user(&state.pool, id).await? else {
            continue;
        };
        if user.status != kubeify_db::tenancy::UserStatus::Active {
            continue;
        }
        let grants = kubeify_db::tenancy::load_grants(&state.pool, id).await?;
        let actor = Actor::new(Identity::User { user_id: id }, user.instance_admin, grants);
        for (slug, access) in access_of(&actor, &loaded.resources) {
            policy.authors.insert((a, slug), access);
        }
    }
    loaded.scope.ref_policy = Some(policy);
    Ok(())
}

/// Maps resolution errors to field errors (`variables/<NAME>`).
#[must_use]
pub fn resolve_errors(errors: &[vars::ResolveError]) -> Vec<FieldError> {
    errors
        .iter()
        .map(|e| FieldError {
            field: format!("variables/{}", e.variable()),
            code: e.code().to_owned(),
            message: e.to_string(),
        })
        .collect()
}

/// Resolves a resource's variables (`422` listing every problem).
pub fn resolve(scope: &Scope, slug: &str) -> Result<Vec<vars::Resolved>, ApiError> {
    vars::resolve(scope, slug).map_err(|errs| unprocessable(resolve_errors(&errs)))
}

/// The host ports allocated to a resource, as a snapshot records them.
pub async fn ports_of<'e>(
    e: impl sqlx::PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Value, kubeify_db::DbError> {
    Ok(Value::Array(
        db::resource_ports(e, resource)
            .await?
            .into_iter()
            .map(|p| json!({"container_port": p.container_port, "protocol": p.protocol, "host_port": p.host_port}))
            .collect(),
    ))
}

/// A file mount as a snapshot records it: its `config["files"]` entry
/// (content fingerprint: SHA-256 of the stored content, first 12 bytes)
/// and its bundle file (content unsealed; empty when nothing is stored).
pub async fn file_entry(
    state: &AppState,
    resource: &Resource,
    f: &kubeify_core::deploy::spec::FileMount,
    stored: &[db::StoredFile],
) -> Result<(Value, BundleFile), ApiError> {
    let (content, print) = match stored.iter().find(|s| s.path == f.path) {
        Some(r) if r.secret => {
            let plain = state
                .keyring
                .decrypt(
                    &file_context(resource.org_id, resource.id, &r.path),
                    &r.content,
                )
                .await
                .map_err(|e| ApiError::from(CoreError::from(e)))?;
            (
                plain.expose().to_vec(),
                hex::encode(&Sha256::digest(&r.content)[..12]),
            )
        }
        Some(r) => (
            r.content.clone(),
            hex::encode(&Sha256::digest(&r.content)[..12]),
        ),
        None => (Vec::new(), String::new()),
    };
    Ok((
        json!({"path": f.path, "secret": f.secret, "mode": f.effective_mode(),
               "uid": f.uid, "gid": f.gid, "fingerprint": print}),
        BundleFile {
            path: f.path.clone(),
            content,
            mode: f.effective_mode(),
            uid: f.uid,
            gid: f.gid,
            secret: f.secret,
        },
    ))
}

/// Builds the snapshot of `resource` as configured now.
pub async fn build(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    project: &Project,
    env: &Environment,
    initiator: &kubeify_core::authz::Actor,
) -> Result<Snapshot, ApiError> {
    let mut loaded = load_scope(state, project, env).await?;
    apply_ref_policy(state, &mut loaded, Some(initiator)).await?;
    let resolved = resolve(&loaded.scope, &resource.slug)?;
    let mut bundle = SecretBundle::default();
    let mut variables = Vec::new();
    for v in &resolved {
        let source = match &v.source {
            VarSource::Builtin => json!({"kind": "builtin"}),
            VarSource::Environment => json!({"kind": "environment"}),
            VarSource::Group { slug } => json!({"kind": "group", "slug": slug}),
            VarSource::Resource => json!({"kind": "resource"}),
        };
        variables.push(json!({
            "name": v.name,
            "secret": v.secret,
            "build": v.build,
            "runtime": v.runtime,
            "source": source,
            "value": if v.secret { Value::Null } else { Value::String(v.value.clone()) },
            "fingerprint": fingerprint(&v.revisions),
        }));
        if v.runtime {
            bundle.env.insert(v.name.clone(), v.value.clone());
            if v.secret {
                bundle.secret_env.push(v.name.clone());
            }
        }
        if v.build && needs_build(spec) {
            bundle.build_env.insert(v.name.clone(), v.value.clone());
            if v.secret {
                bundle.build_secret.push(v.name.clone());
            }
        }
    }
    // An inline compose file is checked now (a repository file once the
    // build stage has read it).
    let mut compose_services = None;
    if let Some(Source::Compose(c)) = &spec.source
        && let Some(text) = &c.inline
    {
        let variables = resolved
            .iter()
            .map(|v| {
                (
                    v.name.clone(),
                    kubeify_core::deploy::compose::InterpolationVar {
                        value: v.value.clone(),
                        secret: v.secret,
                    },
                )
            })
            .collect();
        let policy = super::policy::effective(
            &state.pool,
            resource.org_id,
            resource.project_id,
            resource.environment_id,
            resource.server_id,
        )
        .await?;
        match kubeify_core::deploy::compose::parse(
            text,
            &kubeify_core::deploy::compose::ParseContext {
                base_dir: String::new(),
                has_repository: false,
                variables,
                policy,
            },
        ) {
            Ok(stack) => {
                compose_services = Some(
                    stack
                        .services
                        .iter()
                        .map(|s| {
                            json!({
                                "name": s.name,
                                "image": s.image,
                                "built": s.build.is_some(),
                                "spec": s.spec,
                                "environment": s.environment.iter()
                                    .map(|e| json!({"name": e.name, "secret": e.secret}))
                                    .collect::<Vec<_>>(),
                            })
                        })
                        .collect(),
                );
            }
            Err(errors) => return Err(unprocessable(errors)),
        }
    }
    // Files.
    let stored = db::list_files(&state.pool, resource.id).await?;
    let mut files = Vec::new();
    for f in &spec.files {
        let (entry, file) = file_entry(state, resource, f, &stored).await?;
        files.push(entry);
        bundle.files.push(file);
    }
    // Volumes: private ones per resource, shared ones by volume resource.
    let mut volumes = Vec::new();
    let mut errors = Vec::new();
    for (i, v) in spec.volumes.iter().enumerate() {
        if v.shared {
            match loaded
                .resources
                .iter()
                .find(|r| r.slug == v.name && r.kind == ResourceKind::Volume.as_str())
            {
                Some(vr) if vr.server_id.is_some() && vr.server_id != resource.server_id => {
                    errors.push(FieldError {
                        field: format!("spec/volumes/{i}/name"),
                        code: "volume_other_server".into(),
                        message: format!("volume '{}' is placed on another server", v.name),
                    });
                }
                Some(vr) => volumes.push(json!({
                    "docker_name": naming::shared_volume(vr.id.as_uuid()),
                    "path": v.path, "read_only": v.read_only, "shared": true,
                    "resource_id": vr.id.as_uuid(),
                })),
                None => errors.push(FieldError {
                    field: format!("spec/volumes/{i}/name"),
                    code: "volume_unknown".into(),
                    message: format!("no volume resource '{}' in this environment", v.name),
                }),
            }
        } else {
            volumes.push(json!({
                "docker_name": naming::private_volume(resource.id.as_uuid(), &v.name),
                "path": v.path, "read_only": v.read_only, "shared": false,
            }));
        }
    }
    if !errors.is_empty() {
        return Err(unprocessable(errors));
    }
    let ports = ports_of(&state.pool, resource.id).await?;
    let config = json!({
        "spec": spec,
        "server_id": resource.server_id.map(|s| s.as_uuid()),
        "image": spec.image(),
        "image_digest": Value::Null,
        "variables": variables,
        "files": files,
        "volumes": volumes,
        "ports": ports,
        "registry": resource.registry_username.as_ref().map(|u| json!({
            "server": resource.registry_server, "username": u
        })),
        "source": source_summary(spec),
        "commit": Value::Null,
    });
    let config_hash = hash_config(&config);
    let plain = Zeroizing::new(
        serde_json::to_vec(&bundle).map_err(|e| ApiError::from(CoreError::internal(e)))?,
    );
    let secrets = state
        .keyring
        .encrypt(&bundle_context(resource.org_id, resource.id), &plain)
        .await
        .map_err(|e| ApiError::from(CoreError::from(e)))?;
    Ok(Snapshot {
        config,
        config_hash,
        secrets,
        compose_services,
    })
}

/// What a preview compares of one compose service: its image (by
/// repository: a release stores the pinned digest of a tag), published
/// ports, variable names, volumes, command and entrypoint.
fn service_summary(s: &Value) -> serde_json::Map<String, Value> {
    let image = s["image"].as_str().map_or(Value::Null, |i| {
        let unpinned = i.split('@').next().unwrap_or(i);
        Value::String(unpinned.to_owned())
    });
    let mut env: Vec<&str> = s["environment"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["name"].as_str())
        .collect();
    env.sort_unstable();
    let mut m = serde_json::Map::new();
    m.insert("image".into(), image);
    m.insert("ports".into(), s["spec"]["ports"].clone());
    m.insert("env".into(), json!(env));
    m.insert("volumes".into(), s["spec"]["volumes"].clone());
    m.insert("command".into(), s["spec"]["command"].clone());
    m.insert("entrypoint".into(), s["spec"]["entrypoint"].clone());
    m
}

/// Per-service changes between two compose service lists (as stored in a
/// release's `compose.services` or [`Snapshot::compose_services`]):
/// `[{name, change: added|removed|changed, fields: {field: {before, after}}}]`.
/// A pinned image counts as unchanged when its repository is the same
/// (`repo@sha256:…` against `repo:tag`, the tag is resolved at deploy).
#[must_use]
pub fn compose_diff(before: &[Value], after: &[Value]) -> Vec<Value> {
    let index = |v: &[Value]| -> BTreeMap<String, serde_json::Map<String, Value>> {
        v.iter()
            .filter_map(|s| Some((s["name"].as_str()?.to_owned(), service_summary(s))))
            .collect()
    };
    let strip_tag = |v: &Value| -> Value {
        v.as_str().map_or(Value::Null, |i| {
            // `host:port/repo:tag` → `host:port/repo`.
            let (head, last) = i.rsplit_once('/').unwrap_or(("", i));
            let name = last.split(':').next().unwrap_or(last);
            Value::String(if head.is_empty() {
                name.to_owned()
            } else {
                format!("{head}/{name}")
            })
        })
    };
    let (b, a) = (index(before), index(after));
    let mut out = Vec::new();
    for name in b.keys().chain(a.keys()).collect::<BTreeSet<_>>() {
        match (b.get(name), a.get(name)) {
            (None, Some(x)) => {
                out.push(json!({"name": name, "change": "added", "fields": x}));
            }
            (Some(_), None) => out.push(json!({"name": name, "change": "removed"})),
            (Some(x), Some(y)) => {
                let mut fields = serde_json::Map::new();
                for (k, before_v) in x {
                    let after_v = &y[k];
                    let same = if k == "image" {
                        strip_tag(before_v) == strip_tag(after_v)
                    } else {
                        before_v == after_v
                    };
                    if !same {
                        fields.insert(k.clone(), json!({"before": before_v, "after": after_v}));
                    }
                }
                if !fields.is_empty() {
                    out.push(json!({"name": name, "change": "changed", "fields": fields}));
                }
            }
            (None, None) => {}
        }
    }
    out
}

/// Decrypts a deployment's secret bundle.
pub async fn open_bundle(
    keyring: &Keyring,
    org: OrgId,
    resource: ResourceId,
    ciphertext: &[u8],
) -> Result<SecretBundle, CoreError> {
    let plain = keyring
        .decrypt(&bundle_context(org, resource), ciphertext)
        .await
        .map_err(CoreError::from)?;
    serde_json::from_slice(plain.expose()).map_err(CoreError::internal)
}

/// The spec frozen in a snapshot.
pub fn spec_of(config: &Value) -> Result<ResourceSpec, CoreError> {
    serde_json::from_value(config["spec"].clone()).map_err(CoreError::internal)
}

/// A field-level config diff between two snapshots: top-level spec fields,
/// variables (by name: added/removed/changed, secret values never shown)
/// and files.
#[must_use]
pub fn diff(before: &Value, after: &Value) -> Value {
    let mut out = serde_json::Map::new();
    let spec_diff = crate::audit::diff(Some(&before["spec"]), Some(&after["spec"]));
    if let Some(d) = spec_diff {
        out.insert("spec".into(), d);
    }
    for key in [
        "image",
        "image_digest",
        "commit",
        "source",
        "server_id",
        "ports",
        "volumes",
        "registry",
    ] {
        if before[key] != after[key] {
            out.insert(
                key.into(),
                json!({"before": before[key], "after": after[key]}),
            );
        }
    }
    let index = |v: &Value| -> BTreeMap<String, Value> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["name"].as_str().map(|n| (n.to_owned(), x.clone())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (b, a) = (index(&before["variables"]), index(&after["variables"]));
    let mut vars_out = Vec::new();
    for name in b.keys().chain(a.keys()).collect::<BTreeSet<_>>() {
        match (b.get(name), a.get(name)) {
            (Some(_), None) => vars_out.push(json!({"name": name, "change": "removed"})),
            (None, Some(x)) => vars_out.push(json!({"name": name, "change": "added",
                "secret": x["secret"], "after": x["value"]})),
            (Some(x), Some(y)) if x != y => vars_out.push(json!({"name": name, "change": "changed",
                "secret": y["secret"].as_bool().unwrap_or(false) || x["secret"].as_bool().unwrap_or(false),
                "before": if x["secret"].as_bool().unwrap_or(false) { Value::Null } else { x["value"].clone() },
                "after": if y["secret"].as_bool().unwrap_or(false) { Value::Null } else { y["value"].clone() }})),
            _ => {}
        }
    }
    if !vars_out.is_empty() {
        out.insert("variables".into(), Value::Array(vars_out));
    }
    if before["files"] != after["files"] {
        out.insert(
            "files".into(),
            json!({"before": before["files"], "after": after["files"]}),
        );
    }
    Value::Object(out)
}

/// Whether the source of a spec involves the build service.
#[must_use]
pub fn needs_build(spec: &ResourceSpec) -> bool {
    spec.source.as_ref().is_some_and(Source::needs_build)
}

/// Base64 helper for API payloads of non-secret file contents.
#[must_use]
pub fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_secret_values_scrub_logs() {
        let mut b = SecretBundle::default();
        b.env.insert("TOKEN".into(), "env-secret-1".into());
        b.env.insert("PLAIN".into(), "plain-value".into());
        b.secret_env.push("TOKEN".into());
        b.build_env.insert("NPM".into(), "build-secret-2".into());
        b.build_secret.push("NPM".into());
        let mut svc = ServiceEnv::default();
        svc.env.insert("PW".into(), "svc-secret-3".into());
        svc.secret_env.push("PW".into());
        b.services.insert("db".into(), svc);
        b.files.push(BundleFile {
            path: "/k".into(),
            content: b"line-one-secret\nline-two-secret\n".to_vec(),
            mode: 0o400,
            uid: 0,
            gid: 0,
            secret: true,
        });
        let values = b.secret_values();
        let s = kubeify_core::deploy::build::Scrubber::new(values.iter().map(|v| v.as_str()));
        assert_eq!(
            s.scrub("env-secret-1 build-secret-2 svc-secret-3 line-two-secret plain-value"),
            "[redacted] [redacted] [redacted] [redacted] plain-value"
        );
    }

    #[test]
    fn diffs_hide_secret_values() {
        let before = json!({"spec": {"replicas": 1}, "image": "a", "variables": [
            {"name": "A", "secret": false, "value": "1", "fingerprint": "x"},
            {"name": "S", "secret": true, "value": null, "fingerprint": "r1"},
            {"name": "GONE", "secret": false, "value": "g", "fingerprint": "g"}]});
        let after = json!({"spec": {"replicas": 2}, "image": "b", "variables": [
            {"name": "A", "secret": false, "value": "2", "fingerprint": "y"},
            {"name": "S", "secret": true, "value": null, "fingerprint": "r2"},
            {"name": "NEW", "secret": true, "value": null, "fingerprint": "n"}]});
        let d = diff(&before, &after);
        assert_eq!(d["spec"]["replicas"], json!({"before": 1, "after": 2}));
        assert_eq!(d["image"], json!({"before": "a", "after": "b"}));
        let vars = d["variables"].as_array().unwrap();
        let get = |n: &str| vars.iter().find(|v| v["name"] == n).unwrap().clone();
        assert_eq!(get("A")["after"], "2");
        assert_eq!(get("S")["change"], "changed");
        assert!(get("S")["after"].is_null());
        assert_eq!(get("GONE")["change"], "removed");
        assert_eq!(get("NEW")["change"], "added");
        assert!(
            d.to_string().find("r2").is_none(),
            "fingerprints are not part of the diff"
        );
        assert_eq!(hash_config(&before), hash_config(&before.clone()));
        assert_ne!(hash_config(&before), hash_config(&after));
    }

    #[test]
    fn compose_diffs_per_service() {
        let svc = |name: &str, image: &str, port: u16, env: &[&str], cmd: &[&str]| {
            json!({"name": name, "image": image,
                   "spec": {"ports": [{"container_port": port}], "volumes": [], "command": cmd},
                   "environment": env.iter().map(|e| json!({"name": e, "secret": false})).collect::<Vec<_>>()})
        };
        let before = vec![
            svc("web", "ghcr.io/acme/web@sha256:aaaa", 80, &["A"], &[]),
            svc("old", "redis@sha256:bbbb", 6379, &[], &[]),
            svc(
                "same",
                "mirror.gcr.io/library/busybox@sha256:cccc",
                1,
                &[],
                &["sleep"],
            ),
        ];
        let after = vec![
            svc("web", "ghcr.io/acme/web:2", 8080, &["A", "B"], &["serve"]),
            svc("new", "postgres:17", 5432, &["PW"], &[]),
            svc(
                "same",
                "mirror.gcr.io/library/busybox:1.37",
                1,
                &[],
                &["sleep"],
            ),
        ];
        let d = compose_diff(&before, &after);
        let by = |n: &str| d.iter().find(|x| x["name"] == n).cloned();
        let web = by("web").unwrap();
        assert_eq!(web["change"], "changed");
        assert!(
            web["fields"].get("image").is_none(),
            "same repository: {web}"
        );
        assert_eq!(web["fields"]["env"]["after"], json!(["A", "B"]));
        assert_eq!(web["fields"]["ports"]["after"][0]["container_port"], 8080);
        assert_eq!(web["fields"]["command"]["after"], json!(["serve"]));
        assert_eq!(by("old").unwrap()["change"], "removed");
        assert_eq!(by("new").unwrap()["change"], "added");
        assert_eq!(by("new").unwrap()["fields"]["image"], "postgres:17");
        assert!(by("same").is_none(), "{d:?}");
        let moved = compose_diff(
            &before[..1],
            &[svc("web", "ghcr.io/other/web:2", 80, &["A"], &[])],
        );
        assert_eq!(moved[0]["fields"]["image"]["after"], "ghcr.io/other/web:2");
    }

    #[test]
    fn bundle_roundtrip() {
        let b = SecretBundle {
            env: BTreeMap::from([("A".into(), "1".into())]),
            secret_env: vec!["A".into()],
            build_env: BTreeMap::from([("NPM_TOKEN".into(), "t0ken".into())]),
            build_secret: vec!["NPM_TOKEN".into()],
            services: BTreeMap::new(),
            files: vec![BundleFile {
                path: "/x".into(),
                content: vec![0, 1, 2],
                mode: 0o400,
                uid: 0,
                gid: 0,
                secret: true,
            }],
        };
        let s = serde_json::to_string(&b).unwrap();
        assert!(s.contains("AAEC"));
        let back: SecretBundle = serde_json::from_str(&s).unwrap();
        assert_eq!(back.files[0].content, vec![0, 1, 2]);
    }
}
