//! Writing the audit log.
//!
//! Every mutating handler goes through [`Mutation`]: it opens a transaction,
//! the handler writes through [`Mutation::conn`], and the only way to commit
//! is [`Mutation::commit`], which appends the [`AuditEntry`] in the same
//! transaction. Dropping a `Mutation` rolls everything back. As a second
//! line of defence, [`enforce`] flags any successful `POST`/`PUT`/`PATCH`/
//! `DELETE` under the authenticated API that committed no audit event
//! (debug builds turn it into a `500` so tests catch it; release builds log
//! an error).
//!
//! Secret reads are audited with [`record_secret_read`]. Diffs and metadata
//! are redacted: any key that names a secret
//! ([`kubeify_core::secret::is_secret_key`]) and every
//! [`kubeify_core::SecretString`] serialize as `"[redacted]"`.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::Method;
use kubeify_core::authz::{Identity, Principal};
use kubeify_core::secret::{REDACTED, is_secret_key};
use kubeify_core::{EnvironmentId, OrgId, ProjectId};
use kubeify_db::audit::{ActorType, NewAuditEvent};
use kubeify_db::{DbError, PgPool};
use serde::Serialize;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Postgres, Transaction};

use crate::actor::{AuditMark, Caller, RequestMeta};
use crate::error::ApiError;

/// What an audit event is about.
#[derive(Debug, Clone, Default)]
pub struct AuditTarget {
    /// Org (None: instance-level).
    pub org_id: Option<OrgId>,
    /// Project.
    pub project_id: Option<ProjectId>,
    /// Environment.
    pub environment_id: Option<EnvironmentId>,
    /// Target type (`project`, `membership`, `mail_settings`).
    pub kind: &'static str,
    /// Target ID.
    pub id: Option<String>,
    /// Human label (slug, email).
    pub label: String,
}

impl AuditTarget {
    /// An instance-level target.
    #[must_use]
    pub fn instance(kind: &'static str, id: Option<String>, label: impl Into<String>) -> Self {
        Self {
            kind,
            id,
            label: label.into(),
            ..Self::default()
        }
    }

    /// A target inside an org.
    #[must_use]
    pub fn org(
        org: OrgId,
        kind: &'static str,
        id: impl ToString,
        label: impl Into<String>,
    ) -> Self {
        Self {
            org_id: Some(org),
            kind,
            id: Some(id.to_string()),
            label: label.into(),
            ..Self::default()
        }
    }

    /// Adds the project.
    #[must_use]
    pub fn in_project(mut self, project: ProjectId) -> Self {
        self.project_id = Some(project);
        self
    }

    /// Adds the environment.
    #[must_use]
    pub fn in_environment(mut self, env: EnvironmentId) -> Self {
        self.environment_id = Some(env);
        self
    }
}

/// One audit event to record.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    action: String,
    target: AuditTarget,
    changes: Option<Value>,
    metadata: Value,
}

impl AuditEntry {
    /// An event `action` (dotted, e.g. `project.create`) on `target`.
    #[must_use]
    pub fn new(action: impl Into<String>, target: AuditTarget) -> Self {
        Self {
            action: action.into(),
            target,
            changes: None,
            metadata: Value::Object(Map::new()),
        }
    }

    /// Records a before/after diff (only changed fields; secrets redacted).
    #[must_use]
    pub fn diff<B: Serialize, A: Serialize>(
        mut self,
        before: Option<&B>,
        after: Option<&A>,
    ) -> Self {
        self.changes = diff(before.map(snapshot).as_ref(), after.map(snapshot).as_ref());
        self
    }

    /// Adds metadata (redacted).
    #[must_use]
    pub fn metadata(mut self, value: Value) -> Self {
        self.metadata = redact(value);
        self
    }

    fn into_row(self, actor: &Principal, label: &str, meta: &RequestMeta) -> NewAuditEvent {
        let (actor_type, actor_user_id, actor_token_id) = match actor {
            Principal::System => (ActorType::System, None, None),
            Principal::Identity(Identity::User { user_id }) => {
                (ActorType::User, Some(*user_id), None)
            }
            Principal::Identity(Identity::ApiToken {
                token_id, user_id, ..
            }) => (ActorType::ApiToken, Some(*user_id), Some(*token_id)),
        };
        NewAuditEvent {
            org_id: self.target.org_id,
            project_id: self.target.project_id,
            environment_id: self.target.environment_id,
            actor_type,
            actor_user_id,
            actor_token_id,
            actor_label: label.to_owned(),
            ip: meta.ip,
            user_agent: meta.user_agent.clone(),
            request_id: meta.request_id.clone(),
            action: self.action,
            target_type: self.target.kind.to_owned(),
            target_id: self.target.id,
            target_label: self.target.label,
            changes: self.changes,
            metadata: self.metadata,
        }
    }
}

/// A database transaction that can only be committed together with an
/// audit event.
#[derive(Debug)]
pub struct Mutation<'c> {
    tx: Transaction<'static, Postgres>,
    caller: &'c Caller,
}

impl<'c> Mutation<'c> {
    /// Starts a mutation on behalf of `caller`.
    pub async fn begin(pool: &PgPool, caller: &'c Caller) -> Result<Self, ApiError> {
        let tx = pool.begin().await.map_err(DbError::from)?;
        Ok(Self { tx, caller })
    }

    /// The transaction's connection, for the handler's writes.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// Appends `entry` and commits.
    pub async fn commit(self, entry: AuditEntry) -> Result<(), ApiError> {
        self.commit_many(vec![entry]).await
    }

    /// Appends several entries and commits.
    pub async fn commit_many(mut self, entries: Vec<AuditEntry>) -> Result<(), ApiError> {
        for entry in entries {
            let row = entry.into_row(
                self.caller.actor.principal(),
                &self.caller.label,
                &self.caller.meta,
            );
            kubeify_db::audit::insert(&mut *self.tx, &row).await?;
        }
        self.tx.commit().await.map_err(DbError::from)?;
        self.caller.mark.set();
        Ok(())
    }
}

/// Records an event by Kubeify itself (no request) on `conn`.
pub async fn record_system(conn: &mut PgConnection, entry: AuditEntry) -> Result<(), DbError> {
    record(
        conn,
        &Principal::System,
        "system",
        &RequestMeta::default(),
        entry,
    )
    .await
}

/// Records an event for an explicit principal on `conn` (for flows without
/// a [`Caller`], e.g. first-admin setup or invite acceptance during
/// sign-up). Prefer [`Mutation`] in handlers.
pub async fn record(
    conn: &mut PgConnection,
    principal: &Principal,
    label: &str,
    meta: &RequestMeta,
    entry: AuditEntry,
) -> Result<(), DbError> {
    let row = entry.into_row(principal, label, meta);
    kubeify_db::audit::insert(conn, &row).await?;
    Ok(())
}

/// Records an event by an unauthenticated client (failed sign-ins, setup
/// attempts). `label` is what the client claimed to be (the email that was
/// tried), never trusted as an identity.
pub async fn record_anonymous(
    conn: &mut PgConnection,
    label: &str,
    meta: &RequestMeta,
    entry: AuditEntry,
) -> Result<(), DbError> {
    let mut row = entry.into_row(&Principal::System, label, meta);
    row.actor_type = ActorType::Anonymous;
    kubeify_db::audit::insert(conn, &row).await?;
    Ok(())
}

/// Records that `caller` read a secret value (spec §4: every secret read is
/// audited). Call it *before* returning the value; if recording fails, the
/// value must not be returned.
pub async fn record_secret_read(
    pool: &PgPool,
    caller: &Caller,
    target: AuditTarget,
    what: &str,
) -> Result<(), ApiError> {
    let entry =
        AuditEntry::new("secret.read", target).metadata(serde_json::json!({ "name": what }));
    Mutation::begin(pool, caller).await?.commit(entry).await
}

/// Serializes a value for an audit diff, with secrets redacted.
#[must_use]
pub fn snapshot<T: Serialize>(value: &T) -> Value {
    redact(serde_json::to_value(value).unwrap_or(Value::Null))
}

/// Replaces values under secret-looking keys with `"[redacted]"`, at any
/// depth.
#[must_use]
pub fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    if is_secret_key(&k) && !v.is_null() {
                        (k, Value::String(REDACTED.to_owned()))
                    } else {
                        (k, redact(v))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        other => other,
    }
}

/// Field-level diff of two (redacted) snapshots:
/// `{"field": {"before": .., "after": ..}}` for every changed top-level
/// field. `None` if nothing changed.
#[must_use]
pub fn diff(before: Option<&Value>, after: Option<&Value>) -> Option<Value> {
    let empty = Map::new();
    let as_map = |v: Option<&Value>| match v {
        Some(Value::Object(m)) => Some(m.clone()),
        Some(Value::Null) | None => None,
        Some(other) => {
            let mut m = Map::new();
            m.insert("value".to_owned(), other.clone());
            Some(m)
        }
    };
    let b = as_map(before);
    let a = as_map(after);
    let bm = b.as_ref().unwrap_or(&empty);
    let am = a.as_ref().unwrap_or(&empty);
    let mut keys: Vec<&String> = bm.keys().chain(am.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Map::new();
    for k in keys {
        let bv = bm.get(k).cloned().unwrap_or(Value::Null);
        let av = am.get(k).cloned().unwrap_or(Value::Null);
        if bv != av || (b.is_none() != a.is_none()) {
            let mut change = Map::new();
            change.insert("before".to_owned(), bv);
            change.insert("after".to_owned(), av);
            out.insert(k.clone(), Value::Object(change));
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// Marks a successful mutating response as intentionally not audited
/// (response extension), e.g. for authentication endpoints that audit in
/// their own way. Use sparingly.
#[derive(Debug, Clone, Copy)]
pub struct AuditExempt;

/// Middleware for authenticated API routes: provides the [`AuditMark`] and
/// flags successful mutations that recorded no audit event.
pub async fn enforce(mut req: Request, next: Next) -> Response {
    let mark = AuditMark::default();
    req.extensions_mut().insert(mark.clone());
    let mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let response = next.run(req).await;
    if mutating
        && response.status().is_success()
        && !mark.is_set()
        && response.extensions().get::<AuditExempt>().is_none()
    {
        tracing::error!(%method, %path, "BUG: successful mutation recorded no audit event");
        if cfg!(debug_assertions) {
            return ApiError::internal(std::io::Error::other("mutation was not audited"))
                .into_response();
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Extension;
    use axum::routing::post;
    use serde_json::json;
    use tower::ServiceExt as _;

    async fn call(method: Method, path: &str) -> http::StatusCode {
        let app = axum::Router::new()
            .route("/forgot", post(|| async { "ok" }).get(|| async { "ok" }))
            .route(
                "/audited",
                post(|Extension(mark): Extension<AuditMark>| async move {
                    mark.set();
                    "ok"
                }),
            )
            .route(
                "/exempt",
                post(|| async {
                    let mut r = "ok".into_response();
                    r.extensions_mut().insert(AuditExempt);
                    r
                }),
            )
            .route("/failed", post(|| async { http::StatusCode::FORBIDDEN }))
            .layer(axum::middleware::from_fn(enforce));
        let req = http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn unaudited_mutations_are_caught() {
        assert_eq!(
            call(Method::POST, "/forgot").await,
            500,
            "debug builds fail loudly"
        );
        assert_eq!(call(Method::GET, "/forgot").await, 200);
        assert_eq!(call(Method::POST, "/audited").await, 200);
        assert_eq!(call(Method::POST, "/exempt").await, 200);
        assert_eq!(call(Method::POST, "/failed").await, 403);
    }

    #[test]
    fn diff_reports_changed_fields_only() {
        let before = json!({"name": "a", "slug": "x", "n": 1});
        let after = json!({"name": "b", "slug": "x", "n": 1});
        assert_eq!(
            diff(Some(&before), Some(&after)),
            Some(json!({"name": {"before": "a", "after": "b"}}))
        );
        assert_eq!(diff(Some(&before), Some(&before)), None);
    }

    #[test]
    fn diff_create_and_delete() {
        let v = json!({"name": "a"});
        assert_eq!(
            diff(None, Some(&v)),
            Some(json!({"name": {"before": null, "after": "a"}}))
        );
        assert_eq!(
            diff(Some(&v), None),
            Some(json!({"name": {"before": "a", "after": null}}))
        );
    }

    #[test]
    fn secrets_are_redacted_at_any_depth() {
        #[derive(Serialize)]
        struct S {
            host: String,
            password: String,
            nested: serde_json::Value,
            token: kubeify_core::SecretString,
        }
        let s = S {
            host: "smtp".into(),
            password: "hunter2".into(),
            nested: json!({"api_key": "k", "list": [{"client_secret": "c"}], "token_id": "t1"}),
            token: kubeify_core::SecretString::new("tok"),
        };
        let v = snapshot(&s);
        let text = v.to_string();
        for secret in ["hunter2", "\"k\"", "\"c\"", "tok\""] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert_eq!(v["host"], "smtp");
        assert_eq!(v["nested"]["token_id"], "t1");
        let d = diff(
            Some(&snapshot(&json!({"password": "a"}))),
            Some(&snapshot(&json!({"password": "b"}))),
        );
        // Both sides redacted: a change is visible only as "unchanged".
        assert_eq!(d, None);
    }
}
