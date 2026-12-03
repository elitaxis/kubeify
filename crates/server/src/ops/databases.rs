//! One-click databases: credentials as encrypted resource variables, the
//! connection information, public exposure.

use kubeify_core::ops::database::{self as catalogue, Credentials, Engine};
use kubeify_core::{OrgId, ResourceId, UserId, VariableId};
use kubeify_db::deploy::{self as ddb, Resource, StoredValue, VarOwner, VariableWrite};
use kubeify_db::ops as db;
use serde_json::json;
use zeroize::Zeroizing;

use crate::deploy::snapshot;
use crate::error::ApiError;
use crate::state::AppState;

/// A random credential of `len` letters and digits.
#[must_use]
pub fn random_secret(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut b = [0_u8; 64];
        if getrandom::fill(&mut b).is_err() {
            continue;
        }
        // Rejection sampling keeps the distribution uniform.
        for x in b {
            let limit = (256 / CHARS.len()) * CHARS.len();
            if usize::from(x) < limit && out.len() < len {
                out.push(char::from(CHARS[usize::from(x) % CHARS.len()]));
            }
        }
    }
    out
}

/// Fresh credentials for a database of `slug`.
#[must_use]
pub fn credentials(engine: Engine, slug: &str) -> Credentials {
    Credentials {
        user: if engine.has_user() {
            "app".into()
        } else {
            String::new()
        },
        password: random_secret(32),
        database: if engine.has_user() {
            catalogue::database_name(slug)
        } else {
            String::new()
        },
    }
}

/// Stores the database's variables on the resource (secrets encrypted with
/// the org key; history entries without values for secrets).
pub async fn store_variables(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    vars: &[(String, String, bool, bool)],
    by: Option<UserId>,
    label: &str,
) -> Result<(), ApiError> {
    for (name, value, secret, runtime) in vars {
        let id = VariableId::generate();
        let sealed;
        let stored = if *secret {
            sealed = state
                .keyring
                .encrypt(&snapshot::variable_context(r.org_id, id), value.as_bytes())
                .await
                .map_err(|e| ApiError::from(kubeify_core::Error::from(e)))?;
            StoredValue::Sealed(&sealed)
        } else {
            StoredValue::Plain(value)
        };
        ddb::insert_variable(
            conn,
            id,
            r.org_id,
            VarOwner::Resource(r.id),
            &VariableWrite {
                name,
                value: stored,
                build: false,
                runtime: *runtime,
                by,
            },
        )
        .await?;
        ddb::insert_variable_change(
            conn,
            &ddb::NewVariableChange {
                org_id: r.org_id,
                owner: VarOwner::Resource(r.id),
                name,
                action: "create",
                secret: *secret,
                old_value: None,
                new_value: (!*secret).then_some(value.as_str()),
                changes: &json!({}),
                actor_user_id: by,
                actor_label: label,
            },
        )
        .await?;
    }
    Ok(())
}

/// The current credentials (from the resource's variables).
pub async fn current_credentials(
    state: &AppState,
    engine: Engine,
    resource: ResourceId,
) -> Result<Credentials, ApiError> {
    let vars = ddb::list_variables(&state.pool, VarOwner::Resource(resource)).await?;
    let mut values = std::collections::BTreeMap::new();
    for v in &vars {
        let plain = snapshot::variable_value(&state.keyring, v).await?;
        values.insert(v.name.clone(), Zeroizing::new(plain.as_str().to_owned()));
    }
    let value = |name: &str| -> String {
        values
            .get(name)
            .map(|v| v.as_str().to_owned())
            .unwrap_or_default()
    };
    let (u, p, d) = match engine {
        Engine::Postgres => ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"),
        Engine::Mysql => ("MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE"),
        Engine::Mariadb => ("MARIADB_USER", "MARIADB_PASSWORD", "MARIADB_DATABASE"),
        Engine::Mongodb => (
            "MONGO_INITDB_ROOT_USERNAME",
            "MONGO_INITDB_ROOT_PASSWORD",
            "MONGO_INITDB_DATABASE",
        ),
        Engine::Redis | Engine::Valkey => ("", "REDIS_PASSWORD", ""),
    };
    Ok(Credentials {
        user: value(u),
        password: value(p),
        database: value(d),
    })
}

/// The public address of a server (for public connection strings): the
/// first public address in its facts, else its name.
pub async fn server_address(state: &AppState, server: kubeify_core::ServerId) -> String {
    let s = kubeify_db::servers::get_server(&state.pool, server)
        .await
        .ok()
        .flatten();
    // The public address the server's agent connects from (mesh
    // observations), else its host name.
    let observed = s.as_ref().and_then(|s| {
        [&s.mesh["observed_ips"], &s.mesh["node"]["observed_ips"]]
            .into_iter()
            .find_map(|v| {
                v.as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .map(str::to_owned)
    });
    let enrolled = s.as_ref().and_then(|s| {
        let ip: std::net::IpAddr = s.enrolled_from.split(':').next()?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
    });
    observed
        .or(enrolled)
        .or_else(|| {
            s.as_ref()
                .map(|s| s.hostname.clone())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "<server address>".into())
}

/// The public connection string variable's value, if set.
pub async fn public_url(
    state: &AppState,
    r: &Resource,
) -> Result<Option<zeroize::Zeroizing<String>>, ApiError> {
    let vars = ddb::list_variables(&state.pool, VarOwner::Resource(r.id)).await?;
    match vars
        .iter()
        .find(|v| v.name == catalogue::PUBLIC_URL_VARIABLE)
    {
        Some(v) => Ok(Some(
            crate::deploy::snapshot::variable_value(&state.keyring, v).await?,
        )),
        None => Ok(None),
    }
}

/// Sets (or clears) the public connection string variable.
pub async fn set_public_url(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    url: Option<&str>,
) -> Result<(), ApiError> {
    let vars = ddb::list_variables(&mut *conn, VarOwner::Resource(r.id)).await?;
    if let Some(v) = vars
        .iter()
        .find(|v| v.name == catalogue::PUBLIC_URL_VARIABLE)
    {
        ddb::delete_variable(conn, v.id).await?;
    }
    if let Some(url) = url {
        store_variables(
            state,
            conn,
            r,
            &[(
                catalogue::PUBLIC_URL_VARIABLE.to_owned(),
                url.to_owned(),
                true,
                false,
            )],
            None,
            "system",
        )
        .await?;
    }
    Ok(())
}

/// The settings of a database resource.
pub async fn settings(
    state: &AppState,
    r: &Resource,
) -> Result<Option<(db::DatabaseSettings, Engine)>, ApiError> {
    let Some(s) = db::get_database(&state.pool, r.id.as_uuid()).await? else {
        return Ok(None);
    };
    let Some(e) = Engine::parse(&s.engine) else {
        return Ok(None);
    };
    Ok(Some((s, e)))
}

/// An org ID helper for contexts.
#[must_use]
pub fn org_of(r: &Resource) -> OrgId {
    r.org_id
}
