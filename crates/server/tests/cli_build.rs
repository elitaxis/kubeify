//! `kubeify build` (n88) against a real kubeify-server on Postgres,
//! without Docker: servers are inserted directly (no agent connects).
//!
//! Covered: the upload with API tokens (valid, invalid, expired, without
//! deploy:create, resource-scoped to another resource), the size cap
//! (declared and streamed), malformed and hostile archives, a body cut
//! off mid-upload, sources that cannot build, the build request (a
//! context used once, build only vs. deploy, the log line naming the
//! uploader, an agent without the capability failing with
//! `agent_outdated`, restricted environments), housekeeping deleting the
//! context, every build server of a build (one per platform group, n86)
//! being granted the context, and the CLI's whole flow
//! (`kubeify_cli::commands::build`) including its exit codes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write as _;
use std::time::Duration;

use kubeify_core::{DeploymentId, ResourceId, ServerId, UserId};
use kubeify_db::build_contexts as cdb;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use uuid::Uuid;

use common::{Api, expect};

async fn insert_server(db: &TestDatabase, name: &str, caps: &[&str]) -> Uuid {
    let id = Uuid::now_v7();
    let caps: Vec<String> = caps.iter().map(|c| (*c).to_owned()).collect();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, purpose, agent_version, agent_capabilities,
                              facts, last_seen_at, session_instance, session_id)
         VALUES ($1, $2, 'online', $2, 'apps', '1.0.0', $3,
                 '{\"docker\": {\"state\": \"running\"}, \"memory_total_bytes\": 8589934592}'::jsonb,
                 now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())",
    )
    .bind(id)
    .bind(name)
    .bind(&caps)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// An API token of `user` (inserted directly; creating one needs a fresh
/// browser session).
async fn token(
    db: &TestDatabase,
    user: UserId,
    perms: &[&str],
    resource: Option<Uuid>,
    expires_in: time::Duration,
) -> String {
    // The shape of a real token (`kbt_` + 43 URL-safe characters): the
    // server refuses anything else before looking it up.
    let mut secret = format!("kbt_{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
    secret.truncate(4 + 43);
    let perms: Vec<String> = perms.iter().map(|p| (*p).to_owned()).collect();
    kubeify_db::auth::insert_api_token(
        &db.pool,
        &kubeify_db::auth::NewApiToken {
            user_id: user,
            name: "ci",
            prefix: &secret[..12],
            token_hash: &Sha256::digest(secret.as_bytes()),
            permissions: &perms,
            instance_permissions: &[],
            expires_at: time::OffsetDateTime::now_utc() + expires_in,
            resource_id: resource.map(ResourceId::from_uuid),
        },
    )
    .await
    .unwrap();
    secret
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (path, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, path, *data).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

/// A gzip tar with one raw (unchecked) entry name.
fn hostile(name: &str) -> Vec<u8> {
    let mut h = tar::Header::new_gnu();
    h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
    h.set_size(1);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_cksum();
    let mut raw = h.as_bytes().to_vec();
    raw.push(b'x');
    raw.extend([0_u8; 511]);
    raw.extend([0_u8; 1024]);
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(&raw).unwrap();
    e.finish().unwrap()
}

async fn upload(base: &str, resource: &str, bearer: &str, body: Vec<u8>) -> (u16, Value) {
    let r = reqwest::Client::new()
        .post(format!("{base}/api/v1/resources/{resource}/build-contexts"))
        .bearer_auth(bearer)
        .header("content-type", "application/gzip")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let text = r.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn post_bearer(base: &str, path: &str, bearer: &str, body: Value) -> (u16, Value) {
    let r = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(bearer)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn contexts(db: &TestDatabase) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM build_contexts")
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn wait_until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !f().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::RunningServer,
    api: Api,
    owner: UserId,
    env: String,
    app: String,
    other: String,
    image_app: String,
    base: String,
}

async fn setup(caps: &[&str]) -> Ctx {
    setup_on(TestDatabase::migrated().await.unwrap(), caps).await
}

async fn setup_on(db: TestDatabase, caps: &[&str]) -> Ctx {
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_DEPLOY_BUILD_CONTEXT_MAX_MB", "1"),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1s"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Cli", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let server = insert_server(&db, "app-1", caps).await;
    let mk = |name: &str, source: Value| {
        let api = api.clone();
        let env = env.clone();
        let name = name.to_owned();
        async move {
            expect(
                &api.post(
                    &format!("/api/v1/environments/{env}/resources"),
                    json!({"name": name, "kind": "app", "placement": {"server_id": server},
                           "spec": {"source": source, "build": {"allow_app_server": true}}}),
                )
                .await,
                201,
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let git = json!({"type": "git", "url": "https://git.example.com/acme/app.git", "ref": "main"});
    let app = mk("web", git.clone()).await;
    let other = mk("worker", git).await;
    let image_app = mk("nginx", json!({"type": "image", "image": "nginx:1.27"})).await;
    let base = api.url("");
    Ctx {
        db,
        s,
        api,
        owner: owner.id,
        env,
        app,
        other,
        image_app,
        base,
    }
}

const CTX: &[(&str, &[u8])] = &[
    ("Dockerfile", b"FROM scratch\nCOPY hello /hello\n"),
    ("hello", b"hi\n"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_need_a_valid_token_with_deploy_create_on_the_resource() {
    let c = setup(&["host_facts"]).await;
    let good = token(
        &c.db,
        c.owner,
        &["deploy:create", "resource:read", "log:read", "project:read"],
        None,
        time::Duration::days(1),
    )
    .await;
    let body = tar_gz(CTX);

    // Success: stored, hashed, audited.
    let (st, v) = upload(&c.base, &c.app, &good, body.clone()).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["sha256"], hex::encode(Sha256::digest(&body)));
    assert_eq!(v["compression"], "gzip");
    assert_eq!(v["files"], 2);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'build_context.upload'")
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);

    // Invalid and expired tokens: 401.
    let (st, _) = upload(&c.base, &c.app, "kbt_notarealtoken0000", body.clone()).await;
    assert_eq!(st, 401);
    let expired = token(
        &c.db,
        c.owner,
        &["deploy:create"],
        None,
        time::Duration::seconds(-60),
    )
    .await;
    let (st, _) = upload(&c.base, &c.app, &expired, body.clone()).await;
    assert_eq!(st, 401);

    // Without deploy:create: 403.
    let reader = token(
        &c.db,
        c.owner,
        &["resource:read", "project:read"],
        None,
        time::Duration::days(1),
    )
    .await;
    let (st, v) = upload(&c.base, &c.app, &reader, body.clone()).await;
    assert_eq!(st, 403, "{v}");

    // A token scoped to `web` cannot upload for `worker`.
    let scoped = token(
        &c.db,
        c.owner,
        &["deploy:create", "resource:read"],
        Some(Uuid::parse_str(&c.app).unwrap()),
        time::Duration::days(1),
    )
    .await;
    let (st, v) = upload(&c.base, &c.other, &scoped, body.clone()).await;
    assert!(st == 403 || st == 404, "{st} {v}");
    let (st, v) = upload(&c.base, &c.app, &scoped, body.clone()).await;
    assert_eq!(st, 201, "{v}");
    // ... nor build `worker` with `web`'s context.
    let (st, _) = post_bearer(
        &c.base,
        &format!("/api/v1/resources/{}/builds", c.other),
        &scoped,
        json!({"context_id": v["id"]}),
    )
    .await;
    assert!(st == 403 || st == 404, "{st}");

    // An image resource has nothing to build.
    let (st, v) = upload(&c.base, &c.image_app, &good, body).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["reason"], "source_not_buildable");
    drop(c.s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn size_cap_malformed_hostile_and_truncated_uploads() {
    let c = setup(&["host_facts"]).await;
    let t = token(
        &c.db,
        c.owner,
        &["deploy:create", "resource:read", "project:read"],
        None,
        time::Duration::days(1),
    )
    .await;

    // Over 1 MiB (the test cap), declared: 413 before reading.
    // Pseudo-random (xorshift), so gzip cannot shrink it under the cap.
    let mut noise = vec![0_u8; 1536 * 1024];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut noise {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x.to_le_bytes()[3];
    }
    let big = tar_gz(&[("Dockerfile", b"FROM scratch\n"), ("blob", &noise)]);
    assert!(big.len() > 1024 * 1024);
    let (st, v) = upload(&c.base, &c.app, &t, big.clone()).await;
    assert_eq!(st, 413, "{v}");
    assert_eq!(v["reason"], "context_too_large");
    // Streamed without a length (chunked): 413 once the cap is passed.
    let addr = c.base.trim_start_matches("http://").to_owned();
    let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /api/v1/resources/{}/build-contexts HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {t}\r\nContent-Type: application/gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        c.app
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    for chunk in big.chunks(64 * 1024) {
        let frame = format!("{:x}\r\n", chunk.len());
        if sock.write_all(frame.as_bytes()).await.is_err()
            || sock.write_all(chunk).await.is_err()
            || sock.write_all(b"\r\n").await.is_err()
        {
            break;
        }
    }
    let _ = sock.write_all(b"0\r\n\r\n").await;
    let mut answer = Vec::new();
    let _ = sock.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");

    // Not an archive, and a traversal: 422 with the policy's code.
    let (st, v) = upload(
        &c.base,
        &c.app,
        &t,
        b"just some text, not a tarball".to_vec(),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert_eq!(v["errors"][0]["code"], "context_malformed");
    for (name, code) in [
        ("../../etc/cron.d/x", "context_path_invalid"),
        ("/etc/passwd", "context_path_invalid"),
    ] {
        let (st, v) = upload(&c.base, &c.app, &t, hostile(name)).await;
        assert_eq!(st, 422, "{name}: {v}");
        assert_eq!(v["errors"][0]["code"], code, "{v}");
    }
    // A gzip stream cut in half.
    let good = tar_gz(&[
        ("Dockerfile", b"FROM scratch\n"),
        ("blob", &noise[..200_000]),
    ]);
    let (st, v) = upload(&c.base, &c.app, &t, good[..good.len() / 2].to_vec()).await;
    assert_eq!(st, 422, "{v}");

    // The connection drops mid-body: nothing is kept.
    let addr = c.base.trim_start_matches("http://").to_owned();
    let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /api/v1/resources/{}/build-contexts HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {t}\r\nContent-Type: application/gzip\r\nContent-Length: 500000\r\n\r\n",
        c.app
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(&good[..good.len().min(100_000)])
        .await
        .unwrap();
    sock.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(sock);
    wait_until("the cut-off upload is cleaned up", || async {
        contexts(&c.db).await == 0
    })
    .await;
    // The server keeps serving.
    let (st, v) = upload(&c.base, &c.app, &t, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{v}");
    drop(c.s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_use_a_context_once_and_say_where_it_came_from() {
    // The agent does not announce `build_context_upload`.
    let c = setup(&["host_facts"]).await;
    let t = token(
        &c.db,
        c.owner,
        &["deploy:create", "resource:read", "log:read", "project:read"],
        None,
        time::Duration::days(1),
    )
    .await;
    let (st, ctx) = upload(&c.base, &c.app, &t, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let build = format!("/api/v1/resources/{}/builds", c.app);

    // Invalid fields: 422 before anything is created.
    for bad in [
        json!({"context_id": ctx["id"], "dockerfile": "../Dockerfile"}),
        json!({"context_id": ctx["id"], "build_args": {"bad-name": "x"}}),
        json!({"context_id": ctx["id"], "secrets": {"T": "x".repeat(600 * 1024)}}),
        json!({"context_id": ctx["id"], "platforms": ["windows/amd64"]}),
        json!({"context_id": ctx["id"], "target": "-x"}),
    ] {
        let (st, v) = post_bearer(&c.base, &build, &t, bad).await;
        assert_eq!(st, 422, "{v}");
    }
    let secret = "s3cr3t-value-never-logged";
    let (st, d) = post_bearer(
        &c.base,
        &build,
        &t,
        json!({"context_id": ctx["id"], "secrets": {"NPM_TOKEN": secret}, "build_args": {"A": "1"}}),
    )
    .await;
    assert_eq!(st, 202, "{d}");
    assert_eq!(d["trigger"], "build");
    let id = d["id"].as_str().unwrap().to_owned();
    // The same context again: refused.
    let (st, v) = post_bearer(
        &c.base,
        &build,
        &t,
        json!({"context_id": ctx["id"], "idempotency_key": "other"}),
    )
    .await;
    assert_eq!(st, 409, "{v}");

    // It fails on the outdated agent, saying what to do, and the log
    // says who uploaded what. No secret value anywhere.
    wait_until("the build fails", || async {
        let (_, v) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
        v["deployment"]["state"] == "failed"
    })
    .await;
    let (_, detail) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
    assert_eq!(
        detail["deployment"]["error_code"], "agent_outdated",
        "{detail}"
    );
    assert_eq!(detail["config"]["upload"]["secrets"], json!(["NPM_TOKEN"]));
    assert!(!detail.to_string().contains(secret));
    let logs = expect(
        &c.api.get(&format!("/api/v1/deployments/{id}/logs")).await,
        200,
    );
    let text = logs.to_string();
    assert!(
        text.contains("uploaded build files with `kubeify build`"),
        "{text}"
    );
    assert!(!text.contains(secret));
    // Build only: never the current release.
    let r = expect(
        &c.api.get(&format!("/api/v1/resources/{}", c.app)).await,
        200,
    );
    assert!(r["current_deployment_id"].is_null(), "{r}");
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'deployment.build'")
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    // The ended build's context is deleted by housekeeping.
    wait_until("the context is deleted", || async {
        contexts(&c.db).await == 0
    })
    .await;

    // An environment restricted to allowed repositories refuses uploads.
    let (st, ctx2) = upload(&c.base, &c.app, &t, tar_gz(CTX)).await;
    assert_eq!(st, 201);
    sqlx::query(
        "INSERT INTO environment_controls (environment_id, org_id, restrict_repositories)
         SELECT id, org_id, true FROM environments WHERE id = $1
         ON CONFLICT (environment_id) DO UPDATE SET restrict_repositories = true",
    )
    .bind(Uuid::parse_str(&c.env).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (st, v) = post_bearer(
        &c.base,
        &build,
        &t,
        json!({"context_id": ctx2["id"], "deploy": true}),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["reason"], "source_not_allowed");
    drop(c.s);
}

/// The `BuildImage` dispatched for deployment `id` (sealed: opened with the
/// instance key, as the agent session does).
async fn build_command(c: &Ctx, id: &str) -> kubeify_proto::agent::v1::BuildImage {
    use kubeify_proto::agent::v1 as pb;
    use prost::Message as _;
    let (cmd, payload, sealed): (Uuid, Vec<u8>, bool) = sqlx::query_as(
        "SELECT id, payload, payload_sealed FROM agent_commands
         WHERE kind = 'build_image' AND idempotency_key LIKE $1 ORDER BY created_at LIMIT 1",
    )
    .bind(format!("deploy:{id}:%"))
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    let plain = if sealed {
        c.s.state()
            .keyring
            .decrypt(
                &kubeify_server::agents::commands::sealed_context(
                    kubeify_core::AgentCommandId::from_uuid(cmd),
                ),
                &payload,
            )
            .await
            .unwrap()
            .expose()
            .to_vec()
    } else {
        payload
    };
    match pb::Command::decode(&plain[..]).unwrap().kind {
        Some(pb::command::Kind::BuildImage(b)) => b,
        other => panic!("not a build: {other:?}"),
    }
}

async fn granted(db: &TestDatabase, context: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT server_ids FROM build_contexts WHERE id = $1")
        .bind(context)
        .fetch_optional(&db.pool)
        .await
        .unwrap()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_build_server_of_a_build_may_fetch_its_context() {
    let c = setup(&[
        kubeify_core::deploy::context::CAPABILITY,
        kubeify_core::deploy::context::EPHEMERAL_CAPABILITY,
        kubeify_core::deploy::railpack::CAPABILITY,
    ])
    .await;
    // An external registry, so the build gets as far as its dispatch
    // (nothing connects to it here).
    let org: Uuid = sqlx::query_scalar("SELECT org_id FROM resources WHERE id = $1")
        .bind(Uuid::parse_str(&c.app).unwrap())
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    expect(
        &c.api
            .put(
                &format!("/api/v1/orgs/{org}/registry"),
                json!({"mode": "external", "external_url": "registry.example.com/acme",
                       "external_username": "ci", "external_password": "registry-pw"}),
            )
            .await,
        200,
    );
    let t = token(
        &c.db,
        c.owner,
        &["deploy:create", "resource:read", "log:read", "project:read"],
        None,
        time::Duration::hours(1),
    )
    .await;
    let (st, ctx) = upload(&c.base, &c.app, &t, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let context = Uuid::parse_str(ctx["id"].as_str().unwrap()).unwrap();
    let (st, d) = post_bearer(
        &c.base,
        &format!("/api/v1/resources/{}/builds", c.app),
        &t,
        json!({"context_id": ctx["id"]}),
    )
    .await;
    assert_eq!(st, 202, "{d}");
    let id = d["id"].as_str().unwrap().to_owned();
    let dep = DeploymentId::from_uuid(Uuid::parse_str(&id).unwrap());
    let app_server: Uuid = sqlx::query_scalar("SELECT id FROM servers WHERE name = 'app-1'")
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    // The job dispatches the build (no agent answers, so it keeps
    // building) and grants the context to that build server.
    wait_until("the build server is granted the context", || async {
        if granted(&c.db, context).await == vec![app_server] {
            return true;
        }
        let (_, v) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
        let state = v["deployment"]["state"].as_str().unwrap_or_default();
        if matches!(state, "failed" | "cancelled" | "succeeded") {
            let (_, logs) = c.api.get(&format!("/api/v1/deployments/{id}/logs")).await;
            panic!("the build ended before its grant: {v} {logs}");
        }
        false
    })
    .await;
    let detail = expect(&c.api.get(&format!("/api/v1/deployments/{id}")).await, 200);
    assert_eq!(detail["deployment"]["state"], "building", "{detail}");
    // The dispatched command (A3, A5, R2): an upload (marked untrusted;
    // agents with the ephemeral-builder capability build it on a daemon of
    // its own), with the build's SSRF guard although it has no Git source.
    let cmd = build_command(&c, &id).await;
    assert!(cmd.untrusted, "an upload must not share the trusted daemon");
    assert!(cmd.source.is_none() && cmd.context.is_some());
    let state = c.s.state();
    assert_eq!(
        cmd.internal_networks,
        kubeify_server::deploy::git::internal_networks(state)
            .await
            .unwrap()
    );
    assert_eq!(
        cmd.allowed_hosts,
        state.config.deploy.allowed_internal_hosts
    );
    // Another platform group's build server joins the grant (idempotent);
    // both may read the context, a server without a grant may not.
    let arm = insert_server(&c.db, "build-arm", &[]).await;
    let stranger = insert_server(&c.db, "stranger", &[]).await;
    for _ in 0..2 {
        assert!(
            cdb::grant(&c.db.pool, context, dep, ServerId::from_uuid(arm))
                .await
                .unwrap()
        );
    }
    assert_eq!(granted(&c.db, context).await, vec![app_server, arm]);
    for s in [app_server, arm] {
        assert!(
            cdb::readable(&c.db.pool, context, dep, ServerId::from_uuid(s))
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        cdb::readable(&c.db.pool, context, dep, ServerId::from_uuid(stranger))
            .await
            .unwrap()
            .is_none()
    );
    // Not for another deployment's build.
    assert!(
        cdb::readable(
            &c.db.pool,
            context,
            DeploymentId::from_uuid(Uuid::now_v7()),
            ServerId::from_uuid(arm)
        )
        .await
        .unwrap()
        .is_none()
    );
    // A build waiting (for capacity, or for its agent) outlives the
    // upload TTL: a claimed context goes only when its deployment ended.
    sqlx::query("UPDATE build_contexts SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(context)
        .execute(&c.db.pool)
        .await
        .unwrap();
    cdb::expire(&c.db.pool, Duration::from_secs(90))
        .await
        .unwrap();
    assert_eq!(contexts(&c.db).await, 1);
    assert!(
        cdb::readable(&c.db.pool, context, dep, ServerId::from_uuid(arm))
            .await
            .unwrap()
            .is_some()
    );
    // Once the build ends nobody reads it, and housekeeping deletes it.
    let (st, v) = c
        .api
        .post(&format!("/api/v1/deployments/{id}/cancel"), json!({}))
        .await;
    assert_eq!(st, 202, "{v}");
    wait_until("the context is deleted", || async {
        contexts(&c.db).await == 0
    })
    .await;
    drop(c.s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_runs_the_whole_flow_with_distinct_exit_codes() {
    use kubeify_cli::cli::{BuildArgs, RemoteArgs};
    use kubeify_cli::commands::build::execute;
    use kubeify_cli::remote::ExitCode;
    use kubeify_cli::remote::config::Env;

    let c = setup(&["host_facts"]).await;
    let t = token(
        &c.db,
        c.owner,
        &[
            "deploy:create",
            "resource:read",
            "log:read",
            "org:read",
            "project:read",
        ],
        None,
        time::Duration::days(1),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Dockerfile"), "FROM scratch\nCOPY a /a\n").unwrap();
    std::fs::write(dir.path().join("a"), "a").unwrap();
    std::fs::write(dir.path().join(".dockerignore"), "*.log\n").unwrap();
    std::fs::write(dir.path().join("noise.log"), "x").unwrap();
    let home = tempfile::tempdir().unwrap();
    let env = |token: Option<&str>| Env {
        url: Some(c.base.clone()),
        token: token.map(str::to_owned),
        config: Some(home.path().join("config.json").display().to_string()),
        ..Env::default()
    };
    let args = |resource: &str| BuildArgs {
        path: dir.path().to_path_buf(),
        resource: Some(resource.to_owned()),
        json: true,
        remote: RemoteArgs::default(),
        ..BuildArgs::default()
    };
    let run = |a: BuildArgs, e: Env| tokio::task::spawn_blocking(move || execute(&a, &e));

    // The build runs and fails on the outdated agent: exit 1 (build
    // failed), found by name.
    let code = run(args("production/web"), env(Some(&t)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, ExitCode::BuildFailed);
    // An invalid token: exit 3.
    let e = run(args(&c.app), env(Some("kbt_doesnotexist0000")))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e.exit, ExitCode::Auth, "{e}");
    assert!(!e.message.contains("kbt_doesnotexist"));
    // No token at all: exit 3.
    let e = run(args(&c.app), env(None)).await.unwrap().unwrap_err();
    assert_eq!(e.exit, ExitCode::Auth);
    // Nothing listening: exit 4.
    let mut e4 = env(Some(&t));
    e4.url = Some("http://127.0.0.1:9".into());
    let e = run(args(&c.app), e4).await.unwrap().unwrap_err();
    assert_eq!(e.exit, ExitCode::Network, "{e}");
    // The image resource: refused, exit 5.
    let e = run(args(&c.image_app), env(Some(&t)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e.exit, ExitCode::Refused, "{e}");
    assert!(e.message.contains("source_not_buildable"), "{e}");
    // A bad flag never reaches the server: exit 2.
    let mut bad = args(&c.app);
    bad.secret = vec!["id=X,env=SURELY_UNSET_VARIABLE_N88".into()];
    let e = run(bad, env(Some(&t))).await.unwrap().unwrap_err();
    assert_eq!(e.exit, ExitCode::Usage);
    drop(c.s);
}

/// A2/O9/O2: a build-only deployment is stored as a trigger every release
/// decodes (`restart` + `config.build_only`; the CHECK is not widened) and
/// runs under `deploy.upload`, a kind older workers never claim. A1: the
/// resource's secret build variables reach an uploaded Dockerfile only when
/// the caller may read secrets; otherwise the log names them (no values).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_only_rows_stay_readable_and_secrets_need_read_secret() {
    let c = setup(&["host_facts"]).await;
    let secret_value = "resource-db-password-never-shown";
    expect(
        &c.api
            .post(
                &format!("/api/v1/resources/{}/variables", c.app),
                json!({"name": "DB_PASSWORD", "value": secret_value, "secret": true,
                       "build": true, "runtime": false}),
            )
            .await,
        201,
    );
    let perms = ["deploy:create", "resource:read", "log:read", "project:read"];
    let no_secrets = token(&c.db, c.owner, &perms, None, time::Duration::hours(1)).await;
    let (st, ctx) = upload(&c.base, &c.app, &no_secrets, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let (st, d) = post_bearer(
        &c.base,
        &format!("/api/v1/resources/{}/builds", c.app),
        &no_secrets,
        json!({"context_id": ctx["id"], "secrets": {"NPM_TOKEN": "own-secret"}}),
    )
    .await;
    assert_eq!(st, 202, "{d}");
    assert_eq!(d["trigger"], "build", "{d}");
    let id = Uuid::parse_str(d["id"].as_str().unwrap()).unwrap();
    // Stored as a trigger the previous release decodes, marked build-only.
    let (stored, marked, kind): (String, Option<bool>, String) = sqlx::query_as(
        "SELECT d.trigger, (d.config ->> 'build_only')::boolean, j.kind
         FROM deployments d JOIN jobs j ON j.id = d.job_id WHERE d.id = $1",
    )
    .bind(id)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    let before_n88 = [
        "deploy", "redeploy", "rollback", "restart", "stop", "start", "scale",
    ];
    assert!(before_n88.contains(&stored.as_str()), "{stored}");
    assert_eq!(marked, Some(true));
    assert_eq!(kind, "deploy.upload");
    // The trigger CHECK of the previous release still holds.
    assert!(
        sqlx::query("UPDATE deployments SET trigger = 'build' WHERE id = $1")
            .bind(id)
            .execute(&c.db.pool)
            .await
            .is_err()
    );
    wait_until("the build fails", || async {
        let (_, v) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
        v["deployment"]["state"] == "failed"
    })
    .await;
    let detail = expect(&c.api.get(&format!("/api/v1/deployments/{id}")).await, 200);
    assert_eq!(
        detail["config"]["upload"]["withheld_secrets"],
        json!(["DB_PASSWORD"]),
        "{detail}"
    );
    // The deployments list (what an older release lists too) still reads.
    let list = expect(
        &c.api
            .get(&format!("/api/v1/resources/{}/deployments", c.app))
            .await,
        200,
    );
    assert!(list.to_string().contains("\"build\""), "{list}");
    let logs = expect(
        &c.api.get(&format!("/api/v1/deployments/{id}/logs")).await,
        200,
    )
    .to_string();
    assert!(
        logs.contains("DB_PASSWORD") && logs.contains("env:read_secret"),
        "{logs}"
    );
    assert!(!logs.contains(secret_value) && !logs.contains("own-secret"));

    // A caller who may read secrets gets them: nothing is withheld.
    let mut with = perms.to_vec();
    with.push("env:read_secret");
    let reader = token(&c.db, c.owner, &with, None, time::Duration::hours(1)).await;
    let (st, ctx) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let (st, d) = post_bearer(
        &c.base,
        &format!("/api/v1/resources/{}/builds", c.app),
        &reader,
        json!({"context_id": ctx["id"]}),
    )
    .await;
    assert_eq!(st, 202, "{d}");
    let id = d["id"].as_str().unwrap().to_owned();
    let detail = expect(&c.api.get(&format!("/api/v1/deployments/{id}")).await, 200);
    assert!(
        detail["config"]["upload"].get("withheld_secrets").is_none(),
        "{detail}"
    );
    drop(c.s);
}

/// R1: deploying an upload runs the caller's code with the resource's
/// runtime secrets, so it needs env:read_secret; building only does not.
/// R10: while a control-plane instance of an earlier release is live,
/// uploads are refused (`upload_needs_upgrade`). R7: uploads silent past
/// the idle timeout (a restarted control plane) hold no org slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deploys_need_read_secret_old_planes_block_and_dead_uploads_free_slots() {
    let db = TestDatabase::migrated().await.unwrap();
    // The server's housekeeping (every second here) would delete the dead
    // uploads below while this test still looks at them; it runs that step
    // itself at the end.
    let _maintenance = common::hold_role(&db, kubeify_server::maintenance::ROLE).await;
    let c = setup_on(db, &["host_facts"]).await;
    expect(
        &c.api
            .post(
                &format!("/api/v1/resources/{}/variables", c.app),
                json!({"name": "DB_PASSWORD", "value": "runtime-secret-value", "secret": true,
                       "build": false, "runtime": true}),
            )
            .await,
        201,
    );
    let perms = ["deploy:create", "resource:read", "log:read", "project:read"];
    let deployer = token(&c.db, c.owner, &perms, None, time::Duration::hours(1)).await;
    let build = format!("/api/v1/resources/{}/builds", c.app);
    let (st, ctx) = upload(&c.base, &c.app, &deployer, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let (st, v) = post_bearer(
        &c.base,
        &build,
        &deployer,
        json!({"context_id": ctx["id"], "deploy": true}),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["reason"], "upload_deploy_needs_secret_read", "{v}");
    assert!(
        v.to_string().contains("DB_PASSWORD") && !v.to_string().contains("runtime-secret-value")
    );
    // Nothing was queued; the same context still builds without --deploy.
    let (st, d) = post_bearer(&c.base, &build, &deployer, json!({"context_id": ctx["id"]})).await;
    assert_eq!(st, 202, "{d}");
    let id = d["id"].as_str().unwrap().to_owned();
    wait_until("the build fails", || async {
        let (_, v) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
        v["deployment"]["state"] == "failed"
    })
    .await;
    // With env:read_secret, --deploy is accepted.
    let mut with = perms.to_vec();
    with.push("env:read_secret");
    let reader = token(&c.db, c.owner, &with, None, time::Duration::hours(1)).await;
    let (st, ctx) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let (st, d) = post_bearer(
        &c.base,
        &build,
        &reader,
        json!({"context_id": ctx["id"], "deploy": true}),
    )
    .await;
    assert_eq!(st, 202, "{d}");
    let id = d["id"].as_str().unwrap().to_owned();
    wait_until("the deploy fails", || async {
        let (_, v) = c.api.get(&format!("/api/v1/deployments/{id}")).await;
        v["deployment"]["state"] == "failed"
    })
    .await;

    // R11: an empty platform list says what is wrong.
    let (st, ctx) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{ctx}");
    let (st, v) = post_bearer(
        &c.base,
        &build,
        &reader,
        json!({"context_id": ctx["id"], "platforms": []}),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert!(v.to_string().contains("too_few"), "{v}");
    let (st, v) = post_bearer(
        &c.base,
        &build,
        &reader,
        json!({"context_id": ctx["id"], "platforms": ["linux/amd64", "linux/amd64"]}),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert!(v.to_string().contains("duplicate"), "{v}");

    // R10: a live instance of an earlier release (no features column).
    let old = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version) VALUES ($1, 'cp-old', '1.4.6')",
    )
    .bind(old)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (st, v) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["reason"], "upload_needs_upgrade", "{v}");
    let (st, v) = post_bearer(&c.base, &build, &reader, json!({"context_id": ctx["id"]})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["reason"], "upload_needs_upgrade", "{v}");
    sqlx::query("DELETE FROM control_plane_instances WHERE id = $1")
        .bind(old)
        .execute(&c.db.pool)
        .await
        .unwrap();
    // T5: an instance of this release counts (features written with its
    // heartbeat)...
    let peer = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version, features, features_at,
                                              heartbeat_at)
         VALUES ($1, 'cp-peer', '1.4.6', '{build_only_marker}', now(), now())",
    )
    .bind(peer)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (st, v) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 201, "{v}");
    // ...until an older release heartbeats under the same instance ID (a
    // downgrade on the same data directory): its upsert moves heartbeat_at
    // and leaves the features behind, which then stop counting.
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version) VALUES ($1, 'cp-peer', '1.4.6')
         ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), hostname = EXCLUDED.hostname,
                                        version = EXCLUDED.version",
    )
    .bind(peer)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (st, v) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["reason"], "upload_needs_upgrade", "{v}");
    sqlx::query("DELETE FROM control_plane_instances WHERE id = $1")
        .bind(peer)
        .execute(&c.db.pool)
        .await
        .unwrap();

    // R7: four uploads of the org left behind by a restarted control plane
    // (silent for minutes) neither block admission nor survive housekeeping.
    let (org, resource): (Uuid, Uuid) =
        sqlx::query_as("SELECT org_id, id FROM resources WHERE id = $1")
            .bind(Uuid::parse_str(&c.app).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    for _ in 0..4 {
        sqlx::query(
            "INSERT INTO build_contexts (id, org_id, resource_id, uploaded_label, expires_at,
                                         last_activity_at)
             VALUES ($1, $2, $3, 'gone', now() + interval '30 minutes', now() - interval '10 minutes')",
        )
        .bind(Uuid::now_v7())
        .bind(org)
        .bind(resource)
        .execute(&c.db.pool)
        .await
        .unwrap();
    }
    let (st, v) = upload(&c.base, &c.app, &reader, tar_gz(CTX)).await;
    assert_eq!(st, 201, "dead uploads must not hold the org's slots: {v}");
    // T6: a silent upload is never revived (its allowance may be someone
    // else's): neither by activity nor by a chunk or its completion.
    let stale_id: Uuid =
        sqlx::query_scalar("SELECT id FROM build_contexts WHERE uploaded_label = 'gone' LIMIT 1")
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    let stale = Duration::from_secs(90);
    assert!(!cdb::touch(&c.db.pool, stale_id, stale).await.unwrap());
    assert_eq!(
        cdb::append_chunk(&c.db.pool, stale_id, 0, b"x", i64::MAX, stale)
            .await
            .unwrap(),
        cdb::Appended::Gone
    );
    let done = cdb::Finished {
        compression: "gzip",
        size_bytes: 1,
        sha256: "00",
        files: 1,
        unpacked_bytes: 1,
    };
    assert!(
        !cdb::finish(
            &c.db.pool,
            stale_id,
            &done,
            Duration::from_secs(3600),
            stale
        )
        .await
        .unwrap()
    );
    let gone = cdb::expire(&c.db.pool, Duration::from_secs(90))
        .await
        .unwrap();
    assert!(gone >= 4, "{gone}");
    drop(c.s);
}
