//! Agent command payloads (an org's secrets, sealed with the instance
//! key) do not outlive their use: a finished command keeps none, and
//! deleting an org purges its in-flight commands.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use kubeify_core::{AgentCommandId, OrgId, ServerId};
use kubeify_db::servers::{self as db, CommandOutcome, CommandState, NewCommand};
use kubeify_db::tenancy;
use time::OffsetDateTime;
use uuid::Uuid;

async fn server(pool: &sqlx::PgPool) -> ServerId {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO servers (id, name, status, hostname) VALUES ($1, $2, 'online', $2)")
        .bind(id)
        .bind(format!("s-{}", &id.simple().to_string()[24..]))
        .execute(pool)
        .await
        .unwrap();
    ServerId::from_uuid(id)
}

async fn queue(pool: &sqlx::PgPool, server: ServerId, org: Option<OrgId>) -> AgentCommandId {
    let id = AgentCommandId::generate();
    let mut conn = pool.acquire().await.unwrap();
    db::insert_command(
        &mut conn,
        &NewCommand {
            id,
            server_id: server,
            kind: "docker_rollout",
            payload: b"sealed secrets",
            idempotency_key: None,
            requested_by: "test",
            deliver_by: OffsetDateTime::now_utc() + time::Duration::minutes(5),
            deadline: None,
            sealed: true,
            org_id: org,
        },
    )
    .await
    .unwrap();
    id
}

async fn payload(pool: &sqlx::PgPool, id: AgentCommandId) -> Vec<u8> {
    db::get_command(pool, id).await.unwrap().unwrap().payload
}

#[tokio::test]
async fn finished_commands_keep_no_payload() {
    let tdb = common::db().await;
    let pool = &tdb.pool;
    let s = server(pool).await;
    let id = queue(pool, s, None).await;
    assert_eq!(payload(pool, id).await, b"sealed secrets");
    assert!(
        db::finish_command(
            pool,
            id,
            &CommandOutcome {
                state: CommandState::Succeeded,
                result: Some(b"result"),
                error_code: None,
                error_message: None,
            },
        )
        .await
        .unwrap()
    );
    let rec = db::get_command(pool, id).await.unwrap().unwrap();
    assert!(rec.payload.is_empty(), "payload dropped on completion");
    assert_eq!(rec.result.as_deref(), Some(&b"result"[..]), "result kept");

    // Any path to a terminal state (here: cancelling a pending command).
    let other = queue(pool, s, None).await;
    let mut conn = pool.acquire().await.unwrap();
    db::request_cancel(&mut conn, other, "test").await.unwrap();
    assert!(payload(pool, other).await.is_empty());
}

#[tokio::test]
async fn deleting_an_org_purges_its_commands() {
    let tdb = common::db().await;
    let pool = &tdb.pool;
    let s = server(pool).await;
    let suffix = &Uuid::now_v7().simple().to_string()[20..];
    let org = tenancy::create_org(pool, &format!("gone-{suffix}"), "Gone", false)
        .await
        .unwrap()
        .id;
    let pending = queue(pool, s, Some(org)).await;
    let running = queue(pool, s, Some(org)).await;
    let unrelated = queue(pool, s, None).await;
    sqlx::query("UPDATE agent_commands SET state = 'running', started_at = now() WHERE id = $1")
        .bind(running.as_uuid())
        .execute(pool)
        .await
        .unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let stopping = db::purge_org_commands(&mut conn, org).await.unwrap();
    assert_eq!(stopping, vec![running]);

    let p = db::get_command(pool, pending).await.unwrap().unwrap();
    assert_eq!(p.state, CommandState::Cancelled);
    assert_eq!(p.error_code.as_deref(), Some("org_deleted"));
    assert!(p.payload.is_empty());
    let r = db::get_command(pool, running).await.unwrap().unwrap();
    assert_eq!(r.state, CommandState::Running);
    assert!(r.payload.is_empty());
    assert!(r.cancel_requested_at.is_some());
    assert_eq!(payload(pool, unrelated).await, b"sealed secrets");
}
