//! Exercise two different node certificates, shared placement, and
//! service capability negotiation over real agent control connections.
use super::*;
use kubeify_proto::agent::v1::{self as pb, envelope::Payload};
use pb::agent_control_client::AgentControlClient;
use tokio_stream::wrappers::ReceiverStream;

struct Node {
    client: AgentControlClient<tonic::transport::Channel>,
    inbound: tonic::Streaming<pb::Envelope>,
    sender: tokio::sync::mpsc::Sender<pb::Envelope>,
}

impl Node {
    async fn connect(c: &Ctx, dir: &Path) -> Self {
        let identity = kubeify_agent::identity::Identity::load(&paths(dir)).unwrap();
        let addr = c.s.state().agents.as_ref().unwrap().control_addr();
        let channel = kubeify_agent::tls::connect(
            &addr.to_string(),
            kubeify_core::node::CONTROL_SERVER_NAME,
            kubeify_agent::tls::control_config(&identity).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut client = AgentControlClient::new(channel);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(kubeify_agent::commands::envelope(
            "",
            Payload::Hello(pb::Hello {
                agent: Some(kubeify_agent::agent_info()),
                protocol_version: kubeify_proto::PROTOCOL_VERSION,
                capabilities: [
                    "github_runner",
                    "github_runner_maintenance",
                    "github_runner_services_probe",
                    "github_runner_shared_cache",
                ]
                .map(String::from)
                .into(),
                ..Default::default()
            }),
        ))
        .await
        .unwrap();
        let mut inbound = client
            .session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        inbound.message().await.unwrap().unwrap();
        Self {
            client,
            inbound,
            sender: tx,
        }
    }
    async fn next(&mut self) -> (String, pb::command::Kind) {
        tokio::time::timeout(Duration::from_secs(22), async {
            loop {
                let frame = self.inbound.message().await.unwrap().unwrap();
                if let Some(Payload::Command(cmd)) = frame.payload
                    && let Some(
                        kind @ (pb::command::Kind::GithubRunnerMaintenance(_)
                        | pb::command::Kind::GithubRunner(_)),
                    ) = cmd.kind
                {
                    return (frame.request_id, kind);
                }
            }
        })
        .await
        .unwrap()
    }
    async fn denied_restore(&mut self, id: &str) {
        let err = self
            .client
            .restore_runner_cache(pb::RunnerCacheRequest {
                command_id: id.to_owned(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    async fn check_transfer_queue(&mut self, id: &str, expected: &[u8]) {
        let mut uploads = Vec::new();
        for _ in 0..2 {
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            let mut client = self.client.clone();
            let handle =
                tokio::spawn(
                    async move { client.save_runner_cache(ReceiverStream::new(rx)).await },
                );
            uploads.push((tx, handle));
        }
        // Opening streams without sending headers must leave both slots free.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), self.restore(id))
                .await
                .unwrap(),
            expected
        );
        for (tx, _) in &uploads {
            tx.send(pb::RunnerCacheChunk {
                command_id: id.to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
            tx.send(pb::RunnerCacheChunk {
                data: vec![1],
                ..Default::default()
            })
            .await
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let download = self.restore(id);
        tokio::pin!(download);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut download)
                .await
                .is_err()
        );
        // The waiting restore must resume as soon as one upload ends.
        let (tx, handle) = uploads.pop().unwrap();
        drop(tx);
        assert_eq!(
            handle.await.unwrap().unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), download)
                .await
                .unwrap(),
            expected
        );
        let (tx, handle) = uploads.pop().unwrap();
        drop(tx);
        assert_eq!(
            handle.await.unwrap().unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    async fn restore(&mut self, id: &str) -> Vec<u8> {
        let mut stream = self
            .client
            .restore_runner_cache(pb::RunnerCacheRequest {
                command_id: id.to_owned(),
            })
            .await
            .unwrap()
            .into_inner();
        let mut data = Vec::new();
        while let Some(frame) = stream.message().await.unwrap() {
            if frame.complete {
                return data;
            }
            data.extend(frame.data);
        }
        panic!("truncated download")
    }
    async fn save(&mut self, id: &str, complete: bool) -> Result<(), tonic::Status> {
        let mut frames = vec![
            pb::RunnerCacheChunk {
                command_id: id.to_owned(),
                ..Default::default()
            },
            pb::RunnerCacheChunk {
                data: vec![42; kubeify_proto::RUNNER_CACHE_CHUNK],
                ..Default::default()
            },
            pb::RunnerCacheChunk {
                data: vec![7],
                ..Default::default()
            },
        ];
        if complete {
            frames.push(pb::RunnerCacheChunk {
                complete: true,
                ..Default::default()
            });
        }
        self.client
            .save_runner_cache(tokio_stream::iter(frames))
            .await
            .map(|_| ())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_shared_snapshots_and_service_pool() {
    use pb::command::Kind;
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    let mut settings = json!({"enabled":true,"cache_enabled":true,"shared_cache_enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]});
    expect(&c.api.put(&path, settings.clone()).await, 200);
    assert_eq!(
        workflow_job(&c, 510, "queued", "kubeify-services").await,
        "ignored"
    );
    settings["services_enabled"] = json!(true);
    expect(&c.api.put(&path, settings.clone()).await, 200);
    sqlx::query("UPDATE github_repositories SET private=false WHERE repository_id=501")
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(
        workflow_job(&c, 510, "queued", "kubeify-services").await,
        "ignored"
    );
    sqlx::query("UPDATE github_repositories SET private=true WHERE repository_id=501")
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(
        workflow_job(&c, 510, "queued", "kubeify-services").await,
        "processed"
    );
    let mut first = Node::connect(&c, c._dir.path()).await;
    let (probe, kind) = first.next().await;
    assert!(
        matches!(kind,Kind::GithubRunnerMaintenance(m) if m.probe_services && !m.probe_buildkit)
    );
    assert!(c.mock.seen.lock().unwrap().runners.is_empty());
    sqlx::query("UPDATE agent_commands SET state='succeeded',finished_at=now() WHERE id=$1")
        .bind(Uuid::parse_str(&probe).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (id, kind) = first.next().await;
    assert!(
        matches!(kind,Kind::GithubRunner(r) if r.services && r.shared_cache && r.docker_cache_key.is_empty())
    );
    assert_eq!(expect(&c.api.get(&path).await, 200)["services_ready"], true);
    assert_eq!(
        first.save(&id, false).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert!(first.restore(&id).await.is_empty());
    first.save(&id, true).await.unwrap();

    let token = expect(&c.api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let enrolled = kubeify_agent::enroll::enroll(&paths(dir.path()), &token, None, &NoMesh, false)
        .await
        .unwrap();
    settings["services_enabled"] = json!(false);
    let other = format!("/api/v1/servers/{}/github-runners", enrolled.server_id);
    expect(&c.api.put(&other, settings.clone()).await, 200);
    let mut second = Node::connect(&c, dir.path()).await;
    assert_eq!(
        workflow_job(&c, 511, "queued", "kubeify").await,
        "processed"
    );
    let (other_id, kind) = second.next().await;
    assert!(matches!(kind,Kind::GithubRunner(r) if !r.services && r.shared_cache));
    assert_eq!(
        second.save(&id, true).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    second.denied_restore(&id).await;
    let mut expected = vec![42; kubeify_proto::RUNNER_CACHE_CHUNK];
    expected.push(7);
    assert_eq!(second.restore(&other_id).await, expected);
    first.check_transfer_queue(&id, &expected).await;
    first.sender.send(kubeify_agent::commands::envelope(
        &id, Payload::Progress(pb::Progress{
            percent: Some(95),
            message: json!({"stage":"snapshot_save","outcome":"too_large","detail":"Oversized archive"}).to_string(),
            ..Default::default()
        }),
    )).await.unwrap();
    wait_for("cache outcome", Duration::from_secs(5), || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM github_runner_cache_reports WHERE outcome='too_large')",
        )
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
    })
    .await;
    let result = expect(&c.api.get(&path).await, 200);
    let repo = &result["repositories"][0];
    assert_eq!(repo["snapshot_bytes"], expected.len());
    assert!(repo["snapshot_saved_at"].is_string());
    assert_eq!(repo["snapshot_outcome"], "too_large");
    assert!(repo["snapshot_reported_at"].is_string());
    let peer = expect(&c.api.get(&other).await, 200);
    assert_eq!(peer["repositories"][0]["snapshot_bytes"], expected.len());
    assert!(peer["repositories"][0]["snapshot_outcome"].is_null());
    // A checked upload can still be waiting for its destination. Withdraw
    // just this server's grant while the peer keeps the snapshot alive.
    sqlx::query("UPDATE github_runner_snapshots SET archive='peer snapshot'")
        .execute(&c.db.pool)
        .await
        .unwrap();
    let mut lock = c.db.pool.begin().await.unwrap();
    let blocker = sqlx::query_scalar::<_, i32>(
        "SELECT pg_backend_pid() FROM github_runner_snapshots FOR UPDATE",
    )
    .fetch_one(&mut *lock)
    .await
    .unwrap();
    let blocked = async {
        let waiting = "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
            WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))";
        wait_for(
            "snapshot writer blocked",
            Duration::from_secs(5),
            || async {
                sqlx::query_scalar::<_, bool>(waiting)
                    .bind(blocker)
                    .fetch_one(&c.db.pool)
                    .await
                    .unwrap()
            },
        )
        .await;
        settings["shared_cache_enabled"] = json!(false);
        let response =
            tokio::time::timeout(Duration::from_secs(5), c.api.put(&path, settings.clone()))
                .await
                .unwrap();
        expect(&response, 200);
        lock.commit().await.unwrap();
    };
    let (upload, ()) = tokio::join!(first.save(&id, true), blocked);
    assert_eq!(upload.unwrap_err().code(), tonic::Code::PermissionDenied);
    assert_eq!(second.restore(&other_id).await, b"peer snapshot");
    settings["shared_cache_enabled"] = json!(true);
    expect(&c.api.put(&path, settings).await, 200);
    first.denied_restore(&id).await;
    assert!(first.save(&id, true).await.is_err());
    expect(
        &c.api.post(&format!("{path}/clear-caches"), json!({})).await,
        202,
    );
    second.denied_restore(&other_id).await;
    let cleared = expect(&c.api.get(&path).await, 200);
    assert!(cleared["repositories"][0]["snapshot_bytes"].is_null());
    assert!(cleared["repositories"][0]["snapshot_outcome"].is_null());
    assert!(second.save(&other_id, true).await.is_err());
    assert!(first.save(&id, true).await.is_err());
    drop(first);
    drop(second);
    c.s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_last_grant_withdrawals_retire_shared_snapshots() {
    use kubeify_core::ServerId;
    use kubeify_db::{github_runners as settings, servers};
    let c = setup().await;
    let pool = &c.db.pool;
    let first = ServerId::from_uuid(Uuid::parse_str(&c.server_id).unwrap());
    let other = ServerId::from_uuid(Uuid::now_v7());
    let install = Uuid::parse_str(&c.installation).unwrap();
    c.s.shutdown().await;
    sqlx::query("INSERT INTO servers(id,name) VALUES($1,'other')")
        .bind(other.as_uuid())
        .execute(pool)
        .await
        .unwrap();
    for remove in [false, true] {
        for id in [first, other] {
            let mut tx = pool.begin().await.unwrap();
            let repos = [(install, 501)];
            assert!(
                !settings::conflicting_grants(&mut tx, id, &repos)
                    .await
                    .unwrap()
            );
            settings::set(
                &mut tx, id, true, 1, false, false, false, true, false, &repos,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        sqlx::query(
            "INSERT INTO github_runner_snapshots(installation_ref,repository_id,arch,archive)
                     VALUES ($1,501,'x86_64','snapshot')",
        )
        .bind(install)
        .execute(pool)
        .await
        .unwrap();
        let mut a = pool.begin().await.unwrap();
        let mut b = pool.begin().await.unwrap();
        settings::set(
            &mut a,
            first,
            false,
            1,
            false,
            false,
            false,
            false,
            false,
            &[],
        )
        .await
        .unwrap();
        let withdrawal = async move {
            if remove {
                assert!(servers::mark_removed(&mut b, other, None).await.unwrap());
            } else {
                settings::set(
                    &mut b,
                    other,
                    false,
                    1,
                    false,
                    false,
                    false,
                    false,
                    false,
                    &[],
                )
                .await
                .unwrap();
            }
            b.commit().await.unwrap();
        };
        tokio::pin!(withdrawal);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut withdrawal)
                .await
                .is_err()
        );
        a.commit().await.unwrap();
        tokio::time::timeout(Duration::from_secs(4), withdrawal)
            .await
            .unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM github_runner_snapshots")
                .fetch_one(pool)
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_replaces_pending_probes_without_a_failure_penalty() {
    use kubeify_db::github_runners as settings;
    use kubeify_server::agents::commands::{self, AgentCommand, DispatchOptions};
    let c = setup().await;
    let pool = &c.db.pool;
    c.s.shutdown().await;
    sqlx::query("UPDATE servers SET status='online',session_id=gen_random_uuid(),
                 agent_capabilities='{github_runner,github_runner_maintenance,github_runner_services_probe}'")
        .execute(pool).await.unwrap();
    sqlx::query("INSERT INTO github_runner_servers(server_id,enabled,docker_cache_enabled) SELECT id,true,true FROM servers")
        .execute(pool).await.unwrap();
    for services in [false, true] {
        sqlx::query("UPDATE github_runner_servers SET services_enabled=$1")
            .bind(services)
            .execute(pool)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let probe = settings::maintenance_target(&mut tx)
            .await
            .unwrap()
            .unwrap();
        assert!(probe.probe && probe.services == services);
        let (cmd, _) = commands::queue_in(
            &mut tx,
            probe.server_id,
            &AgentCommand::GithubRunnerMaintenance(pb::GithubRunnerMaintenance {
                probe_buildkit: !services,
                probe_services: services,
                keep: vec![],
            }),
            &DispatchOptions::default(),
        )
        .await
        .unwrap();
        settings::attach_maintenance(&mut tx, &probe, cmd.id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        sqlx::query("UPDATE servers SET session_id=gen_random_uuid()")
            .execute(pool)
            .await
            .unwrap();
        settings::finish_maintenance(pool).await.unwrap();
        assert!(
            sqlx::query_scalar::<_, bool>(
                "SELECT state='cancelled' FROM agent_commands WHERE id=$1"
            )
            .bind(cmd.id.as_uuid())
            .fetch_one(pool)
            .await
            .unwrap()
        );
        assert!(sqlx::query_scalar::<_,bool>("SELECT maintenance_error IS NULL AND services_error IS NULL AND probe_failures=0 AND services_failures=0
            FROM github_runner_servers").fetch_one(pool).await.unwrap());
        let mut tx = pool.begin().await.unwrap();
        let replacement = settings::maintenance_target(&mut tx)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(replacement.session, probe.session);
        assert_eq!(replacement.services, services);
        tx.rollback().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_expiry_skips_a_binding_in_progress() {
    use kubeify_db::github_runner_jobs as jobs;
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    expect(
        &c.api
            .put(
                &path,
                json!({"enabled":true,"shared_cache_enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]}),
            )
            .await,
        200,
    );
    c.s.shutdown().await;
    let pool = &c.db.pool;
    sqlx::query(
        "UPDATE servers SET status='online',session_id=gen_random_uuid(),arch='x86_64',
        agent_capabilities='{github_runner,github_runner_shared_cache}'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(
        jobs::observe(
            pool,
            Uuid::parse_str(&c.app).unwrap(),
            77,
            501,
            12,
            false,
            false,
            true,
            None
        )
        .await
        .unwrap()
    );
    let lease = jobs::reserve(pool).await.unwrap().unwrap();
    let snapshot = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO github_runner_snapshots
        (installation_ref,repository_id,arch) VALUES ($1,501,'x86_64') RETURNING id",
    )
    .bind(lease.installation_ref)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(jobs::bind_shared_cache(&mut tx, &lease).await.unwrap());
    tokio::time::timeout(Duration::from_secs(3), jobs::expire_snapshots(pool))
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    // Payload expiry must leave the active lease able to publish a new snapshot.
    sqlx::query(
        "UPDATE github_runner_snapshots SET archive='stale',updated_at=now()-interval '8 days'",
    )
    .execute(pool)
    .await
    .unwrap();
    jobs::expire_snapshots(pool).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>(
            "SELECT d.id FROM github_runner_snapshots d
        JOIN github_runner_leases l ON d.id=l.snapshot_id WHERE l.id=$1 AND d.archive IS NULL"
        )
        .bind(lease.id)
        .fetch_one(pool)
        .await
        .unwrap(),
        snapshot
    );
    sqlx::query("DELETE FROM github_runner_leases WHERE id=$1")
        .bind(lease.id)
        .execute(pool)
        .await
        .unwrap();
    jobs::expire_snapshots(pool).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM github_runner_snapshots")
            .fetch_one(pool)
            .await
            .unwrap(),
        0
    );
}
