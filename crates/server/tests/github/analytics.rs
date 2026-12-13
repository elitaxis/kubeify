//! Signed workflow events through to the organization dashboard.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Api, Ctx, Uuid, Value, common, expect, json, processed, setup, workflow_job};

fn event(id: i64, status: &str, created: OffsetDateTime, conclusion: Option<&str>) -> Value {
    let at = |seconds| {
        (created + time::Duration::seconds(seconds))
            .format(&Rfc3339)
            .unwrap()
    };
    json!({
        "action": status, "installation":{"id":77}, "repository":{"id":501,"full_name":"acme/api"},
        "workflow_job":{
            "id":id, "run_id":1234, "name":"Run tests", "labels":["Kubeify"],
            "created_at":at(0), "started_at":if status == "queued" { at(0) } else { at(40) },
            "completed_at":(status == "completed").then(|| at(160)), "conclusion":conclusion,
            "html_url":"https://untrusted.example/", "steps":[{"name":"never store this"}],
            "head_branch":"should-not-be-retained"
        }
    })
}

async fn send(c: &Ctx, body: Value) {
    let (code, _, delivery) = c.hook.send("workflow_job", &body).await;
    assert_eq!(code, 202);
    assert_eq!(processed(&c.api, &c.app, &delivery).await.0, "processed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_analytics_track_signed_jobs_and_isolate_orgs() {
    let c = setup().await;
    let path = format!("/api/v1/orgs/{}/github/runners/analytics", c.org);
    let settings = format!("/api/v1/servers/{}/github-runners", c.server_id);
    let pool = &c.db.pool;
    let outsider = common::user(&c.db, "no-access@example.com").await;
    expect(&Api::new(&c.s, Some(&outsider)).get(&path).await, 404);
    expect(&c.api.get(&format!("{path}?days=8")).await, 422);
    assert_eq!(workflow_job(&c, 1, "queued", "kubeify").await, "ignored");
    assert_eq!(workflow_job(&c, 1, "completed", "kubeify").await, "ignored");
    let empty = expect(&c.api.get(&path).await, 200);
    assert_eq!(empty["summary"]["total"], 0);
    assert!(empty["summary"]["success_rate"].is_null());
    assert_eq!(empty["days"], 7);
    assert_eq!(empty["daily"].as_array().unwrap().len(), 7);
    expect(
        &c.api
            .put(
                &settings,
                json!({"enabled":true,
            "repositories":[{"installation_id":c.installation, "repository_id":501}]}),
            )
            .await,
        200,
    );
    let yesterday = OffsetDateTime::now_utc().date().midnight().assume_utc() - time::Duration::DAY;
    // GitHub may select a runner reserved for a different job. Link the
    // host by actual runner and keep it when the lease is reaped.
    let lease = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO github_runner_leases
         (id, server_id, slot, org_id, installation_ref, repository_id, job_id)
         VALUES ($1, $2, 1, $3, $4, 501, 999)",
    )
    .bind(lease)
    .bind(Uuid::parse_str(&c.server_id).unwrap())
    .bind(c.org)
    .bind(Uuid::parse_str(&c.installation).unwrap())
    .execute(pool)
    .await
    .unwrap();
    send(&c, event(5, "queued", yesterday, None)).await;
    let queued = expect(&c.api.get(&path).await, 200);
    assert_eq!(queued["summary"]["queued"], 1);
    assert!(queued["summary"]["avg_queue_seconds"].is_null());
    let mut started = event(5, "in_progress", yesterday, None);
    started["workflow_job"]["runner_name"] = json!(format!("kubeify-{lease}"));
    send(&c, started).await;
    sqlx::query("DELETE FROM github_runner_leases WHERE id = $1")
        .bind(lease)
        .execute(pool)
        .await
        .unwrap();
    let running = expect(&c.api.get(&path).await, 200);
    assert_eq!(running["summary"]["running"], 1);
    assert_eq!(running["summary"]["active_servers"], 1);
    assert_eq!(running["summary"]["avg_queue_seconds"], 40.0);

    // Terminal events can arrive first or be delivered twice.
    for result in ["failure", "failure", "success"] {
        send(&c, event(4, "completed", yesterday, Some(result))).await;
    }
    send(&c, event(4, "in_progress", yesterday, None)).await;
    send(&c, event(4, "queued", yesterday, None)).await;
    send(&c, event(3, "completed", yesterday, Some("cancelled"))).await;
    send(
        &c,
        event(
            2,
            "completed",
            yesterday - time::Duration::days(10),
            Some("success"),
        ),
    )
    .await;
    // A late completion survives grant removal and scheduler demand expiry.
    expect(&c.api.put(&settings, json!({"enabled":false})).await, 200);
    sqlx::query("DELETE FROM github_runner_jobs WHERE job_id = 5")
        .execute(pool)
        .await
        .unwrap();
    send(&c, event(5, "completed", yesterday, Some("success"))).await;
    assert_eq!(workflow_job(&c, 6, "completed", "kubeify").await, "ignored");

    let report = expect(&c.api.get(&path).await, 200);
    let stats = &report["summary"];
    assert_eq!(stats["total"], 3);
    assert_eq!(stats["completed"], 3);
    assert_eq!(stats["succeeded"], 1);
    assert_eq!(stats["failed"], 1);
    assert_eq!(stats["cancelled"], 1);
    assert_eq!(stats["success_rate"], 50.0);
    assert_eq!(stats["active_servers"], 1);
    assert_eq!(stats["avg_duration_seconds"], 120.0);
    let day = report["daily"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["date"] == yesterday.date().to_string())
        .unwrap();
    assert_eq!(&day["stats"], stats);
    assert_eq!(report["repositories"][0]["repository"], "acme/api");
    assert_eq!(&report["repositories"][0]["stats"], stats);
    let job = &report["recent"][0];
    assert_eq!(job["name"], "Run tests");
    assert_eq!(job["label"], "kubeify");
    assert_eq!(job["duration_seconds"], 120.0);
    assert_eq!(
        job["url"],
        "https://git.test/acme/api/actions/runs/1234/job/5"
    );
    assert_eq!(report["recent"][1]["conclusion"], "failure");
    let wide = expect(&c.api.get(&format!("{path}?days=30")).await, 200);
    assert_eq!(wide["summary"]["total"], 4);
    assert_eq!(wide["daily"].as_array().unwrap().len(), 30);
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM github_deliveries WHERE event='workflow_job'
         AND (payload->'workflow_job') ?| ARRAY['steps','head_branch','html_url'])",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    );

    let other = expect(
        &c.api.post("/api/v1/orgs", json!({"name":"Other"})).await,
        201,
    );
    let other_path = format!(
        "/api/v1/orgs/{}/github/runners/analytics",
        other["id"].as_str().unwrap()
    );
    assert_eq!(expect(&c.api.get(&other_path).await, 200), empty);
    sqlx::query(
        "UPDATE github_runner_analytics SET queued_at=now()-interval '31 days' WHERE job_id=2",
    )
    .execute(pool)
    .await
    .unwrap();
    kubeify_db::github_runner_analytics::prune(pool)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM github_runner_analytics")
            .fetch_one(pool)
            .await
            .unwrap(),
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn analytics_separates_identically_named_repositories_on_different_hosts() {
    let c = setup().await;
    let pool = &c.db.pool;
    let path = format!("/api/v1/orgs/{}/github/runners/analytics", c.org);
    let second = Uuid::now_v7();
    sqlx::query("WITH app AS (
        INSERT INTO github_apps (id,org_id,state,name,web_url,api_url,app_id,slug,credentials)
        VALUES(gen_random_uuid(),$1,'active','enterprise','https://enterprise.test/TeamA/','https://enterprise.test/TeamA/api/v3',9,'test','test') RETURNING id
    ) INSERT INTO github_installations (id,org_id,app_ref,installation_id,account_login,account_type)
      SELECT $2,$1,id,77,'acme','Organization' FROM app")
        .bind(c.org).bind(second).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO github_repositories(installation_ref,repository_id,full_name,clone_url,private)
                 VALUES($1,501,'acme/api','https://enterprise.test/acme/api',true)")
        .bind(second).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO github_runner_analytics(installation_ref,repository_id,job_id,label,status,queued_at,conclusion)
        VALUES ($1,501,123,'kubeify','completed',now(),'success'),($2,501,123,'kubeify','completed',now(),'failure')")
        .bind(Uuid::parse_str(&c.installation).unwrap()).bind(second).execute(pool).await.unwrap();
    sqlx::query("UPDATE github_runner_analytics SET run_id=77 WHERE installation_ref=$1")
        .bind(second)
        .execute(pool)
        .await
        .unwrap();
    let report = expect(&c.api.get(&path).await, 200);
    assert_eq!(report["summary"]["total"], 2);
    for field in ["repositories", "recent"] {
        let rows = report[field].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0]["github_host"], rows[1]["github_host"]);
        assert!(
            rows.iter()
                .all(|r| r["repository"] == "acme/api" && r["repository_id"] == 501)
        );
    }
    assert_eq!(
        report["repositories"][0]["github_host"],
        "https://enterprise.test/TeamA"
    );
    assert_eq!(report["repositories"][0]["stats"]["failed"], 1);
    assert_eq!(report["repositories"][1]["stats"]["succeeded"], 1);

    assert!(
        report["recent"]
            .as_array()
            .unwrap()
            .iter()
            .any(|job| job["url"]
                == "https://enterprise.test/TeamA/acme/api/actions/runs/77/job/123")
    );

    // Switch to two Apps on the same host. Only the retiring installation
    // saw the runner assignment, only its replacement saw the completion.
    sqlx::query("UPDATE github_apps SET web_url='https://git.test/' WHERE name='enterprise'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE github_runner_analytics SET status='in_progress',conclusion=NULL,
                 server_id=$1 WHERE installation_ref<>$2",
    )
    .bind(Uuid::parse_str(&c.server_id).unwrap())
    .bind(second)
    .execute(pool)
    .await
    .unwrap();
    for both_completed in [false, true] {
        if both_completed {
            sqlx::query(
                "UPDATE github_runner_analytics SET status='completed',conclusion='failure'",
            )
            .execute(pool)
            .await
            .unwrap();
        }
        let merged = expect(&c.api.get(&path).await, 200);
        assert_eq!(merged["summary"]["total"], 1);
        assert_eq!(merged["summary"]["active_servers"], 1);
        assert_eq!(merged["summary"]["failed"], 1);
        assert_eq!(merged["repositories"].as_array().unwrap().len(), 1);
        assert_eq!(merged["repositories"][0]["stats"], merged["summary"]);
        assert_eq!(merged["recent"].as_array().unwrap().len(), 1);
        assert_eq!(merged["recent"][0]["status"], "completed");
        assert_eq!(merged["recent"][0]["conclusion"], "failure");
    }
}
