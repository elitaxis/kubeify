//! G1: the secrets master key wrapped by a real OpenBao Transit engine
//! (dev server in Docker): start-up unwrap (also through `Server::start`),
//! fail-closed start-up on a wrong token or an unreachable Vault, AppRole,
//! Transit key rotation + `rewrap`, migration file → KMS → file keeping
//! every org's secrets, first-start key generation, and the audit trail.
//!
//! Needs Docker (skipped without the `docker` CLI). The image is pulled
//! from ghcr.io (`mirror.gcr.io` has no OpenBao); override it with
//! `KUBEIFY_TEST_OPENBAO_IMAGE`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use kubeify_core::{InstanceId, SecretBytes};
use kubeify_db::testing::TestDatabase;
use kubeify_server::config::{self, SecretsConfig};
use kubeify_server::kms;
use kubeify_server::secrets::{CryptoError, Keyring, SecretContext, master_key_id};
use serde_json::{Value, json};

/// OpenBao 2.4.4, pinned.
const OPENBAO: &str = "ghcr.io/openbao/openbao@sha256:595c83b42614a4d2b044608e4593c05b019c5db25bc9c185d8fff3ac96c03ddd";
const ROOT: &str = "root-kubeify-test";
const POLICY: &str = r#"
path "transit/encrypt/kubeify" { capabilities = ["update"] }
path "transit/decrypt/kubeify" { capabilities = ["update"] }
path "transit/rewrap/kubeify" { capabilities = ["update"] }
"#;

struct Bao {
    name: String,
    addr: String,
    http: reqwest::Client,
}

impl Drop for Bao {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

impl Bao {
    async fn start() -> Option<Self> {
        if Command::new("docker").arg("version").output().is_err() {
            eprintln!("docker CLI unavailable; skipping");
            return None;
        }
        let image = std::env::var("KUBEIFY_TEST_OPENBAO_IMAGE").unwrap_or_else(|_| OPENBAO.into());
        let name = format!("kubeify-test-openbao-{}", uuid::Uuid::new_v4().simple());
        let out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &name,
                "--label",
                "kubeify.test=master-key-kms",
                "-p",
                "127.0.0.1::8200",
                &image,
                "server",
                "-dev",
                &format!("-dev-root-token-id={ROOT}"),
                "-dev-listen-address=0.0.0.0:8200",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "docker run {image}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let port = Command::new("docker")
            .args(["port", &name, "8200/tcp"])
            .output()
            .unwrap();
        let port = String::from_utf8_lossy(&port.stdout);
        let port = port
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .unwrap()
            .trim()
            .to_owned();
        let bao = Self {
            name,
            addr: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::new(),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let ok = bao
                .http
                .get(format!("{}/v1/sys/health", bao.addr))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
            if ok {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "OpenBao did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Some(bao)
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Value) -> Value {
        let r = self
            .http
            .request(method, format!("{}/v1/{path}", self.addr))
            .header("X-Vault-Token", ROOT)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status();
        let text = r.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        self.call(reqwest::Method::POST, path, body).await
    }

    /// Transit engine + key, a policy allowing only encrypt/decrypt/rewrap
    /// on it, a token with that policy and an AppRole role.
    async fn setup(&self) -> (String, String, String) {
        self.post("sys/mounts/transit", json!({"type": "transit"}))
            .await;
        self.post("transit/keys/kubeify", json!({})).await;
        self.call(
            reqwest::Method::PUT,
            "sys/policies/acl/kubeify",
            json!({"policy": POLICY}),
        )
        .await;
        let token = self
            .post(
                "auth/token/create",
                json!({"policies": ["kubeify"], "no_default_policy": true, "ttl": "1h"}),
            )
            .await["auth"]["client_token"]
            .as_str()
            .unwrap()
            .to_owned();
        self.post("sys/auth/approle", json!({"type": "approle"}))
            .await;
        self.post(
            "auth/approle/role/kubeify",
            json!({"token_policies": ["kubeify"], "token_ttl": "5m"}),
        )
        .await;
        let role_id = self
            .call(
                reqwest::Method::GET,
                "auth/approle/role/kubeify/role-id",
                Value::Null,
            )
            .await["data"]["role_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let secret_id = self
            .post("auth/approle/role/kubeify/secret-id", json!({}))
            .await["data"]["secret_id"]
            .as_str()
            .unwrap()
            .to_owned();
        (token, role_id, secret_id)
    }
}

fn base_env(db: &TestDatabase) -> BTreeMap<String, String> {
    [
        ("KUBEIFY_DATABASE_URL", db.url.as_str()),
        ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "5"),
        ("KUBEIFY_SERVER_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_SERVER_SHUTDOWN_TIMEOUT", "5s"),
        ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://kubeify.test"),
        ("KUBEIFY_SERVER_RATE_LIMIT_ENABLED", "false"),
        ("KUBEIFY_AGENT_ENROLL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1h"),
        ("KUBEIFY_UPDATES_ENABLED", "false"),
        (
            "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
            "https://127.0.0.1:9/directory",
        ),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect()
}

fn load(db: &TestDatabase, pairs: &[(&str, &str)]) -> config::Config {
    let mut env = base_env(db);
    for (k, v) in pairs {
        env.insert((*k).to_owned(), (*v).to_owned());
    }
    config::load_from(None, &env).expect("config").config
}

fn secrets(db: &TestDatabase, pairs: &[(&str, &str)]) -> SecretsConfig {
    load(db, pairs).secrets
}

fn b64(k: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(k)
}

async fn audit_actions(db: &TestDatabase) -> Vec<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT action FROM audit_log WHERE action LIKE 'instance.master_key%' ORDER BY occurred_at",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// Every stored secret still decrypts to its plaintext.
async fn assert_all(keyring: &Keyring, stored: &[(SecretContext, Vec<u8>, String)]) {
    for (ctx, ct, pt) in stored {
        let got = keyring.decrypt_str(ctx, ct).await.unwrap();
        assert_eq!(got.expose(), pt);
    }
}

#[tokio::test]
async fn vault_transit_master_key_lifecycle() {
    let Some(bao) = Bao::start().await else {
        return;
    };
    let (token, role_id, secret_id) = bao.setup().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("vault-token");
    std::fs::write(&token_file, format!("{token}\n")).unwrap();
    let secret_id_file = dir.path().join("secret-id");
    std::fs::write(&secret_id_file, &secret_id).unwrap();
    let key_file = dir.path().join("master-key");
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw).unwrap();
    std::fs::write(&key_file, b64(&raw)).unwrap();
    let original_id = master_key_id(&raw);

    let db = TestDatabase::migrated().await.unwrap();
    let addr = bao.addr.clone();
    let tf = token_file.to_str().unwrap().to_owned();
    let kf = key_file.to_str().unwrap().to_owned();
    let vault: Vec<(&str, &str)> = vec![
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS", &addr),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify"),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN_FILE", &tf),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_RETRIES", "1"),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_TIMEOUT", "3s"),
        // The OpenBao dev server speaks plain HTTP (development opt-in).
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP", "true"),
    ];
    let with = |extra: &[(&'static str, &str)]| -> Vec<(String, String)> {
        vault
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .chain(
                extra
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
            )
            .collect()
    };
    let cfg_of = |pairs: Vec<(String, String)>| {
        let refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        secrets(&db, &refs)
    };

    // 1. A file-key installation with secrets of three orgs + the instance.
    let file_cfg = cfg_of(with(&[("KUBEIFY_SECRETS_MASTER_KEY_FILE", &kf)]));
    assert_eq!(
        file_cfg.provider,
        Some(config::MasterKeyProviderKind::File),
        "provider inferred from the key file"
    );
    let keyring = Keyring::load(db.pool.clone(), &file_cfg).await.unwrap();
    let mut stored = Vec::new();
    for i in 0..3 {
        let org = kubeify_db::tenancy::create_org(&db.pool, &format!("org-{i}"), "Org", false)
            .await
            .unwrap();
        let ctx = SecretContext::org(org.id, "env.var").for_object(format!("row-{i}"));
        let pt = format!("org {i} secret");
        let ct = keyring
            .encrypt_str(&ctx, &kubeify_core::SecretString::new(pt.clone()))
            .await
            .unwrap();
        stored.push((ctx, ct, pt));
    }
    let ctx = SecretContext::instance("mail.provider_secret");
    let ct = keyring
        .encrypt_str(&ctx, &kubeify_core::SecretString::new("smtp"))
        .await
        .unwrap();
    stored.push((ctx, ct, "smtp".to_owned()));

    // Not migrated yet: the vault_transit provider refuses a database
    // with data keys (fail closed, clear message).
    let kms_cfg = cfg_of(with(&[(
        "KUBEIFY_SECRETS_MASTER_KEY_PROVIDER",
        "vault_transit",
    )]));
    let e = Keyring::load(db.pool.clone(), &kms_cfg).await.unwrap_err();
    assert!(
        matches!(e, CryptoError::MasterKey(_)) && e.to_string().contains("migrate --to kms"),
        "{e}"
    );

    // 2. file → KMS.
    let m = kms::migrate_to_kms(&db.pool, &file_cfg).await.unwrap();
    assert_eq!(m.master_key_id, original_id);
    assert_eq!(m.kms_key_version, Some(1));
    assert_eq!(m.data_keys, 4);
    let st = kms::status(&db.pool, &kms_cfg).await.unwrap();
    assert_eq!(st.provider, "vault_transit");
    assert_eq!(st.master_key_id.as_deref(), Some(original_id.as_str()));
    let w = st.wrapping.unwrap();
    assert_eq!(w.kms_key, "transit/kubeify");
    let stored_ct: String = sqlx::query_scalar("SELECT ciphertext FROM master_key_wraps")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(stored_ct.starts_with("vault:v1:"));
    assert!(!stored_ct.contains(&b64(&raw)), "never stored in plaintext");

    // 3. Start-up unwrap: the keyring, and a real server start.
    let keyring = Keyring::load(db.pool.clone(), &kms_cfg).await.unwrap();
    assert_eq!(keyring.master_key_id(), Some(original_id.as_str()));
    assert_all(&keyring, &stored).await;
    let full = {
        let p = with(&[("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit")]);
        let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        load(&db, &refs)
    };
    let s = kubeify_server::Server::start(full.clone(), InstanceId::generate())
        .await
        .expect("server starts with the KMS-wrapped master key");
    s.shutdown().await;

    // 4. Wrong token → fail closed with a clear error (no plaintext
    //    fallback), also through Server::start; the token is not echoed.
    std::fs::write(&token_file, "s.not-a-valid-token").unwrap();
    let e = Keyring::load(db.pool.clone(), &kms_cfg).await.unwrap_err();
    let msg = e.to_string();
    assert!(matches!(e, CryptoError::Kms(_)), "{msg}");
    assert!(
        msg.contains("denied") && msg.contains("transit/decrypt/kubeify"),
        "{msg}"
    );
    assert!(!msg.contains("s.not-a-valid-token"), "{msg}");
    let e = match kubeify_server::Server::start(full.clone(), InstanceId::generate()).await {
        Ok(_) => panic!("started with a wrong Vault token"),
        Err(e) => e.to_string(),
    };
    assert!(
        e.contains("secrets encryption") && e.contains("denied"),
        "{e}"
    );
    std::fs::write(&token_file, &token).unwrap();
    // Unreachable Vault.
    let unreachable = {
        let mut p = with(&[("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit")]);
        p[0].1 = "http://127.0.0.1:9".to_owned();
        cfg_of(p)
    };
    let e = Keyring::load(db.pool.clone(), &unreachable)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("unreachable"), "{e}");
    // A different Transit key name than the one that wrapped it.
    let other_key = {
        let mut p = with(&[("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit")]);
        p[1].1 = "other".to_owned();
        cfg_of(p)
    };
    let e = Keyring::load(db.pool.clone(), &other_key)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("transit/kubeify"), "{e}");

    // 5. AppRole instead of a token.
    let sf = secret_id_file.to_str().unwrap().to_owned();
    let approle = cfg_of(vec![
        (
            "KUBEIFY_SECRETS_MASTER_KEY_PROVIDER".into(),
            "vault_transit".into(),
        ),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS".into(), addr.clone()),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY".into(), "kubeify".into()),
        (
            "KUBEIFY_SECRETS_VAULT_TRANSIT_ROLE_ID".into(),
            role_id.clone(),
        ),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_SECRET_ID_FILE".into(), sf),
        (
            "KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP".into(),
            "true".into(),
        ),
    ]);
    let keyring = Keyring::load(db.pool.clone(), &approle).await.unwrap();
    assert_all(&keyring, &stored).await;

    // 6. Rotate the Transit key, rewrap, retire version 1: still starts.
    bao.post("transit/keys/kubeify/rotate", json!({})).await;
    let r = kms::rewrap(&db.pool, &kms_cfg).await.unwrap();
    assert_eq!((r.from_version, r.to_version), (Some(1), Some(2)));
    assert_eq!(r.master_key_id, original_id);
    bao.post(
        "transit/keys/kubeify/config",
        json!({"min_decryption_version": 2}),
    )
    .await;
    let keyring = Keyring::load(db.pool.clone(), &kms_cfg).await.unwrap();
    assert_all(&keyring, &stored).await;
    // A new secret under KMS.
    let org = kubeify_db::tenancy::create_org(&db.pool, "org-kms", "Org", false)
        .await
        .unwrap();
    let ctx = SecretContext::org(org.id, "registry.password");
    let ct = keyring
        .encrypt_str(&ctx, &kubeify_core::SecretString::new("added under kms"))
        .await
        .unwrap();
    stored.push((ctx, ct, "added under kms".to_owned()));

    // 7. KMS → file: the same key comes back; forget-kms only afterwards.
    let (m, body) = kms::migrate_to_file(&db.pool, &kms_cfg).await.unwrap();
    assert_eq!(m.master_key_id, original_id);
    assert_eq!(m.data_keys, 5);
    assert_eq!(body.expose().trim(), b64(&raw));
    let e = kms::forget_kms(&db.pool, &kms_cfg).await.unwrap_err();
    assert!(e.to_string().contains("only"), "{e}");
    let back_file = dir.path().join("master-key.back");
    std::fs::write(&back_file, body.expose()).unwrap();
    let bf = back_file.to_str().unwrap().to_owned();
    let file_back = secrets(&db, &[("KUBEIFY_SECRETS_MASTER_KEY_FILE", &bf)]);
    let keyring = Keyring::load(db.pool.clone(), &file_back).await.unwrap();
    assert_all(&keyring, &stored).await;
    assert!(kms::forget_kms(&db.pool, &file_back).await.unwrap().deleted);
    assert!(
        kms::status(&db.pool, &file_back)
            .await
            .unwrap()
            .wrapping
            .is_none()
    );
    // And to KMS once more (a stale wrapping is replaced, not reused).
    let both = cfg_of(with(&[("KUBEIFY_SECRETS_MASTER_KEY_FILE", &bf)]));
    let m = kms::migrate_to_kms(&db.pool, &both).await.unwrap();
    assert_eq!(m.kms_key_version, Some(2));
    assert_all(
        &Keyring::load(db.pool.clone(), &kms_cfg).await.unwrap(),
        &stored,
    )
    .await;

    assert_eq!(
        audit_actions(&db).await,
        [
            "instance.master_key_migrate",
            "instance.master_key_rewrap",
            "instance.master_key_migrate",
            "instance.master_key_forget_kms",
            "instance.master_key_migrate",
        ]
    );
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'instance.master_key_migrate' \
         ORDER BY occurred_at LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(meta["from"], "file");
    assert_eq!(meta["to"], "vault_transit");
    let all_audit: Vec<String> = sqlx::query_scalar("SELECT metadata::text FROM audit_log")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    for m in &all_audit {
        assert!(!m.contains(&b64(&raw)) && !m.contains(&token), "{m}");
    }

    // 8. A fresh database with the vault_transit provider: the first
    //    instances to start generate one master key (concurrently: one
    //    wins, all agree) and the self-backup export still works.
    let fresh = TestDatabase::migrated().await.unwrap();
    let fresh_cfg = {
        let p = with(&[("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit")]);
        let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        secrets(&fresh, &refs)
    };
    let (a, b) = tokio::join!(
        Keyring::load(fresh.pool.clone(), &fresh_cfg),
        Keyring::load(fresh.pool.clone(), &fresh_cfg)
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.master_key_id(), b.master_key_id());
    let exported: SecretBytes = a.export_master_key().unwrap();
    assert_eq!(
        master_key_id(exported.expose()),
        a.master_key_id().unwrap(),
        "self-backups still seal the master key to the recovery key"
    );
    let ctx = SecretContext::org(
        kubeify_db::tenancy::create_org(&fresh.pool, "fresh", "Fresh", false)
            .await
            .unwrap()
            .id,
        "env.var",
    );
    let ct = a
        .encrypt_str(&ctx, &kubeify_core::SecretString::new("x"))
        .await
        .unwrap();
    assert_eq!(b.decrypt_str(&ctx, &ct).await.unwrap().expose(), "x");
    let create: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'instance.master_key_create'",
    )
    .fetch_one(&fresh.pool)
    .await
    .unwrap();
    assert_eq!(create, 1);
}

/// Runs `kubeify-server` with only `env` (plus PATH).
fn server_bin(env: &[(&str, &str)], args: &[&str]) -> (bool, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kubeify-server"))
        .env_clear()
        .envs(env.iter().copied())
        .env("KUBEIFY_LOG_LEVEL", "warn")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let json = stdout
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .unwrap_or(Value::Null);
    (out.status.success(), json, stderr)
}

/// The `admin master-key` commands of the binary, as `kubeify install`
/// runs them: `--to kms` inside a server that still uses its key file,
/// with the Vault settings from a `--config` file shaped like the one the
/// installer writes (`crates/cli/src/kms.rs`, `migrate_config`).
#[tokio::test]
async fn admin_master_key_commands() {
    let Some(bao) = Bao::start().await else {
        return;
    };
    let (token, _, _) = bao.setup().await;
    let db = TestDatabase::migrated().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("vault-token");
    std::fs::write(&token_file, &token).unwrap();
    let key_file = dir.path().join("master-key");
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw).unwrap();
    std::fs::write(&key_file, b64(&raw)).unwrap();
    let config = dir.path().join("vault-transit.toml");
    std::fs::write(
        &config,
        format!(
            "# Written by kubeify install (no secrets).\n[secrets.vault_transit]\n\
             address = \"{}\"\nmount = \"transit\"\nkey = \"kubeify\"\ntoken_file = \"{}\"\n\
             allow_insecure_http = true\n",
            bao.addr,
            token_file.display()
        ),
    )
    .unwrap();
    let (url, kf, tf, cf) = (
        db.url.clone(),
        key_file.to_str().unwrap().to_owned(),
        token_file.to_str().unwrap().to_owned(),
        config.to_str().unwrap().to_owned(),
    );
    // Secrets under the file key.
    let file_cfg = secrets(&db, &[("KUBEIFY_SECRETS_MASTER_KEY_FILE", &kf)]);
    let keyring = Keyring::load(db.pool.clone(), &file_cfg).await.unwrap();
    let org = kubeify_db::tenancy::create_org(&db.pool, "acme", "Acme", false)
        .await
        .unwrap();
    let ctx = SecretContext::org(org.id, "env.var");
    let ct = keyring
        .encrypt_str(&ctx, &kubeify_core::SecretString::new("v"))
        .await
        .unwrap();

    let file_env = [
        ("KUBEIFY_DATABASE_URL", url.as_str()),
        ("KUBEIFY_SECRETS_MASTER_KEY_FILE", kf.as_str()),
    ];
    let (ok, v, err) = server_bin(
        &file_env,
        &[
            "--config",
            &cf,
            "admin",
            "master-key",
            "migrate",
            "--to",
            "kms",
        ],
    );
    assert!(ok, "{err}");
    assert_eq!(v["master_key_id"], master_key_id(&raw));
    assert_eq!(v["kms_key"], "transit/kubeify");
    assert_eq!(v["data_keys"], 1);
    assert!(!err.contains(&token));

    let kms_env = [
        ("KUBEIFY_DATABASE_URL", url.as_str()),
        ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit"),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS", bao.addr.as_str()),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify"),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN_FILE", tf.as_str()),
        ("KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP", "true"),
    ];
    let (ok, v, err) = server_bin(&kms_env, &["admin", "master-key", "status"]);
    assert!(ok, "{err}");
    assert_eq!(v["provider"], "vault_transit");
    assert_eq!(v["wrapping"]["kms_key_version"], 1);
    // check-config never shows the token.
    let (ok, _, _) = server_bin(&kms_env, &["check-config"]);
    assert!(ok);
    let out = Command::new(env!("CARGO_BIN_EXE_kubeify-server"))
        .env_clear()
        .envs(kms_env.iter().copied())
        .arg("check-config")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&token));

    bao.post("transit/keys/kubeify/rotate", json!({})).await;
    let (ok, v, err) = server_bin(&kms_env, &["admin", "master-key", "rewrap"]);
    assert!(ok, "{err}");
    assert_eq!(
        (v["from_version"].clone(), v["to_version"].clone()),
        (json!(1), json!(2))
    );

    // `--to file` prints the key (the installer writes the file) …
    let (ok, v, err) = server_bin(
        &kms_env,
        &["admin", "master-key", "migrate", "--to", "file"],
    );
    assert!(ok, "{err}");
    assert_eq!(v["master_key"], b64(&raw));
    assert!(err.contains("contains the master key"));
    // … or writes it (never over an existing file).
    let out_file = dir.path().join("restored.key");
    let of = out_file.to_str().unwrap().to_owned();
    let (ok, v, err) = server_bin(
        &kms_env,
        &[
            "admin",
            "master-key",
            "migrate",
            "--to",
            "file",
            "--out",
            &of,
        ],
    );
    assert!(ok, "{err}");
    assert!(v.get("master_key").is_none());
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap().trim(),
        b64(&raw)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }
    let (ok, _, err) = server_bin(
        &kms_env,
        &[
            "admin",
            "master-key",
            "migrate",
            "--to",
            "file",
            "--out",
            &of,
        ],
    );
    assert!(!ok && err.contains("cannot create"), "{err}");

    // forget-kms: refused under Vault, done with the key file.
    let (ok, _, err) = server_bin(&kms_env, &["admin", "master-key", "forget-kms"]);
    assert!(!ok && err.contains("only copy"), "{err}");
    let back_env = [
        ("KUBEIFY_DATABASE_URL", url.as_str()),
        ("KUBEIFY_SECRETS_MASTER_KEY_FILE", of.as_str()),
    ];
    let (ok, v, err) = server_bin(&back_env, &["admin", "master-key", "forget-kms"]);
    assert!(ok, "{err}");
    assert_eq!(v["deleted"], true);
    let back = secrets(&db, &[("KUBEIFY_SECRETS_MASTER_KEY_FILE", &of)]);
    let keyring = Keyring::load(db.pool.clone(), &back).await.unwrap();
    assert_eq!(keyring.decrypt_str(&ctx, &ct).await.unwrap().expose(), "v");

    // A wrong token fails the command with a clear message.
    std::fs::write(&token_file, "s.bogus").unwrap();
    let (ok, _, err) = server_bin(
        &file_env,
        &[
            "--config",
            &cf,
            "admin",
            "master-key",
            "migrate",
            "--to",
            "kms",
        ],
    );
    assert!(
        !ok && err.contains("denied") && !err.contains("s.bogus"),
        "{err}"
    );
}
