//! One-click databases: the curated engine/version catalogue (images pinned
//! by digest through `mirror.gcr.io`, a pull-through mirror of Docker Hub
//! serving the same digests without its rate limits), the container spec a
//! database runs with, credentials and connection strings, and the backup
//! hook Phase 7 plugs into.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::deploy::spec::{
    HealthCheck, Limits, PortConfig, Probe, Publish, ResourceSpec, RestartPolicy, Source,
    VolumeMount,
};

/// A database engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    /// PostgreSQL.
    Postgres,
    /// MySQL.
    Mysql,
    /// MariaDB.
    Mariadb,
    /// MongoDB.
    Mongodb,
    /// Redis.
    Redis,
    /// Valkey (Redis-compatible).
    Valkey,
}

impl Engine {
    /// Every engine.
    pub const ALL: [Self; 6] = [
        Self::Postgres,
        Self::Mysql,
        Self::Mariadb,
        Self::Mongodb,
        Self::Redis,
        Self::Valkey,
    ];

    /// Stable name (stored).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Mariadb => "mariadb",
            Self::Mongodb => "mongodb",
            Self::Redis => "redis",
            Self::Valkey => "valkey",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == s)
    }

    /// Display name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Mysql => "MySQL",
            Self::Mariadb => "MariaDB",
            Self::Mongodb => "MongoDB",
            Self::Redis => "Redis",
            Self::Valkey => "Valkey",
        }
    }

    /// The port the server listens on.
    #[must_use]
    pub const fn port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql | Self::Mariadb => 3306,
            Self::Mongodb => 27017,
            Self::Redis | Self::Valkey => 6379,
        }
    }

    /// Where the data lives in the container.
    #[must_use]
    pub const fn data_path(self) -> &'static str {
        match self {
            Self::Postgres => "/var/lib/postgresql/data",
            Self::Mysql | Self::Mariadb => "/var/lib/mysql",
            Self::Mongodb => "/data/db",
            Self::Redis | Self::Valkey => "/data",
        }
    }

    /// Connection URL scheme.
    #[must_use]
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::Postgres => "postgresql",
            Self::Mysql | Self::Mariadb => "mysql",
            Self::Mongodb => "mongodb",
            Self::Redis | Self::Valkey => "redis",
        }
    }

    /// Whether the engine has users and databases (Redis/Valkey only a
    /// password).
    #[must_use]
    pub const fn has_user(self) -> bool {
        !matches!(self, Self::Redis | Self::Valkey)
    }
}

/// A version in the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// Engine.
    pub engine: Engine,
    /// Catalogue key (`17`, `8.4`, ...).
    pub version: &'static str,
    /// Image pinned by digest.
    pub image: &'static str,
    /// The default for the engine.
    pub default: bool,
}

/// The curated catalogue (newest first per engine).
pub const CATALOGUE: &[Version] = &[
    Version {
        engine: Engine::Postgres,
        version: "17",
        image: "mirror.gcr.io/library/postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73",
        default: true,
    },
    Version {
        engine: Engine::Postgres,
        version: "16",
        image: "mirror.gcr.io/library/postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
        default: false,
    },
    Version {
        engine: Engine::Postgres,
        version: "15",
        image: "mirror.gcr.io/library/postgres:15-alpine@sha256:71280c83ff4f237f613c69f706729310e1ab65f70f6c06824bc53ba6b7480875",
        default: false,
    },
    Version {
        engine: Engine::Mysql,
        version: "8.4",
        image: "mirror.gcr.io/library/mysql:8.4@sha256:8c233bad33d520a7aae1c1e619c3a9775f4a1ba2d463d692fada04ec7f40be00",
        default: true,
    },
    Version {
        engine: Engine::Mariadb,
        version: "11.8",
        image: "mirror.gcr.io/library/mariadb:11.8@sha256:f9c8e1499321d4fef75cd16828bfa6e64a108710ab50c27a27e27812f22afc24",
        default: true,
    },
    Version {
        engine: Engine::Mariadb,
        version: "11.4",
        image: "mirror.gcr.io/library/mariadb:11.4@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476",
        default: false,
    },
    Version {
        engine: Engine::Mongodb,
        version: "8.0",
        image: "mirror.gcr.io/library/mongo:8.0@sha256:9441accde1ef1963cd2c03f8b375d0e68fd0eec1ee087fb5735a4a688023e4f4",
        default: true,
    },
    Version {
        engine: Engine::Mongodb,
        version: "7.0",
        image: "mirror.gcr.io/library/mongo:7.0@sha256:41e8195b2791692695e1dc9bd21cd51d0a3af05fff8ace9304a5c1acf94f1ae1",
        default: false,
    },
    Version {
        engine: Engine::Redis,
        version: "8",
        image: "mirror.gcr.io/library/redis:8-alpine@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483",
        default: true,
    },
    Version {
        engine: Engine::Redis,
        version: "7.4",
        image: "mirror.gcr.io/library/redis:7.4-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
        default: false,
    },
    Version {
        engine: Engine::Valkey,
        version: "8",
        image: "mirror.gcr.io/valkey/valkey:8-alpine@sha256:9971099af41c36e887aabdfe22b80c0fe45df949163dfc9cb434febc57cfc3fc",
        default: true,
    },
];

/// The catalogue entry of `engine` at `version` (default version when
/// `None`).
#[must_use]
pub fn lookup(engine: Engine, version: Option<&str>) -> Option<&'static Version> {
    CATALOGUE.iter().find(|v| {
        v.engine == engine
            && match version {
                Some(want) => v.version == want,
                None => v.default,
            }
    })
}

/// Generated credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// User (empty for Redis/Valkey: `default`).
    pub user: String,
    /// Password.
    pub password: String,
    /// Database name (empty for Redis/Valkey).
    pub database: String,
}

/// Name of the variable holding the internal connection string (what
/// other resources reference: `${{ <db slug>.DATABASE_URL }}`).
pub const URL_VARIABLE: &str = "DATABASE_URL";
/// Name of the variable holding the public connection string (only while
/// exposed).
pub const PUBLIC_URL_VARIABLE: &str = "DATABASE_PUBLIC_URL";

/// The variables a database is created with: `(name, value, secret,
/// runtime)`. `runtime` variables reach the database container; the
/// connection strings do not (they are for other resources).
#[must_use]
pub fn variables(engine: Engine, host: &str, c: &Credentials) -> Vec<(String, String, bool, bool)> {
    let mut v: Vec<(String, String, bool, bool)> = Vec::new();
    let mut put = |name: &str, value: &str, secret: bool, runtime: bool| {
        v.push((name.to_owned(), value.to_owned(), secret, runtime));
    };
    match engine {
        Engine::Postgres => {
            put("POSTGRES_USER", &c.user, false, true);
            put("POSTGRES_PASSWORD", &c.password, true, true);
            put("POSTGRES_DB", &c.database, false, true);
        }
        Engine::Mysql => {
            put("MYSQL_USER", &c.user, false, true);
            put("MYSQL_PASSWORD", &c.password, true, true);
            put("MYSQL_DATABASE", &c.database, false, true);
            put("MYSQL_RANDOM_ROOT_PASSWORD", "yes", false, true);
        }
        Engine::Mariadb => {
            put("MARIADB_USER", &c.user, false, true);
            put("MARIADB_PASSWORD", &c.password, true, true);
            put("MARIADB_DATABASE", &c.database, false, true);
            put("MARIADB_RANDOM_ROOT_PASSWORD", "yes", false, true);
        }
        Engine::Mongodb => {
            put("MONGO_INITDB_ROOT_USERNAME", &c.user, false, true);
            put("MONGO_INITDB_ROOT_PASSWORD", &c.password, true, true);
            put("MONGO_INITDB_DATABASE", &c.database, false, true);
        }
        Engine::Redis | Engine::Valkey => {
            put("REDIS_PASSWORD", &c.password, true, true);
        }
    }
    put("DATABASE_HOST", host, false, false);
    put("DATABASE_PORT", &engine.port().to_string(), false, false);
    if engine.has_user() {
        put("DATABASE_USER", &c.user, false, false);
        put("DATABASE_NAME", &c.database, false, false);
    }
    put("DATABASE_PASSWORD", &c.password, true, false);
    put(
        URL_VARIABLE,
        &connection_url(engine, host, engine.port(), c),
        true,
        false,
    );
    v
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A connection URL.
#[must_use]
pub fn connection_url(engine: Engine, host: &str, port: u16, c: &Credentials) -> String {
    let scheme = engine.scheme();
    let (user, pw, db) = (enc(&c.user), enc(&c.password), enc(&c.database));
    match engine {
        Engine::Postgres | Engine::Mysql | Engine::Mariadb => {
            format!("{scheme}://{user}:{pw}@{host}:{port}/{db}")
        }
        Engine::Mongodb => {
            format!("{scheme}://{user}:{pw}@{host}:{port}/{db}?authSource=admin")
        }
        Engine::Redis | Engine::Valkey => format!("{scheme}://default:{pw}@{host}:{port}/0"),
    }
}

/// The URL with the password replaced by `****`.
#[must_use]
pub fn masked_url(engine: Engine, host: &str, port: u16, c: &Credentials) -> String {
    let masked = Credentials {
        password: "PASSWORD".into(),
        ..c.clone()
    };
    connection_url(engine, host, port, &masked).replace("PASSWORD", "****")
}

/// The container spec of a database. `public_port`: publish the server
/// port on the host (`Some(None)`: any port from the server's range).
#[must_use]
pub fn spec(v: &Version, limits: Limits, public: Option<Option<u16>>) -> ResourceSpec {
    let engine = v.engine;
    let port = engine.port();
    let command = match engine {
        // Password from a config file, never on the command line (where
        // every host user could read it in the process list).
        Engine::Redis => Some(vec![
            "sh".into(),
            "-c".into(),
            "umask 077 && printf 'requirepass %s\\n' \"$REDIS_PASSWORD\" > /tmp/kubeify.conf \
             && exec redis-server /tmp/kubeify.conf --appendonly yes --dir /data"
                .into(),
        ]),
        Engine::Valkey => Some(vec![
            "sh".into(),
            "-c".into(),
            "umask 077 && printf 'requirepass %s\\n' \"$REDIS_PASSWORD\" > /tmp/kubeify.conf \
             && exec valkey-server /tmp/kubeify.conf --appendonly yes --dir /data"
                .into(),
        ]),
        _ => None,
    };
    let probe = match engine {
        // Only reachable over TCP once initialization finished.
        Engine::Postgres => Probe::Command {
            command: vec![
                "pg_isready".into(),
                "-h".into(),
                "127.0.0.1".into(),
                "-p".into(),
                port.to_string(),
            ],
        },
        // The entrypoints of the others start a temporary server without
        // networking while they initialize: TCP from the probe helper
        // answers once the real server is up.
        _ => Probe::Tcp { port },
    };
    ResourceSpec {
        source: Some(Source::Image {
            image: v.image.to_owned(),
        }),
        command,
        ports: vec![PortConfig {
            container_port: port,
            protocol: "tcp".into(),
            publish: public.map(|host_port| Publish { host_port }),
            defaulted: false,
        }],
        replicas: 1,
        limits,
        restart: RestartPolicy::UnlessStopped,
        health_check: Some(HealthCheck {
            probe,
            interval_seconds: 3,
            timeout_seconds: 3,
            retries: 3,
            start_period_seconds: 120,
        }),
        volumes: vec![VolumeMount {
            name: "data".into(),
            path: engine.data_path().into(),
            read_only: false,
            shared: false,
        }],
        labels: BTreeMap::from([(
            "dev.kubeify.database".to_owned(),
            engine.as_str().to_owned(),
        )]),
        stop_grace_seconds: 60,
        drain_seconds: 0,
        keep_images: 2,
        ..ResourceSpec::default()
    }
}

/// How Phase 7 backs a database up: a logical dump run inside the database
/// container (`docker exec`), streamed to the backup destinations, and the
/// matching restore. Nothing runs it yet; the API shows it as
/// `backup.method` so the UI can explain what a backup will be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackupHook {
    /// `pg_dump`, `mysqldump`, `mariadb-dump`, `mongodump`, `redis_rdb`.
    pub method: &'static str,
    /// Program and arguments run in the database container; the dump is
    /// written to stdout. `$VAR` references are expanded by `sh -c` from
    /// the container's environment (credentials never leave it).
    pub dump: Vec<String>,
    /// Restore command reading the dump from stdin.
    pub restore: Vec<String>,
    /// MIME type of the dump.
    pub content_type: &'static str,
}

/// Writes the MongoDB password into a private config file (`$d/c.yaml`,
/// YAML single-quoted) for `--config`, instead of `-p` on the command line
/// (visible in the process list). `printf` is a shell builtin and `sed`
/// reads the value from stdin, so the value is never in a process's
/// arguments; the directory is private (`umask 077`) and removed on exit.
const MONGO_CONFIG: &str = r#"umask 077 && d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && printf "password: '%s'\n" "$(printf '%s' "$MONGO_INITDB_ROOT_PASSWORD" | sed "s/'/''/g")" > "$d/c.yaml""#;

/// The backup hook of an engine.
#[must_use]
pub fn backup_hook(engine: Engine) -> BackupHook {
    let sh = |s: &str| vec!["sh".to_owned(), "-c".to_owned(), s.to_owned()];
    match engine {
        Engine::Postgres => BackupHook {
            method: "pg_dump",
            dump: sh("pg_dump -Fc -U \"$POSTGRES_USER\" \"$POSTGRES_DB\""),
            restore: sh("pg_restore --clean --if-exists -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\""),
            content_type: "application/vnd.postgresql.custom",
        },
        Engine::Mysql => BackupHook {
            method: "mysqldump",
            dump: sh(
                "MYSQL_PWD=\"$MYSQL_PASSWORD\" mysqldump --single-transaction -u \"$MYSQL_USER\" \"$MYSQL_DATABASE\"",
            ),
            restore: sh(
                "MYSQL_PWD=\"$MYSQL_PASSWORD\" mysql -u \"$MYSQL_USER\" \"$MYSQL_DATABASE\"",
            ),
            content_type: "application/sql",
        },
        Engine::Mariadb => BackupHook {
            method: "mariadb-dump",
            dump: sh(
                "MYSQL_PWD=\"$MARIADB_PASSWORD\" mariadb-dump --single-transaction -u \"$MARIADB_USER\" \"$MARIADB_DATABASE\"",
            ),
            restore: sh(
                "MYSQL_PWD=\"$MARIADB_PASSWORD\" mariadb -u \"$MARIADB_USER\" \"$MARIADB_DATABASE\"",
            ),
            content_type: "application/sql",
        },
        Engine::Mongodb => BackupHook {
            method: "mongodump",
            dump: sh(&format!(
                "{MONGO_CONFIG} && mongodump --config \"$d/c.yaml\" --archive --gzip -u \"$MONGO_INITDB_ROOT_USERNAME\" --authenticationDatabase admin"
            )),
            restore: sh(&format!(
                "{MONGO_CONFIG} && mongorestore --config \"$d/c.yaml\" --archive --gzip --drop -u \"$MONGO_INITDB_ROOT_USERNAME\" --authenticationDatabase admin"
            )),
            content_type: "application/gzip",
        },
        Engine::Redis | Engine::Valkey => BackupHook {
            method: "redis_rdb",
            dump: sh(
                "REDISCLI_AUTH=\"$REDIS_PASSWORD\" redis-cli --rdb /tmp/kubeify-dump.rdb >/dev/null && cat /tmp/kubeify-dump.rdb && rm -f /tmp/kubeify-dump.rdb",
            ),
            restore: Vec::new(),
            content_type: "application/octet-stream",
        },
    }
}

/// A database name derived from a slug (`my-app` → `my_app`).
#[must_use]
pub fn database_name(slug: &str) -> String {
    let s: String = slug
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(63)
        .collect();
    if s.is_empty() { "app".into() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> Credentials {
        Credentials {
            user: "app".into(),
            password: "p@ss w/rd".into(),
            database: "shop_db".into(),
        }
    }

    #[test]
    fn catalogue_is_pinned_and_has_defaults() {
        for e in Engine::ALL {
            let d = lookup(e, None).expect("default");
            assert!(d.default);
            assert_eq!(
                CATALOGUE
                    .iter()
                    .filter(|v| v.engine == e && v.default)
                    .count(),
                1
            );
            assert_eq!(Engine::parse(e.as_str()), Some(e));
        }
        for v in CATALOGUE {
            let r = crate::validate::ImageRef::parse(v.image).unwrap();
            assert!(r.is_pinned(), "{}", v.image);
            assert!(v.image.starts_with("mirror.gcr.io/"));
        }
        assert!(lookup(Engine::Postgres, Some("9.6")).is_none());
    }

    #[test]
    fn connection_strings() {
        let c = creds();
        assert_eq!(
            connection_url(Engine::Postgres, "db", 5432, &c),
            "postgresql://app:p%40ss%20w%2Frd@db:5432/shop_db"
        );
        assert_eq!(
            connection_url(Engine::Mysql, "db", 3306, &c),
            "mysql://app:p%40ss%20w%2Frd@db:3306/shop_db"
        );
        assert_eq!(
            connection_url(Engine::Mongodb, "db", 27017, &c),
            "mongodb://app:p%40ss%20w%2Frd@db:27017/shop_db?authSource=admin"
        );
        assert_eq!(
            connection_url(Engine::Redis, "cache", 6379, &c),
            "redis://default:p%40ss%20w%2Frd@cache:6379/0"
        );
        let m = masked_url(Engine::Postgres, "1.2.3.4", 20001, &c);
        assert_eq!(m, "postgresql://app:****@1.2.3.4:20001/shop_db");
        assert!(!m.contains("p%40ss"));
    }

    #[test]
    fn variables_keep_connection_strings_out_of_the_container() {
        let vars = variables(Engine::Postgres, "db", &creds());
        let get = |n: &str| vars.iter().find(|v| v.0 == n).cloned().unwrap();
        assert!(get("POSTGRES_PASSWORD").2 && get("POSTGRES_PASSWORD").3);
        let url = get(URL_VARIABLE);
        assert!(url.2, "secret");
        assert!(!url.3, "not in the database container");
        let r = variables(Engine::Redis, "cache", &creds());
        assert!(r.iter().all(|v| v.0 != "DATABASE_USER"));
    }

    #[test]
    fn specs_validate() {
        for v in CATALOGUE {
            let s = spec(v, Limits::default(), None);
            let errs = s.validate(crate::deploy::spec::ResourceKind::Service, "spec");
            assert!(errs.is_empty(), "{}: {errs:?}", v.image);
            assert!(s.ports[0].publish.is_none(), "private by default");
            let p = spec(v, Limits::default(), Some(None));
            assert!(p.ports[0].publish.is_some());
        }
        assert_eq!(database_name("my-app"), "my_app");
        assert_eq!(backup_hook(Engine::Postgres).method, "pg_dump");
    }

    /// The MongoDB hooks hand the password over in a private config file,
    /// never as an argument; the file holds it verbatim (YAML-quoted) and
    /// is gone afterwards.
    #[test]
    fn mongo_hooks_keep_the_password_off_the_command_line() {
        let h = backup_hook(Engine::Mongodb);
        for script in [&h.dump[2], &h.restore[2]] {
            assert!(!script.contains(" -p "), "{script}");
            assert!(script.contains("--config"), "{script}");
        }
        if std::process::Command::new("sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "kubeify-mongo-hook-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Stand-ins print their arguments and the config file they get.
        for tool in ["mongodump", "mongorestore"] {
            let p = dir.join(tool);
            std::fs::write(
                &p,
                "#!/bin/sh\necho \"ARGS: $*\"\nfor a in \"$@\"; do case \"$a\" in *.yaml) cat \"$a\"; ls -l \"$a\" | cut -c1-10; echo \"DIR: $(dirname \"$a\")\";; esac; done\n",
            )
            .unwrap();
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        let pw = "it's p@ss \"w0rd\" $HOME";
        for script in [&h.dump[2], &h.restore[2]] {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(script)
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        dir.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .env("MONGO_INITDB_ROOT_USERNAME", "root")
                .env("MONGO_INITDB_ROOT_PASSWORD", pw)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "{text} {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let args = text.lines().next().unwrap();
            assert!(!args.contains("p@ss"), "{args}");
            assert!(
                text.contains("password: 'it''s p@ss \"w0rd\" $HOME'"),
                "{text}"
            );
            assert!(text.contains("-rw-------"), "{text}");
            let tmp = text.lines().find_map(|l| l.strip_prefix("DIR: ")).unwrap();
            assert!(!std::path::Path::new(tmp).exists(), "removed: {tmp}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
