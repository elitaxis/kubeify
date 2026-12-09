//! One-click databases: the curated engine/version catalogue (images pinned
//! by digest through `mirror.gcr.io`, a pull-through mirror of Docker Hub
//! serving the same digests without its rate limits), the container spec a
//! database runs with, credentials and connection strings, and the backup
//! hook Phase 7 plugs into.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::deploy::spec::{
    FileMount, HealthCheck, Limits, PortConfig, Probe, Publish, ResourceSpec, RestartPolicy,
    Source, VolumeMount,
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

    /// The container port a public database is published from: Redis and
    /// Valkey get a second, TLS-only listener ([`REDIS_TLS_PORT`]) while
    /// the environment keeps the plain one; the others publish their one
    /// port, which then accepts TLS and plain connections.
    #[must_use]
    pub const fn public_port(self) -> u16 {
        match self {
            Self::Redis | Self::Valkey => REDIS_TLS_PORT,
            _ => self.port(),
        }
    }

    /// Whether the published listener refuses connections without TLS.
    /// Only Redis and Valkey can run a separate TLS-only listener; the
    /// other engines listen on one port that the environment's resources
    /// (and the edge router forwarding public connections) share, so they
    /// offer TLS there without requiring it.
    #[must_use]
    pub const fn public_tls_required(self) -> bool {
        matches!(self, Self::Redis | Self::Valkey)
    }

    /// The user the server process runs as (owner of its copy of the TLS
    /// key). Redis and Valkey run as started (root, via `sh`).
    const fn run_user(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql | Self::Mariadb => "mysql",
            Self::Mongodb => "mongodb",
            Self::Redis | Self::Valkey => "root",
        }
    }
}

/// Where a public database's TLS material is mounted (read-only).
pub const TLS_DIR: &str = "/etc/kubeify-tls";
/// The server certificate chain (leaf and Kubeify's intermediate CA), PEM.
pub const TLS_CERT_PATH: &str = "/etc/kubeify-tls/server.crt";
/// The server key, PEM (a secret file).
pub const TLS_KEY_PATH: &str = "/etc/kubeify-tls/server.key";
/// Kubeify's root CA certificate(s), PEM: what clients verify against.
pub const TLS_CA_PATH: &str = "/etc/kubeify-tls/ca.crt";
/// The TLS-only listener of a public Redis/Valkey.
pub const REDIS_TLS_PORT: u16 = 6380;
/// Where the server's private copy of the key goes at start (owned by the
/// server's user, mode 0400; engines check the key file's owner and mode,
/// which a mounted file cannot be relied on to have).
const TLS_RUN_DIR: &str = "/tmp/kubeify-tls";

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

/// The memory limit (MiB) a new database gets when its request sets none:
/// enough for the engine's defaults (shared buffers, InnoDB buffer pool,
/// WiredTiger cache sized from the container's limit) with room for
/// connections, so one runaway database cannot take the whole server.
#[must_use]
pub const fn default_memory_mb(engine: Engine) -> u32 {
    match engine {
        Engine::Postgres | Engine::Mysql | Engine::Mariadb | Engine::Mongodb => 1024,
        Engine::Redis | Engine::Valkey => 512,
    }
}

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

/// Generated credentials: what the database's clients (other resources,
/// connection strings) log in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// User (empty for Redis/Valkey: `default`).
    pub user: String,
    /// Password.
    pub password: String,
    /// Database name (empty for Redis/Valkey).
    pub database: String,
    /// MongoDB: the database the user is defined in (`authSource`). `None`
    /// is `admin`: databases created before the app user got an account
    /// of its own logged clients in as the root user.
    pub auth_database: Option<String>,
}

/// The engine's administrator account of PostgreSQL and MongoDB databases
/// (superuser / `root`): only Kubeify uses it, inside the database
/// container (initialization, backups, restores). Clients get the app
/// user ([`Credentials`]), which owns the app database and nothing more.
pub const fn admin_user(engine: Engine) -> Option<&'static str> {
    match engine {
        Engine::Postgres => Some("postgres"),
        Engine::Mongodb => Some("admin"),
        _ => None,
    }
}

/// Runtime variables naming the app user of PostgreSQL and MongoDB
/// databases created with a separate administrator ([`admin_user`]). The
/// container's first start creates that user ([`command`]); their absence
/// marks a database created before (the client user is the engine's
/// administrator there, and stays so).
pub const APP_USER_VARIABLE: &str = "KUBEIFY_APP_USER";
/// See [`APP_USER_VARIABLE`].
pub const APP_PASSWORD_VARIABLE: &str = "KUBEIFY_APP_PASSWORD";

/// Name of the variable holding the internal connection string (what
/// other resources reference: `${{ <db slug>.DATABASE_URL }}`).
pub const URL_VARIABLE: &str = "DATABASE_URL";
/// Name of the variable holding the public connection string (only while
/// exposed).
pub const PUBLIC_URL_VARIABLE: &str = "DATABASE_PUBLIC_URL";

/// The variables a database is created with: `(name, value, secret,
/// runtime)`. `runtime` variables reach the database container; the
/// connection strings do not (they are for other resources).
///
/// PostgreSQL and MongoDB get two accounts: the engine's administrator
/// ([`admin_user`], password `admin_password`) that the image's
/// entrypoint creates, and the app user `c` ([`APP_USER_VARIABLE`]) that
/// the first start creates as owner of the app database only. Every
/// connection string names the app user. (MySQL and MariaDB already
/// create a non-root user next to a random root password.)
#[must_use]
pub fn variables(
    engine: Engine,
    host: &str,
    c: &Credentials,
    admin_password: &str,
) -> Vec<(String, String, bool, bool)> {
    let mut v: Vec<(String, String, bool, bool)> = Vec::new();
    let mut put = |name: &str, value: &str, secret: bool, runtime: bool| {
        v.push((name.to_owned(), value.to_owned(), secret, runtime));
    };
    match engine {
        Engine::Postgres => {
            put(
                "POSTGRES_USER",
                admin_user(engine).unwrap_or("postgres"),
                false,
                true,
            );
            put("POSTGRES_PASSWORD", admin_password, true, true);
            put("POSTGRES_DB", &c.database, false, true);
            put(APP_USER_VARIABLE, &c.user, false, true);
            put(APP_PASSWORD_VARIABLE, &c.password, true, true);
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
            put(
                "MONGO_INITDB_ROOT_USERNAME",
                admin_user(engine).unwrap_or("admin"),
                false,
                true,
            );
            put("MONGO_INITDB_ROOT_PASSWORD", admin_password, true, true);
            put("MONGO_INITDB_DATABASE", &c.database, false, true);
            put(APP_USER_VARIABLE, &c.user, false, true);
            put(APP_PASSWORD_VARIABLE, &c.password, true, true);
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
            let auth = enc(c.auth_database.as_deref().unwrap_or("admin"));
            format!("{scheme}://{user}:{pw}@{host}:{port}/{db}?authSource={auth}")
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

/// The public connection URL: TLS with the server certificate verified
/// against Kubeify's CA (`sslmode=verify-full`, `ssl-mode=VERIFY_IDENTITY`,
/// `tls=true`, `rediss://`). Clients need Kubeify's CA certificate (the
/// database view's `connection.tls.ca_certificate`): libpq reads
/// `~/.postgresql/root.crt` or `sslrootcert`, the others a CA file option
/// of their driver.
#[must_use]
pub fn public_connection_url(engine: Engine, host: &str, port: u16, c: &Credentials) -> String {
    let url = connection_url(engine, host, port, c);
    match engine {
        Engine::Postgres => format!("{url}?sslmode=verify-full"),
        Engine::Mysql | Engine::Mariadb => format!("{url}?ssl-mode=VERIFY_IDENTITY"),
        Engine::Mongodb => format!("{url}&tls=true"),
        Engine::Redis | Engine::Valkey => url.replacen("redis://", "rediss://", 1),
    }
}

/// [`public_connection_url`] with the password replaced by `****`.
#[must_use]
pub fn masked_public_url(engine: Engine, host: &str, port: u16, c: &Credentials) -> String {
    let masked = Credentials {
        password: "PASSWORD".into(),
        ..c.clone()
    };
    public_connection_url(engine, host, port, &masked).replace("PASSWORD", "****")
}

/// What a public client verifies the server certificate against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TlsRoots {
    /// Kubeify's internal CA (the certificate the API returns).
    Kubeify,
    /// The system's public roots: the database serves a publicly trusted
    /// certificate (Let's Encrypt) for its linked domain.
    System,
}

/// [`public_connection_url`] for a certificate verified against `roots`.
/// With the system's roots, libpq needs `sslrootcert=system` (it reads
/// `~/.postgresql/root.crt` otherwise); the other drivers verify against
/// the system's roots by default.
#[must_use]
pub fn public_url_for(
    engine: Engine,
    host: &str,
    port: u16,
    c: &Credentials,
    roots: TlsRoots,
) -> String {
    let url = public_connection_url(engine, host, port, c);
    match (engine, roots) {
        (Engine::Postgres, TlsRoots::System) => format!("{url}&sslrootcert=system"),
        _ => url,
    }
}

/// [`public_url_for`] with the password replaced by `****`.
#[must_use]
pub fn masked_public_url_for(
    engine: Engine,
    host: &str,
    port: u16,
    c: &Credentials,
    roots: TlsRoots,
) -> String {
    let masked = Credentials {
        password: "PASSWORD".into(),
        ..c.clone()
    };
    public_url_for(engine, host, port, &masked, roots).replace("PASSWORD", "****")
}

/// The command that makes a running database load a renewed certificate
/// whose files were replaced in place under [`TLS_DIR`] (run as root in
/// the container, with its environment). It refreshes the server's private
/// copy of the key first, then asks the engine to reload: PostgreSQL
/// `pg_reload_conf()`, MariaDB `FLUSH SSL` (as `root@localhost` over the
/// socket), MongoDB `rotateCertificates`, Redis/Valkey `CONFIG SET` of the
/// `tls-*` files (to fresh copies: setting the same path may keep the
/// loaded context). Credentials come from the container's environment,
/// never the command line. `None`: MySQL, whose `ALTER INSTANCE RELOAD
/// TLS` needs an administrative account Kubeify does not hold (its root
/// password is random and unknown); it gets a redeploy instead.
#[must_use]
pub fn tls_reload_command(engine: Engine) -> Option<Vec<String>> {
    let sh = |script: String| Some(vec!["sh".to_owned(), "-c".to_owned(), script]);
    let user = engine.run_user();
    let key_copy = |combined: bool| {
        let chain = if combined {
            format!("cat {TLS_CERT_PATH} >> {TLS_RUN_DIR}/server.key.new; ")
        } else {
            String::new()
        };
        format!(
            "set -e; umask 077; mkdir -p {TLS_RUN_DIR}; cp {TLS_KEY_PATH} {TLS_RUN_DIR}/server.key.new; \
             {chain}chown {user}:{user} {TLS_RUN_DIR}/server.key.new; \
             mv -f {TLS_RUN_DIR}/server.key.new {TLS_RUN_DIR}/server.key; "
        )
    };
    match engine {
        Engine::Postgres => sh(format!(
            "{}test \"$(psql -v ON_ERROR_STOP=1 -X -At -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" \
             -c 'SELECT pg_reload_conf()')\" = t",
            key_copy(false)
        )),
        Engine::Mysql => None,
        Engine::Mariadb => sh(format!(
            "{}mariadb --protocol=socket -uroot -e 'FLUSH SSL'",
            key_copy(false)
        )),
        Engine::Mongodb => sh(format!(
            "{}mongosh --quiet --norc --host 127.0.0.1 --eval '\
             const a = db.getSiblingDB(\"admin\"); \
             a.auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); \
             const r = a.adminCommand({{rotateCertificates: 1}}); \
             if (r.ok !== 1) {{ print(JSON.stringify(r)); quit(1); }}'",
            key_copy(true)
        )),
        Engine::Redis | Engine::Valkey => {
            let cli = if engine == Engine::Redis {
                "redis-cli"
            } else {
                "valkey-cli"
            };
            sh(format!(
                "set -e; umask 077; d={TLS_RUN_DIR}/r$(date +%s)$$; mkdir -p \"$d\"; \
                 cp {TLS_CERT_PATH} {TLS_KEY_PATH} {TLS_CA_PATH} \"$d/\"; \
                 out=$(REDISCLI_AUTH=\"$REDIS_PASSWORD\" {cli} -p {port} CONFIG SET \
                 tls-cert-file \"$d/server.crt\" tls-key-file \"$d/server.key\" \
                 tls-ca-cert-file \"$d/ca.crt\"); \
                 for o in {TLS_RUN_DIR}/r*; do [ \"$o\" = \"$d\" ] || rm -rf \"$o\"; done; \
                 echo \"$out\"; [ \"$out\" = OK ]",
                port = engine.port()
            ))
        }
    }
}

/// The container spec of a database. `public`: publish it on the host
/// (`Some(None)`: any port from the server's range) with TLS
/// ([`set_public`]).
#[must_use]
pub fn spec(v: &Version, limits: Limits, public: Option<Option<u16>>) -> ResourceSpec {
    let engine = v.engine;
    let port = engine.port();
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
    let mut s = ResourceSpec {
        source: Some(Source::Image {
            image: v.image.to_owned(),
        }),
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
    };
    set_public(&mut s, engine, public);
    s
}

/// Sets what public access decides in a database's spec — its command,
/// ports and TLS files — and leaves the rest (limits, storage, Kubernetes
/// settings) as it is.
///
/// Private (`None`): the engine's port, unpublished, no TLS. Public
/// (`Some(host_port)`, `None` = any port from the server's range): the
/// server also serves TLS with the certificate mounted under [`TLS_DIR`]
/// (issued by Kubeify's CA; the files' contents are stored with the
/// resource). Redis/Valkey publish a separate TLS-only listener
/// ([`REDIS_TLS_PORT`]) and keep the plain port for the environment;
/// the other engines publish their one port, which accepts TLS and, for
/// the environment's resources, plain connections.
pub fn set_public(spec: &mut ResourceSpec, engine: Engine, public: Option<Option<u16>>) {
    let port = engine.port();
    let tls = public.is_some();
    spec.command = command(engine, tls);
    spec.ports = vec![PortConfig {
        container_port: port,
        protocol: "tcp".into(),
        publish: public
            .filter(|_| !engine.public_tls_required())
            .map(|host_port| Publish { host_port }),
        defaulted: false,
    }];
    if let (Some(host_port), true) = (public, engine.public_tls_required()) {
        spec.ports.push(PortConfig {
            container_port: REDIS_TLS_PORT,
            protocol: "tcp".into(),
            publish: Some(Publish { host_port }),
            defaulted: false,
        });
    }
    spec.files.retain(|f| !f.path.starts_with(TLS_DIR));
    if tls {
        let plain = |path: &str| FileMount {
            path: path.to_owned(),
            mode: Some(0o444),
            uid: 0,
            gid: 0,
            secret: false,
        };
        spec.files.push(plain(TLS_CERT_PATH));
        spec.files.push(FileMount {
            path: TLS_KEY_PATH.to_owned(),
            mode: Some(0o400),
            uid: 0,
            gid: 0,
            secret: true,
        });
        spec.files.push(plain(TLS_CA_PATH));
    }
}

/// Whether a database's spec serves TLS (public databases).
#[must_use]
pub fn tls_enabled(spec: &ResourceSpec) -> bool {
    spec.files.iter().any(|f| f.path == TLS_KEY_PATH)
}

/// Where the app-user init script goes (the official images run the files
/// there on the first start, against an empty data directory, as the
/// administrator).
const INIT_DIR: &str = "/docker-entrypoint-initdb.d";

/// PostgreSQL: creates the app user ([`APP_USER_VARIABLE`]) as a role
/// without superuser rights and makes it the owner of the app database and
/// its `public` schema. psql reads the values from the environment itself
/// (backquoted `printf`, a shell builtin), so the password never appears
/// in a process's arguments. Sourced by the entrypoint; does nothing for a
/// database created before app users ([`APP_USER_VARIABLE`] unset).
const POSTGRES_APP_INIT: &str = r#"if [ -n "${KUBEIFY_APP_USER:-}" ]; then
psql -v ON_ERROR_STOP=1 -X -q --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'KUBEIFY_SQL'
\set app_user `printf '%s' "$KUBEIFY_APP_USER"`
\set app_password `printf '%s' "$KUBEIFY_APP_PASSWORD"`
\set app_db `printf '%s' "$POSTGRES_DB"`
CREATE ROLE :"app_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
\unset app_password
ALTER DATABASE :"app_db" OWNER TO :"app_user";
ALTER SCHEMA public OWNER TO :"app_user";
KUBEIFY_SQL
fi
"#;

/// MongoDB: creates the app user ([`APP_USER_VARIABLE`]) in the app
/// database with `dbOwner` on it (and nothing elsewhere). mongosh reads
/// the values from its environment.
const MONGO_APP_INIT: &str = r#"const appUser = process.env.KUBEIFY_APP_USER;
if (appUser) {
  const appDb = process.env.MONGO_INITDB_DATABASE;
  db.getSiblingDB(appDb).createUser({
    user: appUser,
    pwd: process.env.KUBEIFY_APP_PASSWORD,
    roles: [{ role: 'dbOwner', db: appDb }],
  });
}
"#;

/// Shell that writes the app-user init script before the entrypoint runs
/// (readable by the engine's user, whatever umask follows).
fn app_init(engine: Engine) -> String {
    let (file, body) = match engine {
        Engine::Postgres => ("50-kubeify-app-user.sh", POSTGRES_APP_INIT),
        Engine::Mongodb => ("50-kubeify-app-user.js", MONGO_APP_INIT),
        _ => return String::new(),
    };
    format!(
        "(umask 022; mkdir -p {INIT_DIR}; cat > {INIT_DIR}/{file} <<'KUBEIFY_INIT'\n{body}KUBEIFY_INIT\n); "
    )
}

/// The container command of a database (`None`: the image's default).
fn command(engine: Engine, tls: bool) -> Option<Vec<String>> {
    let sh = |script: String| Some(vec!["sh".to_owned(), "-c".to_owned(), script]);
    let init = app_init(engine);
    // The server's own copy of the key, owned by its user: engines refuse
    // a key file others can read, and a mounted file's owner is the
    // host's (Docker) or root (Kubernetes). MongoDB wants key and chain in
    // one file.
    let key_copy = |combined: bool| {
        let user = engine.run_user();
        let chain = if combined {
            format!("cat {TLS_CERT_PATH} >> {TLS_RUN_DIR}/server.key; ")
        } else {
            String::new()
        };
        format!(
            "set -e; umask 077; mkdir -p {TLS_RUN_DIR}; cp {TLS_KEY_PATH} {TLS_RUN_DIR}/server.key; \
             {chain}chown -R {user}:{user} {TLS_RUN_DIR}; "
        )
    };
    let key = format!("{TLS_RUN_DIR}/server.key");
    match (engine, tls) {
        // Password from a config file, never on the command line (where
        // every host user could read it in the process list).
        (Engine::Redis | Engine::Valkey, _) => {
            let server = if engine == Engine::Redis {
                "redis-server"
            } else {
                "valkey-server"
            };
            let listeners = if tls {
                format!(
                    " && printf 'port {port}\\ntls-port {REDIS_TLS_PORT}\\ntls-cert-file {TLS_CERT_PATH}\\ntls-key-file {TLS_KEY_PATH}\\ntls-ca-cert-file {TLS_CA_PATH}\\ntls-auth-clients no\\n' >> /tmp/kubeify.conf",
                    port = engine.port()
                )
            } else {
                String::new()
            };
            sh(format!(
                "umask 077 && printf 'requirepass %s\\n' \"$REDIS_PASSWORD\" > /tmp/kubeify.conf{listeners} \
                 && exec {server} /tmp/kubeify.conf --appendonly yes --dir /data"
            ))
        }
        (Engine::Postgres, false) => {
            sh(format!("set -e; {init}exec docker-entrypoint.sh postgres"))
        }
        (Engine::Mongodb, false) => sh(format!("set -e; {init}exec docker-entrypoint.sh mongod")),
        (_, false) => None,
        (Engine::Postgres, true) => sh(format!(
            "set -e; {init}{}exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file={TLS_CERT_PATH} \
             -c ssl_key_file={key}",
            key_copy(false)
        )),
        (Engine::Mysql, true) => sh(format!(
            "{}exec docker-entrypoint.sh mysqld --ssl-cert={TLS_CERT_PATH} --ssl-key={key}",
            key_copy(false)
        )),
        (Engine::Mariadb, true) => sh(format!(
            "{}exec docker-entrypoint.sh mariadbd --ssl-cert={TLS_CERT_PATH} --ssl-key={key}",
            key_copy(false)
        )),
        (Engine::Mongodb, true) => sh(format!(
            "set -e; {init}{}exec docker-entrypoint.sh mongod --tlsMode preferTLS --tlsCertificateKeyFile {key} \
             --tlsCAFile {TLS_CA_PATH} --tlsAllowConnectionsWithoutCertificates",
            key_copy(true)
        )),
    }
}

/// How a database is backed up: a logical dump run inside the database
/// container (`docker exec` / `kubectl exec`), streamed to the backup
/// destinations, and the matching restore. The API shows it as `backup`;
/// these are the commands the backup runner executes ([`dump_command`],
/// [`restore_command`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackupHook {
    /// `pg_dump`, `mysqldump`, `mariadb-dump`, `mongodump`, `redis_rdb`.
    pub method: &'static str,
    /// Program and arguments run in the database container; the dump is
    /// written to stdout. `$VAR` references are expanded by `sh -c` from
    /// the container's environment (credentials never leave it).
    pub dump: Vec<String>,
    /// Restore command reading the dump from stdin (empty: Redis/Valkey
    /// are restored through their stopped data volume).
    pub restore: Vec<String>,
    /// MIME type of the dump.
    pub content_type: &'static str,
}

/// Writes the MongoDB password into a private config file (`$d/c.yaml`,
/// YAML single-quoted) for `--config`, instead of `-p` on the command line
/// (visible in the process list). `printf` is a shell builtin and `sed`
/// reads the value from stdin, so the value is never in a process's
/// arguments; the directory is private (`umask 077`) and removed on exit.
pub const MONGO_CONFIG: &str = r#"umask 077 && d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && printf "password: '%s'\n" "$(printf '%s' "$MONGO_INITDB_ROOT_PASSWORD" | sed "s/'/''/g")" > "$d/c.yaml""#;

const REDIS_CLI: &str = r#"cli=$(command -v valkey-cli || command -v redis-cli)"#;

fn sh(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}

/// Content type of an engine's dump.
#[must_use]
pub const fn dump_content_type(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => "application/vnd.postgresql.custom",
        Engine::Mysql | Engine::Mariadb => "application/sql",
        Engine::Mongodb => "application/gzip",
        Engine::Redis | Engine::Valkey => "application/x-redis-rdb",
    }
}

/// The dump command (stdout = the dump). PostgreSQL and MongoDB dump as
/// the engine's administrator (`POSTGRES_USER`, `MONGO_INITDB_ROOT_*`),
/// which can read everything whoever created it.
#[must_use]
pub fn dump_command(engine: Engine) -> Vec<String> {
    match engine {
        Engine::Postgres => sh(r#"exec pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB""#),
        Engine::Mysql => sh(
            r#"MYSQL_PWD="$MYSQL_PASSWORD" exec mysqldump --single-transaction --no-tablespaces -u "$MYSQL_USER" "$MYSQL_DATABASE""#,
        ),
        Engine::Mariadb => sh(
            r#"MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb-dump --single-transaction --no-tablespaces -u "$MARIADB_USER" "$MARIADB_DATABASE""#,
        ),
        Engine::Mongodb => sh(&format!(
            r#"{MONGO_CONFIG} && mongodump --quiet --config "$d/c.yaml" --archive --gzip -u "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin --db "$MONGO_INITDB_DATABASE""#
        )),
        // `--rdb -` streams the replication snapshot; redis-cli cannot
        // truncate the 40-byte end-of-transfer mark off a pipe, so `head`
        // drops it. pipefail keeps a failed transfer a failed dump.
        Engine::Redis | Engine::Valkey => sh(&format!(
            r#"set -o pipefail; {REDIS_CLI} && REDISCLI_AUTH="$REDIS_PASSWORD" "$cli" --rdb - 2>/dev/null | head -c -40"#
        )),
    }
}

/// How a dump is restored into a running database (`None`: Redis/Valkey,
/// through the stopped data volume). PostgreSQL restores as the
/// superuser, then gives everything to the app user
/// ([`APP_USER_VARIABLE`], when the database has one) so it owns what the
/// restore created. MongoDB's dump holds one database; it is restored into
/// the target's database (`KUBEIFY_SOURCE_DB` names the dumped one).
#[must_use]
pub fn restore_command(engine: Engine) -> Option<Vec<String>> {
    match engine {
        Engine::Postgres => Some(sh(&format!(
            "set -e\npg_restore --clean --if-exists --no-owner --no-acl -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\"\n\
             if [ -n \"${{{APP_USER_VARIABLE}:-}}\" ]; then\n\
             PGOPTIONS=\"-c {setting}=${APP_USER_VARIABLE}\" exec psql -X -q -v ON_ERROR_STOP=1 -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" <<'KUBEIFY_SQL'\n\
             {sql}KUBEIFY_SQL\nfi",
            setting = crate::dbrole::OWNER_SETTING,
            sql = crate::dbrole::hand_over_to_setting_sql(),
        ))),
        Engine::Mysql => Some(sh(
            r#"MYSQL_PWD="$MYSQL_PASSWORD" exec mysql -u "$MYSQL_USER" "$MYSQL_DATABASE""#,
        )),
        Engine::Mariadb => Some(sh(
            r#"MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb -u "$MARIADB_USER" "$MARIADB_DATABASE""#,
        )),
        Engine::Mongodb => Some(sh(&format!(
            r#"{MONGO_CONFIG} && mongorestore --quiet --config "$d/c.yaml" --archive --gzip --drop -u "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin --nsInclude "$KUBEIFY_SOURCE_DB.*" --nsFrom "$KUBEIFY_SOURCE_DB.*" --nsTo "$MONGO_INITDB_DATABASE.*""#
        ))),
        Engine::Redis | Engine::Valkey => None,
    }
}

/// The backup hook of an engine: the commands backups actually run.
#[must_use]
pub fn backup_hook(engine: Engine) -> BackupHook {
    BackupHook {
        method: match engine {
            Engine::Postgres => "pg_dump",
            Engine::Mysql => "mysqldump",
            Engine::Mariadb => "mariadb-dump",
            Engine::Mongodb => "mongodump",
            Engine::Redis | Engine::Valkey => "redis_rdb",
        },
        dump: dump_command(engine),
        restore: restore_command(engine).unwrap_or_default(),
        content_type: dump_content_type(engine),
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
            auth_database: None,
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
        let vars = variables(Engine::Postgres, "db", &creds(), "adm1n");
        let get = |n: &str| vars.iter().find(|v| v.0 == n).cloned().unwrap();
        assert!(get("POSTGRES_PASSWORD").2 && get("POSTGRES_PASSWORD").3);
        let url = get(URL_VARIABLE);
        assert!(url.2, "secret");
        assert!(!url.3, "not in the database container");
        let r = variables(Engine::Redis, "cache", &creds(), "unused");
        assert!(r.iter().all(|v| v.0 != "DATABASE_USER"));
    }

    /// PostgreSQL and MongoDB: the engine's administrator stays inside the
    /// container; every client credential is the app user's.
    #[test]
    fn clients_get_the_app_user_not_the_administrator() {
        for (engine, admin_vars) in [
            (Engine::Postgres, ["POSTGRES_USER", "POSTGRES_PASSWORD"]),
            (
                Engine::Mongodb,
                ["MONGO_INITDB_ROOT_USERNAME", "MONGO_INITDB_ROOT_PASSWORD"],
            ),
        ] {
            let c = Credentials {
                auth_database: (engine == Engine::Mongodb).then(|| "shop_db".into()),
                ..creds()
            };
            let vars = variables(engine, "db", &c, "adm1n");
            let get = |n: &str| vars.iter().find(|v| v.0 == n).cloned().unwrap();
            assert_eq!(get(admin_vars[0]).1, admin_user(engine).unwrap());
            assert_eq!(get(admin_vars[1]).1, "adm1n");
            assert!(get(admin_vars[1]).2 && get(admin_vars[1]).3);
            assert_eq!(get(APP_USER_VARIABLE).1, "app");
            assert!(get(APP_USER_VARIABLE).3, "the container creates it");
            let pw = get(APP_PASSWORD_VARIABLE);
            assert!(pw.2 && pw.3 && pw.1 == c.password);
            assert_eq!(get("DATABASE_USER").1, "app");
            assert_eq!(get("DATABASE_PASSWORD").1, c.password);
            let url = get(URL_VARIABLE).1;
            assert!(url.contains("://app:") && !url.contains("adm1n"), "{url}");
            // The first start creates the app user (private and public).
            for public in [None, Some(Some(20_001))] {
                let mut s = spec(lookup(engine, None).unwrap(), Limits::default(), public);
                set_public(&mut s, engine, public);
                let script = s.command.unwrap().join(" ");
                assert!(script.contains("/docker-entrypoint-initdb.d/50-kubeify-app-user"));
                assert!(script.contains("KUBEIFY_APP_PASSWORD"), "{script}");
                assert!(!script.contains("adm1n") && !script.contains(&c.password));
                assert!(script.contains("exec docker-entrypoint.sh"), "{script}");
            }
        }
        // MongoDB: the app user authenticates against its own database.
        let c = Credentials {
            auth_database: Some("shop_db".into()),
            ..creds()
        };
        assert!(
            connection_url(Engine::Mongodb, "db", 1, &c).ends_with("/shop_db?authSource=shop_db")
        );
        assert!(POSTGRES_APP_INIT.contains("NOSUPERUSER NOCREATEDB NOCREATEROLE"));
        assert!(MONGO_APP_INIT.contains("role: 'dbOwner', db: appDb"));
    }

    /// The init script runs with the password only in the environment.
    #[test]
    fn postgres_app_init_reads_the_password_from_the_environment() {
        if std::process::Command::new("sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err()
        {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("kubeify-pg-init-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        // A psql stand-in: prints its arguments, then evaluates the
        // backquoted `\set` lines the way psql does (`sh -c`).
        let psql = dir.join("psql");
        std::fs::write(
            &psql,
            "#!/bin/sh\necho \"ARGS: $*\"\nwhile IFS= read -r l; do case \"$l\" in '\\set '*'`'*) v=${l#*\\`}; v=${v%\\`}; echo \"SET ${l#\\set }=$(sh -c \"$v\")\";; *) echo \"SQL $l\";; esac; done\n",
        )
        .unwrap();
        let mut perm = std::fs::metadata(&psql).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
        std::fs::set_permissions(&psql, perm).unwrap();
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(POSTGRES_APP_INIT)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("POSTGRES_USER", "postgres")
            .env("POSTGRES_DB", "shop")
            .env("KUBEIFY_APP_USER", "app")
            .env("KUBEIFY_APP_PASSWORD", "s3cret'pw")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.status.success(), "{text}");
        let args = text.lines().next().unwrap();
        assert!(!args.contains("s3cret"), "{args}");
        assert!(text.contains("s3cret'pw"), "psql reads it: {text}");
        assert!(text.contains("CREATE ROLE :\"app_user\""), "{text}");
        // A database created before app users: nothing runs.
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(POSTGRES_APP_INIT)
            .env_remove("KUBEIFY_APP_USER")
            .output()
            .unwrap();
        assert!(out.status.success() && out.stdout.is_empty());
    }

    /// The API's backup hint is what backups run.
    #[test]
    fn backup_hint_is_the_real_command() {
        for e in Engine::ALL {
            let h = backup_hook(e);
            assert_eq!(h.dump, dump_command(e));
            assert_eq!(h.restore, restore_command(e).unwrap_or_default());
            assert_eq!(h.content_type, dump_content_type(e));
        }
        let pg = restore_command(Engine::Postgres).unwrap();
        assert!(
            pg[2].contains("PGOPTIONS=\"-c kubeify.owner=$KUBEIFY_APP_USER\""),
            "{}",
            pg[2]
        );
        assert!(pg[2].contains("pg_restore --clean"), "{}", pg[2]);
    }

    #[test]
    fn specs_validate() {
        for v in CATALOGUE {
            let s = spec(v, Limits::default(), None);
            let errs = s.validate(crate::deploy::spec::ResourceKind::Service, "spec");
            assert!(errs.is_empty(), "{}: {errs:?}", v.image);
            assert!(s.ports[0].publish.is_none(), "private by default");
            assert!(!tls_enabled(&s));
            let p = spec(v, Limits::default(), Some(None));
            let errs = p.validate(crate::deploy::spec::ResourceKind::Database, "spec");
            assert!(errs.is_empty(), "{}: {errs:?}", v.image);
            let published: Vec<u16> = p
                .ports
                .iter()
                .filter(|x| x.publish.is_some())
                .map(|x| x.container_port)
                .collect();
            assert_eq!(published, vec![v.engine.public_port()], "{}", v.image);
            assert!(tls_enabled(&p));
        }
        assert_eq!(database_name("my-app"), "my_app");
        assert_eq!(backup_hook(Engine::Postgres).method, "pg_dump");
    }

    /// Public access turns TLS on (and off again) without touching what
    /// the settings own; the key is a secret file, the internal port stays
    /// unpublished for Redis/Valkey (their public listener is TLS-only).
    #[test]
    fn public_access_serves_tls() {
        for e in Engine::ALL {
            let v = lookup(e, None).unwrap();
            let mut s = spec(
                v,
                Limits {
                    cpu_millicores: Some(500),
                    memory_mb: Some(256),
                    pids: None,
                },
                None,
            );
            s.storage_mb = Some(2048);
            set_public(&mut s, e, Some(Some(20_001)));
            assert_eq!(s.limits.memory_mb, Some(256));
            assert_eq!(s.storage_mb, Some(2048));
            let key = s.files.iter().find(|f| f.path == TLS_KEY_PATH).unwrap();
            assert!(key.secret && key.effective_mode() == 0o400);
            for p in [TLS_CERT_PATH, TLS_CA_PATH] {
                let f = s.files.iter().find(|f| f.path == p).unwrap();
                assert!(!f.secret, "{p}");
            }
            let script = s.command.clone().unwrap().join(" ");
            assert!(script.contains(TLS_CERT_PATH), "{e:?}: {script}");
            let internal = s
                .ports
                .iter()
                .find(|p| p.container_port == e.port())
                .unwrap();
            if e.public_tls_required() {
                assert!(internal.publish.is_none(), "{e:?}");
                assert!(script.contains("tls-port 6380"), "{script}");
                assert!(script.contains("port 6379"), "{script}");
            } else {
                assert_eq!(internal.publish.as_ref().unwrap().host_port, Some(20_001));
                assert!(script.contains("exec docker-entrypoint.sh"), "{script}");
                assert!(script.contains("chown -R"), "{script}");
            }
            assert_eq!(
                s.ports
                    .iter()
                    .find(|p| p.container_port == e.public_port())
                    .and_then(|p| p.publish.as_ref())
                    .and_then(|p| p.host_port),
                Some(20_001)
            );
            // Private again: no TLS, nothing published, the base command.
            set_public(&mut s, e, None);
            assert!(!tls_enabled(&s));
            assert!(s.files.is_empty());
            assert!(s.ports.iter().all(|p| p.publish.is_none()));
            assert_eq!(s, {
                let mut b = spec(v, s.limits, None);
                b.storage_mb = Some(2048);
                b
            });
        }
    }

    #[test]
    fn public_urls_require_verified_tls() {
        let c = creds();
        assert_eq!(
            public_connection_url(Engine::Postgres, "203.0.113.5", 20001, &c),
            "postgresql://app:p%40ss%20w%2Frd@203.0.113.5:20001/shop_db?sslmode=verify-full"
        );
        assert!(
            public_connection_url(Engine::Mysql, "h", 1, &c).ends_with("?ssl-mode=VERIFY_IDENTITY")
        );
        assert!(
            public_connection_url(Engine::Mongodb, "h", 1, &c)
                .ends_with("?authSource=admin&tls=true")
        );
        assert!(public_connection_url(Engine::Valkey, "h", 1, &c).starts_with("rediss://"));
        let m = masked_public_url(Engine::Redis, "h", 1, &c);
        assert_eq!(m, "rediss://default:****@h:1/0");
    }

    #[test]
    fn public_urls_for_a_publicly_trusted_certificate() {
        let c = creds();
        assert_eq!(
            public_url_for(
                Engine::Postgres,
                "db.example.com",
                20001,
                &c,
                TlsRoots::System
            ),
            "postgresql://app:p%40ss%20w%2Frd@db.example.com:20001/shop_db?sslmode=verify-full&sslrootcert=system"
        );
        assert_eq!(
            public_url_for(Engine::Postgres, "h", 1, &c, TlsRoots::Kubeify),
            public_connection_url(Engine::Postgres, "h", 1, &c)
        );
        for e in [
            Engine::Mysql,
            Engine::Mariadb,
            Engine::Mongodb,
            Engine::Redis,
        ] {
            assert_eq!(
                public_url_for(e, "db.example.com", 1, &c, TlsRoots::System),
                public_connection_url(e, "db.example.com", 1, &c),
                "{e:?}"
            );
        }
        let m = masked_public_url_for(Engine::Postgres, "db.example.com", 1, &c, TlsRoots::System);
        assert!(
            m.contains(":****@") && m.ends_with("sslrootcert=system"),
            "{m}"
        );
    }

    /// Every engine but MySQL reloads a renewed certificate live; the
    /// commands refresh the private key copy first and never carry a
    /// password (credentials come from the container's environment).
    #[test]
    fn tls_reload_commands() {
        assert!(tls_reload_command(Engine::Mysql).is_none());
        for e in [
            Engine::Postgres,
            Engine::Mariadb,
            Engine::Mongodb,
            Engine::Redis,
            Engine::Valkey,
        ] {
            let c = tls_reload_command(e).unwrap();
            assert_eq!(&c[..2], &["sh".to_owned(), "-c".to_owned()]);
            let script = &c[2];
            assert!(script.starts_with("set -e; umask 077;"), "{e:?}: {script}");
            assert!(script.contains(TLS_KEY_PATH), "{e:?}: {script}");
            assert!(
                !script.contains("PASSWORD=")
                    || script.contains("REDISCLI_AUTH=\"$REDIS_PASSWORD\""),
                "{script}"
            );
            for arg in ["--password", "-p \"$REDIS", "-p \"$MONGO", "-p\"$"] {
                assert!(!script.contains(arg), "{e:?}: {script}");
            }
        }
        let pg = tls_reload_command(Engine::Postgres).unwrap();
        assert!(pg[2].contains("pg_reload_conf()"), "{}", pg[2]);
        assert!(pg[2].contains("chown postgres:postgres"), "{}", pg[2]);
        let mongo = tls_reload_command(Engine::Mongodb).unwrap();
        assert!(mongo[2].contains("rotateCertificates"), "{}", mongo[2]);
        assert!(
            mongo[2].contains("process.env.MONGO_INITDB_ROOT_PASSWORD"),
            "{}",
            mongo[2]
        );
        // Key and chain in one file, as at start.
        assert!(
            mongo[2].contains(&format!("cat {TLS_CERT_PATH} >>")),
            "{}",
            mongo[2]
        );
        let maria = tls_reload_command(Engine::Mariadb).unwrap();
        assert!(maria[2].contains("FLUSH SSL"), "{}", maria[2]);
        let valkey = tls_reload_command(Engine::Valkey).unwrap();
        assert!(
            valkey[2].contains("valkey-cli -p 6379 CONFIG SET"),
            "{}",
            valkey[2]
        );
        assert!(valkey[2].contains("tls-cert-file"), "{}", valkey[2]);
    }

    /// The Redis/Valkey command still keeps the password off the command
    /// line, with and without TLS.
    #[test]
    fn redis_password_stays_in_the_config_file() {
        for tls in [false, true] {
            let c = command(Engine::Redis, tls).unwrap();
            assert!(c[2].contains("requirepass %s"), "{}", c[2]);
            assert!(
                c[2].contains("exec redis-server /tmp/kubeify.conf"),
                "{}",
                c[2]
            );
            assert_eq!(c[2].contains("tls-port"), tls);
        }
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
