//! The desired control-plane stack for one install.
//!
//! ```text
//!   host :<port>, :443 ──▶ traefik ──(edge net)  (only published ports)
//!                      │            └── server (outbound only: OIDC, mail, ...)
//!                      └──(internal net, no egress)──▶ server :8080 ──▶ postgres :5432
//! ```
//!
//! The server serves the API and the dashboard (the web app's static
//! build, baked into its image). Releases up to 1.1 ran the dashboard as a
//! separate Node.js container (`<prefix>-web`); an upgrade keeps routing
//! the dashboard to it until the new server is ready, then removes it
//! ([`LEGACY_WEB`], `commands::install`).
//!
//! The server is also attached to the edge network, without an alias and
//! without published ports, purely so it can reach the internet (sign-in
//! providers, Resend/SMTP, an external database, later registries and
//! nodes). Traefik reaches it only through the internal network (`server`
//! alias), and requests arriving over the edge network come from an
//! untrusted address, so they cannot spoof `X-Forwarded-For`. Postgres
//! stays internal-only.
//!
//! Every object is named `<prefix>-<name>` and labelled with the instance, so
//! tests can run a throwaway stack beside a real one.
//!
//! The internal network has a known subnet ([`DEFAULT_INTERNAL_SUBNET`] or
//! `--internal-subnet`) and the server trusts `X-Forwarded-For` only from
//! that subnet. Only Kubeify's own containers are attached to it (it has no
//! egress and publishes nothing), so that is effectively "only from
//! Traefik" — not from arbitrary private-range clients.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::docker::{
    ContainerSpec, HealthSpec, LABEL_INSTANCE, LABEL_MANAGED, LABEL_VERSION, MountSpec,
    NetworkSpec, PortSpec, VolumeSpec,
};
use crate::error::Result;
use crate::manifest::{DEP_POSTGRES, DEP_TRAEFIK, IMAGE_SERVER, Manifest};
use crate::secrets;
use crate::traefik;

/// Default name prefix of a real install.
pub const DEFAULT_PREFIX: &str = "kubeify";
/// Default bootstrap dashboard port (D8).
pub const DEFAULT_PORT: u16 = 8443;
/// Default IPv4 subnet of the internal network. Outside Docker's default
/// address pools (172.17–31/16, 192.168/16) so it never collides with
/// networks Docker allocates; override with `--internal-subnet` if it
/// clashes with a LAN route.
pub const DEFAULT_INTERNAL_SUBNET: &str = "10.213.37.0/24";
/// Default IPv4 subnets of the edge network, in order of preference (the
/// first that does not overlap the internal network). Fixed, like the
/// internal subnet, so the server's SSRF guard can refuse it: the edge
/// network reaches Traefik's internal entry points and, through its
/// gateway, the host's services.
pub const DEFAULT_EDGE_SUBNETS: [&str; 4] = [
    "10.213.38.0/24",
    "10.213.39.0/24",
    "10.213.36.0/24",
    "10.214.38.0/24",
];

/// The default edge subnet for an internal subnet: the first of
/// [`DEFAULT_EDGE_SUBNETS`] that does not overlap it.
#[must_use]
pub fn default_edge_subnet(internal: &str) -> String {
    let internal: Option<ipnet::Ipv4Net> = internal.parse().ok();
    DEFAULT_EDGE_SUBNETS
        .iter()
        .find(|c| {
            let c: Option<ipnet::Ipv4Net> = c.parse().ok();
            match (c, internal) {
                (Some(c), Some(i)) => !c.contains(&i.network()) && !i.contains(&c.network()),
                _ => true,
            }
        })
        .copied()
        .unwrap_or(DEFAULT_EDGE_SUBNETS[0])
        .to_owned()
}
/// uid/gid of `postgres` in the Alpine Postgres image.
pub const POSTGRES_UID: u32 = 70;
/// uid/gid of the distroless `nonroot` user (server, traefik).
pub const NONROOT_UID: u32 = 65532;

/// Component names (container label values, stack order).
pub const COMPONENTS: [&str; 3] = ["postgres", "server", "traefik"];

/// The dashboard container of releases up to 1.1 (Next.js on Node.js).
/// Since then the server serves the dashboard; an upgrade removes it once
/// the new server answers (the release's `web` image is no longer used).
pub const LEGACY_WEB: &str = "web";

/// Database name, and the bundled Postgres's bootstrap superuser
/// (`POSTGRES_USER`): only the installer uses it.
const DB_NAME: &str = "kubeify";
/// The non-superuser role `kubeify-server` logs in as (owner of the
/// database and everything in it; [`kubeify_core::dbrole`]).
pub const SERVER_ROLE: &str = kubeify_core::dbrole::SERVER_ROLE;
/// File holding [`SERVER_ROLE`]'s password, in both the Postgres secrets
/// directory (uid 70, read by [`SERVER_ROLE_SQL_FILE`]) and the server
/// secrets directory (uid 65532).
pub const SERVER_ROLE_PASSWORD_FILE: &str = "server-role-password";
/// psql script in the Postgres secrets directory that creates
/// [`SERVER_ROLE`] and hands it the database ([`server_role_script`]).
pub const SERVER_ROLE_SQL_FILE: &str = "server-role.sql";
/// The server secrets file of installs before [`SERVER_ROLE`]: a copy of
/// the superuser password. Removed once the server runs as the role.
pub const LEGACY_SERVER_DB_PASSWORD_FILE: &str = "database-password";
/// Where secret files are mounted in containers.
pub const SECRETS_MOUNT: &str = "/run/secrets/kubeify";

/// Pinned image references (`repo@sha256:...`), after any registry rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Images {
    /// Bundled Postgres.
    pub postgres: String,
    /// kubeify-server (API and dashboard).
    pub server: String,
    /// Traefik.
    pub traefik: String,
}

impl Images {
    /// Reads the pinned images from a verified manifest, optionally via a
    /// registry mirror.
    pub fn from_manifest(m: &Manifest, registry: Option<&str>) -> Result<Self> {
        let pin = |r: &crate::manifest::ImageRef| match registry {
            Some(mirror) => r.with_registry(mirror).pinned(),
            None => r.pinned(),
        };
        Ok(Self {
            postgres: pin(m.dependency(DEP_POSTGRES)?),
            server: pin(m.image(IMAGE_SERVER)?),
            traefik: pin(m.dependency(DEP_TRAEFIK)?),
        })
    }
}

/// Paths under the state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// State directory (`/etc/kubeify`).
    pub base: PathBuf,
}

impl Layout {
    /// Layout rooted at `base`.
    #[must_use]
    pub fn new(base: &Path) -> Self {
        Self {
            base: base.to_path_buf(),
        }
    }
    /// `install.json`.
    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.base.join("install.json")
    }
    /// Copy of the installed, verified manifest.
    #[must_use]
    pub fn release_dir(&self) -> PathBuf {
        self.base.join("release")
    }
    /// Postgres-readable secrets (owned by uid 70).
    #[must_use]
    pub fn postgres_secrets(&self) -> PathBuf {
        self.base.join("secrets/postgres")
    }
    /// Server-readable secrets (owned by uid 65532).
    #[must_use]
    pub fn server_secrets(&self) -> PathBuf {
        self.base.join("secrets/server")
    }
    /// Traefik config root (owned by uid 65532).
    #[must_use]
    pub fn traefik_dir(&self) -> PathBuf {
        self.base.join("traefik")
    }
}

/// Where the control plane's database lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DatabaseMode {
    /// The bundled Postgres container (default).
    #[default]
    Bundled,
    /// An external server; its URL is in the server secrets directory
    /// (`database-url`).
    External,
}

/// File name of the external database URL in the server secrets directory.
pub const DATABASE_URL_FILE: &str = "database-url";

/// Install-specific settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackConfig {
    /// Name prefix (`kubeify`).
    pub prefix: String,
    /// Host files.
    pub layout: Layout,
    /// Address the bootstrap port is published on.
    pub bind: IpAddr,
    /// Bootstrap port on the host.
    pub port: u16,
    /// Dashboard URL (also the server's public base URL).
    pub public_url: String,
    /// Release version (label only).
    pub version: String,
    /// IPv4 CIDR of the internal network (the only trusted proxy range).
    pub internal_subnet: String,
    /// IPv4 CIDR of the edge network (refused by the server's SSRF guard).
    pub edge_subnet: String,
    /// Bundled or external database.
    pub database: DatabaseMode,
    /// Host port of Traefik's `websecure` entrypoint (agent join endpoint;
    /// 443 by default; 0 = not published, agents join via the bootstrap
    /// port).
    pub join_port: u16,
    /// `host:port` agents dial to enroll (embedded in join tokens).
    pub join_address: String,
    /// Private mesh settings.
    pub mesh: StackMesh,
    /// Server `jobs.classes` entries (empty: built-in sizes).
    pub jobs_classes: Vec<String>,
    /// Server `jobs.class_kinds` entries.
    pub jobs_class_kinds: Vec<String>,
    /// The master key is wrapped by Vault/OpenBao Transit (no key file).
    pub vault_transit: Option<crate::kms::VaultTransitState>,
    /// External database: the operator accepted a URL that may connect in
    /// plaintext to a public host (`database.allow_insecure_tls`).
    pub database_allow_insecure_tls: bool,
}

/// Mesh part of the stack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StackMesh {
    /// Provider (`--mesh`).
    pub provider: crate::preflight::Mesh,
    /// Overlay CIDR (WireGuard; `--mesh-cidr`).
    pub cidr: String,
    /// WireGuard UDP port (`--mesh-port`; `None`: the default).
    pub listen_port: Option<u16>,
    /// This host's mesh address once its agent joined the mesh: Traefik
    /// publishes the agent control endpoint there (and only there).
    pub address: Option<String>,
    /// Headscale login server (`--headscale-url`).
    pub tailscale_login_server: Option<String>,
    /// A Tailscale auth key file exists in the server secrets directory.
    pub tailscale_auth_key: bool,
}

/// File name of the Tailscale auth key in the server secrets directory.
pub const TAILSCALE_AUTH_KEY_FILE: &str = "tailscale-auth-key";

/// Everything to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    /// Instance label value (= prefix).
    pub instance: String,
    /// Networks.
    pub networks: Vec<NetworkSpec>,
    /// Volumes (never removed by repair/upgrade).
    pub volumes: Vec<VolumeSpec>,
    /// Containers, in start order.
    pub containers: Vec<ContainerSpec>,
}

/// Object names for an instance.
#[derive(Debug, Clone)]
pub struct Names {
    prefix: String,
}

impl Names {
    /// Names for `prefix`.
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
        }
    }
    /// `<prefix>-<component>`.
    #[must_use]
    pub fn container(&self, component: &str) -> String {
        format!("{}-{component}", self.prefix)
    }
    /// Internal network (no egress).
    #[must_use]
    pub fn internal_network(&self) -> String {
        format!("{}-internal", self.prefix)
    }
    /// Edge network (Traefik, and the server for outbound traffic).
    #[must_use]
    pub fn edge_network(&self) -> String {
        format!("{}-edge", self.prefix)
    }
    /// Postgres data volume.
    #[must_use]
    pub fn postgres_volume(&self) -> String {
        format!("{}-postgres-data", self.prefix)
    }
    /// Server data volume.
    #[must_use]
    pub fn server_volume(&self) -> String {
        format!("{}-server-data", self.prefix)
    }
}

/// Labels common to every object of an instance.
#[must_use]
pub fn base_labels(instance: &str, version: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED.to_owned(), "true".to_owned()),
        (LABEL_INSTANCE.to_owned(), instance.to_owned()),
        (LABEL_VERSION.to_owned(), version.to_owned()),
    ])
}

fn object_labels(instance: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED.to_owned(), "true".to_owned()),
        (LABEL_INSTANCE.to_owned(), instance.to_owned()),
    ])
}

fn bind(source: PathBuf, target: &str) -> MountSpec {
    MountSpec::Bind {
        source: source.to_string_lossy().into_owned(),
        target: target.to_owned(),
        read_only: true,
    }
}

fn tmpfs(paths: &[&str], uid: Option<u32>) -> BTreeMap<String, String> {
    let owner = uid.map(|u| format!(",uid={u},gid={u}")).unwrap_or_default();
    paths
        .iter()
        .map(|p| {
            (
                (*p).to_owned(),
                format!("rw,noexec,nosuid,size=64m,mode=0700{owner}"),
            )
        })
        .collect()
}

/// The bundled Postgres container.
#[must_use]
pub fn postgres_container(cfg: &StackConfig, image: &str) -> ContainerSpec {
    let n = Names::new(&cfg.prefix);
    ContainerSpec {
        name: n.container("postgres"),
        component: "postgres".into(),
        image: image.into(),
        cmd: None,
        env: vec![
            format!("POSTGRES_DB={DB_NAME}"),
            format!("POSTGRES_PASSWORD_FILE={SECRETS_MOUNT}/password"),
            format!("POSTGRES_USER={DB_NAME}"),
        ],
        user: None,
        networks: vec![(n.internal_network(), vec!["postgres".into()])],
        mounts: vec![
            MountSpec::Volume {
                name: n.postgres_volume(),
                target: "/var/lib/postgresql/data".into(),
                read_only: false,
            },
            bind(cfg.layout.postgres_secrets(), SECRETS_MOUNT),
        ],
        ports: vec![],
        health: Some(HealthSpec {
            test: [
                "CMD",
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                DB_NAME,
                "-d",
                DB_NAME,
            ]
            .map(String::from)
            .to_vec(),
            interval_s: 5,
            timeout_s: 5,
            start_period_s: 60,
            retries: 6,
        }),
        read_only: false,
        tmpfs: BTreeMap::new(),
        cap_add: None,
        labels: base_labels(&cfg.prefix, &cfg.version),
        ready_timeout_s: 180,
    }
}

/// The psql script (run as the bootstrap superuser inside the Postgres
/// container) that creates [`SERVER_ROLE`] without superuser rights, makes
/// it the owner of the database and every object in it, and sets its
/// password from [`SERVER_ROLE_PASSWORD_FILE`] (read by psql itself, so the
/// password never appears in an argument). Idempotent.
#[must_use]
pub fn server_role_script() -> String {
    format!(
        "\\set ON_ERROR_STOP on\n\\set QUIET on\nBEGIN;\n{}\\set pw `cat {SECRETS_MOUNT}/{SERVER_ROLE_PASSWORD_FILE}`\n\
         ALTER ROLE {SERVER_ROLE} PASSWORD :'pw';\n\\unset pw\nCOMMIT;\n",
        kubeify_core::dbrole::take_ownership_sql(SERVER_ROLE, DB_NAME)
    )
}

/// The command that runs [`server_role_script`] in the Postgres container.
#[must_use]
pub fn server_role_argv() -> Vec<String> {
    [
        "psql",
        "-X",
        "-q",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        DB_NAME,
        "-d",
        DB_NAME,
        "-f",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain([format!("{SECRETS_MOUNT}/{SERVER_ROLE_SQL_FILE}")])
    .collect()
}

/// Creates or repairs [`SERVER_ROLE`] in the running bundled Postgres
/// (`<prefix>-postgres`) before the server starts.
pub async fn ensure_server_role(docker: &dyn crate::docker::DockerApi, prefix: &str) -> Result<()> {
    let container = Names::new(prefix).container("postgres");
    let out = docker.exec(&container, &server_role_argv()).await?;
    if out.exit_code != 0 {
        return Err(crate::error::Error::Conflict(format!(
            "setting up the database role {SERVER_ROLE} failed (exit {}): {}",
            out.exit_code,
            out.stderr.trim()
        )));
    }
    Ok(())
}

/// The control-plane API container.
#[must_use]
pub fn server_container(cfg: &StackConfig, image: &str) -> ContainerSpec {
    let n = Names::new(&cfg.prefix);
    let mut env = vec![
        // Only reachable on the internal Docker network (D7/D8); Traefik is
        // the sole entry point.
        "KUBEIFY_SERVER_LISTEN=0.0.0.0:8080".to_owned(),
        "KUBEIFY_SERVER_ALLOW_PUBLIC_BIND=true".to_owned(),
        format!("KUBEIFY_SERVER_PUBLIC_BASE_URL={}", cfg.public_url),
        "KUBEIFY_SERVER_DATA_DIR=/var/lib/kubeify".to_owned(),
        // Only Traefik (on the internal network) may set X-Forwarded-For.
        format!(
            "KUBEIFY_SERVER_RATE_LIMIT_TRUSTED_PROXIES={}",
            cfg.internal_subnet
        ),
        "KUBEIFY_LOG_FORMAT=json".to_owned(),
        // Secrets as files, never as values (crate::secrets).
        // Agent endpoints (D7), reached only through Traefik's TLS
        // passthrough on the internal network, which prepends PROXY v2.
        format!(
            "KUBEIFY_AGENT_ENROLL_LISTEN=0.0.0.0:{}",
            traefik::ENROLL_PORT
        ),
        format!(
            "KUBEIFY_AGENT_CONTROL_LISTEN=0.0.0.0:{}",
            traefik::CONTROL_PORT
        ),
        format!("KUBEIFY_AGENT_PROXY_PROTOCOL_FROM={}", cfg.internal_subnet),
        format!("KUBEIFY_AGENT_JOIN_ADDRESS={}", cfg.join_address),
        // The private mesh (D7). The overlay must not overlap the internal
        // network.
        format!("KUBEIFY_AGENT_MESH_PROVIDER={}", cfg.mesh.provider.as_str()),
        // The overlay must not overlap the stack's networks, and the SSRF
        // guard refuses them (user-supplied hosts never reach Kubeify's own
        // containers or, through a bridge gateway, the host).
        format!(
            "KUBEIFY_AGENT_MESH_AVOID_CIDRS={},{}",
            cfg.internal_subnet, cfg.edge_subnet
        ),
        format!(
            "{}={}",
            secrets::SETUP_TOKEN_HASH_ENV,
            secrets::SETUP_TOKEN_HASH_PATH
        ),
    ];
    // The master key: a key file, or wrapped by Vault Transit (crate::kms;
    // no key file, Vault credentials in the server secrets directory).
    match &cfg.vault_transit {
        None => env.push(format!(
            "{}={}",
            secrets::MASTER_KEY_ENV,
            secrets::MASTER_KEY_MOUNT
        )),
        Some(v) => env.extend(crate::kms::server_env(v)),
    }
    match cfg.mesh.provider {
        crate::preflight::Mesh::Wireguard => {
            if !cfg.mesh.cidr.is_empty() {
                env.push(format!("KUBEIFY_AGENT_MESH_CIDR={}", cfg.mesh.cidr));
            }
            if let Some(p) = cfg.mesh.listen_port {
                env.push(format!("KUBEIFY_AGENT_MESH_LISTEN_PORT={p}"));
            }
            // Relay for NAT'd nodes, reached through Traefik by SNI.
            env.push(format!(
                "KUBEIFY_AGENT_RELAY_LISTEN=0.0.0.0:{}",
                traefik::RELAY_PORT
            ));
        }
        crate::preflight::Mesh::Tailscale => {
            if let Some(u) = &cfg.mesh.tailscale_login_server {
                env.push(format!("KUBEIFY_AGENT_MESH_TAILSCALE_LOGIN_SERVER={u}"));
            }
            if cfg.mesh.tailscale_auth_key {
                env.push(format!(
                    "KUBEIFY_AGENT_MESH_TAILSCALE_AUTH_KEY_FILE={SECRETS_MOUNT}/{TAILSCALE_AUTH_KEY_FILE}"
                ));
            }
        }
    }
    // Job class sizes (`--jobs-class`, `--jobs-class-kind`), validated by
    // the installer; the server reads comma-separated lists.
    if !cfg.jobs_classes.is_empty() {
        env.push(format!(
            "KUBEIFY_JOBS_CLASSES={}",
            cfg.jobs_classes.join(",")
        ));
    }
    if !cfg.jobs_class_kinds.is_empty() {
        env.push(format!(
            "KUBEIFY_JOBS_CLASS_KINDS={}",
            cfg.jobs_class_kinds.join(",")
        ));
    }
    // The internal network has no egress; the edge network does. The server
    // needs it in every mode (OIDC/OAuth providers, Resend, SMTP, an
    // external database). No alias there, no published ports.
    let networks = vec![
        (n.internal_network(), vec!["server".into()]),
        (n.edge_network(), vec![]),
    ];
    match cfg.database {
        // Not the superuser: the server owns its database and nothing more
        // (`ensure_server_role` runs before the server starts).
        DatabaseMode::Bundled => env.extend([
            "KUBEIFY_DATABASE_HOST=postgres".to_owned(),
            "KUBEIFY_DATABASE_PORT=5432".to_owned(),
            format!("KUBEIFY_DATABASE_USER={SERVER_ROLE}"),
            format!("KUBEIFY_DATABASE_NAME={DB_NAME}"),
            format!("KUBEIFY_DATABASE_PASSWORD_FILE={SECRETS_MOUNT}/{SERVER_ROLE_PASSWORD_FILE}"),
            "KUBEIFY_DATABASE_SSLMODE=disable".to_owned(),
        ]),
        DatabaseMode::External => {
            env.push(format!(
                "KUBEIFY_DATABASE_URL_FILE={SECRETS_MOUNT}/{DATABASE_URL_FILE}"
            ));
            if cfg.database_allow_insecure_tls {
                env.push("KUBEIFY_DATABASE_ALLOW_INSECURE_TLS=true".to_owned());
            }
        }
    }
    env.sort();
    ContainerSpec {
        name: n.container("server"),
        component: "server".into(),
        image: image.into(),
        cmd: Some(vec!["serve".into()]),
        env,
        user: Some(format!("{NONROOT_UID}:{NONROOT_UID}")),
        networks,
        mounts: [
            MountSpec::Volume {
                name: n.server_volume(),
                target: "/var/lib/kubeify".into(),
                read_only: false,
            },
            bind(cfg.layout.server_secrets(), SECRETS_MOUNT),
        ]
        .into_iter()
        .chain(cfg.vault_transit.is_none().then(|| {
            bind(
                secrets::master_key_path(&cfg.layout),
                secrets::MASTER_KEY_MOUNT,
            )
        }))
        .collect(),
        ports: vec![],
        // `kubeify-server healthcheck` probes its own /readyz (database
        // reachable, migrations applied), so the rollout waits for a server
        // that can actually serve before starting Traefik. The long
        // start period covers first-boot migrations; the end-to-end check
        // through Traefik still runs after the rollout.
        health: Some(HealthSpec {
            test: ["CMD", "/usr/local/bin/kubeify-server", "healthcheck"]
                .map(String::from)
                .to_vec(),
            interval_s: 10,
            timeout_s: 5,
            start_period_s: 240,
            retries: 3,
        }),
        read_only: true,
        tmpfs: tmpfs(&["/tmp"], Some(NONROOT_UID)),
        cap_add: Some(vec![]),
        labels: base_labels(&cfg.prefix, &cfg.version),
        ready_timeout_s: 300,
    }
}

/// The Traefik container: the only one publishing a host port.
#[must_use]
pub fn traefik_container(cfg: &StackConfig, image: &str) -> ContainerSpec {
    let n = Names::new(&cfg.prefix);
    let config = format!("--configFile={}/traefik.yml", traefik::CONFIG_DIR);
    ContainerSpec {
        name: n.container("traefik"),
        component: "traefik".into(),
        image: image.into(),
        cmd: Some(vec![config.clone()]),
        env: vec![],
        user: Some(format!("{NONROOT_UID}:{NONROOT_UID}")),
        networks: vec![
            (n.edge_network(), vec![]),
            (n.internal_network(), vec!["traefik".into()]),
        ],
        mounts: vec![bind(cfg.layout.traefik_dir(), traefik::CONFIG_DIR)],
        ports: traefik_ports(cfg),
        health: Some(HealthSpec {
            test: vec!["CMD".into(), "traefik".into(), "healthcheck".into(), config],
            interval_s: 5,
            timeout_s: 5,
            start_period_s: 10,
            retries: 6,
        }),
        read_only: true,
        tmpfs: tmpfs(&["/tmp"], Some(NONROOT_UID)),
        cap_add: Some(vec![]),
        labels: base_labels(&cfg.prefix, &cfg.version),
        ready_timeout_s: 120,
    }
}

fn traefik_ports(cfg: &StackConfig) -> Vec<PortSpec> {
    let mut ports = vec![PortSpec {
        container: traefik::BOOTSTRAP_PORT,
        host: cfg.port,
        host_ip: cfg.bind.to_string(),
    }];
    if cfg.join_port != 0 && cfg.join_port != cfg.port {
        ports.push(PortSpec {
            container: traefik::WEBSECURE_PORT,
            host: cfg.join_port,
            host_ip: cfg.bind.to_string(),
        });
    }
    // The agent control endpoint, only on this host's mesh address (D7).
    if let Some(addr) = &cfg.mesh.address {
        ports.push(PortSpec {
            container: traefik::MESH_PORT,
            host: kubeify_core::mesh::MESH_CONTROL_PORT,
            host_ip: addr.clone(),
        });
    }
    ports
}

/// The server on the internal network.
pub const SERVER_UPSTREAM: &str = "http://server:8080";

/// Traefik upstreams on the internal network: the server for the API and
/// the dashboard.
#[must_use]
pub fn upstreams() -> traefik::Upstreams {
    traefik::Upstreams {
        server: SERVER_UPSTREAM.into(),
        web: SERVER_UPSTREAM.into(),
    }
}

/// Upstreams while an upgrade from a release with the [`LEGACY_WEB`]
/// container runs: the dashboard stays on that container until the new
/// server is ready to serve it.
#[must_use]
pub fn legacy_upstreams() -> traefik::Upstreams {
    traefik::Upstreams {
        server: SERVER_UPSTREAM.into(),
        web: "http://web:3000".into(),
    }
}

/// The two networks.
#[must_use]
pub fn networks(cfg: &StackConfig) -> Vec<NetworkSpec> {
    let n = Names::new(&cfg.prefix);
    vec![
        NetworkSpec {
            name: n.internal_network(),
            internal: true,
            subnet: Some(cfg.internal_subnet.clone()),
            labels: object_labels(&cfg.prefix),
        },
        NetworkSpec {
            name: n.edge_network(),
            internal: false,
            subnet: Some(cfg.edge_subnet.clone()),
            labels: object_labels(&cfg.prefix),
        },
    ]
}

/// Names of the two networks.
#[must_use]
pub fn network_names(prefix: &str) -> Vec<String> {
    let n = Names::new(prefix);
    vec![n.internal_network(), n.edge_network()]
}

/// The full stack.
#[must_use]
pub fn build(cfg: &StackConfig, images: &Images) -> Stack {
    let n = Names::new(&cfg.prefix);
    let bundled = cfg.database == DatabaseMode::Bundled;
    let mut volumes = Vec::new();
    let mut containers = Vec::new();
    if bundled {
        volumes.push(n.postgres_volume());
        containers.push(postgres_container(cfg, &images.postgres));
    }
    volumes.push(n.server_volume());
    containers.extend([
        server_container(cfg, &images.server),
        traefik_container(cfg, &images.traefik),
    ]);
    Stack {
        instance: cfg.prefix.clone(),
        networks: networks(cfg),
        volumes: volumes
            .into_iter()
            .map(|name| VolumeSpec {
                name,
                labels: object_labels(&cfg.prefix),
            })
            .collect(),
        containers,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn config(prefix: &str) -> StackConfig {
        StackConfig {
            prefix: prefix.into(),
            layout: Layout::new(Path::new("/etc/kubeify")),
            bind: "0.0.0.0".parse().unwrap(),
            port: 8443,
            public_url: "https://203.0.113.7:8443".into(),
            version: "1.0.0".into(),
            internal_subnet: DEFAULT_INTERNAL_SUBNET.into(),
            edge_subnet: DEFAULT_EDGE_SUBNETS[0].into(),
            database: DatabaseMode::Bundled,
            join_port: 443,
            join_address: "203.0.113.7:443".into(),
            mesh: StackMesh {
                provider: crate::preflight::Mesh::Wireguard,
                cidr: kubeify_core::mesh::DEFAULT_OVERLAY_CIDR.into(),
                ..StackMesh::default()
            },
            jobs_classes: Vec::new(),
            jobs_class_kinds: Vec::new(),
            vault_transit: None,
            database_allow_insecure_tls: false,
        }
    }

    #[test]
    fn mesh_endpoint_is_published_only_on_the_mesh_address() {
        let mut cfg = config("kubeify");
        let s = build(&cfg, &images());
        let t = s
            .containers
            .iter()
            .find(|c| c.component == "traefik")
            .unwrap();
        assert!(t.ports.iter().all(|p| p.container != traefik::MESH_PORT));
        let srv = s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        assert!(
            srv.env
                .contains(&"KUBEIFY_AGENT_MESH_PROVIDER=wireguard".to_owned())
        );
        assert!(
            srv.env
                .contains(&"KUBEIFY_AGENT_MESH_CIDR=10.213.128.0/17".to_owned())
        );
        assert!(srv.env.contains(&format!(
            "KUBEIFY_AGENT_MESH_AVOID_CIDRS={DEFAULT_INTERNAL_SUBNET},{}",
            DEFAULT_EDGE_SUBNETS[0]
        )));
        assert!(
            srv.env
                .contains(&"KUBEIFY_AGENT_RELAY_LISTEN=0.0.0.0:8446".to_owned())
        );
        assert!(
            !srv.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_AGENT_MESH_LISTEN_PORT="))
        );
        cfg.mesh.listen_port = Some(51999);
        let with_port = build(&cfg, &images());
        let srv = with_port
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        assert!(
            srv.env
                .contains(&"KUBEIFY_AGENT_MESH_LISTEN_PORT=51999".to_owned())
        );
        cfg.mesh.listen_port = None;
        cfg.mesh.address = Some("10.213.128.1".into());
        let s = build(&cfg, &images());
        let t = s
            .containers
            .iter()
            .find(|c| c.component == "traefik")
            .unwrap();
        let m = t
            .ports
            .iter()
            .find(|p| p.container == traefik::MESH_PORT)
            .unwrap();
        assert_eq!((m.host, m.host_ip.as_str()), (8445, "10.213.128.1"));
        // Tailscale: no relay, the auth key by file.
        cfg.mesh.provider = crate::preflight::Mesh::Tailscale;
        cfg.mesh.tailscale_auth_key = true;
        let s = build(&cfg, &images());
        let srv = s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        assert!(
            !srv.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_AGENT_RELAY_LISTEN"))
        );
        assert!(
            srv.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_AGENT_MESH_TAILSCALE_AUTH_KEY_FILE="))
        );
    }

    pub(crate) fn images() -> Images {
        Images {
            postgres: "docker.io/library/postgres@sha256:aa".into(),
            server: "ghcr.io/elitaxis/kubeify-server@sha256:bb".into(),
            traefik: "docker.io/library/traefik@sha256:dd".into(),
        }
    }

    #[test]
    fn only_traefik_publishes_ports() {
        let s = build(&config("kubeify"), &images());
        let published: Vec<_> = s
            .containers
            .iter()
            .filter(|c| !c.ports.is_empty())
            .collect();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].name, "kubeify-traefik");
        assert_eq!(published[0].ports[0].host, 8443);
        assert_eq!(published[0].ports[1].host, 443);
        assert_eq!(published[0].ports[1].container, traefik::WEBSECURE_PORT);
        let mut no_join = config("kubeify");
        no_join.join_port = 0;
        let s = build(&no_join, &images());
        let t = s
            .containers
            .iter()
            .find(|c| c.component == "traefik")
            .unwrap();
        assert_eq!(t.ports.len(), 1);
        assert!(!published[0].mounts.iter().any(|m| matches!(m,
            MountSpec::Bind { source, .. } if source.contains("docker.sock"))));
    }

    #[test]
    fn the_server_serves_the_dashboard_except_while_the_old_container_is_replaced() {
        let s = build(&config("kubeify"), &images());
        assert!(s.containers.iter().all(|c| c.component != LEGACY_WEB));
        let y = traefik::bootstrap_routes(&upstreams());
        assert!(!y.contains("web:3000"), "{y}");
        assert_eq!(y.matches("url: \"http://server:8080\"").count(), 2, "{y}");
        // The service keeps its name: the control plane's routing file
        // (panel domain) refers to `kubeify-web`.
        assert!(y.contains("    kubeify-web:\n      loadBalancer:"), "{y}");
        assert!(y.contains("service: kubeify-web"), "{y}");
        let legacy = traefik::bootstrap_routes(&legacy_upstreams());
        assert!(legacy.contains("url: \"http://web:3000\""), "{legacy}");
        assert_eq!(
            Names::new("kubeify").container(LEGACY_WEB),
            "kubeify-web",
            "the container releases up to 1.1 created"
        );
    }

    #[test]
    fn internal_network_has_no_egress_and_holds_backends() {
        let s = build(&config("kubeify"), &images());
        assert!(
            s.networks
                .iter()
                .any(|n| n.name == "kubeify-internal" && n.internal)
        );
        assert!(
            s.networks
                .iter()
                .any(|n| n.name == "kubeify-edge" && !n.internal)
        );
        for c in &s.containers {
            let nets: Vec<&str> = c.networks.iter().map(|(n, _)| n.as_str()).collect();
            match c.component.as_str() {
                // Postgres never leaves the internal network.
                "postgres" => assert_eq!(nets, ["kubeify-internal"], "{}", c.name),
                "traefik" => assert_eq!(nets, ["kubeify-edge", "kubeify-internal"]),
                "server" => {
                    // Reachable by Traefik only through the internal
                    // network ("server" alias)...
                    assert_eq!(
                        c.networks[0],
                        ("kubeify-internal".to_owned(), vec!["server".to_owned()])
                    );
                    // ...and on the edge network only for egress: no alias,
                    // no published ports.
                    assert_eq!(c.networks[1], ("kubeify-edge".to_owned(), vec![]));
                    assert!(c.ports.is_empty());
                }
                other => panic!("unexpected component {other}"),
            }
        }
    }

    #[test]
    fn server_has_egress_with_the_bundled_database_too() {
        // Sign-in providers, Resend and SMTP must be reachable in the
        // default install (bundled Postgres).
        let cfg = config("k");
        assert_eq!(cfg.database, DatabaseMode::Bundled);
        let s = build(&cfg, &images());
        let egress: Vec<&str> = s
            .networks
            .iter()
            .filter(|n| !n.internal)
            .map(|n| n.name.as_str())
            .collect();
        let server = s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        assert!(
            server
                .networks
                .iter()
                .any(|(n, _)| egress.contains(&n.as_str()))
        );
        let postgres = s
            .containers
            .iter()
            .find(|c| c.component == "postgres")
            .unwrap();
        assert!(
            !postgres
                .networks
                .iter()
                .any(|(n, _)| egress.contains(&n.as_str()))
        );
    }

    #[test]
    fn images_from_manifest_with_mirror() {
        let m = crate::manifest::tests::sample("1.0.0");
        let i = Images::from_manifest(&m, Some("mirror.local")).unwrap();
        assert!(
            i.server
                .starts_with("mirror.local/elitaxis/kubeify-server@sha256:")
        );
        assert!(
            i.postgres
                .starts_with("mirror.local/library/postgres@sha256:")
        );
        let i = Images::from_manifest(&m, None).unwrap();
        assert!(i.traefik.starts_with("docker.io/library/traefik@sha256:"));
    }

    #[test]
    fn server_gets_job_classes_only_when_set() {
        let mut cfg = config("kubeify");
        let env = server_container(&cfg, "img").env;
        assert!(!env.iter().any(|e| e.starts_with("KUBEIFY_JOBS_")));
        cfg.jobs_classes = vec!["workload=8/3".into(), "control=6".into()];
        cfg.jobs_class_kinds = vec!["cron.run=maintenance".into()];
        let env = server_container(&cfg, "img").env;
        assert!(env.contains(&"KUBEIFY_JOBS_CLASSES=workload=8/3,control=6".to_owned()));
        assert!(env.contains(&"KUBEIFY_JOBS_CLASS_KINDS=cron.run=maintenance".to_owned()));
    }

    #[test]
    fn server_trusts_only_the_internal_subnet_as_proxies() {
        let mut cfg = config("k");
        cfg.internal_subnet = "10.99.0.0/24".into();
        let s = build(&cfg, &images());
        let internal = s.networks.iter().find(|n| n.internal).unwrap();
        assert_eq!(internal.subnet.as_deref(), Some("10.99.0.0/24"));
        // The edge network has a fixed subnet too, and the server's SSRF
        // guard refuses both (Phase 10 security review B #4).
        let edge = s.networks.iter().find(|n| !n.internal).unwrap();
        assert_eq!(edge.subnet.as_deref(), Some(DEFAULT_EDGE_SUBNETS[0]));
        let server_env = &s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap()
            .env;
        assert!(server_env.contains(&format!(
            "KUBEIFY_AGENT_MESH_AVOID_CIDRS=10.99.0.0/24,{}",
            DEFAULT_EDGE_SUBNETS[0]
        )));
        assert_eq!(default_edge_subnet("10.213.38.0/24"), "10.213.39.0/24");
        assert_eq!(default_edge_subnet("10.213.0.0/16"), "10.214.38.0/24");
        let server = s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        let trusted: Vec<&String> = server
            .env
            .iter()
            .filter(|e| e.starts_with("KUBEIFY_SERVER_RATE_LIMIT_TRUSTED_PROXIES="))
            .collect();
        assert_eq!(
            trusted,
            ["KUBEIFY_SERVER_RATE_LIMIT_TRUSTED_PROXIES=10.99.0.0/24"]
        );
    }

    #[test]
    fn server_gets_secrets_by_file() {
        let s = server_container(&config("k"), "img");
        assert!(
            s.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_DATABASE_PASSWORD_FILE="))
        );
        assert!(
            !s.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_DATABASE_PASSWORD="))
        );
        assert!(s.read_only);
    }

    #[test]
    fn vault_transit_has_no_key_file() {
        let mut cfg = config("kubeify");
        cfg.vault_transit = Some(crate::kms::VaultTransitState {
            address: "https://vault:8200".into(),
            mount: "transit".into(),
            key: "kubeify".into(),
            namespace: None,
            auth: crate::kms::VaultAuthKind::Token,
            ca: false,
            allow_insecure_http: false,
        });
        let s = server_container(&cfg, "img");
        assert!(
            !s.env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_SECRETS_MASTER_KEY_FILE="))
        );
        assert!(
            s.env
                .contains(&"KUBEIFY_SECRETS_MASTER_KEY_PROVIDER=vault_transit".to_owned())
        );
        assert!(!s.mounts.iter().any(|m| matches!(m,
            MountSpec::Bind { target, .. } if target == secrets::MASTER_KEY_MOUNT)));
    }

    #[test]
    fn master_key_and_setup_token_are_files() {
        let s = server_container(&config("k"), "img");
        assert!(s.env.contains(&format!(
            "KUBEIFY_SECRETS_MASTER_KEY_FILE={}",
            secrets::MASTER_KEY_MOUNT
        )));
        assert!(s.env.contains(
            &"KUBEIFY_SETUP_TOKEN_HASH_FILE=/run/secrets/kubeify/setup-token-hash".to_owned()
        ));
        assert!(s.mounts.contains(&MountSpec::Bind {
            source: "/etc/kubeify/secrets/master-key".into(),
            target: "/run/secrets/kubeify-master-key".into(),
            read_only: true,
        }));
    }

    #[test]
    fn external_database_drops_the_bundled_postgres() {
        let mut cfg = config("k");
        cfg.database = DatabaseMode::External;
        let s = build(&cfg, &images());
        assert!(s.containers.iter().all(|c| c.component != "postgres"));
        assert_eq!(s.volumes.len(), 1);
        let server = s
            .containers
            .iter()
            .find(|c| c.component == "server")
            .unwrap();
        assert!(
            server.env.contains(
                &"KUBEIFY_DATABASE_URL_FILE=/run/secrets/kubeify/database-url".to_owned()
            )
        );
        assert!(
            !server
                .env
                .iter()
                .any(|e| e.starts_with("KUBEIFY_DATABASE_HOST="))
        );
        assert_eq!(server.networks.len(), 2, "egress through the edge network");
        assert_eq!(server.networks[1].0, "k-edge");
        assert!(server.ports.is_empty());
    }

    #[test]
    fn server_rollout_waits_for_its_readiness_probe() {
        let s = server_container(&config("k"), "img");
        let h = s.health.expect("server has a health check");
        assert_eq!(
            h.test,
            ["CMD", "/usr/local/bin/kubeify-server", "healthcheck"]
        );
        // The probe reads the same KUBEIFY_* env as `serve`.
        assert!(
            s.env
                .iter()
                .any(|e| e == "KUBEIFY_SERVER_LISTEN=0.0.0.0:8080")
        );
        assert!(h.timeout_s < h.interval_s);
        assert!(h.start_period_s + h.interval_s * h.retries <= s.ready_timeout_s);
    }
}
