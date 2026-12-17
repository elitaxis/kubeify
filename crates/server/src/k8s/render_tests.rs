//! Renderer tests: every object type and option, plus a golden YAML
//! snapshot of a full app (`testdata/app.yaml`; regenerate with
//! `KUBEIFY_UPDATE_SNAPSHOTS=1`).

use std::collections::BTreeMap;

use kubeify_core::deploy::kubernetes::{
    Autoscaling, Canary, KubernetesSettings, RolloutStrategy, Scheduling, Spread, TaintEffect,
    Toleration, TolerationOperator,
};
use kubeify_core::deploy::spec::{
    FileMount, HealthCheck, Hook, Limits, PortConfig, Probe, Publish, ResourceSpec, SecretEnvMode,
    VolumeMount as SpecVolume,
};
use kubeify_core::deploy::{ResourceKind, RuntimePolicy, Source};
use kubeify_core::routing::model::WwwRedirect;
use kubeify_core::routing::{HttpRoute, RateLimit};
use serde_json::{Value, json};
use uuid::Uuid;

use super::*;
use crate::deploy::snapshot::BundleFile;

const ORG: Uuid = Uuid::from_u128(1);
const PROJECT: Uuid = Uuid::from_u128(2);
const ENV: Uuid = Uuid::from_u128(3);
const RES: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0004);
const REL: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0005);
const NS: &str = "shop-prod-abcdef";

fn cluster() -> ClusterTarget {
    ClusterTarget::k3s(Uuid::from_u128(9))
}

fn app_spec() -> ResourceSpec {
    ResourceSpec {
        source: Some(Source::Image {
            image: "ghcr.io/acme/web:1".into(),
        }),
        command: Some(vec!["serve".into()]),
        ports: vec![
            PortConfig {
                container_port: 8080,
                protocol: "tcp".into(),
                publish: None,
                defaulted: false,
            },
            PortConfig {
                container_port: 9000,
                protocol: "tcp".into(),
                publish: Some(Publish {
                    host_port: Some(30900),
                }),
                defaulted: false,
            },
        ],
        replicas: 2,
        limits: Limits {
            cpu_millicores: Some(500),
            memory_mb: Some(256),
            pids: None,
        },
        health_check: Some(HealthCheck {
            probe: Probe::Http {
                port: 8080,
                path: "/healthz".into(),
            },
            interval_seconds: 5,
            timeout_seconds: 2,
            retries: 3,
            start_period_seconds: 20,
        }),
        volumes: vec![
            SpecVolume {
                name: "data".into(),
                path: "/data".into(),
                read_only: false,
                shared: false,
            },
            SpecVolume {
                name: "assets".into(),
                path: "/assets".into(),
                read_only: true,
                shared: true,
            },
        ],
        files: vec![
            FileMount {
                path: "/etc/app/config.toml".into(),
                mode: None,
                uid: 0,
                gid: 0,
                secret: false,
            },
            FileMount {
                path: "/etc/app/key.pem".into(),
                mode: None,
                uid: 0,
                gid: 0,
                secret: true,
            },
        ],
        pre_deploy: Some(Hook {
            command: vec!["./migrate".into()],
            timeout_seconds: 120,
        }),
        storage_mb: Some(2048),
        ..ResourceSpec::default()
    }
}

struct Fixture {
    middlewares: BTreeMap<String, kubeify_core::routing::MiddlewareConfig>,
    spec: ResourceSpec,
    env: BTreeMap<String, String>,
    secret_env: Vec<String>,
    files: Vec<BundleFile>,
    routes: Vec<HttpRoute>,
    tls: Vec<Tls>,
    shared: Vec<SharedVolume>,
    pull: Vec<PullAuth>,
    crons: Vec<Cron>,
    cluster: ClusterTarget,
}

impl Fixture {
    fn new(spec: ResourceSpec) -> Self {
        Self {
            middlewares: BTreeMap::new(),
            spec,
            env: [
                ("LOG_LEVEL".to_owned(), "info".to_owned()),
                ("DATABASE_PASSWORD".to_owned(), "s3cret-value".to_owned()),
            ]
            .into_iter()
            .collect(),
            secret_env: vec!["DATABASE_PASSWORD".into()],
            files: vec![
                BundleFile {
                    path: "/etc/app/config.toml".into(),
                    content: b"port = 8080\n".to_vec(),
                    mode: 0o444,
                    uid: 0,
                    gid: 0,
                    secret: false,
                },
                BundleFile {
                    path: "/etc/app/key.pem".into(),
                    content: b"-----BEGIN KEY-----".to_vec(),
                    mode: 0o400,
                    uid: 0,
                    gid: 0,
                    secret: true,
                },
            ],
            routes: vec![HttpRoute {
                id: Uuid::from_u128(0xd0).to_string(),
                key: RES.to_string(),
                network: String::new(),
                hostname: "shop.example.com".into(),
                path_prefix: "/".into(),
                strip_prefix: false,
                target_port: 8080,
                https_redirect: true,
                www_redirect: WwwRedirect::WwwToApex,
                request_headers: [("X-Env".to_owned(), "prod".to_owned())]
                    .into_iter()
                    .collect(),
                response_headers: BTreeMap::new(),
                basic_auth: vec!["admin:$2y$05$hash".into()],
                ip_allowlist: vec!["10.0.0.0/8".into()],
                rate_limit: Some(RateLimit {
                    average: 50,
                    burst: 100,
                }),
                middlewares: Vec::new(),
                upstream: Default::default(),
                customer_hosts: Vec::new(),
            }],
            tls: vec![Tls {
                certificate_id: Uuid::from_u128(0xce),
                names: vec!["shop.example.com".into(), "*.example.com".into()],
                chain_pem: "CHAIN".into(),
                key_pem: "KEY".into(),
            }],
            shared: vec![SharedVolume {
                resource_id: Uuid::from_u128(0x77),
                slug: "assets".into(),
                storage_mb: Some(512),
                kubernetes: KubernetesSettings::default(),
            }],
            pull: vec![PullAuth {
                server: "ghcr.io".into(),
                username: "bot".into(),
                password: "token".into(),
            }],
            crons: vec![Cron {
                id: Uuid::from_u128(0xc1),
                slug: "nightly".into(),
                schedule: "0 3 * * *".into(),
                timezone: "Europe/Berlin".into(),
                command: vec!["./cleanup".into()],
                concurrency: "forbid".into(),
                timeout_seconds: 600,
                starting_deadline_seconds: 300,
                enabled: true,
            }],
            cluster: cluster(),
        }
    }

    fn release(&self) -> Release<'_> {
        Release {
            release_id: REL,
            spec: &self.spec,
            image: "ghcr.io/acme/web@sha256:abc",
            env: &self.env,
            secret_env: &self.secret_env,
            files: &self.files,
        }
    }

    fn input(&self, kind: ResourceKind, policy: RuntimePolicy) -> ResourceInput<'_> {
        let replicas = self
            .spec
            .kubernetes
            .autoscaling
            .is_none()
            .then_some(self.spec.replicas);
        ResourceInput {
            org: ORG,
            project: PROJECT,
            env: ENV,
            resource: RES,
            slug: "web",
            kind,
            namespace: NS,
            policy,
            tracks: vec![Track {
                workload: "web".into(),
                release: self.release(),
                replicas,
                labels: BTreeMap::new(),
            }],
            weights: Vec::new(),
            routes: &self.routes,
            middlewares: &self.middlewares,
            tls: &self.tls,
            shared_volumes: &self.shared,
            pull: &self.pull,
            crons: &self.crons,
            restart_nonce: None,
            cluster: &self.cluster,
        }
    }
}

fn find<'a>(objs: &'a [Object], kind: Kind, name: &str) -> &'a Value {
    &objs
        .iter()
        .find(|o| o.kind == kind && o.name == name)
        .unwrap_or_else(|| {
            panic!(
                "no {}/{name} in {:?}",
                kind.as_str(),
                objs.iter().map(Object::key).collect::<Vec<_>>()
            )
        })
        .body
}

fn has(objs: &[Object], kind: Kind, name: &str) -> bool {
    objs.iter().any(|o| o.kind == kind && o.name == name)
}

fn pod(d: &Value) -> &Value {
    &d["spec"]["template"]["spec"]
}

#[test]
fn environment_objects() {
    let mut c = cluster();
    c.egress_blocked.push("10.213.128.0/17".into());
    c.egress_blocked.push("fd7a:115c:a1e0::/48".into());
    let objs = environment(&EnvironmentInput {
        org: ORG,
        project: PROJECT,
        env: ENV,
        namespace: NS,
        policy: RuntimePolicy {
            block_root_user: true,
            ..RuntimePolicy::default()
        },
        quota: NamespaceQuota {
            cpu_millicores: Some(2000),
            memory_mb: Some(4096),
            storage_mb: Some(10240),
        },
        cluster: &c,
        blocked_priority_classes: &["system-cluster-critical".to_owned(), "gold".to_owned()],
    });
    let ns = find(&objs, Kind::Namespace, NS);
    let labels = &ns["metadata"]["labels"];
    assert_eq!(labels["pod-security.kubernetes.io/enforce"], "baseline");
    assert_eq!(labels["pod-security.kubernetes.io/warn"], "restricted");
    assert_eq!(labels[l::SCOPE], "environment");
    assert_eq!(labels[l::ENVIRONMENT], ENV.to_string());
    let deny = find(&objs, Kind::NetworkPolicy, "kubeify-default-deny");
    assert_eq!(deny["spec"]["policyTypes"], json!(["Ingress"]));
    assert!(deny["spec"].get("ingress").is_none());
    let same = find(&objs, Kind::NetworkPolicy, "kubeify-allow-same-namespace");
    assert_eq!(
        same["spec"]["ingress"][0]["from"][0]["podSelector"],
        json!({})
    );
    let ing = find(&objs, Kind::NetworkPolicy, "kubeify-allow-ingress");
    assert_eq!(
        ing["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
        "kube-system"
    );
    // Sec B #2: egress to the namespace, DNS and anywhere but the cluster's
    // networks, the mesh and cloud metadata.
    let egress = find(&objs, Kind::NetworkPolicy, EGRESS_POLICY);
    assert_eq!(egress["spec"]["policyTypes"], json!(["Egress"]));
    let rules = &egress["spec"]["egress"];
    assert_eq!(rules[0]["to"], json!([{"podSelector": {}}]));
    assert_eq!(
        rules[1]["to"][0]["podSelector"]["matchLabels"]["k8s-app"],
        "kube-dns"
    );
    assert_eq!(
        rules[1]["ports"],
        json!([{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}])
    );
    let v4 = &rules[2]["to"][0]["ipBlock"];
    assert_eq!(v4["cidr"], "0.0.0.0/0");
    for blocked in [
        "10.42.0.0/16",
        "10.43.0.0/16",
        "10.213.128.0/17",
        "169.254.0.0/16",
        "168.63.129.16/32",
        "100.100.100.200/32",
    ] {
        assert!(
            v4["except"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == blocked),
            "{blocked}: {v4}"
        );
    }
    // LAN and VPC addresses stay reachable, Docker's pools included (the
    // host firewall keeps pods and Docker workloads on a node apart).
    for open in [
        "172.16.0.0/12",
        "172.31.0.0/16",
        "192.168.0.0/16",
        "10.0.0.0/8",
    ] {
        assert!(
            !v4["except"].as_array().unwrap().iter().any(|x| x == open),
            "{open}: {v4}"
        );
    }
    let v6 = &rules[2]["to"][1]["ipBlock"];
    assert_eq!(v6["cidr"], "::/0");
    for blocked in [
        "fd00:ec2::254/128",
        "fd20:ce::/48",
        "fe80::/10",
        "fd7a:115c:a1e0::/48",
    ] {
        assert!(
            v6["except"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == blocked),
            "{blocked}: {v6}"
        );
    }
    let quota = find(&objs, Kind::ResourceQuota, "kubeify-quota");
    assert_eq!(quota["spec"]["hard"]["limits.cpu"], "4000m");
    assert_eq!(quota["spec"]["hard"]["limits.memory"], "8192Mi");
    assert_eq!(quota["spec"]["hard"]["requests.storage"], "10240Mi");
    let lr = find(&objs, Kind::LimitRange, "kubeify-limits");
    assert_eq!(lr["spec"]["limits"][0]["type"], "Container");
    let sa = find(&objs, Kind::ServiceAccount, SERVICE_ACCOUNT);
    assert_eq!(sa["automountServiceAccountToken"], false);
    // High PriorityClasses: a quota of zero pods (no preemption).
    let prio = find(&objs, Kind::ResourceQuota, PRIORITY_QUOTA);
    assert_eq!(prio["spec"]["hard"], json!({"pods": "0"}));
    assert_eq!(
        prio["spec"]["scopeSelector"]["matchExpressions"],
        json!([{"scopeName": "PriorityClass", "operator": "In",
                "values": ["system-cluster-critical", "gold"]}])
    );

    // Without quotas: no ResourceQuota or LimitRange; loose policy:
    // privileged namespace.
    let objs = environment(&EnvironmentInput {
        org: ORG,
        project: PROJECT,
        env: ENV,
        namespace: NS,
        policy: RuntimePolicy {
            block_privileged: false,
            ..RuntimePolicy::default()
        },
        quota: NamespaceQuota::default(),
        cluster: &c,
        blocked_priority_classes: &[],
    });
    assert!(
        !objs
            .iter()
            .any(|o| o.kind == Kind::ResourceQuota || o.kind == Kind::LimitRange)
    );
    assert_eq!(
        find(&objs, Kind::Namespace, NS)["metadata"]["labels"]["pod-security.kubernetes.io/enforce"],
        "privileged"
    );
}

#[test]
fn app_objects() {
    let f = Fixture::new(app_spec());
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let d = find(&objs, Kind::Deployment, "web");
    assert_eq!(d["spec"]["replicas"], 2);
    assert_eq!(d["spec"]["selector"]["matchLabels"][l::WORKLOAD], "web");
    assert_eq!(d["spec"]["strategy"]["rollingUpdate"]["maxSurge"], "25%");
    assert_eq!(
        d["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"],
        "0%"
    );
    assert!(
        d["spec"].get("minReadySeconds").is_none(),
        "health check present"
    );
    let p = pod(d);
    let c = &p["containers"][0];
    assert_eq!(c["image"], "ghcr.io/acme/web@sha256:abc");
    assert_eq!(c["args"], json!(["serve"]));
    assert_eq!(c["readinessProbe"]["httpGet"]["path"], "/healthz");
    assert_eq!(c["readinessProbe"]["failureThreshold"], 3);
    assert_eq!(c["livenessProbe"]["periodSeconds"], 5);
    // start period 20 s at 5 s intervals: 4 + 3 retries.
    assert_eq!(c["startupProbe"]["failureThreshold"], 7);
    assert_eq!(c["resources"]["limits"]["cpu"], "500m");
    assert_eq!(c["resources"]["limits"]["memory"], "256Mi");
    assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
    assert!(c["securityContext"].get("privileged").is_none());
    assert_eq!(
        p["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );
    assert_eq!(p["serviceAccountName"], SERVICE_ACCOUNT);
    assert_eq!(p["automountServiceAccountToken"], false);
    assert_eq!(p["enableServiceLinks"], false);
    assert_eq!(p["imagePullSecrets"][0]["name"], "web-pull");
    // Environment: plain in a ConfigMap, secret in a Secret, both envFrom.
    assert_eq!(c["envFrom"][0]["configMapRef"]["name"], "web-env");
    assert_eq!(c["envFrom"][1]["secretRef"]["name"], "web-secret-env");
    let cm = find(&objs, Kind::ConfigMap, "web-env");
    assert_eq!(cm["data"]["LOG_LEVEL"], "info");
    assert!(cm["data"].get("DATABASE_PASSWORD").is_none());
    let secret = objs.iter().find(|o| o.name == "web-secret-env").unwrap();
    assert!(secret.sensitive);
    assert_eq!(secret.redacted()["data"]["DATABASE_PASSWORD"], "<redacted>");
    // Files mounted with subPath, secret ones from a Secret.
    let mounts = c["volumeMounts"].as_array().unwrap();
    let cfg = mounts
        .iter()
        .find(|m| m["mountPath"] == "/etc/app/config.toml")
        .unwrap();
    assert_eq!(cfg["subPath"], "f0");
    assert_eq!(cfg["name"], "files");
    let key = mounts
        .iter()
        .find(|m| m["mountPath"] == "/etc/app/key.pem")
        .unwrap();
    assert_eq!(key["name"], "secret-files");
    assert!(has(&objs, Kind::Secret, "web-secret-files"));
    assert!(has(&objs, Kind::ConfigMap, "web-files"));
    // Volumes: private and shared claims.
    let vols = p["volumes"].as_array().unwrap();
    assert!(
        vols.iter()
            .any(|v| v["persistentVolumeClaim"]["claimName"] == "web-data")
    );
    assert!(
        vols.iter()
            .any(|v| v["persistentVolumeClaim"]["claimName"] == "vol-assets")
    );
    let data = find(&objs, Kind::PersistentVolumeClaim, "web-data");
    assert_eq!(data["spec"]["resources"]["requests"]["storage"], "2048Mi");
    assert_eq!(data["spec"]["accessModes"], json!(["ReadWriteOnce"]));
    let assets = find(&objs, Kind::PersistentVolumeClaim, "vol-assets");
    assert_eq!(
        assets["metadata"]["labels"][l::RESOURCE],
        Uuid::from_u128(0x77).to_string()
    );
    assert_eq!(assets["spec"]["resources"]["requests"]["storage"], "512Mi");
    // Spread replicas by default.
    assert_eq!(
        p["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["podAffinityTerm"]
            ["topologyKey"],
        "kubernetes.io/hostname"
    );
    // Services.
    let svc = find(&objs, Kind::Service, "web");
    assert_eq!(svc["spec"]["type"], "ClusterIP");
    assert_eq!(svc["spec"]["selector"][l::WORKLOAD], "web");
    assert_eq!(svc["spec"]["ports"].as_array().unwrap().len(), 2);
    assert_eq!(svc["spec"]["sessionAffinity"], "None");
    let public = find(&objs, Kind::Service, "web-public");
    assert_eq!(public["spec"]["type"], "LoadBalancer");
    assert_eq!(public["spec"]["ports"][0]["port"], 30900);
    assert_eq!(public["spec"]["ports"][0]["targetPort"], 9000);
    // The node port is the published number (answers on every node).
    assert_eq!(public["spec"]["ports"][0]["nodePort"], 30900);
    // Without a load balancer: a NodePort Service on the published number.
    let mut f2 = Fixture::new(app_spec());
    f2.cluster.load_balancer = false;
    let objs2 = resource(&f2.input(ResourceKind::App, RuntimePolicy::default()));
    let np_svc = find(&objs2, Kind::Service, "web-public");
    assert_eq!(np_svc["spec"]["type"], "NodePort");
    assert_eq!(np_svc["spec"]["ports"][0]["nodePort"], 30900);
    let np = find(&objs, Kind::NetworkPolicy, "web-public");
    assert_eq!(np["spec"]["ingress"][0]["ports"][0]["port"], 9000);
    // PDB on by default for 2+ replicas; no HPA.
    let pdb = find(&objs, Kind::PodDisruptionBudget, "web");
    assert_eq!(pdb["spec"]["maxUnavailable"], 1);
    // Only the serving workload's pods (not hook or cron job pods, which
    // carry no workload label).
    assert_eq!(
        pdb["spec"]["selector"]["matchLabels"][l::WORKLOAD],
        "web",
        "{pdb}"
    );
    assert!(
        pdb["spec"]["selector"]["matchLabels"]
            .get(l::ROLE)
            .is_none()
    );
    assert!(!objs.iter().any(|o| o.kind == Kind::HorizontalPodAutoscaler));
    // Every object carries the ownership labels.
    for o in &objs {
        let labels = &o.body["metadata"]["labels"];
        assert_eq!(labels[l::MANAGED_BY], "kubeify", "{}", o.key());
        assert!(labels.get(l::RESOURCE).is_some(), "{}", o.key());
        assert_eq!(o.namespace.as_deref(), Some(NS));
        assert_eq!(o.body["metadata"]["namespace"], NS);
    }
    // Cron job.
    let cron = find(
        &objs,
        Kind::CronJob,
        &l::cron_job("web", Uuid::from_u128(0xc1)),
    );
    assert_eq!(cron["spec"]["schedule"], "0 3 * * *");
    assert_eq!(cron["spec"]["timeZone"], "Europe/Berlin");
    assert_eq!(cron["spec"]["concurrencyPolicy"], "Forbid");
    assert_eq!(cron["spec"]["suspend"], false);
    let job_pod = &cron["spec"]["jobTemplate"]["spec"]["template"]["spec"];
    assert_eq!(job_pod["restartPolicy"], "Never");
    assert_eq!(job_pod["containers"][0]["command"], json!(["./cleanup"]));
    assert!(job_pod["containers"][0].get("readinessProbe").is_none());
    assert_eq!(
        cron["spec"]["jobTemplate"]["spec"]["activeDeadlineSeconds"],
        600
    );
}

/// Objects renamed in 1.4.6 (domain routes and middlewares, TLS Secrets,
/// CronJobs) remember their old names, so override patches saved against
/// those still apply; other objects have none.
#[test]
fn renamed_objects_remember_their_old_names() {
    let f = Fixture::new(app_spec());
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let legacy = |kind: Kind, name: &str| {
        objs.iter()
            .find(|o| o.kind == kind && o.name == name)
            .unwrap_or_else(|| panic!("{kind:?}/{name}"))
            .legacy_name
            .clone()
    };
    let d = Uuid::from_u128(0xd0);
    let (base, old) = (l::domain("web", d), l::legacy_domain("web", d));
    assert_ne!(base, old);
    assert_eq!(legacy(Kind::IngressRoute, &base), Some(old.clone()));
    assert_eq!(
        legacy(Kind::IngressRoute, &format!("{base}-web")),
        Some(format!("{old}-web"))
    );
    assert_eq!(
        legacy(Kind::Middleware, &format!("{base}-allow")),
        Some(format!("{old}-allow"))
    );
    let cert = Uuid::from_u128(0xce);
    assert_eq!(
        legacy(Kind::Secret, &l::tls_secret("web", cert)),
        Some(l::legacy_tls_secret("web", cert))
    );
    let cron = Uuid::from_u128(0xc1);
    assert_eq!(
        legacy(Kind::CronJob, &l::cron_job("web", cron)),
        Some(l::legacy_cron_job("web", cron))
    );
    assert_eq!(legacy(Kind::Deployment, "web"), None);
    // A patch saved against the old route name still applies.
    let patch = crate::k8s::overrides::OverridePatch {
        target: format!("IngressRoute/{old}"),
        patch_type: crate::k8s::overrides::PatchType::Merge,
        patch: json!({"metadata": {"annotations": {"team": "web"}}}),
    };
    let out = crate::k8s::overrides::apply(&objs, &[patch], &RuntimePolicy::default()).unwrap();
    assert_eq!(
        find(&out, Kind::IngressRoute, &base)["metadata"]["annotations"]["team"],
        "web"
    );
}

#[test]
fn routes_mirror_the_edge() {
    let f = Fixture::new(app_spec());
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let base = l::domain("web", Uuid::from_u128(0xd0));
    let tls_route = find(&objs, Kind::IngressRoute, &base);
    assert_eq!(tls_route["apiVersion"], TRAEFIK_API);
    assert_eq!(tls_route["spec"]["entryPoints"], json!(["websecure"]));
    let r = &tls_route["spec"]["routes"][0];
    assert_eq!(r["match"], "Host(`shop.example.com`)");
    assert_eq!(r["services"], json!([{"name": "web", "port": 8080}]));
    // Middleware order: allowlist → rate limit → auth → headers.
    let chain: Vec<&str> = r["middlewares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        chain,
        vec![
            format!("{base}-allow"),
            format!("{base}-rl"),
            format!("{base}-auth"),
            format!("{base}-hdr")
        ]
    );
    let tls_name = l::tls_secret("web", Uuid::from_u128(0xce));
    assert_eq!(tls_route["spec"]["tls"]["secretName"], tls_name);
    let tls = objs.iter().find(|o| o.name == tls_name).unwrap();
    assert_eq!(tls.body["type"], "kubernetes.io/tls");
    assert!(tls.sensitive);
    let auth = find(&objs, Kind::Middleware, &format!("{base}-auth"));
    assert_eq!(auth["spec"]["basicAuth"]["secret"], format!("{base}-auth"));
    assert!(has(&objs, Kind::Secret, &format!("{base}-auth")));
    assert_eq!(
        find(&objs, Kind::Middleware, &format!("{base}-allow"))["spec"]["ipAllowList"]["sourceRange"],
        json!(["10.0.0.0/8"])
    );
    // HTTP redirects to HTTPS.
    let web = find(&objs, Kind::IngressRoute, &format!("{base}-web"));
    assert_eq!(web["spec"]["entryPoints"], json!(["web"]));
    assert_eq!(
        web["spec"]["routes"][0]["middlewares"][0]["name"],
        format!("{base}-https")
    );
    // www → apex alias, served with the wildcard certificate.
    let alias = find(&objs, Kind::IngressRoute, &format!("{base}-alias"));
    assert_eq!(
        alias["spec"]["routes"][0]["match"],
        "Host(`www.shop.example.com`)"
    );
    assert!(
        alias["spec"]["tls"].get("secretName").is_none(),
        "*.example.com does not cover www.shop.example.com"
    );
    assert_eq!(
        find(&objs, Kind::Middleware, &format!("{base}-www"))["spec"]["redirectRegex"]["replacement"],
        "https://shop.example.com${1}"
    );
}

/// With an ingress class (Kubeify's Traefik), every IngressRoute carries
/// `kubernetes.io/ingress.class`, so another Traefik in the cluster skips
/// them; Middlewares and other objects are unchanged. Without one, no
/// annotation (the snapshot above).
#[test]
fn routes_carry_the_ingress_class() {
    let mut f = Fixture::new(app_spec());
    let plain = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    f.cluster.ingress_class = Some("kubeify".into());
    let classed = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let routes: Vec<&Object> = classed
        .iter()
        .filter(|o| o.kind == Kind::IngressRoute)
        .collect();
    assert_eq!(routes.len(), 4, "route, -web, -alias, -alias-web");
    for r in routes {
        assert_eq!(
            r.body["metadata"]["annotations"]["kubernetes.io/ingress.class"], "kubeify",
            "{}",
            r.name
        );
    }
    for o in plain.iter().filter(|o| o.kind == Kind::IngressRoute) {
        assert!(
            o.body["metadata"].get("annotations").is_none(),
            "{}",
            o.name
        );
    }
    assert_eq!(plain.len(), classed.len());
    for (a, b) in plain.iter().zip(&classed) {
        if a.kind != Kind::IngressRoute {
            assert_eq!(a.body, b.body, "{}", a.name);
        }
    }
}

#[test]
fn config_change_rolls_pods() {
    let hash = |f: &Fixture| {
        let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
        find(&objs, Kind::Deployment, "web")["spec"]["template"]["metadata"]["annotations"]
            [l::A_CONFIG_HASH]
            .clone()
    };
    let a = Fixture::new(app_spec());
    let b = Fixture::new(app_spec());
    assert_eq!(hash(&a), hash(&b), "same config, same hash");
    let mut c = Fixture::new(app_spec());
    c.env.insert("LOG_LEVEL".into(), "debug".into());
    assert_ne!(hash(&a), hash(&c), "plain value changed");
    let mut d = Fixture::new(app_spec());
    d.env.insert("DATABASE_PASSWORD".into(), "rotated".into());
    assert_ne!(hash(&a), hash(&d), "secret value changed");
    let mut e = Fixture::new(app_spec());
    e.files[0].content = b"port = 9090\n".to_vec();
    assert_ne!(hash(&a), hash(&e), "file changed");
    // Restart without a config change: a new pod template annotation.
    let f = Fixture::new(app_spec());
    let mut i = f.input(ResourceKind::App, RuntimePolicy::default());
    i.restart_nonce = Some("2026-12-03T10:00:00Z");
    let objs = resource(&i);
    assert_eq!(
        find(&objs, Kind::Deployment, "web")["spec"]["template"]["metadata"]["annotations"]["kubeify.dev/restarted-at"],
        "2026-12-03T10:00:00Z"
    );
}

#[test]
fn autoscaling_and_disruption_budget() {
    let mut spec = app_spec();
    spec.kubernetes.autoscaling = Some(Autoscaling {
        min_replicas: 2,
        max_replicas: 6,
        cpu_percent: Some(70),
        memory_percent: Some(80),
        custom_metrics: vec![kubeify_core::deploy::kubernetes::CustomMetric {
            name: "http_requests_per_second".into(),
            target_average_value: "100".into(),
        }],
    });
    let f = Fixture::new(spec);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let d = find(&objs, Kind::Deployment, "web");
    assert!(d["spec"].get("replicas").is_none(), "the HPA owns replicas");
    let hpa = find(&objs, Kind::HorizontalPodAutoscaler, "web");
    assert_eq!(hpa["apiVersion"], "autoscaling/v2");
    assert_eq!(hpa["spec"]["scaleTargetRef"]["name"], "web");
    assert_eq!(hpa["spec"]["minReplicas"], 2);
    assert_eq!(hpa["spec"]["maxReplicas"], 6);
    let metrics = hpa["spec"]["metrics"].as_array().unwrap();
    assert_eq!(metrics[0]["resource"]["name"], "cpu");
    assert_eq!(metrics[0]["resource"]["target"]["averageUtilization"], 70);
    assert_eq!(metrics[1]["resource"]["name"], "memory");
    assert_eq!(metrics[2]["type"], "Pods");
    assert_eq!(metrics[2]["pods"]["target"]["averageValue"], "100");
    assert!(has(&objs, Kind::PodDisruptionBudget, "web"));

    // One replica: no PDB; turned off: none either.
    let mut one = app_spec();
    one.replicas = 1;
    let f = Fixture::new(one);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    assert!(!objs.iter().any(|o| o.kind == Kind::PodDisruptionBudget));
    let mut off = app_spec();
    off.kubernetes.disruption_budget = false;
    let f = Fixture::new(off);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    assert!(!objs.iter().any(|o| o.kind == Kind::PodDisruptionBudget));
}

#[test]
fn databases_are_statefulsets() {
    let mut spec = app_spec();
    spec.replicas = 1;
    let f = Fixture::new(spec);
    let objs = resource(&f.input(ResourceKind::Database, RuntimePolicy::default()));
    assert!(!objs.iter().any(|o| o.kind == Kind::Deployment));
    let s = find(&objs, Kind::StatefulSet, "web");
    assert_eq!(s["spec"]["serviceName"], "web");
    assert_eq!(s["spec"]["replicas"], 1);
    assert!(
        pod(s)["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["persistentVolumeClaim"]["claimName"] == "web-data")
    );
    assert!(has(&objs, Kind::PersistentVolumeClaim, "web-data"));
}

fn two_tracks<'a>(
    f: &'a Fixture,
    second: &'a Fixture,
    names: (&str, &str),
    extra: [(&str, &str); 2],
) -> ResourceInput<'a> {
    let mut i = f.input(ResourceKind::App, RuntimePolicy::default());
    i.tracks = vec![
        Track {
            workload: names.0.into(),
            release: f.release(),
            replicas: Some(2),
            labels: [(extra[0].0.to_owned(), extra[0].1.to_owned())]
                .into_iter()
                .collect(),
        },
        Track {
            workload: names.1.into(),
            release: Release {
                release_id: Uuid::from_u128(0x99),
                ..second.release()
            },
            replicas: Some(0),
            labels: [(extra[1].0.to_owned(), extra[1].1.to_owned())]
                .into_iter()
                .collect(),
        },
    ];
    i
}

#[test]
fn blue_green_tracks() {
    let f = Fixture::new(app_spec());
    let mut g = Fixture::new(app_spec());
    g.env.insert("LOG_LEVEL".into(), "debug".into());
    let i = two_tracks(
        &f,
        &g,
        ("web-green", "web-blue"),
        [(l::COLOR, "green"), (l::COLOR, "blue")],
    );
    let objs = resource(&i);
    let green = find(&objs, Kind::Deployment, "web-green");
    let blue = find(&objs, Kind::Deployment, "web-blue");
    assert_eq!(green["spec"]["replicas"], 2);
    assert_eq!(blue["spec"]["replicas"], 0);
    assert_eq!(
        green["spec"]["template"]["metadata"]["labels"][l::COLOR],
        "green"
    );
    // Each color has its own configuration.
    assert_eq!(
        find(&objs, Kind::ConfigMap, "web-green-env")["data"]["LOG_LEVEL"],
        "info"
    );
    assert_eq!(
        find(&objs, Kind::ConfigMap, "web-blue-env")["data"]["LOG_LEVEL"],
        "debug"
    );
    // The Service selects the active color.
    assert_eq!(
        find(&objs, Kind::Service, "web")["spec"]["selector"][l::WORKLOAD],
        "web-green"
    );
    assert!(!has(&objs, Kind::Service, "web-blue"));
}

#[test]
fn canary_weights() {
    let mut spec = app_spec();
    spec.kubernetes.rollout = RolloutStrategy::Canary(Canary::default());
    let f = Fixture::new(spec.clone());
    let g = Fixture::new(spec);
    let mut i = two_tracks(
        &f,
        &g,
        ("web", "web-canary"),
        [(l::TRACK, "stable"), (l::TRACK, "canary")],
    );
    i.weights = vec![("web".into(), 90), ("web-canary".into(), 10)];
    let objs = resource(&i);
    assert!(has(&objs, Kind::Deployment, "web-canary"));
    let canary_svc = find(&objs, Kind::Service, "web-canary");
    assert_eq!(canary_svc["spec"]["selector"][l::WORKLOAD], "web-canary");
    let route = find(
        &objs,
        Kind::IngressRoute,
        &l::domain("web", Uuid::from_u128(0xd0)),
    );
    assert_eq!(
        route["spec"]["routes"][0]["services"],
        json!([{"name": "web", "port": 8080, "weight": 90},
               {"name": "web-canary", "port": 8080, "weight": 10}])
    );
}

#[test]
fn secret_env_as_files() {
    let mut spec = app_spec();
    spec.secret_env = SecretEnvMode::File;
    let f = Fixture::new(spec);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let c = &pod(find(&objs, Kind::Deployment, "web"))["containers"][0];
    assert_eq!(
        c["envFrom"].as_array().unwrap().len(),
        1,
        "only the plain ConfigMap"
    );
    assert_eq!(c["env"][0]["name"], "DATABASE_PASSWORD_FILE");
    assert_eq!(c["env"][0]["value"], "/run/secrets/DATABASE_PASSWORD");
    assert!(
        c["volumeMounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["mountPath"] == SECRETS_DIR && m["name"] == "secret-env")
    );
}

#[test]
fn scheduling_options() {
    let mut spec = app_spec();
    spec.kubernetes.scheduling = Scheduling {
        node_selector: [("disktype".to_owned(), "ssd".to_owned())]
            .into_iter()
            .collect(),
        preferred_node_labels: [("zone".to_owned(), "a".to_owned())].into_iter().collect(),
        tolerations: vec![Toleration {
            key: "dedicated".into(),
            operator: TolerationOperator::Equal,
            value: "web".into(),
            effect: Some(TaintEffect::NoExecute),
            toleration_seconds: Some(30),
        }],
        spread: Spread::Required,
        zone_spread: true,
    };
    spec.kubernetes.session_affinity = true;
    let f = Fixture::new(spec);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let p = pod(find(&objs, Kind::Deployment, "web"));
    assert_eq!(p["nodeSelector"]["disktype"], "ssd");
    assert_eq!(
        p["affinity"]["nodeAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["preference"]
            ["matchExpressions"][0]["key"],
        "zone"
    );
    assert!(
        p["affinity"]["podAntiAffinity"]
            .get("requiredDuringSchedulingIgnoredDuringExecution")
            .is_some()
    );
    assert_eq!(
        p["tolerations"][0],
        json!({"key": "dedicated", "operator": "Equal", "value": "web",
               "effect": "NoExecute", "tolerationSeconds": 30})
    );
    assert_eq!(
        p["topologySpreadConstraints"][0]["topologyKey"],
        "topology.kubernetes.io/zone"
    );
    assert_eq!(
        find(&objs, Kind::Service, "web")["spec"]["sessionAffinity"],
        "ClientIP"
    );
    let route = find(
        &objs,
        Kind::IngressRoute,
        &l::domain("web", Uuid::from_u128(0xd0)),
    );
    assert!(
        route["spec"]["routes"][0]["services"][0]
            .get("sticky")
            .is_some()
    );

    let mut none = app_spec();
    none.kubernetes.scheduling.spread = Spread::None;
    let f = Fixture::new(none);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    assert!(
        pod(find(&objs, Kind::Deployment, "web"))
            .get("affinity")
            .is_none()
    );
}

#[test]
fn security_context_from_policy() {
    // Restricted (block_root_user): non-root, every capability dropped.
    let mut spec = app_spec();
    spec.user = Some("1000:1000".into());
    spec.kubernetes.read_only_root_filesystem = true;
    let f = Fixture::new(spec);
    let strict = RuntimePolicy {
        block_root_user: true,
        ..RuntimePolicy::default()
    };
    let objs = resource(&f.input(ResourceKind::App, strict));
    let p = pod(find(&objs, Kind::Deployment, "web"));
    assert_eq!(p["securityContext"]["runAsNonRoot"], true);
    assert_eq!(p["securityContext"]["runAsUser"], 1000);
    assert_eq!(p["securityContext"]["runAsGroup"], 1000);
    let sc = &p["containers"][0]["securityContext"];
    assert_eq!(sc["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(sc["readOnlyRootFilesystem"], true);
    assert!(
        p["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "tmp")
    );
    for o in &objs {
        assert!(
            super::super::policy::check_object(o.kind.as_str(), &o.body, &strict).is_empty(),
            "{} violates the policy it was rendered for",
            o.key()
        );
    }

    // A permissive policy renders what the spec asks (privileged, host
    // network, host paths).
    let mut spec = app_spec();
    spec.privileged = true;
    spec.host_network = true;
    spec.host_mounts = vec![kubeify_core::deploy::spec::HostMount {
        host_path: "/srv".into(),
        path: "/srv".into(),
        read_only: true,
    }];
    let f = Fixture::new(spec);
    let open = RuntimePolicy {
        block_privileged: false,
        block_host_network: false,
        block_host_path_mounts: false,
        ..RuntimePolicy::default()
    };
    let objs = resource(&f.input(ResourceKind::App, open));
    let p = pod(find(&objs, Kind::Deployment, "web"));
    assert_eq!(p["hostNetwork"], true);
    assert_eq!(p["containers"][0]["securityContext"]["privileged"], true);
    assert_eq!(
        p["containers"][0]["securityContext"]["allowPrivilegeEscalation"],
        true
    );
    assert!(
        p["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["hostPath"]["path"] == "/srv")
    );
    // Under the default policy the same spec renders nothing privileged
    // (defence in depth: the deploy was refused before, the renderer drops
    // what the policy blocks).
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let p = pod(find(&objs, Kind::Deployment, "web"));
    assert!(p.get("hostNetwork").is_none());
    assert!(
        p["containers"][0]["securityContext"]
            .get("privileged")
            .is_none()
    );
}

#[test]
fn hook_jobs() {
    let f = Fixture::new(app_spec());
    let i = f.input(ResourceKind::App, RuntimePolicy::default());
    let hook = f.spec.pre_deploy.clone().unwrap();
    let (config, job) = hook_job(&i, &i.tracks[0], "pre", Uuid::from_u128(0xdd), &hook);
    assert!(config.iter().any(|o| o.name == "web-env"));
    assert_eq!(job.kind, Kind::Job);
    assert_eq!(job.name, l::hook_job("web", "pre", Uuid::from_u128(0xdd)));
    let spec = &job.body["spec"];
    assert_eq!(spec["backoffLimit"], 0);
    assert_eq!(spec["activeDeadlineSeconds"], 120);
    assert_eq!(spec["ttlSecondsAfterFinished"], 3600);
    let p = &spec["template"]["spec"];
    assert_eq!(p["restartPolicy"], "Never");
    assert_eq!(p["containers"][0]["command"], json!(["./migrate"]));
    assert_eq!(p["containers"][0]["image"], "ghcr.io/acme/web@sha256:abc");
    assert!(p.get("affinity").is_none());
    assert_eq!(job.body["metadata"]["labels"][l::ROLE], "hook");
    assert!(
        spec["template"]["metadata"]["labels"]
            .get(l::WORKLOAD)
            .is_none()
    );
}

#[test]
fn typed_objects_round_trip() {
    use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
    use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
    use k8s_openapi::api::batch::v1::CronJob;
    use k8s_openapi::api::core::v1::{ConfigMap, PersistentVolumeClaim, Secret, Service};
    use k8s_openapi::api::networking::v1::NetworkPolicy;
    use k8s_openapi::api::policy::v1::PodDisruptionBudget;
    let mut spec = app_spec();
    spec.kubernetes.autoscaling = Some(Autoscaling {
        min_replicas: 2,
        max_replicas: 4,
        cpu_percent: Some(50),
        memory_percent: None,
        custom_metrics: vec![],
    });
    let f = Fixture::new(spec);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    for o in &objs {
        let b = o.body.clone();
        let ok = match o.kind {
            Kind::Deployment => serde_json::from_value::<Deployment>(b).is_ok(),
            Kind::StatefulSet => serde_json::from_value::<StatefulSet>(b).is_ok(),
            Kind::Service => serde_json::from_value::<Service>(b).is_ok(),
            Kind::ConfigMap => serde_json::from_value::<ConfigMap>(b).is_ok(),
            Kind::Secret => serde_json::from_value::<Secret>(b).is_ok(),
            Kind::PersistentVolumeClaim => {
                serde_json::from_value::<PersistentVolumeClaim>(b).is_ok()
            }
            Kind::NetworkPolicy => serde_json::from_value::<NetworkPolicy>(b).is_ok(),
            Kind::PodDisruptionBudget => serde_json::from_value::<PodDisruptionBudget>(b).is_ok(),
            Kind::HorizontalPodAutoscaler => {
                serde_json::from_value::<HorizontalPodAutoscaler>(b).is_ok()
            }
            Kind::CronJob => serde_json::from_value::<CronJob>(b).is_ok(),
            _ => true,
        };
        assert!(ok, "{} does not parse as its type", o.key());
        assert_eq!(o.body["kind"], o.kind.as_str());
        assert_eq!(o.body["apiVersion"], o.kind.api_version());
        assert_eq!(o.body["metadata"]["name"], o.name.as_str());
    }
}

#[test]
fn kinds() {
    for k in Kind::ALL {
        assert_eq!(Kind::parse(k.as_str()), Some(k));
        let ar = k.api_resource();
        assert_eq!(ar.kind, k.as_str());
        assert_eq!(ar.api_version, k.api_version());
    }
    assert_eq!(Kind::NetworkPolicy.api_resource().plural, "networkpolicies");
    assert_eq!(Kind::IngressRoute.api_resource().plural, "ingressroutes");
    assert_eq!(Kind::IngressRoute.api_resource().group, "traefik.io");
    assert_eq!(Kind::ConfigMap.api_resource().group, "");
    assert_eq!(
        Kind::HorizontalPodAutoscaler.api_resource().plural,
        "horizontalpodautoscalers"
    );
    assert!(!Kind::Namespace.namespaced());
}

/// Golden snapshot of the full app (YAML, secrets redacted).
#[test]
fn snapshot_app_yaml() {
    let f = Fixture::new(app_spec());
    let mut objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    objs.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    let mut yaml = String::new();
    for o in &objs {
        yaml.push_str("---\n");
        yaml.push_str(&serde_yaml_ng::to_string(&o.redacted()).unwrap());
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/k8s/testdata/app.yaml");
    if std::env::var_os("KUBEIFY_UPDATE_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &yaml).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        want == yaml,
        "rendered YAML differs from {}; rerun with KUBEIFY_UPDATE_SNAPSHOTS=1 and review the diff",
        path.display()
    );
}

/// Two domains (and cron jobs) whose UUIDv7s were made in the same
/// ~65 s window share their first 8 hex digits; every rendered object
/// still gets its own name.
#[test]
fn ids_made_together_render_distinct_objects() {
    let mut f = Fixture::new(app_spec());
    let first = Uuid::parse_str("019b2a6e-1111-7000-8000-000000000001").unwrap();
    let second = Uuid::parse_str("019b2a6e-2222-7000-8000-000000000002").unwrap();
    f.routes[0].id = first.to_string();
    let mut other = f.routes[0].clone();
    other.id = second.to_string();
    other.path_prefix = "/two".into();
    f.routes.push(other);
    let mut cron = f.crons[0].clone();
    f.crons[0].id = first;
    cron.id = second;
    f.crons.push(cron);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let mut keys: Vec<String> = objs.iter().map(Object::key).collect();
    let all = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), all, "duplicate object names: {keys:?}");
    for kind in [Kind::IngressRoute, Kind::CronJob] {
        let names: Vec<&str> = objs
            .iter()
            .filter(|o| o.kind == kind && !o.name.ends_with("-web"))
            .filter(|o| !o.name.contains("-alias"))
            .map(|o| o.name.as_str())
            .collect();
        assert_eq!(names.len(), 2, "{kind:?}: {names:?}");
    }
}

#[test]
fn malicious_route_fields_never_reach_a_rule() {
    let mut f = Fixture::new(app_spec());
    let good = f.routes[0].clone();
    let attempts = [
        HttpRoute {
            id: Uuid::from_u128(0xe1).to_string(),
            hostname: "evil.example.com`) || Host(`victim.example.com".into(),
            ..good.clone()
        },
        HttpRoute {
            id: Uuid::from_u128(0xe2).to_string(),
            path_prefix: "/a`) || PathPrefix(`/".into(),
            ..good.clone()
        },
        HttpRoute {
            id: Uuid::from_u128(0xe3).to_string(),
            request_headers: [("X-Evil".to_owned(), "{{ .Env }}`".to_owned())]
                .into_iter()
                .collect(),
            ..good.clone()
        },
        HttpRoute {
            id: Uuid::from_u128(0xe4).to_string(),
            basic_auth: vec!["admin:x\n  middlewares: [evil]".into()],
            ..good.clone()
        },
    ];
    f.routes.extend(attempts);
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let routes: Vec<&Object> = objs
        .iter()
        .filter(|o| o.kind == Kind::IngressRoute)
        .collect();
    // Only the valid domain's routes (main, web, alias, alias-web).
    assert_eq!(
        routes.len(),
        4,
        "{:?}",
        routes.iter().map(|o| o.key()).collect::<Vec<_>>()
    );
    for o in &routes {
        let rule = o.body["spec"]["routes"][0]["match"].as_str().unwrap();
        assert!(
            rule == "Host(`shop.example.com`)" || rule == "Host(`www.shop.example.com`)",
            "{rule}"
        );
    }
    let text = serde_json::to_string(&objs).unwrap();
    for needle in ["victim.example.com", "PathPrefix(`/", "{{", "evil"] {
        assert!(
            !text.contains(needle),
            "{needle} leaked into the rendered objects"
        );
    }
}

/// Named middlewares (n61) become Middleware objects after the domain's own
/// allowlist, rate limit and basic auth; an HTTPS backend (n62) is a
/// service with `scheme: https`; skip-verify (no ServersTransport in
/// Kubernetes mode) and a middleware that is not given leave the domain
/// out instead of serving it without them.
#[test]
fn named_middlewares_and_https_backends() {
    use kubeify_core::routing::{MiddlewareConfig, Upstream, UpstreamScheme};
    let mut f = Fixture::new(app_spec());
    f.middlewares.insert(
        "mw1".into(),
        MiddlewareConfig::ForwardAuth {
            address: "https://auth.example.com/api/auth/traefik".into(),
            trust_forward_header: true,
            auth_response_headers: vec!["Remote-User".into()],
            auth_request_headers: Vec::new(),
        },
    );
    f.middlewares.insert(
        "mw2".into(),
        MiddlewareConfig::BasicAuth {
            users: vec!["ops:$2y$05$hash".into()],
        },
    );
    f.routes[0].middlewares = vec!["mw1".into(), "mw2".into()];
    f.routes[0].upstream = Upstream {
        scheme: UpstreamScheme::Https,
        insecure_skip_verify: false,
    };
    let objs = resource(&f.input(ResourceKind::App, RuntimePolicy::default()));
    let base = l::domain("web", Uuid::from_u128(0xd0));
    let route = find(&objs, Kind::IngressRoute, &base);
    let chain: Vec<String> = route["spec"]["routes"][0]["middlewares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        chain,
        [
            format!("{base}-allow"),
            format!("{base}-rl"),
            format!("{base}-auth"),
            format!("{base}-m0"),
            format!("{base}-m1"),
            format!("{base}-hdr"),
        ]
    );
    let fa = find(&objs, Kind::Middleware, &format!("{base}-m0"));
    assert_eq!(
        fa["spec"]["forwardAuth"]["address"],
        "https://auth.example.com/api/auth/traefik"
    );
    let ba = find(&objs, Kind::Middleware, &format!("{base}-m1"));
    assert_eq!(ba["spec"]["basicAuth"]["secret"], format!("{base}-m1-auth"));
    assert_eq!(route["spec"]["routes"][0]["services"][0]["scheme"], "https");
    // Skip-verify, or a middleware that was not given: no route at all.
    for broken in [
        {
            let mut f = Fixture::new(app_spec());
            f.routes[0].upstream = Upstream {
                scheme: UpstreamScheme::Https,
                insecure_skip_verify: true,
            };
            f
        },
        {
            let mut f = Fixture::new(app_spec());
            f.routes[0].middlewares = vec!["missing".into()];
            f
        },
    ] {
        let objs = resource(&broken.input(ResourceKind::App, RuntimePolicy::default()));
        assert!(!objs.iter().any(|o| o.kind == Kind::IngressRoute));
    }
}
