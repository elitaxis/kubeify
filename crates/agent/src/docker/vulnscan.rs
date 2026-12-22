//! Image vulnerability scanning (`ImageScan`).
//!
//! ```text
//!  scanner   pinned Trivy image (by digest), pulled like any system image
//!  database  named volume `kubeify-vulndb` (Trivy's cache directory):
//!            refreshed when older than the command allows, in a container
//!            with network but no capabilities; air-gapped servers keep
//!            scanning with whatever database they have (none: unavailable)
//!  platform  the platform image the server's containers use: on the
//!            containerd image store, the platform manifest of the image's
//!            index whose containers run here (else the only one of the
//!            server's platform); on the classic store, the image itself
//!            (one platform per image). Its manifest digest (or image ID)
//!            is what the results are keyed by (`platform_digest`)
//!  image     exported from the Engine by ID, that platform only, to
//!            <state>/vulnscan/<run>/image.tar (vulnscan/ is root-only;
//!            an archive holding more than one image is not scanned),
//!            scanned in a container with no network, no
//!            capabilities, a read-only root and the database read-only;
//!            the report is reduced to a summary here (reports of large
//!            images are tens of megabytes) and the files are removed
//!  limits    one scan at a time per agent; CPU and memory capped, low CPU
//!            shares (yields to workloads)
//! ```
//!
//! Java archives need Trivy's separate Java database (about 1.5 GB): it is
//! downloaded only the first time an image has them.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig, Mount, MountTypeEnum};
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_core::vulnscan::{self, DbInfo};
use kubeify_proto::agent::v1 as pb;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::{Report, Runtime, RuntimeError};

/// The vulnerability database volume (Trivy's cache directory).
pub const DB_VOLUME: &str = "kubeify-vulndb";
/// Label role of scanner containers and the database volume.
pub const ROLE_VULNSCAN: &str = naming::ROLE_VULNSCAN;
/// Images per command.
pub const MAX_IMAGES: usize = 16;
/// Free space needed on Docker's data root before a database download.
const DB_SPACE: u64 = 4 << 30;
/// Free space kept besides a saved image.
const IMAGE_SPACE_MARGIN: u64 = 1 << 30;
/// Longest database download.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest scan of one image.
const SCAN_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// Largest report read back.
const MAX_REPORT: u64 = 512 << 20;

fn lock() -> &'static tokio::sync::Mutex<()> {
    static L: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    L.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn suffix() -> String {
    let mut b = [0_u8; 6];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// How a scanner container may reach things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// Reads the database, no network (version, scans).
    Offline,
    /// Writes the database, with network (downloads).
    Download,
}

/// The limits of the command.
#[derive(Debug, Clone, Copy)]
struct Limits {
    nano_cpus: i64,
    memory: i64,
}

impl Limits {
    fn of(cmd: &pb::ImageScan) -> Self {
        let millis = if cmd.cpu_millis == 0 {
            1000
        } else {
            cmd.cpu_millis.clamp(100, 8000)
        };
        let mib = if cmd.memory_mib == 0 {
            2048
        } else {
            cmd.memory_mib.clamp(512, 16384)
        };
        Self {
            nano_cpus: i64::from(millis) * 1_000_000,
            memory: i64::from(mib) * 1024 * 1024,
        }
    }
}

/// The scanner container's settings (no capabilities, no privilege gain,
/// read-only root; network only to download the database).
fn container_body(
    image: &str,
    args: Vec<String>,
    access: Access,
    work: Option<&Path>,
    limits: Limits,
) -> ContainerCreateBody {
    let mut mounts = vec![Mount {
        target: Some("/cache".into()),
        source: Some(DB_VOLUME.into()),
        typ: Some(MountTypeEnum::VOLUME),
        read_only: Some(access == Access::Offline),
        ..Default::default()
    }];
    let mut env = vec!["TRIVY_NO_PROGRESS=true".to_owned()];
    if let Some(w) = work {
        mounts.push(Mount {
            target: Some("/work".into()),
            source: Some(w.to_string_lossy().into_owned()),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(false),
            ..Default::default()
        });
        env.push("TMPDIR=/work/tmp".into());
    } else if access == Access::Download {
        // The root is read-only: downloads unpack next to the database.
        env.push("TMPDIR=/cache".into());
    }
    let offline = access == Access::Offline;
    ContainerCreateBody {
        image: Some(image.to_owned()),
        cmd: Some(args),
        env: Some(env),
        user: Some("0:0".into()),
        labels: Some(HashMap::from([
            (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
            (naming::LABEL_ROLE.to_owned(), ROLE_VULNSCAN.to_owned()),
        ])),
        network_disabled: offline.then_some(true),
        host_config: Some(HostConfig {
            network_mode: offline.then(|| "none".into()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            pids_limit: Some(512),
            memory: Some(limits.memory),
            nano_cpus: Some(limits.nano_cpus),
            // A quarter of the default weight: workloads win under load.
            cpu_shares: Some(256),
            mounts: Some(mounts),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// How a scanner container ended.
struct Ran {
    code: i64,
    stdout: String,
    stderr: String,
}

/// Runs one scanner container to completion (removed afterwards).
async fn run(
    docker: &Docker,
    body: ContainerCreateBody,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Ran, RuntimeError> {
    let name = format!("kubeify-vulnscan-{}", suffix());
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(name.clone()),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| RuntimeError::docker("scan_failed", "creating the scanner container", &e))?;
    let result = async {
        docker
            .start_container(
                &name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| {
                RuntimeError::docker("scan_failed", "starting the scanner container", &e)
            })?;
        let mut waiter =
            docker.wait_container(&name, None::<bollard::query_parameters::WaitContainerOptions>);
        let code = tokio::select! {
            r = waiter.next() => match r {
                Some(Ok(resp)) => resp.status_code,
                Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
                Some(Err(e)) => return Err(RuntimeError::docker("scan_failed", "waiting for the scanner", &e)),
                None => return Err(RuntimeError::new("scan_failed", "the scanner reported no exit status")),
            },
            () = tokio::time::sleep(timeout) => {
                return Err(RuntimeError::new("scan_timed_out", format!("the scanner did not finish within {} minutes", timeout.as_secs() / 60)));
            }
            () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
        };
        let (mut stdout, mut stderr) = (String::new(), String::new());
        let mut logs = docker.logs(
            &name,
            Some(bollard::query_parameters::LogsOptions {
                stdout: true,
                stderr: true,
                tail: "200".into(),
                ..Default::default()
            }),
        );
        while let Some(Ok(chunk)) = logs.next().await {
            match chunk {
                bollard::container::LogOutput::StdErr { message } => {
                    stderr.push_str(&String::from_utf8_lossy(&message));
                }
                other => stdout.push_str(&String::from_utf8_lossy(&other.into_bytes())),
            }
        }
        Ok(Ran {
            code,
            stdout,
            stderr,
        })
    }
    .await;
    let _ = super::stop_and_remove(docker, &name, 1).await;
    result
}

/// The last meaningful line of the scanner's error output.
fn last_error(stderr: &str) -> String {
    let line = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("the scanner failed");
    let line = line
        .split_once("FATAL")
        .map_or(line, |(_, rest)| rest.trim());
    line.chars().take(400).collect()
}

async fn db_info(
    docker: &Docker,
    image: &str,
    limits: Limits,
    cancel: &CancellationToken,
) -> DbInfo {
    let args = ["version", "--cache-dir", "/cache", "--format", "json"]
        .map(str::to_owned)
        .to_vec();
    match run(
        docker,
        container_body(image, args, Access::Offline, None, limits),
        Duration::from_secs(120),
        cancel,
    )
    .await
    {
        Ok(r) if r.code == 0 => vulnscan::parse_trivy_version(r.stdout.trim().as_bytes()),
        _ => DbInfo::default(),
    }
}

/// Downloads the vulnerability (or Java) database.
async fn download(
    docker: &Docker,
    image: &str,
    java: bool,
    limits: Limits,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let what = if java {
        "--download-java-db-only"
    } else {
        "--download-db-only"
    };
    let args = [
        "image",
        "--cache-dir",
        "/cache",
        what,
        "--quiet",
        "--no-progress",
        "--skip-version-check",
        "--disable-telemetry",
    ]
    .map(str::to_owned)
    .to_vec();
    match run(
        docker,
        container_body(image, args, Access::Download, None, limits),
        DOWNLOAD_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(r) if r.code == 0 => Ok(()),
        Ok(r) => Err(last_error(&r.stderr)),
        Err(e) => Err(e.message),
    }
}

fn older_than(rfc3339: &str, max: Duration) -> bool {
    let Ok(t) =
        time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
    else {
        return true;
    };
    (time::OffsetDateTime::now_utc() - t).whole_seconds()
        > i64::try_from(max.as_secs()).unwrap_or(i64::MAX)
}

fn report(image: &str, status: &str, error: impl Into<String>) -> pb::ImageScanReport {
    pb::ImageScanReport {
        image: image.to_owned(),
        status: status.to_owned(),
        error: error.into(),
        ..pb::ImageScanReport::default()
    }
}

/// The platform the images must be: the one the server asked for, else
/// this server's own.
fn expected_platform(cmd: &pb::ImageScan) -> Option<String> {
    if cmd.platform.is_empty() {
        vulnscan::docker_platform(std::env::consts::ARCH).map(str::to_owned)
    } else {
        Some(cmd.platform.clone())
    }
}

/// The platform image a scan exports and keys its results by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The platform manifest digest (containerd image store) or the image
    /// ID (classic store).
    pub key: String,
    /// `manifest` or `image_id`.
    pub kind: &'static str,
    /// `linux/arm64/v8`.
    pub platform: String,
    /// The OCI platform (JSON) to export (`None`: the image has one).
    pub export_platform: Option<String>,
}

fn platform_text(os: &str, arch: &str, variant: Option<&str>) -> String {
    match variant.filter(|v| !v.is_empty()) {
        Some(v) => format!("{os}/{arch}/{v}"),
        None => format!("{os}/{arch}"),
    }
}

fn is_digest(v: &str) -> bool {
    v.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// The Engine API version that lists an image's platform images
/// (`manifests=1`).
pub const MIN_PLATFORM_API: (u32, u32) = (1, 48);

/// What the Engine says about itself and its image store, read once per
/// scan: never guessed from fields missing in an image inspection (an
/// Engine below API 1.48 omits both `Descriptor` and `Manifests`, also on
/// the containerd store).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Store {
    /// The Engine's API version (`/version` `ApiVersion`).
    pub api: (u32, u32),
    /// The containerd image store (`/info` `DriverStatus` names the
    /// `io.containerd.snapshotter` driver type); else the classic store.
    pub containerd: bool,
}

/// `"1.48"` → `(1, 48)`.
#[must_use]
pub fn parse_api_version(v: &str) -> Option<(u32, u32)> {
    let (major, minor) = v.trim().split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Whether `/info`'s `DriverStatus` is the containerd image store's.
#[must_use]
pub fn is_containerd_store(driver_status: &[Vec<String>]) -> bool {
    driver_status.iter().any(|kv| {
        matches!(kv.as_slice(), [k, v] if k.eq_ignore_ascii_case("driver-type")
            && v.starts_with("io.containerd.snapshotter"))
    })
}

/// Reads [`Store`] from the Engine (`/version`, `/info`, read with bounds
/// like every Engine answer of a scan), and its root directory.
///
/// # Errors
///
/// Why not (Docker unreachable or not answering, no API version).
async fn store(socket: &str, cancel: &CancellationToken) -> Result<(Store, String), String> {
    let version: bollard::models::SystemVersion =
        super::engine_http::get_json(socket, "/version", "scan_failed", cancel)
            .await
            .map_err(|e| format!("cannot read Docker's version: {}", e.message))?;
    let api = version
        .api_version
        .as_deref()
        .and_then(parse_api_version)
        .ok_or_else(|| "Docker did not report its API version".to_owned())?;
    let info: bollard::models::SystemInfo =
        super::engine_http::get_json(socket, "/info", "scan_failed", cancel)
            .await
            .map_err(|e| format!("cannot read Docker's image store: {}", e.message))?;
    Ok((
        Store {
            api,
            containerd: is_containerd_store(info.driver_status.as_deref().unwrap_or_default()),
        },
        info.docker_root_dir
            .unwrap_or_else(|| "/var/lib/docker".into()),
    ))
}

/// The platform image of `inspect` (inspected with `manifests=1`) to scan
/// on an Engine with image store `store`: on the containerd store the
/// platform image this server's containers use, of the `expected`
/// platform; on the classic store the image itself. Else the state
/// (`failed`, `unavailable`) and why.
///
/// # Errors
///
/// No such image here, several candidates, another platform, or a
/// containerd store whose Engine API is older than 1.48 (it does not list
/// platform images).
pub fn resolve_target(
    inspect: &bollard::models::ImageInspect,
    expected: Option<&str>,
    store: Store,
) -> Result<Target, (&'static str, String)> {
    use bollard::models::ImageManifestSummaryKindEnum as Kind;
    let id = inspect
        .id
        .clone()
        .filter(|i| is_digest(i))
        .ok_or_else(|| ("failed", "the Engine reported no image ID".to_owned()))?;
    let images: Vec<_> = inspect
        .manifests
        .iter()
        .flatten()
        .filter(|m| m.kind == Some(Kind::IMAGE) && m.available)
        .filter_map(|m| m.image_data.as_ref().map(|d| (m, d)))
        .collect();
    let matches =
        |os: &str, arch: &str| expected.is_none_or(|p| vulnscan::platform_matches(p, os, arch));
    if store.containerd && store.api < MIN_PLATFORM_API {
        // Without the list of platform images, the export could hold
        // every platform (and which one containers use is unknown).
        return Err((
            "unavailable",
            format!(
                "this Docker Engine uses the containerd image store and speaks Engine API {}.{}; listing an image's platform images needs API {}.{} or newer (update Docker); not scanned",
                store.api.0, store.api.1, MIN_PLATFORM_API.0, MIN_PLATFORM_API.1
            ),
        ));
    }
    if store.containerd && images.is_empty() {
        return Err((
            "failed",
            "Docker lists no platform image of it on this server; not scanned".to_owned(),
        ));
    }
    if !store.containerd {
        // The classic store: one platform per image.
        let os = inspect.os.as_deref().unwrap_or_default();
        let arch = inspect.architecture.as_deref().unwrap_or_default();
        let platform = platform_text(os, arch, inspect.variant.as_deref());
        if !matches(os, arch) {
            return Err((
                "failed",
                format!(
                    "the image on this server is for {platform}, not {}; it is not scanned",
                    expected.unwrap_or_default()
                ),
            ));
        }
        return Ok(Target {
            key: id,
            kind: "image_id",
            platform,
            export_platform: None,
        });
    }
    let text = |d: &bollard::models::ImageManifestSummaryImageData| {
        platform_text(
            d.platform.os.as_deref().unwrap_or_default(),
            d.platform.architecture.as_deref().unwrap_or_default(),
            d.platform.variant.as_deref(),
        )
    };
    let fits = |d: &&(_, &bollard::models::ImageManifestSummaryImageData)| {
        matches(
            d.1.platform.os.as_deref().unwrap_or_default(),
            d.1.platform.architecture.as_deref().unwrap_or_default(),
        )
    };
    let list = |v: &[&(_, &bollard::models::ImageManifestSummaryImageData)]| {
        v.iter()
            .map(|(_, d)| text(d))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let in_use: Vec<_> = images
        .iter()
        .filter(|(_, d)| !d.containers.is_empty())
        .collect();
    let fitting: Vec<_> = images.iter().filter(fits).collect();
    let chosen = match in_use.as_slice() {
        [one] => *one,
        [] => match fitting.as_slice() {
            [one] => *one,
            [] => {
                return Err((
                    "failed",
                    format!(
                        "the image on this server is for {}, not {}; it is not scanned",
                        list(&images.iter().collect::<Vec<_>>()),
                        expected.unwrap_or_default()
                    ),
                ));
            }
            several => {
                return Err((
                    "failed",
                    format!(
                        "several variants of it are on this server ({}) and no container uses one; it is not scanned",
                        list(several)
                    ),
                ));
            }
        },
        several => {
            let used: Vec<_> = several.iter().copied().filter(fits).collect();
            match used.as_slice() {
                [one] => *one,
                _ => {
                    return Err((
                        "failed",
                        format!(
                            "containers on this server run several platform images of it ({}); it is not scanned",
                            list(several)
                        ),
                    ));
                }
            }
        }
    };
    let (m, d) = chosen;
    let platform = text(d);
    if !fits(&chosen) {
        return Err((
            "failed",
            format!(
                "the image on this server runs for {platform}, not {}; it is not scanned",
                expected.unwrap_or_default()
            ),
        ));
    }
    if !is_digest(&m.id) {
        return Err((
            "failed",
            "Docker didn’t report the exact image version for this platform.".to_owned(),
        ));
    }
    let export = serde_json::to_string(&d.platform)
        .map_err(|e| ("failed", format!("the image's platform: {e}")))?;
    Ok(Target {
        key: m.id.clone(),
        kind: "manifest",
        platform,
        export_platform: Some(export),
    })
}

/// Why the local image is not the one the server asked for (a reference
/// that does not name it), if it is not.
fn local_mismatch(image: &str, inspect: &bollard::models::ImageInspect) -> Option<String> {
    // A pinned reference must be among the image's repository digests.
    if let Ok(r) = kubeify_core::validate::ImageRef::parse(image)
        && let Some(d) = r.digest()
        && !inspect
            .repo_digests
            .iter()
            .flatten()
            .any(|x| x.ends_with(&format!("@{d}")))
    {
        return Some(format!(
            "The image on this server doesn’t match the exact version {d}."
        ));
    }
    None
}

/// Scans `cmd.images`.
///
/// # Errors
///
/// Invalid command or Docker unreachable; per-image problems are reported
/// per image (`unavailable` / `failed`).
pub async fn scan(
    rt: &Runtime,
    cmd: &pb::ImageScan,
    progress: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::ImageScanResult, RuntimeError> {
    if cmd.images.is_empty() || cmd.images.len() > MAX_IMAGES {
        return Err(RuntimeError::new(
            "invalid_command",
            format!("name 1 to {MAX_IMAGES} images"),
        ));
    }
    if !kubeify_core::validate::ImageRef::parse(&cmd.scanner_image).is_ok_and(|r| r.is_pinned()) {
        return Err(RuntimeError::new(
            "invalid_command",
            "Choose an exact version of the scanner image.",
        ));
    }
    let docker = rt.client()?;
    // One scan at a time on this server.
    let _guard = tokio::select! {
        g = lock().lock() => g,
        () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
    };
    let limits = Limits::of(cmd);
    let scanner = &cmd.scanner_image;
    let mut out = pb::ImageScanResult::default();
    let all = |status: &str, msg: &str| -> Vec<pb::ImageScanReport> {
        cmd.images.iter().map(|i| report(i, status, msg)).collect()
    };
    if let Err(e) = super::pull(&docker, scanner, None, &super::ops::Quiet).await {
        out.reports = all(
            "unavailable",
            &format!("cannot pull the scanner image: {}", e.message),
        );
        return Ok(out);
    }
    docker
        .create_volume(bollard::models::VolumeCreateRequest {
            name: Some(DB_VOLUME.into()),
            labels: Some(HashMap::from([
                (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
                (naming::LABEL_ROLE.to_owned(), ROLE_VULNSCAN.to_owned()),
            ])),
            ..Default::default()
        })
        .await
        .map_err(|e| RuntimeError::docker("scan_failed", "creating the database volume", &e))?;

    super::stage(
        progress,
        5,
        "database",
        "Checking the vulnerability database",
    );
    // The image store decides how an image's platform image is found.
    let (store, root) = match store(rt.socket(), cancel).await {
        Ok(s) => s,
        Err(why) => {
            out.reports = all("unavailable", &why);
            return Ok(out);
        }
    };
    let mut info = db_info(&docker, scanner, limits, cancel).await;
    let max_age = Duration::from_secs(u64::from(cmd.db_max_age_seconds));
    let stale = info.updated_at.is_empty() || older_than(&info.downloaded_at, max_age);
    if cmd.db_max_age_seconds > 0 && stale {
        let (_, free) = crate::facts::disk(Path::new(&root));
        if free != 0 && free < DB_SPACE {
            out.db_error = format!(
                "not enough disk space to download the vulnerability database ({} MiB free on {root}, 4096 MiB needed)",
                free >> 20
            );
        } else {
            super::stage(
                progress,
                10,
                "database",
                "Downloading the vulnerability database",
            );
            if let Err(e) = download(&docker, scanner, false, limits, cancel).await {
                out.db_error = format!("cannot download the vulnerability database: {e}");
            }
            info = db_info(&docker, scanner, limits, cancel).await;
        }
    }
    if cancel.is_cancelled() {
        return Err(RuntimeError::new("cancelled", "cancelled"));
    }
    out.scanner_version = info.version.clone();
    out.db_updated_at = info.updated_at.clone();
    if info.updated_at.is_empty() {
        let why = if out.db_error.is_empty() {
            "no vulnerability database on this server".to_owned()
        } else {
            out.db_error.clone()
        };
        out.reports = all("unavailable", &why);
        return Ok(out);
    }

    let base = rt.state_dir().join("vulnscan");
    let mut java_tried = false;
    let n = u32::try_from(cmd.images.len()).unwrap_or(1).max(1);
    for (i, image) in cmd.images.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(RuntimeError::new("cancelled", "cancelled"));
        }
        let pct = 20 + u32::try_from(i).unwrap_or(0) * 75 / n;
        super::stage(progress, pct, "scan", &format!("Scanning {image}"));
        let r = scan_one(
            rt.socket(),
            &docker,
            scanner,
            image,
            &base,
            cmd,
            limits,
            store,
            &mut java_tried,
            cancel,
        )
        .await;
        out.reports.push(r);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn scan_one(
    socket: &str,
    docker: &Docker,
    scanner: &str,
    image: &str,
    base: &Path,
    cmd: &pb::ImageScan,
    limits: Limits,
    store: Store,
    java_tried: &mut bool,
    cancel: &CancellationToken,
) -> pb::ImageScanReport {
    // Read with bounds (Sol R4 F3); Docker not answering is `unavailable`.
    let inspect: bollard::models::ImageInspect = match super::engine_http::get_json(
        socket,
        &format!("/images/{}/json", super::engine_http::encode_name(image)),
        "scan_failed",
        cancel,
    )
    .await
    {
        Ok(i) => i,
        Err(e) if e.code == super::engine_http::NOT_FOUND => {
            return report(image, "failed", "the image is not on this server");
        }
        Err(e) => {
            return report(
                image,
                status_of(e.code),
                format!("inspecting the image: {}", e.message),
            );
        }
    };
    if let Some(why) = local_mismatch(image, &inspect) {
        return report(image, "failed", why);
    }
    let Some(id) = inspect.id.clone().filter(|i| is_digest(i)) else {
        return report(image, "failed", "the Engine reported no image ID");
    };
    // Its platform images, and which of them this server's containers use.
    let detail: bollard::models::ImageInspect = match super::engine_http::get_json(
        socket,
        &format!("/images/{id}/json?manifests=1"),
        "scan_failed",
        cancel,
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            return report(
                image,
                status_of(e.code),
                format!("inspecting the image: {}", e.message),
            );
        }
    };
    let target = match resolve_target(&detail, expected_platform(cmd).as_deref(), store) {
        Ok(t) => t,
        Err((status, why)) => return report(image, status, why),
    };
    let size = u64::try_from(inspect.size.unwrap_or(0)).unwrap_or(0);
    // The parent stays private (0700): the scanner, root without
    // capabilities, only sees the run's own directory, which it must be
    // able to write whoever owns it.
    if let Err(e) = dir_with_mode(base, 0o700) {
        return report(image, "failed", e.message);
    }
    let (_, free) = crate::facts::disk(base);
    if free != 0 && free < size.saturating_add(IMAGE_SPACE_MARGIN) {
        return report(
            image,
            "unavailable",
            format!(
                "not enough disk space to scan it ({} MiB free, {} MiB needed)",
                free >> 20,
                (size + IMAGE_SPACE_MARGIN) >> 20
            ),
        );
    }
    let work = base.join(suffix());
    let result = async {
        dir_with_mode(&work, 0o777)?;
        dir_with_mode(&work.join("tmp"), 0o777)?;
        let archive = work.join("image.tar");
        let budget = export_budget(cmd.export_max_bytes, size);
        save(
            socket,
            &id,
            target.export_platform.as_deref(),
            &archive,
            budget,
            cancel,
        )
        .await?;
        // Exactly the platform image chosen: the scanner reads one image.
        let held = tokio::task::spawn_blocking({
            let archive = archive.clone();
            move || archive_images(&archive)
        })
        .await
        .map_err(|e| RuntimeError::new("scan_failed", e.to_string()))?
        .map_err(|e| RuntimeError::new("scan_failed", format!("reading the saved image: {e}")))?;
        if held != 1 {
            return Err(RuntimeError::new(
                "scan_failed",
                format!("the saved image holds {held} images, not just {}", target.platform),
            ));
        }
        loop {
            let args = [
                "image",
                "--input",
                "/work/image.tar",
                "--cache-dir",
                "/cache",
                "--skip-db-update",
                "--skip-java-db-update",
                "--offline-scan",
                "--cache-backend",
                "memory",
                "--scanners",
                "vuln",
                "--list-all-pkgs=false",
                "--format",
                "json",
                "--output",
                "/work/report.json",
                "--quiet",
                "--no-progress",
                "--skip-version-check",
                "--disable-telemetry",
            ]
            .map(str::to_owned)
            .to_vec();
            let ran = run(
                docker,
                container_body(scanner, args, Access::Offline, Some(&work), limits),
                SCAN_TIMEOUT,
                cancel,
            )
            .await?;
            if ran.code == 0 {
                break;
            }
            if vulnscan::needs_java_db(&ran.stderr) {
                if *java_tried || cmd.db_max_age_seconds == 0 {
                    return Err(RuntimeError::new(
                        "scan_unavailable",
                        "the image has Java archives and this server has no Java vulnerability database",
                    ));
                }
                *java_tried = true;
                if let Err(e) = download(docker, scanner, true, limits, cancel).await {
                    return Err(RuntimeError::new(
                        "scan_unavailable",
                        format!("the image has Java archives and the Java vulnerability database cannot be downloaded: {e}"),
                    ));
                }
                continue;
            }
            return Err(RuntimeError::new("scan_failed", last_error(&ran.stderr)));
        }
        let path = work.join("report.json");
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len == 0 || len > MAX_REPORT {
            return Err(RuntimeError::new(
                "scan_failed",
                format!("the scanner's report is empty or too large ({len} bytes)"),
            ));
        }
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| RuntimeError::new("scan_failed", format!("reading the report: {e}")))?;
        let top = if cmd.top_findings == 0 {
            vulnscan::TOP_FINDINGS
        } else {
            (cmd.top_findings as usize).min(500)
        };
        let summary = vulnscan::summarize_trivy(&bytes, top)
            .map_err(|e| RuntimeError::new("scan_failed", e.to_string()))?;
        serde_json::to_string(&summary)
            .map_err(|e| RuntimeError::new("scan_failed", e.to_string()))
    }
    .await;
    let _ = std::fs::remove_dir_all(&work);
    match result {
        Ok(summary_json) => pb::ImageScanReport {
            image: image.to_owned(),
            status: "ok".into(),
            error: String::new(),
            summary_json,
            image_id: id,
            platform: target.platform,
            platform_digest: target.key,
            platform_digest_kind: target.kind.to_owned(),
        },
        Err(e) => report(image, status_of(e.code), e.message),
    }
}

/// The report status of an error: Docker not answering (or not answering
/// in time) and a scan that cannot run here are `unavailable`, not a
/// failure of the image.
fn status_of(code: &str) -> &'static str {
    match code {
        "scan_unavailable" | "docker_unavailable" => "unavailable",
        _ => "failed",
    }
}

/// The most bytes an image export may write: `configured`, else the
/// image's size twice over plus [`IMAGE_SPACE_MARGIN`] (an export holds
/// the layers once, compressed or not, and some metadata).
fn export_budget(configured: u64, size: u64) -> u64 {
    if configured > 0 {
        configured
    } else {
        size.saturating_mul(2).saturating_add(IMAGE_SPACE_MARGIN)
    }
}

fn dir_with_mode(p: &Path, mode: u32) -> Result<(), RuntimeError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(p)
        .and_then(|()| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)))
        .map_err(|e| {
            RuntimeError::new(
                "scan_failed",
                format!("cannot prepare {}: {e}", p.display()),
            )
        })
}

/// Saves an image (by ID; `platform`: that platform image only) as a
/// `docker save` archive (inside the private run directory): at most
/// `budget` bytes, each part within [`super::engine_http::IDLE_TIMEOUT`],
/// until `cancel`. A partial archive is removed.
async fn save(
    socket: &str,
    id: &str,
    platform: Option<&str>,
    to: &Path,
    budget: u64,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    use super::engine_http::{IDLE_TIMEOUT, Read, copy, encode, get};
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(to)
        .await
        .map_err(|e| {
            RuntimeError::new("scan_failed", format!("cannot write {}: {e}", to.display()))
        })?;
    let path = match platform {
        Some(p) => format!("/images/{id}/get?platform={}", encode(p)),
        None => format!("/images/{id}/get"),
    };
    let saved = async {
        let res = get(socket, &path, "scan_failed", cancel).await?;
        let read = Read {
            max_bytes: budget,
            idle: IDLE_TIMEOUT,
        };
        copy(
            res.into_body(),
            &mut file,
            read,
            false,
            "scan_failed",
            cancel,
        )
        .await?;
        file.flush()
            .await
            .map_err(|e| RuntimeError::new("scan_failed", e.to_string()))
    }
    .await;
    if let Err(e) = saved {
        drop(file);
        let _ = tokio::fs::remove_file(to).await;
        return Err(RuntimeError::new(
            e.code,
            format!("saving the image: {}", e.message),
        ));
    }
    Ok(())
}

/// How many images a `docker save` archive holds (its `manifest.json`).
///
/// # Errors
///
/// An unreadable archive or one without `manifest.json`.
pub fn archive_images(path: &Path) -> Result<usize, String> {
    use std::io::{Read, Seek, SeekFrom};
    let text = |b: &[u8]| {
        let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    };
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut header = [0_u8; 512];
    loop {
        if f.read_exact(&mut header).is_err() || header.iter().all(|b| *b == 0) {
            return Err("no manifest.json in the archive".into());
        }
        let size_field = &header[124..136];
        let size: u64 = if size_field[0] & 0x80 != 0 {
            // GNU base-256.
            size_field[1..].iter().fold(0_u64, |n, b| {
                n.saturating_mul(256).saturating_add(u64::from(*b))
            })
        } else {
            u64::from_str_radix(text(size_field).trim(), 8).map_err(|e| e.to_string())?
        };
        let name = text(&header[0..100]);
        let prefix = text(&header[345..500]);
        let name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if name.trim_start_matches("./") == "manifest.json" && header[156] != b'5' {
            if size > 16 << 20 {
                return Err("manifest.json is too large".into());
            }
            let mut buf = vec![0_u8; usize::try_from(size).map_err(|e| e.to_string())?];
            f.read_exact(&mut buf).map_err(|e| e.to_string())?;
            let v: Vec<serde_json::Value> =
                serde_json::from_slice(&buf).map_err(|e| format!("manifest.json: {e}"))?;
            return Ok(v.len());
        }
        let padded = size.div_ceil(512) * 512;
        f.seek(SeekFrom::Current(
            i64::try_from(padded).map_err(|e| e.to_string())?,
        ))
        .map_err(|e| e.to_string())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_run_without_network_or_capabilities() {
        let limits = Limits::of(&pb::ImageScan::default());
        assert_eq!(limits.nano_cpus, 1_000_000_000);
        assert_eq!(limits.memory, 2048 << 20);
        let b = container_body(
            "scanner@sha256:x",
            vec![],
            Access::Offline,
            Some(Path::new("/var/lib/kubeify-agent/vulnscan/a")),
            limits,
        );
        let h = b.host_config.unwrap();
        assert_eq!(h.network_mode.as_deref(), Some("none"));
        assert_eq!(b.network_disabled, Some(true));
        assert_eq!(h.cap_drop, Some(vec!["ALL".to_owned()]));
        assert!(h.cap_add.is_none());
        assert_eq!(h.readonly_rootfs, Some(true));
        let mounts = h.mounts.unwrap();
        assert_eq!(mounts[0].read_only, Some(true), "the database is read-only");
        assert_eq!(mounts[1].target.as_deref(), Some("/work"));
        assert!(h.cpu_shares.unwrap() < 1024);

        let d = container_body("s@sha256:x", vec![], Access::Download, None, limits);
        let h = d.host_config.unwrap();
        assert_eq!(h.network_mode, None, "downloads use the default network");
        assert_eq!(h.mounts.unwrap()[0].read_only, Some(false));
        assert_eq!(h.cap_drop, Some(vec!["ALL".to_owned()]));
    }

    #[test]
    fn limits_are_clamped() {
        let l = Limits::of(&pb::ImageScan {
            cpu_millis: 1,
            memory_mib: 1 << 30,
            ..Default::default()
        });
        assert_eq!(l.nano_cpus, 100_000_000);
        assert_eq!(l.memory, 16384 << 20);
    }

    #[test]
    fn errors_and_ages() {
        assert_eq!(
            last_error("2026-12-10T17:21:47Z\tFATAL\tFatal error\trun error: boom\n\n"),
            "Fatal error\trun error: boom"
        );
        assert_eq!(last_error(""), "the scanner failed");
        // Docker not answering is not the image's failure (Sol R4 F3).
        assert_eq!(status_of("docker_unavailable"), "unavailable");
        assert_eq!(status_of("scan_unavailable"), "unavailable");
        assert_eq!(status_of(super::super::engine_http::NOT_FOUND), "failed");
        assert_eq!(status_of("scan_failed"), "failed");
        assert!(older_than("", Duration::from_secs(60)));
        assert!(older_than("2020-01-01T00:00:00Z", Duration::from_secs(60)));
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        assert!(!older_than(&now, Duration::from_secs(3600)));
    }

    fn manifest(
        n: u8,
        arch: &str,
        variant: Option<&str>,
        available: bool,
        containers: &[&str],
    ) -> bollard::models::ImageManifestSummary {
        use bollard::models::{
            ImageManifestSummary, ImageManifestSummaryImageData, ImageManifestSummaryKindEnum,
            OciPlatform,
        };
        ImageManifestSummary {
            id: format!("sha256:{}", format!("{n:02x}").repeat(32)),
            available,
            kind: Some(ImageManifestSummaryKindEnum::IMAGE),
            image_data: Some(ImageManifestSummaryImageData {
                platform: OciPlatform {
                    os: Some("linux".into()),
                    architecture: Some(arch.into()),
                    variant: variant.map(str::to_owned),
                    ..Default::default()
                },
                containers: containers.iter().map(|c| (*c).to_owned()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn index(
        manifests: Vec<bollard::models::ImageManifestSummary>,
    ) -> bollard::models::ImageInspect {
        bollard::models::ImageInspect {
            id: Some(format!("sha256:{}", "aa".repeat(32))),
            descriptor: Some(bollard::models::OciDescriptor::default()),
            os: Some("linux".into()),
            architecture: Some("amd64".into()),
            manifests: Some(manifests),
            ..Default::default()
        }
    }

    /// Sol R2 #6: the platform image the server's containers use is
    /// exported alone and keys the results (arm/v6 and arm/v7 of one index
    /// are different images).
    #[test]
    fn the_scanned_platform_image_is_the_one_containers_use() {
        let attestation = bollard::models::ImageManifestSummary {
            id: format!("sha256:{}", "ff".repeat(32)),
            available: true,
            kind: Some(bollard::models::ImageManifestSummaryKindEnum::ATTESTATION),
            ..Default::default()
        };
        // Two arm variants local; a container runs v6.
        let i = index(vec![
            manifest(1, "arm", Some("v7"), true, &[]),
            manifest(2, "arm", Some("v6"), true, &["c1"]),
            manifest(3, "amd64", None, false, &[]),
            attestation,
        ]);
        let t = resolve_target(&i, Some("linux/arm"), CONTAINERD).unwrap();
        assert_eq!(t.key, format!("sha256:{}", "02".repeat(32)));
        assert_eq!(t.kind, "manifest");
        assert_eq!(t.platform, "linux/arm/v6");
        let p: serde_json::Value =
            serde_json::from_str(t.export_platform.as_deref().unwrap()).unwrap();
        assert_eq!(
            p,
            serde_json::json!({"os": "linux", "architecture": "arm", "variant": "v6"})
        );
        // No container uses either: ambiguous, not scanned.
        let i = index(vec![
            manifest(1, "arm", Some("v7"), true, &[]),
            manifest(2, "arm", Some("v6"), true, &[]),
        ]);
        let (st, why) = resolve_target(&i, Some("linux/arm"), CONTAINERD).unwrap_err();
        assert_eq!(st, "failed");
        assert!(why.contains("several variants"), "{why}");
        // The only one of the server's platform (others not pulled).
        let i = index(vec![
            manifest(1, "amd64", None, true, &[]),
            manifest(2, "arm64", Some("v8"), false, &[]),
        ]);
        assert_eq!(
            resolve_target(&i, Some("linux/amd64"), CONTAINERD)
                .unwrap()
                .platform,
            "linux/amd64"
        );
        // Containers run another platform than the server's.
        let i = index(vec![manifest(2, "arm64", Some("v8"), true, &["c"])]);
        let (st, why) = resolve_target(&i, Some("linux/amd64"), CONTAINERD).unwrap_err();
        assert_eq!(st, "failed");
        assert!(why.contains("not linux/amd64"), "{why}");
        // Containers of two platforms: the server's own.
        let i = index(vec![
            manifest(1, "amd64", None, true, &["a"]),
            manifest(2, "arm64", Some("v8"), true, &["b"]),
        ]);
        assert_eq!(
            resolve_target(&i, Some("linux/amd64"), CONTAINERD)
                .unwrap()
                .key,
            format!("sha256:{}", "01".repeat(32))
        );
        // Sol R3 F5: an Engine below API 1.48 on the containerd store
        // (it reports neither `Descriptor` nor `Manifests`) is not taken
        // for the classic store.
        let mut i = index(vec![]);
        i.manifests = None;
        i.descriptor = None;
        let old = Store {
            api: (1, 47),
            containerd: true,
        };
        let (st, why) = resolve_target(&i, Some("linux/amd64"), old).unwrap_err();
        assert_eq!(st, "unavailable");
        assert!(why.contains("API 1.47") && why.contains("1.48"), "{why}");
        // With a list, too: below 1.48 it is not trusted.
        let listed = index(vec![manifest(1, "amd64", None, true, &["a"])]);
        assert_eq!(
            resolve_target(&listed, Some("linux/amd64"), old)
                .unwrap_err()
                .0,
            "unavailable"
        );
        // API 1.48 on the containerd store listing nothing available here.
        let (st, _) = resolve_target(&i, Some("linux/amd64"), CONTAINERD).unwrap_err();
        assert_eq!(st, "failed");
        // The classic store (any API version): the image itself, by its ID,
        // whatever the inspection holds.
        for api in [(1, 41), (1, 48), (1, 51)] {
            let classic = Store {
                api,
                containerd: false,
            };
            for inspected in [&i, &listed] {
                let t = resolve_target(inspected, Some("linux/amd64"), classic).unwrap();
                assert_eq!(
                    (t.kind, t.key.as_str(), t.export_platform),
                    ("image_id", inspected.id.as_deref().unwrap(), None)
                );
            }
            let (st, _) = resolve_target(&i, Some("linux/arm64"), classic).unwrap_err();
            assert_eq!(st, "failed");
        }
    }

    const CONTAINERD: Store = Store {
        api: (1, 48),
        containerd: true,
    };

    #[test]
    fn the_engine_store_is_read_not_guessed() {
        assert_eq!(parse_api_version("1.48"), Some((1, 48)));
        assert_eq!(parse_api_version(" 1.51 "), Some((1, 51)));
        assert_eq!(parse_api_version("2.0"), Some((2, 0)));
        assert_eq!(parse_api_version("1"), None);
        assert_eq!(parse_api_version("one.two"), None);
        let kv = |k: &str, v: &str| vec![k.to_owned(), v.to_owned()];
        assert!(is_containerd_store(&[kv(
            "driver-type",
            "io.containerd.snapshotter.v1"
        )]));
        assert!(!is_containerd_store(&[
            kv("Backing Filesystem", "extfs"),
            kv("Supports d_type", "true"),
        ]));
        assert!(!is_containerd_store(&[]));
    }

    #[test]
    fn exports_have_a_byte_budget() {
        assert_eq!(export_budget(0, 0), 1 << 30);
        assert_eq!(export_budget(0, 100 << 20), (200 << 20) + (1 << 30));
        assert_eq!(export_budget(5 << 30, 100 << 20), 5 << 30);
        assert_eq!(export_budget(0, u64::MAX), u64::MAX);
        assert_eq!(status_of("docker_unavailable"), "unavailable");
        assert_eq!(status_of("scan_unavailable"), "unavailable");
        assert_eq!(status_of("scan_failed"), "failed");
    }

    /// Sol R3 F3: a stalled or oversized export stops and leaves no
    /// partial archive.
    #[tokio::test]
    async fn a_bounded_export_removes_its_partial_archive() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0_u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await;
                    // 8 KiB, then nothing.
                    for _ in 0..8 {
                        let _ = s.write_all(b"400\r\n").await;
                        let _ = s.write_all(&[0_u8; 1024]).await;
                        let _ = s.write_all(b"\r\n").await;
                    }
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                });
            }
        });
        let socket = format!("unix://{}", sock.display());
        let cancel = CancellationToken::new();
        // Over the budget.
        let to = dir.path().join("over.tar");
        let e = save(&socket, "sha256:aa", None, &to, 4096, &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "scan_failed", "{}", e.message);
        assert!(e.message.contains("larger than"), "{}", e.message);
        assert!(!to.exists(), "the partial archive is removed");
        // Within the budget, then stalled: cancelled (the idle limit is a
        // minute; cancellation is what a test can wait for).
        let to = dir.path().join("stalled.tar");
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            c.cancel();
        });
        let e = save(&socket, "sha256:aa", None, &to, 1 << 20, &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "cancelled", "{}", e.message);
        assert!(!to.exists(), "the partial archive is removed");
    }

    #[test]
    fn archives_are_counted_by_their_manifest() {
        fn entry(out: &mut Vec<u8>, name: &str, body: &[u8]) {
            let mut h = [0_u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}\0", body.len());
            h[124..136].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            out.extend_from_slice(&h);
            out.extend_from_slice(body);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image.tar");
        let mut tar = Vec::new();
        entry(&mut tar, "blobs/sha256/abc", &[7_u8; 1000]);
        entry(
            &mut tar,
            "manifest.json",
            br#"[{"Config":"a"},{"Config":"b"}]"#,
        );
        tar.extend_from_slice(&[0_u8; 1024]);
        std::fs::write(&path, &tar).unwrap();
        assert_eq!(archive_images(&path).unwrap(), 2);
        let mut one = Vec::new();
        entry(&mut one, "manifest.json", br#"[{"Config":"a"}]"#);
        one.extend_from_slice(&[0_u8; 1024]);
        std::fs::write(&path, &one).unwrap();
        assert_eq!(archive_images(&path).unwrap(), 1);
        std::fs::write(&path, [0_u8; 1024]).unwrap();
        assert!(archive_images(&path).is_err());
    }
}
