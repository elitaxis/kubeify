//! Kubernetes mode: the pipeline's sources and targets through `pods/exec`
//! (the counterpart of [`super::docker_io`] for resources in an
//! environment bound to a cluster).
//!
//! The agent connects to the cluster's API server with a short-lived
//! ServiceAccount token the control plane minted for this run
//! (`KubeEndpoint`): its Role only allows `pods/exec` on the pods named in
//! the command, and the control plane deletes the ServiceAccount — which
//! revokes the token — when the run ends. Dump credentials stay in the
//! database pod's own environment (`sh -c` expands them there); the
//! content key and destination credentials stay on this agent. Plaintext
//! streams from the exec into the encryptor (and from the decryptor into
//! the exec) and never touches a disk.

use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, AttachParams};
use kubeify_backup::destination::ObjectReader;
use kubeify_proto::agent::v1 as pb;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::docker::RuntimeError;

/// Captured stderr / output of an exec (bytes).
const OUTPUT_CAP: usize = 64 * 1024;

/// A client for the run's cluster (token auth, CA pinned, no proxy).
pub fn client(e: &pb::KubeEndpoint) -> Result<kube::Client, RuntimeError> {
    // kube's rustls client needs a process-wide crypto provider; Kubeify
    // uses ring (a no-op when one is installed).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url: http::Uri = e
        .api_url
        .parse()
        .map_err(|_| RuntimeError::new("invalid_command", "cluster API URL"))?;
    if url.scheme_str() != Some("https") {
        return Err(RuntimeError::new(
            "invalid_command",
            "the cluster API URL must use https",
        ));
    }
    if e.token.is_empty() || e.ca_der.is_empty() {
        return Err(RuntimeError::new(
            "invalid_command",
            "cluster token or CA missing",
        ));
    }
    let mut cfg = kube::Config::new(url);
    cfg.root_cert = Some(e.ca_der.clone());
    cfg.accept_invalid_certs = false;
    cfg.tls_server_name = (!e.tls_server_name.is_empty()).then(|| e.tls_server_name.clone());
    cfg.auth_info.token = Some(e.token.clone().into());
    cfg.proxy_url = None;
    cfg.connect_timeout = Some(Duration::from_secs(15));
    // Exec streams can stay quiet for long (a dump waiting on a lock).
    cfg.read_timeout = None;
    cfg.default_retry = false;
    kube::Client::try_from(cfg)
        .map_err(|e| RuntimeError::new("cluster_unreachable", format!("Kubernetes client: {e}")))
}

fn params(container: &str, stdin: bool) -> AttachParams {
    let mut p = AttachParams::default()
        .stdin(stdin)
        .stdout(true)
        .stderr(true);
    if !container.is_empty() {
        p = p.container(container.to_owned());
    }
    p
}

fn exec_error(code: &'static str, what: &str, e: &kube::Error) -> RuntimeError {
    RuntimeError::new(code, format!("{what}: {e}"))
}

/// The exit code of a finished exec (`-1`: unknown, e.g. the connection
/// broke).
fn exit_code(st: Option<&k8s_openapi::apimachinery::pkg::apis::meta::v1::Status>) -> i64 {
    match st {
        Some(s) if s.status.as_deref() == Some("Success") => 0,
        Some(s) => s
            .details
            .as_ref()
            .and_then(|d| d.causes.as_ref())
            .and_then(|c| c.iter().find(|c| c.reason.as_deref() == Some("ExitCode")))
            .and_then(|c| c.message.as_deref())
            .and_then(|m| m.parse().ok())
            .unwrap_or(-1),
        None => -1,
    }
}

fn status_message(st: Option<&k8s_openapi::apimachinery::pkg::apis::meta::v1::Status>) -> String {
    st.and_then(|s| s.message.clone()).unwrap_or_default()
}

async fn read_capped(mut r: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = OUTPUT_CAP.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
}

/// Runs `cmd` in `pod`/`container`; its stdout is the returned stream. A
/// non-zero exit ends the stream with an error (so a failed dump is a
/// failed backup, never a truncated one).
pub async fn exec_stdout(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    container: &str,
    cmd: Vec<String>,
) -> Result<ObjectReader, RuntimeError> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut proc = api
        .exec(pod, cmd, &params(container, false))
        .await
        .map_err(|e| exec_error("backup_source_failed", "exec", &e))?;
    let mut stdout = proc
        .stdout()
        .ok_or_else(|| RuntimeError::new("backup_source_failed", "exec has no stdout"))?;
    let stderr = proc.stderr();
    let status = proc.take_status();
    let (tx, mut rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    tokio::spawn(async move {
        let err_task = tokio::spawn(async move {
            match stderr {
                Some(s) => read_capped(s).await,
                None => Vec::new(),
            }
        });
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        // The pipeline gave up (it removes what it wrote).
                        proc.abort();
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(format!("exec stream: {e}"))))
                        .await;
                    proc.abort();
                    return;
                }
            }
        }
        let st = match status {
            Some(s) => s.await,
            None => None,
        };
        let stderr = err_task.await.unwrap_or_default();
        let code = exit_code(st.as_ref());
        if code != 0 {
            let mut msg = String::from_utf8_lossy(&stderr).trim().to_owned();
            if msg.is_empty() {
                msg = status_message(st.as_ref());
            }
            let _ = tx
                .send(Err(std::io::Error::other(format!(
                    "the dump exited with status {code}{}",
                    if msg.is_empty() {
                        String::new()
                    } else {
                        format!(": {msg}")
                    }
                ))))
                .await;
        }
        let _ = proc.join().await;
    });
    let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
    Ok(Box::pin(tokio_util::io::StreamReader::new(stream)))
}

/// Runs `cmd` with `input` on stdin (closed at EOF); returns the exit
/// code, the bytes fed and the combined output (capped).
pub async fn exec_stdin<R: AsyncRead + Unpin + Send>(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    container: &str,
    cmd: Vec<String>,
    mut input: R,
) -> Result<super::docker_io::ExecResult, RuntimeError> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut proc = api
        .exec(pod, cmd, &params(container, true))
        .await
        .map_err(|e| exec_error("restore_failed", "exec", &e))?;
    let mut stdin = proc
        .stdin()
        .ok_or_else(|| RuntimeError::new("restore_failed", "exec has no stdin"))?;
    let stdout = proc.stdout();
    let stderr = proc.stderr();
    let status = proc.take_status();
    let out_task = tokio::spawn(async move {
        match stdout {
            Some(s) => read_capped(s).await,
            None => Vec::new(),
        }
    });
    let err_task = tokio::spawn(async move {
        match stderr {
            Some(s) => read_capped(s).await,
            None => Vec::new(),
        }
    });
    let copied = tokio::io::copy(&mut input, &mut stdin).await;
    // EOF for the command (v5.channel.k8s.io close signal).
    let _ = stdin.shutdown().await;
    drop(stdin);
    let st = match status {
        Some(s) => s.await,
        None => None,
    };
    let mut output = out_task.await.unwrap_or_default();
    output.extend(err_task.await.unwrap_or_default());
    let _ = proc.join().await;
    let bytes = copied.map_err(|e| {
        RuntimeError::new(
            "restore_failed",
            format!("streaming into the pod failed: {e}"),
        )
    })?;
    let mut text = String::from_utf8_lossy(&output).into_owned();
    if text.trim().is_empty() {
        text = status_message(st.as_ref());
    }
    Ok(super::docker_io::ExecResult {
        exit_code: exit_code(st.as_ref()),
        bytes,
        output: text,
    })
}

/// Runs `cmd` and returns its exit code and output (readiness checks,
/// verification), bounded by `timeout`.
pub async fn exec_output(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    container: &str,
    cmd: Vec<String>,
    timeout: Duration,
) -> Result<(i64, String), RuntimeError> {
    let run = async {
        let r = exec_stdin(client, ns, pod, container, cmd, tokio::io::empty()).await?;
        Ok::<_, RuntimeError>((r.exit_code, r.output))
    };
    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| RuntimeError::new("timeout", "the command did not finish in time"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Status, StatusCause, StatusDetails};

    #[test]
    fn exit_codes() {
        assert_eq!(exit_code(None), -1);
        let ok = Status {
            status: Some("Success".into()),
            ..Status::default()
        };
        assert_eq!(exit_code(Some(&ok)), 0);
        let failed = Status {
            status: Some("Failure".into()),
            reason: Some("NonZeroExitCode".into()),
            details: Some(StatusDetails {
                causes: Some(vec![StatusCause {
                    reason: Some("ExitCode".into()),
                    message: Some("137".into()),
                    ..StatusCause::default()
                }]),
                ..StatusDetails::default()
            }),
            ..Status::default()
        };
        assert_eq!(exit_code(Some(&failed)), 137);
    }

    #[test]
    fn endpoint_is_checked() {
        let mut e = pb::KubeEndpoint {
            api_url: "http://10.0.0.1:6443".into(),
            ca_der: vec![vec![1]],
            tls_server_name: String::new(),
            token: "t".into(),
        };
        assert!(client(&e).is_err(), "plain http refused");
        e.api_url = "https://10.0.0.1:6443".into();
        e.token.clear();
        assert!(client(&e).is_err(), "token required");
    }
}
