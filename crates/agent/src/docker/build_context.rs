//! Build contexts uploaded with `kubeify build` (decision n88): the
//! context source of a `BuildImage` next to the Git checkout.
//!
//! The bytes come over the agent's own mTLS channel
//! (`AgentControl.FetchBuildContext`, which only answers the build server
//! the build was dispatched to). On their way into the build workspace
//! they are counted and hashed (the stored SHA-256 must match) and every
//! entry is checked again under the extraction policy
//! ([`kubeify_core::deploy::context::walk`]: no absolute paths, `..`,
//! devices, links leading outside, entries beneath links, duplicate
//! paths; caps on entries and unpacked bytes). What reaches `tar -x` in
//! the build container is the normalized archive `walk` writes (owner
//! 0:0, plain modes), never the upload itself.

use std::io::{Read, Write};

use bytes::Bytes;
use kubeify_core::deploy::context::{self, Limits};
use kubeify_proto::agent::v1 as pb;
use sha2::Digest as _;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::build::{Stdin, Workspace, run_in};
use super::github_runner::CacheClient;
use super::{Report, RuntimeError};

/// The control-plane client the agent's control stream keeps current.
pub(crate) type Clients = tokio::sync::watch::Sender<Option<CacheClient>>;

/// Reads the compressed bytes on a blocking thread.
struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(b) => self.current = b,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        let _ = self.current.split_to(n);
        Ok(n)
    }
}

/// Hands the normalized archive to the exec's standard input. Once
/// `poisoned` (the archive was refused) it writes nothing more, so the
/// end-of-archive marker `tar::Builder` writes when dropped never turns a
/// refused archive into a complete-looking prefix.
struct ChannelWriter {
    tx: mpsc::Sender<Bytes>,
    poisoned: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("the build context was refused"));
        }
        self.tx
            .blocking_send(Bytes::copy_from_slice(buf))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tar stopped"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn limits(r: &pb::BuildContextRef) -> Limits {
    let d = Limits::default();
    Limits {
        max_unpacked_bytes: if r.max_unpacked_bytes == 0 {
            d.max_unpacked_bytes
        } else {
            r.max_unpacked_bytes.min(d.max_unpacked_bytes)
        },
        max_files: if r.max_files == 0 {
            d.max_files
        } else {
            r.max_files.min(d.max_files)
        },
        // The same path budget as the control plane's check.
        max_path_bytes: d.max_path_bytes,
    }
}

fn unavailable(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::new("context_unavailable", msg)
}

/// Receives the stored bytes into `tx`, checking the size, the end marker
/// and the SHA-256.
async fn download(
    clients: &Clients,
    r: &pb::BuildContextRef,
    build_id: &str,
    tx: mpsc::Sender<Bytes>,
) -> Result<u64, RuntimeError> {
    let mut client = clients
        .borrow()
        .clone()
        .ok_or_else(|| unavailable("This server isn’t connected to the main Kubeify server."))?;
    let mut stream = client
        .fetch_build_context(pb::BuildContextRequest {
            context_id: r.context_id.clone(),
            build_id: build_id.to_owned(),
        })
        .await
        .map_err(|s| unavailable(format!("cannot fetch the build context: {}", s.message())))?
        .into_inner();
    let mut check = Integrity::new(r);
    let mut tx = Some(tx);
    loop {
        let chunk = stream
            .message()
            .await
            .map_err(|s| unavailable(format!("fetching the build context: {}", s.message())))?
            .ok_or_else(|| unavailable("the build context arrived incomplete"))?;
        if chunk.complete {
            break;
        }
        check.add(&chunk.data)?;
        // The checker may stop before the end (a refusal is its verdict;
        // after a clean end it reads to EOF): the rest is still counted
        // and hashed, so the context is never complete unchecked.
        if let Some(t) = &tx
            && t.send(Bytes::from(chunk.data)).await.is_err()
        {
            tx = None;
        }
    }
    drop(tx);
    check.verify()
}

/// The size and SHA-256 every fetched byte is checked against.
struct Integrity<'a> {
    r: &'a pb::BuildContextRef,
    hash: sha2::Sha256,
    size: u64,
}

impl<'a> Integrity<'a> {
    fn new(r: &'a pb::BuildContextRef) -> Self {
        Self {
            r,
            hash: sha2::Sha256::new(),
            size: 0,
        }
    }

    fn add(&mut self, data: &[u8]) -> Result<(), RuntimeError> {
        self.size += data.len() as u64;
        if self.size > self.r.size_bytes {
            return Err(unavailable("the build context is larger than recorded"));
        }
        self.hash.update(data);
        Ok(())
    }

    fn verify(self) -> Result<u64, RuntimeError> {
        let got = hex(&self.hash.finalize());
        if self.size != self.r.size_bytes || !got.eq_ignore_ascii_case(&self.r.sha256) {
            return Err(unavailable(
                "the build context's bytes do not match what was uploaded",
            ));
        }
        Ok(self.size)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `walk` from the download channel into the exec's channel.
fn sanitize(
    rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
    lim: &Limits,
) -> Result<context::Stats, context::ContextError> {
    let poisoned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut builder = tar::Builder::new(ChannelWriter {
        tx,
        poisoned: poisoned.clone(),
    });
    let stats = context::walk(
        ChannelReader {
            rx,
            current: Bytes::new(),
        },
        lim,
        Some(&mut builder),
    );
    if stats.is_err() {
        poisoned.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    drop(builder);
    stats
}

/// Fetches, checks and unpacks the uploaded context into `/workspace`.
pub(super) async fn fetch(
    docker: &bollard::Docker,
    ws: &Workspace,
    r: &pb::BuildContextRef,
    build_id: &str,
    clients: &Clients,
    cancel: &CancellationToken,
    report: &dyn Report,
) -> Result<(), RuntimeError> {
    if r.context_id.is_empty() || r.sha256.len() != 64 {
        return Err(RuntimeError::new("invalid_command", "no build context"));
    }
    let lim = limits(r);
    let (in_tx, in_rx) = mpsc::channel::<Bytes>(8);
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(8);
    let check = tokio::task::spawn_blocking(move || sanitize(in_rx, out_tx, &lim));
    let none = kubeify_core::deploy::build::Scrubber::default();
    let unpack = run_in(
        docker,
        ws,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "umask 022 && tar -x -o -f - -C /workspace".into(),
        ],
        Some(Stdin::Stream(out_rx)),
        cancel,
        &none,
    );
    let (got, unpacked) = tokio::join!(download(clients, r, build_id, in_tx), unpack);
    let checked = check.await.map_err(|e| {
        RuntimeError::new("build_failed", format!("checking the build context: {e}"))
    })?;
    // The policy's verdict first, then the transfer, then tar.
    let stats = match checked {
        Ok(s) => s,
        Err(e) => {
            return Err(RuntimeError::new(
                if e.code() == "context_write_failed" {
                    "build_failed"
                } else {
                    e.code()
                },
                e.to_string(),
            ));
        }
    };
    let size = got?;
    let ran = unpacked?;
    if ran.0 != 0 {
        return Err(RuntimeError::new(
            "build_failed",
            format!(
                "cannot unpack the build context: {}",
                ran.1.trim().chars().take(300).collect::<String>()
            ),
        ));
    }
    report.log(
        pb::log_chunk::Stream::System,
        &format!(
            "[context] unpacked {} files, {} directories, {} links ({} bytes from {size} uploaded)",
            stats.files, stats.dirs, stats.symlinks, stats.unpacked_bytes
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_agent_never_raises_the_caps() {
        let r = pb::BuildContextRef {
            max_unpacked_bytes: u64::MAX,
            max_files: 0,
            ..Default::default()
        };
        let l = limits(&r);
        assert_eq!(l.max_unpacked_bytes, context::DEFAULT_MAX_UNPACKED_BYTES);
        assert_eq!(l.max_files, context::DEFAULT_MAX_FILES);
        let r = pb::BuildContextRef {
            max_unpacked_bytes: 10,
            max_files: 3,
            ..Default::default()
        };
        assert_eq!(
            limits(&r),
            Limits {
                max_unpacked_bytes: 10,
                max_files: 3,
                max_path_bytes: context::DEFAULT_MAX_PATH_BYTES,
            }
        );
    }

    #[test]
    fn every_byte_is_checked_whatever_the_checker_does() {
        let data = b"the uploaded bytes";
        let r = pb::BuildContextRef {
            sha256: hex(&<sha2::Sha256 as sha2::Digest>::digest(data)),
            size_bytes: data.len() as u64,
            ..Default::default()
        };
        let mut ok = Integrity::new(&r);
        ok.add(&data[..5]).unwrap();
        ok.add(&data[5..]).unwrap();
        assert_eq!(ok.verify().unwrap(), data.len() as u64);
        // Bytes the checker never read still count: a changed tail of the
        // same length fails the hash, a longer one the size at once.
        let mut bad = Integrity::new(&r);
        bad.add(&data[..5]).unwrap();
        bad.add(&[b'x'; 13]).unwrap();
        assert_eq!(bad.verify().unwrap_err().code, "context_unavailable");
        let mut long = Integrity::new(&r);
        long.add(&data[..5]).unwrap();
        assert!(long.add(b"something longer").is_err());
        // Short of the recorded size fails too.
        let mut short = Integrity::new(&r);
        short.add(&data[..5]).unwrap();
        assert!(short.verify().is_err());
    }

    #[test]
    fn channels_carry_a_hostile_archive_to_a_refusal() {
        // `walk` over the channel pair as `fetch` wires it.
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(8);
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(64);
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..9].copy_from_slice(b"../escape");
        h.set_size(0);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        let mut data = h.as_bytes().to_vec();
        data.extend([0_u8; 1024]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            in_tx.send(Bytes::from(data)).await.unwrap();
            drop(in_tx);
            let r =
                tokio::task::spawn_blocking(move || sanitize(in_rx, out_tx, &Limits::default()))
                    .await
                    .unwrap();
            assert_eq!(r.unwrap_err().code(), "context_path_invalid");
            // Nothing of it was written for tar.
            let mut n = 0;
            while let Ok(b) = out_rx.try_recv() {
                n += b.len();
            }
            assert_eq!(n, 0);
        });
    }
}
