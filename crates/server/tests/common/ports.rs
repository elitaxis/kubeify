//! Ports for listeners that bind later: a test server's agent listeners, a
//! container's published port, an agent's port range.
//!
//! Binding port 0, reading the port and dropping the listener is racy. The
//! kernel takes port 0 from the ephemeral range
//! (`net.ipv4.ip_local_port_range`, 32768-60999 by default), which is also
//! where every outgoing connection (the tests' own HTTP clients, Postgres,
//! Docker) gets its local port. Between the drop and the real bind another
//! connection can take the port, or keep it in TIME_WAIT for a minute, and
//! the bind fails with EADDRINUSE.
//!
//! So ports here come from 30000 up to the start of the ephemeral range, and
//! never past 49151: Docker Desktop forwards published ports to the Windows
//! host, where Hyper-V reserves blocks of the dynamic range (49152+) that a
//! bind here cannot see. Nothing takes such a port unless asked for it.
//!
//! No two callers get the same port. The range is split into blocks of
//! [`BLOCK`] ports, and a block is used only by the process holding an
//! exclusive lock on its file in `$TMPDIR/kubeify-test-ports` (parallel test
//! binaries, two `cargo test` runs, other crates' tests including this file),
//! and inside that process by one caller at a time. The kernel drops the
//! lock when the process exits, crash included. Each port is also checked
//! free (TCP and UDP, all interfaces) before it is handed out, which skips
//! ports other programs hold. Single ports fill blocks from the top of the
//! range down and windows from the bottom up, so single ports do not
//! fragment the room windows need.
//!
//! Shared by kubeify-server's tests and examples and kubeify-cli's tests
//! (via `#[path]`).
#![allow(dead_code, unreachable_pub, clippy::panic, clippy::print_stderr)]

use std::fs::{File, OpenOptions};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::{Mutex, PoisonError};

/// Ports per reservation block.
pub const BLOCK: u16 = 16;

const LOW: u16 = 30000;
/// The first port of Windows' dynamic range (see the module docs).
const WINDOWS_DYNAMIC: u16 = 49152;

struct Reservations {
    /// Blocks this process holds, with their lock files (closing one
    /// releases its lock; `None` when locking is unavailable).
    held: Vec<(u16, Option<File>)>,
    /// The block [`free_port`] hands out from, and its next port.
    single: Option<(u16, u16)>,
}

static RESERVATIONS: Mutex<Reservations> = Mutex::new(Reservations {
    held: Vec::new(),
    single: None,
});

/// How many blocks fit between [`LOW`] and the ephemeral range.
fn blocks() -> u16 {
    let ephemeral_start = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<u16>().ok())
        .unwrap_or(32768);
    let n = ephemeral_start.min(WINDOWS_DYNAMIC).saturating_sub(LOW) / BLOCK;
    assert!(
        n > 0,
        "no test ports between {LOW} and the ephemeral range at {ephemeral_start}; \
         raise the start of net.ipv4.ip_local_port_range"
    );
    n
}

fn block_start(block: u16) -> u16 {
    LOW + block * BLOCK
}

/// Whether nothing holds `port`, over TCP or UDP, on any interface.
fn is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
        && UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
}

impl Reservations {
    /// Takes `block` for this process, unless this or another process has.
    fn claim(&mut self, block: u16) -> bool {
        if self.held.iter().any(|(b, _)| *b == block) {
            return false;
        }
        let dir = std::env::temp_dir().join("kubeify-test-ports");
        let file = std::fs::create_dir_all(&dir).and_then(|()| {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.join(format!("{}.lock", block_start(block))))
        });
        let lock = match file.map(|f| (f.try_lock(), f)) {
            Ok((Ok(()), f)) => Some(f),
            Ok((Err(std::fs::TryLockError::WouldBlock), _)) => return false,
            // No usable lock file (another user's directory, a filesystem
            // without locks): only this process's reservations apply.
            Ok((Err(std::fs::TryLockError::Error(e)), _)) | Err(e) => {
                eprintln!(
                    "test ports: cannot lock in {}: {e}; reserving per process only",
                    dir.display()
                );
                None
            }
        };
        self.held.push((block, lock));
        true
    }

    fn release(&mut self, blocks: std::ops::Range<u16>) {
        self.held.retain(|(b, _)| !blocks.contains(b));
    }
}

/// A port free right now that no other caller, in this process or another,
/// gets while this process runs. For a listener that binds it later.
pub fn free_port() -> u16 {
    let mut r = RESERVATIONS.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if let Some((block, next)) = r.single
            && next < block_start(block) + BLOCK
        {
            r.single = Some((block, next + 1));
            if is_free(next) {
                return next;
            }
            continue;
        }
        // From the top of the range down, leaving the bottom contiguous
        // for windows.
        let n = blocks();
        let block = (0..n)
            .rev()
            .find(|b| r.claim(*b))
            .unwrap_or_else(|| panic!("every test port in {LOW}-{} is taken", block_start(n)));
        r.single = Some((block, block_start(block)));
    }
}

/// `base..base + len`, free when handed out and reserved like
/// [`free_port`]'s ports until dropped.
#[derive(Debug)]
pub struct PortWindow {
    pub base: u16,
    blocks: std::ops::Range<u16>,
}

impl Drop for PortWindow {
    fn drop(&mut self) {
        RESERVATIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(self.blocks.clone());
    }
}

/// `len` consecutive ports, for host ports a test lets Docker publish or an
/// agent's port range. Keep the window until the test is done with them.
pub fn free_port_window(len: u16) -> PortWindow {
    let n = blocks();
    let need = len.div_ceil(BLOCK);
    assert!(
        len > 0 && need <= n,
        "no room for {len} ports between {LOW} and {}; \
         raise the start of net.ipv4.ip_local_port_range",
        block_start(n)
    );
    let mut r = RESERVATIONS.lock().unwrap_or_else(PoisonError::into_inner);
    // From the bottom of the range up (single ports come from the top).
    let mut start = 0;
    while start + need <= n {
        let mut end = start;
        while end < start + need && r.claim(end) {
            end += 1;
        }
        let base = block_start(start);
        if end == start + need && (base..base + len).all(is_free) {
            return PortWindow {
                base,
                blocks: start..end,
            };
        }
        r.release(start..end);
        // Past a block someone else holds; else one block on.
        start = if end < start + need {
            end + 1
        } else {
            start + 1
        };
    }
    panic!("no {len} free test ports in {LOW}-{}", block_start(n))
}
