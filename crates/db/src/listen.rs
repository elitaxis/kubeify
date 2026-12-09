//! One shared `LISTEN` connection per process.
//!
//! Every consumer of `NOTIFY` (job worker, job events, agents, logs,
//! terminal relay, certificates, notifications, data keys) used to hold a
//! `LISTEN` connection of its own: 8 idle Postgres backends per instance.
//! [`Hub`] keeps one connection per database (per distinct connect
//! options) in the process, `LISTEN`s on the union of the channels its
//! subscribers asked for and fans each notification out in-process.
//!
//! A [`Listener`] behaves like sqlx's `PgListener` with
//! [`eager_reconnect`](sqlx::postgres::PgListener::eager_reconnect):
//!
//! - [`Listener::listen`] returns once the shared connection `LISTEN`s on
//!   the channel, so anything notified afterwards is delivered.
//! - [`Listener::try_recv`] returns `Ok(None)` — "notifications may have
//!   been missed, catch up" — after the shared connection was lost and
//!   re-established (with every channel `LISTEN`ed again), and also when
//!   this subscriber fell more than [`SUBSCRIBER_BUFFER`] notifications
//!   behind (the overflow is dropped instead of blocking the others). A
//!   wake-up is therefore never lost silently.
//! - It returns `Err` when the connection was lost and could not be
//!   re-established; the subscription ends. Calling it again re-subscribes
//!   (reconnecting if needed) and reports `Ok(None)` once that succeeded.
//! - [`Listener::recv`] skips the `Ok(None)` markers, like
//!   `PgListener::recv`.
//!
//! Channels are reference-counted across subscribers: the connection
//! `UNLISTEN`s a channel when the last subscriber leaves it, and closes when
//! no subscriber listens on anything. The hub (and its connection) goes away
//! with its last [`Listener`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgListener, PgNotification, PgPoolOptions};
use tokio::sync::{mpsc, oneshot};

/// Notifications buffered per subscriber before it counts as lagging.
pub const SUBSCRIBER_BUFFER: usize = 1024;

/// `pg_stat_activity.application_name` of the shared connection.
pub const APPLICATION_NAME: &str = "kubeify-listen";

/// A notification delivered by the [`Hub`].
#[derive(Debug, Clone)]
pub struct Notification {
    channel: Arc<str>,
    payload: Arc<str>,
    process_id: u32,
}

impl Notification {
    /// The channel it was sent on.
    #[must_use]
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// The payload (may be empty).
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.payload
    }

    /// PID of the notifying backend.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.process_id
    }
}

impl From<&PgNotification> for Notification {
    fn from(n: &PgNotification) -> Self {
        Self {
            channel: n.channel().into(),
            payload: n.payload().into(),
            process_id: n.process_id(),
        }
    }
}

#[derive(Debug)]
enum Item {
    Note(Notification),
    /// Notifications may have been missed (reconnected, or lagged).
    Resync,
    /// The connection was lost for good; the subscription ended.
    Lost(String),
}

enum Cmd {
    Register {
        id: u64,
        tx: mpsc::Sender<Item>,
        flags: Arc<Flags>,
    },
    Listen {
        id: u64,
        channels: Vec<String>,
        ack: oneshot::Sender<Result<(), sqlx::Error>>,
    },
    Unlisten {
        id: u64,
        channels: Vec<String>,
        ack: oneshot::Sender<()>,
    },
    Drop {
        id: u64,
    },
}

/// Out-of-band state of a subscriber whose queue was full.
#[derive(Debug, Default)]
struct Flags {
    /// Notifications were dropped.
    lagged: AtomicBool,
    /// The subscription ended (connection lost); the error.
    lost: Mutex<Option<String>>,
}

/// The process-wide `LISTEN` connection for one database. Obtain one with
/// [`Hub::of`]; most callers just use [`listener`](crate::pool::listener).
#[derive(Debug, Clone)]
pub struct Hub {
    inner: Arc<HubInner>,
}

#[derive(Debug)]
struct HubInner {
    cmds: mpsc::UnboundedSender<Cmd>,
}

/// Identifies "the same database" for sharing a hub.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HubKey {
    host: String,
    port: u16,
    socket: Option<std::path::PathBuf>,
    database: Option<String>,
    username: String,
    application_name: Option<String>,
    options: Option<String>,
}

impl HubKey {
    fn of(o: &PgConnectOptions) -> Self {
        Self {
            host: o.get_host().to_owned(),
            port: o.get_port(),
            socket: o.get_socket().cloned(),
            database: o.get_database().map(str::to_owned),
            username: o.get_username().to_owned(),
            application_name: o.get_application_name().map(str::to_owned),
            options: o.get_options().map(str::to_owned),
        }
    }
}

static HUBS: LazyLock<Mutex<HashMap<HubKey, Weak<HubInner>>>> = LazyLock::new(Mutex::default);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Hub {
    /// The hub for `pool`'s database, started (on the current Tokio
    /// runtime) if this process has none yet. Its connection uses `pool`'s
    /// connect options and acquire timeout but is not part of `pool`.
    #[must_use]
    pub fn of(pool: &PgPool) -> Self {
        let options = (*pool.connect_options()).clone();
        let key = HubKey::of(&options);
        let mut hubs = HUBS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(inner) = hubs.get(&key).and_then(Weak::upgrade)
            && !inner.cmds.is_closed()
        {
            return Self { inner };
        }
        hubs.retain(|_, w| w.strong_count() > 0);
        let (tx, rx) = mpsc::unbounded_channel();
        let inner = Arc::new(HubInner { cmds: tx });
        let actor = Actor {
            options,
            acquire_timeout: pool.options().get_acquire_timeout(),
            own: None,
            conn: None,
            subs: HashMap::new(),
            refs: HashMap::new(),
        };
        tokio::spawn(actor.run(rx));
        hubs.insert(key, Arc::downgrade(&inner));
        Self { inner }
    }

    /// A new subscriber (listening on nothing yet).
    #[must_use]
    pub fn listener(&self) -> Listener {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(SUBSCRIBER_BUFFER);
        let flags = Arc::new(Flags::default());
        let _ = self.inner.cmds.send(Cmd::Register {
            id,
            tx,
            flags: flags.clone(),
        });
        Listener {
            hub: self.clone(),
            id,
            rx,
            flags,
            channels: Vec::new(),
            relisten: false,
        }
    }

    fn send(&self, cmd: Cmd) -> Result<(), sqlx::Error> {
        self.inner.cmds.send(cmd).map_err(|_| stopped())
    }
}

fn stopped() -> sqlx::Error {
    sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "the LISTEN hub stopped",
    ))
}

/// A subscriber of the shared `LISTEN` connection; see the module docs.
/// Dropping it unsubscribes.
#[derive(Debug)]
pub struct Listener {
    hub: Hub,
    id: u64,
    rx: mpsc::Receiver<Item>,
    flags: Arc<Flags>,
    /// Channels asked for, to re-subscribe after a lost connection.
    channels: Vec<String>,
    /// The subscription ended (connection lost); re-subscribe on next use.
    relisten: bool,
}

impl Listener {
    /// Starts listening on `channel`. Returns once the shared connection
    /// listens on it.
    ///
    /// # Errors
    ///
    /// The connection could not be established or `LISTEN` failed.
    pub async fn listen(&mut self, channel: &str) -> Result<(), sqlx::Error> {
        self.listen_all([channel]).await
    }

    /// Starts listening on all `channels`.
    ///
    /// # Errors
    ///
    /// As [`listen`](Self::listen).
    pub async fn listen_all(
        &mut self,
        channels: impl IntoIterator<Item = &str>,
    ) -> Result<(), sqlx::Error> {
        let mut new: Vec<String> = Vec::new();
        for c in channels {
            if !self.channels.iter().chain(&new).any(|h| h == c) {
                new.push(c.to_owned());
            }
        }
        if new.is_empty() {
            return Ok(());
        }
        self.subscribe(new.clone()).await?;
        self.channels.extend(new);
        Ok(())
    }

    async fn subscribe(&self, channels: Vec<String>) -> Result<(), sqlx::Error> {
        let (ack, rx) = oneshot::channel();
        self.hub.send(Cmd::Listen {
            id: self.id,
            channels,
            ack,
        })?;
        rx.await.map_err(|_| stopped())?
    }

    /// Stops listening on `channel`.
    ///
    /// # Errors
    ///
    /// The hub stopped.
    pub async fn unlisten(&mut self, channel: &str) -> Result<(), sqlx::Error> {
        self.channels.retain(|c| c != channel);
        let (ack, rx) = oneshot::channel();
        self.hub.send(Cmd::Unlisten {
            id: self.id,
            channels: vec![channel.to_owned()],
            ack,
        })?;
        rx.await.map_err(|_| stopped())
    }

    /// The next notification; `Ok(None)` if notifications may have been
    /// missed since the last call (see the module docs). Cancel-safe.
    ///
    /// # Errors
    ///
    /// The shared connection was lost and could not be re-established.
    pub async fn try_recv(&mut self) -> Result<Option<Notification>, sqlx::Error> {
        if self.relisten {
            // Drop what the ended subscription still had queued: the caller
            // catches up anyway.
            while self.rx.try_recv().is_ok() {}
            self.flags.lagged.store(false, Ordering::SeqCst);
            self.subscribe(self.channels.clone()).await?;
            self.relisten = false;
            return Ok(None);
        }
        let lost = self
            .flags
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(e) = lost {
            return Err(self.ended(e));
        }
        if self.flags.lagged.swap(false, Ordering::SeqCst) {
            return Ok(None);
        }
        match self.rx.recv().await {
            Some(Item::Note(n)) => Ok(Some(n)),
            Some(Item::Resync) => Ok(None),
            Some(Item::Lost(e)) => Err(self.ended(e)),
            None => Err(stopped()),
        }
    }

    fn ended(&mut self, e: String) -> sqlx::Error {
        self.relisten = true;
        sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            e,
        ))
    }

    /// The next notification, skipping the "may have missed some" markers
    /// of [`try_recv`](Self::try_recv) (like `PgListener::recv`).
    ///
    /// # Errors
    ///
    /// As [`try_recv`](Self::try_recv).
    pub async fn recv(&mut self) -> Result<Notification, sqlx::Error> {
        loop {
            if let Some(n) = self.try_recv().await? {
                return Ok(n);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.hub.send(Cmd::Drop { id: self.id });
    }
}

struct Sub {
    tx: mpsc::Sender<Item>,
    flags: Arc<Flags>,
    channels: HashSet<String>,
}

impl Sub {
    /// Queues `item`; a full queue marks the subscriber lagged instead of
    /// waiting. Returns `false` once the subscriber is gone.
    fn deliver(&self, item: Item) -> bool {
        match self.tx.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(Item::Lost(e))) => {
                *self
                    .flags
                    .lost
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.flags.lagged.store(true, Ordering::SeqCst);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

struct Actor {
    options: PgConnectOptions,
    acquire_timeout: Duration,
    /// The one-connection pool the listener reconnects through.
    own: Option<PgPool>,
    conn: Option<PgListener>,
    subs: HashMap<u64, Sub>,
    /// Channel → subscribers listening on it.
    refs: HashMap<String, HashSet<u64>>,
}

impl Actor {
    async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Cmd>) {
        loop {
            tokio::select! {
                biased;
                cmd = cmds.recv() => match cmd {
                    Some(cmd) => self.handle(cmd).await,
                    None => break,
                },
                r = next(&mut self.conn) => match r {
                    Ok(Some(n)) => self.fan_out(&n),
                    Ok(None) => self.reconnect("connection lost").await,
                    Err(e) => self.reconnect(&e.to_string()).await,
                },
            }
        }
        self.disconnect().await;
    }

    async fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Register { id, tx, flags } => {
                self.subs.insert(
                    id,
                    Sub {
                        tx,
                        flags,
                        channels: HashSet::new(),
                    },
                );
            }
            Cmd::Listen { id, channels, ack } => {
                let r = self.listen(id, channels).await;
                let _ = ack.send(r);
            }
            Cmd::Unlisten { id, channels, ack } => {
                self.unlisten(id, &channels).await;
                let _ = ack.send(());
            }
            Cmd::Drop { id } => {
                if let Some(sub) = self.subs.remove(&id) {
                    let channels: Vec<String> = sub.channels.into_iter().collect();
                    self.release(id, &channels).await;
                }
            }
        }
    }

    async fn listen(&mut self, id: u64, channels: Vec<String>) -> Result<(), sqlx::Error> {
        if !self.subs.contains_key(&id) {
            return Err(stopped());
        }
        if channels.is_empty() {
            return Ok(());
        }
        let new: Vec<String> = channels
            .iter()
            .filter(|c| !self.refs.contains_key(c.as_str()))
            .cloned()
            .collect();
        if self.conn.is_none() {
            // Nothing is subscribed while disconnected (a lost connection
            // ends every subscription), so this connects for `new` only.
            let conn = self.connect(&new).await?;
            self.conn = Some(conn);
        } else if !new.is_empty() {
            let conn = self.conn.as_mut().ok_or_else(stopped)?;
            let r = tokio::time::timeout(
                self.acquire_timeout,
                conn.listen_all(new.iter().map(String::as_str)),
            )
            .await
            .unwrap_or_else(|_| Err(sqlx::Error::PoolTimedOut));
            if let Err(e) = r {
                self.reconnect(&e.to_string()).await;
                return Err(e);
            }
        }
        if let Some(sub) = self.subs.get_mut(&id) {
            for c in channels {
                self.refs.entry(c.clone()).or_default().insert(id);
                sub.channels.insert(c);
            }
        }
        Ok(())
    }

    async fn unlisten(&mut self, id: u64, channels: &[String]) {
        if let Some(sub) = self.subs.get_mut(&id) {
            for c in channels {
                sub.channels.remove(c);
            }
        }
        self.release(id, channels).await;
    }

    /// Drops `id` from `channels`' subscribers; `UNLISTEN`s channels nobody
    /// listens on any more, and disconnects when that is none at all.
    async fn release(&mut self, id: u64, channels: &[String]) {
        let mut idle = Vec::new();
        for c in channels {
            if let Some(ids) = self.refs.get_mut(c) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.refs.remove(c);
                    idle.push(c.clone());
                }
            }
        }
        if self.refs.is_empty() {
            self.disconnect().await;
            return;
        }
        if let Some(conn) = self.conn.as_mut() {
            for c in idle {
                // A failure means a broken connection, which `try_recv`
                // reports next (and the reconnect listens on `refs` only).
                let _ = tokio::time::timeout(self.acquire_timeout, conn.unlisten(&c)).await;
            }
        }
    }

    fn fan_out(&mut self, n: &PgNotification) {
        let Some(ids) = self.refs.get(n.channel()) else {
            return;
        };
        let note = Notification::from(n);
        for id in ids {
            // A closed queue's `Drop` command follows and releases it.
            if let Some(sub) = self.subs.get(id) {
                sub.deliver(Item::Note(note.clone()));
            }
        }
    }

    /// The connection broke: re-establish it with every channel and tell
    /// all subscribers to catch up; if that fails, end every subscription.
    async fn reconnect(&mut self, why: &str) {
        self.conn = None;
        let channels: Vec<String> = self.refs.keys().cloned().collect();
        if channels.is_empty() {
            self.disconnect().await;
            return;
        }
        tracing::warn!(reason = why, "LISTEN connection lost; reconnecting");
        match self.connect(&channels).await {
            Ok(conn) => {
                self.conn = Some(conn);
                tracing::info!(
                    channels = channels.len(),
                    "LISTEN connection re-established"
                );
                for sub in self.subs.values().filter(|s| !s.channels.is_empty()) {
                    sub.deliver(Item::Resync);
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "LISTEN connection cannot be re-established");
                let msg = format!("LISTEN connection lost: {e}");
                for sub in self.subs.values_mut() {
                    if !sub.channels.is_empty() {
                        sub.channels.clear();
                        sub.deliver(Item::Lost(msg.clone()));
                    }
                }
                self.refs.clear();
                self.disconnect().await;
            }
        }
    }

    async fn connect(&mut self, channels: &[String]) -> Result<PgListener, sqlx::Error> {
        let own = self
            .own
            .get_or_insert_with(|| {
                PgPoolOptions::new()
                    .max_connections(1)
                    .min_connections(0)
                    .acquire_timeout(self.acquire_timeout)
                    .idle_timeout(None)
                    .max_lifetime(None)
                    .connect_lazy_with(self.options.clone().application_name(APPLICATION_NAME))
            })
            .clone();
        let attempt = async {
            // The hub's own one-connection pool, never the caller's.
            #[allow(clippy::disallowed_methods)]
            let mut l = PgListener::connect_with(&own).await?;
            l.eager_reconnect(false);
            l.ignore_pool_close_event(true);
            if !channels.is_empty() {
                l.listen_all(channels.iter().map(String::as_str)).await?;
            }
            Ok::<_, sqlx::Error>(l)
        };
        tokio::time::timeout(self.acquire_timeout.saturating_mul(2), attempt)
            .await
            .unwrap_or(Err(sqlx::Error::PoolTimedOut))
    }

    async fn disconnect(&mut self) {
        self.conn = None;
        if let Some(own) = self.own.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), own.close()).await;
        }
    }
}

async fn next(conn: &mut Option<PgListener>) -> Result<Option<PgNotification>, sqlx::Error> {
    match conn.as_mut() {
        Some(l) => l.try_recv().await,
        None => std::future::pending().await,
    }
}
