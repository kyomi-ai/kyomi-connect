//! SSH tunnel support for datasource providers.
//!
//! Ports the Python `SSHTunnelMixin` as a shared module using the `russh` crate.
//! Providers that support SSH tunneling (PostgreSQL, MySQL, Redshift, ClickHouse,
//! SQL Server) use [`SshTunnel`] to set up local TCP forwarding through an SSH
//! bastion host.
//!
//! ## Usage
//!
//! ```text
//! let cfg = SshTunnelConfig::from_connection_config(&connection_config)
//!     .expect("ssh enabled")?;
//! let tunnel = SshTunnel::connect(&cfg, "db.internal", 5432).await?;
//!
//! let (host, port) = tunnel.local_addr();
//! // Connect to the database via host:port
//!
//! tunnel.close().await;
//! ```
//!
//! ## Lifetime
//!
//! Once authenticated, the tunnel sends an SSH keepalive every third of
//! [`DATASOURCE_TIMEOUT_CONNECT`](crate::DATASOURCE_TIMEOUT_CONNECT) of silence;
//! any reply keeps it alive however long it sits idle. A bastion that misses
//! two in a row (about that timeout of silence) or disconnects ends the SSH
//! session, and the tunnel then stops listening: the local port, the Unix
//! socket relay and the HTTP proxy stop accepting and drop their connections,
//! so a client sees a refused or closed connection instead of one that never
//! answers. A connect that times out or fails at any stage leaves no session
//! or socket behind.
//!
//! ## Security
//!
//! * **Encrypted private keys**: set `ssh_passphrase` in `connection_config` if
//!   `ssh_private_key` is passphrase-protected.
//! * **Host key verification**: set `ssh_host_fingerprint` to the bastion's
//!   `SHA256:...` fingerprint (as printed by `ssh-keygen -lf`). The tunnel then
//!   refuses to connect if the presented host key doesn't match.
//!   [`fetch_host_key`] reads the fingerprint a bastion presents, so a user can
//!   confirm it and save it (trust on first use, made explicit). A config saved
//!   today must carry one ([`require_pinned_fingerprint`]); a tunnel saved
//!   before that, with none, still connects, accepting any host key with a
//!   warning, until its host key is confirmed ([`SshTunnelConfig::is_pinned`]).

use std::net::SocketAddr;
#[cfg(all(test, unix))]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use russh::keys::PrivateKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use kyomi_connect_protocol::Error;

use crate::net_policy::NetworkPolicy;

/// Error text for saving an SSH tunnel with no pinned host key. Kyomi shows it
/// as is, and the datasource form offers the confirm step it names.
pub const HOST_KEY_UNCONFIRMED: &str = "SSH host key not confirmed: fetch the server's host \
     key and confirm its fingerprint before saving this SSH tunnel.";

/// Default SSH port.
const DEFAULT_SSH_PORT: u16 = 22;

/// Tells whether an SSH session has ended. It latches, so a task that starts
/// waiting after the session ended still sees it.
type SessionEnded = tokio::sync::watch::Receiver<bool>;

/// Resolves once the SSH session has ended (or its handler is gone).
async fn session_ended(ended: &mut SessionEnded) {
    let _ = ended.wait_for(|ended| *ended).await;
}

/// Keepalive requests in a row a bastion may leave unanswered before the tunnel
/// treats it as dead and shuts down.
const KEEPALIVE_MAX_MISSED: usize = 2;

/// The russh settings every connection to a bastion starts with.
///
/// russh runs the session in a task of its own that a timeout around
/// `connect` does not stop, so a server that stalls mid-handshake would keep
/// the task and its socket alive. An inactivity timeout ends the session when
/// nothing arrives for `timeout`, which closes the socket.
fn session_config(timeout: std::time::Duration) -> russh::client::Config {
    russh::client::Config {
        inactivity_timeout: Some(timeout),
        ..Default::default()
    }
}

/// [`session_config`] for a tunnel, which must outlive idle periods.
///
/// Once authenticated, russh sends a keepalive request every `timeout / 3`
/// of silence. Any reply from the bastion counts as activity, so a healthy
/// idle tunnel stays up. A bastion that misses [`KEEPALIVE_MAX_MISSED`]
/// keepalives in a row (about `timeout` of silence) ends the session.
fn tunnel_session_config(timeout: std::time::Duration) -> russh::client::Config {
    russh::client::Config {
        keepalive_interval: Some(timeout / (KEEPALIVE_MAX_MISSED as u32 + 1)),
        keepalive_max: KEEPALIVE_MAX_MISSED,
        ..session_config(timeout)
    }
}

/// An SSH tunnel that forwards local TCP connections to a remote target
/// through an SSH bastion host.
///
/// The tunnel binds a local TCP listener on a random port. When a client
/// connects, data is forwarded bidirectionally through an SSH
/// `direct-tcpip` channel to the target host/port.
pub struct SshTunnel {
    /// Local address the tunnel is listening on.
    local_addr: SocketAddr,
    /// Signal to shut down the listener task.
    shutdown: Arc<Notify>,
    /// Handle to the background listener task.
    task_handle: Option<tokio::task::JoinHandle<()>>,
    proxy_task_handle: Option<tokio::task::JoinHandle<()>>,
    proxy_addr: Option<SocketAddr>,
    /// Latches when the SSH session ends; the relay and proxy tasks stop on it.
    session_ended: SessionEnded,
    #[cfg(unix)]
    unix_socket: Option<crate::relay::UnixRelay>,
}

impl SshTunnel {
    /// Establish an SSH tunnel to the target through the bastion host.
    ///
    /// 1. Parses the PEM private key.
    /// 2. Connects to the SSH server and authenticates.
    /// 3. Binds a local TCP listener on a random port.
    /// 4. Spawns a background task that accepts connections and forwards them
    ///    through SSH `direct-tcpip` channels.
    ///
    /// # Arguments
    ///
    /// * `cfg` - SSH tunnel configuration (bastion host, credentials,
    ///   optional passphrase and pinned host-key fingerprint).
    /// * `target_host` - Database host from the bastion's perspective.
    /// * `target_port` - Database port.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be parsed (including a
    /// passphrase-protected key with no or an incorrect passphrase), the SSH
    /// connection fails, the host key doesn't match the pinned fingerprint,
    /// authentication fails, or the local listener cannot bind.
    pub async fn connect(
        cfg: &SshTunnelConfig,
        target_host: &str,
        target_port: u16,
    ) -> kyomi_connect_protocol::Result<Self> {
        Self::connect_with(
            cfg,
            target_host,
            target_port,
            &NetworkPolicy::unrestricted(),
        )
        .await
    }

    /// Like [`connect`](Self::connect), but the bastion is dialled only at an
    /// address `network` accepts: it is resolved and checked once and that
    /// address is the one connected to. The target database is dialled from the
    /// bastion's own network, so it is not checked here.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect), plus the policy's refusal.
    pub async fn connect_with(
        cfg: &SshTunnelConfig,
        target_host: &str,
        target_port: u16,
        network: &NetworkPolicy,
    ) -> kyomi_connect_protocol::Result<Self> {
        Self::connect_within(
            cfg,
            target_host,
            target_port,
            crate::DATASOURCE_TIMEOUT_CONNECT,
            network,
        )
        .await
    }

    /// [`Self::connect`] with the time allowed for each stage given, so tests
    /// need not wait out the production timeout.
    async fn connect_within(
        cfg: &SshTunnelConfig,
        target_host: &str,
        target_port: u16,
        timeout: std::time::Duration,
        network: &NetworkPolicy,
    ) -> kyomi_connect_protocol::Result<Self> {
        let ssh_port = effective_port(cfg.port);

        tracing::info!(
            ssh_host = cfg.host.as_str(),
            ssh_port = ssh_port,
            target_host = target_host,
            target_port = target_port,
            "Creating SSH tunnel"
        );

        // Parse the PEM private key
        let private_key = Self::parse_private_key(&cfg.private_key, cfg.passphrase.as_deref())?;

        // Connect to the SSH server
        let presented = PresentedHostKey::default();
        let (session_end, ended_rx) = tokio::sync::watch::channel(false);
        let handler = TunnelClientHandler {
            policy: match &cfg.host_fingerprint {
                Some(expected) => HostKeyPolicy::Pinned(expected.clone()),
                None => HostKeyPolicy::Unpinned,
            },
            presented: presented.clone(),
            session_ended: session_end,
        };

        let addr = format!("{}:{ssh_port}", cfg.host);
        let mut handle = connect_client(
            tunnel_session_config(timeout),
            &cfg.host,
            ssh_port,
            handler,
            timeout,
            network,
        )
        .await?
        .map_err(|e| match (&cfg.host_fingerprint, presented.info()) {
            (Some(expected), Some(actual))
                if !fingerprint_matches(expected, &actual.fingerprint) =>
            {
                host_key_changed_error(&addr, expected, &actual)
            }
            _ => Error::Internal(format!("SSH connection to {addr} failed: {e}")),
        })?;

        // Authenticate with the private key
        authenticate(&mut handle, &cfg.username, private_key, timeout).await?;

        tracing::info!("SSH authentication successful");

        // Bind local TCP listener on random port
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            Error::Internal(format!("Failed to bind local SSH tunnel listener: {e}"))
        })?;

        let local_addr = listener
            .local_addr()
            .map_err(|e| Error::Internal(format!("Failed to get local address: {e}")))?;

        tracing::info!(
            local_port = local_addr.port(),
            "SSH tunnel listening on 127.0.0.1:{}",
            local_addr.port()
        );

        // Spawn the forwarding task
        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = shutdown.clone();
        let target_host_owned = target_host.to_string();
        let handle = Arc::new(handle);
        let run_ended = ended_rx.clone();

        let task_handle = tokio::spawn(async move {
            Self::run_listener(
                listener,
                handle,
                target_host_owned,
                target_port,
                shutdown_clone,
                run_ended,
            )
            .await;
        });

        Ok(Self {
            local_addr,
            shutdown,
            task_handle: Some(task_handle),
            proxy_task_handle: None,
            proxy_addr: None,
            session_ended: ended_rx,
            #[cfg(unix)]
            unix_socket: None,
        })
    }

    /// Provide a Unix socket that relays through this tunnel.
    /// PostgreSQL, Redshift, and MySQL drivers use this on Unix while retaining
    /// the database hostname and configured TLS verification mode.
    #[cfg(unix)]
    pub async fn bind_unix_socket(
        &mut self,
        database_port: u16,
    ) -> kyomi_connect_protocol::Result<PathBuf> {
        if let Some(socket) = &self.unix_socket
            && socket.is_for_port(database_port)
        {
            return Ok(socket.path().to_path_buf());
        }
        let target = self.local_addr;
        let dial: crate::relay::Dial = Arc::new(move || {
            Box::pin(async move {
                tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|e| Error::Internal(format!("SSH tunnel socket relay failed: {e}")))
            })
        });
        let relay = crate::relay::UnixRelay::bind_with_stop(
            database_port,
            dial,
            Some(self.session_ended.clone()),
        )
        .await?;
        let path = relay.path().to_path_buf();
        self.unix_socket = Some(relay);
        Ok(path)
    }

    /// Directory containing the PostgreSQL-compatible socket name.
    #[cfg(unix)]
    pub fn unix_socket_dir(&self) -> Option<&std::path::Path> {
        self.unix_socket.as_ref().map(|socket| socket.dir())
    }

    /// Full socket path accepted by MySQL.
    #[cfg(unix)]
    pub fn unix_socket_path(&self) -> Option<&std::path::Path> {
        self.unix_socket.as_ref().map(|socket| socket.path())
    }

    /// TCP dial endpoint, independent of the database TLS identity.
    pub fn transport_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bind a private HTTP proxy that sends requests only to this tunnel.
    /// HTTPS uses CONNECT so the HTTP client verifies the original URL host,
    /// including IP literals, without DNS overrides or platform-specific sockets.
    pub async fn bind_http_proxy(&mut self) -> kyomi_connect_protocol::Result<SocketAddr> {
        if let Some(addr) = self.proxy_addr {
            return Ok(addr);
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| Error::Internal(format!("Failed to bind SSH HTTP proxy: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| Error::Internal(format!("Failed to read SSH HTTP proxy address: {e}")))?;
        let target = self.local_addr;
        let shutdown = self.shutdown.clone();
        let mut ended = self.session_ended.clone();
        self.proxy_task_handle = Some(tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    () = session_ended(&mut ended) => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            connections.spawn(async move {
                                if let Err(e) = proxy_connection(stream, target).await {
                                    tracing::debug!(error = %e, "SSH HTTP proxy connection ended");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "SSH HTTP proxy accept failed");
                            break;
                        }
                    }
                }
            }
            connections.shutdown().await;
        }));
        self.proxy_addr = Some(addr);
        Ok(addr)
    }

    /// Explicit proxy configuration excludes environment/system proxy settings.
    pub fn http_proxy(&self) -> kyomi_connect_protocol::Result<reqwest::Proxy> {
        let addr = self
            .proxy_addr
            .ok_or_else(|| Error::Internal("SSH HTTP proxy not bound".into()))?;
        reqwest::Proxy::all(format!("http://{addr}"))
            .map_err(|e| Error::Internal(format!("Invalid SSH HTTP proxy: {e}")))
    }

    /// Returns the local address `("127.0.0.1", port)` that clients should
    /// connect to in order to reach the tunneled target.
    pub fn local_addr(&self) -> (&str, u16) {
        ("127.0.0.1", self.local_addr.port())
    }

    /// Gracefully shut down the SSH tunnel.
    ///
    /// Signals the background listener task to stop and waits for it to finish.
    pub async fn close(&mut self) {
        tracing::info!("Closing SSH tunnel on 127.0.0.1:{}", self.local_addr.port());
        self.shutdown.notify_waiters();

        if let Some(mut handle) = self.task_handle.take()
            && tokio::time::timeout(std::time::Duration::from_secs(5), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = self.proxy_task_handle.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.proxy_addr = None;
        #[cfg(unix)]
        if let Some(mut socket) = self.unix_socket.take() {
            socket.close().await;
        }
    }
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        // If the tunnel task was not consumed by close(), abort it to prevent leaks.
        if let Some(handle) = self.task_handle.take() {
            tracing::warn!("SshTunnel dropped without calling close(), aborting background task");
            handle.abort();
        }
        if let Some(handle) = self.proxy_task_handle.take() {
            handle.abort();
        }
    }
}

/// Authenticate `handle` with `private_key`, giving up after `timeout`
/// (a server that stalls during authentication must not hang `connect`).
async fn authenticate(
    handle: &mut russh::client::Handle<TunnelClientHandler>,
    username: &str,
    private_key: PrivateKey,
    timeout: std::time::Duration,
) -> kyomi_connect_protocol::Result<()> {
    let attempt = async {
        // RSA keys need a SHA-2 signature hash: modern OpenSSH rejects `ssh-rsa`
        // (SHA-1). Ask the server which one it supports. Other key types take no
        // hash, so they skip the lookup (it can wait up to 1s for the server's
        // extension info).
        let hash_alg = if private_key.algorithm().is_rsa() {
            handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| Error::Internal(format!("SSH authentication failed: {e}")))?
                .flatten()
        } else {
            None
        };
        let key_with_alg = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(private_key), hash_alg);
        handle
            .authenticate_publickey(username, key_with_alg)
            .await
            .map_err(|e| Error::Internal(format!("SSH authentication failed: {e}")))
    };
    let auth_result = tokio::time::timeout(timeout, attempt).await.map_err(|_| {
        Error::Internal(format!(
            "SSH authentication timed out after {}s",
            timeout.as_secs_f64()
        ))
    })??;

    if !auth_result.success() {
        return Err(Error::Internal(
            "SSH authentication failed: server rejected the key".into(),
        ));
    }
    Ok(())
}

impl SshTunnel {
    /// Parse a PEM-encoded SSH private key (Ed25519 or RSA).
    ///
    /// `passphrase` decrypts the key if it is passphrase-protected. Pass
    /// `None` for unencrypted keys.
    fn parse_private_key(
        pem: &str,
        passphrase: Option<&str>,
    ) -> kyomi_connect_protocol::Result<PrivateKey> {
        russh::keys::decode_secret_key(pem, passphrase).map_err(|e| {
            if matches!(e, russh::keys::Error::KeyIsEncrypted) {
                Error::Provider(
                    "SSH private key is encrypted; set ssh_passphrase to decrypt it".into(),
                )
            } else {
                Error::Internal(format!("Failed to parse SSH private key: {e}"))
            }
        })
    }

    /// Background task that accepts TCP connections on the local listener
    /// and forwards them through SSH direct-tcpip channels.
    async fn run_listener(
        listener: TcpListener,
        ssh_handle: Arc<russh::client::Handle<TunnelClientHandler>>,
        target_host: String,
        target_port: u16,
        shutdown: Arc<Notify>,
        mut ended: SessionEnded,
    ) {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = connections.join_next(), if !connections.is_empty() => {},
                _ = shutdown.notified() => {
                    tracing::debug!("SSH tunnel listener shutting down");
                    break;
                }
                () = session_ended(&mut ended) => {
                    // The bastion went away or stopped answering keepalives.
                    // Stop listening and drop the active forwards, so clients
                    // see a closed tunnel rather than one that never answers.
                    // The Unix socket relay and HTTP proxy stop on the same
                    // signal, so none of them can reach this port once it is
                    // free for something else.
                    tracing::warn!("SSH session ended; closing the tunnel");
                    break;
                }
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok((tcp_stream, peer_addr)) => {
                            tracing::debug!(
                                peer = %peer_addr,
                                "Accepted connection on SSH tunnel"
                            );
                            let ssh = ssh_handle.clone();
                            let host = target_host.clone();
                            connections.spawn(async move {
                                if let Err(e) = Self::forward_connection(
                                    tcp_stream, ssh, &host, target_port, peer_addr,
                                ).await {
                                    tracing::warn!(
                                        error = %e,
                                        "SSH tunnel forwarding error"
                                    );
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "SSH tunnel accept error");
                        }
                    }
                }
            }
        }
    }

    /// Forward a single TCP connection through an SSH direct-tcpip channel.
    async fn forward_connection(
        mut tcp_stream: tokio::net::TcpStream,
        ssh_handle: Arc<russh::client::Handle<TunnelClientHandler>>,
        target_host: &str,
        target_port: u16,
        peer_addr: SocketAddr,
    ) -> kyomi_connect_protocol::Result<()> {
        // Open a direct-tcpip channel
        let channel = ssh_handle
            .channel_open_direct_tcpip(
                target_host,
                target_port as u32,
                &peer_addr.ip().to_string(),
                peer_addr.port() as u32,
            )
            .await
            .map_err(|e| Error::Internal(format!("Failed to open SSH channel: {e}")))?;

        let mut channel_stream = channel.into_stream();

        // Bidirectional copy between TCP and SSH channel
        let (mut tcp_read, mut tcp_write) = tcp_stream.split();
        let (mut ch_read, mut ch_write) = tokio::io::split(&mut channel_stream);

        let tcp_to_ssh = async {
            let mut buf = vec![0u8; 8192];
            loop {
                let n = tcp_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                ch_write.write_all(&buf[..n]).await?;
                ch_write.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };

        let ssh_to_tcp = async {
            let mut buf = vec![0u8; 8192];
            loop {
                let n = ch_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                tcp_write.write_all(&buf[..n]).await?;
                tcp_write.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };

        // Run both directions concurrently; when one ends, we're done
        tokio::select! {
            result = tcp_to_ssh => {
                if let Err(e) = result {
                    tracing::debug!(error = %e, "TCP->SSH copy ended");
                }
            }
            result = ssh_to_tcp => {
                if let Err(e) = result {
                    tracing::debug!(error = %e, "SSH->TCP copy ended");
                }
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal SSH client handler for tunneling
// ---------------------------------------------------------------------------

/// What the client does with the host key the server presents.
enum HostKeyPolicy {
    /// No pinned key: a tunnel saved before pinning was required. Accepts any
    /// key, with a warning, until the user confirms one.
    Unpinned,
    /// Accept only the key with this `SHA256:...` fingerprint.
    Pinned(String),
    /// Record the presented key and refuse the connection. Used to read a
    /// bastion's fingerprint for the user to confirm; it never authenticates.
    Capture,
}

/// The fingerprint and algorithm of the host key a server presented, shared
/// between the handler (which russh owns) and the code that started the
/// connection.
#[derive(Clone, Default)]
struct PresentedHostKey(Arc<std::sync::OnceLock<HostKeyInfo>>);

impl PresentedHostKey {
    fn set(&self, info: HostKeyInfo) {
        // A connection presents one host key; a second call cannot happen.
        self.0.set(info).ok();
    }

    fn info(&self) -> Option<HostKeyInfo> {
        self.0.get().cloned()
    }
}

/// Minimal SSH client handler for tunnel connections.
///
/// We don't need to handle any server-initiated messages for port forwarding
/// beyond host-key verification.
struct TunnelClientHandler {
    policy: HostKeyPolicy,
    presented: PresentedHostKey,
    /// Set when the SSH session ends (disconnect, keepalive or inactivity
    /// timeout), so a tunnel can tear itself down.
    session_ended: tokio::sync::watch::Sender<bool>,
}

impl russh::client::Handler for TunnelClientHandler {
    type Error = russh::Error;

    async fn disconnected(
        &mut self,
        reason: russh::client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        // A watch value latches, so a task that looks later still sees it.
        self.session_ended.send_replace(true);
        match reason {
            russh::client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            russh::client::DisconnectReason::Error(e) => Err(e),
        }
    }

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Only plain host keys are supported. A host certificate is never offered
        // unless `host_key_certificates` is configured (it is not), and accepting
        // one on the strength of its inner key would skip the certificate checks.
        let russh::keys::PublicKeyOrCertificate::PublicKey {
            key: server_public_key,
            ..
        } = server_key
        else {
            tracing::error!("SSH server presented a host certificate — rejecting connection");
            return Ok(false);
        };

        let actual = server_public_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let first_key = self.presented.info().is_none();
        self.presented.set(HostKeyInfo {
            fingerprint: actual.clone(),
            key_type: server_public_key.algorithm().to_string(),
        });

        match &self.policy {
            HostKeyPolicy::Capture => Ok(false),
            HostKeyPolicy::Unpinned => {
                // Warn once per tunnel, not on every re-key of a long-lived one.
                if first_key {
                    tracing::warn!(
                        fingerprint = %actual,
                        "Accepting SSH host key without verification (no ssh_host_fingerprint \
                         configured); confirm the host key in the datasource settings"
                    );
                }
                Ok(true)
            }
            HostKeyPolicy::Pinned(expected) => {
                if fingerprint_matches(expected, &actual) {
                    tracing::info!(fingerprint = %actual, "SSH host key fingerprint verified");
                    Ok(true)
                } else {
                    tracing::error!(
                        expected = %expected,
                        actual = %actual,
                        "SSH host key fingerprint mismatch — rejecting connection"
                    );
                    Ok(false)
                }
            }
        }
    }
}

/// The host key a bastion presented, for the user to confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    /// `SHA256:...` fingerprint, in the format `ssh-keygen -lf` prints and
    /// `ssh_host_fingerprint` expects.
    pub fingerprint: String,
    /// Key algorithm, for example `ssh-ed25519`.
    pub key_type: String,
}

/// Error for a bastion whose host key differs from the pinned fingerprint.
fn host_key_changed_error(addr: &str, expected: &str, actual: &HostKeyInfo) -> Error {
    Error::Provider(format!(
        "SSH host key changed for {addr}: expected {}, but the server presented {} ({}). \
         If the bastion was rebuilt or its key rotated, or the pinned fingerprint came from \
         a different host key of the same server, fetch and confirm the host key again in the \
         datasource settings; otherwise someone may be impersonating the bastion.",
        expected.trim(),
        actual.fingerprint,
        actual.key_type
    ))
}

/// The port to dial: `0` means the SSH default.
fn effective_port(port: u16) -> u16 {
    if port == 0 { DEFAULT_SSH_PORT } else { port }
}

/// Open an SSH connection, giving up after `timeout`.
///
/// The outer error is the timeout; the inner result is russh's own outcome
/// (including a refused host key).
async fn connect_client(
    config: russh::client::Config,
    host: &str,
    port: u16,
    handler: TunnelClientHandler,
    timeout: std::time::Duration,
    network: &NetworkPolicy,
) -> kyomi_connect_protocol::Result<Result<russh::client::Handle<TunnelClientHandler>, russh::Error>>
{
    let addr = format!("{host}:{port}");
    let dial = async {
        if network.is_restricted() {
            // Connect to the checked address; russh must not look the name up again.
            let stream = network.connect_tcp(host, port).await?;
            Ok(russh::client::connect_stream(Arc::new(config), stream, handler).await)
        } else {
            Ok(russh::client::connect(Arc::new(config), addr.as_str(), handler).await)
        }
    };
    tokio::time::timeout(timeout, dial).await.map_err(|_| {
        Error::Internal(format!(
            "SSH connection to {addr} timed out after {}s",
            timeout.as_secs()
        ))
    })?
}

/// Read the host key a bastion presents, without authenticating or sending
/// credentials, so the user can confirm its fingerprint before it is saved as
/// `ssh_host_fingerprint`.
///
/// The connection is always closed once the key is read, so nothing is trusted
/// until the user saves the confirmed fingerprint.
///
/// # Errors
///
/// Returns an error if the bastion cannot be reached, the connection times
/// out, or it presents no usable host key (for example a host certificate).
pub async fn fetch_host_key(host: &str, port: u16) -> kyomi_connect_protocol::Result<HostKeyInfo> {
    fetch_host_key_with(host, port, &NetworkPolicy::unrestricted()).await
}

/// Like [`fetch_host_key`], but the bastion is dialled only at an address
/// `network` accepts (resolved and checked once, then connected to).
///
/// # Errors
///
/// As [`fetch_host_key`], plus the policy's refusal.
pub async fn fetch_host_key_with(
    host: &str,
    port: u16,
    network: &NetworkPolicy,
) -> kyomi_connect_protocol::Result<HostKeyInfo> {
    fetch_host_key_within(host, port, crate::DATASOURCE_TIMEOUT_CONNECT, network).await
}

async fn fetch_host_key_within(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
    network: &NetworkPolicy,
) -> kyomi_connect_protocol::Result<HostKeyInfo> {
    if host.is_empty() {
        return Err(Error::Provider("SSH tunnel requires ssh_host".into()));
    }
    let addr = format!("{host}:{}", effective_port(port));
    let presented = PresentedHostKey::default();
    let handler = TunnelClientHandler {
        policy: HostKeyPolicy::Capture,
        presented: presented.clone(),
        session_ended: tokio::sync::watch::channel(false).0,
    };
    let result = connect_client(
        session_config(timeout),
        host,
        effective_port(port),
        handler,
        timeout,
        network,
    )
    .await?;
    // The handler always refuses the key, so a successful connect is not
    // possible; whether the key arrived is what matters.
    match presented.info() {
        Some(info) => Ok(info),
        None => Err(Error::Internal(match result {
            Err(e) => format!("SSH connection to {addr} failed: {e}"),
            Ok(_) => format!("SSH server at {addr} presented no usable host key"),
        })),
    }
}

/// Compare a pinned SSH host-key fingerprint (from `ssh_host_fingerprint`)
/// against the fingerprint computed from the server's actual host key.
///
/// Extracted as a pure function so the comparison logic is unit-testable
/// without a live SSH server.
///
/// Trims surrounding whitespace on the pinned value — users typically paste
/// the fingerprint from `ssh-keygen -lf` / `ssh-keyscan` output into a config
/// field, which often carries a trailing newline. Case is significant (the
/// digest is base64), so it is preserved.
fn fingerprint_matches(expected: &str, actual: &str) -> bool {
    expected.trim() == actual.trim()
}

/// Read a bounded proxy request header without consuming any tunneled TLS bytes.
async fn proxy_connection(
    mut stream: tokio::net::TcpStream,
    target: SocketAddr,
) -> std::io::Result<()> {
    let mut header = Vec::new();
    tokio::time::timeout(crate::DATASOURCE_TIMEOUT_CONNECT, async {
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() >= 16 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP proxy header too large",
                ));
            }
            header.push(stream.read_u8().await?);
        }
        Ok(())
    })
    .await??;
    let mut upstream = tokio::net::TcpStream::connect(target).await?;
    if header.starts_with(b"CONNECT ") {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        // HTTP proxy requests use absolute URLs. Send origin-form to the database.
        let line_end = header
            .windows(2)
            .position(|b| b == b"\r\n")
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid HTTP request")
            })?;
        let line = std::str::from_utf8(&header[..line_end])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let url = reqwest::Url::parse(parts.next().unwrap_or(""))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let version = parts.next().unwrap_or("");
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        upstream
            .write_all(format!("{method} {path} {version}").as_bytes())
            .await?;
        // Use one HTTP request per connection: subsequent proxy requests would
        // otherwise arrive in absolute-form after this origin-form rewrite.
        upstream.write_all(b"\r\nConnection: close\r\n").await?;
        for line in header[line_end + 2..header.len() - 4].split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            if !name.eq_ignore_ascii_case(b"connection")
                && !name.eq_ignore_ascii_case(b"proxy-connection")
            {
                upstream.write_all(line).await?;
                upstream.write_all(b"\r\n").await?;
            }
        }
        upstream.write_all(b"\r\n").await?;
    }
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helper to extract SSH config from connection_config JSON
// ---------------------------------------------------------------------------

/// The pinned host-key fingerprint (`ssh_host_fingerprint`) in a datasource's
/// `connection_config`, or `None` if there is none (absent or blank).
///
/// # Errors
///
/// Returns an error if one is set but is not a `SHA256:...` fingerprint.
pub fn pinned_fingerprint(
    config: &serde_json::Value,
) -> kyomi_connect_protocol::Result<Option<String>> {
    match config
        .get("ssh_host_fingerprint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(f) if f.starts_with("SHA256:") => Ok(Some(f.to_string())),
        Some(_) => Err(Error::Provider(
            "ssh_host_fingerprint must be a SHA256 fingerprint (SHA256:...), as printed by \
             `ssh-keygen -lf`"
                .into(),
        )),
        None => Ok(None),
    }
}

/// Like [`pinned_fingerprint`], but a config with no fingerprint is an error
/// ([`HOST_KEY_UNCONFIRMED`]). A save path uses it for a new tunnel, so no
/// tunnel is saved without a confirmed host key.
pub fn require_pinned_fingerprint(
    config: &serde_json::Value,
) -> kyomi_connect_protocol::Result<String> {
    pinned_fingerprint(config)?.ok_or_else(|| Error::Provider(HOST_KEY_UNCONFIRMED.into()))
}

/// Configuration for SSH tunnel extracted from a datasource's `connection_config`.
#[derive(Debug)]
pub struct SshTunnelConfig {
    /// Whether SSH tunneling is enabled.
    pub enabled: bool,
    /// SSH bastion host.
    pub host: String,
    /// SSH port (default 22).
    pub port: u16,
    /// SSH username.
    pub username: String,
    /// PEM-encoded SSH private key.
    pub private_key: String,
    /// Passphrase to decrypt `private_key`, if it is passphrase-protected.
    /// `None` if the key is unencrypted or no passphrase was configured.
    pub passphrase: Option<String>,
    /// Pinned SSH host-key fingerprint, in standard OpenSSH `SHA256:...`
    /// format (as printed by `ssh-keygen -lf`). When set, the tunnel refuses to
    /// connect if the bastion's host key doesn't match. `None` is a tunnel
    /// saved before pinning was required: it accepts any host key with a
    /// warning until the host key is confirmed (see [`Self::is_pinned`]).
    pub host_fingerprint: Option<String>,
}

impl SshTunnelConfig {
    /// Whether the bastion's host key is pinned. An unpinned tunnel still
    /// connects, but accepts whatever key is presented, so Kyomi asks the user
    /// to confirm one.
    pub fn is_pinned(&self) -> bool {
        self.host_fingerprint.is_some()
    }

    /// Extract SSH tunnel configuration from a datasource's `connection_config` JSON.
    ///
    /// Returns `None` if SSH is not enabled (i.e., `ssh_enabled` is false or absent).
    /// Returns `Some(Err(...))` if SSH is enabled but configuration is
    /// incomplete, including a malformed `ssh_host_fingerprint`.
    pub fn from_connection_config(
        config: &serde_json::Value,
    ) -> Option<kyomi_connect_protocol::Result<Self>> {
        let enabled = config
            .get("ssh_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if !enabled {
            return None;
        }

        let host = match config.get("ssh_host").and_then(|v| v.as_str()) {
            Some(h) if !h.is_empty() => h.to_string(),
            _ => return Some(Err(Error::Provider("SSH tunnel requires ssh_host".into()))),
        };

        let port = match config.get("ssh_port").and_then(|v| v.as_u64()) {
            Some(p) => match u16::try_from(p) {
                Ok(p) => p,
                Err(_) => {
                    return Some(Err(Error::Provider(format!(
                        "ssh_port {p} is not a valid port"
                    ))));
                }
            },
            None => DEFAULT_SSH_PORT,
        };

        let username = match config.get("ssh_username").and_then(|v| v.as_str()) {
            Some(u) if !u.is_empty() => u.to_string(),
            _ => {
                return Some(Err(Error::Provider(
                    "SSH tunnel requires ssh_username".into(),
                )));
            }
        };

        let private_key = match config.get("ssh_private_key").and_then(|v| v.as_str()) {
            Some(k) if !k.is_empty() => k.to_string(),
            _ => {
                return Some(Err(Error::Provider(
                    "SSH tunnel requires ssh_private_key".into(),
                )));
            }
        };

        let passphrase = config
            .get("ssh_passphrase")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let host_fingerprint = match pinned_fingerprint(config) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };

        Some(Ok(Self {
            enabled,
            host,
            port,
            username,
            private_key,
            passphrase,
            host_fingerprint,
        }))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> serde_json::Value {
        serde_json::json!({
            "ssh_enabled": true,
            "ssh_host": "bastion.example.com",
            "ssh_username": "ubuntu",
            "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
            "ssh_host_fingerprint": "SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog",
        })
    }

    // -- ssh_passphrase parsing -----------------------------------------

    #[test]
    fn passphrase_absent_is_none() {
        let config = base_config();
        let cfg = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect("valid config");
        assert_eq!(cfg.passphrase, None);
    }

    #[test]
    fn passphrase_empty_string_is_none() {
        let mut config = base_config();
        config["ssh_passphrase"] = serde_json::json!("");
        let cfg = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect("valid config");
        assert_eq!(cfg.passphrase, None);
    }

    #[test]
    fn passphrase_present_is_parsed() {
        let mut config = base_config();
        config["ssh_passphrase"] = serde_json::json!("hunter42");
        let cfg = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect("valid config");
        assert_eq!(cfg.passphrase.as_deref(), Some("hunter42"));
    }

    // -- ssh_host_fingerprint parsing ------------------------------------

    #[test]
    fn host_fingerprint_absent_or_blank_is_unpinned() {
        for blank in [None, Some(""), Some("  \n")] {
            let mut config = base_config();
            config
                .as_object_mut()
                .unwrap()
                .remove("ssh_host_fingerprint");
            if let Some(blank) = blank {
                config["ssh_host_fingerprint"] = serde_json::json!(blank);
            }
            let cfg = SshTunnelConfig::from_connection_config(&config)
                .expect("ssh enabled")
                .expect("an unpinned tunnel is still a valid config");
            assert_eq!(cfg.host_fingerprint, None);
            assert!(!cfg.is_pinned());
        }
    }

    #[test]
    fn a_saved_config_must_carry_a_fingerprint() {
        let mut config = serde_json::json!({});
        assert_eq!(pinned_fingerprint(&config).unwrap(), None);
        assert_eq!(
            require_pinned_fingerprint(&config).unwrap_err().to_string(),
            HOST_KEY_UNCONFIRMED
        );
        config["ssh_host_fingerprint"] = serde_json::json!("  ");
        assert_eq!(
            require_pinned_fingerprint(&config).unwrap_err().to_string(),
            HOST_KEY_UNCONFIRMED
        );
        config["ssh_host_fingerprint"] = serde_json::json!(" SHA256:abc\n");
        assert_eq!(require_pinned_fingerprint(&config).unwrap(), "SHA256:abc");
    }

    #[test]
    fn host_fingerprint_without_sha256_prefix_is_refused() {
        let mut config = base_config();
        config["ssh_host_fingerprint"] = serde_json::json!("MD5:aa:bb:cc");
        let err = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect_err("a non-SHA256 fingerprint must be refused");
        assert!(err.to_string().contains("SHA256"), "got: {err}");
    }

    #[test]
    fn host_fingerprint_present_is_parsed() {
        let mut config = base_config();
        config["ssh_host_fingerprint"] =
            serde_json::json!("SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog");
        let cfg = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect("valid config");
        assert_eq!(
            cfg.host_fingerprint,
            Some("SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog".to_string())
        );
    }

    // -- fingerprint_matches ----------------------------------------------

    #[test]
    fn fingerprint_matches_identical_strings() {
        let fp = "SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog";
        assert!(fingerprint_matches(fp, fp));
    }

    #[test]
    fn fingerprint_matches_ignores_surrounding_whitespace() {
        let fp = "SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog";
        assert!(fingerprint_matches(&format!("  {fp}\n"), fp));
    }

    #[test]
    fn fingerprint_matches_rejects_different_strings() {
        assert!(!fingerprint_matches(
            "SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog",
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ));
    }

    #[test]
    fn fingerprint_matches_rejects_empty_actual() {
        assert!(!fingerprint_matches(
            "SHA256:ldyiXa1JQakitNU5tErauu8DvWQ1dZ7aXu+rm7KQuog",
            "",
        ));
    }

    // -- parse_private_key passphrase round-trip --------------------------
    //
    // Fixture is the AES256-CTR-encrypted Ed25519 test key from the
    // `ssh-key` crate's own test suite (RustCrypto/SSH, Apache-2.0/MIT),
    // encrypted with the password "hunter42". Using a known-good published
    // fixture exercises the real decrypt path through
    // `russh::keys::decode_secret_key` without adding a new dev-dependency
    // (e.g. `ssh-key`) just to generate one at test time.
    const ENCRYPTED_ED25519_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBKH96ujW\n\
umB6/WnTNPjTeaAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN\n\
796jTiQfZfG1KaT0PtFDJ/XFSqtiAAAAoFzvbvyFMhAiwBOXF0mhUUacPUCMZXivG2up2c\n\
hEnAw1b6BLRPyWbY5cC2n9ggD4ivJ1zSts6sBgjyiXQAReyrP35myYvT/OIB/NpwZM/xIJ\n\
N7MHSUzlkX4adBrga3f7GS4uv4ChOoxC4XsE5HsxtGsq1X8jzqLlZTmOcxkcEneYQexrUc\n\
bQP0o+gL5aKK8cQgiIlXeDbRjqhc4+h4EF6lY=\n\
-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn parse_private_key_with_correct_passphrase_succeeds() {
        let result = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42"));
        assert!(result.is_ok(), "expected Ok, got {result:?}");
    }

    #[test]
    fn parse_private_key_encrypted_without_passphrase_gives_clear_error() {
        let result = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, None);
        let err = result.expect_err("encrypted key with no passphrase must fail");
        let message = err.to_string().to_lowercase();
        assert!(
            message.contains("passphrase") || message.contains("encrypted"),
            "error message should mention the missing passphrase, got: {err}"
        );
    }

    #[test]
    fn parse_private_key_with_wrong_passphrase_fails() {
        let result = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("wrong-password"));
        assert!(result.is_err());
    }

    #[test]
    fn parse_private_key_unencrypted_garbage_still_errors_cleanly() {
        let result = SshTunnel::parse_private_key("not a key", None);
        assert!(result.is_err());
    }

    #[cfg(feature = "clickhouse")]
    #[tokio::test]
    async fn reqwest_ip_literal_routes_through_tcp_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let mut tunnel = SshTunnel {
            local_addr: addr,
            shutdown: Arc::new(Notify::new()),
            task_handle: None,
            proxy_task_handle: None,
            proxy_addr: None,
            session_ended: never_ended(),
            #[cfg(unix)]
            unix_socket: None,
        };
        tunnel.bind_http_proxy().await.unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(tunnel.http_proxy().unwrap())
            .build()
            .unwrap();
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.get("http://192.0.2.10:8123/path").send(),
        )
        .await
        .expect("IP-literal request bypassed tunnel")
        .unwrap()
        .text()
        .await
        .unwrap();
        assert_eq!(body, "ok");
        let request = server.await.unwrap();
        assert_eq!(request.lines().next(), Some("GET /path HTTP/1.1"));
        let headers = request.to_ascii_lowercase();
        assert!(
            headers.lines().any(|line| line == "host: 192.0.2.10:8123"),
            "{request}"
        );
        assert!(
            headers.lines().any(|line| line == "connection: close"),
            "{request}"
        );
    }

    #[cfg(feature = "clickhouse")]
    #[tokio::test]
    async fn reqwest_ip_literal_rejects_wrong_tls_identity_over_tunnel() {
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let cert =
            CertificateDer::from(include_bytes!("../tests/fixtures/tls/db.cert.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/tls/db.key.der").to_vec(),
        ));
        let tls = TlsAcceptor::from(Arc::new(
            tls_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // The client must reach this server through the relay, then reject
            // its db.example.test certificate for the 192.0.2.10 URL.
            tls.accept(tcp).await.is_err()
        });
        let mut tunnel = SshTunnel {
            local_addr: addr,
            shutdown: Arc::new(Notify::new()),
            task_handle: None,
            proxy_task_handle: None,
            proxy_addr: None,
            session_ended: never_ended(),
            #[cfg(unix)]
            unix_socket: None,
        };
        tunnel.bind_http_proxy().await.unwrap();
        let ca =
            reqwest::Certificate::from_pem(include_bytes!("../tests/fixtures/tls/db.cert.pem"))
                .unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(tunnel.http_proxy().unwrap())
            .add_root_certificate(ca)
            .build()
            .unwrap();
        let (result, server_result) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(client.get("https://192.0.2.10:8443/").send(), server)
            })
            .await
            .expect("TLS request did not reach tunneled server");
        assert!(server_result.unwrap(), "TLS certificate was accepted");
        let error = result.expect_err("IP certificate name must be checked");
        assert!(
            format!("{error:?}").contains("InvalidCertificate"),
            "{error:?}"
        );
    }

    #[cfg(all(unix, feature = "postgres"))]
    async fn postgres_tls_handshake(host: &str, trusted: bool) -> (bool, String) {
        use crate::sqlx::Connection;
        use crate::sqlx::postgres::{PgConnectOptions, PgConnection, PgSslMode};
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls/");
        let cert =
            CertificateDer::from(include_bytes!("../tests/fixtures/tls/db.cert.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/tls/db.key.der").to_vec(),
        ));
        let tls = TlsAcceptor::from(Arc::new(
            tls_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut ssl_request = [0; 8];
            tcp.read_exact(&mut ssl_request).await.unwrap();
            assert_eq!(ssl_request, [0, 0, 0, 8, 4, 210, 22, 47]);
            tcp.write_all(b"S").await.unwrap();
            match tls.accept(tcp).await {
                Ok(stream) => {
                    // sqlx's aws-lc-rs client offers the post-quantum hybrid group
                    // the old ring provider lacked.
                    assert_eq!(
                        stream
                            .get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .expect("handshake completed")
                            .name(),
                        tokio_rustls::rustls::NamedGroup::X25519MLKEM768
                    );
                    true
                }
                Err(_) => false,
            }
        });
        let mut tunnel = SshTunnel {
            local_addr: addr,
            shutdown: Arc::new(Notify::new()),
            task_handle: None,
            proxy_task_handle: None,
            proxy_addr: None,
            session_ended: never_ended(),
            #[cfg(unix)]
            unix_socket: None,
        };
        tunnel.bind_unix_socket(5432).await.unwrap();
        let mut options = PgConnectOptions::new()
            .host(host)
            .port(5432)
            .username("test")
            .database("test")
            .ssl_mode(PgSslMode::VerifyFull);
        if trusted {
            options = options.ssl_root_cert(format!("{fixture}db.cert.pem"));
        }
        let options =
            crate::providers::postgres::configure_pg_tunnel(options, &tunnel, "PostgreSQL")
                .unwrap();
        let client = PgConnection::connect_with(&options);
        let (client_result, server_result) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(client, server)
            })
            .await
            .expect("TLS handshake timed out");
        let error = client_result.expect_err("mock server does not complete login");
        (server_result.unwrap(), error.to_string())
    }

    #[cfg(all(unix, feature = "postgres"))]
    #[tokio::test]
    async fn postgres_tls_over_tunnel_validates_database_certificate_and_hostname() {
        let (accepted, error) = postgres_tls_handshake("db.example.test", true).await;
        assert!(accepted, "valid database certificate rejected: {error}");
        let (accepted, error) = postgres_tls_handshake("other.example.test", true).await;
        assert!(!accepted);
        assert!(error.contains("not valid for name"), "{error}");
        let (accepted, error) = postgres_tls_handshake("db.example.test", false).await;
        assert!(!accepted);
        assert!(error.contains("UnknownIssuer"), "{error}");
    }

    #[cfg(all(windows, feature = "postgres"))]
    #[tokio::test]
    async fn windows_postgres_ssh_uses_plaintext_database_startup() {
        use crate::sqlx::{
            Connection,
            postgres::{PgConnectOptions, PgConnection, PgSslMode},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunnel = test_tunnel(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut header = [0; 8];
            tcp.read_exact(&mut header).await.unwrap();
            assert_eq!(
                &header[4..],
                &[0, 3, 0, 0],
                "expected plaintext PostgreSQL startup, not SSLRequest"
            );
        });
        let options = crate::providers::postgres::configure_pg_tunnel(
            PgConnectOptions::new()
                .host("db.example.test")
                .port(5432)
                .username("test")
                .database("test")
                .ssl_mode(PgSslMode::VerifyFull),
            &tunnel,
            "PostgreSQL",
        )
        .unwrap();
        let (result, observed) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(PgConnection::connect_with(&options), server)
        })
        .await
        .expect("Windows PostgreSQL tunnel handshake timed out");
        observed.unwrap();
        assert!(result.is_err(), "mock server closes before login completes");
    }

    #[cfg(all(windows, feature = "mysql"))]
    #[tokio::test]
    async fn windows_mysql_ssh_uses_plaintext_database_handshake() {
        use crate::sqlx::{
            Connection,
            mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunnel = test_tunnel(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let greeting = b"\n8.0.18\x00\x19\x00\x00\x00\x114aB0c\x06g\x00\xff\xff\xff\x02\x00\xff\xc7\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00tL\x03s\x0f[4\rl4. \x00caching_sha2_password\x00";
            let mut packet = (greeting.len() as u32).to_le_bytes().to_vec();
            packet[3] = 0;
            packet.extend_from_slice(greeting);
            tcp.write_all(&packet).await.unwrap();
            let mut header = [0; 4];
            tcp.read_exact(&mut header).await.unwrap();
            let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
            assert!(
                length > 32,
                "expected full login packet, not TLS upgrade request"
            );
            let mut response = vec![0; length];
            tcp.read_exact(&mut response).await.unwrap();
            assert_eq!(
                u32::from_le_bytes(response[..4].try_into().unwrap()) & 0x800,
                0,
                "CLIENT_SSL must be disabled for Windows SSH database connections"
            );
        });
        let options = crate::providers::mysql::configure_mysql_tunnel(
            MySqlConnectOptions::new()
                .host("db.example.test")
                .port(3306)
                .username("test")
                .ssl_mode(MySqlSslMode::VerifyIdentity),
            &tunnel,
        )
        .unwrap();
        let (result, observed) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(MySqlConnection::connect_with(&options), server)
        })
        .await
        .expect("Windows MySQL tunnel handshake timed out");
        observed.unwrap();
        assert!(result.is_err(), "mock server closes before login completes");
    }

    /// Server-side TLS config builder on the aws-lc-rs provider, which is also
    /// installed as the process default: reqwest keeps a ring fallback, so both
    /// providers are compiled and the sqlx verifier needs an explicit default.
    fn tls_server_config_builder() -> tokio_rustls::rustls::ConfigBuilder<
        tokio_rustls::rustls::ServerConfig,
        tokio_rustls::rustls::WantsVerifier,
    > {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
    }

    fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
        tls_acceptor_with_alpn(Vec::new())
    }

    fn tls_acceptor_with_alpn(alpn: Vec<Vec<u8>>) -> tokio_rustls::TlsAcceptor {
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let cert =
            CertificateDer::from(include_bytes!("../tests/fixtures/tls/db.cert.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/tls/db.key.der").to_vec(),
        ));
        let mut config = tls_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        config.alpn_protocols = alpn;
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    /// A session-end signal that never fires, for tunnels built without a
    /// session. The sender is leaked so the signal does not read as ended.
    fn never_ended() -> SessionEnded {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        std::mem::forget(sender);
        receiver
    }

    fn test_tunnel(addr: SocketAddr) -> SshTunnel {
        SshTunnel {
            local_addr: addr,
            shutdown: Arc::new(Notify::new()),
            task_handle: None,
            proxy_task_handle: None,
            proxy_addr: None,
            session_ended: never_ended(),
            #[cfg(unix)]
            unix_socket: None,
        }
    }

    /// SQL Server over the tunnel: tiberius in `Strict` (TDS 8.0) mode starts with
    /// a plain TLS handshake (ALPN `tds/8.0`) on the same rustls provider
    /// resolution as the production `Required` mode.
    #[cfg(feature = "sqlserver")]
    async fn sqlserver_tls_handshake(host: &str, trusted: bool) -> (bool, String) {
        use tiberius::{AuthMethod, Config, EncryptionLevel};
        use tokio_util::compat::TokioAsyncWriteCompatExt;
        let tls = tls_acceptor_with_alpn(vec![b"tds/8.0".to_vec()]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match tls.accept(tcp).await {
                Ok(stream) => {
                    assert_eq!(
                        stream
                            .get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .expect("handshake completed")
                            .name(),
                        tokio_rustls::rustls::NamedGroup::X25519MLKEM768
                    );
                    true
                }
                Err(_) => false,
            }
        });
        let mut config = Config::new();
        config.host(host);
        config.port(addr.port());
        config.authentication(AuthMethod::sql_server("test", "test"));
        config.encryption(EncryptionLevel::Strict);
        if trusted {
            config.trust_cert_ca(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/tls/db.cert.pem"
            ));
        }
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (result, accepted) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                tiberius::Client::connect(config, tcp.compat_write()),
                server
            )
        })
        .await
        .expect("SQL Server TLS handshake timed out");
        (
            accepted.unwrap(),
            result
                .err()
                .expect("fixture ends after TLS handshake")
                .to_string(),
        )
    }

    #[cfg(feature = "sqlserver")]
    #[tokio::test]
    async fn sqlserver_tls_over_tunnel_validates_database_certificate_and_hostname() {
        let (accepted, error) = sqlserver_tls_handshake("db.example.test", true).await;
        assert!(accepted, "valid database certificate rejected: {error}");
        let (accepted, error) = sqlserver_tls_handshake("other.example.test", true).await;
        assert!(!accepted, "{error}");
        assert!(error.contains("not valid for name"), "{error}");
        let (accepted, error) = sqlserver_tls_handshake("db.example.test", false).await;
        assert!(!accepted, "{error}");
        assert!(error.contains("UnknownIssuer"), "{error}");
    }

    #[cfg(all(unix, feature = "mysql"))]
    async fn mysql_tls_handshake(
        host: &str,
        trusted: bool,
        mode: crate::sqlx::mysql::MySqlSslMode,
    ) -> (bool, String) {
        use crate::sqlx::{
            Connection,
            mysql::{MySqlConnectOptions, MySqlConnection},
        };
        let tls = tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            // MySQL 8.0 greeting from the upstream SQLx protocol test fixture.
            let greeting = b"\n8.0.18\x00\x19\x00\x00\x00\x114aB0c\x06g\x00\xff\xff\xff\x02\x00\xff\xc7\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00tL\x03s\x0f[4\rl4. \x00caching_sha2_password\x00";
            let len = greeting.len() as u32;
            let mut packet = len.to_le_bytes().to_vec();
            packet[3] = 0; // initial sequence ID
            packet.extend_from_slice(greeting);
            tcp.write_all(&packet).await.unwrap();
            let mut header = [0; 4];
            tcp.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [32, 0, 0, 1]);
            let mut ssl_request = [0; 32];
            tcp.read_exact(&mut ssl_request).await.unwrap();
            assert_ne!(
                u32::from_le_bytes(ssl_request[..4].try_into().unwrap()) & 0x800,
                0
            );
            tls.accept(tcp).await.is_ok()
        });
        let mut tunnel = test_tunnel(addr);
        tunnel.bind_unix_socket(3306).await.unwrap();
        let mut options = MySqlConnectOptions::new()
            .host(host)
            .port(3306)
            .username("test")
            .ssl_mode(mode);
        if trusted {
            options = options.ssl_ca(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/tls/db.cert.pem"
            ));
        }
        let options = crate::providers::mysql::configure_mysql_tunnel(options, &tunnel).unwrap();
        let (result, accepted) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(MySqlConnection::connect_with(&options), server)
        })
        .await
        .expect("MySQL TLS handshake timed out");
        (
            accepted.unwrap(),
            result
                .expect_err("fixture ends after TLS handshake")
                .to_string(),
        )
    }

    #[cfg(all(unix, feature = "mysql"))]
    #[tokio::test]
    async fn mysql_tls_over_tunnel_preserves_identity_and_configured_modes() {
        use crate::sqlx::mysql::MySqlSslMode;
        let (accepted, error) =
            mysql_tls_handshake("db.example.test", true, MySqlSslMode::VerifyIdentity).await;
        assert!(accepted, "{error}");
        let (accepted, error) =
            mysql_tls_handshake("other.example.test", true, MySqlSslMode::VerifyIdentity).await;
        assert!(!accepted, "{error}");
        assert!(error.contains("not valid for name"), "{error}");
        let (accepted, error) =
            mysql_tls_handshake("db.example.test", false, MySqlSslMode::VerifyIdentity).await;
        assert!(!accepted, "{error}");
        assert!(error.contains("UnknownIssuer"), "{error}");
        let (accepted, error) =
            mysql_tls_handshake("db.example.test", true, MySqlSslMode::VerifyCa).await;
        assert!(
            accepted,
            "configured VerifyCa must accept the trusted database: {error}"
        );
    }

    #[tokio::test]
    async fn http_proxy_tls_preserves_original_identity_and_trust() {
        for (host, trusted, expected) in [
            ("db.example.test", true, true),
            ("other.example.test", true, false),
            ("db.example.test", false, false),
            ("192.0.2.10", true, false),
        ] {
            let tls = tls_acceptor();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut tunnel = test_tunnel(listener.local_addr().unwrap());
            tunnel.bind_http_proxy().await.unwrap();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                match tls.accept(tcp).await {
                    Ok(mut stream) => {
                        let mut request = [0; 4096];
                        let n = stream.read(&mut request).await.unwrap();
                        assert!(n > 0);
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
                        true
                    }
                    Err(_) => false,
                }
            });
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .proxy(tunnel.http_proxy().unwrap());
            if trusted {
                builder = builder.add_root_certificate(
                    reqwest::Certificate::from_pem(include_bytes!(
                        "../tests/fixtures/tls/db.cert.pem"
                    ))
                    .unwrap(),
                );
            }
            let client = builder.build().unwrap();
            let (response, accepted) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(client.get(format!("https://{host}:8443/")).send(), server)
                })
                .await
                .unwrap();
            assert_eq!(
                accepted.unwrap(),
                expected,
                "host={host}, trusted={trusted}, response={response:?}"
            );
            assert_eq!(response.is_ok(), expected);
            if expected {
                assert_eq!(response.unwrap().text().await.unwrap(), "ok");
            }
            tunnel.close().await;
        }
    }

    #[tokio::test]
    async fn http_proxy_close_and_drop_release_listener_and_active_connections() {
        for close in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut tunnel = test_tunnel(listener.local_addr().unwrap());
            let proxy = tunnel.bind_http_proxy().await.unwrap();
            let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
            client
                .write_all(
                    b"CONNECT db.example.test:443 HTTP/1.1\r\nHost: db.example.test:443\r\n\r\n",
                )
                .await
                .unwrap();
            let (mut upstream, _) = listener.accept().await.unwrap();
            let mut header = [0; 39];
            client.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
            client.write_all(b"ping").await.unwrap();
            let mut ping = [0; 4];
            upstream.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            if close {
                tunnel.close().await;
            }
            drop(tunnel);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut byte = [0; 1];
                assert_eq!(upstream.read(&mut byte).await.unwrap(), 0);
                assert_eq!(client.read(&mut byte).await.unwrap(), 0);
                assert!(tokio::net::TcpStream::connect(proxy).await.is_err());
            })
            .await
            .expect("proxy tasks must stop on close and drop");
        }
    }

    #[derive(Clone)]
    struct TestBastion {
        target: SocketAddr,
        public_key: russh::keys::PublicKey,
        /// Never answer an authentication request.
        stall_auth: bool,
    }

    impl russh::server::Server for TestBastion {
        type Handler = Self;
        fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl russh::server::Handler for TestBastion {
        type Error = russh::Error;
        async fn auth_publickey(
            &mut self,
            _: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            if self.stall_auth {
                std::future::pending::<()>().await;
            }
            // Like current OpenSSH servers, refuse RSA signed with SHA-1 (`ssh-rsa`).
            if matches!(key.algorithm, russh::keys::Algorithm::Rsa { hash: None }) {
                return Ok(russh::server::Auth::reject());
            }
            if key.public_key.key_data() == self.public_key.key_data() {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }
        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            host: &str,
            port: u32,
            _: &str,
            _: u32,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            assert_eq!(host, "db.example.test");
            assert_eq!(port, 5432);
            let mut tcp = tokio::net::TcpStream::connect(self.target).await?;
            tokio::spawn(async move {
                let mut channel = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut channel, &mut tcp).await;
            });
            reply.accept().await;
            Ok(())
        }
    }

    async fn real_ssh_tunnel(target: SocketAddr) -> (SshTunnel, tokio::task::JoinHandle<()>) {
        real_ssh_tunnel_with_key(target, ENCRYPTED_ED25519_KEY, Some("hunter42")).await
    }

    /// Start a test bastion that accepts `key`; returns its port, the SHA256
    /// fingerprint of its host key (the same key) and the server task.
    async fn start_test_bastion(
        target: SocketAddr,
        key: PrivateKey,
        stall_auth: bool,
    ) -> (u16, String, tokio::task::JoinHandle<()>) {
        use russh::server::Server;
        let fingerprint = key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let public_key = key.public_key().clone();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut server = TestBastion {
                target,
                public_key,
                stall_auth,
            };
            server.run_on_socket(config, &listener).await.unwrap();
        });
        (port, fingerprint, server)
    }

    fn tunnel_config(
        port: u16,
        private_key: &str,
        passphrase: Option<&str>,
        host_fingerprint: Option<String>,
    ) -> SshTunnelConfig {
        SshTunnelConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            private_key: private_key.into(),
            passphrase: passphrase.map(Into::into),
            host_fingerprint,
        }
    }

    async fn real_ssh_tunnel_with_key(
        target: SocketAddr,
        private_key: &str,
        passphrase: Option<&str>,
    ) -> (SshTunnel, tokio::task::JoinHandle<()>) {
        let key = SshTunnel::parse_private_key(private_key, passphrase).unwrap();
        let (port, fingerprint, server) = start_test_bastion(target, key, false).await;
        let config = tunnel_config(port, private_key, passphrase, Some(fingerprint));
        let tunnel = SshTunnel::connect(&config, "db.example.test", 5432)
            .await
            .unwrap();
        (tunnel, server)
    }

    #[tokio::test]
    async fn wrong_host_fingerprint_rejects_the_connection() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, fingerprint, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, false).await;
        let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        assert_ne!(wrong, fingerprint);
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(wrong.clone()),
        );
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            SshTunnel::connect(&config, "db.example.test", 5432),
        )
        .await
        .expect("connect must not hang")
        .err()
        .expect("a wrong pinned fingerprint must reject the host key");
        let message = err.to_string();
        assert!(
            message.contains("SSH host key changed for 127.0.0.1:")
                && message.contains(&format!("expected {wrong}"))
                && message.contains(&format!("presented {fingerprint} (ssh-ed25519)")),
            "got: {message}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_restricted_policy_never_dials_the_bastion_it_refuses() {
        // A real bastion is listening on loopback; the policy refuses loopback, so
        // neither connecting nor fetching the host key may reach it.
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, fingerprint, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, false).await;
        let refuse_loopback = NetworkPolicy::restricted(|ip| !ip.is_loopback());
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(fingerprint),
        );
        let err = SshTunnel::connect_with(&config, "db.example.test", 5432, &refuse_loopback)
            .await
            .err()
            .expect("a loopback bastion must be refused");
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
        let err = fetch_host_key_with("127.0.0.1", port, &refuse_loopback)
            .await
            .expect_err("fetching from a loopback bastion must be refused");
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
        // The same bastion works when the policy accepts its address, and
        // unrestricted behaviour is unchanged.
        let allow_loopback = NetworkPolicy::restricted(|ip| ip.is_loopback());
        assert!(
            fetch_host_key_with("127.0.0.1", port, &allow_loopback)
                .await
                .is_ok()
        );
        SshTunnel::connect_with(&config, "db.example.test", 5432, &allow_loopback)
            .await
            .expect("an accepted bastion connects");
        server.abort();
    }

    #[tokio::test]
    async fn unpinned_tunnel_still_connects() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, _, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, false).await;
        let config = tunnel_config(port, ENCRYPTED_ED25519_KEY, Some("hunter42"), None);
        assert!(!config.is_pinned());
        SshTunnel::connect(&config, "db.example.test", 5432)
            .await
            .expect("a tunnel saved before pinning was required keeps connecting");
        server.abort();
    }

    #[tokio::test]
    async fn fetch_host_key_reads_the_fingerprint_without_authenticating() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        // The bastion would stall authentication forever: fetching must not
        // reach that stage.
        let (port, fingerprint, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, true).await;
        let info = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            fetch_host_key("127.0.0.1", port),
        )
        .await
        .expect("fetch must not hang")
        .expect("the host key must be read");
        assert_eq!(info.fingerprint, fingerprint);
        assert_eq!(info.key_type, "ssh-ed25519");
        server.abort();
    }

    #[tokio::test]
    async fn fetched_fingerprint_is_accepted_when_pinned() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, _, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, false).await;
        let info = fetch_host_key("127.0.0.1", port).await.unwrap();
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(info.fingerprint),
        );
        SshTunnel::connect(&config, "db.example.test", 5432)
            .await
            .expect("the confirmed fingerprint must connect");
        server.abort();
    }

    #[tokio::test]
    async fn fetch_host_key_closes_a_connection_that_stalls_mid_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Sends its banner, then never completes key exchange. It reports
        // whether the client closed the socket.
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"SSH-2.0-stall\r\n").await.unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        let err = fetch_host_key_within(
            "127.0.0.1",
            port,
            std::time::Duration::from_millis(500),
            &NetworkPolicy::unrestricted(),
        )
        .await
        .expect_err("a stalled handshake must fail");
        assert!(err.to_string().contains("timed out"), "got: {err}");
        tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("the client must close the stalled connection")
            .unwrap();
    }

    #[test]
    fn ssh_port_out_of_range_is_refused() {
        let mut config = base_config();
        config["ssh_port"] = serde_json::json!(65558);
        let err = SshTunnelConfig::from_connection_config(&config)
            .expect("ssh enabled")
            .expect_err("a port that does not fit u16 must be refused");
        assert!(err.to_string().contains("65558"), "got: {err}");
    }

    #[tokio::test]
    async fn fetch_host_key_reports_an_unreachable_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = fetch_host_key("127.0.0.1", port)
            .await
            .expect_err("nothing is listening");
        assert!(err.to_string().contains("failed"), "got: {err}");
    }

    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// An unpinned tunnel warns once, however many times the server presents its
    /// key (a re-key of a long-lived tunnel presents it again).
    #[tokio::test]
    async fn unpinned_host_key_is_warned_about_once_per_tunnel() {
        use russh::client::Handler;
        use russh::keys::PublicKeyOrCertificate;
        let host = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let offered = PublicKeyOrCertificate::from(host.public_key().clone());
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut handler = TunnelClientHandler {
            policy: HostKeyPolicy::Unpinned,
            presented: PresentedHostKey::default(),
            session_ended: tokio::sync::watch::channel(false).0,
        };
        assert!(handler.check_server_key(&offered).await.unwrap());
        assert!(handler.check_server_key(&offered).await.unwrap());
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            log.matches("Accepting SSH host key without verification")
                .count(),
            1,
            "log was: {log}"
        );
    }

    #[tokio::test]
    async fn host_certificate_is_rejected_with_or_without_a_pin() {
        use russh::client::Handler;
        use russh::keys::{PublicKeyOrCertificate, ssh_key::certificate::Builder};
        let host = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let mut builder = Builder::new(
            vec![0u8; 32],
            host.public_key().key_data().clone(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder.all_principals_valid().unwrap();
        let cert = builder.sign(&host).unwrap();
        let fingerprint = host
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let offered = PublicKeyOrCertificate::from(cert);
        for policy in [
            HostKeyPolicy::Capture,
            HostKeyPolicy::Unpinned,
            HostKeyPolicy::Pinned(fingerprint),
        ] {
            let mut handler = TunnelClientHandler {
                policy,
                presented: PresentedHostKey::default(),
                session_ended: tokio::sync::watch::channel(false).0,
            };
            assert!(!handler.check_server_key(&offered).await.unwrap());
        }
    }

    #[tokio::test]
    async fn stalled_authentication_times_out() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, fingerprint, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, true).await;
        let handler = TunnelClientHandler {
            policy: HostKeyPolicy::Pinned(fingerprint),
            presented: PresentedHostKey::default(),
            session_ended: tokio::sync::watch::channel(false).0,
        };
        let mut handle = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            format!("127.0.0.1:{port}"),
            handler,
        )
        .await
        .unwrap();
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            authenticate(
                &mut handle,
                "test",
                key,
                std::time::Duration::from_millis(300),
            ),
        )
        .await
        .expect("authenticate must give up on its own")
        .expect_err("a server that never answers must time out");
        assert!(err.to_string().contains("timed out"), "got: {err}");
        server.abort();
    }

    #[tokio::test]
    async fn rsa_key_authenticates_with_a_sha2_signature() {
        // A throwaway RSA key. Servers that refuse SHA-1 `ssh-rsa` signatures
        // (current OpenSSH) only accept it when the client signs with SHA-2.
        const RSA_KEY: &str = include_str!("../tests/fixtures/ssh/rsa_test_key.pem");
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut tunnel, server) =
                real_ssh_tunnel_with_key(listener.local_addr().unwrap(), RSA_KEY, None).await;
            tunnel.close().await;
            server.abort();
        })
        .await
        .expect("RSA key must authenticate");
    }

    #[tokio::test]
    async fn real_ssh_forwarding_close_and_drop_stop_active_channels() {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            for close in [true, false] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (mut tunnel, server) = real_ssh_tunnel(listener.local_addr().unwrap()).await;
                let addr = tunnel.transport_addr();
                let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
                client.write_all(b"ping").await.unwrap();
                let (mut upstream, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 4];
                upstream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"ping");
                upstream.write_all(b"pong").await.unwrap();
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"pong");
                if close {
                    tunnel.close().await;
                }
                drop(tunnel);
                let mut byte = [0; 1];
                assert_eq!(client.read(&mut byte).await.unwrap(), 0);
                assert_eq!(upstream.read(&mut byte).await.unwrap(), 0);
                assert!(tokio::net::TcpStream::connect(addr).await.is_err());
                server.abort();
                let _ = server.await;
            }
        })
        .await
        .expect("SSH listener and active channels must terminate on close and drop");
    }

    #[tokio::test]
    async fn real_ssh_http_proxy_preserves_database_tls_identity() {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut tunnel, bastion) = real_ssh_tunnel(listener.local_addr().unwrap()).await;
            tunnel.bind_http_proxy().await.unwrap();
            let tls = tls_acceptor();
            let database = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = tls.accept(tcp).await.unwrap();
                let mut request = [0; 4096];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
            });
            let ca =
                reqwest::Certificate::from_pem(include_bytes!("../tests/fixtures/tls/db.cert.pem"))
                    .unwrap();
            let client = reqwest::Client::builder()
                .no_proxy()
                .proxy(tunnel.http_proxy().unwrap())
                .add_root_certificate(ca)
                .build()
                .unwrap();
            let response = client
                .get("https://db.example.test:5432/")
                .send()
                .await
                .unwrap();
            assert_eq!(response.text().await.unwrap(), "ok");
            database.await.unwrap();
            tunnel.close().await;
            bastion.abort();
            let _ = bastion.await;
        })
        .await
        .expect("TLS must complete over the real SSH direct-tcpip channel");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_compatibility_apis_forward_and_cleanup_on_close_and_drop() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for close in [true, false] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut tunnel = test_tunnel(listener.local_addr().unwrap());
                // Explicit types protect the published 1.6.1 Unix API signatures.
                let path: PathBuf = tunnel.bind_unix_socket(5432).await.unwrap();
                let socket_path: Option<&std::path::Path> = tunnel.unix_socket_path();
                let socket_dir: Option<&std::path::Path> = tunnel.unix_socket_dir();
                assert_eq!(socket_path, Some(path.as_path()));
                let dir = socket_dir.unwrap().to_owned();
                assert_eq!(path, dir.join(".s.PGSQL.5432"));
                assert_eq!(tunnel.bind_unix_socket(5432).await.unwrap(), path);
                let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
                client.write_all(b"ping").await.unwrap();
                let (mut upstream, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 4];
                upstream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"ping");
                upstream.write_all(b"pong").await.unwrap();
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"pong");
                if close {
                    tunnel.close().await;
                    assert!(tunnel.unix_socket_path().is_none());
                    assert!(tunnel.unix_socket_dir().is_none());
                }
                drop(tunnel);
                let mut byte = [0; 1];
                assert_eq!(client.read(&mut byte).await.unwrap(), 0);
                assert_eq!(upstream.read(&mut byte).await.unwrap(), 0);
                assert!(!path.exists());
                assert!(!dir.exists());
            }
        })
        .await
        .expect("Unix compatibility listener and active relays must terminate");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_compatibility_uses_short_private_directory() {
        use std::os::unix::fs::PermissionsExt;
        let long_tmpdir = PathBuf::from(format!("/tmp/{}", "x".repeat(150)));
        let dir = crate::relay::create_socket_directory(&long_tmpdir, 65535).unwrap();
        assert!(
            dir.join(".s.PGSQL.65535").as_os_str().as_bytes().len()
                <= crate::relay::MAX_UNIX_SOCKET_PATH_BYTES
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!dir.starts_with(long_tmpdir));
        std::fs::remove_dir(dir).unwrap();
    }

    /// A TCP relay in front of `target_port`, for tests that watch or freeze a
    /// bastion's connection. It reports (on the returned channel) when the
    /// client closes its side. While `frozen` is set it forwards nothing in
    /// either direction but keeps both sockets open, like a bastion that has
    /// stopped answering.
    async fn relay(
        target_port: u16,
        frozen: Arc<std::sync::atomic::AtomicBool>,
    ) -> (u16, tokio::sync::oneshot::Receiver<()>) {
        use std::sync::atomic::Ordering;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let server = tokio::net::TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let up_frozen = frozen.clone();
            let up = tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match client_read.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = closed_tx.send(());
                            return;
                        }
                        Ok(n) => {
                            if !up_frozen.load(Ordering::SeqCst) {
                                let _ = server_write.write_all(&buf[..n]).await;
                            }
                        }
                    }
                }
            });
            let mut buf = [0u8; 8192];
            while let Ok(n) = server_read.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if !frozen.load(Ordering::SeqCst) {
                    let _ = client_write.write_all(&buf[..n]).await;
                }
            }
            let _ = up.await;
        });
        (port, closed_rx)
    }

    #[tokio::test]
    async fn connect_closes_a_connection_that_stalls_after_the_banner() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Sends its banner, then never completes key exchange. It ends when
        // the client closes the socket.
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"SSH-2.0-stall\r\n").await.unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        );
        let err = SshTunnel::connect_within(
            &config,
            "db.example.test",
            5432,
            std::time::Duration::from_millis(500),
            &NetworkPolicy::unrestricted(),
        )
        .await
        .err()
        .expect("a stalled handshake must fail");
        // The outer timeout and russh's inactivity timeout are the same length;
        // either ends the connect first, so the message is not pinned.
        assert!(
            err.to_string().contains("timed out") || err.to_string().contains("SSH connection"),
            "got: {err}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("the client must close the stalled connection")
            .unwrap();
    }

    /// Authentication was already cleaned up before KYO-1026 (dropping the
    /// handle ends the session); this covers the ticket's "any stage".
    #[tokio::test]
    async fn connect_closes_a_connection_whose_authentication_stalls() {
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (bastion_port, fingerprint, server) =
            start_test_bastion("127.0.0.1:9".parse().unwrap(), key, true).await;
        let (port, closed) = relay(bastion_port, Arc::default()).await;
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(fingerprint),
        );
        let err = SshTunnel::connect_within(
            &config,
            "db.example.test",
            5432,
            std::time::Duration::from_secs(2),
            &NetworkPolicy::unrestricted(),
        )
        .await
        .err()
        .expect("stalled authentication must fail");
        assert!(
            err.to_string().contains("timed out") || err.to_string().contains("SSH authentication"),
            "got: {err}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), closed)
            .await
            .expect("the client must close the connection")
            .unwrap();
        server.abort();
    }

    #[test]
    fn a_tunnel_session_is_kept_alive_and_bounded_by_the_connect_timeout() {
        let config = tunnel_session_config(std::time::Duration::from_secs(30));
        assert_eq!(
            config.inactivity_timeout,
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            config.keepalive_interval,
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(config.keepalive_max, KEEPALIVE_MAX_MISSED);
        // A handshake-only connection sends no keepalives.
        assert_eq!(
            session_config(std::time::Duration::from_secs(30)).keepalive_interval,
            None
        );
    }

    /// A TCP server that echoes what it reads; returns its address.
    async fn echo_server() -> SocketAddr {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn an_idle_tunnel_outlives_the_inactivity_timeout() {
        use tokio::io::AsyncWriteExt;
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (port, fingerprint, server) = start_test_bastion(echo_server().await, key, false).await;
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(fingerprint),
        );
        // 1.2 s of silence would end a session without keepalives; the tunnel
        // idles for more than twice that.
        let mut tunnel = SshTunnel::connect_within(
            &config,
            "db.example.test",
            5432,
            std::time::Duration::from_millis(1200),
            &NetworkPolicy::unrestricted(),
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(3000)).await;

        let mut client = tokio::net::TcpStream::connect(tunnel.local_addr)
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut reply),
        )
        .await
        .expect("an idle tunnel must still forward")
        .unwrap();
        assert_eq!(&reply, b"ping");
        tunnel.close().await;
        server.abort();
    }

    /// Wait until connecting to `addr` is refused.
    async fn wait_until_refused(addr: SocketAddr) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tokio::net::TcpStream::connect(addr).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("nothing may keep listening once the session ended");
    }

    #[tokio::test]
    async fn a_bastion_that_stops_answering_tears_the_whole_tunnel_down() {
        use tokio::io::AsyncWriteExt;
        let key = SshTunnel::parse_private_key(ENCRYPTED_ED25519_KEY, Some("hunter42")).unwrap();
        let (bastion_port, fingerprint, server) =
            start_test_bastion(echo_server().await, key, false).await;
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (port, closed) = relay(bastion_port, frozen.clone()).await;
        let config = tunnel_config(
            port,
            ENCRYPTED_ED25519_KEY,
            Some("hunter42"),
            Some(fingerprint),
        );
        let mut tunnel = SshTunnel::connect_within(
            &config,
            "db.example.test",
            5432,
            std::time::Duration::from_millis(600),
            &NetworkPolicy::unrestricted(),
        )
        .await
        .unwrap();
        let local = tunnel.local_addr;
        let proxy = tunnel.bind_http_proxy().await.unwrap();
        #[cfg(unix)]
        let socket = tunnel.bind_unix_socket(5432).await.unwrap();

        // An active forward works before the bastion stops answering.
        let mut active = tokio::net::TcpStream::connect(local).await.unwrap();
        active.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        active.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        // The bastion stops answering but keeps the connection open.
        frozen.store(true, std::sync::atomic::Ordering::SeqCst);

        tokio::time::timeout(std::time::Duration::from_secs(10), closed)
            .await
            .expect("the tunnel must close the connection to a bastion that stopped answering")
            .unwrap();
        // The active forward is dropped, not left hanging.
        let mut byte = [0u8; 1];
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), active.read(&mut byte))
            .await
            .expect("an active forward must be closed");
        assert!(matches!(ended, Ok(0) | Err(_)), "got {ended:?}");
        // The local port, the HTTP proxy and the Unix socket relay all stop.
        wait_until_refused(local).await;
        wait_until_refused(proxy).await;
        #[cfg(unix)]
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tokio::net::UnixStream::connect(&socket).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the Unix socket relay must stop");
        // Closing a tunnel whose session already ended still finishes and
        // removes the socket directory.
        tokio::time::timeout(std::time::Duration::from_secs(5), tunnel.close())
            .await
            .expect("close must finish");
        #[cfg(unix)]
        assert!(!socket.exists());
        server.abort();
    }
}
