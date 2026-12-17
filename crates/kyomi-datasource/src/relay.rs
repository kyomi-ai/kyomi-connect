//! A private Unix socket that relays every connection to a dialled TCP stream.
//!
//! The SQL drivers (PostgreSQL, Redshift, MySQL) cannot dial one address while
//! verifying TLS against another host name, so they connect to this socket and
//! keep the database host name for TLS. What the socket forwards to is decided
//! per connection by a [`Dial`]: an SSH tunnel's local port, or a host that a
//! [`NetworkPolicy`](crate::NetworkPolicy) resolved, checked and pinned.

use std::future::Future;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use kyomi_connect_protocol::Error;
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::watch;

// macOS sockaddr_un.sun_path is 104 bytes, including the terminating NUL.
pub(crate) const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;

/// Opens the TCP stream one relayed connection is forwarded to.
pub(crate) type Dial = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = kyomi_connect_protocol::Result<TcpStream>> + Send>>
        + Send
        + Sync,
>;

/// Own the compatibility listener and its private filesystem paths together.
pub(crate) struct UnixRelay {
    task_handle: Option<tokio::task::JoinHandle<()>>,
    dir: PathBuf,
    path: PathBuf,
}

impl UnixRelay {
    /// Listen on `<private dir>/.s.PGSQL.<database_port>` and forward each
    /// connection to whatever `dial` opens at that moment.
    pub(crate) async fn bind(
        database_port: u16,
        dial: Dial,
    ) -> kyomi_connect_protocol::Result<Self> {
        Self::bind_with_stop(database_port, dial, None).await
    }

    /// Like [`bind`](Self::bind), but also stop listening and drop active
    /// forwards once `stop` latches `true` (an SSH tunnel's session end).
    pub(crate) async fn bind_with_stop(
        database_port: u16,
        dial: Dial,
        stop: Option<watch::Receiver<bool>>,
    ) -> kyomi_connect_protocol::Result<Self> {
        let socket_name = format!(".s.PGSQL.{database_port}");
        let dir = create_socket_directory(&std::env::temp_dir(), database_port)?;
        let path = dir.join(socket_name);
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(Error::Internal(format!(
                    "Failed to bind database socket relay: {e}"
                )));
            }
        };
        let mut stop = stop;
        let task_handle = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    () = wait_for_stop(&mut stop) => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                    accepted = listener.accept() => match accepted {
                        Ok((mut stream, _)) => {
                            let dial = dial.clone();
                            connections.spawn(async move {
                                match dial().await {
                                    Ok(mut tcp) => {
                                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                                    }
                                    Err(e) => tracing::warn!(error = %e, "Database socket relay dial failed"),
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Database socket relay accept failed");
                            break;
                        }
                    }
                }
            }
            connections.shutdown().await;
        });
        Ok(Self {
            task_handle: Some(task_handle),
            dir,
            path,
        })
    }

    /// The socket file (MySQL takes this).
    #[cfg(any(feature = "mysql", feature = "ssh"))]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The directory holding the PostgreSQL-style socket name.
    #[cfg(any(feature = "postgres", feature = "ssh"))]
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether this relay was bound for `database_port`.
    #[cfg(feature = "ssh")]
    pub(crate) fn is_for_port(&self, database_port: u16) -> bool {
        self.path.file_name() == Some(std::ffi::OsStr::new(&format!(".s.PGSQL.{database_port}")))
    }

    #[cfg(feature = "ssh")]
    pub(crate) async fn close(&mut self) {
        if let Some(handle) = self.task_handle.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// Resolves when `stop` latches true; pending forever when there is no stop
/// signal (the SQL policy relay lives as long as its provider).
async fn wait_for_stop(stop: &mut Option<watch::Receiver<bool>>) {
    match stop {
        Some(receiver) => {
            let _ = receiver.wait_for(|ended| *ended).await;
        }
        None => std::future::pending::<()>().await,
    }
}

impl Drop for UnixRelay {
    fn drop(&mut self) {
        if let Some(handle) = self.task_handle.take() {
            handle.abort();
        }
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Create a private socket directory under a path short enough for macOS
/// `sockaddr_un`. A long TMPDIR must not make every relayed connection fail.
pub(crate) fn create_socket_directory(
    preferred_dir: &Path,
    database_port: u16,
) -> kyomi_connect_protocol::Result<PathBuf> {
    let name = format!("kyomi-relay-{}", uuid::Uuid::new_v4().simple());
    let socket_name = format!(".s.PGSQL.{database_port}");
    let mut last_error = None;
    for base in [preferred_dir, Path::new("/tmp"), Path::new("/var/tmp")] {
        let dir = base.join(&name);
        let socket_path = dir.join(&socket_name);
        if socket_path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            continue;
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last_error = Some(e),
        }
    }
    Err(Error::Internal(format!(
        "Failed to create short database socket directory: {}",
        last_error.map_or_else(|| "no usable short path".to_string(), |e| e.to_string())
    )))
}
