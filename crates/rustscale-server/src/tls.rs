//! HTTPS from a certificate and key on disk.
//!
//! [`TlsListener`] wraps the public TCP listener: connections reach the
//! router only after their TLS handshake. The certificate files are read
//! again every [`RELOAD_INTERVAL`], so a renewed certificate is served
//! without a restart.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::tcp::keep_alive;

/// How often the certificate files are checked for changes.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(10);

/// How long a connection may take over its TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The certificate chain and private key files, both PEM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// The contents of both files, to tell whether they changed.
type Fingerprint = [u8; 32];

impl CertFiles {
    /// Whether a server could serve HTTPS with these files.
    pub fn check(&self) -> anyhow::Result<()> {
        self.load(&provider()).map(drop)
    }

    /// Read both files. The key must belong to the first certificate.
    fn load(&self, provider: &CryptoProvider) -> anyhow::Result<(CertifiedKey, Fingerprint)> {
        let cert = read(&self.cert, "tls_cert_path")?;
        let key = read(&self.key, "tls_key_path")?;
        let fingerprint = Sha256::new()
            .chain_update((cert.len() as u64).to_be_bytes())
            .chain_update(&cert)
            .chain_update(&key)
            .finalize()
            .into();

        let chain = CertificateDer::pem_slice_iter(&cert)
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing certificates in {}", self.cert.display()))?;
        anyhow::ensure!(
            !chain.is_empty(),
            "{} holds no certificate",
            self.cert.display()
        );
        // Errors here must not quote the file: it is the private key.
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|e| {
            anyhow::anyhow!("{} holds no usable private key: {e}", self.key.display())
        })?;
        let certified = CertifiedKey::from_der(chain, key, provider).with_context(|| {
            format!(
                "the key in {} does not fit the certificate in {}",
                self.key.display(),
                self.cert.display()
            )
        })?;
        Ok((certified, fingerprint))
    }
}

/// The cryptography TLS runs on: the same *ring* build the rest of the
/// server uses for outgoing connections.
// TODO(#82): offer post-quantum key exchange, which this provider lacks.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn read(path: &Path, option: &str) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {option} {}", path.display()))
}

/// Hands every handshake the certificate loaded last.
struct Current(RwLock<Arc<CertifiedKey>>);

impl fmt::Debug for Current {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Current(..)")
    }
}

impl Current {
    fn get(&self) -> Arc<CertifiedKey> {
        match self.0.read() {
            Ok(key) => Arc::clone(&key),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn set(&self, key: CertifiedKey) {
        let key = Arc::new(key);
        match self.0.write() {
            Ok(mut current) => *current = key,
            Err(poisoned) => *poisoned.into_inner() = key,
        }
    }
}

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.get())
    }
}

/// A TCP listener that hands out connections once they have completed a
/// TLS handshake. Handshakes run side by side, so a slow or silent client
/// holds up nobody else.
pub struct TlsListener {
    local_addr: SocketAddr,
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl fmt::Debug for TlsListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsListener")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl TlsListener {
    /// Serve TLS on `listener` with the certificate in `files`, which must
    /// be readable and valid now. The files are read again every
    /// `reload_every`; while they cannot be loaded (a renewal half
    /// written, a key that does not fit) the last good certificate stays
    /// in use.
    pub fn new(
        listener: TcpListener,
        files: CertFiles,
        reload_every: Duration,
    ) -> anyhow::Result<Self> {
        let provider = Arc::new(provider());
        let (certified, fingerprint) = files.load(&provider)?;
        let current = Arc::new(Current(RwLock::new(Arc::new(certified))));

        let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .context("configuring TLS")?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&current) as Arc<dyn ResolvesServerCert>);
        // The Noise upgrade on `/ts2021` is an HTTP/1.1 upgrade.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let local_addr = listener.local_addr()?;
        let (tx, ready) = mpsc::channel(64);
        tokio::spawn(reload(
            files,
            provider,
            current,
            fingerprint,
            reload_every,
            tx.clone(),
        ));
        tokio::spawn(accept(listener, acceptor, tx));
        Ok(Self { local_addr, ready })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(connection) => connection,
            // The accept task only ends when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Accept TCP connections and pass on those that complete a handshake,
/// until the [`TlsListener`] is dropped.
async fn accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    tx: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = tx.closed() => return,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) if is_connection_error(&e) => continue,
            Err(e) => {
                // Out of file descriptors, most likely: wait for some to
                // be freed instead of spinning.
                tracing::error!(error = %e, "accepting a connection failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        keep_alive(&stream);
        let acceptor = acceptor.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => {
                    let _ = tx.send((stream, peer)).await;
                }
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        });
    }
}

fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

/// Put the certificate in use again whenever the files change, until the
/// [`TlsListener`] is dropped.
async fn reload<T>(
    files: CertFiles,
    provider: Arc<CryptoProvider>,
    current: Arc<Current>,
    mut in_use: Fingerprint,
    every: Duration,
    listener_gone: mpsc::Sender<T>,
) {
    // What the last failed attempt said, so that a problem that stays is
    // reported once and not every few seconds.
    let mut reported: Option<String> = None;
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = listener_gone.closed() => return,
        }
        let loaded = {
            let files = files.clone();
            let provider = Arc::clone(&provider);
            tokio::task::spawn_blocking(move || files.load(&provider)).await
        };
        match loaded {
            Ok(Ok((_, fingerprint))) if fingerprint == in_use => reported = None,
            Ok(Ok((certified, fingerprint))) => {
                current.set(certified);
                in_use = fingerprint;
                reported = None;
                tracing::info!(cert = %files.cert.display(), "TLS certificate reloaded");
            }
            Ok(Err(e)) => {
                let problem = format!("{e:#}");
                if reported.as_ref() != Some(&problem) {
                    tracing::warn!(
                        error = %problem,
                        "cannot reload the TLS certificate; the previous one stays in use"
                    );
                    reported = Some(problem);
                }
            }
            Err(e) => tracing::error!(error = %e, "reloading the TLS certificate failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::routing::get;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use rustscale_harness::{IssuedCert, TestCa};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    use super::*;

    const NAME: &str = "rustscale.test";
    const RELOAD: Duration = Duration::from_millis(50);

    /// A server on a loopback port with a certificate from its own
    /// authority, and the files it reads the certificate from.
    struct Server {
        addr: SocketAddr,
        ca: TestCa,
        files: CertFiles,
        _dir: tempfile::TempDir,
    }

    fn write(files: &CertFiles, issued: &IssuedCert) {
        std::fs::write(&files.cert, &issued.cert_pem).unwrap();
        std::fs::write(&files.key, &issued.key_pem).unwrap();
    }

    async fn serve() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let files = CertFiles {
            cert: dir.path().join("cert.pem"),
            key: dir.path().join("key.pem"),
        };
        let ca = TestCa::new().unwrap();
        write(&files, &ca.issue(&[NAME]).unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::new(tcp, files.clone(), RELOAD).unwrap();
        let addr = axum::serve::Listener::local_addr(&listener).unwrap();
        let router = Router::new().route("/health", get(|| async { "ok" }));
        tokio::spawn(async move { axum::serve(listener, router).await });
        Server {
            addr,
            ca,
            files,
            _dir: dir,
        }
    }

    /// `GET /health` as a client whose only trusted root is `ca`, checking
    /// the server's certificate for [`NAME`].
    async fn get_health(addr: SocketAddr, ca: &TestCa) -> anyhow::Result<String> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca.ca_pem().as_bytes()) {
            roots.add(cert?)?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(NAME)?, tcp)
            .await?;
        tls.write_all(b"GET /health HTTP/1.1\r\nHost: rustscale.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut answer = String::new();
        // The server may close without a TLS goodbye; what was read counts.
        let _ = tls.read_to_string(&mut answer).await;
        Ok(answer)
    }

    fn assert_ok(answer: &str) {
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
    }

    #[tokio::test]
    async fn connections_over_tls_are_kept_alive() {
        let dir = tempfile::tempdir().unwrap();
        let files = CertFiles {
            cert: dir.path().join("cert.pem"),
            key: dir.path().join("key.pem"),
        };
        let ca = TestCa::new().unwrap();
        write(&files, &ca.issue(&[NAME]).unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut listener = TlsListener::new(tcp, files, RELOAD).unwrap();
        let addr = axum::serve::Listener::local_addr(&listener).unwrap();
        tokio::spawn(async move { get_health(addr, &ca).await });
        let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
        let socket = socket2::SockRef::from(stream.get_ref().0);
        assert!(socket.keepalive().unwrap());
    }

    #[tokio::test]
    async fn https_is_served_with_the_certificate_on_disk() {
        let server = serve().await;
        assert_ok(&get_health(server.addr, &server.ca).await.unwrap());

        // A client that trusts another authority refuses the server.
        let stranger = TestCa::new().unwrap();
        assert!(get_health(server.addr, &stranger).await.is_err());

        // Clients that never finish a handshake (plain HTTP, or silence)
        // get no answer and do not keep others from being served.
        let mut plain = TcpStream::connect(server.addr).await.unwrap();
        plain
            .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer).await;
        assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
        let _silent = TcpStream::connect(server.addr).await.unwrap();
        assert_ok(&get_health(server.addr, &server.ca).await.unwrap());
    }

    #[tokio::test]
    async fn a_renewed_certificate_is_served_without_a_restart() {
        let server = serve().await;
        let renewed_by = TestCa::new().unwrap();
        assert!(get_health(server.addr, &renewed_by).await.is_err());

        write(&server.files, &renewed_by.issue(&[NAME]).unwrap());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match get_health(server.addr, &renewed_by).await {
                Ok(answer) => break assert_ok(&answer),
                Err(e) if tokio::time::Instant::now() > deadline => {
                    panic!("the renewed certificate was not picked up: {e:#}")
                }
                Err(_) => tokio::time::sleep(RELOAD).await,
            }
        }
        // The old certificate is gone.
        assert!(get_health(server.addr, &server.ca).await.is_err());
    }

    #[tokio::test]
    async fn files_that_cannot_be_loaded_leave_the_previous_certificate_in_use() {
        let server = serve().await;
        let other = TestCa::new().unwrap();
        let issued = other.issue(&[NAME]).unwrap();

        // A renewal caught half way: the new certificate, the old key.
        std::fs::write(&server.files.cert, &issued.cert_pem).unwrap();
        tokio::time::sleep(RELOAD * 6).await;
        assert_ok(&get_health(server.addr, &server.ca).await.unwrap());
        assert!(get_health(server.addr, &other).await.is_err());

        std::fs::write(&server.files.cert, "not a certificate").unwrap();
        tokio::time::sleep(RELOAD * 6).await;
        assert_ok(&get_health(server.addr, &server.ca).await.unwrap());

        std::fs::remove_file(&server.files.key).unwrap();
        tokio::time::sleep(RELOAD * 6).await;
        assert_ok(&get_health(server.addr, &server.ca).await.unwrap());

        // Once both files fit again they are used.
        write(&server.files, &issued);
        tokio::time::sleep(RELOAD * 6).await;
        assert_ok(&get_health(server.addr, &other).await.unwrap());
    }

    #[tokio::test]
    async fn the_server_does_not_start_with_files_it_cannot_use() {
        let dir = tempfile::tempdir().unwrap();
        let files = CertFiles {
            cert: dir.path().join("cert.pem"),
            key: dir.path().join("key.pem"),
        };
        let ca = TestCa::new().unwrap();
        let (one, another) = (ca.issue(&[NAME]).unwrap(), ca.issue(&[NAME]).unwrap());
        let start = |files: &CertFiles| {
            let files = files.clone();
            async move {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let err = TlsListener::new(tcp, files, RELOAD).unwrap_err();
                format!("{err:#}")
            }
        };

        let err = start(&files).await;
        assert!(
            err.contains("tls_cert_path") && err.contains("cert.pem"),
            "{err}"
        );

        std::fs::write(&files.cert, &one.cert_pem).unwrap();
        let err = start(&files).await;
        assert!(
            err.contains("tls_key_path") && err.contains("key.pem"),
            "{err}"
        );

        // Another certificate's key. The error names the files and never
        // quotes the key.
        std::fs::write(&files.key, &another.key_pem).unwrap();
        let err = start(&files).await;
        assert!(err.contains("does not fit"), "{err}");
        let key_body = another.key_pem.lines().nth(1).unwrap();
        assert!(!err.contains(key_body), "{err}");

        std::fs::write(&files.key, "not a key").unwrap();
        let err = start(&files).await;
        assert!(err.contains("no usable private key"), "{err}");
        assert!(!err.contains("not a key"), "{err}");

        std::fs::write(&files.cert, "").unwrap();
        std::fs::write(&files.key, &one.key_pem).unwrap();
        assert!(start(&files).await.contains("holds no certificate"));
    }
}
