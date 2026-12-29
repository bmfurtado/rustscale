use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Stands in for Tailscale's log server (`log.tailscale.com`), so a test
/// can see whether a client uploads its logs. Clients started with
/// [`client_env`](Self::client_env) send their uploads here instead.
#[derive(Debug)]
pub struct LogSink {
    port: u16,
    uploads: Arc<AtomicUsize>,
}

impl LogSink {
    pub fn start() -> anyhow::Result<Self> {
        let listener = TcpListener::bind("0.0.0.0:0")?;
        let port = listener.local_addr()?.port();
        let uploads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&uploads);
        // The threads end with the test process.
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let counter = Arc::clone(&counter);
                std::thread::spawn(move || serve(stream, &counter));
            }
        });
        Ok(Self { port, uploads })
    }

    /// The `docker run --env` value that makes a client upload its logs
    /// to this sink.
    pub fn client_env(&self) -> String {
        format!("TS_LOG_TARGET={}", crate::rustscale::server_url(self.port))
    }

    /// How many batches of log lines clients have uploaded so far.
    pub fn uploads(&self) -> usize {
        self.uploads.load(Ordering::Relaxed)
    }
}

/// Accept every upload on one connection until the client closes it.
fn serve(stream: TcpStream, uploads: &AtomicUsize) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        if !matches!(reader.read_line(&mut request_line), Ok(n) if n > 0) {
            return;
        }
        let mut length = 0usize;
        loop {
            let mut header = String::new();
            match reader.read_line(&mut header) {
                Ok(n) if n > 2 => {
                    if let Some((name, value)) = header.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                Ok(_) => break,
                Err(_) => return,
            }
        }
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        if request_line.starts_with("POST ") {
            uploads.fetch_add(1, Ordering::Relaxed);
        }
        let reply = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        if reader.get_mut().write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}
