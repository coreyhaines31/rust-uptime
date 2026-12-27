//! Checking one URL: the HTTP request, the TLS certificate, and the result they produce.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{CertificateError, ClientConfig, ClientConnection, RootCertStore};

use crate::cert::{CertInfo, CertState, not_after_from_der};

/// Response headers larger than this are refused; a health check never needs more.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// The overall answer for one URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Answered with a status below 400.
    Up,
    /// Answered, but with status 400 or above.
    ErrorStatus,
    /// No answer: bad URL, DNS, connect, TLS, or timeout failure.
    Down,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Up => "up",
            Verdict::ErrorStatus => "error",
            Verdict::Down => "down",
        }
    }
}

/// Status codes 400 and up are errors; everything else, including redirects, is up.
pub fn verdict_for_status(status: u16) -> Verdict {
    if status >= 400 {
        Verdict::ErrorStatus
    } else {
        Verdict::Up
    }
}

/// Everything learned about one URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub url: String,
    pub verdict: Verdict,
    /// The HTTP status, when the server answered.
    pub status: Option<u16>,
    /// Milliseconds from starting the request to the response headers, when it answered.
    pub response_ms: Option<u64>,
    /// Why the URL is down.
    pub error: Option<String>,
    /// The leaf certificate, for an HTTPS URL whose certificate could be read.
    pub cert: Option<CertInfo>,
    /// Why an HTTPS URL's certificate could not be read.
    pub cert_error: Option<String>,
}

impl CheckResult {
    /// A result for a URL that answered with `status` after `response_ms`.
    pub fn answered(url: &str, status: u16, response_ms: u64) -> Self {
        CheckResult {
            url: url.to_string(),
            verdict: verdict_for_status(status),
            status: Some(status),
            response_ms: Some(response_ms),
            error: None,
            cert: None,
            cert_error: None,
        }
    }

    /// A result for a URL that did not answer, with the reason.
    pub fn down(url: &str, error: impl Into<String>) -> Self {
        CheckResult {
            url: url.to_string(),
            verdict: Verdict::Down,
            status: None,
            response_ms: None,
            error: Some(error.into()),
            cert: None,
            cert_error: None,
        }
    }

    /// Whether the result should make the run exit non-zero.
    pub fn failed(&self) -> bool {
        self.verdict != Verdict::Up || self.cert.is_some_and(|c| c.state != CertState::Ok)
    }
}

pub fn is_https(url: &str) -> bool {
    url.starts_with("https://")
}

/// Where a URL points, split into what the request needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub https: bool,
    /// The host name or IP address, without IPv6 brackets.
    pub host: String,
    pub port: u16,
    /// The `Host` header: the URL's authority as written.
    pub authority: String,
    /// The path and query, starting with `/`, without any fragment.
    pub path: String,
}

/// Splits an `http://` or `https://` URL into host, port, and path.
pub fn parse_target(url: &str) -> Result<Target, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".to_string());
    };
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("not a valid URL: it contains spaces or control characters".to_string());
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err("not a valid URL: user names and passwords are not supported".to_string());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or("not a valid URL: unclosed '[' in the host")?;
        match after {
            "" => (host, None),
            _ => match after.strip_prefix(':') {
                Some(p) => (host, Some(p)),
                None => return Err("not a valid URL: unexpected text after the host".to_string()),
            },
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("not a valid URL: it has no host".to_string());
    }
    let default_port = if https { 443 } else { 80 };
    let port = match port {
        None | Some("") => default_port,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => n,
            _ => return Err(format!("not a valid URL: bad port '{p}'")),
        },
    };
    let path = tail.split('#').next().unwrap_or("");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Ok(Target {
        https,
        host: host.to_string(),
        port,
        authority: authority.to_string(),
        path,
    })
}

/// Checks URLs with one time limit, warning window, and set of trusted roots.
pub struct Checker {
    timeout: Duration,
    warn_days: u64,
    /// Built on the first HTTPS URL, so a run of plain `http://` URLs never reads the trust store.
    tls: OnceLock<Result<Arc<ClientConfig>, String>>,
}

impl Checker {
    /// A checker that trusts the operating system's root certificates.
    pub fn new(timeout_ms: u64, warn_days: u64) -> Self {
        Checker {
            timeout: Duration::from_millis(timeout_ms),
            warn_days,
            tls: OnceLock::new(),
        }
    }

    /// A checker that trusts only `roots`, for tests and private CAs.
    pub fn with_roots(timeout_ms: u64, warn_days: u64, roots: RootCertStore) -> Self {
        let checker = Checker::new(timeout_ms, warn_days);
        let _ = checker.tls.set(client_config(roots));
        checker
    }

    fn tls_config(&self) -> Result<Arc<ClientConfig>, String> {
        self.tls
            .get_or_init(|| system_roots().and_then(client_config))
            .clone()
    }

    /// Sends one GET to `url` and waits at most the timeout for the whole exchange. Redirects
    /// are not followed, so a 301 reports the redirect itself. The body is not read: the
    /// response time is the time to the response headers. For HTTPS, the leaf certificate the
    /// server presented is kept and compared with the warning window.
    pub fn check(&self, url: &str) -> CheckResult {
        let target = match parse_target(url) {
            Ok(t) => t,
            Err(e) => return CheckResult::down(url, e),
        };
        let start = Instant::now();
        let deadline = start + self.timeout;
        let tcp = match connect(&target, deadline) {
            Ok(s) => s,
            Err(e) => return CheckResult::down(url, e),
        };
        let mut sock = DeadlineStream { tcp, deadline };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rust-uptime/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            target.path,
            target.authority,
            crate::VERSION
        );
        if !target.https {
            return match exchange(&mut sock, &request) {
                Ok(status) => CheckResult::answered(url, status, elapsed_ms(start)),
                Err(e) => CheckResult::down(url, e),
            };
        }

        let config = match self.tls_config() {
            Ok(c) => c,
            Err(e) => return CheckResult::down(url, e),
        };
        let Ok(name) = ServerName::try_from(target.host.clone()) else {
            return CheckResult::down(url, format!("not a valid TLS server name: {}", target.host));
        };
        let mut conn = match ClientConnection::new(config, name) {
            Ok(c) => c,
            Err(e) => return CheckResult::down(url, describe_tls_error(&e)),
        };
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                return CheckResult::down(url, describe_io_error(&e, "TLS handshake"));
            }
        }
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec());
        let answer = exchange(&mut rustls::Stream::new(&mut conn, &mut sock), &request);
        let mut result = match answer {
            Ok(status) => CheckResult::answered(url, status, elapsed_ms(start)),
            Err(e) => return CheckResult::down(url, e),
        };
        conn.send_close_notify();
        let _ = conn.write_tls(&mut sock);
        match leaf
            .ok_or_else(|| "the server sent no certificate".to_string())
            .and_then(|d| not_after_from_der(&d))
        {
            Ok(not_after) => {
                result.cert = Some(CertInfo::new(not_after, unix_now(), self.warn_days))
            }
            Err(e) => result.cert_error = Some(e),
        }
        result
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The current time in Unix seconds.
pub fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn system_roots() -> Result<RootCertStore, String> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(found.certs);
    if roots.is_empty() {
        let why = found
            .errors
            .first()
            .map_or_else(|| "none found".to_string(), ToString::to_string);
        return Err(format!("cannot load trust roots: {why}"));
    }
    Ok(roots)
}

/// Resolves the host and dials each address in turn until one answers or the deadline passes.
fn connect(target: &Target, deadline: Instant) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS: {}", clean_io_error(&e)))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS: no addresses for {}", target.host));
    }
    let mut last = None;
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out (connect)".to_string());
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    match last {
        Some(e) if is_timeout(&e) => Err("timed out (connect)".to_string()),
        Some(e) => Err(format!("connect: {}", clean_io_error(&e))),
        None => Err("timed out (connect)".to_string()),
    }
}

/// A TCP stream whose reads and writes give up at a fixed deadline.
struct DeadlineStream {
    tcp: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn time_left(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_write_timeout(Some(left))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Sends `request` and reads up to the end of the final response's headers. Returns the status.
fn exchange(stream: &mut impl ReadWrite, request: &str) -> Result<u16, String> {
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| describe_io_error(&e, "send"))?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(end) = find_header_end(&buf) {
            let status = parse_status_line(&buf[..end])?;
            // 1xx answers such as 103 Early Hints come before the real response.
            if (100..200).contains(&status) && status != 101 {
                buf.drain(..end);
                continue;
            }
            return Ok(status);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("response headers are larger than 64 KiB".to_string());
        }
        match stream.read(&mut chunk) {
            Ok(0) if buf.is_empty() => {
                return Err("connection closed before the response".to_string());
            }
            Ok(0) => return Err("connection closed during the response headers".to_string()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(describe_io_error(&e, "receive")),
        }
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The length of the header block through its blank line, if it has arrived.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// The status code from `HTTP/1.1 200 OK`.
pub fn parse_status_line(head: &[u8]) -> Result<u16, String> {
    let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[..line_end]);
    let mut words = line.split(' ');
    let version = words.next().unwrap_or("");
    let code = words.next().unwrap_or("");
    if version.starts_with("HTTP/") && code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = code.parse::<u16>() {
            if n >= 100 {
                return Ok(n);
            }
        }
    }
    let shown: String = line.chars().take(60).collect();
    Err(format!("not an HTTP response: {shown:?}"))
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// A short reason for the report. Timeouts after connecting are `timed out (total)`, because
/// the one time limit covers the whole exchange.
fn describe_io_error(e: &io::Error, doing: &str) -> String {
    if let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return describe_tls_error(tls);
    }
    if is_timeout(e) {
        return "timed out (total)".to_string();
    }
    if doing == "TLS handshake" && e.kind() == io::ErrorKind::UnexpectedEof {
        return "TLS handshake failed: the server closed the connection".to_string();
    }
    format!("{doing}: {}", clean_io_error(e))
}

/// An I/O error's message without the trailing ` (os error 111)`.
pub(crate) fn clean_io_error(e: &io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) if s.ends_with(')') => s[..i].to_string(),
        _ => s,
    }
}

/// Names a TLS failure the way an operator would look it up.
pub fn describe_tls_error(e: &rustls::Error) -> String {
    use CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            C::Expired | C::ExpiredContext { .. } => "TLS: certificate expired".to_string(),
            C::NotValidYet | C::NotValidYetContext { .. } => {
                "TLS: certificate not yet valid".to_string()
            }
            C::UnknownIssuer => "TLS: certificate not trusted (unknown issuer)".to_string(),
            C::NotValidForName | C::NotValidForNameContext { .. } => {
                "TLS: certificate does not match the host name".to_string()
            }
            other => format!("TLS: certificate refused: {other:?}"),
        },
        rustls::Error::AlertReceived(alert) => {
            format!("TLS handshake failed: the server sent alert {alert:?}")
        }
        other => format!("TLS handshake failed: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::CertInfo;

    #[test]
    fn status_codes_below_400_are_up() {
        assert_eq!(verdict_for_status(200), Verdict::Up);
        assert_eq!(verdict_for_status(204), Verdict::Up);
        assert_eq!(verdict_for_status(399), Verdict::Up);
        assert_eq!(verdict_for_status(400), Verdict::ErrorStatus);
        assert_eq!(verdict_for_status(599), Verdict::ErrorStatus);
    }

    #[test]
    fn an_expiring_certificate_fails_an_otherwise_healthy_result() {
        let mut r = CheckResult::answered("https://a.test/", 200, 5);
        assert!(!r.failed());
        r.cert = Some(CertInfo {
            not_after: 0,
            days_remaining: 3,
            state: CertState::Expiring,
        });
        assert!(r.failed());
        r.cert = Some(CertInfo {
            not_after: 0,
            days_remaining: 90,
            state: CertState::Ok,
        });
        assert!(!r.failed());
        r.cert = Some(CertInfo {
            not_after: 0,
            days_remaining: -1,
            state: CertState::Expired,
        });
        assert!(r.failed());
    }

    #[test]
    fn targets_split_into_host_port_and_path() {
        let t = parse_target("https://example.com/").unwrap();
        assert_eq!(
            (t.https, t.host.as_str(), t.port, t.path.as_str()),
            (true, "example.com", 443, "/")
        );
        let t = parse_target("http://example.com").unwrap();
        assert_eq!(
            (t.port, t.path.as_str(), t.authority.as_str()),
            (80, "/", "example.com")
        );
        let t = parse_target("http://127.0.0.1:8080/health?full=1#top").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("127.0.0.1", 8080, "/health?full=1")
        );
        assert_eq!(t.authority, "127.0.0.1:8080");
        let t = parse_target("http://a.test?x=1").unwrap();
        assert_eq!(t.path, "/?x=1");
        let t = parse_target("https://[::1]:8443/x").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.authority.as_str()),
            ("::1", 8443, "[::1]:8443")
        );
        let t = parse_target("http://a.test:/").unwrap();
        assert_eq!(t.port, 80);
    }

    #[test]
    fn bad_urls_are_refused_with_a_reason() {
        assert_eq!(
            parse_target("ftp://a.test/").unwrap_err(),
            "URL must start with http:// or https://"
        );
        assert_eq!(
            parse_target("HTTP://a.test/").unwrap_err(),
            "URL must start with http:// or https://"
        );
        assert_eq!(
            parse_target("http:///x").unwrap_err(),
            "not a valid URL: it has no host"
        );
        assert_eq!(
            parse_target("http://a.test:99999/").unwrap_err(),
            "not a valid URL: bad port '99999'"
        );
        assert_eq!(
            parse_target("http://a.test:0/").unwrap_err(),
            "not a valid URL: bad port '0'"
        );
        assert_eq!(
            parse_target("http://a.test:+80/").unwrap_err(),
            "not a valid URL: bad port '+80'"
        );
        assert!(
            parse_target("http://user:pw@a.test/")
                .unwrap_err()
                .contains("passwords")
        );
        assert!(
            parse_target("http://a.test/a b")
                .unwrap_err()
                .contains("spaces")
        );
        assert!(
            parse_target("http://a.test/\r\nX: y")
                .unwrap_err()
                .contains("control")
        );
        assert!(
            parse_target("http://[::1/")
                .unwrap_err()
                .contains("unclosed")
        );
        assert!(
            parse_target("http://[::1]x/")
                .unwrap_err()
                .contains("after the host")
        );
    }

    #[test]
    fn status_lines_are_read_strictly() {
        assert_eq!(parse_status_line(b"HTTP/1.1 200 OK\r\n\r\n"), Ok(200));
        assert_eq!(parse_status_line(b"HTTP/1.0 503\r\n\r\n"), Ok(503));
        assert!(parse_status_line(b"SSH-2.0-OpenSSH_9.6\r\n\r\n").is_err());
        assert!(parse_status_line(b"HTTP/1.1 20 OK\r\n\r\n").is_err());
        assert!(parse_status_line(b"HTTP/1.1 099 OK\r\n\r\n").is_err());
    }

    #[test]
    fn io_errors_drop_the_os_error_number() {
        let e = io::Error::from_raw_os_error(111);
        assert!(!clean_io_error(&e).contains("os error"));
        assert_eq!(
            describe_io_error(&io::ErrorKind::TimedOut.into(), "receive"),
            "timed out (total)"
        );
        assert_eq!(
            describe_io_error(&io::ErrorKind::WouldBlock.into(), "receive"),
            "timed out (total)"
        );
    }

    #[test]
    fn tls_errors_read_like_the_problem() {
        let cert = |c| describe_tls_error(&rustls::Error::InvalidCertificate(c));
        assert_eq!(cert(CertificateError::Expired), "TLS: certificate expired");
        assert_eq!(
            cert(CertificateError::UnknownIssuer),
            "TLS: certificate not trusted (unknown issuer)"
        );
        assert_eq!(
            cert(CertificateError::NotValidForName),
            "TLS: certificate does not match the host name"
        );
        assert_eq!(
            cert(CertificateError::NotValidYet),
            "TLS: certificate not yet valid"
        );
        let wrapped = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(CertificateError::Expired),
        );
        assert_eq!(
            describe_io_error(&wrapped, "TLS handshake"),
            "TLS: certificate expired"
        );
    }
}
