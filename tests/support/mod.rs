//! Loopback servers and certificates for the integration tests. Everything listens on
//! `127.0.0.1:0`; nothing leaves the machine.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};

pub const DAY: i64 = 86_400;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Canned replies, chosen by request path.
fn canned_reply(path: &str) -> &'static [u8] {
    match path.split('?').next().unwrap_or("") {
        "/ok" | "/" => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        "/moved" => b"HTTP/1.1 301 Moved Permanently\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "/missing" => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "/broken" => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "/hints" => b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        "/garbage" => b"SSH-2.0-OpenSSH_9.6\r\n\r\n",
        "/hangup" => b"",
        _ => b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    }
}

/// Reads a request up to the blank line that ends its headers.
fn read_request(s: &mut impl Read) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn request_path(request: &str) -> &str {
    request.split(' ').nth(1).unwrap_or("")
}

/// A plain HTTP server on loopback that answers by path. `/slow` waits `slow` first, so a
/// client with a shorter timeout gives up. Each request it reads is sent on `requests`.
pub struct HttpServer {
    pub port: u16,
    pub requests: mpsc::Receiver<String>,
}

impl HttpServer {
    pub fn start(slow: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, requests) = mpsc::channel();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut c) = conn else { break };
                let tx = tx.clone();
                thread::spawn(move || {
                    let request = read_request(&mut c);
                    let path = request_path(&request).to_string();
                    let _ = tx.send(request);
                    if path == "/slow" {
                        thread::sleep(slow);
                    }
                    let _ = c.write_all(canned_reply(&path));
                });
            }
        });
        HttpServer { port, requests }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

/// A port that was just open and is now closed, so connecting to it is refused.
pub fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A listener that accepts connections and never says anything.
pub fn silent_server() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut held: Vec<TcpStream> = Vec::new();
        for c in listener.incoming().flatten().take(4) {
            held.push(c);
            thread::sleep(Duration::from_millis(1500));
        }
    });
    (port, handle)
}

/// A test CA named `ca_name` and a leaf it signed for `names` (and 127.0.0.1) that expires at
/// `not_after`.
pub struct Minted {
    pub ca: CertificateDer<'static>,
    pub leaf: CertificateDer<'static>,
    pub leaf_key: PrivatePkcs8KeyDer<'static>,
}

impl Minted {
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        roots
    }
}

pub fn mint(not_after: i64, names: &[&str]) -> Minted {
    mint_with_ca(not_after, names, "rust-uptime test CA")
}

pub fn mint_with_ca(not_after: i64, names: &[&str], ca_name: &str) -> Minted {
    let now = now();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let at = |secs: i64| epoch + Duration::from_secs(secs as u64);
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca_name);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = at(now - 30 * DAY);
    ca_params.not_after = at(now + 3650 * DAY);
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let mut params = CertificateParams::new(names).unwrap();
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = at(now - 30 * DAY);
    params.not_after = at(not_after);
    let leaf = params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

    Minted {
        ca: ca.der().clone(),
        leaf: leaf.der().clone(),
        leaf_key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
    }
}

/// A TLS server on loopback presenting `minted`'s leaf. Each connection that completes the
/// handshake and sends a request gets the canned reply for its path.
pub fn tls_server(minted: &Minted, versions: &[&'static rustls::SupportedProtocolVersion]) -> u16 {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![minted.leaf.clone()],
            PrivateKeyDer::Pkcs8(minted.leaf_key.clone_key()),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut tcp) = conn else { break };
            let config = config.clone();
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut tls = ServerConnection::new(config).unwrap();
                let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
                let request = read_request(&mut stream);
                if request.is_empty() {
                    return;
                }
                let _ = stream.write_all(canned_reply(request_path(&request)));
                stream.conn.send_close_notify();
                let _ = stream.flush();
            });
        }
    });
    port
}

pub fn tls13() -> Vec<&'static rustls::SupportedProtocolVersion> {
    vec![&rustls::version::TLS13]
}
