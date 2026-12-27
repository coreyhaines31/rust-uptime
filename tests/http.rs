//! Plain HTTP checks against a loopback server.

mod support;

use std::time::{Duration, Instant};

use rust_uptime::{Checker, Verdict};
use support::{HttpServer, closed_port};

#[test]
fn a_loopback_servers_answers_become_up_error_status_and_timeout_results() {
    let server = HttpServer::start(Duration::from_millis(1500));
    let checker = Checker::new(300, 14);
    let check = |path: &str| checker.check(&server.url(path));

    let ok = check("/ok");
    assert_eq!(
        (ok.verdict, ok.status, ok.error.as_deref()),
        (Verdict::Up, Some(200), None)
    );
    assert!(ok.response_ms.is_some());
    assert!(ok.cert.is_none() && ok.cert_error.is_none());
    assert!(!ok.failed());

    let moved = check("/moved");
    assert_eq!((moved.verdict, moved.status), (Verdict::Up, Some(301)));
    assert!(!moved.failed());

    let missing = check("/missing");
    assert_eq!(
        (missing.verdict, missing.status),
        (Verdict::ErrorStatus, Some(404))
    );
    assert!(missing.failed());

    let broken = check("/broken");
    assert_eq!(
        (broken.verdict, broken.status),
        (Verdict::ErrorStatus, Some(503))
    );

    let started = Instant::now();
    let slow = check("/slow");
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "the timeout did not cut the wait short"
    );
    assert_eq!(slow.verdict, Verdict::Down);
    assert!(slow.status.is_none() && slow.response_ms.is_none());
    assert_eq!(slow.error.as_deref(), Some("timed out (total)"));
    assert!(slow.failed());
}

#[test]
fn the_request_is_one_get_with_the_host_and_path_of_the_url() {
    let server = HttpServer::start(Duration::ZERO);
    let r = Checker::new(2000, 14).check(&server.url("/ok?full=1#section"));
    assert_eq!(r.status, Some(200));
    let request = server
        .requests
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let mut lines = request.split("\r\n");
    assert_eq!(lines.next(), Some("GET /ok?full=1 HTTP/1.1"));
    let headers: Vec<&str> = lines.take_while(|l| !l.is_empty()).collect();
    assert!(
        headers.contains(&format!("Host: 127.0.0.1:{}", server.port).as_str()),
        "{headers:?}"
    );
    assert!(headers.contains(&"Connection: close"), "{headers:?}");
    assert!(
        headers
            .iter()
            .any(|h| h.starts_with("User-Agent: rust-uptime/")),
        "{headers:?}"
    );
}

#[test]
fn interim_answers_are_skipped_and_odd_answers_are_down() {
    let server = HttpServer::start(Duration::ZERO);
    let checker = Checker::new(2000, 14);

    let hints = checker.check(&server.url("/hints"));
    assert_eq!((hints.verdict, hints.status), (Verdict::Up, Some(204)));

    let garbage = checker.check(&server.url("/garbage"));
    assert_eq!(garbage.verdict, Verdict::Down);
    assert_eq!(
        garbage.error.as_deref(),
        Some("not an HTTP response: \"SSH-2.0-OpenSSH_9.6\"")
    );

    let hangup = checker.check(&server.url("/hangup"));
    assert_eq!(hangup.verdict, Verdict::Down);
    assert_eq!(
        hangup.error.as_deref(),
        Some("connection closed before the response")
    );
}

#[test]
fn a_closed_port_and_an_unsupported_scheme_are_down() {
    let checker = Checker::new(1000, 14);
    let refused = checker.check(&format!("http://127.0.0.1:{}/", closed_port()));
    assert_eq!(refused.verdict, Verdict::Down);
    assert!(refused.status.is_none());
    let why = refused.error.unwrap_or_default();
    assert!(
        why.starts_with("connect: ") && why.contains("onnection refused"),
        "{why}"
    );
    assert!(!why.contains("os error"), "{why}");

    let ftp = checker.check("ftp://127.0.0.1/");
    assert_eq!(ftp.verdict, Verdict::Down);
    assert_eq!(
        ftp.error.as_deref(),
        Some("URL must start with http:// or https://")
    );
}
