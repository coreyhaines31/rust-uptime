//! HTTPS checks against a loopback TLS server presenting certificates minted here, so the
//! expiry the check reads is one the test chose. Nothing leaves the machine.

mod support;

use std::time::{Duration, Instant};

use rust_uptime::{CertInfo, CertState, Checker, Verdict};
use support::{DAY, closed_port, mint, mint_with_ca, now, silent_server, tls_server, tls13};

#[test]
fn an_https_url_reports_its_status_and_the_certificate_the_server_presents() {
    let now = now();
    let not_after = now + 10 * DAY + 3600;
    let minted = mint(not_after, &["localhost"]);
    let port = tls_server(&minted, &tls13());
    let url = format!("https://127.0.0.1:{port}/ok");

    let r = Checker::with_roots(5000, 14, minted.roots()).check(&url);
    assert_eq!((r.verdict, r.status), (Verdict::Up, Some(200)), "{r:?}");
    assert_eq!(
        r.cert,
        Some(CertInfo {
            not_after,
            days_remaining: 10,
            state: CertState::Expiring
        })
    );
    assert!(r.cert_error.is_none());
    assert!(r.failed());

    let relaxed = Checker::with_roots(5000, 7, minted.roots()).check(&url);
    assert_eq!(relaxed.cert.map(|c| c.state), Some(CertState::Ok));
    assert!(!relaxed.failed());
}

#[test]
fn the_warning_window_decides_whether_a_40_day_certificate_fails() {
    let not_after = now() + 40 * DAY + 60;
    let minted = mint(not_after, &["localhost"]);
    let port = tls_server(&minted, &tls13());
    let url = format!("https://localhost:{port}/");

    let relaxed = Checker::with_roots(5000, 14, minted.roots()).check(&url);
    assert_eq!(relaxed.status, Some(200), "{relaxed:?}");
    assert_eq!(
        relaxed.cert,
        Some(CertInfo {
            not_after,
            days_remaining: 40,
            state: CertState::Ok
        })
    );
    assert!(!relaxed.failed());

    let strict = Checker::with_roots(5000, 45, minted.roots()).check(&url);
    assert_eq!(
        strict.cert,
        Some(CertInfo {
            not_after,
            days_remaining: 40,
            state: CertState::Expiring
        })
    );
    assert!(strict.failed());
}

#[test]
fn an_error_status_over_https_still_reports_the_certificate() {
    let not_after = now() + 90 * DAY;
    let minted = mint(not_after, &["localhost"]);
    let port = tls_server(&minted, &tls13());
    let r = Checker::with_roots(5000, 14, minted.roots())
        .check(&format!("https://127.0.0.1:{port}/missing"));
    assert_eq!((r.verdict, r.status), (Verdict::ErrorStatus, Some(404)));
    assert_eq!(
        r.cert.map(|c| (c.days_remaining, c.state)),
        Some((90, CertState::Ok))
    );
}

#[test]
fn a_tls_12_only_server_is_checked_too() {
    let not_after = now() + 90 * DAY;
    let minted = mint(not_after, &["localhost"]);
    let port = tls_server(&minted, &[&rustls::version::TLS12]);
    let r = Checker::with_roots(5000, 14, minted.roots())
        .check(&format!("https://127.0.0.1:{port}/ok"));
    assert_eq!((r.verdict, r.status), (Verdict::Up, Some(200)), "{r:?}");
    assert_eq!(r.cert.map(|c| c.not_after), Some(not_after));
}

#[test]
fn an_expired_certificate_is_down_with_the_reason() {
    let minted = mint(now() - 2 * DAY, &["localhost"]);
    let port = tls_server(&minted, &tls13());
    let r =
        Checker::with_roots(5000, 14, minted.roots()).check(&format!("https://127.0.0.1:{port}/"));
    assert_eq!(r.verdict, Verdict::Down);
    assert!(r.failed());
    assert_eq!(r.error.as_deref(), Some("TLS: certificate expired"));
    assert!(r.cert.is_none());
}

#[test]
fn an_untrusted_certificate_is_down_with_the_reason() {
    let minted = mint(now() + 90 * DAY, &["localhost"]);
    let other_ca = mint_with_ca(now() + 90 * DAY, &["localhost"], "another test CA");
    let port = tls_server(&minted, &tls13());
    let r = Checker::with_roots(5000, 14, other_ca.roots())
        .check(&format!("https://127.0.0.1:{port}/"));
    assert_eq!(r.verdict, Verdict::Down);
    assert_eq!(
        r.error.as_deref(),
        Some("TLS: certificate not trusted (unknown issuer)")
    );
}

#[test]
fn a_certificate_for_another_host_is_down_with_the_reason() {
    let minted = mint(now() + 90 * DAY, &["other.test"]);
    let port = tls_server(&minted, &tls13());
    let r =
        Checker::with_roots(5000, 14, minted.roots()).check(&format!("https://localhost:{port}/"));
    assert_eq!(r.verdict, Verdict::Down);
    assert_eq!(
        r.error.as_deref(),
        Some("TLS: certificate does not match the host name")
    );
}

#[test]
fn a_server_that_never_answers_the_handshake_times_out() {
    let (port, _server) = silent_server();
    let started = Instant::now();
    let r = Checker::with_roots(300, 14, rustls::RootCertStore::empty())
        .check(&format!("https://127.0.0.1:{port}/"));
    assert!(started.elapsed() < Duration::from_millis(1200));
    assert_eq!(r.verdict, Verdict::Down);
    assert_eq!(r.error.as_deref(), Some("timed out (total)"));
}

#[test]
fn an_https_url_that_is_down_gets_no_certificate() {
    let r = Checker::new(1000, 14).check(&format!("https://127.0.0.1:{}/", closed_port()));
    assert_eq!(r.verdict, Verdict::Down);
    assert!(r.cert.is_none() && r.cert_error.is_none());
}
