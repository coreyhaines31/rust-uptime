//! End-to-end runs of the `rust-uptime` binary against loopback servers.

mod support;

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use support::{HttpServer, closed_port};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-uptime"))
        .args(args)
        .output()
        .expect("run rust-uptime")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

/// A file in the system temp folder that this test process owns.
fn temp_file(contents: &[u8]) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("rust-uptime-test-{}-{n}.txt", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn version_and_help_print_and_exit_zero() {
    let v = run(&["--version"]);
    assert_eq!(v.status.code(), Some(0));
    assert_eq!(
        stdout(&v),
        format!("rust-uptime {}\n", env!("CARGO_PKG_VERSION"))
    );

    let h = run(&["http://a.test/", "-h"]);
    assert_eq!(h.status.code(), Some(0));
    let help = stdout(&h);
    assert!(help.starts_with("usage: rust-uptime [OPTIONS] [URL]...\n"));
    for flag in [
        "--file",
        "--timeout",
        "--warn-days",
        "--json",
        "--help",
        "--version",
    ] {
        assert!(help.contains(flag), "help is missing {flag}");
    }
}

#[test]
fn unusable_command_lines_exit_two_with_a_reason_on_stderr() {
    let none = run(&[]);
    assert_eq!(none.status.code(), Some(2));
    assert!(none.stdout.is_empty());
    assert_eq!(
        stderr(&none),
        "rust-uptime: no URLs given\nRun 'rust-uptime --help' for usage.\n"
    );

    let bogus = run(&["--bogus", "http://a.test/"]);
    assert_eq!(bogus.status.code(), Some(2));
    assert!(stderr(&bogus).starts_with("rust-uptime: unknown option: --bogus\n"));

    let zero = run(&["-t", "0", "http://a.test/"]);
    assert_eq!(zero.status.code(), Some(2));
    assert!(stderr(&zero).contains("--timeout must be more than zero"));
}

#[test]
fn a_url_file_that_cannot_be_used_exits_two() {
    let missing = std::env::temp_dir().join("rust-uptime-test-does-not-exist.txt");
    let missing = missing.to_str().unwrap();
    let o = run(&["--file", missing]);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    assert!(
        stderr(&o).starts_with(&format!("rust-uptime: cannot read URL file {missing}: ")),
        "{}",
        stderr(&o)
    );

    let binary = temp_file(&[0xff, 0xfe, b'\n']);
    let o = run(&["-f", binary.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("is not UTF-8 text"));

    let empty = temp_file(b"# nothing yet\n\n");
    let o = run(&["-f", empty.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no URLs given"));
}

#[test]
fn a_healthy_run_exits_zero() {
    let server = HttpServer::start(Duration::ZERO);
    let o = run(&[&server.url("/ok"), &server.url("/moved")]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines[0].starts_with("UP      200 ")
            && lines[0].ends_with(&format!(" ms  {}", server.url("/ok")))
    );
    assert!(lines[1].starts_with("UP      301 "));
    assert_eq!(lines[2], "2 checked: 2 up");
}

#[test]
fn a_mixed_run_reports_arguments_then_file_urls_and_exits_one() {
    let server = HttpServer::start(Duration::from_millis(1500));
    let refused = format!("http://127.0.0.1:{}/", closed_port());
    let list = temp_file(
        format!(
            "# from a file\n{}\n\n  {}  \n",
            server.url("/slow"),
            refused
        )
        .as_bytes(),
    );
    let o = run(&[
        "-t",
        "300ms",
        &server.url("/ok"),
        "--file",
        list.to_str().unwrap(),
        &server.url("/broken"),
    ]);
    assert_eq!(o.status.code(), Some(1));
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert!(lines[0].starts_with("UP      200 "), "{out}");
    assert!(
        lines[1].starts_with("ERROR   503 ") && lines[1].ends_with(&server.url("/broken")),
        "{out}"
    );
    assert_eq!(
        lines[2],
        format!(
            "DOWN      -         -  {}  timed out (total)",
            server.url("/slow")
        )
    );
    assert!(
        lines[3].starts_with(&format!("DOWN      -         -  {refused}  connect: ")),
        "{out}"
    );
    assert_eq!(lines[4], "4 checked: 1 up, 1 error status, 2 down");
}

#[test]
fn json_output_carries_the_run_and_each_result() {
    let server = HttpServer::start(Duration::ZERO);
    let o = run(&[
        "--json",
        "--timeout=2",
        "-w",
        "30",
        &server.url("/ok"),
        &server.url("/missing"),
        "ftp://x/",
    ]);
    assert_eq!(o.status.code(), Some(1));
    let doc: Value = serde_json::from_str(&stdout(&o)).expect("valid JSON");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["timeout_ms"], 2000);
    assert_eq!(doc["warn_days"], 30);
    let at = doc["checked_at"].as_str().unwrap();
    assert!(
        at.len() == 20 && at.ends_with('Z') && at.as_bytes()[10] == b'T',
        "{at}"
    );
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["url"], server.url("/ok"));
    assert_eq!(results[0]["state"], "up");
    assert_eq!(results[0]["ok"], true);
    assert_eq!(results[0]["http_status"], 200);
    assert!(results[0]["response_ms"].is_u64());
    assert!(results[0]["cert"].is_null() && results[0]["cert_error"].is_null());
    assert_eq!(results[1]["state"], "error");
    assert_eq!(results[1]["http_status"], 404);
    assert_eq!(results[1]["ok"], false);
    assert_eq!(results[2]["state"], "down");
    assert_eq!(
        results[2]["error"],
        "URL must start with http:// or https://"
    );
    assert!(results[2]["http_status"].is_null());
}
