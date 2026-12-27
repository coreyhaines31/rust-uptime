# rust-uptime

A small uptime checker written in Rust. Give it URLs; it requests each one and reports the HTTP status, the response time, whether the URL is up, and, for HTTPS, when the TLS certificate expires. It exits non-zero when something needs attention, so it fits in cron jobs, CI, and shell scripts.

This is the Rust version of [blood-uptime](https://github.com/coreyhaines31/blood-uptime), with the same flags, report formats, and exit codes. There is also a Go version, [`go-uptime`](https://github.com/coreyhaines31/go-uptime).

It is one binary with no accounts, no hosted service, and no telemetry. It only talks to the URLs you give it.

```console
$ rust-uptime -t 1 http://127.0.0.1:18080/ok http://127.0.0.1:18080/broken http://127.0.0.1:18080/slow https://example.com/
UP      200      0 ms  http://127.0.0.1:18080/ok
ERROR   503      0 ms  http://127.0.0.1:18080/broken
DOWN      -         -  http://127.0.0.1:18080/slow  timed out (total)
UP      200     48 ms  https://example.com/  cert ok, expires 2027-02-22 (57 days)
4 checked: 2 up, 1 error status, 1 down
$ echo $?
1
```

## Build

You need Rust 1.85 or newer (`rust-version = "1.85"` in `Cargo.toml`) and a C compiler, which the TLS library's cryptography backend uses at build time. Builds and tests run on Linux in CI; macOS and Windows should work but have not been tried.

```sh
git clone https://github.com/coreyhaines31/rust-uptime
cd rust-uptime
cargo test                 # all tests run against loopback servers
cargo build --release      # binary at target/release/rust-uptime
```

Or install it into `~/.cargo/bin`:

```sh
cargo install --locked --path .
```

## Run

```sh
rust-uptime https://example.com/ https://api.example.com/health
rust-uptime --file urls.txt
rust-uptime --json --timeout 5 --warn-days 30 --file urls.txt
rust-uptime -t 500ms http://127.0.0.1:8080/healthz
```

A URL file has one URL per line:

```text
# production
https://example.com/
https://api.example.com/health

# internal
http://10.0.0.5:8080/healthz
```

| Option | Meaning |
|---|---|
| `URL...` | URLs to check, `http://` or `https://`. |
| `-f`, `--file PATH` | Read URLs from a file, one per line. Blank lines and lines starting with `#` are skipped. Repeatable; URLs from files come after URLs on the command line. |
| `-t`, `--timeout TIME` | Time limit per URL, in seconds (`10`) or milliseconds (`500ms`). Default 10 seconds; at most one day. |
| `-w`, `--warn-days DAYS` | Fail when a certificate expires within this many days. Default 14. |
| `--json` | Print the report as JSON. |
| `-h`, `--help` / `-V`, `--version` | Help and version. |

Long options take their value as `--timeout 5` or `--timeout=5`, and `--` makes every later word a URL.

Each URL gets one of three states:

- **up**: the server answered with a status below 400. Redirects are not followed, so a `301` counts as up and is reported as `301`.
- **error**: the server answered with 400 or above.
- **down**: no answer: a bad URL, DNS failure, refused connection, TLS failure (including an expired, untrusted, or wrong-host certificate), or timeout.

For an HTTPS URL that answered, the report adds the certificate's expiry date, days remaining, and `ok`, `expiring` (within `--warn-days`), or `expired`.

The exit status is:

- `0` when every URL is up and no certificate is expired or expiring.
- `1` when any URL is down, answered 400 or above, or has an expired or expiring certificate.
- `2` when the command line or a URL file can't be used. The reason goes to stderr.

### JSON

`--json` prints the same results. Missing values are `null`, `ok` at the top is the run's verdict, and each result's `ok` says whether that URL passed.

```json
{
  "ok": true,
  "checked_at": "2026-12-27T01:17:44Z",
  "timeout_ms": 10000,
  "warn_days": 14,
  "results": [
    {
      "url": "https://example.com/",
      "state": "up",
      "ok": true,
      "http_status": 200,
      "response_ms": 51,
      "error": null,
      "cert": {
        "not_after": "2027-02-22T23:53:08Z",
        "days_remaining": 57,
        "state": "ok"
      },
      "cert_error": null
    }
  ]
}
```

`state` is `up`, `error`, or `down`. `cert_error` explains an HTTPS URL that answered but whose certificate expiry could not be read.

## How it works

- The check sends one `GET` with `Connection: close` and stops at the response headers, so `response_ms` is the time to the headers and large pages don't slow the check. Informational `1xx` answers such as `103 Early Hints` are skipped.
- One deadline covers the whole exchange: DNS results are dialed in turn until one connects, and every later read and write gives up when the deadline passes. A timeout while connecting reads `timed out (connect)`; any later one reads `timed out (total)`.
- For HTTPS, [rustls](https://github.com/rustls/rustls) runs the handshake on the same connection, verifying the chain and host name against the operating system's trusted roots. The checker then reads the leaf certificate's expiry date from the certificate the server presented. The trust store is loaded only when the run includes an HTTPS URL.
- Plain `http://` and private addresses such as `127.0.0.1` or `10.0.0.5` are allowed on purpose, so you can check internal health endpoints.

## Dependencies

- [`rustls`](https://crates.io/crates/rustls) for TLS 1.2 and 1.3, with its default [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) cryptography.
- [`rustls-native-certs`](https://crates.io/crates/rustls-native-certs) to load the operating system's trusted root certificates.

Everything else, including HTTP, argument parsing, JSON output, dates, and reading the certificate's expiry, uses the standard library. The tests also use [`rcgen`](https://crates.io/crates/rcgen) to mint test certificates and [`serde_json`](https://crates.io/crates/serde_json) to read the JSON report back. `Cargo.lock` is committed.

## Tests

`cargo test` runs 50 tests, none of which use the internet:

- HTTP checks run against a loopback HTTP server on `127.0.0.1:0` started inside the test, covering 200, 204 after `103 Early Hints`, 301, 404, 503, a server slower than the timeout, a server that hangs up, a non-HTTP answer, a closed port, an unsupported scheme, and the exact request sent.
- HTTPS checks run against a loopback TLS server that presents certificates the tests mint with a test CA: one expiring in 10 or 40 days, one already expired, one from an untrusted CA, one for another host name, a TLS 1.2-only server, and a server that never answers. This tests reading the expiry from a real handshake, not just the date arithmetic.
- End-to-end tests run the built binary and check the text report, the JSON report, help, version, URL files, and exit statuses 0, 1, and 2.
- Unit tests cover the date math at its edges (the exact warning boundary, one second past expiry, leap days, years 1950 and 9999), reading notAfter from DER including damaged input, URL parsing, argument parsing, the exact text report, the JSON fields and escaping, and the exit status.

## Limits of v1

- **An expired or untrusted certificate has no date.** Verification fails before the date can be kept, so the URL is reported down with the reason (for example `TLS: certificate expired`).
- **Leaf expiry only.** No revocation (OCSP or CRL) checks, and intermediate certificates' dates are not reported.
- **One request shape.** `GET` only, HTTP/1.1 only, no redirects followed, no proxies, no custom headers or authentication, and no checks on the response body. URLs with a user name or password are refused.
- **DNS lookups are not covered by the timeout.** They use the system resolver, which has its own time limit.
- **One URL at a time.** URLs are checked in order, so a list of slow URLs takes up to the timeout for each.
- **No scheduling or alerting.** Run it from cron, CI, or a systemd timer and act on the exit status or JSON.

blood-uptime's TLS 1.3-only and IPv4-only limits do not apply here: rust-uptime also speaks TLS 1.2 and dials IPv6 addresses.

## License

MIT. See [LICENSE](LICENSE).

## Related

For security scans and alerts for small SaaS teams, see [HoneyWarden](https://www.honeywarden.com/).

## Other Rust primitives

Other small open-source tools in the same set of Rust primitives:

- [rust-analytics](https://github.com/coreyhaines31/rust-analytics): a small self-hosted collector for pageviews and custom events
- [rust-seo-crawler](https://github.com/coreyhaines31/rust-seo-crawler): crawls a site and reports SEO problems
- [rust-forms](https://github.com/coreyhaines31/rust-forms): a single-binary endpoint that stores HTML form submissions
- [rust-links](https://github.com/coreyhaines31/rust-links): a short-link and UTM redirector with click reports
- [rust-email-verifier](https://github.com/coreyhaines31/rust-email-verifier): checks whether an email address can receive mail
- [rust-sitemap](https://github.com/coreyhaines31/rust-sitemap): checks sitemaps and robots.txt, and generates sitemaps
- [rust-structured-data](https://github.com/coreyhaines31/rust-structured-data): checks a page's JSON-LD structured data
- [rust-og-image](https://github.com/coreyhaines31/rust-og-image): writes 1200x630 Open Graph PNG images
- [rust-link-preview](https://github.com/coreyhaines31/rust-link-preview): reads a page's title, description, and Open Graph and Twitter tags
- [rust-webhooks](https://github.com/coreyhaines31/rust-webhooks): stores incoming webhooks and forwards them with retries
- [rust-invoice](https://github.com/coreyhaines31/rust-invoice): renders an invoice PDF from JSON
- [rust-email-auth](https://github.com/coreyhaines31/rust-email-auth): checks a domain's SPF, DMARC, and DKIM records
- [rust-llms-txt](https://github.com/coreyhaines31/rust-llms-txt): checks that a site's llms.txt exists and has the usual shape
