//! The readable report, the JSON report, and the exit status.

use std::fmt::Write as _;

use crate::cert::{CertState, format_unix};
use crate::check::{CheckResult, Verdict};
use crate::options::Options;

/// The run's exit status: 0 when every URL passed, 1 when any failed.
pub fn exit_status(results: &[CheckResult]) -> u8 {
    u8::from(results.iter().any(CheckResult::failed))
}

/// One line per URL, then a summary line:
///
/// ```text
/// UP      200     41 ms  https://example.com/  cert ok, expires 2027-03-01 (64 days)
/// DOWN      -         -  https://b.test/  timed out (connect)
/// ```
pub fn render_text(results: &[CheckResult], warn_days: u64) -> String {
    let mut out = String::new();
    for r in results {
        let status = r.status.map_or_else(|| "-".to_string(), |s| s.to_string());
        let ms = r
            .response_ms
            .map_or_else(|| "-".to_string(), |ms| format!("{ms} ms"));
        let _ = write!(
            out,
            "{:<6}{status:>5}{ms:>10}  {}",
            r.verdict.name().to_uppercase(),
            r.url
        );
        if let Some(e) = &r.error {
            let _ = write!(out, "  {e}");
        }
        if let Some(c) = r.cert {
            let date = &format_unix(c.not_after)[..10];
            let _ = write!(out, "  cert {}, ", c.state.name());
            if c.state == CertState::Expired {
                let _ = write!(out, "expired {date}");
            } else {
                let _ = write!(
                    out,
                    "expires {date} ({})",
                    plural(c.days_remaining, "day", "days")
                );
            }
        }
        if let Some(e) = &r.cert_error {
            let _ = write!(out, "  cert unreadable: {e}");
        }
        out.push('\n');
    }
    out.push_str(&summary(results, warn_days));
    out.push('\n');
    out
}

/// `3 checked: 2 up, 1 down; 1 certificate expires within 14 days`
pub fn summary(results: &[CheckResult], warn_days: u64) -> String {
    let count = |v: Verdict| results.iter().filter(|r| r.verdict == v).count();
    let certs = |s: CertState| {
        results
            .iter()
            .filter(|r| r.cert.is_some_and(|c| c.state == s))
            .count()
    };
    let (errors, down) = (count(Verdict::ErrorStatus), count(Verdict::Down));
    let (expiring, expired) = (certs(CertState::Expiring), certs(CertState::Expired));
    let mut out = format!("{} checked: {} up", results.len(), count(Verdict::Up));
    if errors > 0 {
        let _ = write!(out, ", {errors} error status");
    }
    if down > 0 {
        let _ = write!(out, ", {down} down");
    }
    if expiring > 0 {
        let _ = write!(
            out,
            "; {} within {}",
            plural(expiring, "certificate expires", "certificates expire"),
            plural(warn_days, "day", "days")
        );
    }
    if expired > 0 {
        let _ = write!(
            out,
            "; {} expired",
            plural(expired, "certificate", "certificates")
        );
    }
    out
}

fn plural<N: PartialEq + From<u8> + std::fmt::Display>(n: N, one: &str, many: &str) -> String {
    if n == N::from(1) {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The report as pretty-printed JSON. `ok` is the run's verdict (exit status 0); each result's
/// `ok` says whether that URL passed. `checked_at` is Unix seconds formatted as RFC 3339.
pub fn render_json(results: &[CheckResult], options: &Options, checked_at: i64) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"ok\": {},", exit_status(results) == 0);
    let _ = writeln!(
        out,
        "  \"checked_at\": {},",
        json_str(&format_unix(checked_at))
    );
    let _ = writeln!(out, "  \"timeout_ms\": {},", options.timeout_ms);
    let _ = writeln!(out, "  \"warn_days\": {},", options.warn_days);
    if results.is_empty() {
        out.push_str("  \"results\": []\n}\n");
        return out;
    }
    out.push_str("  \"results\": [\n");
    for (i, r) in results.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"url\": {},", json_str(&r.url));
        let _ = writeln!(out, "      \"state\": {},", json_str(r.verdict.name()));
        let _ = writeln!(out, "      \"ok\": {},", !r.failed());
        let _ = writeln!(out, "      \"http_status\": {},", json_opt(r.status));
        let _ = writeln!(out, "      \"response_ms\": {},", json_opt(r.response_ms));
        let _ = writeln!(
            out,
            "      \"error\": {},",
            json_opt_str(r.error.as_deref())
        );
        match r.cert {
            Some(c) => {
                out.push_str("      \"cert\": {\n");
                let _ = writeln!(
                    out,
                    "        \"not_after\": {},",
                    json_str(&format_unix(c.not_after))
                );
                let _ = writeln!(out, "        \"days_remaining\": {},", c.days_remaining);
                let _ = writeln!(out, "        \"state\": {}", json_str(c.state.name()));
                out.push_str("      },\n");
            }
            None => out.push_str("      \"cert\": null,\n"),
        }
        let _ = writeln!(
            out,
            "      \"cert_error\": {}",
            json_opt_str(r.cert_error.as_deref())
        );
        out.push_str(if i + 1 < results.len() {
            "    },\n"
        } else {
            "    }\n"
        });
    }
    out.push_str("  ]\n}\n");
    out
}

fn json_opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "null".to_string(), |v| v.to_string())
}

fn json_opt_str(v: Option<&str>) -> String {
    v.map_or_else(|| "null".to_string(), json_str)
}

/// A JSON string literal.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{CertInfo, SECONDS_PER_DAY};
    use serde_json::Value;

    // 2027-01-01T00:00:00Z.
    const NOW: i64 = 1_798_761_600;

    fn with_cert(mut r: CheckResult, not_after: i64) -> CheckResult {
        r.cert = Some(CertInfo::new(not_after, NOW, 14));
        r
    }

    fn sample() -> Vec<CheckResult> {
        let mut odd = CheckResult::answered("https://odd.test/", 200, 9);
        odd.cert_error = Some("unreadable certificate time \"x\"".to_string());
        vec![
            with_cert(
                CheckResult::answered("https://ok.test/", 200, 41),
                NOW + 64 * SECONDS_PER_DAY,
            ),
            with_cert(
                CheckResult::answered("https://soon.test/", 301, 1234),
                NOW + SECONDS_PER_DAY + 5,
            ),
            CheckResult::answered("http://err.test/health", 503, 7),
            CheckResult::down("https://gone.test/", "timed out (connect)"),
            with_cert(
                CheckResult::answered("https://old.test/", 200, 12),
                NOW - 3 * SECONDS_PER_DAY,
            ),
            odd,
        ]
    }

    #[test]
    fn the_readable_report_has_one_aligned_line_per_url_and_a_summary() {
        let want = [
            "UP      200     41 ms  https://ok.test/  cert ok, expires 2027-03-06 (64 days)",
            "UP      301   1234 ms  https://soon.test/  cert expiring, expires 2027-01-02 (1 day)",
            "ERROR   503      7 ms  http://err.test/health",
            "DOWN      -         -  https://gone.test/  timed out (connect)",
            "UP      200     12 ms  https://old.test/  cert expired, expired 2026-12-29",
            "UP      200      9 ms  https://odd.test/  cert unreadable: unreadable certificate time \"x\"",
            "6 checked: 4 up, 1 error status, 1 down; 1 certificate expires within 14 days; 1 certificate expired",
            "",
        ];
        assert_eq!(render_text(&sample(), 14), want.join("\n"));
    }

    #[test]
    fn a_clean_runs_summary_lists_only_what_happened() {
        let ok = [CheckResult::answered("http://a.test/", 200, 3)];
        assert_eq!(summary(&ok, 14), "1 checked: 1 up");
        assert_eq!(exit_status(&ok), 0);
    }

    #[test]
    fn plurals_follow_the_counts() {
        let soon = |u: &str| with_cert(CheckResult::answered(u, 200, 1), NOW + 2 * SECONDS_PER_DAY);
        let gone = |u: &str| with_cert(CheckResult::answered(u, 200, 1), NOW - 1);
        let rs = [
            soon("https://a/"),
            soon("https://b/"),
            gone("https://c/"),
            gone("https://d/"),
        ];
        assert_eq!(
            summary(&rs, 1),
            "4 checked: 4 up; 2 certificates expire within 1 day; 2 certificates expired"
        );
    }

    #[test]
    fn any_down_error_status_expiring_or_expired_url_makes_the_exit_status_1() {
        let all = sample();
        assert_eq!(exit_status(&all), 1);
        // Only the first and the unreadable-certificate results pass on their own.
        for (i, r) in all.iter().enumerate() {
            let want = if i == 0 || i == 5 { 0 } else { 1 };
            assert_eq!(exit_status(std::slice::from_ref(r)), want, "result {i}");
        }
        assert_eq!(exit_status(&[]), 0);
    }

    #[test]
    fn the_json_report_carries_every_field_and_marks_each_result() {
        let o = Options {
            timeout_ms: 2500,
            warn_days: 14,
            ..Options::default()
        };
        let doc: Value = serde_json::from_str(&render_json(&sample(), &o, NOW)).unwrap();
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["checked_at"], "2027-01-01T00:00:00Z");
        assert_eq!(doc["timeout_ms"], 2500);
        assert_eq!(doc["warn_days"], 14);
        let first = &doc["results"][0];
        assert_eq!(first["url"], "https://ok.test/");
        assert_eq!(first["state"], "up");
        assert_eq!(first["ok"], true);
        assert_eq!(first["http_status"], 200);
        assert_eq!(first["response_ms"], 41);
        assert!(first["error"].is_null());
        assert_eq!(first["cert"]["not_after"], "2027-03-06T00:00:00Z");
        assert_eq!(first["cert"]["days_remaining"], 64);
        assert_eq!(first["cert"]["state"], "ok");
        assert!(first["cert_error"].is_null());
        let error = &doc["results"][2];
        assert_eq!(error["state"], "error");
        assert_eq!(error["ok"], false);
        let down = &doc["results"][3];
        assert_eq!(down["state"], "down");
        assert_eq!(down["ok"], false);
        assert!(down["http_status"].is_null() && down["response_ms"].is_null());
        assert!(down["cert"].is_null());
        assert_eq!(down["error"], "timed out (connect)");
        let expired = &doc["results"][4];
        assert_eq!(expired["cert"]["days_remaining"], -3);
        assert_eq!(expired["cert"]["state"], "expired");
        assert_eq!(
            doc["results"][5]["cert_error"],
            "unreadable certificate time \"x\""
        );
        let keys: Vec<&String> = first.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 8);
    }

    #[test]
    fn json_strings_escape_quotes_and_control_characters() {
        let s = "a\"b\\c\nd\u{1}é";
        let encoded = json_str(s);
        assert_eq!(encoded, "\"a\\\"b\\\\c\\nd\\u0001é\"");
        assert_eq!(serde_json::from_str::<String>(&encoded).unwrap(), s);
    }

    #[test]
    fn an_empty_result_list_is_still_valid_json() {
        let doc: Value = serde_json::from_str(&render_json(&[], &Options::default(), NOW)).unwrap();
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["results"], Value::Array(vec![]));
    }
}
