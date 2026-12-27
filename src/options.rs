//! Command-line parsing and URL lists.

use std::fmt;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_WARN_DAYS: u64 = 14;

pub const HELP: &str = "\
usage: rust-uptime [OPTIONS] [URL]...

Checks each URL and reports its HTTP status, response time, and, for HTTPS,
the TLS certificate's expiry date.

Options:
  -f, --file PATH        read URLs from PATH, one per line ('#' starts a comment);
                         repeatable, and combines with URLs given as arguments
  -t, --timeout TIME     per-URL time limit: seconds (10) or milliseconds (500ms);
                         default 10
  -w, --warn-days DAYS   fail when a certificate expires within DAYS days;
                         default 14
      --json             print the report as JSON
  -h, --help             show this help
  -V, --version          show the version

Exit status:
  0  every URL answered below 400 and no certificate is expired or expiring
  1  a URL is down, answered 400 or above, or has an expired or expiring certificate
  2  the command line or a URL file could not be read

";

/// What to check and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// URLs given as arguments, in order.
    pub urls: Vec<String>,
    /// URL files to read, in order, after `urls`.
    pub files: Vec<String>,
    pub timeout_ms: u64,
    pub warn_days: u64,
    pub json: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            urls: Vec::new(),
            files: Vec::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            warn_days: DEFAULT_WARN_DAYS,
            json: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Run(Options),
    Help,
    Version,
}

/// A command line or URL file that cannot be used, with the reason to show the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn usage(message: impl Into<String>) -> UsageError {
    UsageError(message.into())
}

/// Parses the arguments after the program name. `--flag=value` and `--flag value` both work,
/// and `--` ends the options.
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<Command, UsageError> {
    let mut o = Options::default();
    let mut rest = false;
    let mut args = args.iter().map(AsRef::as_ref);
    while let Some(a) = args.next() {
        if rest || a == "-" || !a.starts_with('-') {
            o.urls.push(a.to_string());
            continue;
        }
        if a == "--" {
            rest = true;
            continue;
        }
        let (name, inline) = split_flag(a);
        match name {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--json" => {
                if inline.is_some() {
                    return Err(usage("--json takes no value"));
                }
                o.json = true;
                continue;
            }
            "-f" | "--file" | "-t" | "--timeout" | "-w" | "--warn-days" => {}
            _ => return Err(usage(format!("unknown option: {name}"))),
        }
        let value = match inline {
            Some(v) => v,
            None => args
                .next()
                .ok_or_else(|| usage(format!("{name} needs a value")))?,
        };
        match name {
            "-f" | "--file" => o.files.push(value.to_string()),
            "-t" | "--timeout" => o.timeout_ms = parse_timeout_ms(value)?,
            _ => {
                o.warn_days = parse_whole(value).ok_or_else(|| {
                    usage(format!(
                        "--warn-days must be a whole number of days, got '{value}'"
                    ))
                })?
            }
        }
    }
    Ok(Command::Run(o))
}

/// `--name=value` splits at the first `=`; anything else has no inline value.
fn split_flag(a: &str) -> (&str, Option<&str>) {
    if a.starts_with("--") {
        if let Some((name, value)) = a.split_once('=') {
            return (name, Some(value));
        }
    }
    (a, None)
}

/// ASCII digits only: no sign, spaces, or decimal point.
fn parse_whole(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `5` is five seconds and `500ms` is half a second. Zero is refused: it would disable the limit.
pub fn parse_timeout_ms(value: &str) -> Result<u64, UsageError> {
    let (digits, ms_suffix) = match value.strip_suffix("ms") {
        Some(d) => (d, true),
        None => (value, false),
    };
    let n = parse_whole(digits).ok_or_else(|| {
        usage(format!(
            "--timeout must be whole seconds (10) or milliseconds (500ms), got '{value}'"
        ))
    })?;
    if n == 0 {
        return Err(usage("--timeout must be more than zero"));
    }
    // One day is far past any useful limit and keeps the arithmetic below from overflowing.
    if n > 86_400_000 || (!ms_suffix && n > 86_400) {
        return Err(usage("--timeout must be at most one day"));
    }
    Ok(if ms_suffix { n } else { n * 1000 })
}

/// The URLs in a URL file: one per line, surrounding spaces trimmed, blank lines and lines
/// starting with `#` skipped.
pub fn parse_url_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_options(args: &[&str]) -> Options {
        match parse_args(args) {
            Ok(Command::Run(o)) => o,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    fn usage_message(args: &[&str]) -> String {
        match parse_args(args) {
            Err(UsageError(m)) => m,
            other => panic!("expected a usage error, got {other:?}"),
        }
    }

    #[test]
    fn defaults_apply_when_only_urls_are_given() {
        let o = run_options(&["https://a.test/", "http://b.test:8080/x"]);
        assert_eq!(o.urls, ["https://a.test/", "http://b.test:8080/x"]);
        assert!(o.files.is_empty());
        assert_eq!(o.timeout_ms, 10_000);
        assert_eq!(o.warn_days, 14);
        assert!(!o.json);
    }

    #[test]
    fn flags_take_separate_or_inline_values_and_mix_with_urls() {
        let o = run_options(&[
            "--json",
            "a",
            "-t",
            "3",
            "--warn-days=30",
            "-f",
            "one.txt",
            "b",
            "--file=two.txt",
            "--timeout=250ms",
        ]);
        assert_eq!(o.urls, ["a", "b"]);
        assert_eq!(o.files, ["one.txt", "two.txt"]);
        assert_eq!(o.timeout_ms, 250);
        assert_eq!(o.warn_days, 30);
        assert!(o.json);
    }

    #[test]
    fn a_double_dash_makes_later_dashed_words_urls() {
        let o = run_options(&["--", "--json"]);
        assert_eq!(o.urls, ["--json"]);
        assert!(!o.json);
        assert_eq!(run_options(&["-"]).urls, ["-"]);
    }

    #[test]
    fn help_and_version_win_wherever_they_appear() {
        assert_eq!(parse_args(&["a", "--help"]), Ok(Command::Help));
        assert_eq!(parse_args(&["-V", "--bogus"]), Ok(Command::Version));
    }

    #[test]
    fn bad_command_lines_name_the_problem() {
        assert_eq!(usage_message(&["--bogus"]), "unknown option: --bogus");
        assert_eq!(usage_message(&["-t=5"]), "unknown option: -t=5");
        assert_eq!(usage_message(&["--timeout"]), "--timeout needs a value");
        assert_eq!(
            usage_message(&["-w", "two"]),
            "--warn-days must be a whole number of days, got 'two'"
        );
        assert_eq!(
            usage_message(&["-w", "+3"]),
            "--warn-days must be a whole number of days, got '+3'"
        );
        assert_eq!(usage_message(&["--json=yes"]), "--json takes no value");
        assert_eq!(
            usage_message(&["-t", "0"]),
            "--timeout must be more than zero"
        );
        assert_eq!(
            usage_message(&["-t", "0ms"]),
            "--timeout must be more than zero"
        );
        assert!(usage_message(&["-t", "1.5"]).starts_with("--timeout must be whole seconds"));
        assert!(usage_message(&["-t", "ms"]).starts_with("--timeout must be whole seconds"));
        assert_eq!(
            usage_message(&["-t", "86401"]),
            "--timeout must be at most one day"
        );
        assert_eq!(
            usage_message(&["-t", "99999999999999999"]),
            "--timeout must be at most one day"
        );
    }

    #[test]
    fn timeouts_are_seconds_unless_they_end_in_ms() {
        assert_eq!(parse_timeout_ms("5"), Ok(5000));
        assert_eq!(parse_timeout_ms("5ms"), Ok(5));
        assert_eq!(parse_timeout_ms("86400"), Ok(86_400_000));
        assert_eq!(parse_timeout_ms("86400000ms"), Ok(86_400_000));
        assert!(parse_timeout_ms("86400001ms").is_err());
    }

    #[test]
    fn url_files_skip_blanks_and_comments_and_trim_spaces() {
        let text = "# production\nhttps://a.test/\n\n   http://b.test/  \r\n\t# staging\nhttps://c.test/health\n";
        assert_eq!(
            parse_url_list(text),
            ["https://a.test/", "http://b.test/", "https://c.test/health"]
        );
        assert!(parse_url_list("").is_empty());
    }
}
