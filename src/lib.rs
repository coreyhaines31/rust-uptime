//! rust-uptime: checks URLs and reports status, response time, and certificate expiry.
//!
//! The binary is a thin wrapper around [`run`]; the pieces are public so tests and other
//! programs can check URLs and render reports themselves.

pub mod cert;
pub mod check;
pub mod options;
pub mod report;

use std::io::Write;

pub use cert::{CertInfo, CertState};
pub use check::{CheckResult, Checker, Verdict};
pub use options::{Command, Options, UsageError, VERSION};

/// Exit status for a command line or URL file that cannot be used.
pub const EXIT_USAGE: u8 = 2;

/// Runs the whole program on `args` (without the program name), writing the report to `out`
/// and usage errors to `err`, and returns the exit status.
pub fn run<S: AsRef<str>>(args: &[S], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let options = match options::parse_args(args) {
        Ok(Command::Help) => return print(out, options::HELP),
        Ok(Command::Version) => return print(out, &format!("rust-uptime {VERSION}\n")),
        Ok(Command::Run(o)) => o,
        Err(e) => return usage_error(err, &e),
    };
    let urls = match collect_urls(&options) {
        Ok(u) => u,
        Err(e) => return usage_error(err, &e),
    };
    let checked_at = check::unix_now();
    let checker = Checker::new(options.timeout_ms, options.warn_days);
    let results: Vec<CheckResult> = urls.iter().map(|u| checker.check(u)).collect();
    let report = if options.json {
        report::render_json(&results, &options, checked_at)
    } else {
        report::render_text(&results, options.warn_days)
    };
    print(out, &report);
    report::exit_status(&results)
}

/// The URLs from the arguments, then from each `--file` in order.
pub fn collect_urls(options: &Options) -> Result<Vec<String>, UsageError> {
    let mut urls = options.urls.clone();
    for path in &options.files {
        let bytes = std::fs::read(path).map_err(|e| {
            UsageError(format!(
                "cannot read URL file {path}: {}",
                check::clean_io_error(&e)
            ))
        })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| UsageError(format!("URL file {path} is not UTF-8 text")))?;
        urls.extend(options::parse_url_list(&text));
    }
    if urls.is_empty() {
        return Err(UsageError("no URLs given".to_string()));
    }
    Ok(urls)
}

fn print(out: &mut dyn Write, s: &str) -> u8 {
    let _ = out.write_all(s.as_bytes()).and_then(|()| out.flush());
    0
}

fn usage_error(err: &mut dyn Write, e: &UsageError) -> u8 {
    let _ = writeln!(err, "rust-uptime: {e}\nRun 'rust-uptime --help' for usage.");
    EXIT_USAGE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, contents: &str) -> String {
        let path = std::env::temp_dir().join(format!("rust-uptime-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn url_files_are_read_after_the_arguments_in_order() {
        let a = temp_file("a.txt", "# first file\nhttp://a.test/\n");
        let b = temp_file("b.txt", "http://b.test/\n\nhttp://c.test/\n");
        let o = Options {
            urls: vec!["http://arg.test/".into()],
            files: vec![a, b],
            ..Options::default()
        };
        assert_eq!(
            collect_urls(&o).unwrap(),
            [
                "http://arg.test/",
                "http://a.test/",
                "http://b.test/",
                "http://c.test/"
            ]
        );
    }

    #[test]
    fn a_missing_url_file_or_an_empty_list_is_a_usage_error() {
        let o = Options {
            files: vec!["nope.txt".into()],
            ..Options::default()
        };
        let missing = collect_urls(&o).unwrap_err().0;
        assert_eq!(
            missing,
            "cannot read URL file nope.txt: No such file or directory"
        );
        let empty = temp_file("empty.txt", "# nothing yet\n\n");
        let o = Options {
            files: vec![empty],
            ..Options::default()
        };
        assert_eq!(collect_urls(&o).unwrap_err().0, "no URLs given");
    }

    #[test]
    fn run_prints_usage_errors_to_stderr_only() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&["--warn-days"], &mut out, &mut err), EXIT_USAGE);
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "rust-uptime: --warn-days needs a value\nRun 'rust-uptime --help' for usage.\n"
        );
    }
}
