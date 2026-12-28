//! debsecan CVE scan.
//!
//! Runs Debian's `debsecan` against the installed package set and parses its `detail` output
//! into one finding per affected package/CVE pair. `debsecan` does not assign severity ratings,
//! so every reported vulnerable package is recorded as a high-severity finding, consistent with
//! the pending-security-update finding in the network stage.

use crate::audit::{StageContext, first_lines, record_failure};
use crate::exec::Cmd;
use crate::report::{Severity, StageId, StageReport, StageStatus};

#[derive(Debug, Default, PartialEq, Eq)]
struct Vulnerability {
    id: String,
    package: String,
    version: String,
    fixed: Option<String>,
}

pub fn run(ctx: &StageContext<'_>) -> StageReport {
    let mut report = StageReport::new(StageId::Debsecan);

    if !ctx.tool_exists("debsecan") {
        report.push_block("", "Skipped: debsecan command not found.");
        report.note("`debsecan` was not found; CVE scan skipped");
        report.finding(
            Severity::Low,
            "debsecan is unavailable; installed package CVEs could not be audited",
        );
        report.finish(Some(StageStatus::Skipped));
        return report;
    }

    let output = ctx.run(Cmd::new("debsecan").args(["--format", "detail"]).sudo(true));
    if output.dry_run {
        report.push_block(&output.stdout, "(no output)");
        report.note("dry-run: debsecan was not executed");
        report.finish(Some(StageStatus::Passed));
        return report;
    }

    let combined = output.combined();
    report.push_block(&combined, "(no output)");

    if output.timed_out {
        report.finding(Severity::High, "debsecan CVE scan timed out");
        report.finish(Some(StageStatus::TimedOut));
        return report;
    }

    let vulnerabilities = parse_detail(&output.stdout);
    if vulnerabilities.is_empty() {
        if output.stdout.trim().is_empty() {
            if output.success() {
                report.note("no known CVEs were reported for installed packages");
            } else {
                record_failure(&mut report, &output, "debsecan CVE scan");
            }
        } else if output.success() {
            report.finding(
                Severity::Low,
                format!(
                    "debsecan output could not be parsed: {}",
                    first_lines(&output.stdout, 2)
                ),
            );
        } else {
            record_failure(&mut report, &output, "debsecan CVE scan");
        }
    } else {
        report.note(format!(
            "{} known CVE/package pair(s) affect installed packages",
            vulnerabilities.len()
        ));
        for vulnerability in vulnerabilities {
            let fixed = vulnerability
                .fixed
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default();
            report.finding(
                Severity::High,
                format!(
                    "{} affects {} {}{}",
                    vulnerability.id, vulnerability.package, vulnerability.version, fixed
                ),
            );
        }
        if !output.success() {
            report.note(format!(
                "debsecan exited with {} after reporting vulnerabilities",
                output.exit_description()
            ));
        }
    }

    report.finish(None);
    report
}

fn parse_detail(stdout: &str) -> Vec<Vulnerability> {
    let mut vulnerabilities = Vec::new();
    let mut id: Option<String> = None;
    let mut installed: Vec<(String, String)> = Vec::new();
    let mut fixed: Option<String> = None;

    for line in stdout.lines() {
        if line.trim().is_empty() {
            flush(&mut id, &mut installed, &mut fixed, &mut vulnerabilities);
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("installed:") {
                let mut parts = rest.trim().splitn(2, char::is_whitespace);
                if let Some(package) = parts.next().filter(|package| !package.is_empty()) {
                    let version = parts.next().unwrap_or("").trim();
                    installed.push((package.to_owned(), version.to_owned()));
                }
            } else if fixed.is_none()
                && (trimmed.starts_with("fixed in ") || trimmed.starts_with("fixed on branch:"))
            {
                fixed = Some(trimmed.to_owned());
            }
            continue;
        }

        flush(&mut id, &mut installed, &mut fixed, &mut vulnerabilities);
        let first = line.split_whitespace().next().unwrap_or("");
        if is_identifier(first) {
            id = Some(first.to_owned());
        }
    }
    flush(&mut id, &mut installed, &mut fixed, &mut vulnerabilities);
    vulnerabilities
}

fn flush(
    id: &mut Option<String>,
    installed: &mut Vec<(String, String)>,
    fixed: &mut Option<String>,
    out: &mut Vec<Vulnerability>,
) {
    if let Some(id) = id.take() {
        for (package, version) in installed.drain(..) {
            out.push(Vulnerability {
                id: id.clone(),
                package,
                version,
                fixed: fixed.clone(),
            });
        }
    } else {
        installed.clear();
    }
    *fixed = None;
}

fn is_identifier(token: &str) -> bool {
    token.starts_with("CVE-") || token.starts_with("TEMP-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::test_support::{
        FakeRunner, command_error, dry, exit, ok, run_stage, timed_out,
    };
    use crate::config::test_config;

    const COMMAND: &str = "debsecan --format detail";

    const DETAIL_OUTPUT: &str = "\
CVE-2026-13595
  A flaw was found in the libblkid library of util-linux.
  installed: bsdutils 1:2.41-5
             (built from util-linux 2.41-5)
  fixed in unstable: util-linux 2.42.2-1 (source package)

TEMP-1234-ABCDEF
  A temporary identifier without a CVE.
  installed: gzip 1.13-1
";

    fn run(runner: &FakeRunner) -> StageReport {
        run_stage(StageId::Debsecan, runner, &test_config())
    }

    #[test]
    fn missing_debsecan_skips_the_stage() {
        let report = run(&FakeRunner::new(&[]));
        assert_eq!(report.status, StageStatus::Skipped);
        assert!(report.notes.iter().any(|note| note.contains("debsecan")));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("debsecan is unavailable"))
        );
    }

    #[test]
    fn dry_run_passes() {
        let report = run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, dry()));
        assert_eq!(report.status, StageStatus::Passed);
        assert!(report.notes.iter().any(|note| note.contains("dry-run")));
    }

    #[test]
    fn timeout_is_high_severity() {
        let report = run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, timed_out()));
        assert_eq!(report.status, StageStatus::TimedOut);
        assert_eq!(report.highest_severity(), Severity::High);
    }

    #[test]
    fn clean_success_passes() {
        let report = run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, ok("")));
        assert_eq!(report.status, StageStatus::Passed);
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("no known CVEs"))
        );
    }

    #[test]
    fn parses_detail_blocks_into_high_findings() {
        let report = run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, ok(DETAIL_OUTPUT)));
        assert_eq!(report.status, StageStatus::Warnings);
        assert_eq!(report.highest_severity(), Severity::High);
        assert_eq!(report.findings.len(), 2);
        assert!(report.findings.iter().any(|finding| {
            finding.message.contains("CVE-2026-13595 affects bsdutils")
                && finding.message.contains("fixed in unstable")
        }));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("TEMP-1234-ABCDEF affects gzip"))
        );
    }

    #[test]
    fn multiple_installed_packages_in_one_block_are_separate_findings() {
        let output = "\
CVE-2026-0001
  Description.
  installed: pkg-a 1.0
  installed: pkg-b 2.0
";
        let report = run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, ok(output)));
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("pkg-a 1.0"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("pkg-b 2.0"))
        );
    }

    #[test]
    fn malformed_output_is_a_low_finding() {
        let report =
            run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, ok("unexpected output\n")));
        assert_eq!(report.status, StageStatus::Warnings);
        assert_eq!(report.highest_severity(), Severity::Low);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("could not be parsed"))
        );
    }

    #[test]
    fn failure_is_a_medium_finding() {
        let report =
            run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, exit(2, "could not fetch data")));
        assert_eq!(report.status, StageStatus::Warnings);
        assert_eq!(report.highest_severity(), Severity::Medium);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("debsecan CVE scan failed"))
        );
    }

    #[test]
    fn spawn_error_is_a_medium_finding() {
        let report =
            run(&FakeRunner::new(&["debsecan"]).respond(COMMAND, command_error("spawn failed")));
        assert_eq!(report.highest_severity(), Severity::Medium);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("spawn failed"))
        );
    }
}
