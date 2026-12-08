use crate::event::{format_human, write_line, Event, Reporter, Stream};

/// The `--ci` reporter: line-by-line, timestamped, no interactive
/// redraw, no ASCII/color noise during the run — one unmissable
/// colored pass/fail banner at the very end (text mode) or a
/// structured `Event::Outcome` line (json mode). No boot banner (CI
/// logs stay lean), no jokes, no narration — same suppression list as
/// [`crate::Corporate`] plus [`Event::Banner`] itself. Everything,
/// errors included, goes to stdout: a CI log is one ordered stream, and
/// splitting it across two pipes lets the viewer reorder the lines.
pub struct Ci {
    pub json: bool,
    pub no_color: bool,
}

impl Reporter for Ci {
    fn report(&self, event: Event) {
        if matches!(event, Event::Narration { .. } | Event::Banner { .. }) {
            return;
        }
        if self.json {
            if let Ok(line) = serde_json::to_string(&event) {
                write_line(Stream::Stdout, &line);
            }
            return;
        }
        if let Event::Outcome {
            success,
            ref error_code,
            elapsed_ms,
            ref label,
        } = event
        {
            if on_github_actions() {
                if let Some(annotation) = github_annotation(success, error_code, label) {
                    write_line(Stream::Stdout, &annotation);
                }
            }
            if self.no_color {
                // Without color the banner is five rows of block
                // characters, which is noise in a build log. One
                // ordinary line carries the same tag and exit meaning.
                let level = if success { "INFO " } else { "ERROR" };
                write_line(
                    Stream::Stdout,
                    &format!("{} [{level}] {}", timestamp_now(), format_human(&event)),
                );
            } else {
                write_line(
                    Stream::Stdout,
                    &render_outcome_banner(success, error_code, elapsed_ms, label),
                );
            }
            return;
        }
        // `format_human`'s own `Event::Error` arm already prepends
        // "error: " — fine for Verbose/Didactic, where that's the only
        // marker, but redundant here since the `[ERROR]` level tag
        // already says it. Use the raw text for that one case instead.
        let body = match &event {
            Event::Error { text } | Event::Warning { text } => text.clone(),
            other => format_human(other),
        };
        write_line(
            Stream::Stdout,
            &format!("{} [{}] {}", timestamp_now(), level_for(&event), body),
        );
    }

    fn ci_mode(&self) -> bool {
        true
    }
}

fn level_for(event: &Event) -> &'static str {
    match event {
        Event::Error { .. } => "ERROR",
        Event::Warning { .. } => "WARN ",
        Event::Progress { .. } => "PROG ",
        _ => "INFO ",
    }
}

/// UTC, millisecond precision, fixed width. The full-precision form
/// drops trailing zeros, so its width changed from line to line and
/// the level column wandered; nothing in a pipeline log needs
/// nanoseconds.
fn timestamp_now() -> String {
    format_timestamp(time::OffsetDateTime::now_utc())
}

fn format_timestamp(at: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

/// On GitHub Actions a failed run also emits an `::error::` workflow
/// command, which the runner turns into a red annotation on the job
/// summary — the failure is visible without opening the log. `None`
/// on success: a pass needs no annotation.
fn github_annotation(success: bool, error_code: &str, label: &str) -> Option<String> {
    (!success).then(|| format!("::error title=nocap-crypt {error_code}::{label}"))
}

fn on_github_actions() -> bool {
    std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true")
}

/// Programmatically-sized colored block — every line's width is
/// derived from the content length, not hand-typed, so it can't drift
/// out of alignment the way freehand ASCII art can (see the frame
/// widths in `nocap-crypt-cli::progress`, which are hand-drawn and
/// verified separately for exactly that reason).
fn render_outcome_banner(success: bool, error_code: &str, elapsed_ms: u64, label: &str) -> String {
    let elapsed_s = elapsed_ms as f64 / 1000.0;
    let (mark, word, bg) = if success {
        ("\u{2713}", "SUCCESS", "\x1b[42m\x1b[97m")
    } else {
        ("\u{2717}", "FAILURE", "\x1b[41m\x1b[97m")
    };
    let reset = "\x1b[0m";

    let content = format!("{mark}  {word} [{error_code}] \u{2014} {label} ({elapsed_s:.1}s)");
    let content_len = content.chars().count();
    let width = (content_len + 8).max(60);
    let border = "\u{2588}".repeat(width);
    let blank = format!("\u{2588}\u{2588}{}\u{2588}\u{2588}", " ".repeat(width - 4));
    let content_line = format!(
        "\u{2588}\u{2588}  {content}{}  \u{2588}\u{2588}",
        " ".repeat(width - content_len - 8)
    );

    format!("{bg}{border}{reset}\n{bg}{blank}{reset}\n{bg}{content_line}{reset}\n{bg}{blank}{reset}\n{bg}{border}{reset}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_has_no_boot_banner() {
        let ci = Ci {
            json: false,
            no_color: false,
        };
        assert_eq!(ci.boot_banner(), None);
    }

    #[test]
    fn timestamps_are_fixed_width_with_millisecond_precision() {
        let at =
            time::OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_050_000_000).unwrap();
        assert_eq!(format_timestamp(at), "2023-11-14T22:13:20.050Z");
        assert_eq!(timestamp_now().len(), "2023-11-14T22:13:20.050Z".len());
    }

    #[test]
    fn only_a_failure_gets_a_github_annotation() {
        assert_eq!(
            github_annotation(true, "NC-000", "completed successfully"),
            None
        );
        assert_eq!(
            github_annotation(false, "NC-007", "I/O error").as_deref(),
            Some("::error title=nocap-crypt NC-007::I/O error")
        );
    }

    #[test]
    fn outcome_banner_lines_are_all_equal_width() {
        for success in [true, false] {
            let banner = render_outcome_banner(success, "NC-003", 12345, "key validation failed");
            let widths: Vec<usize> = banner
                .lines()
                .map(|line| {
                    // Strip the ANSI color wrapper before measuring —
                    // width correctness is about the visible content,
                    // not the escape bytes.
                    line.trim_start_matches("\x1b[42m")
                        .trim_start_matches("\x1b[41m")
                        .trim_start_matches("\x1b[97m")
                        .trim_end_matches("\x1b[0m")
                        .chars()
                        .count()
                })
                .collect();
            assert_eq!(
                widths.iter().min(),
                widths.iter().max(),
                "banner lines have mismatched widths: {widths:?}"
            );
        }
    }

    #[test]
    fn outcome_banner_contains_error_code_and_label() {
        let banner = render_outcome_banner(false, "NC-003", 500, "key validation failed");
        assert!(banner.contains("NC-003"));
        assert!(banner.contains("key validation failed"));
        assert!(banner.contains("FAILURE"));
    }

    #[test]
    fn without_color_the_outcome_is_one_plain_line() {
        let event = Event::Outcome {
            success: false,
            error_code: "NC-007".into(),
            elapsed_ms: 500,
            label: "I/O error".into(),
        };
        let line = format_human(&event);
        assert_eq!(line, "outcome: failure [NC-007] I/O error (0.5s)");
        assert!(!line.contains('\x1b') && !line.contains('\n'));
    }

    #[test]
    fn warnings_get_their_own_level() {
        assert_eq!(level_for(&Event::Warning { text: "x".into() }), "WARN ");
    }

    #[test]
    fn timestamp_now_looks_like_rfc3339() {
        let ts = timestamp_now();
        assert!(ts.contains('T'));
        assert!(ts.ends_with('Z') || ts.contains('+') || ts.contains('-'));
    }
}
