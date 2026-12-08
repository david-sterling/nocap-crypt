use std::sync::atomic::{AtomicBool, Ordering};

use crate::event::{stream_for, write_line, Event, ProgressFlavor, Reporter, Stream};

/// The "Boss Key" reporter: same [`Event`] data as every other mode
/// (real numbers stay real), rendered as an IBM mainframe job log —
/// a message ID with a severity letter on every line (`NCC0010I`),
/// upper-case fixed text, a closing return code. The humor is the
/// deadpan format and the buzzwords; nothing it prints is a claim the
/// tool can't back (no invented version, no certification it doesn't
/// hold). `--log-format json` carries the same events as
/// [`crate::Verbose`]'s JSON — the job-log styling is text-mode only.
///
/// Color follows the 3270 terminal convention (turquoise message IDs,
/// green text, white values, yellow warnings, red errors) and is on
/// by default; `--no-color` is the one switch that makes the whole log
/// black and white.
pub struct Corporate {
    pub json: bool,
    pub no_color: bool,
    /// The header is printed lazily, before the first line of any
    /// command, so `keygen` and `inspect` get the same framing as
    /// `image encrypt` without each command having to ask for it.
    header_done: AtomicBool,
}

impl Corporate {
    pub fn new(json: bool, no_color: bool) -> Self {
        Self {
            json,
            no_color,
            header_done: AtomicBool::new(false),
        }
    }

    fn color(&self) -> bool {
        !self.no_color
    }

    fn header_once(&self) {
        if self.header_done.swap(true, Ordering::Relaxed) {
            return;
        }
        let color = self.color();
        for line in render_header(&utc_now(), color) {
            write_line(Stream::Stdout, &line);
        }
    }
}

impl Reporter for Corporate {
    fn report(&self, event: Event) {
        if json_suppressed_in_corporate(&event) && (self.json || !is_outcome(&event)) {
            return;
        }
        let stream = stream_for(&event, self.json);
        if self.json {
            if let Ok(line) = serde_json::to_string(&event) {
                write_line(stream, &line);
            }
            return;
        }
        self.header_once();
        if matches!(event, Event::Banner { .. }) {
            // The header above *is* the banner in text mode.
            return;
        }
        for line in render_corporate(&event, self.color()) {
            write_line(stream, &line);
        }
    }

    fn boot_banner(&self) -> Option<&'static str> {
        Some(CORPORATE_BOOT_BANNER)
    }

    fn progress_flavor(&self) -> ProgressFlavor {
        ProgressFlavor::Sterile
    }

    fn reports_outcome(&self) -> bool {
        true
    }
}

fn is_outcome(event: &Event) -> bool {
    matches!(event, Event::Outcome { .. })
}

const RULE: &str = "========================================================================";

/// Every standard named here is one the code actually implements or
/// sizes its keys by; the first `NCC0002I` line says the alignment is
/// self-assessed, because no laboratory has validated any of it.
pub(crate) const CORPORATE_BOOT_BANNER: &str = concat!(
    "========================================================================\n",
    " NOCAP-CRYPT V",
    env!("CARGO_PKG_VERSION"),
    "   ENTERPRISE CRYPTOGRAPHIC GOVERNANCE FACILITY\n",
    " USERSPACE VOLUME ENCRYPTION * DM-CRYPT PLAIN COMPATIBLE * RING 3\n",
    "========================================================================\n",
    "NCC0001I GOVERNANCE MODE ACTIVE. MEME SUBSYSTEM VARIED OFFLINE.\n",
    "NCC0002I STANDARDS ALIGNMENT - SELF-ASSESSED, NOT LAB VALIDATED:\n",
    "NCC0002I   FIPS 197 ............. AES BLOCK CIPHER\n",
    "NCC0002I   NIST SP 800-38E ...... XTS-AES CONFIDENTIALITY MODE\n",
    "NCC0002I   IEEE STD 1619 ........ XTS-AES FOR BLOCK STORAGE\n",
    "NCC0002I   NIST SP 800-38A ...... CBC MODE\n",
    "NCC0002I   FIPS 180-4 ........... SHA-256 FOR ESSIV IV DERIVATION\n",
    "NCC0002I   NIST SP 800-57 PT 1 .. 256-BIT SYMMETRIC KEY STRENGTH\n",
    "NCC0002I   CNSA 2.0 ............. AES-256 SYMMETRIC KEY SIZE\n",
    "NCC0002I   DM-CRYPT PLAIN ....... CRYPTSETUP ON-DISK INTEROPERABILITY\n",
    "NCC0003I POSTURE: ZERO-TRUST * ROOTLESS * KERNEL-BYPASS * CLOUD-NATIVE\n",
    "NCC0003I   SHIFT-LEFT * QUANTUM-RESILIENT * BLOCKCHAIN-FREE * 10X\n",
    "NCC0003I   SYNERGY-FORWARD * BEST-OF-BREED * LOCKED IN * NO CAP",
);

/// 3270-style display attributes.
#[derive(Clone, Copy)]
enum Tone {
    /// Message ID of an informational line — turquoise.
    Id,
    /// Fixed text — green.
    Text,
    /// A value worth reading — high-intensity white.
    Value,
    Warn,
    Err,
    /// Header rule — blue.
    Rule,
    Good,
}

fn paint(tone: Tone, text: &str, color: bool) -> String {
    if !color {
        return text.to_string();
    }
    let code = match tone {
        Tone::Id => "36",
        Tone::Text => "32",
        Tone::Value => "1;97",
        Tone::Warn => "33",
        Tone::Err => "1;31",
        Tone::Rule => "34",
        Tone::Good => "1;32",
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// One job-log line: `NCC####S` then the painted parts.
fn msg(id: u16, severity: char, parts: &[(Tone, &str)], color: bool) -> String {
    let id_tone = match severity {
        'W' => Tone::Warn,
        'E' => Tone::Err,
        _ => Tone::Id,
    };
    let mut line = paint(id_tone, &format!("NCC{id:04}{severity}"), color);
    for (tone, text) in parts {
        line.push(' ');
        line.push_str(&paint(*tone, text, color));
    }
    line
}

fn utc_now() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

/// The banner, painted line by line, plus the job-start timestamp.
fn render_header(timestamp: &str, color: bool) -> Vec<String> {
    let mut lines: Vec<String> = CORPORATE_BOOT_BANNER
        .lines()
        .map(|line| {
            if line == RULE {
                paint(Tone::Rule, line, color)
            } else if let Some(rest) = line.strip_prefix("NCC") {
                let (id, text) = rest.split_at(5.min(rest.len()));
                format!(
                    "{}{}",
                    paint(Tone::Id, &format!("NCC{id}"), color),
                    paint(Tone::Text, text, color)
                )
            } else {
                paint(Tone::Value, line, color)
            }
        })
        .collect();
    lines.push(msg(
        4,
        'I',
        &[(Tone::Text, "JOB STARTED"), (Tone::Value, timestamp)],
        color,
    ));
    lines
}

/// The standards a cipher spec rests on, for its `NCC0010I` line.
fn standards_for(cipher: &str) -> &'static str {
    let cipher = cipher.to_ascii_lowercase();
    if cipher.contains("xts") {
        "FIPS 197 / NIST SP 800-38E / IEEE STD 1619"
    } else if cipher.contains("cbc") {
        "FIPS 197 / NIST SP 800-38A / FIPS 180-4"
    } else {
        "FIPS 197"
    }
}

/// `HH:MM:SS.cc`, the way a job log states elapsed time.
fn clock(duration_ms: u64) -> String {
    let centis = (duration_ms / 10) % 100;
    let secs = duration_ms / 1000;
    format!(
        "{:02}:{:02}:{:02}.{centis:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// Events the JSON branch of [`Corporate`] drops, and the text branch
/// too except for [`Event::Outcome`] (the closing return-code line) —
/// hardware flexing, concurrency internals, raw alignment plumbing.
fn json_suppressed_in_corporate(event: &Event) -> bool {
    matches!(
        event,
        Event::HardwareAccelPath { .. }
            | Event::ConcurrencyInfo { .. }
            | Event::AlignmentStatus { .. }
            | Event::Narration { .. }
            | Event::Progress { .. }
            | Event::Outcome { .. }
    )
}

/// Job-log lines for one event; empty means the event is dropped.
/// Free text that came from the caller ([`Event::Message`],
/// [`Event::Error`]) is printed as given: it carries paths and flags,
/// and upper-casing those would make the log wrong.
pub(crate) fn render_corporate(event: &Event, color: bool) -> Vec<String> {
    match event {
        Event::CipherSelected { cipher, key_bits } => vec![
            msg(
                10,
                'I',
                &[
                    (Tone::Text, "CIPHER"),
                    (Tone::Value, &cipher.to_uppercase()),
                    (Tone::Text, "KEY"),
                    (Tone::Value, &format!("AES-{key_bits}")),
                ],
                color,
            ),
            msg(
                11,
                'I',
                &[(Tone::Text, "PER"), (Tone::Value, standards_for(cipher))],
                color,
            ),
        ],
        Event::PhaseTiming {
            phase,
            duration_ms,
            throughput_mb_s,
        } => {
            let phase = phase.to_uppercase();
            let elapsed = clock(*duration_ms);
            let mut parts = vec![
                (Tone::Text, "PHASE"),
                (Tone::Value, phase.as_str()),
                (Tone::Text, "COMPLETE - ELAPSED"),
                (Tone::Value, elapsed.as_str()),
            ];
            let throughput = throughput_mb_s.map(|mb_s| format!("{mb_s:.1} MB/S"));
            if let Some(throughput) = &throughput {
                parts.push((Tone::Text, "- THROUGHPUT"));
                parts.push((Tone::Value, throughput.as_str()));
            }
            vec![msg(31, 'I', &parts, color)]
        }
        Event::EntropyScore {
            bits_per_byte,
            chi_square_uniform_95,
        } => vec![msg(
            40,
            'I',
            &[
                (Tone::Text, "ENTROPY"),
                (Tone::Value, &format!("{bits_per_byte:.4}")),
                (Tone::Text, "BITS/BYTE - CHI-SQUARE UNIFORM AT 95 PCT:"),
                (
                    Tone::Value,
                    if *chi_square_uniform_95 { "YES" } else { "NO" },
                ),
            ],
            color,
        )],
        Event::Outcome {
            success,
            error_code,
            elapsed_ms,
            label,
        } => {
            let rc: u32 = error_code
                .trim_start_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .unwrap_or(u32::from(!*success));
            let rc = format!("{rc:04}");
            let label = label.to_uppercase();
            let elapsed = clock(*elapsed_ms);
            if *success {
                vec![
                    msg(
                        98,
                        'I',
                        &[(
                            Tone::Text,
                            "VALUE DELIVERED. STAKEHOLDERS ALIGNED. SYNERGY IS BUSSIN. NO CAP, FR FR.",
                        )],
                        color,
                    ),
                    msg(
                        99,
                        'I',
                        &[
                            (Tone::Text, "JOB ENDED -"),
                            (Tone::Text, label.as_str()),
                            (Tone::Text, "- ELAPSED"),
                            (Tone::Value, elapsed.as_str()),
                            (Tone::Text, "- RETURN CODE"),
                            (Tone::Good, rc.as_str()),
                        ],
                        color,
                    ),
                ]
            } else {
                vec![
                    msg(
                        998,
                        'E',
                        &[(
                            Tone::Err,
                            "JOB IS COOKED. CIRCLE BACK OFFLINE AND ESCALATE TO YOUR SCRUM MASTER.",
                        )],
                        color,
                    ),
                    msg(
                        999,
                        'E',
                        &[
                            (Tone::Err, "JOB ENDED -"),
                            (Tone::Err, label.as_str()),
                            (Tone::Err, "- RETURN CODE"),
                            (Tone::Err, rc.as_str()),
                        ],
                        color,
                    ),
                ]
            }
        }
        Event::Message { text } => {
            if text.to_ascii_lowercase().starts_with("warning") {
                vec![msg(51, 'W', &[(Tone::Warn, text)], color)]
            } else {
                vec![msg(50, 'I', &[(Tone::Text, text)], color)]
            }
        }
        Event::Error { text } => vec![msg(900, 'E', &[(Tone::Err, text)], color)],
        Event::Banner { text } => vec![text.clone()],
        Event::HardwareAccelPath { .. }
        | Event::ConcurrencyInfo { .. }
        | Event::AlignmentStatus { .. }
        | Event::Progress { .. }
        | Event::Narration { .. } => Vec::new(),
    }
}

/// Uncolored text of an event, `None` when it is dropped.
#[cfg(test)]
pub(crate) fn format_corporate(event: &Event) -> Option<String> {
    let lines = render_corporate(event, false);
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corporate() -> Corporate {
        Corporate::new(false, false)
    }

    #[test]
    fn corporate_does_not_narrate() {
        assert!(!corporate().narrates());
    }

    #[test]
    fn banner_has_no_meme_wording_and_no_unbacked_claims() {
        let lower = CORPORATE_BOOT_BANNER.to_lowercase();
        for banned in [
            "muga",
            "patriot",
            "great again",
            "pepe",
            "glowie",
            "140-2",
            "certified",
        ] {
            assert!(!lower.contains(banned), "banner contains {banned}");
        }
        assert!(lower.contains("not lab validated"));
        assert!(CORPORATE_BOOT_BANNER.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn banner_names_every_standard_the_ciphers_cite() {
        for cipher in ["aes-xts-plain64", "aes-cbc-essiv:sha256"] {
            for standard in standards_for(cipher).split(" / ") {
                assert!(
                    CORPORATE_BOOT_BANNER.contains(standard),
                    "{standard} cited for {cipher} but missing from the banner"
                );
            }
        }
    }

    #[test]
    fn banner_fits_an_80_column_terminal_and_is_upper_case() {
        for line in CORPORATE_BOOT_BANNER.lines() {
            assert!(line.chars().count() <= 72, "too wide: {line}");
            assert_eq!(line, line.to_uppercase());
        }
    }

    #[test]
    fn every_line_carries_a_message_id_with_its_severity() {
        let cases = [
            (
                Event::CipherSelected {
                    cipher: "aes-xts-plain64".into(),
                    key_bits: 256,
                },
                "NCC0010I CIPHER AES-XTS-PLAIN64 KEY AES-256\n\
                 NCC0011I PER FIPS 197 / NIST SP 800-38E / IEEE STD 1619",
            ),
            (
                Event::PhaseTiming {
                    phase: "encrypt".into(),
                    duration_ms: 3_723_450,
                    throughput_mb_s: Some(150.2),
                },
                "NCC0031I PHASE ENCRYPT COMPLETE - ELAPSED 01:02:03.45 - THROUGHPUT 150.2 MB/S",
            ),
            (
                Event::EntropyScore {
                    bits_per_byte: 7.998,
                    chi_square_uniform_95: true,
                },
                "NCC0040I ENTROPY 7.9980 BITS/BYTE - CHI-SQUARE UNIFORM AT 95 PCT: YES",
            ),
            (
                Event::Message {
                    text: "wrote /tmp/Key.bin".into(),
                },
                "NCC0050I wrote /tmp/Key.bin",
            ),
            (
                Event::Message {
                    text: "warning: short read".into(),
                },
                "NCC0051W warning: short read",
            ),
            (
                Event::Error {
                    text: "stat /Nope: missing".into(),
                },
                "NCC0900E stat /Nope: missing",
            ),
        ];
        for (event, expected) in cases {
            assert_eq!(format_corporate(&event).as_deref(), Some(expected));
        }
    }

    #[test]
    fn outcome_closes_the_job_with_a_four_digit_return_code() {
        let ok = format_corporate(&Event::Outcome {
            success: true,
            error_code: "NC-000".into(),
            elapsed_ms: 120,
            label: "completed successfully".into(),
        })
        .unwrap();
        assert!(ok.ends_with(
            "NCC0099I JOB ENDED - COMPLETED SUCCESSFULLY - ELAPSED 00:00:00.12 - RETURN CODE 0000"
        ));
        let failed = format_corporate(&Event::Outcome {
            success: false,
            error_code: "NC-007".into(),
            elapsed_ms: 5,
            label: "I/O error".into(),
        })
        .unwrap();
        assert!(failed.ends_with("NCC0999E JOB ENDED - I/O ERROR - RETURN CODE 0007"));
    }

    #[test]
    fn no_color_output_has_no_escape_bytes_and_color_output_does() {
        let event = Event::Error {
            text: "boom".into(),
        };
        assert!(!render_corporate(&event, false).concat().contains('\x1b'));
        assert!(render_corporate(&event, true)
            .concat()
            .contains("\x1b[1;31m"));
        assert!(!render_header("2026-01-01T00:00:00Z", false)
            .concat()
            .contains('\x1b'));
        assert!(render_header("2026-01-01T00:00:00Z", true)
            .concat()
            .contains("\x1b[36mNCC0001I"));
    }

    #[test]
    fn color_only_adds_escapes_and_never_changes_the_text() {
        let strip = |s: &str| {
            let mut out = String::new();
            let mut chars = s.chars();
            while let Some(c) = chars.next() {
                if c == '\x1b' {
                    for d in chars.by_ref() {
                        if d == 'm' {
                            break;
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let plain = render_header("T", false);
        let colored = render_header("T", true);
        assert_eq!(plain.len(), colored.len());
        for (p, c) in plain.iter().zip(&colored) {
            assert_eq!(p, &strip(c));
        }
    }

    #[test]
    fn corporate_suppresses_flexy_events() {
        for event in [
            Event::HardwareAccelPath {
                description: "AES-NI".into(),
            },
            Event::ConcurrencyInfo {
                effective_cores: 4,
                chunk_sectors: 8,
                concurrency: "GlobalPool".into(),
            },
            Event::AlignmentStatus {
                path: "/tmp/x".into(),
                aligned: true,
                required_alignment: 4096,
            },
            Event::Narration {
                text: "sector 0".into(),
            },
            Event::Progress {
                percent: 50.0,
                bytes_per_sec: None,
                elapsed_secs: 1.0,
            },
        ] {
            assert_eq!(format_corporate(&event), None);
        }
    }
}
