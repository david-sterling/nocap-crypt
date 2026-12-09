//! `nocap-crypt image encrypt`/`decrypt` — the first vertical slice:
//! parity with the bash `encrypt_fs_image()` function this tool
//! replaces (see Rust Architecture Plan §1).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use clap::{Args, ValueHint};
use nocap_crypt_blockio::{create_sparse_output, SectorFile};
use nocap_crypt_core::{plain64_iv, CipherSpec, SectorEngine};
use nocap_crypt_ui::{Event, ProgressFlavor, Reporter};
use nocap_crypt_worker::{
    chunk_ranges, compute_system_info, process_ranges, resolve_concurrency, Concurrency,
    DispatchInfo, SectorRange, DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
};

use crate::ci_progress;
use crate::cryptsetup_compat;
use crate::exitcode::ExitCode;
use crate::keyload::{load_key_file, resolve_cipher_spec, CipherArg, KeyFormatArg};
use crate::progress::LiveProgress;

/// Read size for the post-encrypt entropy pass. Only the whole-stream
/// figures are reported, so this is a buffer size, not a resolution.
const ENTROPY_WINDOW_BYTES: usize = 1024 * 1024;

/// Everything `dispatch_with_progress`/`transfer_and_report_timing`
/// need to run one transfer, grouped into named fields instead of a
/// long positional parameter list of same-typed values. `Copy` since
/// every field is either a reference or an already-`Copy` scalar/enum.
///
/// `real_data_len` is the true input length, used to clamp reads;
/// `progress_total_bytes` is the full byte count `ranges` covers
/// (which for encrypt includes alignment padding) and drives the
/// progress bar/throughput numbers. They differ whenever alignment
/// padding is in play, so they're kept as two fields rather than one.
#[derive(Clone, Copy)]
struct TransferJob<'a> {
    input_file: &'a SectorFile,
    output_file: &'a SectorFile,
    engine: &'a SectorEngine,
    ranges: &'a [SectorRange],
    real_data_len: u64,
    progress_total_bytes: u64,
    concurrency: Concurrency,
    encrypt: bool,
}

/// Dispatch `process_ranges` with the progress display matching
/// `reporter`'s mode: `--ci` gets periodic `Event::Progress` lines
/// from a `std::thread::scope`-spawned worker (real work happens on a
/// scoped thread so `reporter` never needs to be `'static`/`Arc`'d —
/// the calling thread just polls the shared counter while it waits);
/// every other mode gets the interactive `LiveProgress` bar unchanged.
fn dispatch_with_progress(
    reporter: &dyn Reporter,
    job: TransferJob,
    context: String,
    show_progress: bool,
    no_color: bool,
) -> io::Result<()> {
    if reporter.ci_mode() {
        let counter = AtomicU64::new(0);
        std::thread::scope(|s| {
            let handle = s.spawn(|| {
                process_ranges(
                    job.input_file,
                    job.output_file,
                    job.engine,
                    job.ranges,
                    job.real_data_len,
                    job.concurrency,
                    job.encrypt,
                    Some(&counter),
                )
            });
            ci_progress::run(reporter, &counter, job.progress_total_bytes, || {
                handle.is_finished()
            });
            handle.join().expect("worker thread panicked")
        })
    } else {
        let progress = LiveProgress::start(
            job.progress_total_bytes,
            job.ranges.len(),
            context,
            show_progress,
            reporter.progress_flavor(),
            no_color,
        );
        let observer = progress.as_ref().map(|p| p.observer());
        let result = process_ranges(
            job.input_file,
            job.output_file,
            job.engine,
            job.ranges,
            job.real_data_len,
            job.concurrency,
            job.encrypt,
            observer,
        );
        if let Some(p) = progress {
            p.finish();
        }
        result
    }
}

/// The progress bar's ALGORITHM/technical line. Under
/// [`ProgressFlavor::Didactic`], this is the one place a PhD-level
/// reader gets the real config (concurrency mode, hardware path, chunk
/// size) pinned next to the bar for the whole run, rather than
/// scrolled out of view above it; every other flavor keeps the
/// existing terse `"encrypt / cipher"` label.
fn progress_context(
    reporter: &dyn Reporter,
    op: &str,
    spec: &CipherSpec,
    concurrency: Concurrency,
    chunk_sectors: u64,
    hw_description: Option<&str>,
) -> String {
    if reporter.progress_flavor() != ProgressFlavor::Didactic {
        return format!("{op} / {}", spec.as_str());
    }
    let hw = hw_description
        .map(|d| format!(" | hw: {d}"))
        .unwrap_or_default();
    format!(
        "{} (AES-{}) | concurrency: {concurrency:?}{hw} | chunk: {chunk_sectors} sectors",
        spec.as_str(),
        spec.aes_bits.bits()
    )
}

#[derive(Args, Debug)]
pub struct EncryptArgs {
    /// Plaintext image or device to encrypt — typically a squashfs/ext4
    /// image built by `mksquashfs`/`mkfs`, or any raw file/block device.
    #[arg(long, value_hint = ValueHint::FilePath)]
    pub input: PathBuf,
    /// Destination ciphertext container. This is the file you'd later
    /// mount for real with `cryptsetup open --type plain --cipher
    /// <cipher> --key-size <bits> <output> <volume-name>` (see
    /// `nocap-crypt validate` to check it before you try).
    #[arg(long, value_hint = ValueHint::AnyPath)]
    pub output: PathBuf,
    /// Key material file (raw/hex/base64, see --key-format).
    #[arg(long, value_hint = ValueHint::FilePath)]
    pub key_file: PathBuf,
    #[arg(long, value_enum, default_value = "auto")]
    pub key_format: KeyFormatArg,
    #[arg(long, value_enum, default_value = "aes-xts-plain64")]
    pub cipher: CipherArg,
    /// AES key size in bits (128/256 for XTS, 256 for CBC-ESSIV).
    /// Defaults to the cipher's own default (256 -> 64-byte XTS key,
    /// matching cryptsetup's default).
    #[arg(long)]
    pub key_size: Option<u16>,
    #[arg(long, default_value_t = 4096)]
    pub align_block_size: u64,
    #[arg(long, default_value_t = 1)]
    pub align_extra_block: u64,
    /// Explicit worker-count override (opt-in deviation from the
    /// default: rayon's own unmodified global pool, modeled on
    /// dm-crypt's auto-balanced unbound workqueue). Omit for the
    /// default.
    #[arg(long)]
    pub max_workers: Option<usize>,
    /// Below this input size, skip pooled dispatch entirely and
    /// encrypt synchronously on the calling thread — mirrors
    /// dm-crypt's `no_read_workqueue`/`no_write_workqueue`, where
    /// dispatch overhead can exceed the crypto cost on fast paths.
    #[arg(long, default_value_t = DEFAULT_SMALL_FILE_THRESHOLD_BYTES)]
    pub small_file_threshold: u64,
    /// Process everything on the calling thread, unconditionally —
    /// mirrors dm-crypt's `samecpucrypt`. Useful for a reproducible
    /// single-threaded baseline, not normal use.
    #[arg(long, default_value_t = false)]
    pub pin_to_submission_thread: bool,
    /// Shell out to real `cryptsetup` (if present on PATH) to encrypt
    /// a small fixture with the same key/cipher and diff outputs — the
    /// project's core CI gate. Needs Linux + dm-crypt + loop devices
    /// plus root/CAP_SYS_ADMIN (see `specs/fips_check.md` Tier 4); on
    /// any other platform, or without cryptsetup/privilege available,
    /// the check is reported as skipped rather than failed. Only an
    /// actual ciphertext mismatch fails the run.
    #[arg(long, default_value_t = false)]
    pub dry_run_cryptsetup_compat: bool,
    /// Skip the statistical pass over the finished ciphertext. It
    /// re-reads the whole output, which for a large image takes about
    /// as long as encrypting it, and it is a sanity check (does the
    /// output look random?), not a security property: a correct
    /// cipher passes it with any key.
    #[arg(long, default_value_t = false)]
    pub no_entropy_check: bool,
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// Ciphertext container to decrypt — either one this tool produced,
    /// or any real headerless `plain` dm-crypt volume with a matching
    /// cipher spec and key.
    #[arg(long, value_hint = ValueHint::FilePath)]
    pub input: PathBuf,
    /// Destination for the recovered plaintext image.
    #[arg(long, value_hint = ValueHint::AnyPath)]
    pub output: PathBuf,
    /// Key material file (raw/hex/base64, see --key-format).
    #[arg(long, value_hint = ValueHint::FilePath)]
    pub key_file: PathBuf,
    #[arg(long, value_enum, default_value = "auto")]
    pub key_format: KeyFormatArg,
    #[arg(long, value_enum, default_value = "aes-xts-plain64")]
    pub cipher: CipherArg,
    #[arg(long)]
    pub key_size: Option<u16>,
    #[arg(long)]
    pub max_workers: Option<usize>,
    #[arg(long, default_value_t = DEFAULT_SMALL_FILE_THRESHOLD_BYTES)]
    pub small_file_threshold: u64,
    #[arg(long, default_value_t = false)]
    pub pin_to_submission_thread: bool,
    /// Length in bytes of the original plaintext. The output is cut to
    /// exactly this length, and sectors beyond it are not decrypted.
    ///
    /// A headerless volume does not record how long its content was,
    /// and `image encrypt` pads its output (`--align-block-size`,
    /// `--align-extra-block`), so without this the decrypted file is
    /// the plaintext followed by zero padding. `image encrypt` prints
    /// the value to pass here.
    #[arg(long)]
    pub plaintext_len: Option<u64>,
}

// --- Shared encrypt/decrypt preamble -----------------------------------
//
// The steps below are identical between `run_encrypt`/`run_decrypt`
// (spec/key resolution, engine construction, concurrency resolution,
// file open/create, sample-IV narration, dispatch+timing). What stays
// inline in each function is what actually differs: alignment/padding
// and ciphertext entropy scoring are encrypt-only, and the dispatch
// direction and progress label differ.

/// Steps 2-4 of both operations: resolve the cipher spec, load the key
/// file, and validate the key against the spec. Identical for
/// encrypt/decrypt because the key has to be valid before either
/// direction can proceed.
fn resolve_spec_and_key(
    cipher: CipherArg,
    key_size: Option<u16>,
    key_file: &Path,
    key_format: KeyFormatArg,
    reporter: &dyn Reporter,
) -> Result<(CipherSpec, zeroize::Zeroizing<Vec<u8>>), ExitCode> {
    let spec = resolve_cipher_spec(cipher, key_size).map_err(|e| {
        reporter.report(Event::Error {
            text: e.to_string(),
        });
        ExitCode::UnsupportedCipher
    })?;

    let key = load_key_file(key_file, key_format).map_err(|e| {
        reporter.report(Event::Error {
            text: e.to_string(),
        });
        ExitCode::Io
    })?;

    if let Err(e) = nocap_crypt_keymgmt::validate_key(&spec, &key) {
        reporter.report(Event::Error {
            text: e.to_string(),
        });
        return Err(ExitCode::KeyValidation);
    }

    Ok((spec, key))
}

/// The block-cipher/XTS narration block plus `Event::CipherSelected` —
/// identical in both operations, always fires right after the key is
/// confirmed valid.
fn narrate_cipher_intro(reporter: &dyn Reporter, spec: &CipherSpec) {
    if reporter.narrates() {
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::explain_block_cipher_basics().to_string(),
        });
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::explain_xts_tweakability().to_string(),
        });
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::xts_ascii_diagram().to_string(),
        });
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::explain_xts_malleability().to_string(),
        });
    }
    reporter.report(Event::CipherSelected {
        cipher: spec.as_str(),
        key_bits: spec.aes_bits.bits(),
    });
}

fn build_engine(
    spec: CipherSpec,
    key: &[u8],
    reporter: &dyn Reporter,
) -> Result<SectorEngine, ExitCode> {
    SectorEngine::new(spec, key).map_err(|e| {
        reporter.report(Event::Error {
            text: e.to_string(),
        });
        ExitCode::KeyValidation
    })
}

/// What a FIPS build does about work that would happen outside the FIPS
/// module (anything but AES-256-XTS with distinct key halves, or a
/// module whose self-tests did not leave it in FIPS mode):
///
/// - encrypting is refused, so a `-fips` binary never produces
///   ciphertext the module did not make;
/// - decrypting goes ahead with a warning, so existing images stay
///   readable.
///
/// When the module does the work, says which one, with the version
/// string an auditor would match against a certificate (a plain message
/// so it also shows in --governance).
#[cfg(feature = "aws-lc-fips")]
fn fips_gate(
    engine: &SectorEngine,
    spec: &CipherSpec,
    encrypting: bool,
    reporter: &dyn Reporter,
) -> Result<(), ExitCode> {
    use nocap_crypt_core::xts_awslc::{fips_mode, library_version};

    if engine.uses_aws_lc() && fips_mode() {
        reporter.report(Event::Message {
            text: format!("AES-XTS provider: {} (FIPS mode: on)", library_version()),
        });
        return Ok(());
    }

    let why = if !fips_mode() {
        format!("{} is not in FIPS mode", library_version())
    } else if spec.as_str() == "aes-xts-plain64" && spec.aes_bits.bits() == 256 {
        "the two halves of this XTS key are equal, which the FIPS module rejects".to_string()
    } else {
        format!(
            "{} with a {}-bit AES key is not provided by the FIPS module",
            spec.as_str(),
            spec.aes_bits.bits()
        )
    };
    const ADVICE: &str =
        "AES-256-XTS: --cipher aes-xts-plain64 --key-size 256 (both are the defaults)";

    if encrypting {
        reporter.report(Event::Error {
            text: format!(
                "this is a FIPS build and refuses to encrypt outside the FIPS module: {why}. \
                 Use {ADVICE}. A non-FIPS build of nocap-crypt accepts this mode."
            ),
        });
        return Err(ExitCode::UnsupportedCipher);
    }
    reporter.report(Event::Warning {
        text: format!(
            "decrypting outside the FIPS module: {why}. This run is not FIPS-approved \
             processing. For new images use {ADVICE}."
        ),
    });
    Ok(())
}

#[cfg(not(feature = "aws-lc-fips"))]
fn fips_gate(
    _engine: &SectorEngine,
    _spec: &CipherSpec,
    _encrypting: bool,
    _reporter: &dyn Reporter,
) -> Result<(), ExitCode> {
    Ok(())
}

fn stat_input_len(path: &Path, reporter: &dyn Reporter) -> Result<u64, ExitCode> {
    std::fs::metadata(path).map(|m| m.len()).map_err(|e| {
        reporter.report(Event::Error {
            text: format!("stat {}: {e}", path.display()),
        });
        ExitCode::Io
    })
}

/// `(blockcount + align_extra_block) * align_block_size`, checked:
/// `align_block_size == 0` would otherwise divide-by-zero panic on the
/// `div_ceil` below, and an oversized `--align-block-size` combined
/// with `--align-extra-block` can overflow `u64` — which release
/// builds (no `overflow-checks`) silently wrap instead of panicking
/// on, producing a truncated `output_size` and a shorter-than-claimed
/// ciphertext file with `ExitCode::Success` still reported. Both are
/// real, user-reachable CLI inputs, not internal invariants, so they
/// get a clean `ExitCode::InvalidArgs` instead.
fn aligned_output_size(
    input_len: u64,
    align_block_size: u64,
    align_extra_block: u64,
    reporter: &dyn Reporter,
) -> Result<u64, ExitCode> {
    if align_block_size == 0 {
        reporter.report(Event::Error {
            text: "--align-block-size must be nonzero".to_string(),
        });
        return Err(ExitCode::InvalidArgs);
    }
    let blockcount = input_len.div_ceil(align_block_size);
    blockcount
        .checked_add(align_extra_block)
        .and_then(|blocks| blocks.checked_mul(align_block_size))
        .ok_or_else(|| {
            reporter.report(Event::Error {
                text: "--align-block-size/--align-extra-block combination overflows".to_string(),
            });
            ExitCode::InvalidArgs
        })
}

/// System info + concurrency resolution + `Event::ConcurrencyInfo` —
/// identical shape in both operations, kept as a free function over
/// primitive params since `EncryptArgs`/`DecryptArgs` don't share a type.
fn resolve_and_report_concurrency(
    input_len: u64,
    small_file_threshold: u64,
    pin_to_submission_thread: bool,
    max_workers: Option<usize>,
    reporter: &dyn Reporter,
) -> (DispatchInfo, Concurrency) {
    let sys_info = compute_system_info();
    let concurrency = resolve_concurrency(
        input_len,
        small_file_threshold,
        pin_to_submission_thread,
        max_workers,
    );
    reporter.report(Event::ConcurrencyInfo {
        effective_cores: sys_info.effective_cores,
        chunk_sectors: sys_info.chunk_sectors,
        concurrency: format!("{concurrency:?}"),
    });
    (sys_info, concurrency)
}

fn open_input_file(path: &Path, reporter: &dyn Reporter) -> Result<SectorFile, ExitCode> {
    SectorFile::open_read(path).map_err(|e| {
        reporter.report(Event::Error {
            text: format!("opening {}: {e}", path.display()),
        });
        ExitCode::Io
    })
}

/// Where an operation writes while it runs. The output only appears
/// under its real name once the run has fully succeeded: it is written
/// to a sibling `<name>.nocap-partial`, flushed, and renamed into
/// place. A run that fails, or is killed, never leaves a file with the
/// final name that a later pipeline step could mistake for a complete
/// image — and an existing output is left untouched until the new one
/// is ready.
///
/// Anything that is not a plain file (a block device, a FIFO, a
/// symlink) is written in place: renaming over it would replace the
/// device node or the link itself.
struct StagedOutput {
    final_path: PathBuf,
    work_path: PathBuf,
    committed: bool,
}

impl StagedOutput {
    fn new(final_path: &Path) -> Self {
        let in_place = std::fs::symlink_metadata(final_path)
            .map(|m| !m.file_type().is_file())
            .unwrap_or(false);
        let work_path = if in_place {
            final_path.to_path_buf()
        } else {
            let mut name = final_path
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_default();
            name.push(".nocap-partial");
            final_path.with_file_name(name)
        };
        Self {
            final_path: final_path.to_path_buf(),
            work_path,
            committed: false,
        }
    }

    fn work_path(&self) -> &Path {
        &self.work_path
    }

    fn staged(&self) -> bool {
        self.work_path != self.final_path
    }

    /// Flush `file`, close it, and give the output its real name.
    /// Takes the handle by value because Windows will not rename a
    /// file that is still open.
    fn commit(mut self, file: SectorFile, reporter: &dyn Reporter) -> Result<(), ExitCode> {
        let result = file.sync_all().and_then(|()| {
            drop(file);
            if self.staged() {
                std::fs::rename(&self.work_path, &self.final_path)
            } else {
                Ok(())
            }
        });
        match result {
            Ok(()) => {
                self.committed = true;
                Ok(())
            }
            Err(e) => {
                reporter.report(Event::Error {
                    text: format!("finalizing {}: {e}", self.final_path.display()),
                });
                Err(ExitCode::Io)
            }
        }
    }
}

impl Drop for StagedOutput {
    fn drop(&mut self) {
        if !self.committed && self.staged() {
            let _ = std::fs::remove_file(&self.work_path);
        }
    }
}

/// Below this, ciphertext of a reasonable size does not look random.
/// Real AES output over 64 KiB or more measures above 7.99.
const ENTROPY_WARN_BITS_PER_BYTE: f64 = 7.9;
/// Shannon entropy of a short sample is biased low, so small outputs
/// are measured and reported but never warned about.
const ENTROPY_WARN_MIN_BYTES: u64 = 64 * 1024;

fn open_output_file(
    path: &Path,
    size: u64,
    reporter: &dyn Reporter,
) -> Result<SectorFile, ExitCode> {
    create_sparse_output(path, size).map_err(|e| {
        reporter.report(Event::Error {
            text: format!("creating {}: {e}", path.display()),
        });
        ExitCode::Io
    })
}

fn narrate_sample_iv_if_applicable(reporter: &dyn Reporter, input_len: u64) {
    if reporter.narrates() && input_len > 0 {
        let sample_iv = plain64_iv(0);
        reporter.report(Event::Narration {
            text: format!(
                "{}\n  {}\n  {}",
                nocap_crypt_ui::explain_plain64_tweak_is_not_secret(),
                nocap_crypt_ui::explain_iv_derivation(0, &sample_iv),
                nocap_crypt_ui::narration_sample_note()
            ),
        });
    }
}

/// Dispatch the actual transfer and report its `Event::PhaseTiming` —
/// same shape for both operations, differing only in direction,
/// label, and which byte count the throughput number is computed
/// from (`progress_total_bytes`: `output_size` for encrypt so the
/// alignment padding counts as real work, `input_len` for decrypt).
fn transfer_and_report_timing(
    reporter: &dyn Reporter,
    job: TransferJob,
    phase: &str,
    context: String,
    show_progress: bool,
    no_color: bool,
) -> Result<(), ExitCode> {
    let start = Instant::now();
    let progress_total_bytes = job.progress_total_bytes;
    let result = dispatch_with_progress(reporter, job, context, show_progress, no_color);
    if let Err(e) = result {
        reporter.report(Event::Error {
            text: e.to_string(),
        });
        return Err(ExitCode::Io);
    }
    let elapsed = start.elapsed();
    let mb = progress_total_bytes as f64 / (1024.0 * 1024.0);
    reporter.report(Event::PhaseTiming {
        phase: phase.to_string(),
        duration_ms: (elapsed.as_secs_f64() * 1000.0) as u64,
        throughput_mb_s: Some(mb / elapsed.as_secs_f64().max(1e-9)),
    });
    Ok(())
}

// --- Encrypt/decrypt entry points ---------------------------------------

pub fn run_encrypt(
    args: &EncryptArgs,
    reporter: &dyn Reporter,
    show_progress: bool,
    no_color: bool,
) -> ExitCode {
    match run_encrypt_impl(args, reporter, show_progress, no_color) {
        Ok(code) | Err(code) => code,
    }
}

fn run_encrypt_impl(
    args: &EncryptArgs,
    reporter: &dyn Reporter,
    show_progress: bool,
    no_color: bool,
) -> Result<ExitCode, ExitCode> {
    if let Some(banner) = reporter.boot_banner() {
        reporter.report(Event::Banner {
            text: banner.to_string(),
        });
    }

    let (spec, key) = resolve_spec_and_key(
        args.cipher,
        args.key_size,
        &args.key_file,
        args.key_format,
        reporter,
    )?;
    narrate_cipher_intro(reporter, &spec);

    if reporter.narrates() {
        reporter.report(Event::Narration {
            text: format!(
                "key fingerprint: {}",
                nocap_crypt_keymgmt::fingerprint(&key)
            ),
        });
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::explain_headerless_plain_reference().to_string(),
        });
    }
    let hw = nocap_crypt_sysinfo::detect_hw_accel();
    #[allow(unused_mut)]
    let mut hw_description = hw.active_path_description.clone();
    // sysinfo describes the Rust AES code. Where that runs in software
    // (64-bit ARM), a build with AWS-LC still does AES-256-XTS with the
    // CPU's AES instructions; say so rather than report "software".
    #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
    if !hw.crypto_backend_uses_hardware && hw.cpu_supports_aes_extensions {
        hw_description = format!(
            "AES-256-XTS: AWS-LC, using the CPU's AES instructions; other modes: {hw_description}"
        );
    }
    reporter.report(Event::HardwareAccelPath {
        description: hw_description,
    });

    let engine = build_engine(spec, &key, reporter)?;
    fips_gate(&engine, &spec, true, reporter)?;
    let input_len = stat_input_len(&args.input, reporter)?;

    let output_size = aligned_output_size(
        input_len,
        args.align_block_size,
        args.align_extra_block,
        reporter,
    )?;
    reporter.report(Event::AlignmentStatus {
        path: args.output.display().to_string(),
        aligned: true,
        required_alignment: args.align_block_size,
    });
    if output_size != input_len {
        // The volume is headerless, so nothing in it records where the
        // content ends; say it here, where it can still be written down.
        reporter.report(Event::Message {
            text: format!(
                "padding: {input_len} plaintext bytes -> {output_size} ciphertext bytes \
                 (decrypt with --plaintext-len {input_len} to get the exact input back)"
            ),
        });
    }
    if reporter.narrates() {
        reporter.report(Event::Narration {
            text: nocap_crypt_ui::explain_alignment_context().to_string(),
        });
    }

    let (sys_info, concurrency) = resolve_and_report_concurrency(
        input_len,
        args.small_file_threshold,
        args.pin_to_submission_thread,
        args.max_workers,
        reporter,
    );

    let input_file = open_input_file(&args.input, reporter)?;
    // Declared before the file handle so that, on an early return, the
    // handle is closed first and the partial file can then be removed.
    let staged = StagedOutput::new(&args.output);
    let output_file = open_output_file(staged.work_path(), output_size, reporter)?;

    narrate_sample_iv_if_applicable(reporter, input_len);

    // Ranges must cover `output_size`, not `input_len`: the alignment
    // padding region (`input_len..output_size`) needs to actually be
    // encrypted too, not left as raw zero bytes from
    // `create_sparse_output`'s sparse hole. `real_data_len` below
    // stays `input_len` so `process_ranges` still only *reads* real
    // input bytes — the padding sectors get zero-filled buffers that
    // are then genuinely encrypted, same as any other all-zero
    // plaintext sector.
    let ranges = chunk_ranges(output_size, sys_info.chunk_sectors);
    transfer_and_report_timing(
        reporter,
        TransferJob {
            input_file: &input_file,
            output_file: &output_file,
            engine: &engine,
            ranges: &ranges,
            real_data_len: input_len,
            progress_total_bytes: output_size,
            concurrency,
            encrypt: true,
        },
        "encrypt",
        progress_context(
            reporter,
            "encrypt",
            &spec,
            concurrency,
            sys_info.chunk_sectors,
            Some(&hw.active_path_description),
        ),
        show_progress,
        no_color,
    )?;

    if args.no_entropy_check {
        reporter.report(Event::Message {
            text: "entropy check: skipped (--no-entropy-check)".to_string(),
        });
    } else if input_len > 0 {
        // Streamed in fixed windows over the real-data prefix
        // (`input_len`, not the alignment padding): reading the whole
        // ciphertext into memory here scaled RAM with image size, which
        // is what gets a CI pod with a memory limit OOM-killed.
        let scored = std::fs::File::open(staged.work_path()).and_then(|f| {
            use std::io::Read;
            nocap_crypt_entropy::analyze_stream(f.take(input_len), ENTROPY_WINDOW_BYTES)
        });
        match scored {
            Ok(report) => {
                let bits_per_byte = report.overall_shannon_bits_per_byte;
                reporter.report(Event::EntropyScore {
                    bits_per_byte,
                    chi_square_uniform_95: report.is_uniform(1.645),
                });
                if input_len >= ENTROPY_WARN_MIN_BYTES && bits_per_byte < ENTROPY_WARN_BITS_PER_BYTE
                {
                    reporter.report(Event::Warning {
                        text: format!(
                            "ciphertext entropy is {bits_per_byte:.4} bits/byte, below the \
                             {ENTROPY_WARN_BITS_PER_BYTE} expected of encrypted data; check the output"
                        ),
                    });
                }
                if reporter.narrates() {
                    reporter.report(Event::Narration {
                        text: nocap_crypt_ui::explain_entropy_result_ciphertext(bits_per_byte),
                    });
                }
            }
            Err(e) => reporter.report(Event::Warning {
                text: format!("entropy check could not read the output back: {e}"),
            }),
        }
    }

    if args.dry_run_cryptsetup_compat {
        let outcome = cryptsetup_compat::run(spec, &key);
        reporter.report(Event::Message {
            text: outcome.message(),
        });
        if outcome.is_failure() {
            return Ok(ExitCode::LuksCompat);
        }
    }

    staged.commit(output_file, reporter)?;
    Ok(ExitCode::Success)
}

pub fn run_decrypt(
    args: &DecryptArgs,
    reporter: &dyn Reporter,
    show_progress: bool,
    no_color: bool,
) -> ExitCode {
    match run_decrypt_impl(args, reporter, show_progress, no_color) {
        Ok(code) | Err(code) => code,
    }
}

fn run_decrypt_impl(
    args: &DecryptArgs,
    reporter: &dyn Reporter,
    show_progress: bool,
    no_color: bool,
) -> Result<ExitCode, ExitCode> {
    if let Some(banner) = reporter.boot_banner() {
        reporter.report(Event::Banner {
            text: banner.to_string(),
        });
    }

    let (spec, key) = resolve_spec_and_key(
        args.cipher,
        args.key_size,
        &args.key_file,
        args.key_format,
        reporter,
    )?;
    narrate_cipher_intro(reporter, &spec);

    let engine = build_engine(spec, &key, reporter)?;
    fips_gate(&engine, &spec, false, reporter)?;
    let input_len = stat_input_len(&args.input, reporter)?;

    let (sys_info, concurrency) = resolve_and_report_concurrency(
        input_len,
        args.small_file_threshold,
        args.pin_to_submission_thread,
        args.max_workers,
        reporter,
    );

    // How much plaintext to produce: all of it, unless the caller
    // knows the original was shorter than the (padded) ciphertext.
    let wanted_len = match args.plaintext_len {
        Some(len) if len > input_len => {
            reporter.report(Event::Error {
                text: format!(
                    "--plaintext-len {len} is longer than the ciphertext ({input_len} bytes)"
                ),
            });
            return Err(ExitCode::InvalidArgs);
        }
        Some(len) => len,
        None => input_len,
    };
    // A sector is decrypted whole or not at all, so the transfer
    // covers `wanted_len` rounded up to a sector; the output is cut
    // back to `wanted_len` afterwards.
    let sector = nocap_crypt_core::SECTOR_SIZE as u64;
    let transfer_len = wanted_len.div_ceil(sector) * sector;

    let input_file = open_input_file(&args.input, reporter)?;
    let staged = StagedOutput::new(&args.output);
    let output_file = open_output_file(staged.work_path(), transfer_len, reporter)?;

    narrate_sample_iv_if_applicable(reporter, input_len);

    // `real_data_len` stays the ciphertext's own length: it only clamps
    // reads, and the last wanted sector must be read in full.
    let ranges = chunk_ranges(wanted_len, sys_info.chunk_sectors);
    transfer_and_report_timing(
        reporter,
        TransferJob {
            input_file: &input_file,
            output_file: &output_file,
            engine: &engine,
            ranges: &ranges,
            real_data_len: input_len,
            progress_total_bytes: transfer_len,
            concurrency,
            encrypt: false,
        },
        "decrypt",
        progress_context(
            reporter,
            "decrypt",
            &spec,
            concurrency,
            sys_info.chunk_sectors,
            None,
        ),
        show_progress,
        no_color,
    )?;

    if wanted_len != transfer_len {
        if let Err(e) = output_file.set_len(wanted_len) {
            reporter.report(Event::Error {
                text: format!("truncating {}: {e}", args.output.display()),
            });
            return Err(ExitCode::Io);
        }
    }

    staged.commit(output_file, reporter)?;
    Ok(ExitCode::Success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nocap_crypt_ui::Silent;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "nocap-crypt-cli-image-test-{}-{}",
            std::process::id(),
            name
        ))
    }

    /// Regression test: `--align-block-size`/`--align-extra-block`'s
    /// padding region must actually be dispatched to the cipher, not
    /// left as `create_sparse_output`'s raw zero-initialized sparse
    /// hole in ciphertext this tool claims is fully encrypted.
    #[test]
    fn alignment_padding_region_is_actually_encrypted_not_left_as_raw_zeros() {
        let input_path = temp_path("plain.img");
        let output_path = temp_path("cipher.img");
        let key_path = temp_path("key.bin");

        let plaintext: Vec<u8> = (0..4096u32).map(|i| (i % 256) as u8).collect();
        std::fs::write(&input_path, &plaintext).unwrap();
        let key: Vec<u8> = (0..64).map(|i| i as u8).collect();
        std::fs::write(&key_path, &key).unwrap();

        let args = EncryptArgs {
            input: input_path.clone(),
            output: output_path.clone(),
            key_file: key_path.clone(),
            key_format: KeyFormatArg::Raw,
            cipher: CipherArg::AesXtsPlain64,
            key_size: None,
            align_block_size: 4096,
            align_extra_block: 1,
            max_workers: None,
            small_file_threshold: DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
            pin_to_submission_thread: true,
            dry_run_cryptsetup_compat: false,
            no_entropy_check: false,
        };

        let exit = run_encrypt(&args, &Silent, false, true);
        assert_eq!(exit, ExitCode::Success);

        let ciphertext = std::fs::read(&output_path).unwrap();
        // 4096-byte input, align_block_size=4096, align_extra_block=1
        // -> output_size = (1 + 1) * 4096 = 8192.
        assert_eq!(ciphertext.len(), 8192);

        let padding_region = &ciphertext[4096..8192];
        assert!(
            padding_region.iter().any(|&b| b != 0),
            "padding region is all-zero — it was never actually encrypted"
        );

        // The real-data region must still decrypt back correctly —
        // this bug fix must not have broken the part that already
        // worked.
        let decrypted_path = temp_path("roundtrip.img");
        let decrypt_args = DecryptArgs {
            input: output_path.clone(),
            output: decrypted_path.clone(),
            key_file: key_path.clone(),
            key_format: KeyFormatArg::Raw,
            cipher: CipherArg::AesXtsPlain64,
            key_size: None,
            max_workers: None,
            small_file_threshold: DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
            pin_to_submission_thread: true,
            plaintext_len: None,
        };
        let exit = run_decrypt(&decrypt_args, &Silent, false, true);
        assert_eq!(exit, ExitCode::Success);
        let recovered = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(&recovered[..4096], plaintext.as_slice());

        for p in [input_path, output_path, key_path, decrypted_path] {
            std::fs::remove_file(p).ok();
        }
    }

    fn round_trip(plaintext: &[u8], plaintext_len: Option<u64>, tag: &str) -> (ExitCode, Vec<u8>) {
        let input_path = temp_path(&format!("{tag}-plain.img"));
        let cipher_path = temp_path(&format!("{tag}-cipher.img"));
        let output_path = temp_path(&format!("{tag}-out.img"));
        let key_path = temp_path(&format!("{tag}-key.bin"));
        std::fs::write(&input_path, plaintext).unwrap();
        std::fs::write(&key_path, (0..64).map(|i| i as u8).collect::<Vec<u8>>()).unwrap();

        let exit = run_encrypt(
            &EncryptArgs {
                input: input_path.clone(),
                output: cipher_path.clone(),
                key_file: key_path.clone(),
                key_format: KeyFormatArg::Raw,
                cipher: CipherArg::AesXtsPlain64,
                key_size: None,
                align_block_size: 4096,
                align_extra_block: 1,
                max_workers: None,
                small_file_threshold: 0,
                pin_to_submission_thread: false,
                dry_run_cryptsetup_compat: false,
                no_entropy_check: false,
            },
            &Silent,
            false,
            true,
        );
        assert_eq!(exit, ExitCode::Success);

        let exit = run_decrypt(
            &DecryptArgs {
                input: cipher_path.clone(),
                output: output_path.clone(),
                key_file: key_path.clone(),
                key_format: KeyFormatArg::Raw,
                cipher: CipherArg::AesXtsPlain64,
                key_size: None,
                max_workers: None,
                small_file_threshold: 0,
                pin_to_submission_thread: false,
                plaintext_len,
            },
            &Silent,
            false,
            true,
        );
        let recovered = std::fs::read(&output_path).unwrap_or_default();
        for p in [input_path, cipher_path, output_path, key_path] {
            std::fs::remove_file(p).ok();
        }
        (exit, recovered)
    }

    /// Encrypt pads its output, and a headerless volume can't say
    /// where the content ended; `--plaintext-len` is what makes
    /// decrypt the exact inverse. Lengths cover: mid-sector, exactly
    /// one sector, exactly one alignment block, and several chunks.
    #[test]
    fn plaintext_len_makes_decrypt_the_exact_inverse_of_encrypt() {
        for len in [1usize, 511, 512, 4096, 4097, 300_000] {
            let plaintext: Vec<u8> = (0..len as u32).map(|i| (i % 251) as u8).collect();
            let (exit, recovered) =
                round_trip(&plaintext, Some(len as u64), &format!("exact-{len}"));
            assert_eq!(exit, ExitCode::Success, "len={len}");
            assert_eq!(recovered, plaintext, "len={len}");
        }
    }

    #[test]
    fn without_plaintext_len_decrypt_returns_the_padded_length() {
        let plaintext = vec![7u8; 5000];
        let (exit, recovered) = round_trip(&plaintext, None, "padded");
        assert_eq!(exit, ExitCode::Success);
        // ceil(5000 / 4096) + 1 extra block = 3 blocks.
        assert_eq!(recovered.len(), 3 * 4096);
        assert_eq!(&recovered[..5000], plaintext.as_slice());
        assert!(recovered[5000..].iter().all(|&b| b == 0));
    }

    #[test]
    fn plaintext_len_beyond_the_ciphertext_is_rejected() {
        let (exit, _) = round_trip(&[1u8; 100], Some(1_000_000), "toolong");
        assert_eq!(exit, ExitCode::InvalidArgs);
    }

    struct RecordingReporter {
        events: std::sync::Mutex<Vec<Event>>,
    }

    impl Reporter for RecordingReporter {
        fn report(&self, event: Event) {
            self.events.lock().unwrap().push(event);
        }
    }

    /// `--dry-run-cryptsetup-compat` must never fail the encrypt op just
    /// because the check itself couldn't run (no cryptsetup, wrong
    /// platform, no privilege) — only an actual ciphertext mismatch
    /// should. This dev/CI machine (Windows) always takes the
    /// `UnsupportedPlatform` branch of `cryptsetup_compat::run`, so this
    /// exercises that path end-to-end through the real CLI wiring.
    #[test]
    fn dry_run_cryptsetup_compat_reports_a_message_and_does_not_fail_the_encrypt() {
        let input_path = temp_path("compat-plain.img");
        let output_path = temp_path("compat-cipher.img");
        let key_path = temp_path("compat-key.bin");

        let plaintext: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        std::fs::write(&input_path, &plaintext).unwrap();
        let key: Vec<u8> = (0..64).map(|i| i as u8).collect();
        std::fs::write(&key_path, &key).unwrap();

        let args = EncryptArgs {
            input: input_path.clone(),
            output: output_path.clone(),
            key_file: key_path.clone(),
            key_format: KeyFormatArg::Raw,
            cipher: CipherArg::AesXtsPlain64,
            key_size: None,
            align_block_size: 4096,
            align_extra_block: 1,
            max_workers: None,
            small_file_threshold: DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
            pin_to_submission_thread: true,
            dry_run_cryptsetup_compat: true,
            no_entropy_check: false,
        };

        let reporter = RecordingReporter {
            events: std::sync::Mutex::new(Vec::new()),
        };
        let exit = run_encrypt(&args, &reporter, false, true);
        assert_eq!(exit, ExitCode::Success);

        let events = reporter.events.lock().unwrap();
        let found = events.iter().any(
            |e| matches!(e, Event::Message { text } if text.contains("dry-run-cryptsetup-compat")),
        );
        assert!(
            found,
            "expected a --dry-run-cryptsetup-compat message event, got: {events:?}"
        );

        for p in [input_path, output_path, key_path] {
            std::fs::remove_file(p).ok();
        }
    }

    struct Recorder(std::sync::Mutex<Vec<Event>>);

    impl Reporter for Recorder {
        fn report(&self, event: Event) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn encrypt_args(input: &Path, output: &Path, key: &Path) -> EncryptArgs {
        EncryptArgs {
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            key_file: key.to_path_buf(),
            key_format: KeyFormatArg::Raw,
            cipher: CipherArg::AesXtsPlain64,
            key_size: None,
            align_block_size: 4096,
            align_extra_block: 0,
            max_workers: None,
            small_file_threshold: DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
            pin_to_submission_thread: true,
            dry_run_cryptsetup_compat: false,
            no_entropy_check: false,
        }
    }

    /// FIPS build only: what happens to each mode the module does not
    /// provide. Encrypting is refused, decrypting warns and goes on.
    #[cfg(feature = "aws-lc-fips")]
    #[test]
    fn a_fips_build_only_encrypts_inside_the_module_and_warns_on_decrypt() {
        use nocap_crypt_core::{AesKeyBits, CipherMode};

        fn key(len: usize) -> Vec<u8> {
            (0..len as u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect()
        }
        fn gate(spec: CipherSpec, encrypting: bool) -> (Result<(), ExitCode>, Vec<Event>) {
            let engine = SectorEngine::new(spec, &key(spec.required_key_bytes())).unwrap();
            let rec = Recorder(std::sync::Mutex::new(Vec::new()));
            let result = fips_gate(&engine, &spec, encrypting, &rec);
            (result, rec.0.into_inner().unwrap())
        }
        let spec = |mode, aes_bits| CipherSpec { mode, aes_bits };

        // AES-256-XTS: inside the module, both directions, and it says so.
        for encrypting in [true, false] {
            let (result, events) = gate(
                spec(CipherMode::XtsPlain64, AesKeyBits::Bits256),
                encrypting,
            );
            assert_eq!(result, Ok(()));
            assert!(events
                .iter()
                .any(|e| matches!(e, Event::Message { text } if text.contains("FIPS mode: on"))));
            assert!(!events.iter().any(|e| matches!(e, Event::Warning { .. })));
        }

        for outside in [
            spec(CipherMode::XtsPlain64, AesKeyBits::Bits128),
            spec(CipherMode::CbcEssivSha256, AesKeyBits::Bits256),
        ] {
            // Encrypt: refused with the cipher exit code, and never
            // claims FIPS mode.
            let (result, events) = gate(outside, true);
            assert_eq!(result, Err(ExitCode::UnsupportedCipher));
            assert!(events.iter().any(
                |e| matches!(e, Event::Error { text } if text.contains("refuses to encrypt") && text.contains("AES-256-XTS"))
            ));
            assert!(!events
                .iter()
                .any(|e| matches!(e, Event::Message { text } if text.contains("FIPS mode"))));

            // Decrypt: allowed, with a warning that recommends AES-256-XTS.
            let (result, events) = gate(outside, false);
            assert_eq!(result, Ok(()));
            assert!(events.iter().any(
                |e| matches!(e, Event::Warning { text } if text.contains("not FIPS-approved") && text.contains("AES-256-XTS"))
            ));
            assert!(!events
                .iter()
                .any(|e| matches!(e, Event::Message { text } if text.contains("FIPS mode"))));
        }
    }

    fn partial_of(path: &Path) -> PathBuf {
        let mut name = path.file_name().unwrap().to_os_string();
        name.push(".nocap-partial");
        path.with_file_name(name)
    }

    #[test]
    fn an_abandoned_staged_output_is_removed_and_the_old_file_is_untouched() {
        let final_path = temp_path("staged-abandon.img");
        std::fs::write(&final_path, b"previous good image").unwrap();
        {
            let staged = StagedOutput::new(&final_path);
            assert_eq!(staged.work_path(), partial_of(&final_path));
            std::fs::write(staged.work_path(), b"half written").unwrap();
            // Dropped without commit: what a failed run does.
        }
        assert!(!partial_of(&final_path).exists());
        assert_eq!(std::fs::read(&final_path).unwrap(), b"previous good image");
        let _ = std::fs::remove_file(&final_path);
    }

    #[test]
    fn a_committed_staged_output_replaces_the_old_file() {
        let final_path = temp_path("staged-commit.img");
        std::fs::write(&final_path, b"previous good image").unwrap();
        let staged = StagedOutput::new(&final_path);
        let file = create_sparse_output(staged.work_path(), 0).unwrap();
        file.write_at_exact(0, &[7u8; 512]).unwrap();
        staged.commit(file, &Silent).unwrap();
        assert!(!partial_of(&final_path).exists());
        assert_eq!(std::fs::read(&final_path).unwrap(), vec![7u8; 512]);
        let _ = std::fs::remove_file(&final_path);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_output_is_written_in_place() {
        let target = temp_path("staged-link-target.img");
        let link = temp_path("staged-link.img");
        std::fs::write(&target, b"x").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let staged = StagedOutput::new(&link);
        assert_eq!(staged.work_path(), link);
        drop(staged);
        assert!(
            target.exists(),
            "an in-place output is never deleted on failure"
        );
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn encrypt_leaves_only_the_final_file_and_can_skip_the_entropy_pass() {
        let input = temp_path("flag-plain.img");
        let output = temp_path("flag-cipher.img");
        let key_path = temp_path("flag-key.bin");
        std::fs::write(&input, vec![0x5au8; 128 * 1024]).unwrap();
        let key: Vec<u8> = (0..64).map(|i| (i * 7 + 3) as u8).collect();
        std::fs::write(&key_path, &key).unwrap();

        let scored = |events: &[Event]| {
            events
                .iter()
                .any(|e| matches!(e, Event::EntropyScore { .. }))
        };

        let with_check = Recorder(Default::default());
        let args = encrypt_args(&input, &output, &key_path);
        assert_eq!(
            run_encrypt(&args, &with_check, false, true),
            ExitCode::Success
        );
        assert!(scored(&with_check.0.lock().unwrap()));
        assert!(output.exists() && !partial_of(&output).exists());
        let first = std::fs::read(&output).unwrap();

        let without_check = Recorder(Default::default());
        let args = EncryptArgs {
            no_entropy_check: true,
            ..encrypt_args(&input, &output, &key_path)
        };
        assert_eq!(
            run_encrypt(&args, &without_check, false, true),
            ExitCode::Success
        );
        let events = without_check.0.lock().unwrap();
        assert!(!scored(&events));
        assert!(events
            .iter()
            .any(|e| matches!(e, Event::Message { text } if text.contains("--no-entropy-check"))));
        assert!(!events.iter().any(|e| matches!(e, Event::Warning { .. })));
        // Skipping the check must not change what is written.
        assert_eq!(std::fs::read(&output).unwrap(), first);

        for p in [&input, &output, &key_path] {
            let _ = std::fs::remove_file(p);
        }
    }
}
