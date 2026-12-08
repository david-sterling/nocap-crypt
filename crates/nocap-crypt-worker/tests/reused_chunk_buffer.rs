//! The worker reuses one buffer per thread across chunks, and hands it
//! straight to `O_DIRECT` when it can. Both are invisible if they work
//! and corrupt data if they don't: bytes left over from the previous
//! chunk must never end up in the zero padding of a later one.
//!
//! Lives here, not in the unit tests, for `CARGO_TARGET_TMPDIR`: the
//! system temp dir is usually tmpfs, where `O_DIRECT` is refused and
//! the direct path would never run.

use std::path::PathBuf;

use nocap_crypt_blockio::{create_sparse_output, SectorFile};
use nocap_crypt_core::{CipherSpec, SectorEngine, SECTOR_SIZE};
use nocap_crypt_worker::{chunk_ranges, process_ranges, Concurrency};

fn work_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every chunk on one thread, so each chunk after the first starts
/// with the previous chunk's bytes in the buffer.
fn encrypt_via_worker(
    name: &str,
    plaintext: &[u8],
    output_len: u64,
    chunk_sectors: u64,
    concurrency: Concurrency,
) -> Vec<u8> {
    let dir = work_dir(name);
    let in_path = dir.join("plain.bin");
    let out_path = dir.join("cipher.bin");
    std::fs::write(&in_path, plaintext).unwrap();

    let key: Vec<u8> = (0..64).map(|i| (i * 5 + 1) as u8).collect();
    let engine = SectorEngine::new(CipherSpec::parse("aes-xts-plain64").unwrap(), &key).unwrap();
    let input = SectorFile::open_read(&in_path).unwrap();
    let output = create_sparse_output(&out_path, output_len).unwrap();
    let ranges = chunk_ranges(output_len, chunk_sectors);
    process_ranges(
        &input,
        &output,
        &engine,
        &ranges,
        plaintext.len() as u64,
        concurrency,
        true,
        None,
    )
    .unwrap();
    drop(output);

    let ciphertext = std::fs::read(&out_path).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    ciphertext
}

/// The same result computed in memory, with no file layer and no reuse.
fn encrypt_in_memory(plaintext: &[u8], output_len: u64) -> Vec<u8> {
    let key: Vec<u8> = (0..64).map(|i| (i * 5 + 1) as u8).collect();
    let engine = SectorEngine::new(CipherSpec::parse("aes-xts-plain64").unwrap(), &key).unwrap();
    let mut buf = vec![0u8; output_len as usize];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    engine.encrypt_range(0, &mut buf);
    buf
}

#[test]
fn stale_bytes_never_reach_the_padding_of_a_later_chunk() {
    // 0xFF everywhere, so anything left in the buffer is as unlike
    // zero padding as it can be. Ends mid-sector, then 16 KiB of
    // alignment padding that exists only in the output.
    let plaintext = vec![0xFFu8; SECTOR_SIZE * 96 + 300];
    let output_len = (SECTOR_SIZE * 96 + SECTOR_SIZE + 16 * 1024) as u64;
    let expected = encrypt_in_memory(&plaintext, output_len);

    // 8 sectors = 4096 bytes: eligible for the direct path.
    // 3 sectors = 1536 bytes: never eligible, always the bounce path.
    for chunk_sectors in [8, 3, 256] {
        for (label, concurrency) in [
            ("sync", Concurrency::Synchronous),
            ("pool", Concurrency::Fixed(4)),
        ] {
            let got = encrypt_via_worker(
                &format!("stale-{chunk_sectors}-{label}"),
                &plaintext,
                output_len,
                chunk_sectors,
                concurrency,
            );
            assert!(
                got == expected,
                "ciphertext differs at chunk_sectors={chunk_sectors}, {label}"
            );
        }
    }
}

#[test]
fn a_smaller_chunk_after_a_larger_one_uses_only_its_own_bytes() {
    // 256-sector chunks with a 5-sector tail: the last chunk is far
    // smaller than the buffer the thread already holds.
    let plaintext: Vec<u8> = (0..SECTOR_SIZE * (256 * 2 + 5))
        .map(|i| (i % 253) as u8)
        .collect();
    let output_len = plaintext.len() as u64;
    let expected = encrypt_in_memory(&plaintext, output_len);
    let got = encrypt_via_worker(
        "shrinking",
        &plaintext,
        output_len,
        256,
        Concurrency::Synchronous,
    );
    assert!(got == expected);
}
