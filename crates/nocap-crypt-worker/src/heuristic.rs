//! System introspection: cores (cgroup-aware), disk type, and the
//! fixed chunk-dispatch size. `DispatchInfo`/`compute()` are purely
//! informational (verbose/didactic output, explicit-override/
//! small-file-bypass decisions callers make themselves) — as of the
//! dm-crypt-modeled concurrency redesign (see `concurrency.rs`), they
//! no longer pick a worker count. `effective_core_count()` on its own
//! is the exception: `nocap-crypt-cli`'s `run()` calls it once at
//! startup to size rayon's global pool (see that call site), so the
//! `Concurrency::GlobalPool` default actually binds to the cgroup CPU
//! quota rather than the host's raw core count.

use std::path::Path;

use crate::cgroup::effective_quota_cores;
use crate::diskinfo::{disk_type_for_path, DiskType};

/// I/O/chunk-dispatch size in bytes — a throughput choice, deliberately
/// a separate constant from the 512-byte `plain64` IV sector size
/// (`nocap_crypt_core::SECTOR_SIZE`) even though both are powers of two.
/// Never derive one from the other. Private: callers only ever need
/// the derived `DispatchInfo::chunk_sectors`, never this raw byte count.
///
/// Each chunk costs one buffer allocation, one read and one write, so
/// a small chunk is paid for in syscalls rather than in AES. Measured
/// with `bench` on NVMe with O_DIRECT active, 256 MiB, 12 workers:
/// 4 KiB chunks gave ~305 MB/s, 128 KiB ~500 MB/s, 1 MiB ~335 MB/s;
/// on tmpfs the size made no measurable difference. 128 KiB is also a
/// multiple of the 4096-byte O_DIRECT alignment, so only an image's
/// final short range ever takes `SectorFile::write_at`'s unaligned
/// path. Re-run `bench --chunk-sectors` before changing it.
const CHUNK_DISPATCH_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchInfo {
    pub effective_cores: usize,
    pub disk_type: DiskType,
    pub chunk_sectors: u64,
}

/// Effective logical core count: cgroup quota if resolvable, else the
/// process's own view of available parallelism. Plain
/// `available_parallelism()` reports the *node's* cores, not a
/// container's CPU limit — badly over-provisioning inside Kubernetes —
/// so cgroup quota takes priority when readable.
pub fn effective_core_count() -> usize {
    effective_quota_cores().unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    })
}

/// Gather system info relevant to `path`'s storage. An "auto" decision
/// that can't be inspected isn't trustworthy in a CI pipeline, so
/// verbose/didactic output should print all of this, even though (per
/// the concurrency redesign) it no longer drives the default worker
/// count.
pub fn compute(path: &Path) -> DispatchInfo {
    DispatchInfo {
        effective_cores: effective_core_count(),
        disk_type: disk_type_for_path(path),
        chunk_sectors: (CHUNK_DISPATCH_BYTES / nocap_crypt_core::SECTOR_SIZE) as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dummy_path() -> PathBuf {
        std::env::temp_dir()
    }

    #[test]
    fn chunk_sectors_matches_fixed_128k_dispatch() {
        let info = compute(&dummy_path());
        assert_eq!(info.chunk_sectors, 256); // 128 KiB / 512
                                             // O_DIRECT writes need a 4096-byte-multiple length.
        assert_eq!(CHUNK_DISPATCH_BYTES % 4096, 0);
    }

    #[test]
    fn effective_core_count_is_at_least_one() {
        assert!(effective_core_count() >= 1);
    }
}
