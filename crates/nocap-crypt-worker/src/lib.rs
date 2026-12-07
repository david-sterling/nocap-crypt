//! Sector-range dispatch: dm-crypt-modeled concurrency (see
//! `concurrency.rs`), cgroup-aware core-count introspection, and the `rayon`-backed dispatch that turns the serial
//! `nocap-crypt-core` engine into concurrent sector-range encryption.

pub mod blockmap;
pub mod cgroup;
pub mod concurrency;
pub mod dispatch;
pub mod heuristic;

pub use blockmap::{BlockMap, CellSample, RangeObserver};
pub use concurrency::{
    resolve as resolve_concurrency, Concurrency, DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
};
pub use dispatch::{chunk_ranges, process_ranges, SectorRange};
pub use heuristic::{compute as compute_system_info, effective_core_count, DispatchInfo};
