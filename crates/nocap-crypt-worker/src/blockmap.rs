//! Per-range progress observation: which dispatch blocks are being
//! ciphered *right now*, not just how many bytes are done.
//!
//! [`RangeObserver`] is the hook `dispatch::process_ranges` calls
//! around every range; a plain `AtomicU64` implements it as the old
//! bytes-only counter. [`BlockMap`] is the richer implementation the
//! interactive display uses: it folds the (possibly tens of thousands
//! of) dispatch blocks into a fixed number of cells and keeps a
//! started/finished count per cell, so a renderer can tell untouched,
//! in-flight and sealed regions apart. Cost on the hot path is three
//! relaxed atomic adds per block, no locks, no allocation.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Notified by `process_ranges` as each range starts and completes.
/// `index` is the range's position in the `ranges` slice.
pub trait RangeObserver: Sync {
    fn range_started(&self, _index: usize) {}
    /// `bytes` is the real byte count written for this range.
    fn range_finished(&self, index: usize, bytes: u64);
}

/// The bytes-only counter: ignores which range it was.
impl RangeObserver for AtomicU64 {
    fn range_finished(&self, _index: usize, bytes: u64) {
        self.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// What one cell of the map looks like at the instant it was sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellSample {
    /// Blocks in this cell that have completed.
    pub finished: u32,
    /// Blocks in this cell a worker has picked up but not yet written.
    pub in_flight: u32,
    /// Blocks this cell stands for.
    pub capacity: u32,
}

pub struct BlockMap {
    total_blocks: usize,
    started: Vec<AtomicU32>,
    finished: Vec<AtomicU32>,
    bytes_done: AtomicU64,
    blocks_done: AtomicU64,
}

impl BlockMap {
    /// A map of `total_blocks` dispatch blocks folded into at most
    /// `max_cells` cells (fewer when there are fewer blocks than
    /// cells, so one cell never stands for less than one block).
    pub fn new(total_blocks: usize, max_cells: usize) -> Self {
        let cells = max_cells.min(total_blocks).max(1);
        Self {
            total_blocks: total_blocks.max(1),
            started: (0..cells).map(|_| AtomicU32::new(0)).collect(),
            finished: (0..cells).map(|_| AtomicU32::new(0)).collect(),
            bytes_done: AtomicU64::new(0),
            blocks_done: AtomicU64::new(0),
        }
    }

    pub fn cells(&self) -> usize {
        self.started.len()
    }

    pub fn total_blocks(&self) -> usize {
        self.total_blocks
    }

    pub fn bytes_done(&self) -> u64 {
        self.bytes_done.load(Ordering::Relaxed)
    }

    pub fn blocks_done(&self) -> u64 {
        self.blocks_done.load(Ordering::Relaxed)
    }

    /// An index past `total_blocks` (a caller that sized the map from
    /// a different range count) lands in the last cell rather than
    /// panicking: this is a display aid, never worth failing a run for.
    fn cell_of(&self, index: usize) -> usize {
        let cells = self.cells() as u128;
        let cell = (index as u128 * cells / self.total_blocks as u128) as usize;
        cell.min(self.cells() - 1)
    }

    fn capacity_of(&self, cell: usize) -> u32 {
        let (cells, total) = (self.cells() as u128, self.total_blocks as u128);
        // First block index that maps to `c` is ceil(c * total / cells).
        let first = |c: u128| (c * total).div_ceil(cells);
        (first(cell as u128 + 1) - first(cell as u128)) as u32
    }

    pub fn sample(&self, cell: usize) -> CellSample {
        // `finished` is read first: a block completing between the two
        // loads then shows as in-flight for one frame instead of
        // underflowing the subtraction.
        let finished = self.finished[cell].load(Ordering::Relaxed);
        let started = self.started[cell].load(Ordering::Relaxed);
        CellSample {
            finished,
            in_flight: started.saturating_sub(finished),
            capacity: self.capacity_of(cell),
        }
    }
}

impl RangeObserver for BlockMap {
    fn range_started(&self, index: usize) {
        self.started[self.cell_of(index)].fetch_add(1, Ordering::Relaxed);
    }

    fn range_finished(&self, index: usize, bytes: u64) {
        self.finished[self.cell_of(index)].fetch_add(1, Ordering::Relaxed);
        self.bytes_done.fetch_add(bytes, Ordering::Relaxed);
        self.blocks_done.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities_sum_to_total_and_match_cell_of() {
        for (total, max_cells) in [(1, 8), (7, 8), (8, 8), (9, 8), (1000, 384), (38400, 384)] {
            let map = BlockMap::new(total, max_cells);
            let mut counted = vec![0u32; map.cells()];
            for index in 0..total {
                counted[map.cell_of(index)] += 1;
            }
            for (cell, &n) in counted.iter().enumerate() {
                assert_eq!(map.capacity_of(cell), n, "total={total} cell={cell}");
                assert!(n >= 1, "empty cell at total={total} cell={cell}");
            }
            assert_eq!(counted.iter().sum::<u32>() as usize, total);
        }
    }

    #[test]
    fn started_then_finished_moves_a_block_from_in_flight_to_done() {
        let map = BlockMap::new(100, 10);
        map.range_started(42);
        let cell = map.cell_of(42);
        assert_eq!(map.sample(cell).in_flight, 1);
        assert_eq!(map.sample(cell).finished, 0);
        map.range_finished(42, 4096);
        assert_eq!(map.sample(cell).in_flight, 0);
        assert_eq!(map.sample(cell).finished, 1);
        assert_eq!(map.bytes_done(), 4096);
        assert_eq!(map.blocks_done(), 1);
    }

    #[test]
    fn out_of_range_index_is_clamped_not_a_panic() {
        let map = BlockMap::new(10, 4);
        map.range_started(999);
        map.range_finished(999, 1);
        assert_eq!(map.sample(3).finished, 1);
    }
}
