//! The sector map: a defrag-style grid drawn beside the Pepe frame in
//! [`nocap_crypt_ui::ProgressFlavor::Meme`], one glyph per cell of a
//! [`BlockMap`]. Unlike the Pepe animation, nothing here is cosmetic
//! timing: every glyph is a sample of what the workers are really
//! doing (untouched / in flight / sealed), taken once per poll.
//!
//! Split in two so the drawing is testable without threads or a
//! terminal: [`Tracker`] turns a `BlockMap` into [`Cell`] states,
//! [`render_panel`] turns those into lines, [`compose`] sets the panel
//! beside the ASCII art.

use console::{measure_text_width, pad_str, truncate_str, Alignment};
use nocap_crypt_worker::BlockMap;

pub const GRID_ROWS: usize = 8;
const MIN_GRID_COLS: usize = 16;
const MAX_GRID_COLS: usize = 56;
/// Widest frame (the two endings) is 26 visible columns, plus a
/// one-column gutter.
const ART_COL_WIDTH: usize = 27;
/// `║ ` + grid + ` ║`.
const PANEL_CHROME: usize = 4;
/// Polls a cell keeps its cyan afterglow once its count last moved.
const HEAT_TICKS: u8 = 3;

const RESET: &str = "\x1b[0m";
const FRAME: &str = "\x1b[38;5;93m";
const TITLE: &str = "\x1b[1;38;5;201m";
const TEXT: &str = "\x1b[38;5;51m";
const DIM: &str = "\x1b[38;5;244m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    /// No block in this cell touched yet.
    Raw,
    /// Some blocks done, nobody working here this instant.
    Partial,
    /// At least one block picked up by a worker and not yet written.
    Live,
    /// Partly done, and its count moved within the last few polls.
    Hot,
    /// Fully done within the last few polls.
    Fresh,
    /// Fully done.
    Sealed,
}

impl Cell {
    fn color(self) -> &'static str {
        match self {
            Cell::Raw => "\x1b[38;5;238m",
            Cell::Partial => "\x1b[38;5;28m",
            Cell::Live => TITLE,
            Cell::Hot | Cell::Fresh => TEXT,
            Cell::Sealed => "\x1b[38;5;77m",
        }
    }

    /// Distinct per state so `--no-color` still reads; a live cell
    /// shows a hex digit that changes every poll.
    fn glyph(self, index: usize, tick: u64) -> char {
        match self {
            Cell::Raw => '\u{b7}',
            Cell::Partial => '\u{2592}',
            Cell::Hot => '\u{2593}',
            Cell::Fresh | Cell::Sealed => '\u{2588}',
            Cell::Live => {
                let mix = (index as u64)
                    .wrapping_mul(0x9E37_79B9)
                    .wrapping_add(tick.wrapping_mul(0x85EB_CA6B));
                char::from_digit(((mix >> 11) & 0xF) as u32, 16)
                    .unwrap_or('0')
                    .to_ascii_uppercase()
            }
        }
    }
}

/// Grid width for a terminal `term_width` columns wide, or `None` when
/// the panel can't fit beside the art (the caller then shows the art
/// alone, as before the map existed).
pub fn grid_cols_for(term_width: usize) -> Option<usize> {
    // One spare column: a line exactly as wide as the terminal wraps
    // on some emulators and breaks the in-place redraw.
    let room = term_width.saturating_sub(ART_COL_WIDTH + PANEL_CHROME + 1);
    (room >= MIN_GRID_COLS).then(|| room.min(MAX_GRID_COLS))
}

/// Remembers each cell's previous count between polls, which is what
/// separates "just changed" (afterglow) from "settled".
pub struct Tracker {
    prev_finished: Vec<u32>,
    heat: Vec<u8>,
}

pub struct Frame {
    pub cells: Vec<Cell>,
    /// Blocks in flight across the whole map at sampling time.
    pub live_blocks: u32,
}

impl Tracker {
    pub fn new(cells: usize) -> Self {
        Self {
            prev_finished: vec![0; cells],
            heat: vec![0; cells],
        }
    }

    /// A tracker that already knows the map's current counts, so its
    /// first sample has no afterglow: finished cells read as sealed.
    /// `new` would see every finished cell as "just changed".
    pub fn settled(map: &BlockMap) -> Self {
        Self {
            prev_finished: (0..map.cells()).map(|i| map.sample(i).finished).collect(),
            heat: vec![0; map.cells()],
        }
    }

    pub fn sample(&mut self, map: &BlockMap) -> Frame {
        let mut live_blocks = 0;
        let cells = (0..map.cells())
            .map(|i| {
                let s = map.sample(i);
                if s.finished != self.prev_finished[i] {
                    self.prev_finished[i] = s.finished;
                    self.heat[i] = HEAT_TICKS;
                } else {
                    self.heat[i] = self.heat[i].saturating_sub(1);
                }
                live_blocks += s.in_flight;
                let hot = self.heat[i] > 0;
                if s.in_flight > 0 {
                    Cell::Live
                } else if s.finished >= s.capacity {
                    if hot {
                        Cell::Fresh
                    } else {
                        Cell::Sealed
                    }
                } else if s.finished == 0 {
                    Cell::Raw
                } else if hot {
                    Cell::Hot
                } else {
                    Cell::Partial
                }
            })
            .collect();
        Frame { cells, live_blocks }
    }
}

pub struct Stats<'a> {
    pub blocks_done: u64,
    pub total_blocks: u64,
    pub live_blocks: u32,
    /// Shown in the top border, e.g. the cipher spec.
    pub label: &'a str,
}

/// The panel as `GRID_ROWS + 4` lines, each `cols + 4` visible columns
/// or fewer: titled top border, the grid, bottom border, a counts
/// line, a legend. `cells` may be shorter than the grid (an image
/// with fewer blocks than cells); the remainder is left blank.
pub fn render_panel(cells: &[Cell], cols: usize, tick: u64, stats: &Stats) -> Vec<String> {
    let inner = cols + 2;
    let width = cols + PANEL_CHROME;
    let mut lines = Vec::with_capacity(GRID_ROWS + 4);

    let title = "\u{2550}[ SECTOR MAP ]";
    let label_room = inner.saturating_sub(measure_text_width(title) + 5);
    // Too little room for a readable label: drop it, keep the title.
    let tag = if label_room < 4 || stats.label.is_empty() {
        String::new()
    } else {
        format!(
            "[ {} ]\u{2550}",
            truncate_str(stats.label, label_room, "\u{2026}")
        )
    };
    let fill = inner.saturating_sub(measure_text_width(title) + measure_text_width(&tag));
    lines.push(format!(
        "{FRAME}\u{2554}\u{2550}{TITLE}[ SECTOR MAP ]{FRAME}{}{TEXT}{tag}{FRAME}\u{2557}{RESET}",
        "\u{2550}".repeat(fill),
    ));

    for row in 0..GRID_ROWS {
        let mut line = format!("{FRAME}\u{2551} ");
        let mut current: Option<&'static str> = None;
        for col in 0..cols {
            let index = row * cols + col;
            match cells.get(index) {
                Some(cell) => {
                    let color = cell.color();
                    if current != Some(color) {
                        line.push_str(RESET);
                        line.push_str(color);
                        current = Some(color);
                    }
                    line.push(cell.glyph(index, tick));
                }
                None => line.push(' '),
            }
        }
        line.push_str(&format!("{RESET}{FRAME} \u{2551}{RESET}"));
        lines.push(line);
    }

    lines.push(format!(
        "{FRAME}\u{255a}{}\u{255d}{RESET}",
        "\u{2550}".repeat(inner)
    ));

    let digits = stats.total_blocks.to_string().len();
    let per_cell = (stats.total_blocks as f64 / cells.len().max(1) as f64).ceil() as u64;
    let counts = format!(
        " {TEXT}BLOCKS {TITLE}{:0digits$}{TEXT}/{} \u{25b8} LIVE {TITLE}{:>2}{TEXT} \u{25b8} {per_cell} BLK/CELL{RESET}",
        stats.blocks_done, stats.total_blocks, stats.live_blocks,
    );
    lines.push(truncate_str(&counts, width, "").into_owned());

    let legend = format!(
        " {}\u{2588}{DIM} sealed {}\u{2593}{DIM} hot {}F{DIM} live {}\u{b7}{DIM} raw{RESET}",
        Cell::Sealed.color(),
        Cell::Hot.color(),
        Cell::Live.color(),
        Cell::Raw.color(),
    );
    lines.push(truncate_str(&legend, width, "").into_owned());

    lines
}

/// Set `panel` to the right of the multi-line `art`, padding the art
/// to a fixed column so the panel's left edge doesn't move as frames
/// of different widths cycle.
pub fn compose(art: &str, panel: &[String]) -> String {
    let art_lines: Vec<&str> = art.split('\n').collect();
    let rows = art_lines.len().max(panel.len());
    let mut out = String::new();
    for row in 0..rows {
        if row > 0 {
            out.push('\n');
        }
        let left = art_lines.get(row).copied().unwrap_or("");
        match panel.get(row) {
            Some(right) => {
                out.push_str(&pad_str(left, ART_COL_WIDTH, Alignment::Left, None));
                out.push_str(right);
            }
            None => out.push_str(left),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::ascii_frames::{final_reveal, frame_for, tinfoil_hat};
    use crate::progress::strip_ansi;
    use nocap_crypt_worker::RangeObserver;

    fn stats(label: &str) -> Stats<'_> {
        Stats {
            blocks_done: 1234,
            total_blocks: 38400,
            live_blocks: 12,
            label,
        }
    }

    #[test]
    fn panel_is_too_wide_for_a_narrow_terminal_and_capped_on_a_wide_one() {
        assert_eq!(grid_cols_for(40), None);
        assert_eq!(grid_cols_for(80), Some(48));
        assert_eq!(grid_cols_for(300), Some(MAX_GRID_COLS));
    }

    #[test]
    fn every_composed_line_fits_the_terminal_it_was_sized_for() {
        for term_width in [48, 60, 80, 100, 200] {
            let cols = grid_cols_for(term_width).unwrap();
            let cells = vec![Cell::Live; cols * GRID_ROWS];
            let panel = render_panel(
                &cells,
                cols,
                7,
                &stats("aes-cbc-essiv:sha256 with a very long label indeed"),
            );
            for art in [frame_for(10.0, 0, "NSA"), final_reveal(), tinfoil_hat()] {
                for line in compose(&art, &panel).split('\n') {
                    assert!(
                        measure_text_width(line) < term_width,
                        "{} cols in a {term_width}-col terminal: {:?}",
                        measure_text_width(line),
                        strip_ansi(line)
                    );
                }
            }
        }
    }

    #[test]
    fn grid_rows_and_borders_are_all_the_same_width() {
        let cols = 40;
        let panel = render_panel(&[Cell::Sealed; 100], cols, 0, &stats("aes-xts-plain64"));
        assert_eq!(panel.len(), GRID_ROWS + 4);
        for line in &panel[..GRID_ROWS + 2] {
            assert_eq!(measure_text_width(line), cols + PANEL_CHROME);
        }
        assert!(strip_ansi(&panel[0]).contains("[ aes-xts-plain64 ]"));
    }

    #[test]
    fn states_stay_distinguishable_without_color() {
        let cells = [
            Cell::Raw,
            Cell::Partial,
            Cell::Live,
            Cell::Hot,
            Cell::Sealed,
        ];
        let panel = render_panel(&cells, 16, 3, &stats("x"));
        let row = strip_ansi(&panel[1]);
        let glyphs: Vec<char> = row.chars().skip(2).take(5).collect();
        let unique: std::collections::HashSet<_> = glyphs.iter().collect();
        assert_eq!(unique.len(), 5, "glyphs collide: {glyphs:?}");
        assert!(glyphs[2].is_ascii_hexdigit());
    }

    #[test]
    fn tracker_walks_a_cell_raw_to_live_to_fresh_to_sealed() {
        let map = BlockMap::new(4, 4);
        let mut tracker = Tracker::new(map.cells());
        assert_eq!(tracker.sample(&map).cells[1], Cell::Raw);

        map.range_started(1);
        let frame = tracker.sample(&map);
        assert_eq!(frame.cells[1], Cell::Live);
        assert_eq!(frame.live_blocks, 1);

        map.range_finished(1, 4096);
        assert_eq!(tracker.sample(&map).cells[1], Cell::Fresh);
        for _ in 0..HEAT_TICKS {
            tracker.sample(&map);
        }
        assert_eq!(tracker.sample(&map).cells[1], Cell::Sealed);
        assert_eq!(tracker.sample(&map).cells[0], Cell::Raw);
    }

    #[test]
    fn a_partly_done_cell_cools_from_hot_to_partial() {
        let map = BlockMap::new(8, 4); // two blocks per cell
        let mut tracker = Tracker::new(map.cells());
        map.range_started(0);
        map.range_finished(0, 4096);
        assert_eq!(tracker.sample(&map).cells[0], Cell::Hot);
        for _ in 0..HEAT_TICKS {
            tracker.sample(&map);
        }
        assert_eq!(tracker.sample(&map).cells[0], Cell::Partial);
    }

    #[test]
    fn a_settled_tracker_shows_a_finished_map_as_sealed() {
        let map = BlockMap::new(4, 4);
        for index in 0..4 {
            map.range_started(index);
            map.range_finished(index, 4096);
        }
        // What the ending frame used to do: every cell still glowing.
        assert!(Tracker::new(map.cells())
            .sample(&map)
            .cells
            .iter()
            .all(|c| *c == Cell::Fresh));
        assert!(Tracker::settled(&map)
            .sample(&map)
            .cells
            .iter()
            .all(|c| *c == Cell::Sealed));
    }
}
