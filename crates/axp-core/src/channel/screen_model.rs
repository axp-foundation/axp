//! The emulated screen of a terminal, for the server and for the keeper.

use std::panic::{AssertUnwindSafe, catch_unwind};

use axp_proto::{TerminalCursor, TerminalScreenSnapshot};

/// Most cells a terminal may have. The emulator holds every cell of the screen in memory, twice.
pub(crate) const MAX_TERMINAL_CELLS: u32 = 1_000_000;

/// Why a terminal cannot have the size `cols` x `rows`, or `None` when it can.
pub(crate) fn terminal_size_error(cols: u16, rows: u16) -> Option<String> {
    if cols == 0 || rows == 0 {
        return Some("cols and rows must be greater than 0".to_owned());
    }
    (u32::from(cols) * u32::from(rows) > MAX_TERMINAL_CELLS)
        .then(|| format!("cols times rows must not be greater than {MAX_TERMINAL_CELLS}"))
}

#[derive(Default)]
struct Title(String);

impl vt100::Callbacks for Title {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.0 = String::from_utf8_lossy(title).into_owned();
    }
}

/// A terminal emulator that survives output it cannot handle.
///
/// The output comes from the program in the terminal. When the emulator panics on it, the
/// screen starts again empty instead of ending the task that serves the terminal.
pub(crate) struct ScreenModel {
    parser: vt100::Parser<Title>,
}

impl ScreenModel {
    pub(crate) fn new(cols: u16, rows: u16) -> Self {
        let (cols, rows) = clamp_size(cols, rows);
        Self {
            parser: vt100::Parser::new_with_callbacks(rows, cols, 0, Title::default()),
        }
    }

    pub(crate) fn process(&mut self, bytes: &[u8]) {
        let parser = &mut self.parser;
        if catch_unwind(AssertUnwindSafe(|| parser.process(bytes))).is_err() {
            let (rows, cols) = self.parser.screen().size();
            *self = Self::new(cols, rows);
        }
    }

    pub(crate) fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = clamp_size(cols, rows);
        let screen = self.parser.screen_mut();
        if catch_unwind(AssertUnwindSafe(|| screen.set_size(rows, cols))).is_err() {
            *self = Self::new(cols, rows);
        }
    }

    pub(crate) fn snapshot(&self, down_seq: u64) -> TerminalScreenSnapshot {
        let screen = self.parser.screen();
        let (rows, cols) = screen.size();
        let (row, col) = screen.cursor_position();
        let title = &self.parser.callbacks().0;
        TerminalScreenSnapshot {
            cols,
            rows,
            cursor: TerminalCursor {
                row,
                col,
                visible: !screen.hide_cursor(),
            },
            alternate_screen: screen.alternate_screen(),
            lines: screen
                .rows(0, cols)
                .map(|line| line.trim_end().to_owned())
                .collect(),
            title: (!title.is_empty()).then(|| title.clone()),
            down_seq,
        }
    }
}

fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    let cols = cols.max(1);
    let max_rows = u16::try_from(MAX_TERMINAL_CELLS / u32::from(cols)).unwrap_or(u16::MAX);
    (cols, rows.clamp(1, max_rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaving_a_full_screen_program_after_a_shrink_keeps_the_screen() {
        let mut screen = ScreenModel::new(80, 24);
        screen.process(b"\x1b[24;1H\x1b[?1049h");
        screen.resize(80, 10);
        screen.process(b"\x1b[?1049lx");
        assert_eq!(screen.snapshot(0).lines[9], "x");
    }

    #[test]
    fn a_wide_character_on_a_narrow_screen_does_not_panic() {
        let mut screen = ScreenModel::new(4, 2);
        screen.process("ab\u{4e2d}".as_bytes());
        screen.resize(3, 2);
        screen.process(b"\x1b[1;3Hx\x1b[1;3H\x1b[P");
        screen.resize(1, 2);
        screen.process("\u{4e2d}".as_bytes());
        screen.process(b"\x1b[H\x1b[2Jz");
        assert_eq!(screen.snapshot(0).lines[0], "z");
    }

    #[test]
    fn the_screen_size_is_limited() {
        assert!(terminal_size_error(0, 24).is_some());
        assert!(terminal_size_error(u16::MAX, u16::MAX).is_some());
        assert!(terminal_size_error(1000, 1000).is_none());

        let mut screen = ScreenModel::new(80, 24);
        screen.resize(u16::MAX, u16::MAX);
        let snap = screen.snapshot(0);
        assert!(u32::from(snap.cols) * u32::from(snap.rows) <= MAX_TERMINAL_CELLS);
    }
}
