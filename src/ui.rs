//! Terminal user interface: banner, step spinners and the progress bar.
//!
//! The look follows the Charmbracelet design language: a rounded border
//! box for the header, the `dot` spinner in neon pink, check/cross marks
//! with dim details, and a progress bar of half-block glyphs blending from
//! "purple haze" to "neon pink" over slate-gray empties, like the Bubble
//! Tea progress component. A run draws one live block on stderr:
//!
//! ```text
//! Rebound @v0.1.0
//!
//! ✔ DHT lookup (127 peers)
//! ✔ Metadata (in 1.4 s)
//! downloading "demo" (10000000 bytes, 244 pieces) -> demo.bin
//!   resume: 3 piece(s) already on disk
//!
//! ██████████████████░░░░░  93%  4.2 MB/s [7/31]
//!   10.00 MB in 10.0 s (1.00 MB/s average)
//! done: demo.bin (10.5 s total)
//! ```
//!
//! Discovery and metadata steps spin while they run and settle into a
//! check mark or a cross when they end. Messages stay in the block in the
//! order they arrived, above or below the bar depending on when they came,
//! so the settled transcript reads top to bottom like the run happened.
//! The bar spans half the terminal width and carries the percentage, the
//! transfer speed in units that fit (from B/s up to TB/s) and the peers
//! in use. When stderr is not a terminal (or `NO_COLOR` is set) the same
//! information degrades to plain, uncolored lines, so redirected runs
//! stay readable in a log file.
//!
//! Everything here uses the standard library alone: spinner animation is
//! a small render thread, terminal width comes from `ioctl` (with a
//! `COLUMNS` fallback), and [`std::io::IsTerminal`] picks the mode.

use std::ffi::c_int;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// One turn of the spinner per renderer tick.
const TICK: Duration = Duration::from_millis(100);

/// The `dot` spinner frames from Bubble Tea's spinner component.
const FRAMES: &[char] = &['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷'];

/// Bar glyphs: a filled run up to the progress point, then an empty run.
const BAR_FULL: char = '█';
const BAR_EMPTY: char = '░';

/// Marks: a step settled successfully or failed.
const MARK_DONE: char = '✔';
const MARK_FAIL: char = '✗';

/// How often plain (non-terminal) stderr prints a progress line.
const PLAIN_INTERVAL: Duration = Duration::from_secs(2);

/// The Bubble Tea progress palette, retinted: Apple system blue for the
/// fill and slate gray for the empties.
const APPLE_BLUE: (u8, u8, u8) = (0x0A, 0x84, 0xFF);
const EMPTY_GRAY: (u8, u8, u8) = (0x60, 0x60, 0x60);

/// The neon pink accent (the `gum` spinner) and its 256-color neighbors.
const BLEND_END: (u8, u8, u8) = (0xEE, 0x6F, 0xF8);

/// 256-color stand-ins for the palette when truecolor is unavailable.
const GRAY_256: u8 = 241;
const GREEN_256: u8 = 42;
const RED_256: u8 = 204;
const LIGHT_GREEN_256: u8 = 120;

/// Terminal color capabilities, decided once at [`begin`].
///
/// Colors are on only when stderr is a terminal and `NO_COLOR` is unset;
/// 24-bit color needs `COLORTERM` to advertise it, otherwise colors map
/// onto the 256-color palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ColorMode {
    enabled: bool,
    truecolor: bool,
}

impl ColorMode {
    /// No styling at all: plain lines for logs and tests.
    fn off() -> Self {
        Self {
            enabled: false,
            truecolor: false,
        }
    }

    /// What the environment allows for stderr.
    fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR")
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let truecolor = std::env::var("COLORTERM")
            .map(|value| value.contains("truecolor") || value.contains("24bit"))
            .unwrap_or(false);
        Self {
            enabled: !no_color,
            truecolor,
        }
    }

    /// Foreground SGR parameters for an RGB color.
    fn fg(&self, rgb: (u8, u8, u8)) -> String {
        if self.truecolor {
            format!("38;2;{};{};{}", rgb.0, rgb.1, rgb.2)
        } else {
            format!("38;5;{}", to256(rgb))
        }
    }
}

/// Wrap `text` in an SGR style, or return it unchanged when colors are off.
fn paint(color: &ColorMode, code: &str, text: &str) -> String {
    if !color.enabled {
        return text.to_string();
    }
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// Dim gray secondary text, the way charmbracelet/log styles details.
fn dim(color: &ColorMode, text: &str) -> String {
    paint(color, &format!("38;5;{GRAY_256}"), text)
}

/// Bold white emphasis.
fn bold(color: &ColorMode, text: &str) -> String {
    paint(color, "1", text)
}

/// Neon pink accent, the brand color behind gum and the progress blend.
fn pink(color: &ColorMode, text: &str) -> String {
    paint(color, &color.fg(BLEND_END), text)
}

/// A green success mark.
fn ok(color: &ColorMode, text: &str) -> String {
    paint(color, &format!("38;5;{GREEN_256}"), text)
}

/// A red failure mark.
fn fail(color: &ColorMode, text: &str) -> String {
    paint(color, &format!("38;5;{RED_256}"), text)
}

/// A light green, for the version number.
fn light_green(color: &ColorMode, text: &str) -> String {
    paint(color, &format!("38;5;{LIGHT_GREEN_256}"), text)
}

/// The nearest xterm-256 palette cell for an RGB color.
///
/// Compares the 6x6x6 color cube and the grayscale ramp, like termenv
/// does when lipgloss downgrades a truecolor style.
fn to256(rgb: (u8, u8, u8)) -> u8 {
    let cube: Vec<u8> = [0u8, 95, 135, 175, 215, 255].to_vec();
    let mut best = (u32::MAX, 16u8);
    for (index, r) in cube.iter().enumerate() {
        for (index6, g) in cube.iter().enumerate() {
            for (index36, b) in cube.iter().enumerate() {
                let candidate = (*r, *g, *b);
                let code = 16 + 36 * index as u8 + 6 * index6 as u8 + index36 as u8;
                best = closer(rgb, candidate, code, best);
            }
        }
    }
    for index in 0..24u8 {
        let value = 8 + 10 * index;
        let code = 232 + index;
        best = closer(rgb, (value, value, value), code, best);
    }
    best.1
}

/// Keep whichever candidate sits closer to `rgb` in squared RGB distance.
fn closer(rgb: (u8, u8, u8), candidate: (u8, u8, u8), code: u8, best: (u32, u8)) -> (u32, u8) {
    let distance = |c: (u8, u8, u8)| -> u32 {
        let (a, b) = (rgb, c);
        let d = |x: i32, y: i32| (x - y).pow(2) as u32;
        d(a.0 as i32, b.0 as i32) + d(a.1 as i32, b.1 as i32) + d(a.2 as i32, b.2 as i32)
    };
    let (best_distance, best_code) = best;
    if distance(candidate) < best_distance {
        (distance(candidate), code)
    } else {
        (best_distance, best_code)
    }
}

/// Snapshot of the download the progress bar shows.
#[derive(Debug, Clone, Copy)]
pub struct Progress {
    /// Bytes of wanted pieces the torrent holds in total.
    pub total_bytes: u64,
    /// Bytes of wanted pieces still missing.
    pub left_bytes: u64,
    /// Bytes per second over the sliding speed window.
    pub speed_bps: f64,
    /// Peers in use (live connections).
    pub peers_used: usize,
    /// Peers discovered in total.
    pub peers_found: usize,
}

impl Progress {
    /// Share of the wanted stream already present, 0..=1.
    fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            return 1.0;
        }
        1.0 - self.left_bytes as f64 / self.total_bytes as f64
    }
}

/// Whether a step is still running, or how it ended.
enum StepState {
    Running,
    Done(String),
    Failed(String),
    /// The run ended before the step did: quietly dropped, not failed.
    Abandoned,
}

/// One spinner line of the live block.
struct Step {
    label: String,
    state: StepState,
}

/// One line of the live block.
enum Line {
    /// A step that spins until it settles.
    Step(Step),
    /// A one-off message, kept in the block in the order it arrived.
    Note(String),
    /// The progress bar, inserted when the download starts and frozen in
    /// place afterwards so later messages appear underneath it.
    Bar,
}

/// Everything the live block shows.
struct State {
    /// [`begin`] ran: banner printed, mode chosen.
    begun: bool,
    /// stderr is a terminal: draw the live block in place.
    interactive: bool,
    lines: Vec<Line>,
    /// Data for the bar; `None` until the download feeds it.
    progress: Option<Progress>,
    /// How much styling the terminal allows.
    color: ColorMode,
    frame: usize,
    /// Lines of the live block currently on screen, for cursor-up redraws.
    live: usize,
    /// Last plain-mode progress line, for throttling.
    last_plain: Option<Instant>,
    /// What the last plain-mode progress line said, to skip repeats.
    last_plain_text: Option<String>,
    renderer: Option<JoinHandle<()>>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(State {
            begun: false,
            interactive: false,
            lines: Vec::new(),
            progress: None,
            color: ColorMode::off(),
            frame: 0,
            live: 0,
            last_plain: None,
            last_plain_text: None,
            renderer: None,
        })
    })
}

/// Tells the renderer (and background monitors) the run is over.
static STOP: AtomicBool = AtomicBool::new(false);

/// Print the banner and start the live block.
///
/// Safe to call once per run; every later call is a no-op.
pub fn begin() {
    let mut state = state().lock().unwrap();
    if state.begun {
        return;
    }
    state.begun = true;
    state.interactive = io::stderr().is_terminal();
    STOP.store(false, Ordering::Relaxed);
    let mut stderr = io::stderr();
    if state.interactive {
        state.color = ColorMode::detect();
        let _ = stderr.write_all(banner(&state.color).as_bytes());
        state.renderer = Some(thread::spawn(render_loop));
    } else {
        let _ = writeln!(stderr, "Rebound @v{}\n", env!("CARGO_PKG_VERSION"));
    }
}

/// The header: bold name and a light-green version, no box.
fn banner(color: &ColorMode) -> String {
    format!(
        "{} {}\n\n",
        bold(color, "Rebound"),
        light_green(color, &format!("@v{}", env!("CARGO_PKG_VERSION"))),
    )
}

/// Columns a rendered line occupies, ignoring SGR escape sequences.
#[cfg(test)]
fn visible_width(text: &str) -> usize {
    let mut width = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip the escape sequence; it paints, it does not draw.
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        width += 1;
    }
    width
}

/// Stop the live block: settle it into the scrollback and leave.
///
/// Steps that were still spinning when the run ended (a DHT lookup
/// outliving an already-complete download, say) are marked abandoned, so
/// the transcript never shows a frozen spinner.
pub fn finish() {
    STOP.store(true, Ordering::Relaxed);
    let handle = state().lock().unwrap().renderer.take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
    let mut state = state().lock().unwrap();
    if !state.begun {
        return;
    }
    state.begun = false;
    let mut abandoned: Vec<String> = Vec::new();
    for line in &mut state.lines {
        if let Line::Step(step) = line {
            if matches!(step.state, StepState::Running) {
                step.state = StepState::Abandoned;
                abandoned.push(step.label.clone());
            }
        }
    }
    if !state.interactive {
        drop(state);
        for label in &abandoned {
            let _ = writeln!(io::stderr(), "  · {label}");
        }
        return;
    }
    settle(&mut state);
}

/// Whether the live block has ended; background monitors can stop.
pub fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Start (or restart) a step: its line spins until it is settled.
pub fn step(label: &str) {
    let mut state = state().lock().unwrap();
    if !state.begun {
        return;
    }
    match state
        .lines
        .iter_mut()
        .find_map(|line| match line {
            Line::Step(step) if step.label == label => Some(step),
            _ => None,
        })
        .map(|step| {
            step.state = StepState::Running;
        }) {
        Some(()) => {}
        None => state.lines.push(Line::Step(Step {
            label: label.to_string(),
            state: StepState::Running,
        })),
    }
    if !state.interactive {
        drop(state);
        let _ = writeln!(io::stderr(), "{label}...");
    }
}

/// Settle a step with a check mark and what it produced.
pub fn step_done(label: &str, detail: &str) {
    settle_step(label, true, detail);
}

/// Settle a step with a cross and why it failed.
pub fn step_fail(label: &str, detail: &str) {
    settle_step(label, false, detail);
}

fn settle_step(label: &str, done: bool, detail: &str) {
    let mut state = state().lock().unwrap();
    if !state.begun {
        return;
    }
    let found = state
        .lines
        .iter_mut()
        .find_map(|line| match line {
            Line::Step(step) if step.label == label => Some(step),
            _ => None,
        })
        .map(|step| {
            step.state = if done {
                StepState::Done(detail.to_string())
            } else {
                StepState::Failed(detail.to_string())
            };
        })
        .is_some();
    if !state.interactive && found {
        drop(state);
        let mark = if done { MARK_DONE } else { MARK_FAIL };
        let line = if detail.is_empty() {
            format!("  {mark} {label}")
        } else {
            format!("  {mark} {label}: {detail}")
        };
        let _ = writeln!(io::stderr(), "{line}");
    }
}

/// Print a one-off line into the live block, below everything so far.
///
/// The line stays in the block in the order it arrived, so the finished
/// transcript reads top to bottom like the run happened.
pub fn message(text: &str) {
    let mut state = state().lock().unwrap();
    if !state.begun {
        return;
    }
    if !state.interactive {
        // A message between two progress lines: let the next one print again.
        state.last_plain_text = None;
        drop(state);
        let _ = writeln!(io::stderr(), "{text}");
        return;
    }
    state.lines.push(Line::Note(text.to_string()));
}

/// Update the progress bar data.
///
/// The first update inserts the bar at the bottom of the block; later
/// messages (a summary, "done") then land underneath it.
pub fn progress(progress: Progress) {
    let mut state = state().lock().unwrap();
    if !state.begun {
        return;
    }
    if !state.lines.iter().any(|line| matches!(line, Line::Bar)) {
        state.lines.push(Line::Bar);
    }
    state.progress = Some(progress);
    if !state.interactive {
        let now = Instant::now();
        let due = state
            .last_plain
            .is_none_or(|last| now.duration_since(last) >= PLAIN_INTERVAL);
        if due {
            let line = plain_line(&progress);
            // A stalled download would repeat the same line forever; only
            // print progress that actually moved.
            if state.last_plain_text.as_deref() != Some(line.as_str()) {
                state.last_plain = Some(now);
                state.last_plain_text = Some(line.clone());
                drop(state);
                let _ = writeln!(io::stderr(), "  {line}");
            }
        }
    }
}

/// Redraw the live block every tick until the run ends.
fn render_loop() {
    while !STOP.load(Ordering::Relaxed) {
        thread::sleep(TICK);
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        // The lock is held across the write, so a redraw can never interleave
        // with a message being printed between two renders.
        let mut state = state().lock().unwrap();
        if !state.begun {
            continue;
        }
        let previous = state.live;
        state.frame = (state.frame + 1) % FRAMES.len();
        let lines = block_lines(&state, terminal_width());
        state.live = lines.len();
        draw(&lines, previous);
    }
}

/// Write `lines` over the `previous` lines drawn last time.
fn draw(lines: &[String], previous: usize) {
    let mut out = String::new();
    if previous > 0 {
        // Back up to the first line of the old block.
        out.push_str("\r\x1b[");
        out.push_str(&(previous - 1).to_string());
        out.push('A');
    }
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push_str("\r\n");
        }
        // Erase whatever the last frame left on this line, then draw.
        out.push_str("\x1b[2K");
        out.push_str(line);
    }
    if lines.len() < previous {
        // The block shrank: clear the stale lines below it.
        out.push_str("\x1b[J");
    }
    let _ = io::stderr().write_all(out.as_bytes());
}

/// Push the live block into the scrollback, ending with a newline.
fn settle(state: &mut State) {
    if !state.interactive || state.live == 0 {
        state.live = 0;
        return;
    }
    let lines = block_lines(state, terminal_width());
    draw(&lines, state.live);
    if !lines.is_empty() {
        let _ = io::stderr().write_all(b"\n");
    }
    state.live = 0;
}

/// The live block: steps and notes in arrival order, the bar where the
/// download started (with a blank line above it).
fn block_lines(state: &State, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in &state.lines {
        match line {
            Line::Step(step) => lines.push(step_line(step, state.frame, &state.color)),
            Line::Note(text) => {
                // Indented lines are sub-details of the run, everything
                // else is a headline; dim one, bold the other.
                if text.starts_with([' ', '\t']) {
                    lines.push(dim(&state.color, text));
                } else {
                    lines.push(bold(&state.color, text));
                }
            }
            Line::Bar => {
                if let Some(progress) = &state.progress {
                    // A blank line separates the block above from the bar.
                    lines.push(String::new());
                    lines.push(bar_line(progress, width, &state.color));
                }
            }
        }
    }
    lines
        .into_iter()
        .map(|line| truncate(&line, width))
        .collect()
}

fn step_line(step: &Step, frame: usize, color: &ColorMode) -> String {
    match &step.state {
        StepState::Running => {
            // The pink dot spinner, like gum spin.
            format!(
                "{} {}",
                pink(color, &FRAMES[frame % FRAMES.len()].to_string()),
                step.label
            )
        }
        StepState::Done(detail) => settled_line(
            &ok(color, &MARK_DONE.to_string()),
            &step.label,
            detail,
            color,
        ),
        StepState::Failed(detail) => settled_line(
            &fail(color, &MARK_FAIL.to_string()),
            &step.label,
            detail,
            color,
        ),
        StepState::Abandoned => {
            // A quiet dot: the run ended before this step did.
            dim(color, &format!("· {}", step.label))
        }
    }
}

/// A settled step: mark, label and a dim detail in parentheses.
fn settled_line(mark: &str, label: &str, detail: &str, color: &ColorMode) -> String {
    if detail.is_empty() {
        format!("{mark} {label}")
    } else {
        format!("{mark} {label} {}", dim(color, &format!("({detail})")))
    }
}

/// The bar line: Apple-blue glyphs across half the terminal width, then
/// percentage, speed and peers.
fn bar_line(progress: &Progress, width: usize, color: &ColorMode) -> String {
    let percent = format!(" {:>3.0}%", progress.fraction() * 100.0);
    let suffix = format!(
        " {}{}",
        speed_text(progress.speed_bps),
        dim(
            color,
            &format!(" [{}/{}]", progress.peers_used, progress.peers_found)
        )
    );
    let bar_width = (width / 2).max(3);
    let filled = ((progress.fraction() * bar_width as f64).round() as usize).clamp(0, bar_width);
    let mut line = String::new();
    if color.enabled {
        // Solid Apple-blue fill over slate-gray empties.
        if filled > 0 {
            line.push_str(&paint(
                color,
                &color.fg(APPLE_BLUE),
                &BAR_FULL.to_string().repeat(filled),
            ));
        }
        if filled < bar_width {
            line.push_str(&paint(
                color,
                &color.fg(EMPTY_GRAY),
                &"░".repeat(bar_width - filled),
            ));
        }
    } else {
        line.extend(std::iter::repeat_n(BAR_FULL, filled));
        line.extend(std::iter::repeat_n(BAR_EMPTY, bar_width - filled));
    }
    line.push_str(&percent);
    line.push_str(&suffix);
    line
}

/// One progress line for a plain (non-terminal) stderr.
fn plain_line(progress: &Progress) -> String {
    format!(
        "{:>5.1}%  {}  [{}/{}]",
        progress.fraction() * 100.0,
        speed_text(progress.speed_bps),
        progress.peers_used,
        progress.peers_found
    )
}

/// The speed with a unit that fits: B/s, KB/s, MB/s, GB/s, TB/s.
fn speed_text(speed_bps: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    let mut value = speed_bps.max(0.0);
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Cut a line to `width` columns (every glyph here is single width), so a
/// redraw never wraps and shifts the whole block.
///
/// SGR escape sequences paint without drawing, so they never count against
/// the width and are always copied whole.
fn truncate(line: &str, width: usize) -> String {
    let mut out = String::new();
    let mut columns = 0;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            for e in chars.by_ref() {
                out.push(e);
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        if columns >= width {
            continue;
        }
        out.push(c);
        columns += 1;
    }
    out
}

/// Columns of the terminal stderr writes to, or a sane fallback.
#[cfg(target_os = "linux")]
fn terminal_width() -> usize {
    #[repr(C)]
    struct Winsize {
        rows: u16,
        cols: u16,
        x: u16,
        y: u16,
    }
    use std::ffi::c_ulong;
    extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }
    const TIOCGWINSZ: c_ulong = 0x5413;
    let mut size = Winsize {
        rows: 0,
        cols: 0,
        x: 0,
        y: 0,
    };
    // fd 2: the live block is written to stderr.
    let ok = unsafe { ioctl(2, TIOCGWINSZ, &mut size as *mut Winsize) };
    if ok == 0 && size.cols > 0 {
        size.cols as usize
    } else {
        fallback_width()
    }
}

#[cfg(not(target_os = "linux"))]
fn terminal_width() -> usize {
    fallback_width()
}

/// `COLUMNS`, else the classic 80 columns.
fn fallback_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|columns| columns.parse().ok())
        .filter(|&columns| columns > 0)
        .unwrap_or(80)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress(total: u64, left: u64, speed: f64, used: usize, found: usize) -> Progress {
        Progress {
            total_bytes: total,
            left_bytes: left,
            speed_bps: speed,
            peers_used: used,
            peers_found: found,
        }
    }

    /// Remove SGR escapes, so tests can assert on the visible text.
    fn strip(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for e in chars.by_ref() {
                    if e.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            out.push(c);
        }
        out
    }

    /// A state like the real one, with a given color mode.
    fn state(lines: Vec<Line>, progress: Option<Progress>, color: ColorMode) -> State {
        State {
            begun: true,
            interactive: true,
            lines,
            progress,
            color,
            frame: 0,
            live: 0,
            last_plain: None,
            last_plain_text: None,
            renderer: None,
        }
    }

    #[test]
    fn the_bar_spans_half_the_terminal_width() {
        let progress = progress(1000, 250, 4_200_000.0, 7, 31);
        let line = bar_line(&progress, 60, &ColorMode::off());
        // The glyphs take half the width, then the percentage, speed and
        // peers follow.
        let glyphs = line
            .chars()
            .take_while(|&c| c == BAR_FULL || c == BAR_EMPTY)
            .count();
        assert_eq!(glyphs, 30);
        assert!(line.ends_with("  75% 4.2 MB/s [7/31]"));
        // 75% of the glyph columns are filled.
        let filled = line.chars().take_while(|&c| c == BAR_FULL).count();
        assert_eq!(filled, 23);
        assert_eq!(line.chars().filter(|&c| c == BAR_EMPTY).count(), 7);
    }

    #[test]
    fn a_complete_bar_is_all_filled_glyphs() {
        let progress = progress(1000, 0, 1_000_000.0, 1, 1);
        let line = bar_line(&progress, 30, &ColorMode::off());
        let filled = line.chars().take_while(|&c| c == BAR_FULL).count();
        assert_eq!(filled, 15);
        assert!(!line.contains(BAR_EMPTY));
    }

    #[test]
    fn colors_paint_the_bar_apple_blue() {
        let progress = progress(1000, 250, 1_000_000.0, 1, 1);
        let color = ColorMode {
            enabled: true,
            truecolor: true,
        };
        let line = bar_line(&progress, 30, &color);
        // 75% of the 15 cells are filled in one solid Apple-blue paint,
        // and the empty run is one slate-gray paint.
        assert_eq!(line.matches(BAR_FULL).count(), 11);
        assert!(line.contains(&format!(
            "\x1b[38;2;10;132;255m{}\x1b[0m",
            BAR_FULL.to_string().repeat(11)
        )));
        assert!(line.contains("\x1b[38;2;96;96;96m░░░░\x1b[0m"));
        assert!(strip(&line).ends_with("  75% 1.0 MB/s [1/1]"));
    }

    #[test]
    fn a_narrow_terminal_still_gets_a_bar() {
        let progress = progress(1000, 500, 0.0, 0, 0);
        // The bar itself is half the width; `block_lines` truncates the rest.
        let line = bar_line(&progress, 20, &ColorMode::off());
        let glyphs = line
            .chars()
            .take_while(|&c| c == BAR_FULL || c == BAR_EMPTY)
            .count();
        assert_eq!(glyphs, 10);
        assert!(line.contains(BAR_FULL) && line.contains(BAR_EMPTY));
        // The drawn block never overflows the terminal, escapes included.
        let color = ColorMode {
            enabled: true,
            truecolor: true,
        };
        let lines = block_lines(&state(Vec::new(), Some(progress), color), 20);
        assert!(lines.iter().all(|line| visible_width(line) <= 20));
    }

    #[test]
    fn speeds_scale_through_the_units() {
        assert_eq!(speed_text(0.0), "0 B/s");
        assert_eq!(speed_text(832.0), "832 B/s");
        assert_eq!(speed_text(12_340.0), "12.3 KB/s");
        assert_eq!(speed_text(4_200_000.0), "4.2 MB/s");
        assert_eq!(speed_text(2_500_000_000.0), "2.5 GB/s");
        assert_eq!(speed_text(3_000_000_000_000.0), "3.0 TB/s");
        // Past the last unit the number just grows.
        assert_eq!(speed_text(4_000_000_000_000_000.0), "4000.0 TB/s");
    }

    #[test]
    fn steps_still_running_when_the_run_ends_are_abandoned() {
        // An already-complete download can finish before the DHT lookup
        // does; the spinner must not freeze forever.
        let color = ColorMode {
            enabled: true,
            truecolor: false,
        };
        let step = |state| {
            Line::Step(Step {
                label: "DHT lookup".to_string(),
                state,
            })
        };
        let lines = vec![
            step(StepState::Abandoned),
            step(StepState::Done("101 peers".to_string())),
        ];
        let lines = block_lines(&state(lines, None, color), 80);
        assert_eq!(strip(&lines[0]), "· DHT lookup");
        assert!(lines[0].starts_with("\x1b[38;5;241m· DHT lookup\x1b[0m"));
        assert_eq!(strip(&lines[1]), "✔ DHT lookup (101 peers)");
        // Plain mode: the same line, unpainted.
        let plain = block_lines(
            &state(vec![step(StepState::Abandoned)], None, ColorMode::off()),
            80,
        );
        assert_eq!(plain[0], "· DHT lookup");
    }

    #[test]
    fn the_block_lists_steps_then_the_bar() {
        let lines = vec![
            Line::Step(Step {
                label: "DHT lookup".to_string(),
                state: StepState::Done("3 peers".to_string()),
            }),
            Line::Step(Step {
                label: "Metadata".to_string(),
                state: StepState::Failed("no peer served it".to_string()),
            }),
            Line::Note("downloading \"demo\" -> demo.bin".to_string()),
            Line::Bar,
            Line::Note("  10.00 MB in 10.0 s".to_string()),
        ];
        let lines = block_lines(
            &state(
                lines,
                Some(progress(1000, 1000, 0.0, 2, 5)),
                ColorMode::off(),
            ),
            40,
        );
        assert_eq!(lines[0], "✔ DHT lookup (3 peers)");
        assert_eq!(lines[1], "✗ Metadata (no peer served it)");
        assert_eq!(lines[2], "downloading \"demo\" -> demo.bin");
        // A blank line separates the block above from the bar.
        assert_eq!(lines[3], "");
        assert!(lines[4].ends_with(" 0 B/s [2/5]"));
        // Messages that came after the bar sit underneath it.
        assert_eq!(lines[5], "  10.00 MB in 10.0 s");
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn styling_matches_the_charm_palette() {
        let color = ColorMode {
            enabled: true,
            truecolor: false,
        };
        let lines = vec![
            Line::Step(Step {
                label: "DHT lookup".to_string(),
                state: StepState::Running,
            }),
            Line::Step(Step {
                label: "Metadata".to_string(),
                state: StepState::Failed("no peer served it".to_string()),
            }),
        ];
        let lines = block_lines(&state(lines, None, color), 80);
        // The dot spinner paints pink (neon pink downgraded to the palette).
        assert!(lines[0].starts_with("\x1b[38;5;207m⣾\x1b[0m"));
        // A failure paints the mark red and the detail gray, like the log
        // library's error style.
        let stripped = strip(&lines[1]);
        assert_eq!(stripped, "✗ Metadata (no peer served it)");
        assert!(lines[1].contains("\x1b[38;5;204m✗\x1b[0m"));
        assert!(lines[1].contains("\x1b[38;5;241m(no peer served it)\x1b[0m"));
    }

    #[test]
    fn the_header_is_a_bare_line() {
        let color = ColorMode {
            enabled: true,
            truecolor: false,
        };
        let header = banner(&color);
        assert_eq!(strip(&header), "Rebound @v0.1.0\n\n");
        assert!(header.contains("\x1b[1mRebound\x1b[0m"));
        assert!(header.contains("\x1b[38;5;120m@v0.1.0\x1b[0m"));
        // The header ends with the blank line that separates it from the
        // steps below.
        assert!(header.ends_with("\n\n"));
        // Without color the same header still draws, just unpainted.
        let plain = banner(&ColorMode::off());
        assert_eq!(strip(&plain), strip(&header));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn notes_are_styled_by_indent() {
        let lines = vec![
            Line::Note("downloading \"demo\" -> demo.bin".to_string()),
            Line::Note("  resume: 3 piece(s) already on disk".to_string()),
        ];
        let lines = block_lines(
            &state(
                lines,
                None,
                ColorMode {
                    enabled: true,
                    truecolor: false,
                },
            ),
            80,
        );
        // Headlines are bold, indented details are dimmed.
        assert_eq!(lines[0], "\x1b[1mdownloading \"demo\" -> demo.bin\x1b[0m");
        assert_eq!(
            lines[1],
            "\x1b[38;5;241m  resume: 3 piece(s) already on disk\x1b[0m"
        );
    }

    #[test]
    fn the_bar_stays_without_fresh_progress_data() {
        // The monitor stops pushing once the download is done, but the bar
        // must keep its last state until the run settles.
        let state = state(
            vec![Line::Bar],
            Some(progress(1000, 0, 1_000_000.0, 1, 1)),
            ColorMode::off(),
        );
        let lines = block_lines(&state, 60);
        assert!(lines[1].starts_with(BAR_FULL));
        assert!(lines[1].ends_with(" 100% 1.0 MB/s [1/1]"));
    }

    #[test]
    fn lines_never_exceed_the_terminal_width() {
        let lines = vec![Line::Step(Step {
            label: "x".repeat(100),
            state: StepState::Running,
        })];
        let lines = block_lines(&state(lines, None, ColorMode::off()), 40);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].chars().count(), 40);
    }

    #[test]
    fn escapes_never_count_against_the_width() {
        // A colored line keeps all of its paint while its visible text is
        // cut to the width.
        let text = paint(
            &ColorMode {
                enabled: true,
                truecolor: false,
            },
            "38;5;42",
            &"y".repeat(60),
        );
        let cut = truncate(&text, 10);
        assert_eq!(visible_width(&cut), 10);
        assert!(cut.contains("\x1b[38;5;42m") && cut.ends_with("\x1b[0m"));
        assert_eq!(strip(&cut), "y".repeat(10));
    }

    #[test]
    fn the_palette_downgrades_to_the_256_color_palette() {
        // Apple system blue, slate gray and neon pink, the colors the bar,
        // its empties and the spinner paint with. The full palette search
        // picks the visually nearest cells; slate gray lands in the color
        // cube (#5f5f5f), closer than the grayscale ramp.
        assert_eq!(to256(APPLE_BLUE), 33);
        assert_eq!(to256(EMPTY_GRAY), 59);
        assert_eq!(to256(BLEND_END), 207);
    }

    #[test]
    fn the_plain_line_carries_every_number() {
        let line = plain_line(&progress(1000, 250, 4_200_000.0, 7, 31));
        assert!(line.contains("75.0%"));
        assert!(line.contains("4.2 MB/s"));
        assert!(line.contains("[7/31]"));
        // Units adapt to the transfer rate.
        let line = plain_line(&progress(10_000, 2_500, 50.0, 7, 31));
        assert!(line.contains("50 B/s"));
    }
}
