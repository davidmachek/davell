//! Terminal output: colors and printing that does not mess up the prompt.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static COLOR: AtomicBool = AtomicBool::new(false);
static PRINTER: Mutex<Option<Box<dyn rustyline::ExternalPrinter + Send>>> = Mutex::new(None);

pub fn init(no_color: bool) {
    let enabled = !no_color
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    COLOR.store(enabled, Ordering::Relaxed);
}

fn paint(code: &str, s: &str) -> String {
    if COLOR.load(Ordering::Relaxed) { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

pub fn bold(s: &str) -> String { paint("1", s) }
pub fn dim(s: &str) -> String { paint("2", s) }
pub fn red(s: &str) -> String { paint("31", s) }
pub fn green(s: &str) -> String { paint("32", s) }
pub fn yellow(s: &str) -> String { paint("33", s) }
pub fn magenta(s: &str) -> String { paint("35", s) }
pub fn cyan(s: &str) -> String { paint("36", s) }

/// Once the line editor runs, output from other threads goes through it, so
/// incoming messages appear above the prompt instead of in the middle of it.
pub fn set_printer(p: Box<dyn rustyline::ExternalPrinter + Send>) {
    *PRINTER.lock().unwrap() = Some(p);
}

pub fn say(s: impl AsRef<str>) {
    let s = s.as_ref();
    let mut printer = PRINTER.lock().unwrap();
    if let Some(p) = printer.as_mut()
        && p.print(format!("{s}\n")).is_ok() {
            return;
        }
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{s}");
    let _ = out.flush();
}

pub fn blank() { say(""); }
pub fn ok(s: impl AsRef<str>) { say(format!("{} {}", green("✓"), s.as_ref())); }
pub fn warn(s: impl AsRef<str>) { say(format!("{} {}", yellow("!"), yellow(s.as_ref()))); }
pub fn err(s: impl AsRef<str>) { say(format!("{} {}", red("✗"), s.as_ref())); }
pub fn hint(s: impl AsRef<str>) { say(dim(s.as_ref())); }

/// Read a line before the line editor exists (setup and login).
pub fn read_line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(['\r', '\n']).to_string()),
    }
}

/// Read a password without showing it. Without a terminal (scripts, pipes)
/// it is read as a normal line from standard input.
pub fn read_password(prompt: &str) -> Option<zeroize::Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).ok().map(zeroize::Zeroizing::new)
    } else {
        read_line(prompt).map(zeroize::Zeroizing::new)
    }
}

pub fn ago(timestamp: f64) -> String {
    let secs = (davell::protocol::now_secs() - timestamp).max(0.0) as u64;
    match secs {
        0..=59 => "just now".into(),
        60..=3599 => plural(secs / 60, "minute"),
        3600..=86399 => plural(secs / 3600, "hour"),
        _ => plural(secs / 86400, "day"),
    }
}

fn plural(n: u64, unit: &str) -> String {
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

/// Pad to a display width (names can contain wide characters).
pub fn pad(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n >= width { format!("{s} ") } else { format!("{s}{}", " ".repeat(width - n)) }
}
