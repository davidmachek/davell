//! Making text from other people safe to show in a terminal.

pub const MAX_NAME_CHARS: usize = 50;

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

/// Single-line text (names, IDs, error messages): every control character,
/// including escape sequences and newlines, becomes '?'.
pub fn sanitize_line(s: &str) -> String {
    s.chars()
        .filter(|c| !is_bidi_control(*c))
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Message text: like `sanitize_line`, but newlines are kept (indented, so a
/// message can never look like a line printed by Davell itself).
pub fn sanitize_message(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().filter(|c| !is_bidi_control(*c)) {
        match c {
            '\n' => out.push_str("\n    "),
            '\t' => out.push_str("    "),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// A display name received from the network, or None if it is not usable.
pub fn clean_name(s: &str) -> Option<String> {
    let name = sanitize_line(s).trim().to_string();
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME_CHARS { None } else { Some(name) }
}

pub fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escapes() {
        let s = sanitize_line("hi\x1b[2J\x07\nfake\u{202e}");
        assert!(!s.contains('\x1b') && !s.contains('\n') && !s.contains('\u{202e}'));
        assert_eq!(clean_name("  \x1b[31mBob  "), Some("?[31mBob".to_string()));
        assert_eq!(clean_name(""), None);
        assert_eq!(clean_name(&"x".repeat(51)), None);
        assert!(sanitize_message("a\nb").contains("\n    b"));
    }
}
