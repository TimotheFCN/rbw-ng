// Text from the vault is shown to a person, and a terminal acts on the
// control characters in it: an entry name like "ESC ]52;c;... BEL" sets the
// clipboard, a carriage return rewrites the line it is printed on, and a
// backspace erases what came before. Names, usernames, folders, URIs, notes
// and field names can be written by someone else (another member of an
// organization, for example), so they are made printable before they are
// printed.
//
// Only text that goes to a terminal is changed. Writing to a pipe or a file
// keeps the exact bytes, as with any other command line tool, so scripts and
// the helpers in bin/ still get what the vault holds; a program that shows
// that output to a person can filter it the same way, and one that needs the
// exact bytes of an entry has JSON (`rbw item`, `--raw`) and the clipboard.
//
// The filter is applied at each print site rather than through a type that
// only printable text could go through: the sinks are a handful of functions
// in commands.rs and items.rs, a newtype would have to be threaded through
// every display struct and the edit path (which needs the exact value), and
// the sites are covered by tests.

use std::borrow::Cow;
use std::io::IsTerminal as _;

// What a terminal acts on: C0 and C1 control characters (which include ESC,
// CR, LF, TAB, BEL and DEL), and the bidirectional overrides and isolates,
// which can make a name read as something else.
fn acts_on(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// Whether stdout is a terminal, which interprets the bytes it is given.
pub fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

// The same for stderr, where error messages go.
pub fn stderr_is_terminal() -> bool {
    std::io::stderr().is_terminal()
}

// For one line of output: every character a terminal acts on, including line
// breaks and tabs, becomes '?'.
pub fn printable(text: &str, to_terminal: bool) -> Cow<'_, str> {
    replace(text, to_terminal, false)
}

// For a value that may legitimately span lines, such as notes or a password
// with a line break: '\n' and '\t' stay, since a terminal only lays them out.
pub fn printable_value(text: &str, to_terminal: bool) -> Cow<'_, str> {
    replace(text, to_terminal, true)
}

// Whether a character only lays text out, which a value may do: a line break,
// a tab, or the CR of a CRLF pair, as a note pasted from Windows has.
fn lays_out(c: char, next: Option<char>, keep_layout: bool) -> bool {
    keep_layout
        && (matches!(c, '\n' | '\t') || (c == '\r' && next == Some('\n')))
}

fn replace(text: &str, to_terminal: bool, keep_layout: bool) -> Cow<'_, str> {
    if !to_terminal {
        return Cow::Borrowed(text);
    }
    let mut printed = String::with_capacity(text.len());
    let mut changed = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if acts_on(c) && !lays_out(c, chars.peek().copied(), keep_layout) {
            printed.push('?');
            changed = true;
        } else {
            printed.push(c);
        }
    }
    if changed {
        Cow::Owned(printed)
    } else {
        Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // what the agent returns for a name that another vault writer chose
    const PAYLOAD: &str =
        "AUDIT\u{1b}]52;c;RVZJTA==\u{7}\rspoofed\u{1b}[2KEND";

    fn controllable(text: &str) -> Vec<char> {
        text.chars()
            .filter(|c| acts_on(*c) && !matches!(c, '\n' | '\t'))
            .collect()
    }

    #[test]
    fn a_terminal_cannot_be_told_what_to_do() {
        let printed = printable(PAYLOAD, true);
        assert!(controllable(&printed).is_empty(), "{printed}");
        // the bytes are still readable as text
        assert!(printed.starts_with("AUDIT"));
        assert!(printed.ends_with("END"));
    }

    #[test]
    fn a_pipe_keeps_the_exact_bytes() {
        assert_eq!(printable(PAYLOAD, false), PAYLOAD);
        assert_eq!(
            printable_value("one\ntwo\u{1b}[2K", false),
            "one\ntwo\u{1b}[2K"
        );
    }

    #[test]
    fn bidirectional_overrides_are_replaced_too() {
        assert_eq!(printable("abc\u{202e}def", true), "abc?def");
        assert_eq!(printable("a\u{2066}b\u{2069}c", true), "a?b?c");
    }

    #[test]
    fn a_value_may_keep_its_line_breaks_and_tabs() {
        assert_eq!(
            printable_value("one\ntwo\tthree\rfour", true),
            "one\ntwo\tthree?four"
        );
        // the CR of a CRLF pair only ends the line, as in a note pasted from
        // Windows; a CR on its own would rewrite the line
        assert_eq!(printable_value("one\r\ntwo\r\n", true), "one\r\ntwo\r\n");
        // but a list line may not, since a tab there would shift the fields
        assert_eq!(printable("one\ntwo\tthree", true), "one?two?three");
    }

    #[test]
    fn plain_text_is_left_alone() {
        for text in ["github", "me@example.com", "Caf\u{e9} \u{1f512}"] {
            assert!(
                matches!(printable(text, true), Cow::Borrowed(_)),
                "{text}"
            );
            assert_eq!(printable(text, true), text);
        }
    }
}
