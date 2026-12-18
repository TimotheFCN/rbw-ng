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
// A field that holds one line (a name, a username, a URI, a custom field) is
// printed with `printable`, which also replaces line breaks and tabs, so that
// it can't make a line of its own that reads as another field. Notes and
// passwords go through `printable_value`, which keeps them.
//
// The filter is applied at each print site rather than through a type that
// only printable text could go through: the sinks are a handful of functions
// in commands.rs and items.rs, and a newtype would have to be threaded
// through every display struct and the edit path (which needs the exact
// value). The tests in commands.rs cover `rbw list`'s lines, the `--full`
// display of an entry and the error for a name that matches several entries.

use std::borrow::Cow;
use std::io::IsTerminal as _;

// What a terminal acts on, or what makes text read as something else: C0 and
// C1 control characters (which include ESC, CR, LF, TAB, BEL and DEL), the
// line and paragraph separators, zero width characters and the byte order
// mark, the bidirectional marks, overrides and isolates, and the tag
// characters. The zero width joiner and non-joiner are left alone: Persian
// and Indic text needs them, as do emoji such as a woman technologist.
// bin/rbw-fzf has the same set as a Perl character class.
fn acts_on(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'
                | '\u{200e}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

// Whether stdout is a terminal, which interprets the bytes it is given.
pub fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

// The same for stderr, where error messages go.
pub fn stderr_is_terminal() -> bool {
    std::io::stderr().is_terminal()
}

// Whether an error message will be printed as text to a terminal, rather than
// as JSON (RBW_ERROR_FORMAT=json) or to a pipe, which both keep the exact
// bytes.
pub fn errors_to_terminal() -> bool {
    !crate::json_errors() && stderr_is_terminal()
}

// A name quoted in an error message, such as an entry name from the vault or
// one given on the command line: kept to one line when the error is printed
// as text to a terminal, so that it can't make a line of its own.
pub fn in_error(text: &str) -> Cow<'_, str> {
    printable(text, errors_to_terminal())
}

// For one line of output: every character a terminal acts on, including line
// breaks and tabs, becomes '?'. The text is borrowed back when nothing was
// replaced.
pub fn printable(text: &str, to_terminal: bool) -> Cow<'_, str> {
    replace(text, to_terminal, false)
}

// For a value that may legitimately span lines, such as notes or a password
// with a line break: '\n' and '\t' stay, since a terminal only lays them out.
pub fn printable_value(text: &str, to_terminal: bool) -> Cow<'_, str> {
    replace(text, to_terminal, true)
}

// A plain text error message as main prints it. The names it quotes were
// already kept to one line where the error was made (`errors_to_terminal`);
// the rest may span lines, such as the error output of a service manager.
pub fn error_message(error: &anyhow::Error, to_terminal: bool) -> String {
    printable_value(&format!("{error:#}"), to_terminal).into_owned()
}

// A line of diagnostics on stderr, beside a command's own error: a warning
// from the logger, or a failure that doesn't end the command. Such a line
// quotes what the agent and the server said, which another writer of the
// vault can choose (a cipherstring's type, say), so on a terminal it gets
// what an error message gets.
pub fn diagnostic(line: &str, to_terminal: bool) -> Cow<'_, str> {
    printable_value(line, to_terminal)
}

// Prints such a line.
pub fn warn(line: impl std::fmt::Display) {
    eprintln!("{}", diagnostic(&line.to_string(), stderr_is_terminal()));
}

// After a value printed to a terminal had characters replaced: copying it
// from the screen would give something else, so this says how to get the
// exact value. `how` names the way, such as "use --clipboard or --raw".
pub fn note_replaced(how: &str) {
    eprintln!(
        "note: characters that a terminal would act on were shown as '?'; \
         {how} for the exact value"
    );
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
    fn a_warning_that_quotes_the_vault_cannot_tell_a_terminal_what_to_do() {
        // the type of a cipherstring is whatever precedes its first dot
        let Err(error) =
            rbw::cipherstring::CipherString::new(&format!("{PAYLOAD}.AAAA"))
        else {
            panic!("a cipherstring of no known type was read")
        };
        let line = format!("WARN: failed to decrypt notes: {error}");
        assert!(!controllable(&line).is_empty(), "{line}");
        let printed = diagnostic(&line, true);
        assert!(controllable(&printed).is_empty(), "{printed}");
        assert_eq!(diagnostic(&line, false), line);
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
    fn invisible_characters_are_replaced() {
        for c in [
            '\u{061c}',  // arabic letter mark
            '\u{200b}',  // zero width space
            '\u{200e}',  // left-to-right mark
            '\u{200f}',  // right-to-left mark
            '\u{2028}',  // line separator
            '\u{2029}',  // paragraph separator
            '\u{2060}',  // word joiner
            '\u{2064}',  // invisible plus
            '\u{feff}',  // byte order mark
            '\u{e0001}', // language tag
            '\u{e0041}', // tag latin capital letter a
            '\u{e007f}', // cancel tag
        ] {
            let text = format!("a{c}b");
            assert_eq!(printable(&text, true), "a?b", "{c:?}");
            assert_eq!(printable_value(&text, true), "a?b", "{c:?}");
        }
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
        for text in [
            "github",
            "me@example.com",
            "Caf\u{e9} \u{1f512}",
            // right-to-left text needs no marks to be shown as it is
            "\u{05e9}\u{05dc}\u{05d5}\u{05dd}",
            // Persian with a zero width non-joiner, and an emoji sequence
            // with a zero width joiner
            "\u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}",
            "\u{1f469}\u{200d}\u{1f4bb}",
        ] {
            assert!(
                matches!(printable(text, true), Cow::Borrowed(_)),
                "{text}"
            );
            assert_eq!(printable(text, true), text);
        }
    }
}
