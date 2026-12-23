// Text from the vault is shown to a person, and a terminal acts on the
// control characters in it: an entry name like "ESC ]52;c;... BEL" sets the
// clipboard, a carriage return rewrites the line it is printed on, and a
// backspace erases what came before. Names, usernames, folders, URIs, notes
// and field names can be written by someone else (another member of an
// organization, for example), so they are made printable before they are
// printed.
//
// Writing to a pipe or a file keeps the exact bytes, as with any other
// command line tool, so scripts and the helpers in bin/ still get what the
// vault holds; a program that shows that output to a person can filter it the
// same way, and one that needs the exact bytes of an entry has JSON (`rbw
// item`, `--raw`) and the clipboard.
//
// Output with one record per line is the exception: `rbw list` and `rbw
// search`, the names of `--list-fields`, `rbw history`, a login's URIs and so
// on. A script reads a line as an entry and a tab as the next column, so a
// field with either in it could pass for an entry that isn't there. Such a
// field goes through `list_field`, which replaces line breaks and tabs in a
// pipe too, and leaves the other bytes there as they are. A single value
// (`rbw get` of a password, a note or a field) stays exact, and so does `rbw
// get --full`, whose notes and password may span lines anyway.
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

use rbw::text::marked;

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

// For one field of output that has one record per line: as `printable` on a
// terminal, and in a pipe line breaks and tabs become '?' too, so that the
// field can't make a line or a column of its own.
pub fn list_field(text: &str, to_terminal: bool) -> Cow<'_, str> {
    if to_terminal {
        return printable(text, true);
    }
    if text.contains(separates) {
        Cow::Owned(text.replace(separates, "?"))
    } else {
        Cow::Borrowed(text)
    }
}

// What ends a line or a column for a program that reads one record per line:
// a tab, and what common line readers take for a line break. Most stop at LF,
// CR or CRLF; the others are where Python's str.splitlines also splits.
fn separates(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '\u{1c}'
            ..='\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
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
    to_stderr(diagnostic(&line.to_string(), stderr_is_terminal()));
}

// Prints a line on stderr, if anything still reads it: eprintln! panics when
// the terminal is closed or the reader of the pipe is gone, which would end
// rbw in the middle of what it was doing.
pub fn to_stderr(line: impl std::fmt::Display) {
    use std::io::Write as _;

    let _ = writeln!(std::io::stderr(), "{line}");
}

// After a printed value had characters replaced: copying it from the screen,
// or reading it from the pipe, would give something else, so this says how to
// get the exact value. `how` names the way, such as "use --clipboard or
// --raw".
pub fn note_replaced(how: &str, to_terminal: bool) {
    let what = if to_terminal {
        "characters that a terminal would act on"
    } else {
        "line breaks and tabs in a value"
    };
    to_stderr(format_args!(
        "note: {what} were shown as '?'; {how} for the exact value"
    ));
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
    let mut chars = marked(text).peekable();
    while let Some((c, acted_on)) = chars.next() {
        let next = chars.peek().map(|(c, _)| *c);
        if acted_on && !lays_out(c, next, keep_layout) {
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
        marked(text)
            .filter(|(c, acted_on)| *acted_on && !matches!(c, '\n' | '\t'))
            .map(|(c, _)| c)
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
    fn a_list_field_never_ends_its_line_or_its_column() {
        // where Python's str.splitlines splits, and the tab
        let separators =
            "\t\n\u{b}\u{c}\r\u{1c}\u{1d}\u{1e}\u{85}\u{2028}\u{2029}";
        for c in separators.chars() {
            for to_terminal in [false, true] {
                assert_eq!(
                    list_field(&format!("a{c}b"), to_terminal),
                    "a?b",
                    "{c:?}"
                );
            }
        }
        assert_eq!(list_field("a\r\nb", false), "a??b");
    }

    #[test]
    fn a_list_field_in_a_pipe_keeps_its_other_bytes() {
        assert_eq!(list_field(PAYLOAD, false), PAYLOAD.replace('\r', "?"));
        assert_eq!(list_field(PAYLOAD, true), printable(PAYLOAD, true));
        let text = " \u{1b}[2K\u{7}\u{0}\u{1f}\u{202e} ? \u{1f469}\u{200d}";
        assert!(matches!(list_field(text, false), Cow::Borrowed(_)));
        assert_eq!(list_field(text, false), text);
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
            '\u{ad}',    // soft hyphen
            '\u{34f}',   // combining grapheme joiner
            '\u{115f}',  // hangul choseong filler
            '\u{1160}',  // hangul jungseong filler
            '\u{180b}',  // mongolian free variation selector one
            '\u{180e}',  // mongolian vowel separator
            '\u{200c}',  // zero width non-joiner
            '\u{200d}',  // zero width joiner
            '\u{3164}',  // hangul filler
            '\u{fe00}',  // variation selector-1
            '\u{fe0f}',  // variation selector-16
            '\u{ffa0}',  // halfwidth hangul filler
            '\u{e0100}', // variation selector-17
            '\u{e01ef}', // variation selector-256
        ] {
            let text = format!("a{c}b");
            assert_eq!(printable(&text, true), "a?b", "{c:?}");
            assert_eq!(printable_value(&text, true), "a?b", "{c:?}");
        }
    }

    #[test]
    fn what_changes_the_character_before_it_counts_only_once() {
        for (text, shown) in [
            // a second selector or joiner has nothing left to change
            ("\u{2764}\u{fe0f}\u{fe0f}", "\u{2764}\u{fe0f}?"),
            ("\u{1f469}\u{200d}\u{200d}", "\u{1f469}\u{200d}?"),
            ("\u{e9}\u{fe0f}", "\u{e9}?"),
            ("\u{443}\u{200d}", "\u{443}?"),
            ("\u{6771}\u{200d}\u{4eac}", "\u{6771}?\u{4eac}"),
            ("\u{d55c}\u{200c}\u{ad6d}", "\u{d55c}?\u{ad6d}"),
            ("\u{30ab}\u{200c}\u{30ca}", "\u{30ab}?\u{30ca}"),
            ("\u{200d}\u{1f469}", "?\u{1f469}"),
            // digits only take one in a keycap
            ("1\u{fe0f}2", "1?2"),
        ] {
            assert_eq!(printable(text, true), shown);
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
            // with a variation selector: a red heart, one on fire, a
            // rainbow flag and a keycap
            "\u{2764}\u{fe0f}",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}",
            "1\u{fe0f}\u{20e3}",
            // one with a skin tone
            "\u{1f469}\u{1f3fd}\u{200d}\u{1f4bb}",
            // the Japanese city of Katsuragi, with its own form of a letter
            "\u{845b}\u{e0100}\u{57ce}\u{5e02}",
            // Hindi with a joiner, and Mongolian with a vowel separator and
            // a variation selector
            "\u{915}\u{94d}\u{200d}\u{937}",
            "\u{182a}\u{1820}\u{1836}\u{180e}\u{1820}",
            "\u{1828}\u{180b}\u{180e}\u{1820}",
            // Korean needs no fillers
            "\u{d55c}\u{ae00}",
        ] {
            assert!(
                matches!(printable(text, true), Cow::Borrowed(_)),
                "{text}"
            );
            assert_eq!(printable(text, true), text);
        }
    }
}
