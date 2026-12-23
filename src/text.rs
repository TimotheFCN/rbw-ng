// What a terminal acts on, or what makes text read as something else: C0 and
// C1 control characters (which include ESC, CR, LF, TAB, BEL and DEL), the
// line and paragraph separators, the bidirectional marks, overrides and
// isolates, and characters that show nothing, with which two names can look
// the same. bin/rbw-fzf and bin/rbw-rofi have the same rules as a Perl
// pattern.
//
// Some that show nothing are part of how emoji and some scripts are written:
// the joiners, the variation selectors, and the vowel separator of
// Mongolian. They only count after a character that they can change, so
// `before` and `next` are the characters around this one.
pub fn acts_on(before: Option<char>, c: char, next: Option<char>) -> bool {
    match c {
        // zero width non-joiner and joiner: in Arabic, Persian and Indic
        // text, and in emoji made of several
        '\u{200c}' | '\u{200d}' => !before.is_some_and(joins),
        // variation selectors: emoji, ideographs in Japanese names, symbols
        '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}' => {
            !(before.is_some_and(has_variations)
                // a keycap, such as 1️⃣
                || before.is_some_and(|c| {
                    c.is_ascii_digit() || matches!(c, '#' | '*')
                }) && next == Some('\u{20e3}'))
        }
        '\u{180b}'..='\u{180d}' | '\u{180f}' => {
            !before.is_some_and(is_mongolian)
        }
        '\u{180e}' => !before.is_some_and(|c| {
            is_mongolian(c)
                || matches!(c, '\u{180b}'..='\u{180d}' | '\u{180f}')
        }),
        c => c.is_control() || shows_nothing(c),
    }
}

// The characters of a text, each with whether a terminal acts on it.
pub fn marked(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut before = None;
    let mut chars = text.chars().peekable();
    std::iter::from_fn(move || {
        let c = chars.next()?;
        let acted_on = acts_on(before, c, chars.peek().copied());
        before = Some(c);
        Some((c, acted_on))
    })
}

// Unicode's default ignorable characters but those that acts_on treats on
// their own, and the line and paragraph separators.
fn shows_nothing(c: char) -> bool {
    matches!(
        c,
        // soft hyphen
        '\u{ad}'
            // combining grapheme joiner
            | '\u{34f}'
            | '\u{61c}'
            // Hangul fillers
            | '\u{115f}'..='\u{1160}'
            // inherent vowels of Khmer, which Unicode advises against
            | '\u{17b4}'..='\u{17b5}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            // format controls of shorthand and of music
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            // tags, and what is reserved around the variation selectors
            | '\u{e0000}'..='\u{e0fff}'
    )
}

// Whether a character may join the next one: not the letters of Europe,
// punctuation, Hangul, kana and ideographs.
fn joins(c: char) -> bool {
    c >= '\u{590}'
        && !shows_nothing(c)
        && !matches!(
            c,
            '\u{1100}'..='\u{11ff}'
                | '\u{2000}'..='\u{20ff}'
                | '\u{2e80}'..='\u{a4cf}'
                | '\u{a960}'..='\u{a97f}'
                | '\u{ac00}'..='\u{d7ff}'
                | '\u{f900}'..='\u{faff}'
                | '\u{fe30}'..='\u{fe4f}'
                | '\u{ff00}'..='\u{ffef}'
                | '\u{20000}'..='\u{3ffff}'
        )
}

// The blocks with characters that Unicode defines variations of.
fn has_variations(c: char) -> bool {
    matches!(
        c,
        '\u{a9}'
            | '\u{ae}'
            // Myanmar
            | '\u{1000}'..='\u{109f}'
            | '\u{aa60}'..='\u{aa7f}'
            | '\u{203c}'
            | '\u{2049}'
            // symbols, from the letterlike ones to arrows
            | '\u{2100}'..='\u{2bff}'
            // ideographs and their punctuation
            | '\u{3001}'..='\u{303d}'
            | '\u{3297}'
            | '\u{3299}'
            | '\u{3400}'..='\u{9fff}'
            | '\u{f900}'..='\u{faff}'
            | '\u{ff01}'..='\u{ff1f}'
            | '\u{20000}'..='\u{3ffff}'
            // Phags-pa
            | '\u{a840}'..='\u{a877}'
            // emoji
            | '\u{1f000}'..='\u{1faff}'
    )
}

fn is_mongolian(c: char) -> bool {
    matches!(c, '\u{1820}'..='\u{18aa}')
}
