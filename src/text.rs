// What a terminal acts on, or what makes text read as something else: C0 and
// C1 control characters (which include ESC, CR, LF, TAB, BEL and DEL), the
// line and paragraph separators, zero width characters and the byte order
// mark, the bidirectional marks, overrides and isolates, and the tag
// characters. The zero width joiner and non-joiner are left alone: Persian
// and Indic text needs them, as do emoji such as a woman technologist.
// bin/rbw-fzf has the same set as a Perl character class.
pub fn acts_on(c: char) -> bool {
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
