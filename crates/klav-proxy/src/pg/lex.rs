//! PostgreSQL's lexical grammar (`src/backend/parser/scan.l`), done
//! exactly for what the SQL guard needs (ADR 0052 §9.4), with
//! `standard_conforming_strings = on` and `client_encoding = UTF8` pinned
//! by the proxy (§9.3).
//!
//! The lexer works on bytes. Every delimiter it looks for is ASCII, and in
//! UTF-8 no byte of a multi-byte character is ASCII, so a byte scan finds
//! exactly the delimiters PostgreSQL finds. It never recurses: nested
//! block comments are a counter. Anything PostgreSQL would reject, or that
//! this lexer is not sure it reads the way PostgreSQL does, is an error,
//! which the classifier turns into `unknown`.

/// One token. Strings, numbers and parameters keep no text: they are
/// data, and the guard never looks inside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tok {
    /// An unquoted identifier or keyword, folded to ASCII lower case as
    /// PostgreSQL folds it (non-ASCII bytes stay as they are).
    Word(String),
    /// A quoted identifier. `text` is `"…"` decoded (`""` is `"`);
    /// `unicode` marks `U&"…"`, whose text is left undecoded and never
    /// matches a name the guard knows.
    QIdent {
        text: String,
        unicode: bool,
    },
    /// A string constant of any kind (`'…'`, `E'…'`, `N'…'`, `B'…'`,
    /// `X'…'`, `U&'…'`, `$tag$…$tag$`). `unicode` marks `U&'…'`;
    /// `escape_char` is set on a plain `'…'` whose content is exactly one
    /// character PostgreSQL accepts after `UESCAPE`.
    Str {
        unicode: bool,
        escape_char: bool,
    },
    /// A numeric constant.
    Num,
    /// A positional parameter, `$1`.
    Param,
    /// An operator (opaque: operators are not checked, risk 117).
    Op,
    /// `::`
    Cast,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    Colon,
}

/// Why the input can't be lexed. The classifier only needs to know that it
/// failed; the reason is for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LexError {
    Nul,
    UnterminatedString,
    UnterminatedQuotedIdent,
    EmptyQuotedIdent,
    UnterminatedComment,
    UnterminatedDollarQuote,
    /// A `$` that starts neither a parameter nor a dollar quote.
    StrayDollar,
    /// Digits followed by identifier characters (`1abc`, `$1abc`), which
    /// PostgreSQL 15+ rejects and older servers split differently.
    TrailingJunk,
    /// A character PostgreSQL's grammar has no token for (`\`, `{`, a
    /// control character).
    Other,
    /// `UESCAPE` after a `U&` token without exactly one valid escape
    /// character in a plain string.
    BadUescape,
}

fn is_space(b: u8) -> bool {
    // scan.l: space [ \t\n\r\f\v]
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit() || b == b'$'
}

fn is_dolq_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

fn is_op_char(b: u8) -> bool {
    // scan.l: op_chars [\~\!\@\#\^\&\|\`\?\+\-\*\/\%\<\>\=]
    matches!(
        b,
        b'~' | b'!'
            | b'@'
            | b'#'
            | b'^'
            | b'&'
            | b'|'
            | b'`'
            | b'?'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'<'
            | b'>'
            | b'='
    )
}

/// Lexes `sql` into tokens, dropping whitespace and comments.
pub(crate) fn lex(sql: &str) -> Result<Vec<Tok>, LexError> {
    let s = sql.as_bytes();
    if s.contains(&0) {
        return Err(LexError::Nul);
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if is_space(b) {
            i += 1;
            continue;
        }
        // Comments.
        if b == b'-' && s.get(i + 1) == Some(&b'-') {
            i = skip_line_comment(s, i);
            continue;
        }
        if b == b'/' && s.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(s, i)?;
            continue;
        }
        // Prefixed strings and identifiers: the prefix only counts at the
        // start of a token, so `abce'x'` is the identifier `abce` and a
        // plain string, as in PostgreSQL.
        let next = s.get(i + 1).copied();
        let prefixed = match b {
            b'e' | b'E' if next == Some(b'\'') => Some((2, StrMode::Escape)),
            b'n' | b'N' if next == Some(b'\'') => Some((2, StrMode::Standard)),
            b'b' | b'B' | b'x' | b'X' if next == Some(b'\'') => Some((2, StrMode::Bit)),
            b'u' | b'U' if next == Some(b'&') && s.get(i + 2) == Some(&b'\'') => {
                Some((3, StrMode::Standard))
            }
            _ => None,
        };
        if let Some((skip, mode)) = prefixed {
            let (end, _) = lex_string(s, i + skip, mode)?;
            i = end;
            out.push(Tok::Str {
                unicode: skip == 3,
                escape_char: false,
            });
            continue;
        }
        if (b == b'u' || b == b'U') && next == Some(b'&') && s.get(i + 2) == Some(&b'"') {
            let (end, text) =
                skip_quoted_ident(s, i + 3).ok_or(LexError::UnterminatedQuotedIdent)?;
            if text.is_empty() {
                return Err(LexError::EmptyQuotedIdent);
            }
            i = end;
            out.push(Tok::QIdent {
                text,
                unicode: true,
            });
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            while i < s.len() && is_ident_cont(s[i]) {
                i += 1;
            }
            // Valid UTF-8 in, ASCII folded: still valid UTF-8.
            let word = sql[start..i].to_ascii_lowercase();
            out.push(Tok::Word(word));
            continue;
        }
        match b {
            b'\'' => {
                let (end, text) = lex_string(s, i + 1, StrMode::Standard)?;
                i = end;
                out.push(Tok::Str {
                    unicode: false,
                    escape_char: uescape_char_ok(&text),
                });
            }
            b'"' => {
                let (end, text) =
                    skip_quoted_ident(s, i + 1).ok_or(LexError::UnterminatedQuotedIdent)?;
                if text.is_empty() {
                    return Err(LexError::EmptyQuotedIdent);
                }
                i = end;
                out.push(Tok::QIdent {
                    text,
                    unicode: false,
                });
            }
            b'$' => {
                let (end, tok) = lex_dollar(s, i)?;
                i = end;
                out.push(tok);
            }
            b'0'..=b'9' => {
                i = lex_number(s, i)?;
                out.push(Tok::Num);
            }
            b'.' if s.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                i = lex_number(s, i)?;
                out.push(Tok::Num);
            }
            b'.' => {
                if s.get(i + 1) == Some(&b'.') {
                    // `..` (dot_dot), only valid in PL/pgSQL.
                    i += 2;
                    out.push(Tok::Op);
                } else {
                    i += 1;
                    out.push(Tok::Dot);
                }
            }
            b':' => {
                if s.get(i + 1) == Some(&b':') {
                    i += 2;
                    out.push(Tok::Cast);
                } else if s.get(i + 1) == Some(&b'=') {
                    i += 2;
                    out.push(Tok::Op);
                } else {
                    i += 1;
                    out.push(Tok::Colon);
                }
            }
            b'(' => {
                i += 1;
                out.push(Tok::LParen);
            }
            b')' => {
                i += 1;
                out.push(Tok::RParen);
            }
            b'[' => {
                i += 1;
                out.push(Tok::LBracket);
            }
            b']' => {
                i += 1;
                out.push(Tok::RBracket);
            }
            b',' => {
                i += 1;
                out.push(Tok::Comma);
            }
            b';' => {
                i += 1;
                out.push(Tok::Semi);
            }
            _ if is_op_char(b) => {
                // The longest run of operator characters, cut where a
                // comment starts inside it (scan.l's `operator` rule).
                let start = i;
                while i < s.len() && is_op_char(s[i]) {
                    if i > start
                        && ((s[i] == b'-' && s[i - 1] == b'-')
                            || (s[i] == b'*' && s[i - 1] == b'/'))
                    {
                        i -= 1;
                        break;
                    }
                    i += 1;
                }
                if i > start {
                    out.push(Tok::Op);
                }
            }
            _ => return Err(LexError::Other),
        }
    }
    check_uescape(&out)?;
    Ok(out)
}

fn skip_line_comment(s: &[u8], mut i: usize) -> usize {
    // scan.l: comment ("--"{non_newline}*), non_newline [^\n\r]
    while i < s.len() && s[i] != b'\n' && s[i] != b'\r' {
        i += 1;
    }
    i
}

fn skip_block_comment(s: &[u8], mut i: usize) -> Result<usize, LexError> {
    // PostgreSQL nests block comments.
    let mut depth: usize = 0;
    while i < s.len() {
        if s[i] == b'/' && s.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if s[i] == b'*' && s.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(LexError::UnterminatedComment)
}

/// Skips a quoted identifier, where `""` is one `"`. `i` is just past the
/// opening quote. Returns the index past the closing quote and the
/// decoded text.
fn skip_quoted_ident(s: &[u8], mut i: usize) -> Option<(usize, String)> {
    let mut text = Vec::new();
    while i < s.len() {
        if s[i] == b'"' {
            if s.get(i + 1) == Some(&b'"') {
                text.push(b'"');
                i += 2;
                continue;
            }
            // Valid UTF-8 in and `"` is ASCII: the bytes between are too.
            return Some((i + 1, String::from_utf8(text).ok()?));
        }
        text.push(s[i]);
        i += 1;
    }
    None
}

/// How the body of a quoted string is read (scan.l's `xq`, `xe` and `xb`
/// states; `N'…'` and `U&'…'` read as `xq`, `X'…'` as `xb`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum StrMode {
    /// `'…'`: `''` is a quote, nothing else escapes.
    Standard,
    /// `E'…'`: `''`, and a backslash takes the next byte.
    Escape,
    /// `B'…'`, `X'…'`: the first quote ends it (no `''`).
    Bit,
}

/// Lexes a quoted string whose opening quote is just before `i`,
/// including PostgreSQL's continuation: a closing quote followed by
/// whitespace with a newline (and `--` comments, never `/* */`) and
/// another quote continues the same string in the same mode, so an
/// `E'…'` continued on the next line still reads backslash escapes.
/// Returns the index past the last closing quote and, for `Standard`, the
/// decoded text.
fn lex_string(s: &[u8], mut i: usize, mode: StrMode) -> Result<(usize, String), LexError> {
    let mut text = Vec::new();
    loop {
        // The body, up to its closing quote.
        loop {
            match s.get(i) {
                None => return Err(LexError::UnterminatedString),
                Some(b'\\') if mode == StrMode::Escape => {
                    i += 2;
                }
                Some(b'\'') if mode != StrMode::Bit && s.get(i + 1) == Some(&b'\'') => {
                    text.push(b'\'');
                    i += 2;
                }
                Some(b'\'') => {
                    i += 1;
                    break;
                }
                Some(&c) => {
                    text.push(c);
                    i += 1;
                }
            }
        }
        match quote_continue(s, i) {
            Some(next) => i = next,
            None => break,
        }
    }
    let text = if mode == StrMode::Standard {
        // Valid UTF-8 in and `'` is ASCII: the bytes between are too.
        String::from_utf8(text).unwrap_or_default()
    } else {
        String::new()
    };
    Ok((i, text))
}

/// scan.l's `quotecontinue` from just past a closing quote:
/// `{horiz_whitespace}*{newline}{special_whitespace}*{quote}`, where
/// `horiz_whitespace` is a horizontal space or a `--` comment and
/// `special_whitespace` is spaces or a `--` comment followed by a
/// newline. Returns the index past the continuing quote.
fn quote_continue(s: &[u8], mut i: usize) -> Option<usize> {
    let is_newline = |b: u8| b == b'\n' || b == b'\r';
    // {horiz_whitespace}*
    loop {
        match s.get(i) {
            Some(b' ' | b'\t' | 0x0c | 0x0b) => i += 1,
            Some(b'-') if s.get(i + 1) == Some(&b'-') => i = skip_line_comment(s, i),
            _ => break,
        }
    }
    // {newline}
    if !s.get(i).is_some_and(|&b| is_newline(b)) {
        return None;
    }
    i += 1;
    // {special_whitespace}*
    loop {
        match s.get(i) {
            Some(&b) if is_space(b) => i += 1,
            Some(b'-') if s.get(i + 1) == Some(&b'-') => {
                let end = skip_line_comment(s, i);
                if !s.get(end).is_some_and(|&b| is_newline(b)) {
                    return None;
                }
                i = end + 1;
            }
            _ => break,
        }
    }
    (s.get(i) == Some(&b'\'')).then_some(i + 1)
}

/// A `$` at the start of a token: a parameter (`$1`) or a dollar quote
/// (`$tag$…$tag$`, `$$…$$`).
fn lex_dollar(s: &[u8], i: usize) -> Result<(usize, Tok), LexError> {
    let mut j = i + 1;
    if s.get(j).is_some_and(u8::is_ascii_digit) {
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        if j < s.len() && is_ident_cont(s[j]) {
            return Err(LexError::TrailingJunk);
        }
        return Ok((j, Tok::Param));
    }
    if s.get(j).is_some_and(|&b| is_ident_start(b)) {
        j += 1;
        while j < s.len() && is_dolq_cont(s[j]) {
            j += 1;
        }
    }
    if s.get(j) != Some(&b'$') {
        return Err(LexError::StrayDollar);
    }
    let delim = &s[i..=j];
    let body = j + 1;
    // The body ends at the first exact occurrence of the opening delimiter
    // (scan.l pushes back the last `$` of any other delimiter, which comes
    // to the same thing).
    let end = s[body..]
        .windows(delim.len())
        .position(|w| w == delim)
        .ok_or(LexError::UnterminatedDollarQuote)?;
    Ok((
        body + end + delim.len(),
        Tok::Str {
            unicode: false,
            escape_char: false,
        },
    ))
}

/// A numeric constant: decimal digits with `_` between digits, an
/// optional fraction and exponent. Identifier characters right after it
/// are an error (PostgreSQL 15+ says "trailing junk"; older servers split
/// it into a number and a name, so it is never safe to guess). That makes
/// `0x1F`, `0o17` and `0b101` errors too, which only costs an approval.
fn lex_number(s: &[u8], mut i: usize) -> Result<usize, LexError> {
    let digits = |s: &[u8], mut i: usize| {
        while i < s.len()
            && (s[i].is_ascii_digit()
                || (s[i] == b'_' && s.get(i + 1).is_some_and(u8::is_ascii_digit)))
        {
            i += 1;
        }
        i
    };
    i = digits(s, i);
    if s.get(i) == Some(&b'.') && s.get(i + 1) != Some(&b'.') {
        i = digits(s, i + 1);
    }
    if matches!(s.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(s.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        if s.get(j).is_some_and(u8::is_ascii_digit) {
            i = digits(s, j);
        } else {
            return Err(LexError::TrailingJunk);
        }
    }
    if i < s.len() && is_ident_cont(s[i]) {
        return Err(LexError::TrailingJunk);
    }
    Ok(i)
}

/// Whether a plain string's content is one character PostgreSQL accepts
/// after `UESCAPE`: not a hex digit, `+`, `'`, `"` or whitespace.
fn uescape_char_ok(text: &str) -> bool {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => {
            !(c.is_ascii_hexdigit()
                || c == '+'
                || c == '\''
                || c == '"'
                || (c.is_ascii() && is_space(c as u8)))
        }
        _ => false,
    }
}

/// `UESCAPE` right after a `U&` token must be followed by a plain string
/// holding one valid escape character. Elsewhere `uescape` is an ordinary
/// name, as in PostgreSQL.
fn check_uescape(toks: &[Tok]) -> Result<(), LexError> {
    for (k, t) in toks.iter().enumerate() {
        if !matches!(t, Tok::Word(w) if w == "uescape") || k == 0 {
            continue;
        }
        let after_unicode = matches!(
            toks[k - 1],
            Tok::Str { unicode: true, .. } | Tok::QIdent { unicode: true, .. }
        );
        if after_unicode
            && !matches!(
                toks.get(k + 1),
                Some(Tok::Str {
                    unicode: false,
                    escape_char: true
                })
            )
        {
            return Err(LexError::BadUescape);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(sql: &str) -> Vec<String> {
        lex(sql)
            .expect("lexes")
            .into_iter()
            .filter_map(|t| match t {
                Tok::Word(w) => Some(w),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn strings_and_comments_hide_words() {
        assert_eq!(words("SELECT 'a''DELETE' FROM t"), ["select", "from", "t"]);
        assert_eq!(words("SELECT E'\\' DELETE' x"), ["select", "x"]);
        // standard_conforming_strings = on: the backslash is a character.
        assert_eq!(words("SELECT '\\' delete"), ["select", "delete"]);
        assert_eq!(words("SELECT /* a /* DELETE */ b */ 1"), ["select"]);
        assert_eq!(words("SELECT 1 -- DELETE\n, 2"), ["select"]);
        assert_eq!(
            words("SELECT $$ DELETE $$, $a$ $$ DELETE $$ $a$"),
            ["select"]
        );
        assert_eq!(words("SELECT $a$x$ab$DELETE$a$ y"), ["select", "y"]);
        assert_eq!(words("SELECT \"DELETE\""), ["select"]);
        assert_eq!(
            words("SELECT U&'\\0041' UESCAPE '!'"),
            ["select", "uescape"]
        );
    }

    #[test]
    fn strings_continue_across_newlines_in_their_mode() {
        // E'' continued on the next line still reads `\'` as a quote.
        assert_eq!(words("SELECT E'x'\n'\\'' , 2 -- '"), ["select"]);
        assert_eq!(
            words("SELECT E'x'\n'\\'' ; DELETE FROM t; --'"),
            ["select", "delete", "from", "t"]
        );
        // `--` comments may sit in the gap; `/* */` may not.
        assert_eq!(words("SELECT 'a' -- c\n  'b' x"), ["select", "x"]);
        assert_eq!(
            lex("SELECT 'a' /* c */\n'b'").expect("lexes").len(),
            3,
            "two strings, no continuation"
        );
        // No newline: no continuation (two constants, a syntax error).
        assert_eq!(lex("SELECT 'a' 'b'").expect("lexes").len(), 3);
        // In B'' a doubled quote ends the string and starts another.
        assert_eq!(lex("SELECT B'1''x'").expect("lexes").len(), 3);
    }

    #[test]
    fn identifiers_follow_postgres() {
        // `$` continues an identifier, so this is one name.
        assert_eq!(words("SELECT a$$b$$"), ["select", "a$$b$$"]);
        // A prefix only at the start of a token.
        assert_eq!(words("SELECT abce'x'"), ["select", "abce"]);
        // ASCII folding only.
        assert_eq!(words("SÉLECT"), ["sÉlect"]);
        assert_eq!(words("SELECT\u{b}1"), ["select"]);
    }

    #[test]
    fn operators_stop_at_comments() {
        assert_eq!(
            lex("1+--x\n2").expect("lexes"),
            [Tok::Num, Tok::Op, Tok::Num]
        );
        assert_eq!(
            lex("1+/*x*/2").expect("lexes"),
            [Tok::Num, Tok::Op, Tok::Num]
        );
    }

    #[test]
    fn malformed_input_fails() {
        for (sql, err) in [
            ("SELECT 'a", LexError::UnterminatedString),
            ("SELECT E'a\\'", LexError::UnterminatedString),
            ("SELECT \"a", LexError::UnterminatedQuotedIdent),
            ("SELECT \"\"", LexError::EmptyQuotedIdent),
            ("SELECT /* /* */", LexError::UnterminatedComment),
            ("SELECT $a$ x $A$", LexError::UnterminatedDollarQuote),
            ("SELECT $a", LexError::StrayDollar),
            ("SELECT $", LexError::StrayDollar),
            ("SELECT 1abc", LexError::TrailingJunk),
            ("SELECT $1abc", LexError::TrailingJunk),
            ("SELECT 0x1F", LexError::TrailingJunk),
            ("SELECT 1e", LexError::TrailingJunk),
            ("SELECT \\", LexError::Other),
            ("SELECT {", LexError::Other),
            ("SELECT \u{1}", LexError::Other),
            ("SELECT \0", LexError::Nul),
            ("SELECT U&'a' UESCAPE 'ab'", LexError::BadUescape),
            ("SELECT U&'a' UESCAPE '+'", LexError::BadUescape),
            ("SELECT U&'a' UESCAPE x", LexError::BadUescape),
            ("SELECT U&\"a\" UESCAPE", LexError::BadUescape),
        ] {
            assert_eq!(lex(sql), Err(err), "{sql}");
        }
    }

    #[test]
    fn numbers() {
        for sql in ["1", "1.5", ".5", "1.", "1e5", "1.e3", ".5e-2", "1_000"] {
            assert_eq!(lex(sql).expect("lexes"), [Tok::Num], "{sql}");
        }
        assert_eq!(lex("1..2").expect("lexes"), [Tok::Num, Tok::Op, Tok::Num]);
    }
}
