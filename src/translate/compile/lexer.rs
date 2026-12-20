//! Lexer for `.ud`.
//!
//! Produces a stream of [`Token`] values, each with a 1-indexed line
//! and column for diagnostics. Whitespace is skipped; comments are
//! emitted as their own tokens so the parser can preserve them in the
//! AST when they appear at significant positions (top level, function
//! body) and reject them in the middle of expressions.

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenKind {
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `,`
    Comma,
    /// `:`
    Colon,
    /// `@`
    At,
    /// `->` (return-type arrow)
    Arrow,
    /// `<` (type-parameter open)
    Lt,
    /// `>` (type-parameter close)
    Gt,
    /// `=` (used in named directive arguments like `entry_jmp=[bytes]`).
    Eq,
    /// `#` — the 6502 immediate-operand sigil that appears in call
    /// arg text like `A=#$0D`. Not interpreted by the parser; only
    /// recognised so the lexer doesn't reject these characters in
    /// the source.
    Hash,
    /// `$` — the 6502 hex-literal sigil that appears in call arg
    /// text like `A=$D012` or `A=#$0D`. Also a "skip me" token.
    Dollar,
    /// `;` — appears inside if/while cond text as an instruction
    /// separator (`CMP X; BNE tgt`). Lexer-recognised so the
    /// raw-text-capture parser can snip the inner text.
    Semicolon,
    /// `+` — used in x86 effective-address operand text inside
    /// conds and call args (`[ebp+8]`). Treated as a free
    /// character at the lexer level; the parser doesn't need to
    /// interpret it.
    Plus,
    /// `*` — x86 scaled-index syntax inside conds and call args
    /// (`[esi+ebx*4]`). Same role as `Plus`.
    Star,
    /// `/` — division operator surfaced inside lifted x87 / SSE
    /// expressions (`st0 = st0 / qword ptr [mem]`). Free char at
    /// the lexer level; the parser captures it via raw-source
    /// snipping inside the `dst = src` text.
    Slash,
    /// `%` — modulo operator from idiv/imod lifts. Free char.
    Percent,
    /// `&` — address-of prefix used in lifted `lea` (`&[ebp+8]`).
    /// Free char at the lexer level.
    Ampersand,
    /// `|` and `^` — bitwise-or and xor in lifted arithmetic
    /// (`eax = eax | 5`, `eax = eax ^ 0x10`). Free chars.
    Pipe,
    Caret,
    /// `~` — bitwise NOT in lifted `not` (`eax = ~eax`).
    Tilde,
    /// `.` after a closing delimiter — member access on a call result
    /// in lifted EVM calls (`IERC20(t).transfer(a, n)`). Inside a
    /// name, `.` stays part of the identifier.
    Dot,
    /// `!` — leading char of the `!=` operator in C-style cond text.
    /// The parser uses raw-source snipping inside `if (…)` so `!` is
    /// only lexed for the lexer's benefit, not consumed structurally.
    Bang,
    /// `-` — used in arithmetic source text like `eax - 5` or in
    /// `eax = -eax` (negate). `-N` (negative-number literal) is
    /// still parsed as one `Int` token by `read_number`; this
    /// arm only fires when `-` isn't followed by a digit.
    Minus,
    /// An identifier or keyword.
    Ident(String),
    /// A double-quoted string literal (already unescaped).
    String(String),
    /// An integer literal (always parsed as u64).
    Int(u64),
    /// A non-negative integer literal too wide for `u64` (EVM's
    /// 256-bit constants), kept as its source text. Valid only where
    /// the parser captures raw text — conditions, call arguments,
    /// assignment sides; anywhere a number is required it is
    /// rejected like any other unexpected token.
    BigInt(String),
    /// A `// …` line comment, with the leading `//` and any leading
    /// whitespace inside stripped — `// hello` becomes `Comment("hello")`.
    Comment(String),
    /// The inside of a byte list: two or more integers of at most
    /// `0xff`, separated by `,`, between a `[` and its `]` (both kept
    /// as their own tokens). Only [`CompactLexer`] makes these: a
    /// large image's source holds millions of such integers, and one
    /// token each would cost far more memory than the text.
    Bytes(Vec<u8>),
    /// A whole `@asm("text", [bytes])` statement: its text (unescaped)
    /// and bytes. Only [`CompactLexer`] makes these, for the same
    /// reason as [`TokenKind::Bytes`]: a disassembled image is millions
    /// of them, nine tokens each otherwise.
    Asm(Box<(String, Vec<u8>)>),
    /// End of input.
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: u32,
    pub col: u32,
    /// Byte offset of this token's first character in the input
    /// string. Combined with `end` it lets the parser snip raw text
    /// out of the source — used by the call-statement parser to
    /// preserve the exact unquoted argument text the user wrote.
    pub start: usize,
    /// Byte offset just past this token's last character.
    pub end: usize,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LexError {
    #[error("unexpected character {ch:?} at line {line}, col {col}")]
    UnexpectedChar { ch: char, line: u32, col: u32 },
    #[error("unterminated string literal starting at line {line}, col {col}")]
    UnterminatedString { line: u32, col: u32 },
    #[error("invalid escape `\\{ch}` in string at line {line}, col {col}")]
    InvalidEscape { ch: char, line: u32, col: u32 },
    #[error("invalid number {text:?} at line {line}, col {col}: {reason}")]
    InvalidNumber {
        text: String,
        line: u32,
        col: u32,
        reason: String,
    },
}

/// Tokenize `input` into a stream of tokens, skipping whitespace.
/// The final token is always `Eof`.
pub fn tokenize(input: &str) -> Result<Vec<Token>, LexError> {
    let mut lexer = Lexer::new(input);
    let mut out = Vec::new();
    loop {
        let tok = lexer.next_token()?;
        let is_eof = tok.kind == TokenKind::Eof;
        out.push(tok);
        if is_eof {
            return Ok(out);
        }
    }
}

/// A token at a time, folding byte lists and pinned assembly so even
/// a single very long list only requires one byte per element.
#[derive(Clone)]
pub(super) struct CompactLexer<'a> {
    lexer: Lexer<'a>,
    after_bracket: bool,
}

impl<'a> CompactLexer<'a> {
    pub(super) fn new(input: &'a str) -> Self {
        Self {
            lexer: Lexer::new(input),
            after_bracket: false,
        }
    }

    pub(super) fn next_token(&mut self) -> Result<Token, LexError> {
        if std::mem::take(&mut self.after_bracket)
            && let Some((bytes, rest)) = self
                .lexer
                .byte_list()
                .or_else(|| self.lexer.slow_byte_list())
        {
            self.lexer = rest;
            return Ok(bytes);
        }
        let tok = self.lexer.next_token()?;
        if tok.kind == TokenKind::At
            && let Some((asm, end, rest)) = pinned_asm(&self.lexer)
        {
            self.lexer = rest;
            return Ok(Token {
                kind: TokenKind::Asm(Box::new(asm)),
                end,
                ..tok
            });
        }
        self.after_bracket = tok.kind == TokenKind::LBracket;
        Ok(tok)
    }
}

#[cfg(test)]
fn tokenize_compact(input: &str) -> Result<Vec<Token>, LexError> {
    let mut lexer = CompactLexer::new(input);
    let mut out = Vec::new();
    loop {
        let tok = lexer.next_token()?;
        let is_eof = tok.kind == TokenKind::Eof;
        out.push(tok);
        if is_eof {
            return Ok(out);
        }
    }
}

/// After an `@`: `asm("text", [bytes])`, its text and bytes, where it
/// ends, and the lexer past it. `None` if what follows is anything
/// else (or doesn't lex), which is then lexed as usual.
fn pinned_asm<'a>(lexer: &Lexer<'a>) -> Option<((String, Vec<u8>), usize, Lexer<'a>)> {
    let mut l = lexer.clone();
    let mut next = || l.next_token().ok();
    if !matches!(next()?.kind, TokenKind::Ident(name) if name == "asm") {
        return None;
    }
    if next()?.kind != TokenKind::LParen {
        return None;
    }
    let TokenKind::String(text) = next()?.kind else {
        return None;
    };
    if next()?.kind != TokenKind::Comma || next()?.kind != TokenKind::LBracket {
        return None;
    }
    let mut bytes = Vec::new();
    loop {
        match next()?.kind {
            TokenKind::Int(n) => bytes.push(u8::try_from(n).ok()?),
            TokenKind::RBracket if bytes.is_empty() => break,
            _ => return None,
        }
        match next()?.kind {
            TokenKind::Comma => {}
            TokenKind::RBracket => break,
            _ => return None,
        }
    }
    let close = next()?;
    if close.kind != TokenKind::RParen {
        return None;
    }
    Some(((text, bytes), close.end, l))
}

#[derive(Clone)]
struct Lexer<'a> {
    src: &'a str,
    /// Byte offset of the next character.
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn bump(&mut self) -> Option<(usize, char)> {
        let at = self.pos;
        let ch = self.peek_char()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some((at, ch))
    }

    fn peek_char(&self) -> Option<char> {
        let &b = self.src.as_bytes().get(self.pos)?;
        if b.is_ascii() {
            Some(char::from(b))
        } else {
            self.src[self.pos..].chars().next()
        }
    }

    /// After a `[`: the [`TokenKind::Bytes`] token [`CompactLexer`]
    /// folds its list into, and the lexer at its `]`, read straight from
    /// the text when the list is written the plain way (`0x12`
    /// or decimal integers, `,`, ASCII spaces and newlines). `None`
    /// for anything else, which is then lexed token by token.
    fn byte_list(&self) -> Option<(Token, Self)> {
        let src = self.src.as_bytes();
        let mut l = self.clone();
        let mut bytes = Vec::new();
        let mut first: Option<(usize, u32, u32)> = None;
        let mut end;
        loop {
            // Whitespace, then an integer.
            l.skip_ascii_space(src)?;
            let start = l.pos;
            let digits = if src[start..].starts_with(b"0x") || src[start..].starts_with(b"0X") {
                let n = src[start + 2..]
                    .iter()
                    .take_while(|b| b.is_ascii_hexdigit())
                    .count();
                (n > 0).then_some((start + 2, start + 2 + n, 16))?
            } else {
                let n = src[start..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                (n > 0).then_some((start, start + n, 10))?
            };
            let (lo, hi, radix) = digits;
            // An identifier character or `_` right after is lexed
            // otherwise; so is a value too wide for a byte.
            if src
                .get(hi)
                .is_some_and(|&b| b == b'_' || b.is_ascii_alphanumeric() || b == b'.')
            {
                return None;
            }
            let value = u32::from_str_radix(&self.src[lo..hi.min(lo + 8)], radix).ok()?;
            if hi - lo > 8 || value > 0xff {
                return None;
            }
            bytes.push(value as u8);
            if first.is_none() {
                first = Some((start, l.line, l.col));
            }
            l.col += u32::try_from(hi - start).ok()?;
            l.pos = hi;
            end = hi;
            // Whitespace, then `,` or the closing `]`.
            l.skip_ascii_space(src)?;
            match src.get(l.pos) {
                Some(b',') => {
                    l.pos += 1;
                    l.col += 1;
                    end = l.pos;
                    l.skip_ascii_space(src)?;
                    if src.get(l.pos) == Some(&b']') {
                        break;
                    }
                }
                Some(b']') => break,
                _ => return None,
            }
        }
        let (start, line, col) = first?;
        if bytes.len() < 2 {
            return None;
        }
        Some((
            Token {
                kind: TokenKind::Bytes(bytes),
                line,
                col,
                start,
                end,
            },
            l,
        ))
    }

    /// Try the full integer and whitespace syntax (underscores, Unicode
    /// spaces, …) if the plain byte-list scan failed. Leave the closing
    /// bracket to the next call and roll back entirely on a non-list.
    fn slow_byte_list(&self) -> Option<(Token, Self)> {
        let mut l = self.clone();
        let first = l.next_token().ok()?;
        let TokenKind::Int(n) = first.kind else {
            return None;
        };
        let mut bytes = vec![u8::try_from(n).ok()?];
        let mut comma = true;
        loop {
            let before = l.clone();
            let tok = l.next_token().ok()?;
            match tok.kind {
                TokenKind::Int(n) if !comma => bytes.push(u8::try_from(n).ok()?),
                TokenKind::Comma if comma => {}
                TokenKind::RBracket if bytes.len() >= 2 => {
                    return Some((
                        Token {
                            kind: TokenKind::Bytes(bytes),
                            end: before.pos,
                            ..first
                        },
                        before,
                    ));
                }
                _ => return None,
            }
            comma = !comma;
        }
    }

    /// Skip ASCII spaces, tabs and newlines; `None` at the end of
    /// input.
    fn skip_ascii_space(&mut self, src: &[u8]) -> Option<()> {
        loop {
            match *src.get(self.pos)? {
                b' ' | b'\t' | b'\r' => self.col += 1,
                b'\n' => {
                    self.line += 1;
                    self.col = 1;
                }
                _ => return Some(()),
            }
            self.pos += 1;
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(c) = self.peek_char() {
            if c.is_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> Result<Token, LexError> {
        self.skip_whitespace();
        let line = self.line;
        let col = self.col;
        let Some((start, ch)) = self.bump() else {
            let eof_pos = self.src.len();
            return Ok(Token {
                kind: TokenKind::Eof,
                line,
                col,
                start: eof_pos,
                end: eof_pos,
            });
        };
        let kind = match ch {
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            ',' => TokenKind::Comma,
            ':' => TokenKind::Colon,
            '@' => TokenKind::At,
            '-' if self.peek_char() == Some('>') => {
                self.bump(); // consume '>'
                TokenKind::Arrow
            }
            '<' => TokenKind::Lt,
            '>' => TokenKind::Gt,
            '=' => TokenKind::Eq,
            '#' => TokenKind::Hash,
            '$' => TokenKind::Dollar,
            ';' => TokenKind::Semicolon,
            '+' => TokenKind::Plus,
            '*' => TokenKind::Star,
            '&' => TokenKind::Ampersand,
            '|' => TokenKind::Pipe,
            '^' => TokenKind::Caret,
            '~' => TokenKind::Tilde,
            '.' => TokenKind::Dot,
            '!' => TokenKind::Bang,
            '/' if self.peek_char() == Some('/') => {
                self.bump(); // consume the second '/'
                self.read_line_comment()
            }
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '"' => self.read_string(line, col)?,
            '-' if self.peek_char().is_some_and(|c| c.is_ascii_digit()) => {
                self.read_number(start, line, col)?
            }
            '-' => TokenKind::Minus,
            c if c.is_ascii_digit() => self.read_number(start, line, col)?,
            c if is_ident_start(c) => self.read_ident(start),
            other => {
                return Err(LexError::UnexpectedChar {
                    ch: other,
                    line,
                    col,
                });
            }
        };
        let end = self.current_byte_pos();
        Ok(Token {
            kind,
            line,
            col,
            start,
            end,
        })
    }

    /// Byte position of the next character to be consumed, or
    /// `src.len()` at EOF.
    fn current_byte_pos(&self) -> usize {
        self.pos
    }

    fn read_line_comment(&mut self) -> TokenKind {
        let start = self.pos;
        let end = self.src[start..]
            .find('\n')
            .map_or(self.src.len(), |n| start + n);
        let text = &self.src[start..end];
        self.pos = end;
        self.col = self
            .col
            .saturating_add(u32::try_from(text.chars().count()).unwrap_or(u32::MAX));
        TokenKind::Comment(text.trim_start().to_string())
    }

    fn read_string(&mut self, line: u32, col: u32) -> Result<TokenKind, LexError> {
        let mut text = String::new();
        loop {
            let Some((_, ch)) = self.bump() else {
                return Err(LexError::UnterminatedString { line, col });
            };
            match ch {
                '"' => return Ok(TokenKind::String(text)),
                '\\' => {
                    let escape_line = self.line;
                    let escape_col = self.col;
                    let Some((_, esc)) = self.bump() else {
                        return Err(LexError::UnterminatedString { line, col });
                    };
                    match esc {
                        '"' => text.push('"'),
                        '\\' => text.push('\\'),
                        'n' => text.push('\n'),
                        't' => text.push('\t'),
                        'r' => text.push('\r'),
                        '0' => text.push('\0'),
                        'x' => {
                            // Two hex digits. Used by the emitter to
                            // escape control chars outside the named
                            // shortcuts (`\x7f`, `\x1b`, …).
                            let mut hex = String::new();
                            for _ in 0..2 {
                                let Some((_, c)) = self.bump() else {
                                    return Err(LexError::UnterminatedString { line, col });
                                };
                                hex.push(c);
                            }
                            let n = u32::from_str_radix(&hex, 16).map_err(|_| {
                                LexError::InvalidEscape {
                                    ch: hex.chars().next().unwrap_or('?'),
                                    line: escape_line,
                                    col: escape_col,
                                }
                            })?;
                            if let Some(c) = char::from_u32(n) {
                                text.push(c);
                            } else {
                                return Err(LexError::InvalidEscape {
                                    ch: 'x',
                                    line: escape_line,
                                    col: escape_col,
                                });
                            }
                        }
                        other => {
                            return Err(LexError::InvalidEscape {
                                ch: other,
                                line: escape_line,
                                col: escape_col,
                            });
                        }
                    }
                }
                other => text.push(other),
            }
        }
    }

    fn read_number(&mut self, start: usize, line: u32, col: u32) -> Result<TokenKind, LexError> {
        // We've already consumed the first character at `start`,
        // which is either an ASCII digit or a `-` followed by a
        // digit. Read the rest of the number in either case.
        let first = self.src.as_bytes()[start] as char;
        let negative = first == '-';
        let mut end = start + first.len_utf8();
        // Skip past the leading `-` so radix detection sees the
        // first digit.
        let radix_start = if negative {
            // The `-` was consumed before calling read_number; now
            // the first actual digit is the next char waiting.
            end
        } else {
            start
        };
        let radix_first = self.src.as_bytes()[radix_start] as char;
        if negative {
            // Consume the digit at `radix_start` (we know it's a digit).
            self.bump();
            end += radix_first.len_utf8();
        }
        let radix = if radix_first == '0' && matches!(self.peek_char(), Some('x' | 'X')) {
            self.bump(); // consume the 'x'
            end += 1;
            16
        } else {
            10
        };
        while let Some(c) = self.peek_char() {
            if c == '_' || c.is_digit(radix) {
                self.bump();
                end += c.len_utf8();
            } else {
                break;
            }
        }
        let text = &self.src[start..end];
        let trimmed: std::borrow::Cow<'_, str> = if text.contains('_') {
            text.replace('_', "").into()
        } else {
            text.into()
        };
        // Strip the leading `-` and the optional `0x` prefix.
        let body = if negative {
            if radix == 16 {
                &trimmed[3..] // skip "-0x"
            } else {
                &trimmed[1..] // skip "-"
            }
        } else if radix == 16 {
            &trimmed[2..]
        } else {
            &trimmed
        };
        let parsed = u64::from_str_radix(body, radix);
        match parsed {
            Ok(n) => {
                let value = if negative {
                    // Two's-complement negation; the parser stores
                    // the bit pattern, callers that want signed
                    // semantics cast back to i64.
                    n.wrapping_neg()
                } else {
                    n
                };
                Ok(TokenKind::Int(value))
            }
            Err(e)
                if !negative
                    && matches!(e.kind(), std::num::IntErrorKind::PosOverflow)
                    && body.len() <= if radix == 16 { 64 } else { 78 } =>
            {
                Ok(TokenKind::BigInt(text.to_string()))
            }
            Err(e) => Err(LexError::InvalidNumber {
                text: text.to_string(),
                line,
                col,
                reason: e.to_string(),
            }),
        }
    }

    fn read_ident(&mut self, start: usize) -> TokenKind {
        let mut end = start + 1;
        while let Some(c) = self.peek_char() {
            if is_ident_continue(c) {
                self.bump();
                end += c.len_utf8();
            } else {
                break;
            }
        }
        TokenKind::Ident(self.src[start..end].to_string())
    }
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

/// Identifier continuation chars. `.` is permitted because gcc's
/// i386 PC-thunk helpers have names like `__x86.get_pc_thunk.bx`,
/// and our function-name field stores them verbatim. The leading
/// character is still restricted (no identifier starts with `.`),
/// which keeps `// foo.bar` from being lexed as an ident.
fn is_ident_continue(c: char) -> bool {
    c == '_' || c == '.' || c.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(input: &str) -> Vec<TokenKind> {
        tokenize(input)
            .unwrap()
            .into_iter()
            .map(|t| t.kind)
            .collect()
    }

    #[test]
    fn punctuation_and_eof() {
        assert_eq!(
            kinds("{ } ( ) [ ] , : @"),
            vec![
                TokenKind::LBrace,
                TokenKind::RBrace,
                TokenKind::LParen,
                TokenKind::RParen,
                TokenKind::LBracket,
                TokenKind::RBracket,
                TokenKind::Comma,
                TokenKind::Colon,
                TokenKind::At,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn wide_literals_lex_as_big_ints() {
        let wide = "0xffffffffffffffffffffffffffffffffffffffff";
        assert_eq!(
            kinds(&format!("{wide} 0x10")),
            vec![
                TokenKind::BigInt(wide.to_string()),
                TokenKind::Int(0x10),
                TokenKind::Eof
            ]
        );
        // Wider than 256 bits, or negative and too wide: still errors.
        assert!(tokenize(&format!("0x1{}", "0".repeat(64))).is_err());
        assert!(tokenize("-0x10000000000000000").is_err());
    }

    #[test]
    fn idents_and_keywords_are_just_idents() {
        assert_eq!(
            kinds("fn _start main"),
            vec![
                TokenKind::Ident("fn".into()),
                TokenKind::Ident("_start".into()),
                TokenKind::Ident("main".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn integers_decimal_and_hex() {
        assert_eq!(
            kinds("0 42 0x1f 0xFF 1_000 0xff_ff"),
            vec![
                TokenKind::Int(0),
                TokenKind::Int(42),
                TokenKind::Int(0x1f),
                TokenKind::Int(0xff),
                TokenKind::Int(1_000),
                TokenKind::Int(0xffff),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn string_with_escapes() {
        assert_eq!(
            kinds(r#""hello" "say \"hi\"" "\\n""#),
            vec![
                TokenKind::String("hello".into()),
                TokenKind::String(r#"say "hi""#.into()),
                TokenKind::String(r"\n".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn line_comments_strip_leading_whitespace() {
        assert_eq!(
            kinds("// hello\n// world"),
            vec![
                TokenKind::Comment("hello".into()),
                TokenKind::Comment("world".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn compact_tokens_fold_byte_lists_and_pinned_asm() {
        use TokenKind::{Eof, Ident, LBracket, RBracket};
        let kinds = |s: &str| -> Vec<TokenKind> {
            tokenize_compact(s)
                .unwrap()
                .into_iter()
                .map(|t| t.kind)
                .collect()
        };
        // Two or more bytes fold, a trailing comma included.
        assert_eq!(
            kinds("x [0x1, 2,] y"),
            [
                Ident("x".into()),
                LBracket,
                TokenKind::Bytes(vec![1, 2]),
                RBracket,
                Ident("y".into()),
                Eof
            ]
        );
        // Anything else is lexed as `tokenize` lexes it.
        for s in [
            "[0x10]",
            "[0x1, 0x100]",
            "[0x1, 0x2 + r1]",
            "[r6 + 0x60] = r8",
            "[0x1, 0x2",
            "[[0x1, 0x2], 3]",
            "@asm(\"nop\")",
            "@asm(\"nop\", [0x90,])",
            "@asm(\"nop\", [0x90], x)",
        ] {
            let compact = kinds(s);
            if s.starts_with("[[") {
                assert_eq!(compact[2], TokenKind::Bytes(vec![1, 2]), "{s}");
                continue;
            }
            assert_eq!(
                compact,
                tokenize(s)
                    .unwrap()
                    .into_iter()
                    .map(|t| t.kind)
                    .collect::<Vec<_>>(),
                "{s}"
            );
        }
        // Decimal, upper-case and spread over lines; the token spans
        // the integers and a trailing comma, from the first one's line
        // and column, and what follows is where it would be.
        let src = "x [\n  1, 0X0f,\n  0xff,\n] y";
        let toks = tokenize_compact(src).unwrap();
        assert_eq!(toks[2].kind, TokenKind::Bytes(vec![1, 0x0f, 0xff]));
        assert_eq!((toks[2].line, toks[2].col), (2, 3));
        assert_eq!(&src[toks[2].start..toks[2].end], "1, 0X0f,\n  0xff,");
        assert_eq!(
            (toks[3].kind.clone(), toks[3].line, toks[3].col),
            (RBracket, 4, 1)
        );
        assert_eq!((toks[4].line, toks[4].col), (4, 3));
        // The token-by-token fallback preserves spans and folds unusual
        // integer syntax. A failed probe leaves the original input intact.
        let src = "[0x0_f,\u{2003}1_0,\n] []";
        let toks = tokenize_compact(src).unwrap();
        assert_eq!(toks[1].kind, TokenKind::Bytes(vec![15, 10]));
        assert_eq!(&src[toks[1].start..toks[1].end], "0x0_f,\u{2003}1_0,");
        assert_eq!((toks[2].line, toks[2].col), (2, 1));
        let src = "[0x0_f,\u{2003}1_0 + x]";
        assert_eq!(tokenize_compact(src).unwrap(), tokenize(src).unwrap());
        // Not byte lists: a wide value, an identifier, a doubled comma.
        for s in ["[0x1, 0x0100]", "[0x1, 0x2a.b]", "[1,, 2]", "[1 2]"] {
            assert!(
                !tokenize_compact(s)
                    .unwrap()
                    .iter()
                    .any(|t| matches!(t.kind, TokenKind::Bytes(_))),
                "{s}"
            );
        }
        // A pinned `@asm` is one token spanning the statement.
        let src = "@asm(\"a \\\"b\\\"\", [0x90]) @asm(\"c\", [])";
        let toks = tokenize_compact(src).unwrap();
        assert_eq!(
            toks[0].kind,
            TokenKind::Asm(Box::new(("a \"b\"".into(), vec![0x90])))
        );
        assert_eq!(
            &src[toks[0].start..toks[0].end],
            "@asm(\"a \\\"b\\\"\", [0x90])"
        );
        assert_eq!(toks[1].kind, TokenKind::Asm(Box::new(("c".into(), vec![]))));
    }

    #[test]
    fn unterminated_string_errors_with_position() {
        let err = tokenize("\"unterminated").unwrap_err();
        assert!(matches!(
            err,
            LexError::UnterminatedString { line: 1, col: 1 }
        ));
    }
}
