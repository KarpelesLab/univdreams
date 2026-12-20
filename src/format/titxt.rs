//! TI-TXT: the MSP430 tools' hex text, `@ADDR` origin lines followed
//! by lines of space-separated hex bytes, ending with `q`.
//!
//! [`TiTxtFile::parse`] keeps each line's digit case, separator,
//! trailing characters and line ending, so [`TiTxtFile::write_to_vec`]
//! gives the input back byte for byte.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use super::text_records::{Case, hex_digits, hex_val, split_eol};

/// One line of a TI-TXT file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Line {
    /// `@ADDR`: data continues at `addr`, written with `digits` hex
    /// digits.
    Origin {
        addr: u64,
        digits: u8,
        case: Case,
        eol: &'static str,
    },
    /// Hex bytes, `sep` between them and `tail` after the last.
    Data {
        data: Vec<u8>,
        sep: Vec<u8>,
        tail: Vec<u8>,
        case: Case,
        eol: &'static str,
    },
    /// Anything else (`q`), kept as text.
    Other { text: Vec<u8>, eol: &'static str },
}

impl Line {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Origin {
                addr,
                digits,
                case,
                eol,
            } => {
                out.push(b'@');
                let mut hex = Vec::new();
                hex_digits(&mut hex, &addr.to_be_bytes(), *case);
                out.extend_from_slice(&hex[hex.len() - usize::from(*digits)..]);
                out.extend_from_slice(eol.as_bytes());
            }
            Self::Data {
                data,
                sep,
                tail,
                case,
                eol,
            } => {
                for (i, b) in data.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(sep);
                    }
                    hex_digits(out, &[*b], *case);
                }
                out.extend_from_slice(tail);
                out.extend_from_slice(eol.as_bytes());
            }
            Self::Other { text, eol } => {
                out.extend_from_slice(text);
                out.extend_from_slice(eol.as_bytes());
            }
        }
    }
}

/// A parsed TI-TXT file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TiTxtFile {
    /// Bytes before the first `@` line.
    pub prefix: Vec<u8>,
    pub lines: Vec<Line>,
    /// Bytes after the last line that parsed.
    pub trailer: Vec<u8>,
}

impl TiTxtFile {
    /// Parse `bytes`: `None` unless it starts with an `@` origin line
    /// followed by a data line, and ends with `q` (then at most a
    /// little padding).
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let start = bytes.iter().position(|&b| b == b'@')?;
        let prefix = &bytes[..start];
        if prefix.len() > 8 || !prefix.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let mut lines = Vec::new();
        let mut at = start;
        let mut quit = false;
        while at < bytes.len() && !quit {
            let end = bytes[at..]
                .iter()
                .position(|&b| b == b'\r' || b == b'\n')
                .map_or(bytes.len(), |p| at + p);
            let text = &bytes[at..end];
            let (eol, next) = split_eol(bytes, end);
            let line = if let Some(hex) = text.strip_prefix(b"@") {
                parse_origin(hex, eol)?
            } else if let Some(line) = parse_data(text, eol) {
                line
            } else if text.eq_ignore_ascii_case(b"q") {
                quit = true;
                Line::Other {
                    text: text.to_vec(),
                    eol,
                }
            } else {
                return None;
            };
            lines.push(line);
            at = next;
        }
        let has_data = lines.iter().any(|l| matches!(l, Line::Data { .. }));
        if !quit || !has_data || bytes.len() - at > 16 {
            return None;
        }
        Some(Self {
            prefix: prefix.to_vec(),
            lines,
            trailer: bytes[at..].to_vec(),
        })
    }

    /// The file's bytes, reassembled.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.prefix.clone();
        for l in &self.lines {
            l.write(&mut out);
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

fn parse_origin(hex: &[u8], eol: &'static str) -> Option<Line> {
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    let mut addr = 0u64;
    let mut case = Case::Neutral;
    for &c in hex {
        let (v, cc) = hex_val(c)?;
        case = case.merge(cc)?;
        addr = (addr << 4) | u64::from(v);
    }
    Some(Line::Origin {
        addr,
        digits: hex.len() as u8,
        case,
        eol,
    })
}

fn parse_data(text: &[u8], eol: &'static str) -> Option<Line> {
    let byte = |i: usize| -> Option<(u8, Case)> {
        let (h, ch) = hex_val(*text.get(i)?)?;
        let (l, cl) = hex_val(*text.get(i + 1)?)?;
        Some(((h << 4) | l, ch.merge(cl)?))
    };
    let (first, mut case) = byte(0)?;
    let mut data = vec![first];
    let mut at = 2;
    // The separator is whatever non-hex run follows the first byte.
    let sep_len = text[at..]
        .iter()
        .take_while(|c| hex_val(**c).is_none())
        .count();
    let sep = text[at..at + sep_len].to_vec();
    if !sep.is_empty() {
        while text[at..].starts_with(&sep) {
            let Some((b, c)) = byte(at + sep.len()) else {
                break;
            };
            case = case.merge(c)?;
            data.push(b);
            at += sep.len() + 2;
        }
    }
    let tail = &text[at..];
    if !tail.iter().all(|c| *c == b' ' || *c == b'\t') {
        return None;
    }
    Some(Line::Data {
        data,
        sep,
        tail: tail.to_vec(),
        case,
        eol,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_quirks() {
        let text = b"@8000\r\n14 00 16 00 \r\nFF\r\n@ffa0\r\nab cd ef \r\nq\r\n";
        let f = TiTxtFile::parse(text).unwrap();
        assert_eq!(f.lines.len(), 6);
        assert_eq!(f.write_to_vec(), text);
        assert!(TiTxtFile::parse(b"@8000\nhello\nq\n").is_none());
    }
}
