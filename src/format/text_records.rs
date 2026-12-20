//! Helpers shared by the hex-text firmware formats ([`super::ihex`],
//! [`super::srec`], [`super::titxt`], [`super::cyacd`]).

/// The case of a run of hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Case {
    /// Only `0`-`9`: either case writes it the same.
    Neutral,
    Upper,
    Lower,
}

impl Case {
    /// The case of two runs together, or `None` if they disagree.
    #[must_use]
    pub fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Neutral, c) | (c, Self::Neutral) => Some(c),
            (a, b) if a == b => Some(a),
            _ => None,
        }
    }

    /// The name used in `.ud` source.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Neutral | Self::Upper => "upper",
            Self::Lower => "lower",
        }
    }

    /// Parse [`Case::name`].
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "upper" => Some(Self::Upper),
            "lower" => Some(Self::Lower),
            _ => None,
        }
    }
}

/// The value of hex digit `c` and its case.
#[must_use]
pub fn hex_val(c: u8) -> Option<(u8, Case)> {
    match c {
        b'0'..=b'9' => Some((c - b'0', Case::Neutral)),
        b'A'..=b'F' => Some((c - b'A' + 10, Case::Upper)),
        b'a'..=b'f' => Some((c - b'a' + 10, Case::Lower)),
        _ => None,
    }
}

/// Append `bytes` as two hex digits each.
pub fn hex_digits(out: &mut Vec<u8>, bytes: &[u8], case: Case) {
    let digits: &[u8; 16] = if case == Case::Lower {
        b"0123456789abcdef"
    } else {
        b"0123456789ABCDEF"
    };
    for b in bytes {
        out.push(digits[usize::from(b >> 4)]);
        out.push(digits[usize::from(b & 15)]);
    }
}

/// The line ending at `bytes[at..]` (`"\r\n"`, `"\n"`, `"\r"` or
/// none) and the offset after it.
#[must_use]
pub fn split_eol(bytes: &[u8], at: usize) -> (&'static str, usize) {
    match (bytes.get(at), bytes.get(at + 1)) {
        (Some(b'\r'), Some(b'\n')) => ("\r\n", at + 2),
        (Some(b'\n'), _) => ("\n", at + 1),
        (Some(b'\r'), _) => ("\r", at + 1),
        _ => ("", at),
    }
}

/// A line ending named in `.ud` source, as the static string
/// [`split_eol`] returns.
#[must_use]
pub fn eol_from_str(s: &str) -> Option<&'static str> {
    ["\r\n", "\n", "\r", ""].into_iter().find(|e| *e == s)
}
