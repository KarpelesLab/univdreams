//! Qualcomm MBN images: a little-endian header of 32-bit words — 10
//! (40 bytes, header versions 3 and 5) or 20 (80 bytes, SBL, starting
//! with codeword `0x844BDCD1` and magic `0x73D71034`) — then the code,
//! its signature and its certificate chain.

/// SBL codeword and magic.
pub const SBL_MAGIC: [u32; 2] = [0x844B_DCD1, 0x73D7_1034];

/// A parsed MBN header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mbn {
    /// Every header word, as written.
    pub words: Vec<u32>,
}

impl Mbn {
    /// Index of `image_dest_ptr` among the words; `image_size`,
    /// `code_size`, `signature_ptr`, `signature_size`, `cert_chain_ptr`
    /// and `cert_chain_size` follow it.
    fn base(&self) -> usize {
        if self.words.len() == 20 { 6 } else { 3 }
    }

    /// Header length in bytes.
    #[must_use]
    pub fn header_len(&self) -> usize {
        self.words.len() * 4
    }

    /// Where the code is loaded.
    #[must_use]
    pub fn dest(&self) -> u32 {
        self.words[self.base()]
    }

    /// Code, signature and certificate chain sizes.
    #[must_use]
    pub fn sizes(&self) -> [u32; 3] {
        let b = self.base();
        [self.words[b + 2], self.words[b + 4], self.words[b + 6]]
    }

    /// Parse the header of `bytes`: `None` unless the image size is the
    /// sum of the code, signature and certificate sizes and fits.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let word = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        let n = if [word(0)?, word(1)?] == SBL_MAGIC {
            20
        } else if matches!(word(1)?, 3 | 5) {
            10
        } else {
            return None;
        };
        let mbn = Self {
            words: (0..n).map(word).collect::<Option<_>>()?,
        };
        let b = mbn.base();
        let image_size = u64::from(mbn.words[b + 1]);
        let total: u64 = mbn.sizes().iter().map(|&s| u64::from(s)).sum();
        let fits = (mbn.header_len() as u64).saturating_add(image_size) <= bytes.len() as u64;
        (image_size == total && image_size > 0 && fits).then_some(mbn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v3_header() {
        let mut bytes = Vec::new();
        for w in [
            0xC,
            3,
            0,
            0x8F50_0028,
            12,
            8,
            0x8F50_0030,
            4,
            0x8F50_0034,
            0,
        ] {
            bytes.extend_from_slice(&u32::to_le_bytes(w));
        }
        bytes.extend_from_slice(&[0xAA; 12]);
        let m = Mbn::parse(&bytes).unwrap();
        assert_eq!(m.dest(), 0x8F50_0028);
        assert_eq!(m.sizes(), [8, 4, 0]);
        assert!(Mbn::parse(&bytes[..50]).is_none());
    }
}
