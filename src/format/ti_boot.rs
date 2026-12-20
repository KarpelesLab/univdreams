//! Texas Instruments boot tables. The C28x ROM stream (SPRU722C,
//! §2.10) counts 16-bit words and writes addresses high word first.
//! C6000 tables (SPRUEC6G, "Boot Table Structure") count bytes and
//! pad each payload to a four-byte boundary.

use super::text_records::{Case, hex_digits, hex_val};

/// The byte order within a C28x word or a C6000 32-bit field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    fn read16(self, bytes: &mut &[u8]) -> Option<u16> {
        let (w, rest) = bytes.split_first_chunk()?;
        *bytes = rest;
        Some(match self {
            Self::Little => u16::from_le_bytes(*w),
            Self::Big => u16::from_be_bytes(*w),
        })
    }

    fn write16(self, word: u16) -> [u8; 2] {
        match self {
            Self::Little => word.to_le_bytes(),
            Self::Big => word.to_be_bytes(),
        }
    }

    fn read32(self, bytes: &mut &[u8]) -> Option<u32> {
        let (w, rest) = bytes.split_first_chunk()?;
        *bytes = rest;
        Some(match self {
            Self::Little => u32::from_le_bytes(*w),
            Self::Big => u32::from_be_bytes(*w),
        })
    }

    fn write32(self, word: u32) -> [u8; 4] {
        match self {
            Self::Little => word.to_le_bytes(),
            Self::Big => word.to_be_bytes(),
        }
    }

    fn read_c28x_addr(self, bytes: &mut &[u8]) -> Option<u32> {
        let hi = self.read16(bytes)?;
        let lo = self.read16(bytes)?;
        Some((u32::from(hi) << 16) | u32::from(lo))
    }

    fn write_c28x_addr(self, addr: u32) -> [u8; 4] {
        match self {
            Self::Little => addr.rotate_left(16).to_le_bytes(),
            Self::Big => addr.to_be_bytes(),
        }
    }
}

/// C28x has a key and eight initialization or reserved words before
/// the entry point. C6000 starts directly with the entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Header {
    C28x { key: u16, registers: [u16; 8] },
    C6000,
}

impl Header {
    /// Number of bytes per address unit.
    #[must_use]
    pub fn unit(self) -> u64 {
        match self {
            Self::C28x { .. } => 2,
            Self::C6000 => 1,
        }
    }
}

/// One load operation, in file order. Overlapping destinations are
/// possible and remain separate operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Block {
    /// Destination as written, in the target's address units.
    pub addr: u32,
    pub data: Vec<u8>,
    /// C6000 alignment bytes. Empty requests zero padding.
    pub pad: Vec<u8>,
}

/// Continuous ASCII-Hex output of the TI hex conversion tools (SPRU513P,
/// §12.14.1). Prefix and suffix include the STX/ETX framing. A line
/// break replaces the ordinary separator every `columns` groups.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AsciiHex {
    pub group: usize,
    pub columns: usize,
    pub case: Case,
    pub separator: Vec<u8>,
    pub line_break: Vec<u8>,
    pub prefix: Vec<u8>,
    pub suffix: Vec<u8>,
}

impl AsciiHex {
    fn framed(bytes: &[u8]) -> bool {
        bytes.first() == Some(&2) && bytes.trim_ascii_end().last() == Some(&3)
    }

    fn parse(bytes: &[u8]) -> Option<(Self, Vec<u8>)> {
        let text = bytes
            .trim_ascii_end()
            .strip_prefix(&[2])?
            .strip_suffix(&[3])?
            .trim_ascii();
        let start = bytes.iter().position(u8::is_ascii_hexdigit)?;
        let mut fields = text.chunk_by(|a, b| a.is_ascii_whitespace() == b.is_ascii_whitespace());
        let mut case = Case::Neutral;
        let mut data = Vec::new();
        let mut group = 0;
        let mut separator = &[][..];
        let mut line_break = &[][..];
        let mut columns = 0;
        while let Some(token) = fields.next() {
            if group == 0 {
                group = match token.len() {
                    2 | 4 | 8 => token.len() / 2,
                    _ => return None,
                };
            }
            if token.len() != 2 * group {
                return None;
            }
            for &[h, l] in token.as_chunks::<2>().0 {
                let (hi, hc) = hex_val(h)?;
                let (lo, lc) = hex_val(l)?;
                case = case.merge(hc)?.merge(lc)?;
                data.push(hi << 4 | lo);
            }
            let Some(space) = fields.next() else { break };
            let count = data.len() / group;
            if columns == 0 && space.iter().any(|&b| b == b'\n' || b == b'\r') {
                columns = count;
                line_break = space;
            }
            if columns != 0 && count.is_multiple_of(columns) {
                if space != line_break {
                    return None;
                }
            } else if separator.is_empty() {
                separator = space;
            } else if space != separator {
                return None;
            }
        }
        Some((
            Self {
                group,
                columns,
                case,
                separator: separator.to_vec(),
                line_break: line_break.to_vec(),
                prefix: bytes[..start].to_vec(),
                suffix: bytes[start + text.len()..].to_vec(),
            },
            data,
        ))
    }

    fn wrap(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if !matches!(self.group, 1 | 2 | 4) || !data.len().is_multiple_of(self.group) {
            return Err("expected whole ASCII-Hex groups of 1, 2 or 4 bytes");
        }
        let mut out = self.prefix.clone();
        for (i, group) in data.chunks_exact(self.group).enumerate() {
            if i != 0 {
                out.extend_from_slice(if self.columns != 0 && i.is_multiple_of(self.columns) {
                    &self.line_break
                } else {
                    &self.separator
                });
            }
            hex_digits(&mut out, group, self.case);
        }
        out.extend_from_slice(&self.suffix);
        Ok(out)
    }
}

/// One boot table including its terminating zero count.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BootTable {
    pub ascii: Option<AsciiHex>,
    pub header: Header,
    pub endian: Endian,
    pub entry: u32,
    pub blocks: Vec<Block>,
    /// Fill after the terminator of a C28x stream.
    pub trailer: Vec<u8>,
}

fn c28x_key(bytes: &[u8]) -> Option<Endian> {
    match bytes {
        [0xaa, 0x08 | 0x10, ..] => Some(Endian::Little),
        [0x08 | 0x10, 0xaa, ..] => Some(Endian::Big),
        _ => None,
    }
}

fn c6000_header(mut bytes: &[u8], endian: Endian) -> bool {
    let len = bytes.len();
    len >= 20
        && len.is_multiple_of(4)
        && bytes.ends_with(&[0; 4])
        && endian.read32(&mut bytes).is_some_and(|v| v % 4 == 0)
        && endian
            .read32(&mut bytes)
            .is_some_and(|v| v > 0 && u64::from(v) <= (len - 16) as u64)
}

/// Cheap check for the CLI and playground. Full validation also checks
/// every block and the terminating zero count.
#[must_use]
pub fn looks_like_ti_boot(bytes: &[u8]) -> bool {
    c28x_key(bytes).is_some()
        || c6000_header(bytes, Endian::Big)
        || c6000_header(bytes, Endian::Little)
        || AsciiHex::framed(bytes)
}

impl BootTable {
    /// Parse a C28x stream or a C6000 table with an identifiable entry.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if AsciiHex::framed(bytes) {
            let (layout, data) = AsciiHex::parse(bytes)?;
            let mut table = Self::parse_binary(&data)?;
            table.ascii = Some(layout);
            return Some(table);
        }
        Self::parse_binary(bytes)
    }

    fn parse_binary(bytes: &[u8]) -> Option<Self> {
        if let Some(endian) = c28x_key(bytes)
            && let Some(table) = Self::c28x(bytes, endian)
        {
            return Some(table);
        }
        [Endian::Big, Endian::Little]
            .into_iter()
            .find_map(|endian| {
                if c6000_header(bytes, endian) {
                    Self::c6000(bytes, endian)
                } else {
                    None
                }
            })
    }

    fn c28x(mut bytes: &[u8], endian: Endian) -> Option<Self> {
        let key = endian.read16(&mut bytes)?;
        let mut registers = [0; 8];
        for r in &mut registers {
            *r = endian.read16(&mut bytes)?;
        }
        let entry = endian.read_c28x_addr(&mut bytes)?;
        let mut blocks = Vec::new();
        loop {
            let words = endian.read16(&mut bytes)?;
            if words == 0 {
                break;
            }
            let addr = endian.read_c28x_addr(&mut bytes)?;
            addr.checked_add(u32::from(words) - 1)?;
            let (data, rest) = bytes.split_at_checked(2 * usize::from(words))?;
            blocks.push(Block {
                addr,
                data: data.to_vec(),
                pad: Vec::new(),
            });
            bytes = rest;
        }
        if blocks.is_empty() || !bytes.iter().all(|&b| b == 0 || b == 0xff) {
            return None;
        }
        Some(Self {
            ascii: None,
            header: Header::C28x { key, registers },
            endian,
            entry,
            blocks,
            trailer: bytes.to_vec(),
        })
    }

    fn c6000(mut bytes: &[u8], endian: Endian) -> Option<Self> {
        let entry = endian.read32(&mut bytes)?;
        let mut blocks = Vec::new();
        let mut covers_entry = false;
        loop {
            let len = endian.read32(&mut bytes)?;
            if len == 0 {
                break;
            }
            let addr = endian.read32(&mut bytes)?;
            let end = u64::from(addr) + u64::from(len);
            if end > 1 << 32 {
                return None;
            }
            covers_entry |= addr <= entry && u64::from(entry) + 4 <= end;
            let (data, rest) = bytes.split_at_checked(usize::try_from(len).ok()?)?;
            let (pad, rest) = rest.split_at_checked(data.len().wrapping_neg() & 3)?;
            blocks.push(Block {
                addr,
                data: data.to_vec(),
                pad: pad.to_vec(),
            });
            bytes = rest;
        }
        // No magic. Require a loaded instruction at the entry and an
        // exact fit, with no bytes left past the zero length.
        if !covers_entry || !bytes.is_empty() {
            return None;
        }
        Some(Self {
            ascii: None,
            header: Header::C6000,
            endian,
            entry,
            blocks,
            trailer: Vec::new(),
        })
    }

    /// Derive the lengths and write the stream. Reject empty blocks,
    /// impossible sizes and inconsistent padding.
    pub fn write_to_vec(&self) -> Result<Vec<u8>, &'static str> {
        if self.blocks.is_empty() {
            return Err("expected at least one boot block");
        }
        let mut out = Vec::new();
        let endian = self.endian;
        match self.header {
            Header::C28x { key, registers } => {
                if !matches!(key, 0x08aa | 0x10aa) {
                    return Err("C28x key must be 0x08aa or 0x10aa");
                }
                out.extend(endian.write16(key));
                for word in registers {
                    out.extend(endian.write16(word));
                }
                out.extend(endian.write_c28x_addr(self.entry));
                for block in &self.blocks {
                    let len = block.data.len();
                    if len == 0 || len % 2 != 0 || !block.pad.is_empty() {
                        return Err("C28x blocks hold whole words with no padding");
                    }
                    let words = u16::try_from(len / 2).map_err(|_| "over 65535 C28x words")?;
                    block
                        .addr
                        .checked_add(u32::from(words) - 1)
                        .ok_or("C28x destination overflows")?;
                    out.extend(endian.write16(words));
                    out.extend(endian.write_c28x_addr(block.addr));
                    out.extend_from_slice(&block.data);
                }
                out.extend([0; 2]);
            }
            Header::C6000 => {
                out.extend(endian.write32(self.entry));
                for block in &self.blocks {
                    let len = block.data.len();
                    if len == 0 {
                        return Err("C6000 block cannot be empty");
                    }
                    let count = u32::try_from(len).map_err(|_| "C6000 block over 4 GiB")?;
                    block
                        .addr
                        .checked_add(count - 1)
                        .ok_or("C6000 destination overflows")?;
                    out.extend(endian.write32(count));
                    out.extend(endian.write32(block.addr));
                    out.extend_from_slice(&block.data);
                    let pad = len.wrapping_neg() & 3;
                    if block.pad.is_empty() {
                        out.resize(out.len() + pad, 0);
                    } else if block.pad.len() == pad {
                        out.extend_from_slice(&block.pad);
                    } else {
                        return Err("wrong number of C6000 pad bytes");
                    }
                }
                out.extend([0; 4]);
            }
        }
        out.extend_from_slice(&self.trailer);
        match &self.ascii {
            Some(layout) => layout.wrap(&out),
            None => Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c28x_uses_word_counts_and_high_word_first() {
        let mut bytes = vec![0xaa, 0x08, 0x34, 0x12];
        bytes.extend([0; 14]);
        bytes.extend([
            0x3f, 0, 0x02, 0x80, 2, 0, 0x3f, 0, 1, 0x80, 1, 2, 3, 4, 0, 0,
        ]);
        let table = BootTable::parse(&bytes).unwrap();
        assert_eq!(table.entry, 0x003f_8002);
        assert_eq!(table.blocks[0].addr, 0x003f_8001);
        assert_eq!(table.blocks[0].data, [1, 2, 3, 4]);
        assert_eq!(table.write_to_vec().unwrap(), bytes);
        for n in 0..bytes.len() {
            assert!(BootTable::parse(&bytes[..n]).is_none(), "n = {n}");
        }
        let mut long = bytes.clone();
        long[22..24].fill(0xff);
        assert!(BootTable::parse(&long).is_none());
        bytes[24..28].fill(0xff);
        assert!(BootTable::parse(&bytes).is_none());
    }

    #[test]
    fn c6000_requires_a_loaded_entry_and_an_exact_fit() {
        let mut bytes: Vec<u8> = [0x8000, 4, 0x8000, 0x0102_0304, 0]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect();
        let table = BootTable::parse(&bytes).unwrap();
        assert_eq!(table.header, Header::C6000);
        assert_eq!(table.entry, 0x8000);
        assert_eq!(table.write_to_vec().unwrap(), bytes);
        for n in 0..bytes.len() {
            assert!(BootTable::parse(&bytes[..n]).is_none(), "n = {n}");
        }
        bytes[3] = 4; // one past the payload
        assert!(BootTable::parse(&bytes).is_none());
        bytes[3] = 0;
        bytes.extend([0; 4]);
        assert!(BootTable::parse(&bytes).is_none());
        assert!(BootTable::parse(&[0; 32]).is_none());
    }
}
