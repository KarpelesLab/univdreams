//! USB DFU files: firmware followed by a 16-byte suffix (device,
//! product and vendor IDs, DFU version, `UFD`, length, CRC) — and
//! ST's DfuSe variant, whose firmware is a `DfuSe` prefix and targets
//! of address-tagged elements.

#![allow(clippy::cast_possible_truncation)]

/// The suffix's signature, as stored.
pub const SUFFIX_SIGNATURE: [u8; 3] = *b"UFD";
/// The DfuSe prefix signature.
pub const DFUSE_SIGNATURE: [u8; 5] = *b"DfuSe";

/// The DFU suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Suffix {
    pub device: u16,
    pub product: u16,
    pub vendor: u16,
    /// `bcdDFU`: `0x0100`, or `0x011A` for DfuSe.
    pub dfu_version: u16,
    /// `bLength`, normally 16.
    pub length: u8,
    /// As written.
    pub crc: u32,
}

impl Suffix {
    /// The suffix at the end of `bytes`, when there is one.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let s = bytes.get(bytes.len().checked_sub(16)?..)?;
        let le16 = |i: usize| u16::from_le_bytes([s[i], s[i + 1]]);
        if s[8..11] != SUFFIX_SIGNATURE || s[11] != 16 {
            return None;
        }
        Some(Self {
            device: le16(0),
            product: le16(2),
            vendor: le16(4),
            dfu_version: le16(6),
            length: s[11],
            crc: u32::from_le_bytes(s[12..16].try_into().ok()?),
        })
    }

    /// The suffix's bytes, with `crc` as given.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        for v in [self.device, self.product, self.vendor, self.dfu_version] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&SUFFIX_SIGNATURE);
        out.push(self.length);
        out.extend_from_slice(&self.crc.to_le_bytes());
        out
    }
}

/// The CRC a DFU suffix carries: CRC-32 of the file up to the CRC
/// field, without the final inversion.
#[must_use]
pub fn crc(covered: &[u8]) -> u32 {
    !super::gzip::crc32(covered)
}

/// One DfuSe element: a load address and its data.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Element {
    pub addr: u32,
    pub data: Vec<u8>,
}

/// One DfuSe target (an alternate setting).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Target {
    pub alternate: u8,
    /// `bTargetNamed`, as written.
    pub named: u32,
    /// The 255-byte name field.
    pub name: Vec<u8>,
    /// `dwTargetSize` as written.
    pub size: u32,
    pub elements: Vec<Element>,
}

impl Target {
    /// The size the elements give.
    #[must_use]
    pub fn derived_size(&self) -> u32 {
        self.elements.iter().map(|e| 8 + e.data.len() as u32).sum()
    }
}

/// A DfuSe image (the firmware part, before the suffix).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct DfuSe {
    pub version: u8,
    /// `DFUImageSize` as written.
    pub image_size: u32,
    pub targets: Vec<Target>,
}

impl DfuSe {
    /// Parse the DfuSe image that is all of `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.get(..5)? != DFUSE_SIGNATURE {
            return None;
        }
        let le32 = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        };
        let version = bytes[5];
        let image_size = le32(6)?;
        let n = *bytes.get(10)?;
        let mut at = 11;
        let mut targets = Vec::new();
        for _ in 0..n {
            if bytes.get(at..at + 6)? != b"Target" {
                return None;
            }
            let alternate = bytes[at + 6];
            let named = le32(at + 7)?;
            let name = bytes.get(at + 11..at + 266)?.to_vec();
            let size = le32(at + 266)?;
            let count = le32(at + 270)?;
            at += 274;
            let mut elements = Vec::new();
            for _ in 0..count {
                let addr = le32(at)?;
                let len = le32(at + 4)? as usize;
                let data = bytes.get(at + 8..(at + 8).checked_add(len)?)?.to_vec();
                at += 8 + len;
                elements.push(Element { addr, data });
            }
            targets.push(Target {
                alternate,
                named,
                name,
                size,
                elements,
            });
        }
        (at == bytes.len()).then_some(Self {
            version,
            image_size,
            targets,
        })
    }

    /// The image's bytes, with the sizes as given.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = DFUSE_SIGNATURE.to_vec();
        out.push(self.version);
        out.extend_from_slice(&self.image_size.to_le_bytes());
        out.push(self.targets.len() as u8);
        for t in &self.targets {
            out.extend_from_slice(b"Target");
            out.push(t.alternate);
            out.extend_from_slice(&t.named.to_le_bytes());
            out.extend_from_slice(&t.name);
            out.extend_from_slice(&t.size.to_le_bytes());
            out.extend_from_slice(&(t.elements.len() as u32).to_le_bytes());
            for e in &t.elements {
                out.extend_from_slice(&e.addr.to_le_bytes());
                out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
                out.extend_from_slice(&e.data);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dfuse_round_trip() {
        let mut name = vec![0u8; 255];
        name[..2].copy_from_slice(b"ST");
        let mut d = DfuSe {
            version: 1,
            image_size: 0,
            targets: vec![Target {
                alternate: 0,
                named: 1,
                name,
                size: 0,
                elements: vec![Element {
                    addr: 0x0800_0000,
                    data: vec![1, 2, 3, 4],
                }],
            }],
        };
        d.targets[0].size = d.targets[0].derived_size();
        d.image_size = d.write_to_vec().len() as u32;
        let mut bytes = d.write_to_vec();
        assert_eq!(DfuSe::parse(&bytes), Some(d));
        let mut s = Suffix {
            device: 0,
            product: 0xDF11,
            vendor: 0x0483,
            dfu_version: 0x011A,
            length: 16,
            crc: 0,
        };
        bytes.extend_from_slice(&s.write_to_vec()[..12]);
        s.crc = crc(&bytes);
        bytes.extend_from_slice(&s.crc.to_le_bytes());
        assert_eq!(Suffix::parse(&bytes), Some(s));
    }
}
