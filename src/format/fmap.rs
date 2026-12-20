//! Chromium / coreboot flash maps: a `__FMAP__` table, somewhere in a
//! flash image, naming its areas (offset, size, name, flags).

#![allow(clippy::cast_possible_truncation)]

/// The table signature.
pub const SIGNATURE: [u8; 8] = *b"__FMAP__";
/// Header length; each area adds [`AREA_LEN`].
pub const HEADER_LEN: usize = 56;
/// Length of one area entry.
pub const AREA_LEN: usize = 42;

/// One area.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Area {
    pub offset: u32,
    pub size: u32,
    /// The 32-byte name field.
    pub name: [u8; 32],
    pub flags: u16,
}

/// A parsed table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Fmap {
    pub major: u8,
    pub minor: u8,
    pub base: u64,
    pub size: u32,
    /// The 32-byte name field.
    pub name: [u8; 32],
    pub areas: Vec<Area>,
}

impl Fmap {
    /// Parse the table at the start of `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.get(..8)? != SIGNATURE {
            return None;
        }
        let n = usize::from(u16::from_le_bytes(bytes.get(54..56)?.try_into().ok()?));
        let table = bytes.get(..HEADER_LEN + n * AREA_LEN)?;
        let areas = (0..n)
            .map(|i| {
                let a = &table[HEADER_LEN + i * AREA_LEN..HEADER_LEN + (i + 1) * AREA_LEN];
                Area {
                    offset: u32::from_le_bytes(a[..4].try_into().expect("4")),
                    size: u32::from_le_bytes(a[4..8].try_into().expect("4")),
                    name: a[8..40].try_into().expect("32"),
                    flags: u16::from_le_bytes([a[40], a[41]]),
                }
            })
            .collect();
        Some(Self {
            major: table[8],
            minor: table[9],
            base: u64::from_le_bytes(table[10..18].try_into().ok()?),
            size: u32::from_le_bytes(table[18..22].try_into().ok()?),
            name: table[22..54].try_into().ok()?,
            areas,
        })
    }

    /// The table's length.
    #[must_use]
    pub fn len(&self) -> usize {
        HEADER_LEN + self.areas.len() * AREA_LEN
    }

    /// Whether the table names no areas.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.areas.is_empty()
    }

    /// The table's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        out.push(self.major);
        out.push(self.minor);
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&(self.areas.len() as u16).to_le_bytes());
        for a in &self.areas {
            out.extend_from_slice(&a.offset.to_le_bytes());
            out.extend_from_slice(&a.size.to_le_bytes());
            out.extend_from_slice(&a.name);
            out.extend_from_slice(&a.flags.to_le_bytes());
        }
        out
    }
}

/// The offset of the flash map that describes all of `image`: a table
/// whose size is the image's and whose areas fit it.
#[must_use]
pub fn find(image: &[u8]) -> Option<(usize, Fmap)> {
    let mut from = 0;
    while let Some(i) = super::uefi::find(&image[from..], &SIGNATURE) {
        let at = from + i;
        from = at + 1;
        let Some(f) = Fmap::parse(&image[at..]) else {
            continue;
        };
        let fits = f.areas.iter().all(|a| {
            (a.offset as usize)
                .checked_add(a.size as usize)
                .is_some_and(|e| e <= image.len())
        });
        if f.size as usize == image.len() && fits && f.major == 1 {
            return Some((at, f));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_find() {
        let mut name = [0u8; 32];
        name[..4].copy_from_slice(b"FMAP");
        let f = Fmap {
            major: 1,
            minor: 1,
            base: 0,
            size: 0x1000,
            name,
            areas: vec![Area {
                offset: 0x800,
                size: 0x800,
                name,
                flags: 1,
            }],
        };
        let mut image = vec![0xFF; 0x1000];
        image[0x800..0x800 + f.len()].copy_from_slice(&f.write_to_vec());
        assert_eq!(find(&image), Some((0x800, f)));
    }
}
