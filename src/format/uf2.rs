//! UF2 files (Microsoft's USB flashing format): 512-byte blocks, each
//! a header (magics, flags, target address, payload size, block number
//! and count, file size or family ID), up to 476 bytes of payload and
//! a closing magic.

/// The two opening magics and the closing one.
pub const MAGIC: [u32; 3] = [0x0A32_4655, 0x9E5D_5157, 0x0AB1_6F30];
/// Bytes of data space in a block.
pub const DATA: usize = 476;

/// One block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Block {
    pub flags: u32,
    pub addr: u32,
    pub block_no: u32,
    pub num_blocks: u32,
    /// File size, or the family ID when flag `0x2000` is set.
    pub family: u32,
    /// The payload (`payloadSize` bytes).
    pub data: Vec<u8>,
    /// The rest of the data space.
    pub pad: Vec<u8>,
}

impl Block {
    /// Parse the 512-byte block at the start of `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let w = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        if [w(0)?, w(1)?, w(127)?] != MAGIC {
            return None;
        }
        let size = usize::try_from(w(4)?).ok().filter(|&s| s <= DATA)?;
        Some(Self {
            flags: w(2)?,
            addr: w(3)?,
            block_no: w(5)?,
            num_blocks: w(6)?,
            family: w(7)?,
            data: bytes[32..32 + size].to_vec(),
            pad: bytes[32 + size..32 + DATA].to_vec(),
        })
    }

    /// The block's 512 bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        let size = u32::try_from(self.data.len()).unwrap_or(u32::MAX);
        for v in [
            MAGIC[0],
            MAGIC[1],
            self.flags,
            self.addr,
            size,
            self.block_no,
            self.num_blocks,
            self.family,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.data);
        out.extend_from_slice(&self.pad);
        out.extend_from_slice(&MAGIC[2].to_le_bytes());
        out
    }
}

/// The blocks `bytes` is made of, when it is all blocks.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Vec<Block>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(512) {
        return None;
    }
    bytes.chunks(512).map(Block::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_round_trip() {
        let b = Block {
            flags: 0x2000,
            addr: 0x2000,
            block_no: 0,
            num_blocks: 1,
            family: 0x68ED_2B88,
            data: vec![7; 256],
            pad: vec![0; DATA - 256],
        };
        let bytes = b.write_to_vec();
        assert_eq!(bytes.len(), 512);
        assert_eq!(parse(&bytes), Some(vec![b]));
    }
}
