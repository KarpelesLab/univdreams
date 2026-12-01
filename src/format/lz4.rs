//! LZ4: the block format and the frame format around it (magic
//! `04 22 4D 18`), decoding only — what coreboot's CBFS holds when a
//! stage or file is LZ4-compressed.

/// The frame magic, little-endian `0x184D2204`.
pub const FRAME_MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];

/// Decode one LZ4 block onto the end of `out`, which holds the
/// history matches may reach back into. `None` if the block is
/// malformed or `out` would grow past `limit`.
pub fn decode_block(block: &[u8], out: &mut Vec<u8>, limit: usize) -> Option<()> {
    let mut i = 0;
    let len_ext = |i: &mut usize, mut n: usize| -> Option<usize> {
        if n == 15 {
            loop {
                let b = *block.get(*i)?;
                *i += 1;
                n = n.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    loop {
        let token = *block.get(i)?;
        i += 1;
        let lit = len_ext(&mut i, usize::from(token >> 4))?;
        let lits = block.get(i..i.checked_add(lit)?)?;
        if out.len() + lit > limit {
            return None;
        }
        out.extend_from_slice(lits);
        i += lit;
        if i == block.len() {
            return Some(());
        }
        let off = usize::from(u16::from_le_bytes([*block.get(i)?, *block.get(i + 1)?]));
        i += 2;
        let len = len_ext(&mut i, usize::from(token & 15))? + 4;
        if off == 0 || off > out.len() || out.len() + len > limit {
            return None;
        }
        let start = out.len() - off;
        if off >= len {
            out.extend_from_within(start..start + len);
        } else {
            for k in 0..len {
                out.push(out[start + k]);
            }
        }
    }
}

/// An LZ4 frame's header fields that matter for decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameInfo {
    /// Blocks may match into earlier blocks.
    pub linked: bool,
    pub block_checksum: bool,
    pub content_checksum: bool,
    /// The content size the header gives, if it gives one.
    pub content_size: Option<u64>,
    /// The `BD` byte's block maximum size code (4 to 7).
    pub block_size_id: u8,
}

/// Decode an LZ4 frame at the start of `data`: (header info, the
/// content, bytes consumed). Checksums are not verified. `None` if
/// malformed, or the content would pass `limit` bytes.
#[must_use]
pub fn decode_frame(data: &[u8], limit: usize) -> Option<(FrameInfo, Vec<u8>, usize)> {
    if data.get(..4)? != FRAME_MAGIC {
        return None;
    }
    let flg = *data.get(4)?;
    let bd = *data.get(5)?;
    if flg >> 6 != 1 || flg & 0x02 != 0 || bd & 0x8F != 0 || bd >> 4 < 4 {
        return None;
    }
    let mut i = 6;
    let content_size = if flg & 0x08 != 0 {
        let s = u64::from_le_bytes(data.get(6..14)?.try_into().ok()?);
        i += 8;
        Some(s)
    } else {
        None
    };
    if flg & 0x01 != 0 {
        i += 4; // dictionary ID
    }
    i += 1; // header checksum
    let info = FrameInfo {
        linked: flg & 0x20 == 0,
        block_checksum: flg & 0x10 != 0,
        content_checksum: flg & 0x04 != 0,
        content_size,
        block_size_id: bd >> 4,
    };
    let mut out = Vec::new();
    loop {
        let size = u32::from_le_bytes(data.get(i..i + 4)?.try_into().ok()?);
        i += 4;
        if size == 0 {
            break;
        }
        let n = (size & 0x7FFF_FFFF) as usize;
        let block = data.get(i..i.checked_add(n)?)?;
        i += n;
        if size & 0x8000_0000 != 0 {
            if out.len() + n > limit {
                return None;
            }
            out.extend_from_slice(block);
        } else if info.linked {
            decode_block(block, &mut out, limit)?;
        } else {
            // Independent blocks: no matches into earlier blocks.
            let mut piece = Vec::new();
            decode_block(block, &mut piece, limit.checked_sub(out.len())?)?;
            out.extend(piece);
        }
        if info.block_checksum {
            i += 4;
        }
    }
    if info.content_checksum {
        i += 4;
    }
    if i > data.len() || content_size.is_some_and(|s| s != out.len() as u64) {
        return None;
    }
    Some((info, out, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_with_overlapping_match() {
        // "abc" then a match of 9 at offset 3, then literals "xyz".
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        let mut out = Vec::new();
        decode_block(&block, &mut out, 100).unwrap();
        assert_eq!(out, b"abcabcabcabcxyz");
        assert!(decode_block(&block, &mut Vec::new(), 10).is_none());
        assert!(decode_block(&[0x10, b'a', 5, 0], &mut Vec::new(), 100).is_none());
    }

    #[test]
    fn frame_with_stored_and_compressed_blocks() {
        // `lz4 -BD`-style: independent blocks, content size, no checksums.
        let mut f = FRAME_MAGIC.to_vec();
        f.extend([0x68, 0x70]);
        f.extend(15u64.to_le_bytes());
        f.push(0); // header checksum, not checked
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        f.extend(u32::try_from(block.len()).unwrap().to_le_bytes());
        f.extend(block);
        f.extend(0u32.to_le_bytes());
        let (info, out, n) = decode_frame(&f, 1 << 20).unwrap();
        assert_eq!((out.as_slice(), n), (&b"abcabcabcabcxyz"[..], f.len()));
        assert!(!info.linked);
        assert_eq!(info.content_size, Some(15));
        // A stored block, then a wrong content size.
        let mut g = f.clone();
        g[6] = 16;
        assert!(decode_frame(&g, 1 << 20).is_none());
        let mut s = FRAME_MAGIC.to_vec();
        s.extend([0x60, 0x70, 0]);
        s.extend(0x8000_0002u32.to_le_bytes());
        s.extend(b"hi");
        s.extend(0u32.to_le_bytes());
        assert_eq!(decode_frame(&s, 100).unwrap().1, b"hi");
    }
}
