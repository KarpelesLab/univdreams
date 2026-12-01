//! Award BIOS images: a chain of LHA members (the compressed modules)
//! from the start of the ROM, then the fill, the decompression block
//! and the boot block (see [`crate::format::lha`]).

use super::archive::part_name;
use super::{Builder, INLINE_BLOB, byte_list, field, int, text_or_bytes};
use crate::ast::{Field, Value};
use crate::format::lha::{self, Header};
use crate::format::tiano::{Lh5Text, lh5_encode};

/// Runs of one byte at least this long are written as a fill.
const MIN_FILL: usize = 64;

/// How many members before the last one a member's buffer is looked
/// for in (each try is a compression).
const MAX_AFTER: usize = 4;

/// Whether `bytes` is a PC BIOS image: a power-of-two size from 64 KiB
/// and a far jump at the reset vector (16 bytes before the end).
pub(super) fn is_bios(bytes: &[u8]) -> bool {
    bytes.len() >= 1 << 16
        && bytes.len().is_power_of_two()
        && bytes.len() <= 1 << 24
        && bytes[bytes.len() - 16] == 0xEA
}

/// The member at the start of `bytes`: its header, header length,
/// stored data and original data.
fn member(bytes: &[u8]) -> Option<(Header, usize, &[u8], Vec<u8>)> {
    let (h, len) = Header::parse(bytes)?;
    let stream = &bytes[len..len + h.csize as usize];
    let data = if h.method == *b"-lh0-" {
        (h.csize == h.osize).then(|| stream.to_vec())?
    } else {
        lha::decode_lh5(stream, h.osize)?
    };
    Some((h, len, stream, data))
}

/// The offset of the next member after `at`, or the end.
fn next_member(bytes: &[u8], at: usize) -> usize {
    let mut from = at + 1;
    while let Some(i) = bytes
        .get(from + 2..)
        .and_then(|rest| rest.windows(3).position(|w| w == b"-lh"))
    {
        let q = from + i;
        if member(&bytes[q..]).is_some() {
            return q;
        }
        from = q + 1;
    }
    bytes.len()
}

/// An Award BIOS image (or any file that is a chain of `-lh5-` and
/// `-lh0-` members from its start): `items` lists the members — each
/// decompressed, a part — and the bytes between them as fills, inline
/// bytes, or parts. In a BIOS image the bytes are real-mode x86 code
/// at their address in the top 64 KiB segment, and the system BIOS
/// (the first member) and `.rom` modules are too.
pub(super) fn lha(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    member(bytes)?;
    let bios = is_bios(bytes);
    let base = (1u64 << 20).wrapping_sub(bytes.len() as u64);
    let mut items = Vec::new();
    let mut taken = Vec::new();
    // The text buffer ar002's encoder left after each member.
    let mut left: Vec<Lh5Text> = Vec::new();
    let mut at = 0;
    let mut index = 0;
    while at < bytes.len() {
        let Some((h, hlen, stream, data)) = member(&bytes[at..]) else {
            let end = next_member(bytes, at);
            gap(b, &mut items, bytes, at, end, bios, base);
            at = end;
            continue;
        };
        let shown = String::from_utf8_lossy(&h.name).into_owned();
        let name = part_name(&shown, "module", index, &mut taken);
        let mut e = vec![
            text_or_bytes("name", &h.name),
            field(
                "method",
                Value::String(String::from_utf8_lossy(&h.method[1..4]).into_owned()),
            ),
            int("time", h.time),
        ];
        if h.attr != 0x20 {
            e.push(int("attr", h.attr));
        }
        if h.os != 0x20 {
            e.push(int("os", h.os));
        }
        if h.crc != lha::crc16(&data) {
            e.push(int("crc", h.crc));
        }
        if h.sum != h.derived_sum() {
            e.push(int("sum", h.sum));
        }
        // The buffer the member was packed from: the last member's
        // (an archiver adding the modules in one run), a fresh one, or
        // an earlier member's.
        let last = left.last().cloned().unwrap_or_default();
        let mut state = last.clone();
        let packed = lh5_encode(&data, &mut state);
        if h.method == *b"-lh5-" && packed.as_deref() != Some(stream) {
            let others = std::iter::once((int("fresh", 1u64), Lh5Text::default())).chain(
                (0..left.len().saturating_sub(1))
                    .rev()
                    .take(MAX_AFTER)
                    .map(|k| (int("after", k as u64), left[k].clone())),
            );
            let mut found = false;
            for (f, mut t) in others {
                if lh5_encode(&data, &mut t).as_deref() == Some(stream) {
                    e.push(f);
                    state = t;
                    found = true;
                    break;
                }
            }
            if !found {
                let s = format!("{name}.stream");
                b.raw_part(&s, stream);
                e.push(field("stream", Value::String(s)));
            }
        }
        left.push(state);
        let addr = u64::from(h.time & 0xFFFF);
        // The system BIOS (loaded at 5000:0000) and option ROMs.
        let code = bios
            && (index == 0
                || h.time >> 16 == 0x5000
                || shown
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("rom")));
        if code {
            b.part_of_arch(&name, addr, &data, Some("x86_16"));
        } else {
            b.part(&name, addr, &data);
        }
        e.push(field("data", Value::String(name)));
        items.push(Value::Block(e));
        at += hlen + stream.len();
        index += 1;
    }
    Some(vec![field("items", Value::List(items))])
}

/// The bytes `bytes[start..end]` between members as items: runs of
/// one byte as fills, the rest inline or as parts (code in a BIOS).
fn gap(
    b: &mut Builder,
    items: &mut Vec<Value>,
    bytes: &[u8],
    start: usize,
    end: usize,
    bios: bool,
    base: u64,
) {
    let mut at = start;
    let mut piece = start;
    let reset = bytes.len() - 16;
    let flush = |b: &mut Builder, items: &mut Vec<Value>, from: usize, to: usize| {
        if from == to {
            return;
        }
        let data = &bytes[from..to];
        let entered = bios && (from..to).contains(&reset);
        if data.len() <= INLINE_BLOB && !entered {
            items.push(Value::Block(vec![field("bytes", byte_list(data))]));
            return;
        }
        let name = format!("code_{from:x}");
        if bios {
            let addr = (base + from as u64) & 0xFFFF;
            if entered {
                b.flat_part(&name, addr, data, "x86_16", addr + (reset - from) as u64);
            } else {
                b.part_of_arch(&name, addr, data, Some("x86_16"));
            }
        } else {
            b.part(&name, 0, data);
        }
        items.push(Value::Block(vec![field("part", Value::String(name))]));
    };
    while at < end {
        let c = bytes[at];
        let run = bytes[at..end].iter().take_while(|&&x| x == c).count();
        if run >= MIN_FILL {
            flush(b, items, piece, at);
            items.push(Value::Block(vec![int("fill", c), int("len", run as u64)]));
            at += run;
            piece = at;
        } else {
            at += run;
        }
    }
    flush(b, items, piece, end);
}
