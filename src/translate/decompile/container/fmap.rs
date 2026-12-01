//! Chromium / coreboot flash images (`fmap`): the image laid out at
//! every boundary its flash map names, each piece a part named after
//! the innermost area holding it and decompiled as what it is; the map
//! itself is written from `areas`.

use std::collections::BTreeSet;

use super::{Builder, field, int};
use crate::ast::{Field, Value};

#[allow(clippy::many_single_char_names)]
pub(super) fn fmap(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let (at, f) = crate::format::fmap::find(bytes)?;
    let table_end = at + f.len();
    let mut cuts: BTreeSet<usize> = [0, bytes.len(), at, table_end].into();
    for a in &f.areas {
        cuts.insert(a.offset as usize);
        cuts.insert(a.offset as usize + a.size as usize);
    }
    let cuts: Vec<usize> = cuts.into_iter().collect();
    let mut layout = Vec::new();
    let mut taken = Vec::new();
    for (i, w) in cuts.windows(2).enumerate() {
        let (s, e) = (w[0], w[1]);
        if s == at {
            layout.push(Value::Block(vec![int("map", 1u64)]));
            continue;
        }
        let piece = &bytes[s..e];
        if piece.len() > 1 && piece.iter().all(|&c| c == piece[0]) {
            layout.push(Value::Block(vec![
                int("fill", piece[0]),
                int("len", piece.len() as u64),
            ]));
            continue;
        }
        // The innermost area holding the piece names it.
        let area = f
            .areas
            .iter()
            .filter(|a| a.offset as usize <= s && e <= a.offset as usize + a.size as usize)
            .min_by_key(|a| a.size);
        let shown = area.map_or_else(
            || "gap".to_string(),
            |a| {
                let n = a.name.iter().position(|&c| c == 0).unwrap_or(32);
                String::from_utf8_lossy(&a.name[..n]).into_owned()
            },
        );
        let name = super::archive::part_name(&shown, "piece", i, &mut taken);
        b.part(&name, s as u64, piece);
        layout.push(Value::Block(vec![field("part", Value::String(name))]));
    }
    let areas = f.areas.iter().map(|a| {
        Value::Block(vec![
            super::padded_name("name", &a.name),
            int("offset", a.offset),
            int("size", a.size),
            int("flags", a.flags),
        ])
    });
    let mut fields = vec![
        int("major", f.major),
        int("minor", f.minor),
        int("base", f.base),
        super::padded_name("name", &f.name),
    ];
    if f.size as usize != bytes.len() {
        fields.push(int("size", f.size));
    }
    fields.push(field("areas", Value::List(areas.collect())));
    fields.push(field("layout", Value::List(layout)));
    Some(fields)
}
