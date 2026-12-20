//! Lower firmware containers — `.ud` files whose `@module.format` names
//! a wrapper around other images (Intel HEX, S-records, gzip, …) — and
//! [`lower_any`], which picks the backend for any `@module.format`.
//!
//! A container's payloads are `@section("name", addr) { … }` items,
//! each paired with an entry `name: { …module fields… }` in the
//! container's `build.parts` block: the section's items with those
//! fields as their `@module` make a complete `.ud` file of their own
//! (an ELF, a PE, a raw image, another container), lowered with
//! [`lower_any`]. The container's own `build` fields then say how the
//! payload bytes are wrapped.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use crate::ast::{Field, Item, Module, UdFile, Value};
use crate::format::text_records::{Case, eol_from_str};

mod archive;
mod cbfs;
mod firmware;
mod fmap;
mod lha;
mod uefi;
mod vw;

/// Why a `.ud` file didn't lower.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ContainerLowerError {
    #[error("`@module.format` is missing")]
    MissingFormat,
    #[error("unsupported `@module.format` value {0:?}")]
    UnknownFormat(String),
    #[error("lower to {format}: {msg}")]
    Format { format: String, msg: String },
    #[error("{format} container: {msg}")]
    Container { format: &'static str, msg: String },
    #[error("part `{name}`: {source}")]
    Part {
        name: String,
        #[source]
        source: Box<ContainerLowerError>,
    },
}

type Result<T, E = ContainerLowerError> = std::result::Result<T, E>;

/// The `@module.format` values [`lower_any`] accepts.
pub const FORMATS: &[&str] = &[
    "elf",
    "pe",
    "ne",
    "macho",
    "wasm",
    "evm",
    "raw",
    "ihex",
    "srec",
    "titxt",
    "cyacd",
    "ti_boot",
    "gzip",
    "dtb",
    "uimage",
    "mbn",
    "uefi_capsule",
    "uefi_image",
    "uefi_fv",
    "ar",
    "tar",
    "trx",
    "android_boot",
    "xz",
    "bzip2",
    "fmap",
    "dfu",
    "uf2",
    "lzma",
    "cbfs",
    "zip",
    "pci_rom",
    "frf",
    "odx",
    "sgo",
    "macho_fat",
    "lha",
];

/// Lower `file` with the backend its `@module.format` names.
///
/// A container is lowered from a copy of `file`; [`lower_any_owned`]
/// spares that copy when the caller has no further use for the file.
pub fn lower_any(file: &UdFile) -> Result<Vec<u8>> {
    let format = module_str(&file.module, "format").ok_or(ContainerLowerError::MissingFormat)?;
    if CONTAINERS.contains(&format) {
        lower_any_owned(file.clone())
    } else {
        lower_leaf(file, format)
    }
}

/// The formats whose payloads are `@section`s lowered as files of their
/// own ([`lower_parts`]).
const CONTAINERS: &[&str] = &[
    "ihex",
    "srec",
    "titxt",
    "cyacd",
    "ti_boot",
    "gzip",
    "dtb",
    "uimage",
    "mbn",
    "uefi_capsule",
    "uefi_image",
    "uefi_fv",
    "ar",
    "tar",
    "trx",
    "android_boot",
    "xz",
    "bzip2",
    "fmap",
    "dfu",
    "uf2",
    "lzma",
    "cbfs",
    "zip",
    "pci_rom",
    "frf",
    "odx",
    "sgo",
    "macho_fat",
    "lha",
];

/// [`lower_any`] taking `file`: a container's sections are moved into
/// the files their payloads lower from rather than copied, at every
/// level of nesting.
pub fn lower_any_owned(file: UdFile) -> Result<Vec<u8>> {
    let format = module_str(&file.module, "format").ok_or(ContainerLowerError::MissingFormat)?;
    match format {
        "ihex" => lower_ihex(file),
        "srec" => lower_srec(file),
        "titxt" => lower_titxt(file),
        "cyacd" => lower_cyacd(file),
        "ti_boot" => firmware::lower_ti_boot(file),
        "gzip" => lower_gzip(file),
        "dtb" => lower_dtb(file),
        "uimage" => lower_uimage(file),
        "mbn" => lower_mbn(file),
        "uefi_capsule" => uefi::lower_capsule(file),
        "uefi_image" => uefi::lower_image(file),
        "uefi_fv" => uefi::lower_volume(file),
        "ar" => archive::lower_ar(file),
        "tar" => archive::lower_tar(file),
        "trx" => firmware::lower_trx(file),
        "android_boot" => firmware::lower_android_boot(file),
        "xz" => firmware::lower_xz(file),
        "bzip2" => firmware::lower_bzip2(file),
        "fmap" => fmap::lower_fmap(file),
        "dfu" => firmware::lower_dfu(file),
        "uf2" => firmware::lower_uf2(file),
        "lzma" => firmware::lower_lzma(file),
        "cbfs" => cbfs::lower_cbfs(file),
        "zip" => archive::lower_zip(file),
        "pci_rom" => firmware::lower_pci_rom(file),
        "frf" => vw::lower_frf(file),
        "odx" => vw::lower_odx(file),
        "sgo" => vw::lower_sgo(file),
        "macho_fat" => firmware::lower_macho_fat(file),
        "lha" => lha::lower_lha(file),
        _ => {
            let format = format.to_string();
            lower_leaf(&file, &format)
        }
    }
}

/// Lower a file whose format isn't a container.
fn lower_leaf(file: &UdFile, format: &str) -> Result<Vec<u8>> {
    use crate::translate::compile as c;
    let wrap = |e: &dyn std::fmt::Display| ContainerLowerError::Format {
        format: format.to_string(),
        msg: e.to_string(),
    };
    match format {
        "elf" => c::lower_to_elf(file).map_err(|e| wrap(&e)),
        "pe" => c::lower_to_pe(file).map_err(|e| wrap(&e)),
        "ne" => c::lower_to_ne(file).map_err(|e| wrap(&e)),
        "macho" => c::lower_to_macho(file).map_err(|e| wrap(&e)),
        "wasm" => c::lower_to_wasm(file).map_err(|e| wrap(&e)),
        "evm" => c::lower_to_evm(file).map_err(|e| wrap(&e)),
        "raw" => c::lower_to_raw(file).map_err(|e| wrap(&e)),
        other => Err(ContainerLowerError::UnknownFormat(other.to_string())),
    }
}

/// One lowered payload: its section name, address and bytes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Part {
    pub name: String,
    pub addr: u64,
    pub bytes: Vec<u8>,
}

/// Lower every `@section` of a container that `build.parts` describes,
/// in source order.
///
/// The sections' items are moved out of `file` into the files lowered.
pub fn lower_parts(file: &mut UdFile, format: &'static str) -> Result<Vec<Part>> {
    let items = std::mem::take(&mut file.items);
    let build = Fields::build(&file.module, format)?;
    let parts = build.block("parts")?;
    let mut out = Vec::new();
    for item in items {
        let Item::Section { name, addr, items } = item else {
            continue;
        };
        let fields = parts.block(&name)?;
        let inner = UdFile {
            module: Module {
                fields: fields.0.to_vec(),
            },
            items,
        };
        let bytes = lower_any_owned(inner).map_err(|e| ContainerLowerError::Part {
            name: name.clone(),
            source: Box::new(e),
        })?;
        out.push(Part { name, addr, bytes });
    }
    Ok(out)
}

/// Parts that hold bytes of the container itself (a stream kept as it
/// is, padding after it) rather than payload.
pub const BLOB_PARTS: &[&str] = &["deflate", "prefix", "trailer"];

/// The payload parts of a container, as an address space: `read`
/// finds a range inside one part.
#[derive(Debug)]
pub struct Memory<'a>(pub &'a [Part]);

impl Memory<'_> {
    /// The `len` bytes at `addr`, which must lie in one payload part.
    #[must_use]
    pub fn read(&self, addr: u64, len: u64) -> Option<&[u8]> {
        self.0.iter().find_map(|p| {
            if BLOB_PARTS.contains(&p.name.as_str()) {
                return None;
            }
            let off = addr.checked_sub(p.addr)?;
            let end = off.checked_add(len)?;
            p.bytes
                .get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
        })
    }

    /// The `len` bytes at `addr` in part `name`.
    #[must_use]
    pub fn read_in(&self, name: &str, addr: u64, len: u64) -> Option<&[u8]> {
        let p = self.0.iter().find(|p| p.name == name)?;
        let off = usize::try_from(addr.checked_sub(p.addr)?).ok()?;
        let end = off.checked_add(usize::try_from(len).ok()?)?;
        p.bytes.get(off..end)
    }

    /// The part named `name`.
    #[must_use]
    pub fn part(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.bytes.as_slice())
    }
}

pub(crate) fn module_str<'a>(module: &'a Module, name: &str) -> Option<&'a str> {
    module.fields.iter().find_map(|f| match &f.value {
        Value::String(s) if f.name == name => Some(s.as_str()),
        _ => None,
    })
}

/// Typed lookups in a block of fields, with errors naming the
/// container format.
#[derive(Debug, Clone, Copy)]
pub struct Fields<'a>(pub &'a [Field], pub &'static str);

impl<'a> Fields<'a> {
    /// The `build` block of `module`.
    pub fn build(module: &'a Module, format: &'static str) -> Result<Self> {
        Fields(&module.fields, format).block("build")
    }

    fn err(&self, msg: String) -> ContainerLowerError {
        ContainerLowerError::Container {
            format: self.1,
            msg,
        }
    }

    /// The value of field `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a Value> {
        self.0.iter().find(|f| f.name == name).map(|f| &f.value)
    }

    pub fn int(&self, name: &str) -> Result<u64> {
        match self.get(name) {
            Some(Value::Int(n)) => Ok(*n),
            Some(_) => Err(self.err(format!("`{name}` should be an integer"))),
            None => Err(self.err(format!("missing field `{name}`"))),
        }
    }

    /// An optional integer field.
    pub fn opt_int(&self, name: &str) -> Result<Option<u64>> {
        self.get(name).map(|_| self.int(name)).transpose()
    }

    /// An integer field that must fit `T`.
    pub fn int_as<T: TryFrom<u64>>(&self, name: &str) -> Result<T> {
        let n = self.int(name)?;
        T::try_from(n).map_err(|_| self.err(format!("`{name}` = {n:#x} is out of range")))
    }

    pub fn str(&self, name: &str) -> Result<&'a str> {
        match self.get(name) {
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(self.err(format!("`{name}` should be a string"))),
            None => Err(self.err(format!("missing field `{name}`"))),
        }
    }

    pub fn block(&self, name: &str) -> Result<Fields<'a>> {
        match self.get(name) {
            Some(Value::Block(b)) => Ok(Fields(b, self.1)),
            Some(_) => Err(self.err(format!("`{name}` should be a block"))),
            None => Err(self.err(format!("missing field `{name}`"))),
        }
    }

    pub fn list(&self, name: &str) -> Result<&'a [Value]> {
        match self.get(name) {
            Some(Value::List(l)) => Ok(l),
            Some(_) => Err(self.err(format!("`{name}` should be a list"))),
            None => Err(self.err(format!("missing field `{name}`"))),
        }
    }

    /// A list of byte values; empty when absent.
    pub fn bytes(&self, name: &str) -> Result<Vec<u8>> {
        let Some(value) = self.get(name) else {
            return Ok(Vec::new());
        };
        if let Value::Bytes(b) = value {
            return Ok(b.clone());
        }
        self.list(name)?
            .iter()
            .map(|v| match v {
                Value::Int(n) => u8::try_from(*n).ok(),
                _ => None,
            })
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| self.err(format!("`{name}` should be a list of bytes")))
    }

    /// A field holding text (a string) or bytes (a list), if present.
    pub fn text_or_bytes(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.as_bytes().to_vec())),
            Some(_) => self.bytes(name).map(Some),
        }
    }

    /// A line-ending string field, or `default` when absent.
    pub fn eol(&self, name: &str, default: &'static str) -> Result<&'static str> {
        match self.get(name) {
            None => Ok(default),
            Some(_) => eol_from_str(self.str(name)?)
                .ok_or_else(|| self.err(format!("`{name}` is not a line ending"))),
        }
    }

    /// A hex-case field, or `default` when absent.
    pub fn case(&self, name: &str, default: Case) -> Result<Case> {
        match self.get(name) {
            None => Ok(default),
            Some(_) => Case::from_name(self.str(name)?)
                .ok_or_else(|| self.err(format!("`{name}` should be \"upper\" or \"lower\""))),
        }
    }

    /// Fields of the list element `v`, which must be a block.
    pub fn entry(&self, v: &'a Value) -> Result<Fields<'a>> {
        match v {
            Value::Block(b) => Ok(Fields(b, self.1)),
            _ => Err(self.err("list entries should be blocks".into())),
        }
    }

    /// An error for this container.
    #[must_use]
    pub fn error(&self, msg: impl Into<String>) -> ContainerLowerError {
        self.err(msg.into())
    }
}

/// The `n` bytes at `addr` in `mem`, or an error naming the range.
fn read_mem<'m>(mem: &'m Memory, f: &Fields, addr: u64, n: u64) -> Result<&'m [u8]> {
    let found = match f.get("part") {
        Some(_) => mem.read_in(f.str("part")?, addr, n),
        None => mem.read(addr, n),
    };
    found.ok_or_else(|| f.error(format!("no payload covers {n:#x} bytes at {addr:#x}")))
}

fn lower_ihex(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::ihex::{IhexFile, Record, checksum};
    let parts = lower_parts(&mut file, "ihex")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "ihex")?;
    let case = b.case("case", Case::Upper)?;
    let eol = b.eol("eol", "\r\n")?;
    let mut records = Vec::new();
    let mut base = 0u64;
    for v in b.list("records")? {
        let e = b.entry(v)?;
        let case = e.case("case", case)?;
        let eol = e.eol("eol", eol)?;
        let rtype: u8 = e.opt_int("type")?.map_or(Ok(0), |_| e.int_as("type"))?;
        let mut push = |addr: u16, data: Vec<u8>, base: u64| -> Result<()> {
            let sum = match e.opt_int("checksum")? {
                Some(_) => e.int_as("checksum")?,
                None => checksum(rtype, addr, &data),
            };
            records.push(Record {
                rtype,
                addr,
                data,
                checksum: sum,
                case,
                eol,
                base,
            });
            Ok(())
        };
        if e.get("data").is_some() {
            push(e.int_as("addr")?, e.bytes("data")?, base)?;
        } else {
            // A run of data records: `count` records of `len` bytes
            // from absolute address `addr` on.
            let start = e.int("addr")?;
            let len = e.int("len")?;
            for i in 0..e.int("count")? {
                let abs = start + i * len;
                let off = abs
                    .checked_sub(base)
                    .and_then(|o| u16::try_from(o).ok())
                    .ok_or_else(|| {
                        e.error(format!("{abs:#x} is out of reach of base {base:#x}"))
                    })?;
                push(off, read_mem(&mem, &e, abs, len)?.to_vec(), base)?;
            }
        }
        let last = records.last().expect("pushed");
        base = last.next_base(base);
    }
    let ihex = IhexFile {
        prefix: b.bytes("prefix")?,
        records,
        trailer: blob(&b, &mem, "trailer")?,
    };
    Ok(ihex.write_to_vec())
}

fn lower_srec(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::srec::{Record, SrecFile, checksum};
    let parts = lower_parts(&mut file, "srec")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "srec")?;
    let case = b.case("case", Case::Upper)?;
    let eol = b.eol("eol", "\r\n")?;
    let mut records = Vec::new();
    for v in b.list("records")? {
        let e = b.entry(v)?;
        let case = e.case("case", case)?;
        let eol = e.eol("eol", eol)?;
        let rtype: u8 = e.int_as("type")?;
        let mut push = |addr: u64, data: Vec<u8>| -> Result<()> {
            let width = crate::format::srec::addr_width(rtype);
            let length = u8::try_from(data.len() + width + 1)
                .map_err(|_| e.error("record longer than 255 bytes"))?;
            let sum = match e.opt_int("checksum")? {
                Some(_) => e.int_as("checksum")?,
                None => checksum(length, addr, width, &data),
            };
            records.push(Record {
                rtype,
                length,
                addr,
                data,
                checksum: sum,
                case,
                eol,
            });
            Ok(())
        };
        if e.get("data").is_some() {
            push(e.int("addr")?, e.bytes("data")?)?;
        } else {
            let start = e.int("addr")?;
            let len = e.int("len")?;
            for i in 0..e.int("count")? {
                let abs = start + i * len;
                push(abs, read_mem(&mem, &e, abs, len)?.to_vec())?;
            }
        }
    }
    let srec = SrecFile {
        prefix: b.bytes("prefix")?,
        records,
        trailer: blob(&b, &mem, "trailer")?,
    };
    Ok(srec.write_to_vec())
}

fn lower_cyacd(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::cyacd::{CyacdFile, Row};
    let parts = lower_parts(&mut file, "cyacd")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "cyacd")?;
    let case = b.case("case", Case::Upper)?;
    let eol = b.eol("eol", "\r\n")?;
    let mut rows = Vec::new();
    for (i, v) in b.list("rows")?.iter().enumerate() {
        let e = b.entry(v)?;
        let array = e.int_as("array")?;
        let first: u16 = e.int_as("row")?;
        let len = usize::from(e.int_as::<u16>("len")?);
        let name = format!("segment_{i}");
        let data = mem
            .part(&name)
            .ok_or_else(|| e.error(format!("missing part `{name}`")))?;
        if len == 0 || data.is_empty() || !data.len().is_multiple_of(len) {
            return Err(e.error(format!("`{name}` must contain whole nonempty rows")));
        }
        let start = rows.len();
        for (j, data) in data.chunks_exact(len).enumerate() {
            let row = u16::try_from(usize::from(first) + j)
                .map_err(|_| e.error(format!("`{name}` extends past row 65535")))?;
            let mut r = Row {
                array,
                row,
                data: data.to_vec(),
                checksum: 0,
                case,
                eol,
            };
            r.checksum = r.computed_checksum();
            rows.push(r);
        }
        if e.get("overrides").is_some() {
            for v in e.list("overrides")? {
                let q = e.entry(v)?;
                let r = rows[start..]
                    .get_mut(q.int_as::<usize>("index")?)
                    .ok_or_else(|| q.error(format!("override outside `{name}`")))?;
                r.eol = q.eol("eol", r.eol)?;
                r.case = q.case("case", r.case)?;
                if q.get("checksum").is_some() {
                    r.checksum = q.int_as("checksum")?;
                }
            }
        }
    }
    let cyacd = CyacdFile {
        silicon_id: b.int_as("silicon_id")?,
        silicon_rev: b.int_as("silicon_rev")?,
        checksum_type: b.int_as("checksum_type")?,
        case: b.case("header_case", case)?,
        eol: b.eol("header_eol", eol)?,
        rows,
        prefix: blob(&b, &mem, "prefix")?,
        trailer: blob(&b, &mem, "trailer")?,
    };
    if cyacd.checksum_type > 1 || cyacd.rows.is_empty() {
        return Err(b.error("expected checksum type 0 or 1 and at least one row"));
    }
    if cyacd.eol.is_empty()
        || cyacd.rows[..cyacd.rows.len() - 1]
            .iter()
            .any(|r| r.eol.is_empty())
    {
        return Err(b.error("only the last row can omit its line ending"));
    }
    Ok(cyacd.write_to_vec())
}

fn lower_titxt(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::titxt::{Line, TiTxtFile};
    let parts = lower_parts(&mut file, "titxt")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "titxt")?;
    let case = b.case("case", Case::Upper)?;
    let eol = b.eol("eol", "\r\n")?;
    let sep = b.str("separator")?.to_string();
    let tail = b.str("line_tail")?.to_string();
    let mut lines = Vec::new();
    for v in b.list("lines")? {
        let e = b.entry(v)?;
        let case = e.case("case", case)?;
        let eol = e.eol("eol", eol)?;
        if e.get("text").is_some() {
            lines.push(Line::Other {
                text: e.str("text")?.as_bytes().to_vec(),
                eol,
            });
        } else if e.get("origin").is_some() {
            lines.push(Line::Origin {
                addr: e.int("origin")?,
                digits: e.int_as("digits")?,
                case,
                eol,
            });
        } else {
            let start = e.int("addr")?;
            let len = e.int("len")?;
            let sep = e
                .get("separator")
                .map_or(Ok(sep.as_str()), |_| e.str("separator"))?;
            let tail = e
                .get("line_tail")
                .map_or(Ok(tail.as_str()), |_| e.str("line_tail"))?;
            for i in 0..e.int("count")? {
                let abs = start + i * len;
                lines.push(Line::Data {
                    data: read_mem(&mem, &e, abs, len)?.to_vec(),
                    sep: sep.as_bytes().to_vec(),
                    tail: tail.as_bytes().to_vec(),
                    case,
                    eol,
                });
            }
        }
    }
    let ti = TiTxtFile {
        prefix: b.bytes("prefix")?,
        lines,
        trailer: blob(&b, &mem, "trailer")?,
    };
    Ok(ti.write_to_vec())
}

fn lower_gzip(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::gzip;
    let parts = lower_parts(&mut file, "gzip")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "gzip")?;
    let payload = mem
        .part("payload")
        .ok_or_else(|| b.error("no `payload` section"))?;
    let header = gzip::Header {
        flags: b.int_as("flags")?,
        mtime: b.int_as("mtime")?,
        xfl: b.int_as("xfl")?,
        os: b.int_as("os")?,
        extra: b.text_or_bytes("extra")?,
        name: b.text_or_bytes("name")?,
        comment: b.text_or_bytes("comment")?,
        hcrc: b.opt_int("hcrc")?.map(|_| b.int_as("hcrc")).transpose()?,
    };
    // The named compressor; else the original deflate stream, kept as
    // bytes, while it still inflates to the payload; else (an edited
    // payload) stored blocks.
    let stream = if b.get("deflate").is_some() {
        gzip::Deflater::from_name(b.str("deflate")?, b.int_as("level")?)
            .ok_or_else(|| b.error("`deflate` is \"zlib\" or \"gzip\", `level` 1 to 9"))?
            .deflate(payload)
    } else {
        match mem.part("deflate") {
            Some(s) if gzip::inflate(s).is_some_and(|(o, n)| o == payload && n == s.len()) => {
                s.to_vec()
            }
            _ => gzip::deflate_stored(payload),
        }
    };
    let crc = match b.opt_int("crc32")? {
        Some(_) => b.int_as("crc32")?,
        None => gzip::crc32(payload),
    };
    let isize = match b.opt_int("isize")? {
        Some(_) => b.int_as("isize")?,
        None => payload.len() as u32,
    };
    let gz = gzip::GzipFile {
        header_len: 0,
        header,
        stream,
        payload: Vec::new(),
        crc32: crc,
        isize,
        trailer: blob(&b, &mem, "trailer")?,
    };
    Ok(gz.write_to_vec())
}

/// Bytes kept as field `name` (a list of bytes) or, when larger, as
/// the part of the same name; empty when neither is there.
pub fn blob(b: &Fields, mem: &Memory, name: &str) -> Result<Vec<u8>> {
    if b.get(name).is_some() {
        return b.bytes(name);
    }
    Ok(mem.part(name).map(<[u8]>::to_vec).unwrap_or_default())
}

fn lower_dtb(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::dtb::{Fdt, Header, Token};
    let parts = lower_parts(&mut file, "dtb")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "dtb")?;
    let strings = if b.get("strings").is_some() {
        let mut out = Vec::new();
        for v in b.list("strings")? {
            let Value::String(s) = v else {
                return Err(b.error("`strings` should hold strings"));
            };
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
        out
    } else {
        b.bytes("strings_bytes")?
    };
    let mut tokens = Vec::new();
    lower_fdt_body(&b, &mem, &strings, b.list("tree")?, &mut tokens)?;
    tokens.push(Token::End);
    let mut rsvmap = Vec::new();
    if b.get("rsvmap").is_some() {
        for v in b.list("rsvmap")? {
            match v {
                Value::List(p) => match p.as_slice() {
                    [Value::Int(a), Value::Int(s)] => rsvmap.push((*a, *s)),
                    _ => return Err(b.error("`rsvmap` entries are [address, size]")),
                },
                _ => return Err(b.error("`rsvmap` entries are [address, size]")),
            }
        }
    }
    let mut gaps = Vec::new();
    if b.get("gaps").is_some() {
        for v in b.list("gaps")? {
            let gap = match v {
                Value::List(p) => match p.as_slice() {
                    [Value::Int(at), bytes @ (Value::List(_) | Value::Bytes(_))] => {
                        bytes.as_bytes().map(|g| (*at as usize, g.into_owned()))
                    }
                    _ => None,
                },
                _ => None,
            };
            gaps.push(gap.ok_or_else(|| b.error("`gaps` entries are [offset, [bytes]]"))?);
        }
    }
    let mut fdt = Fdt {
        header: Header {
            version: b.int_as("version")?,
            last_comp_version: b.int_as("last_comp_version")?,
            boot_cpuid_phys: b
                .opt_int("boot_cpuid_phys")?
                .map_or(Ok(0), |_| b.int_as("boot_cpuid_phys"))?,
            ..Header::default()
        },
        rsvmap,
        tokens,
        strings,
        gaps,
        trailer: blob(&b, &mem, "trailer")?,
    };
    let mut h = fdt.canonical_layout();
    for (name, slot) in [
        ("totalsize", &mut h.totalsize),
        ("off_mem_rsvmap", &mut h.off_mem_rsvmap),
        ("off_dt_struct", &mut h.off_dt_struct),
        ("off_dt_strings", &mut h.off_dt_strings),
        ("size_dt_strings", &mut h.size_dt_strings),
        ("size_dt_struct", &mut h.size_dt_struct),
    ] {
        if b.get(name).is_some() {
            *slot = b.int_as(name)?;
        }
    }
    fdt.header = h;
    Ok(fdt.write_to_vec())
}

/// Append the tokens of node-body entries `entries`.
fn lower_fdt_body(
    b: &Fields,
    mem: &Memory,
    strings: &[u8],
    entries: &[Value],
    out: &mut Vec<crate::format::dtb::Token>,
) -> Result<()> {
    use crate::format::dtb::{Fdt, Token};
    for v in entries {
        let e = b.entry(v)?;
        if e.get("nop").is_some() {
            out.push(Token::Nop);
        } else if e.get("node").is_some() {
            out.push(Token::BeginNode {
                name: e.str("node")?.as_bytes().to_vec(),
                pad: e.bytes("pad")?,
            });
            lower_fdt_body(b, mem, strings, e.list("body")?, out)?;
            out.push(Token::EndNode);
        } else {
            let nameoff = if e.get("nameoff").is_some() {
                e.int_as("nameoff")?
            } else {
                let name = e.str("prop")?;
                Fdt::first_offset_of(strings, name.as_bytes())
                    .ok_or_else(|| e.error(format!("`{name}` isn't in the strings block")))?
            };
            let value = if e.get("str").is_some() {
                let mut out = Vec::new();
                for s in e.list("str")? {
                    let Value::String(s) = s else {
                        return Err(e.error("`str` should hold strings"));
                    };
                    out.extend_from_slice(s.as_bytes());
                    out.push(0);
                }
                out
            } else if e.get("cells").is_some() {
                let mut out = Vec::new();
                for c in e.list("cells")? {
                    let n = match c {
                        Value::Int(n) => u32::try_from(*n).ok(),
                        _ => None,
                    };
                    let n = n.ok_or_else(|| e.error("`cells` should hold 32-bit values"))?;
                    out.extend_from_slice(&n.to_be_bytes());
                }
                out
            } else if e.get("part").is_some() {
                let name = e.str("part")?;
                mem.part(name)
                    .ok_or_else(|| e.error(format!("no part `{name}`")))?
                    .to_vec()
            } else {
                e.bytes("bytes")?
            };
            out.push(Token::Prop {
                nameoff,
                value,
                pad: e.bytes("pad")?,
            });
        }
    }
    Ok(())
}

fn lower_uimage(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::uimage::UImage;
    let parts = lower_parts(&mut file, "uimage")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "uimage")?;
    let payload = mem
        .part("payload")
        .ok_or_else(|| b.error("no `payload` section"))?;
    let mut name = [0u8; 32];
    let given = b
        .text_or_bytes("name")?
        .ok_or_else(|| b.error("missing field `name`"))?;
    if given.len() > 32 {
        return Err(b.error("`name` is longer than 32 bytes"));
    }
    name[..given.len()].copy_from_slice(&given);
    let mut img = UImage {
        hcrc: 0,
        time: b.int_as("time")?,
        size: u32::try_from(payload.len()).map_err(|_| b.error("payload over 4 GiB"))?,
        load: b.int_as("load")?,
        entry: b.int_as("entry")?,
        dcrc: match b.opt_int("dcrc")? {
            Some(_) => b.int_as("dcrc")?,
            None => crate::format::gzip::crc32(payload),
        },
        os: b.int_as("os")?,
        arch: b.int_as("cpu")?,
        image_type: b.int_as("type")?,
        comp: b.int_as("comp")?,
        name,
    };
    img.hcrc = match b.opt_int("hcrc")? {
        Some(_) => b.int_as("hcrc")?,
        None => img.computed_hcrc(),
    };
    let mut out = img.header().to_vec();
    out.extend_from_slice(payload);
    out.extend_from_slice(&blob(&b, &mem, "trailer")?);
    Ok(out)
}

fn lower_mbn(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "mbn")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "mbn")?;
    let mut out = Vec::new();
    for w in b.list("header")? {
        let w = match w {
            Value::Int(n) => u32::try_from(*n).ok(),
            _ => None,
        };
        let w = w.ok_or_else(|| b.error("`header` should hold 32-bit words"))?;
        out.extend_from_slice(&w.to_le_bytes());
    }
    for name in ["code", "signature", "cert_chain"] {
        out.extend_from_slice(mem.part(name).unwrap_or_default());
    }
    out.extend_from_slice(&blob(&b, &mem, "trailer")?);
    Ok(out)
}
