//! Binary container formats — parse + byte-identical write.
//!
//! One module per format, each a self-contained reader/writer
//! with the same shape: `parse(bytes)` produces a structured
//! view, `write_to_vec()` reproduces the input byte-for-byte
//! (the round-trip invariant the whole univdreams pipeline
//! rests on).
//!
//! * [`elf`] — ELF32 / ELF64 (`Elf64File`).
//! * [`pe`] — PE / COFF, PE32 and PE32+ (`PeFile`).
//! * [`macho`] — thin 32-/64-bit Mach-O (`MachoFile`).
//! * [`ne`] — 16-bit Windows New Executable (`NeFile`).
//! * [`evm`] — headerless EVM contract bytecode: compiler metadata
//!   trailer, EIP-7702 delegation, hex-text input.
//! * [`raw`] — headerless flat images, e.g. 6502 ROMs
//!   (`RawImage`).
//! * [`wasm`] — WebAssembly modules (`WasmFile`).
//! * Firmware containers: [`ihex`] (Intel HEX), [`srec`] (Motorola
//!   S-records), [`titxt`] (TI-TXT), [`cyacd`] (Cypress PSoC), [`gzip`] (gzip members and
//!   inflate; [`deflate`] reproduces zlib's and GNU gzip's streams), [`dtb`] (flattened device trees), [`uimage`] (U-Boot
//!   legacy images), [`mbn`] (Qualcomm MBN), [`uefi`] (UEFI capsules, flash
//!   images and firmware volumes).
//! * [`ti_boot`] — TI C28x and C6000 boot tables.
//! * [`ar`] — Unix `ar` archives (`.a`, `.deb`); [`tar`] — tar
//!   archives; [`trx`] — Broadcom TRX images; [`dfu`] — USB DFU
//!   and ST DfuSe files; [`uf2`] — UF2 block files; [`android`] —
//!   Android boot images; [`fmap`] — Chromium / coreboot flash maps.
//! * [`optionrom`] — PCI expansion ROM images; [`zip`] — ZIP archives.
//! * [`cbfs`] — coreboot file systems (files, stages, payloads); [`lz4`]
//!   — LZ4 block and frame decoding.
//! * [`tiano`] — EFI 1.1 and Tiano compression (UEFI compression
//!   sections), matching EDK2's compressors byte for byte.
//! * [`bzip2`] — bzip2 streams: decoding, and a compressor matching
//!   reference bzip2 1.0 (`bzip2 -1` … `-9`) byte for byte.
//! * [`lzma`] — LZMA ".lzma alone" streams: decoding, an encoder
//!   matching EDK2's `LzmaCompress`, and the x86 BCJ filter.
//! * [`lha`] — LHA members (`-lh5-`, `-lh0-`) as Award BIOS images
//!   chain them.
//! * [`aes`] — AES-128 in CBC mode, for payloads under published keys.
//! * [`vw`] — Volkswagen group flash files: ODIS FRF archives, ODX
//!   flash containers and SGO images.
//! * [`xz`] — xz files: exact structure and a decoder (LZMA2, delta
//!   and BCJ filters, CRC32/CRC64/SHA-256 checks).
//!
//! These were four separate crates (`ud-format-elf`,
//! `-pe`, `-macho`, `-raw`); they were merged because they
//! share one role — "parse and rewrite a binary container" —
//! and four single-file crates was more granularity than the
//! project's scope warranted.

pub mod aes;
pub mod android;
pub mod ar;
pub mod bzip2;
pub mod cbfs;
pub mod cyacd;
pub mod deflate;
pub mod dfu;
pub mod dtb;
pub mod elf;
pub mod evm;
pub mod fmap;
pub mod gzip;
pub mod ihex;
pub mod lha;
pub mod lz4;
pub mod lzma;
pub mod macho;
pub mod mbn;
pub mod ne;
pub mod optionrom;
pub mod pe;
pub mod raw;
pub mod solana;
pub mod srec;
pub mod tar;
pub mod te;
pub mod text_records;
pub mod ti_boot;
pub mod tiano;
pub mod titxt;
pub mod trx;
pub mod uefi;
pub mod uf2;
pub mod uimage;
pub mod vw;
pub mod wasm;
pub mod xz;
pub mod zip;
