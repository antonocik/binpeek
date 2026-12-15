//! Read the structure of a binary without disassembling it.

pub mod elf;
pub mod macho;
pub mod pe;
pub mod scan;

/// Byte order of the file being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let raw = bytes.get(offset..offset + 2)?;
        let pair = [raw[0], raw[1]];
        Some(match self {
            Endian::Little => u16::from_le_bytes(pair),
            Endian::Big => u16::from_be_bytes(pair),
        })
    }

    pub fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let raw = bytes.get(offset..offset + 4)?;
        let quad = [raw[0], raw[1], raw[2], raw[3]];
        Some(match self {
            Endian::Little => u32::from_le_bytes(quad),
            Endian::Big => u32::from_be_bytes(quad),
        })
    }

    pub fn u64(self, bytes: &[u8], offset: usize) -> Option<u64> {
        let raw = bytes.get(offset..offset + 8)?;
        let oct = [
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ];
        Some(match self {
            Endian::Little => u64::from_le_bytes(oct),
            Endian::Big => u64::from_be_bytes(oct),
        })
    }
}

/// What the file claims to be, decided by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Elf,
    Pe,
    MachO,
    MachOFat,
    Unknown,
}

pub fn sniff(bytes: &[u8]) -> Format {
    if bytes.starts_with(b"\x7fELF") {
        return Format::Elf;
    }
    if bytes.starts_with(b"MZ") {
        return Format::Pe;
    }
    if let Some(f) = macho::sniff(bytes) {
        return f;
    }
    Format::Unknown
}
