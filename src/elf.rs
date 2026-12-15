//! ELF header and section table.

use crate::Endian;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf {
    pub is_64: bool,
    pub endian: Endian,
    pub kind: u16,
    pub machine: u16,
    pub entry: u64,
    pub sections: Vec<Section>,
}

pub fn parse(bytes: &[u8]) -> Result<Elf, String> {
    if !bytes.starts_with(b"\x7fELF") {
        return Err("not an ELF file".to_string());
    }
    let truncated = || "truncated ELF header".to_string();

    let is_64 = match bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        Some(other) => return Err(format!("unknown ELF class {other}")),
        None => return Err(truncated()),
    };
    let endian = match bytes.get(5) {
        Some(1) => Endian::Little,
        Some(2) => Endian::Big,
        Some(other) => return Err(format!("unknown ELF data encoding {other}")),
        None => return Err(truncated()),
    };

    let kind = endian.u16(bytes, 16).ok_or_else(truncated)?;
    let machine = endian.u16(bytes, 18).ok_or_else(truncated)?;

    let (entry, shoff, shentsize, shnum, shstrndx) = if is_64 {
        (
            endian.u64(bytes, 24).ok_or_else(truncated)?,
            endian.u64(bytes, 0x28).ok_or_else(truncated)?,
            endian.u16(bytes, 0x3a).ok_or_else(truncated)?,
            endian.u16(bytes, 0x3c).ok_or_else(truncated)?,
            endian.u16(bytes, 0x3e).ok_or_else(truncated)?,
        )
    } else {
        (
            endian.u32(bytes, 24).ok_or_else(truncated)? as u64,
            endian.u32(bytes, 0x20).ok_or_else(truncated)? as u64,
            endian.u16(bytes, 0x2e).ok_or_else(truncated)?,
            endian.u16(bytes, 0x30).ok_or_else(truncated)?,
            endian.u16(bytes, 0x32).ok_or_else(truncated)?,
        )
    };

    let mut elf = Elf {
        is_64,
        endian,
        kind,
        machine,
        entry,
        sections: Vec::new(),
    };

    let expected_size = if is_64 { 64 } else { 40 };
    if shoff == 0 || shnum == 0 || shentsize as usize != expected_size {
        return Ok(elf);
    }

    let table_end = shoff as usize + shnum as usize * expected_size;
    if table_end > bytes.len() {
        return Ok(elf);
    }

    let raw_sections: Vec<(u32, u32, u64, u64, u64)> = (0..shnum as usize)
        .filter_map(|i| {
            let base = shoff as usize + i * expected_size;
            let (name, kind, address, offset, size) = if is_64 {
                (
                    endian.u32(bytes, base)?,
                    endian.u32(bytes, base + 4)?,
                    endian.u64(bytes, base + 16)?,
                    endian.u64(bytes, base + 24)?,
                    endian.u64(bytes, base + 32)?,
                )
            } else {
                (
                    endian.u32(bytes, base)?,
                    endian.u32(bytes, base + 4)?,
                    endian.u32(bytes, base + 12)? as u64,
                    endian.u32(bytes, base + 16)? as u64,
                    endian.u32(bytes, base + 20)? as u64,
                )
            };
            Some((name, kind, address, offset, size))
        })
        .collect();

    let name_table = raw_sections
        .get(shstrndx as usize)
        .and_then(|&(_, _, _, offset, size)| {
            let start = offset as usize;
            let end = start.checked_add(size as usize)?;
            bytes.get(start..end)
        });

    for (name_offset, kind, address, offset, size) in raw_sections {
        let name = name_table
            .and_then(|table| read_cstr(table, name_offset as usize))
            .unwrap_or_default();
        elf.sections.push(Section {
            name,
            kind,
            address,
            offset,
            size,
        });
    }

    Ok(elf)
}

fn read_cstr(table: &[u8], start: usize) -> Option<String> {
    let tail = table.get(start..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

pub fn kind_name(kind: u16) -> &'static str {
    match kind {
        0 => "NONE",
        1 => "REL (relocatable)",
        2 => "EXEC (executable)",
        3 => "DYN (PIE or shared object)",
        4 => "CORE (core dump)",
        _ => "other",
    }
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        40 => "ARM",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64-bit little-endian header with no section table.
    fn minimal_header() -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 2; // 64-bit
        h[5] = 1; // little-endian
        h[16] = 2; // ET_EXEC
        h[18] = 62; // x86-64
        h[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        h
    }

    #[test]
    fn reads_header_fields() {
        let elf = parse(&minimal_header()).expect("valid header");
        assert!(elf.is_64);
        assert_eq!(elf.endian, Endian::Little);
        assert_eq!(elf.entry, 0x401000);
        assert_eq!(machine_name(elf.machine), "x86-64");
        assert_eq!(kind_name(elf.kind), "EXEC (executable)");
        assert!(elf.sections.is_empty());
    }

    #[test]
    fn rejects_other_formats() {
        assert!(parse(b"MZ\x90\x00").is_err());
    }

    #[test]
    fn rejects_truncated_header() {
        let mut h = minimal_header();
        h.truncate(20);
        assert!(parse(&h).is_err());
    }

    #[test]
    fn reads_section_names() {
        // One section table with a single section whose name sits in a string table.
        let mut bytes = minimal_header();
        bytes.resize(0x100, 0);
        let shoff = 0x40usize;
        let shentsize = 64usize;
        bytes[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        bytes[0x3a..0x3c].copy_from_slice(&(shentsize as u16).to_le_bytes());
        bytes[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x3e..0x40].copy_from_slice(&0u16.to_le_bytes());

        // The single section is itself the string table holding ".text".
        // 64-bit layout: name@0, type@4, flags@8, addr@16, offset@24, size@32.
        bytes[0x40..0x44].copy_from_slice(&0u32.to_le_bytes());
        bytes[0x58..0x60].copy_from_slice(&0x90u64.to_le_bytes());
        bytes[0x60..0x68].copy_from_slice(&6u64.to_le_bytes());
        bytes[0x90..0x96].copy_from_slice(b".text\0");

        let elf = parse(&bytes).expect("valid");
        assert_eq!(elf.sections.len(), 1);
        assert_eq!(elf.sections[0].name, ".text");
        assert_eq!(elf.sections[0].size, 6);
    }
}
