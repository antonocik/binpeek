//! PE (Windows) header and section table.

use crate::Endian;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pe {
    pub is_64: bool,
    pub machine: u16,
    pub characteristics: u16,
    pub entry: u32,
    pub image_base: u64,
    pub sections: Vec<Section>,
}

pub fn parse(bytes: &[u8]) -> Result<Pe, String> {
    if !bytes.starts_with(b"MZ") {
        return Err("not a PE file: missing MZ signature".to_string());
    }
    let endian = Endian::Little;
    let pe_offset = endian
        .u32(bytes, 0x3c)
        .ok_or_else(|| "truncated DOS header".to_string())? as usize;

    if bytes.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature".to_string());
    }

    let coff = pe_offset + 4;
    let machine = endian.u16(bytes, coff).ok_or("truncated COFF header")?;
    let section_count = endian.u16(bytes, coff + 2).ok_or("truncated COFF header")?;
    let optional_size = endian
        .u16(bytes, coff + 16)
        .ok_or("truncated COFF header")? as usize;
    let characteristics = endian
        .u16(bytes, coff + 18)
        .ok_or("truncated COFF header")?;

    let optional = coff + 20;
    let magic = endian
        .u16(bytes, optional)
        .ok_or("truncated optional header")?;
    let is_64 = match magic {
        0x10b => false,
        0x20b => true,
        other => return Err(format!("unknown optional header magic {other:#x}")),
    };

    let entry = endian
        .u32(bytes, optional + 16)
        .ok_or("truncated optional header")?;
    let image_base = if is_64 {
        endian
            .u64(bytes, optional + 24)
            .ok_or("truncated optional header")?
    } else {
        endian
            .u32(bytes, optional + 28)
            .ok_or("truncated optional header")? as u64
    };

    let mut sections = Vec::new();
    let table = optional + optional_size;
    for i in 0..section_count as usize {
        let base = table + i * 40;
        let Some(raw_name) = bytes.get(base..base + 8) else {
            break;
        };
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let Some(virtual_size) = endian.u32(bytes, base + 8) else {
            break;
        };
        let Some(virtual_address) = endian.u32(bytes, base + 12) else {
            break;
        };
        let Some(raw_size) = endian.u32(bytes, base + 16) else {
            break;
        };
        let Some(raw_offset) = endian.u32(bytes, base + 20) else {
            break;
        };
        sections.push(Section {
            name: String::from_utf8_lossy(&raw_name[..name_end]).into_owned(),
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    Ok(Pe {
        is_64,
        machine,
        characteristics,
        entry,
        image_base,
        sections,
    })
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86-64",
        0x01c0 => "ARM",
        0xaa64 => "ARM64",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
        b[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // optional header size
                                                               // Optional header
        b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        b[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes()); // entry
        b[0xb0..0xb8].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
                                                                      // Section table
        let s = 0x98 + 0xf0;
        b[s..s + 5].copy_from_slice(b".text");
        b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b
    }

    #[test]
    fn reads_pe_header() {
        let pe = parse(&minimal_pe()).expect("valid PE");
        assert!(pe.is_64);
        assert_eq!(machine_name(pe.machine), "x86-64");
        assert_eq!(pe.entry, 0x1000);
        assert_eq!(pe.image_base, 0x140000000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.sections[0].virtual_size, 0x200);
    }

    #[test]
    fn rejects_non_pe() {
        assert!(parse(b"\x7fELF").is_err());
    }

    #[test]
    fn rejects_dos_without_pe_header() {
        let mut b = minimal_pe();
        b[0x80..0x84].copy_from_slice(b"NE\0\0");
        assert!(parse(&b).is_err());
    }
}
