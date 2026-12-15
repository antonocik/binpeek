//! Mach-O detection. Section parsing is deliberately left out; see the README.

use crate::{Endian, Format};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachO {
    pub is_64: bool,
    pub endian: Endian,
    pub cpu_type: u32,
    pub load_commands: u32,
}

pub fn sniff(bytes: &[u8]) -> Option<Format> {
    let magic = bytes.get(0..4)?;
    match magic {
        [0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe] => Some(Format::MachO),
        [0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe] => Some(Format::MachO),
        [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca] => Some(Format::MachOFat),
        _ => None,
    }
}

pub fn parse(bytes: &[u8]) -> Result<MachO, String> {
    let magic = bytes.get(0..4).ok_or("truncated Mach-O header")?;
    let (is_64, endian) = match magic {
        [0xfe, 0xed, 0xfa, 0xce] => (false, Endian::Big),
        [0xce, 0xfa, 0xed, 0xfe] => (false, Endian::Little),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, Endian::Big),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, Endian::Little),
        _ => return Err("not a thin Mach-O image".to_string()),
    };

    let cpu_type = endian.u32(bytes, 4).ok_or("truncated Mach-O header")?;
    let load_commands = endian.u32(bytes, 16).ok_or("truncated Mach-O header")?;
    Ok(MachO {
        is_64,
        endian,
        cpu_type,
        load_commands,
    })
}

pub fn cpu_name(cpu_type: u32) -> &'static str {
    match cpu_type {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000c => "ARM64",
        18 => "PowerPC",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_magic_numbers() {
        assert_eq!(sniff(&[0xcf, 0xfa, 0xed, 0xfe]), Some(Format::MachO));
        assert_eq!(sniff(&[0xca, 0xfe, 0xba, 0xbe]), Some(Format::MachOFat));
        assert_eq!(sniff(b"\x7fELF"), None);
    }

    #[test]
    fn reads_header() {
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        b[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        b[16..20].copy_from_slice(&19u32.to_le_bytes());
        let m = parse(&b).expect("valid header");
        assert!(m.is_64);
        assert_eq!(cpu_name(m.cpu_type), "x86-64");
        assert_eq!(m.load_commands, 19);
    }

    #[test]
    fn rejects_fat_binary() {
        assert!(parse(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0]).is_err());
    }
}
