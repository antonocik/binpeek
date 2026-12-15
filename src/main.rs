use std::io::Write;
use std::process::ExitCode;

use binpeek::{elf, macho, pe, scan, Format};

const USAGE: &str = "\
binpeek - read the structure of a binary

USAGE:
    binpeek <command> <file> [options]

COMMANDS:
    info        format, machine, entry point and section count
    sections    section table
    strings     printable strings with their offsets
    entropy     Shannon entropy of the file and of each section

OPTIONS:
    --min <n>   shortest string to report (strings, default 4)
    --limit <n> number of rows to print (default: all)

EXAMPLES:
    binpeek info ./target/release/binpeek
    binpeek strings /bin/ls --min 8 --limit 20
    binpeek entropy /bin/ls
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        emit(USAGE);
        return ExitCode::SUCCESS;
    }

    let command = args[0].clone();
    let rest = &args[1..];

    let mut file: Option<String> = None;
    let mut min = 4usize;
    let mut limit = usize::MAX;
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--min" => match rest.get(index + 1).and_then(|value| value.parse().ok()) {
                Some(value) => {
                    min = value;
                    index += 2;
                }
                None => return fail("--min needs a number"),
            },
            "--limit" => match rest.get(index + 1).and_then(|value| value.parse().ok()) {
                Some(value) => {
                    limit = value;
                    index += 2;
                }
                None => return fail("--limit needs a number"),
            },
            flag if flag.starts_with("--") => return fail(&format!("unknown option {flag}")),
            path => {
                if file.is_some() {
                    return fail("only one file at a time");
                }
                file = Some(path.to_string());
                index += 1;
            }
        }
    }

    let Some(path) = file else {
        return fail("no file given");
    };

    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => return fail(&format!("cannot read {path}: {error}")),
    };

    match command.as_str() {
        "info" => info(&path, &bytes),
        "sections" => sections(&bytes, limit),
        "strings" => print_strings(&bytes, min, limit),
        "entropy" => entropy(&bytes),
        other => return fail(&format!("unknown command {other}")),
    }

    ExitCode::SUCCESS
}

/// Print, and stop quietly when the reader has gone away (`binpeek ... | head`).
fn emit(text: impl AsRef<str>) {
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{}", text.as_ref()) {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("binpeek: {message}");
    eprintln!("try: binpeek --help");
    ExitCode::FAILURE
}

fn info(path: &str, bytes: &[u8]) {
    emit(format!("{path} ({})", human_size(bytes.len())));
    match binpeek::sniff(bytes) {
        Format::Elf => match elf::parse(bytes) {
            Ok(image) => {
                let class = if image.is_64 { "ELF64" } else { "ELF32" };
                let order = match image.endian {
                    binpeek::Endian::Little => "little-endian",
                    binpeek::Endian::Big => "big-endian",
                };
                emit(format!("  format   {class}, {order}"));
                emit(format!("  machine  {}", elf::machine_name(image.machine)));
                emit(format!("  kind     {}", elf::kind_name(image.kind)));
                emit(format!("  entry    0x{:x}", image.entry));
                emit(format!("  sections {}", image.sections.len()));
            }
            Err(error) => emit(format!("  ELF header unreadable: {error}")),
        },
        Format::Pe => match pe::parse(bytes) {
            Ok(image) => {
                let suffix = if image.is_64 { "+" } else { "" };
                emit(format!("  format   PE32{suffix}"));
                emit(format!("  machine  {}", pe::machine_name(image.machine)));
                emit(format!(
                    "  entry    0x{:x} (image base 0x{:x})",
                    image.entry, image.image_base
                ));
                emit(format!("  sections {}", image.sections.len()));
                emit(format!(
                    "  flags     characteristics 0x{:04x}",
                    image.characteristics
                ));
            }
            Err(error) => emit(format!("  PE header unreadable: {error}")),
        },
        Format::MachO => match macho::parse(bytes) {
            Ok(image) => {
                let bits = if image.is_64 { "64-bit" } else { "32-bit" };
                emit(format!("  format   Mach-O ({bits})"));
                emit(format!("  machine  {}", macho::cpu_name(image.cpu_type)));
                emit(format!("  commands {} load commands", image.load_commands));
            }
            Err(error) => emit(format!("  Mach-O header unreadable: {error}")),
        },
        Format::MachOFat => emit("  format   Mach-O universal binary (fat header)"),
        Format::Unknown => emit("  format   unrecognised, not ELF, PE or Mach-O"),
    }
}

fn sections(bytes: &[u8], limit: usize) {
    match binpeek::sniff(bytes) {
        Format::Elf => match elf::parse(bytes) {
            Ok(image) if image.sections.is_empty() => emit("no section table"),
            Ok(image) => {
                emit(format!(
                    "{:<20} {:>12} {:>12} {:>12}",
                    "NAME", "ADDRESS", "OFFSET", "SIZE"
                ));
                let named = image
                    .sections
                    .iter()
                    .filter(|section| !section.name.is_empty());
                for section in named.take(limit) {
                    emit(format!(
                        "{:<20} {:>12x} {:>12x} {:>12}",
                        section.name, section.address, section.offset, section.size
                    ));
                }
            }
            Err(error) => eprintln!("binpeek: {error}"),
        },
        Format::Pe => match pe::parse(bytes) {
            Ok(image) => {
                emit(format!(
                    "{:<12} {:>12} {:>12} {:>12}",
                    "NAME", "VADDRESS", "RAWOFFSET", "RAWSIZE"
                ));
                for section in image.sections.iter().take(limit) {
                    emit(format!(
                        "{:<12} {:>12x} {:>12x} {:>12}",
                        section.name, section.virtual_address, section.raw_offset, section.raw_size
                    ));
                }
            }
            Err(error) => eprintln!("binpeek: {error}"),
        },
        Format::MachO => emit("Mach-O section listing is not implemented; see README"),
        Format::MachOFat => emit("fat binary: each slice has its own header"),
        Format::Unknown => eprintln!("binpeek: unrecognised format"),
    }
}

fn print_strings(bytes: &[u8], min: usize, limit: usize) {
    for (offset, text) in scan::strings(bytes, min).into_iter().take(limit) {
        emit(format!("0x{offset:08x}  {text}"));
    }
}

fn entropy(bytes: &[u8]) {
    let whole = scan::entropy(bytes);
    emit(format!(
        "whole file  {whole:.2} bits/byte  {}",
        scan::entropy_hint(whole)
    ));

    let Ok(image) = elf::parse(bytes) else {
        return;
    };

    let mut rows: Vec<(String, f64, u64)> = image
        .sections
        .iter()
        .filter(|section| section.size > 0 && !section.name.is_empty())
        .filter_map(|section| {
            let start = section.offset as usize;
            let end = start.checked_add(section.size as usize)?;
            let slice = bytes.get(start..end)?;
            Some((section.name.clone(), scan::entropy(slice), section.size))
        })
        .collect();

    if rows.is_empty() {
        return;
    }
    rows.sort_by(|a, b| b.1.total_cmp(&a.1));

    emit("");
    emit("by section, highest first:");
    for (name, value, size) in rows {
        let hint = if value >= 7.0 {
            scan::entropy_hint(value)
        } else {
            ""
        };
        emit(format!(
            "  {:<20} {value:.2}  {:>10}  {hint}",
            name,
            human_size(size as usize)
        ));
    }
}

fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
