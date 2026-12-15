# binpeek

[![CI](https://github.com/antonocik/binpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/antonocik/binpeek/actions/workflows/ci.yml)

A small Rust CLI that reads the structure of a binary: what format it is, where it
starts, what sections it carries, which strings are inside, and how random each part
looks.

No dependencies, no disassembler, no network. About 600 lines you can read in one sitting.

```
$ binpeek info /bin/ls
/bin/ls (154.9 KiB)
  format   ELF64, little-endian
  machine  x86-64
  kind     DYN (PIE or shared object)
  entry    0x6760
  sections 30
```

## Why

Reverse engineering tools usually start with the same three questions: what is this
file, what is in it, and is any of it packed? Those questions are answered by parsing
headers and counting bytes — no decompiler required. `binpeek` answers exactly those
and stops there.

## Install

```bash
cargo build --release
./target/release/binpeek --help
```

Rust 1.75 or newer. There is nothing to `npm install` and no API key.

## Commands

| Command | Output |
| :--- | :--- |
| `info` | format, bitness, endianness, machine, entry point, section count |
| `sections` | name, virtual address, file offset and size per section |
| `strings` | printable runs with their file offset (`--min`, `--limit`) |
| `entropy` | Shannon entropy of the whole file, then per section, highest first |

### Sections

```
$ binpeek sections /bin/ls | head -4
NAME                      ADDRESS       OFFSET         SIZE
.note.gnu.property            350          350           32
.note.gnu.build-id            370          370           36
.interp                       394          394           28
```

### Strings

```
$ binpeek strings /bin/ls --min 12 --limit 3
0x00000393  !/lib64/ld-linux-x86-64.so.2
0x00001151  _ITM_deregisterTMCloneTable
0x0000116d  __gmon_start__
```

### Entropy

Entropy is a quick packing check. Code and resources sit around 4–6.5 bits per byte;
anything above 7.5 is compressed or encrypted, which is what a packed executable looks
like.

```
$ gzip -c main.rs > /tmp/t.gz && binpeek entropy /tmp/t.gz
whole file  7.92 bits/byte  compressed or encrypted
```

For ELF files it also breaks the number down per section, so a single high-entropy
section is easy to spot.

## What it does not do

Being explicit, because the name invites the wrong expectation:

- **No disassembly or decompilation.** It never interprets instructions.
- **No unpacking, patching or deobfuscation.** It only reports.
- **No AI agent.** It is a deterministic parser; there is no model, no prompt, no
  network call. Tools like [rea](https://github.com/morluto/rea) put an agent on top
  of this problem space — `binpeek` is not a port of it and shares no code with it.
- **Mach-O is detection only.** The magic number, CPU type and load-command count are
  read; sections are not.
- **PE resource directories and imports are not walked**, only the COFF header,
  optional header and section table.

## Layout

```
src/lib.rs    endian helpers and format sniffing
src/elf.rs    ELF header and section table
src/pe.rs     PE header and section table
src/macho.rs  Mach-O detection
src/scan.rs   strings and entropy
src/main.rs   argument parsing and output
tests/cli.rs  end-to-end runs against the built binary
```

## Tests

```bash
cargo test
```

24 tests: unit tests build synthetic ELF/PE/Mach-O headers byte by byte, and the
integration tests run the real binary against itself, so a broken build fails loudly.
There are also checks for the edge cases that bite parsers: truncated headers, wrong
magic numbers, a string table that runs past the end of the file.

## License

MIT.
