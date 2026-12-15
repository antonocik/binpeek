//! Byte-level scans that need no header knowledge: strings and entropy.

/// Printable runs at least `min` bytes long, with their offset in the file.
pub fn strings(bytes: &[u8], min: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut current = String::new();

    for (offset, &byte) in bytes.iter().enumerate() {
        let printable = matches!(byte, 0x20..=0x7e | b'\t');
        if printable {
            if current.is_empty() {
                start = offset;
            }
            current.push(byte as char);
        } else if !current.is_empty() {
            if current.len() >= min {
                out.push((start, std::mem::take(&mut current)));
            } else {
                current.clear();
            }
        }
    }

    if current.len() >= min {
        out.push((start, current));
    }
    out
}

/// Shannon entropy in bits per byte, from 0.0 (one repeated byte) to 8.0 (uniform).
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Rough guide for reading the entropy number.
pub fn entropy_hint(value: f64) -> &'static str {
    match value {
        v if v < 1.0 => "mostly padding or one repeated value",
        v if v < 4.0 => "typical code or structured data",
        v if v < 6.5 => "dense code, compressed data or resources",
        v if v < 7.5 => "likely compressed or encrypted",
        _ => "compressed or encrypted",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_printable_runs() {
        let data = b"\x00\x01hello\x00world!\x00hi";
        let found = strings(data, 4);
        assert_eq!(
            found,
            vec![(2, "hello".to_string()), (8, "world!".to_string())]
        );
    }

    #[test]
    fn respects_minimum_length() {
        assert!(strings(b"\x00abc\x00", 4).is_empty());
        assert_eq!(strings(b"\x00abcd\x00", 4).len(), 1);
    }

    #[test]
    fn keeps_string_that_ends_at_eof() {
        assert_eq!(strings(b"\x00tail", 4), vec![(1, "tail".to_string())]);
    }

    #[test]
    fn entropy_of_constant_bytes_is_zero() {
        assert_eq!(entropy(b"aaaaaaaa"), 0.0);
    }

    #[test]
    fn entropy_of_uniform_bytes_is_eight() {
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn entropy_of_empty_input_is_zero() {
        assert_eq!(entropy(&[]), 0.0);
    }

    #[test]
    fn entropy_of_two_equally_likely_bytes_is_one() {
        assert!((entropy(b"abab") - 1.0).abs() < 1e-9);
    }
}
