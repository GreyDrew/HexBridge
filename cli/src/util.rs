//! Small shared helpers.

use std::io::{self, Read};

/// Sentinel error text for a closed pipe (`hxb-cli dump big.bin | head`). The
/// top level treats it as a normal, silent exit.
pub const BROKEN_PIPE: &str = "<broken pipe>";

pub fn io_err(e: io::Error) -> String {
    if e.kind() == io::ErrorKind::BrokenPipe {
        BROKEN_PIPE.to_string()
    } else {
        e.to_string()
    }
}

/// Read until `buf` is full or the stream ends; returns the bytes read.
pub fn fill(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub fn push_hex(s: &mut String, b: u8, upper: bool) {
    let t = if upper { UPPER } else { LOWER };
    s.push(t[(b >> 4) as usize] as char);
    s.push(t[(b & 0x0F) as usize] as char);
}

pub fn hex_string(bytes: &[u8], upper: bool) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        push_hex(&mut s, b, upper);
    }
    s
}

pub fn ascii_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// "1.5 MiB" style size.
pub fn human_size(n: u64) -> String {
    if n < 1024 {
        return format!("{n} bytes");
    }
    let units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{:.1} {}", v, units[i - 1])
}

/// Width of the offset column: 8 hex digits, or 16 for data past 4 GiB.
pub fn offset_width(max_offset: u64) -> usize {
    if max_offset > u64::from(u32::MAX) {
        16
    } else {
        8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_ascii_helpers() {
        assert_eq!(hex_string(&[0x7f, 0x45, 0x0a], false), "7f 45 0a");
        assert_eq!(hex_string(&[0xAB], true), "AB");
        assert_eq!(ascii_string(&[0x41, 0x00, 0x7f, 0x7e]), "A..~");
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(10), "10 bytes");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(offset_width(0xFFFF_FFFF), 8);
        assert_eq!(offset_width(0x1_0000_0000), 16);
    }

    #[test]
    fn fill_reads_across_short_reads() {
        struct Dribble(Vec<u8>);
        impl Read for Dribble {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0.remove(0);
                Ok(1)
            }
        }
        let mut r = Dribble(vec![1, 2, 3, 4, 5]);
        let mut buf = [0u8; 4];
        assert_eq!(fill(&mut r, &mut buf).unwrap(), 4);
        assert_eq!(buf, [1, 2, 3, 4]);
        assert_eq!(fill(&mut r, &mut buf).unwrap(), 1);
    }
}
