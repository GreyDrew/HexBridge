//! `hxb-cli strings`: extract printable ASCII and UTF-16LE strings with offsets.

use crate::args::{self, flag, opt, parse_size};
use crate::util::{fill, io_err, offset_width};
use crate::Io;
use std::fs::File;
use std::io::Read;

/// Longest string reported in one piece; longer runs are split.
const CAP: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub offset: u64,
    pub utf16: bool,
    pub text: String,
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

#[derive(Default)]
struct Run {
    start: u64,
    text: Vec<u8>,
}

impl Run {
    fn flush(&mut self, min: usize, utf16: bool, out: &mut Vec<Found>) {
        if self.text.len() >= min {
            out.push(Found {
                offset: self.start,
                utf16,
                text: String::from_utf8_lossy(&self.text).into_owned(),
            });
        }
        self.text.clear();
    }
}

/// One UTF-16LE run tracker per byte parity (characters can start on either).
#[derive(Default)]
struct WideRun {
    run: Run,
    low: Option<u8>,
}

pub fn scan(r: &mut dyn Read, min: usize, ascii: bool, utf16: bool) -> std::io::Result<Vec<Found>> {
    let mut found = Vec::new();
    let mut a = Run::default();
    let mut wide = [WideRun::default(), WideRun::default()];
    let mut buf = vec![0u8; 1 << 20];
    let mut index = 0u64;

    loop {
        let n = fill(r, &mut buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if ascii {
                if printable(b) {
                    if a.text.is_empty() {
                        a.start = index;
                    }
                    a.text.push(b);
                    if a.text.len() >= CAP {
                        a.flush(min, false, &mut found);
                    }
                } else {
                    a.flush(min, false, &mut found);
                }
            }
            if utf16 {
                for (parity, w) in wide.iter_mut().enumerate() {
                    if (index % 2) as usize == parity {
                        // candidate low byte of a character
                        if printable(b) {
                            w.low = Some(b);
                        } else {
                            w.run.flush(min, true, &mut found);
                            w.low = None;
                        }
                    } else if let Some(low) = w.low.take() {
                        // the high byte must be zero
                        if b == 0 {
                            if w.run.text.is_empty() {
                                w.run.start = index - 1;
                            }
                            w.run.text.push(low);
                            if w.run.text.len() >= CAP {
                                w.run.flush(min, true, &mut found);
                            }
                        } else {
                            w.run.flush(min, true, &mut found);
                        }
                    }
                }
            }
            index += 1;
        }
    }
    a.flush(min, false, &mut found);
    for w in wide.iter_mut() {
        w.run.flush(min, true, &mut found);
    }
    found.sort_by_key(|f| f.offset);
    Ok(found)
}

const SPECS: &[args::OptSpec] = &[
    opt(Some('n'), "min"),
    opt(Some('e'), "encoding"),
    flag(None, "plain"),
];

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() != 1 {
        return Err(
            "usage: hxb-cli strings FILE [-n MIN] [-e ascii|utf16|all] [--plain]".to_string(),
        );
    }
    let path = &p.positional[0];
    let min = match p.get("min") {
        Some(v) => parse_size(v)? as usize,
        None => 4,
    };
    if min == 0 {
        return Err("--min must be at least 1".to_string());
    }
    let (ascii, utf16) = match p.get("encoding") {
        None | Some("all") => (true, true),
        Some("ascii") => (true, false),
        Some("utf16") => (false, true),
        Some(other) => {
            return Err(format!(
                "--encoding must be ascii, utf16 or all (got '{other}')"
            ))
        }
    };

    let mut f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let size = f.metadata().map_err(io_err)?.len();
    let width = offset_width(size);
    let found = scan(&mut f, min, ascii, utf16).map_err(io_err)?;

    for s in &found {
        if p.has("plain") {
            writeln!(io.stdout, "{}", s.text).map_err(io_err)?;
        } else {
            let enc = if s.utf16 { "utf16" } else { "ascii" };
            writeln!(io.stdout, "0x{:0width$x}  {enc}  {}", s.offset, s.text).map_err(io_err)?;
        }
    }
    Ok(if found.is_empty() { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn finds_ascii_with_min_length() {
        let data = b"\x00\x01hello\x00ab\x00world!\xff";
        let found = scan(&mut &data[..], 4, true, false).unwrap();
        assert_eq!(
            found,
            vec![
                Found {
                    offset: 2,
                    utf16: false,
                    text: "hello".into()
                },
                Found {
                    offset: 11,
                    utf16: false,
                    text: "world!".into()
                },
            ]
        );
        assert_eq!(scan(&mut &data[..], 2, true, false).unwrap().len(), 3);
    }

    #[test]
    fn finds_utf16_at_either_alignment() {
        for pad in [0usize, 1] {
            let mut data = vec![0xffu8; pad];
            data.extend(wide("Wide!"));
            data.push(0xff);
            let found = scan(&mut &data[..], 4, false, true).unwrap();
            assert_eq!(
                found,
                vec![Found {
                    offset: pad as u64,
                    utf16: true,
                    text: "Wide!".into()
                }],
                "pad {pad}"
            );
        }
    }

    #[test]
    fn utf16_text_is_not_reported_as_ascii_noise() {
        let data = wide("Hello");
        assert!(scan(&mut &data[..], 4, true, false).unwrap().is_empty());
    }

    #[test]
    fn splits_very_long_runs() {
        let data = vec![b'a'; CAP + 10];
        let found = scan(&mut &data[..], 4, true, false).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].text.len(), CAP);
        assert_eq!(found[1].offset, CAP as u64);
    }

    #[test]
    fn cli_output_and_exit_codes() {
        let mut data = b"\x00\x00abcdef\x00\x00".to_vec();
        data.extend(wide("Zebra"));
        let t = TempFile::with_bytes("s.bin", &data);
        let r = run_cli(&["strings", t.path_str()], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("0x00000002  ascii  abcdef"));
        assert!(r.out.contains("utf16  Zebra"));

        let r = run_cli(&["strings", t.path_str(), "--plain", "-e", "ascii"], b"");
        assert_eq!(r.out, "abcdef\n");

        let t = TempFile::with_bytes("n.bin", &[0u8; 16]);
        assert_eq!(run_cli(&["strings", t.path_str()], b"").code, 1);
        assert_eq!(
            run_cli(&["strings", t.path_str(), "-e", "bogus"], b"").code,
            2
        );
    }
}
