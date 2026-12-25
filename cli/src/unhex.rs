//! `hxb-cli unhex`: turn a hex dump (or a plain hex stream) back into bytes.

use crate::args::{self, flag, opt};
use crate::util::io_err;
use crate::Io;
use std::fs;

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Plain hex: every hex digit in the text, whitespace ignored.
pub fn unhex_plain(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::new();
    for (i, b) in text.bytes().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        match hex_val(b) {
            Some(v) => digits.push(v),
            None => {
                return Err(format!(
                    "invalid character '{}' at position {}",
                    b as char,
                    i + 1
                ))
            }
        }
    }
    if digits.len() % 2 != 0 {
        return Err("odd number of hex digits".to_string());
    }
    Ok(digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect())
}

/// Dump format as written by `hxb-cli dump` / `hexdump -C`: an offset, hex bytes
/// (optionally grouped), and an optional `|ascii|` column. `*` lines (squeezed
/// identical rows) are expanded. Offsets must be contiguous.
pub fn unhex_dump(text: &str) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut base: Option<u64> = None;
    let mut last_row: Vec<u8> = Vec::new();
    let mut squeezed = false;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line == "*" {
            if last_row.is_empty() {
                return Err(format!("line {line_no}: '*' before any data row"));
            }
            squeezed = true;
            continue;
        }

        let hex_part = line.split('|').next().unwrap_or("");
        let mut tokens = hex_part.split_whitespace();
        let off_tok = tokens
            .next()
            .ok_or_else(|| format!("line {line_no}: expected an offset"))?;
        let offset = u64::from_str_radix(off_tok.trim_end_matches(':'), 16)
            .map_err(|_| format!("line {line_no}: '{off_tok}' is not a hex offset"))?;
        let base_off = *base.get_or_insert(offset);
        let expected = base_off + out.len() as u64;

        if squeezed {
            if offset < expected {
                return Err(format!("line {line_no}: offset {offset:#x} goes backwards"));
            }
            let gap = (offset - expected) as usize;
            if gap % last_row.len() != 0 {
                return Err(format!(
                    "line {line_no}: squeezed gap of {gap} bytes is not a multiple of the row length"
                ));
            }
            for _ in 0..gap / last_row.len() {
                out.extend_from_slice(&last_row);
            }
            squeezed = false;
        } else if offset != expected {
            return Err(format!(
                "line {line_no}: offset {offset:#x} does not follow the previous row (expected {expected:#x})"
            ));
        }

        let mut row = Vec::new();
        for tok in tokens {
            if tok.len() % 2 != 0 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("line {line_no}: unexpected token '{tok}'"));
            }
            for pair in tok.as_bytes().chunks(2) {
                row.push(hex_val(pair[0]).unwrap_or(0) << 4 | hex_val(pair[1]).unwrap_or(0));
            }
        }
        if !row.is_empty() {
            out.extend_from_slice(&row);
            last_row = row;
        }
    }
    if squeezed {
        return Err("dump ends with '*' but has no final offset line".to_string());
    }
    Ok(out)
}

const SPECS: &[args::OptSpec] = &[opt(Some('o'), "output"), flag(Some('p'), "plain")];

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() > 1 {
        return Err("unhex takes one INPUT (or '-' for stdin)".to_string());
    }
    let input = p.positional.first().map(String::as_str).unwrap_or("-");

    let mut text = String::new();
    if input == "-" {
        io.stdin
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read stdin as text: {e}"))?;
    } else {
        text = fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
    }

    let bytes = if p.has("plain") {
        unhex_plain(&text)?
    } else {
        unhex_dump(&text)?
    };

    match p.get("output") {
        Some(path) => fs::write(path, &bytes).map_err(|e| format!("{path}: {e}"))?,
        None => {
            if io.stdout_is_tty {
                return Err(
                    "refusing to write binary data to a terminal; use -o FILE or redirect the output"
                        .to_string(),
                );
            }
            io.stdout.write_all(&bytes).map_err(io_err)?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dump::{dump, DumpOpts};

    #[test]
    fn plain_roundtrip_and_errors() {
        assert_eq!(
            unhex_plain("7f45 4c\n46").unwrap(),
            vec![0x7f, 0x45, 0x4c, 0x46]
        );
        assert!(unhex_plain("7f4").is_err());
        assert!(unhex_plain("zz").is_err());
        assert_eq!(unhex_plain("").unwrap(), Vec::<u8>::new());
    }

    fn roundtrip(data: &[u8], o: &DumpOpts) {
        let mut text = Vec::new();
        let mut r = data;
        dump(&mut r, o, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(unhex_dump(&text).unwrap(), data, "dump was:\n{text}");
    }

    #[test]
    fn dump_roundtrips_including_squeezed_rows() {
        let mut data: Vec<u8> = (0..100u8).collect();
        data.extend(std::iter::repeat_n(0u8, 200)); // squeezed region
        data.extend((0..7u8).map(|b| b ^ 0x55));
        roundtrip(&data, &DumpOpts::default());
        roundtrip(
            &data,
            &DumpOpts {
                squeeze: false,
                ..DumpOpts::default()
            },
        );
        roundtrip(
            &data,
            &DumpOpts {
                cols: 8,
                group: 4,
                ..DumpOpts::default()
            },
        );
        roundtrip(
            &data,
            &DumpOpts {
                ascii: false,
                upper: true,
                ..DumpOpts::default()
            },
        );
        roundtrip(&[0u8; 64], &DumpOpts::default()); // ends inside a squeezed run
        roundtrip(&[], &DumpOpts::default());
    }

    #[test]
    fn dump_with_start_offset_roundtrips() {
        let data: Vec<u8> = (0..40u8).collect();
        roundtrip(
            &data,
            &DumpOpts {
                start: 0x100,
                ..DumpOpts::default()
            },
        );
    }

    #[test]
    fn accepts_hexdump_c_style_and_colon_offsets() {
        let text = "00000000  7f 45 4c 46  |.ELF|\n";
        assert_eq!(unhex_dump(text).unwrap(), vec![0x7f, 0x45, 0x4c, 0x46]);
        assert_eq!(unhex_dump("0: 4142 43\n").unwrap(), vec![0x41, 0x42, 0x43]);
    }

    #[test]
    fn rejects_malformed_dumps() {
        assert!(unhex_dump("zzzz  41\n").is_err());
        assert!(unhex_dump("00000000  41 4\n").is_err());
        assert!(
            unhex_dump("00000000  41\n00000005  42\n").is_err(),
            "gap without '*'"
        );
        assert!(
            unhex_dump("00000000  41 42\n00000001  43\n").is_err(),
            "overlap"
        );
        assert!(unhex_dump("*\n").is_err());
        assert!(unhex_dump("00000000  41 42\n*\n").is_err());
        assert!(unhex_dump("|abc|\n").is_err());
    }
}
