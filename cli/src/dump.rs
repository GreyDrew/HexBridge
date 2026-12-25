//! `hxb-cli dump` and `hxb-cli plain`: hex dumps with colour, grouping and row squeezing.

use crate::args::{self, flag, opt, parse_size};
use crate::util::{fill, io_err, offset_width, push_hex};
use crate::Io;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

const RESET: &str = "\x1b[0m";
const DIM: &str = "\x1b[90m";

pub struct DumpOpts {
    pub cols: usize,
    pub group: usize,
    pub ascii: bool,
    pub upper: bool,
    pub squeeze: bool,
    pub color: bool,
    pub start: u64,
    pub offset_width: usize,
}

impl Default for DumpOpts {
    fn default() -> Self {
        DumpOpts {
            cols: 16,
            group: 1,
            ascii: true,
            upper: false,
            squeeze: true,
            color: false,
            start: 0,
            offset_width: 8,
        }
    }
}

/// Colour by byte class: null, control, printable ASCII, high, 0xFF.
fn color_of(b: u8) -> &'static str {
    match b {
        0x00 => "\x1b[90m",
        0xff => "\x1b[31m",
        0x20..=0x7e => "\x1b[36m",
        0x80..=0xfe => "\x1b[33m",
        _ => "\x1b[35m",
    }
}

fn format_offset(offset: u64, o: &DumpOpts) -> String {
    let body = if o.upper {
        format!("{:0w$X}", offset, w = o.offset_width)
    } else {
        format!("{:0w$x}", offset, w = o.offset_width)
    };
    if o.color {
        format!("{DIM}{body}{RESET}")
    } else {
        body
    }
}

pub fn format_row(offset: u64, bytes: &[u8], o: &DumpOpts) -> String {
    let mut s = format_offset(offset, o);
    s.push_str("  ");

    for i in 0..o.cols {
        if i > 0 && i % o.group == 0 {
            s.push(' ');
            if o.group == 1 && i % 8 == 0 {
                s.push(' ');
            }
        }
        match bytes.get(i) {
            Some(&b) => {
                if o.color {
                    s.push_str(color_of(b));
                }
                push_hex(&mut s, b, o.upper);
                if o.color {
                    s.push_str(RESET);
                }
            }
            None => s.push_str("  "),
        }
    }

    if o.ascii {
        s.push_str("  |");
        for &b in bytes {
            let printable = (0x20..=0x7e).contains(&b);
            if o.color {
                s.push_str(color_of(b));
            }
            s.push(if printable { b as char } else { '.' });
            if o.color {
                s.push_str(RESET);
            }
        }
        s.push('|');
    }
    s
}

/// Dump `r` row by row. Runs of identical full rows collapse into a single
/// `*` line (like `hexdump`); when a dump ends inside such a run, the end
/// offset is printed so the extent is clear.
pub fn dump(r: &mut dyn Read, o: &DumpOpts, out: &mut dyn Write) -> io::Result<()> {
    let mut row = vec![0u8; o.cols];
    let mut prev: Option<Vec<u8>> = None;
    let mut offset = o.start;
    let mut skipping = false;

    loop {
        let n = fill(r, &mut row)?;
        if n == 0 {
            break;
        }
        let full = n == o.cols;
        if o.squeeze && full && prev.as_deref() == Some(&row[..]) {
            if !skipping {
                writeln!(out, "*")?;
                skipping = true;
            }
            offset += n as u64;
            continue;
        }
        skipping = false;
        writeln!(out, "{}", format_row(offset, &row[..n], o))?;
        prev = if full { Some(row.clone()) } else { None };
        offset += n as u64;
        if !full {
            break;
        }
    }
    if skipping {
        writeln!(out, "{}", format_offset(offset, o))?;
    }
    Ok(())
}

/// Plain hex stream (like `xxd -p`): `cols` bytes per line, 0 for one line.
pub fn plain(r: &mut dyn Read, cols: usize, upper: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut line = String::new();
    let mut on_line = 0usize;
    let mut wrote_any = false;
    loop {
        let n = fill(r, &mut buf)?;
        if n == 0 {
            break;
        }
        wrote_any = true;
        for &b in &buf[..n] {
            push_hex(&mut line, b, upper);
            on_line += 1;
            if cols > 0 && on_line == cols {
                line.push('\n');
                on_line = 0;
            }
        }
        out.write_all(line.as_bytes())?;
        line.clear();
    }
    if wrote_any && (cols == 0 || on_line > 0) {
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Open `path` (or stdin for `-`), skip `start` bytes and limit to `length`.
/// Returns the reader and, for files, the file size.
pub fn open_input<'a>(
    path: &str,
    start: u64,
    length: Option<u64>,
    stdin: &'a mut dyn Read,
) -> Result<(Box<dyn Read + 'a>, Option<u64>), String> {
    let (mut reader, size): (Box<dyn Read + 'a>, Option<u64>) = if path == "-" {
        let mut skipped = stdin.take(start);
        io::copy(&mut skipped, &mut io::sink()).map_err(io_err)?;
        (Box::new(skipped.into_inner()), None)
    } else {
        let mut f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        let size = f.metadata().map_err(io_err)?.len();
        f.seek(SeekFrom::Start(start)).map_err(io_err)?;
        (Box::new(f), Some(size))
    };
    if let Some(len) = length {
        reader = Box::new(reader.take(len));
    }
    Ok((reader, size))
}

const DUMP_SPECS: &[args::OptSpec] = &[
    opt(Some('c'), "cols"),
    opt(Some('g'), "group"),
    opt(Some('s'), "start"),
    opt(Some('l'), "length"),
    opt(None, "color"),
    flag(None, "no-ascii"),
    flag(Some('u'), "upper"),
    flag(Some('v'), "verbose"),
];

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, DUMP_SPECS)?;
    if p.positional.len() > 1 {
        return Err("dump takes one FILE (or '-' for stdin)".to_string());
    }
    let path = p.positional.first().map(String::as_str).unwrap_or("-");

    let cols = match p.get("cols") {
        Some(v) => parse_size(v)? as usize,
        None => 16,
    };
    if !(1..=64).contains(&cols) {
        return Err("--cols must be between 1 and 64".to_string());
    }
    let group = match p.get("group") {
        Some(v) => parse_size(v)? as usize,
        None => 1,
    };
    if group == 0 {
        return Err("--group must be at least 1".to_string());
    }
    let start = match p.get("start") {
        Some(v) => parse_size(v)?,
        None => 0,
    };
    let length = match p.get("length") {
        Some(v) => Some(parse_size(v)?),
        None => None,
    };
    let color = match p.get("color") {
        None | Some("auto") => io.color_default,
        Some("always") => true,
        Some("never") => false,
        Some(other) => {
            return Err(format!(
                "--color must be auto, always or never (got '{other}')"
            ))
        }
    };

    let (mut reader, size) = open_input(path, start, length, &mut *io.stdin)?;
    let end = match (size, length) {
        (Some(s), Some(l)) => s.min(start.saturating_add(l)),
        (Some(s), None) => s,
        (None, Some(l)) => start.saturating_add(l),
        (None, None) => start,
    };
    let opts = DumpOpts {
        cols,
        group,
        ascii: !p.has("no-ascii"),
        upper: p.has("upper"),
        squeeze: !p.has("verbose"),
        color,
        start,
        offset_width: offset_width(end),
    };
    dump(&mut reader, &opts, io.stdout).map_err(io_err)?;
    Ok(0)
}

const PLAIN_SPECS: &[args::OptSpec] = &[
    opt(Some('c'), "cols"),
    opt(Some('s'), "start"),
    opt(Some('l'), "length"),
    flag(Some('u'), "upper"),
];

pub fn plain_command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, PLAIN_SPECS)?;
    if p.positional.len() > 1 {
        return Err("plain takes one FILE (or '-' for stdin)".to_string());
    }
    let path = p.positional.first().map(String::as_str).unwrap_or("-");
    let cols = match p.get("cols") {
        Some(v) => parse_size(v)? as usize,
        None => 30,
    };
    let start = match p.get("start") {
        Some(v) => parse_size(v)?,
        None => 0,
    };
    let length = match p.get("length") {
        Some(v) => Some(parse_size(v)?),
        None => None,
    };
    let (mut reader, _) = open_input(path, start, length, &mut *io.stdin)?;
    plain(&mut reader, cols, p.has("upper"), io.stdout).map_err(io_err)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump_to_string(data: &[u8], o: &DumpOpts) -> String {
        let mut out = Vec::new();
        let mut r = data;
        dump(&mut r, o, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn default_layout_with_partial_last_row() {
        let data: Vec<u8> = (0u8..20).collect();
        let text = dump_to_string(&data, &DumpOpts::default());
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            "00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |................|"
        );
        assert_eq!(
            lines.next().unwrap(),
            format!("00000010  {:<48}  |....|", "10 11 12 13")
        );
        assert!(lines.next().is_none());
    }

    #[test]
    fn groups_and_columns() {
        let o = DumpOpts {
            cols: 4,
            group: 2,
            ..DumpOpts::default()
        };
        let text = dump_to_string(&[0x7f, 0x45, 0x4c, 0x46, 1, 2, 3, 4], &o);
        assert_eq!(
            text,
            "00000000  7f45 4c46  |.ELF|\n00000004  0102 0304  |....|\n"
        );
    }

    #[test]
    fn uppercase_and_no_ascii() {
        let o = DumpOpts {
            cols: 2,
            upper: true,
            ascii: false,
            ..DumpOpts::default()
        };
        assert_eq!(dump_to_string(&[0xab, 0xcd], &o), "00000000  AB CD\n");
    }

    #[test]
    fn identical_rows_are_squeezed() {
        let text = dump_to_string(&[0u8; 64], &DumpOpts::default());
        assert_eq!(
            text,
            "00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n*\n00000040\n"
        );
        let o = DumpOpts {
            squeeze: false,
            ..DumpOpts::default()
        };
        assert_eq!(dump_to_string(&[0u8; 64], &o).lines().count(), 4);
    }

    #[test]
    fn squeeze_resumes_with_a_normal_row() {
        let mut data = vec![0u8; 48];
        data.push(0xAA);
        let text = dump_to_string(&data, &DumpOpts::default());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], "*");
        assert!(lines[2].starts_with("00000030  aa"));
    }

    #[test]
    fn color_wraps_each_byte() {
        let o = DumpOpts {
            cols: 2,
            color: true,
            ascii: false,
            ..DumpOpts::default()
        };
        let text = dump_to_string(&[0x00, 0x41], &o);
        assert!(text.contains("\x1b[90m00\x1b[0m"));
        assert!(text.contains("\x1b[36m41\x1b[0m"));
    }

    #[test]
    fn plain_stream() {
        let mut out = Vec::new();
        plain(&mut &[1u8, 2, 3, 4, 5][..], 2, false, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "0102\n0304\n05\n");

        let mut out = Vec::new();
        plain(&mut &[0xab_u8, 0xcd][..], 0, true, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "ABCD\n");

        let mut out = Vec::new();
        plain(&mut &[][..], 8, false, &mut out).unwrap();
        assert!(out.is_empty());
    }
}
