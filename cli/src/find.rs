//! `hxb-cli find`: search a file for a byte pattern, text or UTF-16 text.

use crate::args::{self, flag, opt, parse_size, pattern_bytes, pattern_mode, PatternMode};
use crate::util::{ascii_string, io_err};
use crate::Io;
use hexbridge_engine::document;
use hexbridge_engine::document::ChunkedBuffer;

const SPECS: &[args::OptSpec] = &[
    flag(Some('x'), "hex"),
    flag(Some('t'), "text"),
    flag(Some('u'), "utf16"),
    flag(Some('a'), "all"),
    flag(Some('n'), "count"),
    opt(Some('C'), "context"),
    opt(Some('s'), "start"),
];

/// "41 42 [43 44] 45": the match in brackets, with `ctx` bytes either side.
fn preview(buf: &ChunkedBuffer, offset: u64, len: usize, ctx: u64) -> (String, String) {
    let from = offset.saturating_sub(ctx);
    let total = (offset - from) as usize + len + ctx as usize;
    let bytes = buf.read_slice(from, total);
    let before = (offset - from) as usize;

    let mut tokens: Vec<String> = Vec::new();
    for (i, b) in bytes.iter().enumerate() {
        let mut t = format!("{b:02x}");
        if i == before {
            t.insert(0, '[');
        }
        if i + 1 == before + len {
            t.push(']');
        }
        tokens.push(t);
    }
    (tokens.join(" "), ascii_string(&bytes))
}

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() != 2 {
        return Err(
            "usage: hxb-cli find FILE PATTERN [--hex|--text|--utf16] [--all] [--count]".to_string(),
        );
    }
    let path = &p.positional[0];
    let mode = pattern_mode(&p, PatternMode::Utf8)?;
    let pattern = pattern_bytes(&p.positional[1], mode)?;

    let ctx = match p.get("context") {
        Some(v) => parse_size(v)?,
        None => 0,
    };
    let start = match p.get("start") {
        Some(v) => parse_size(v)?,
        None => 0,
    };
    let count_only = p.has("count");
    let all = p.has("all") || count_only;

    let mut buf = ChunkedBuffer::new();
    buf.open(path).map_err(|e| format!("{path}: {e}"))?;
    let width = crate::util::offset_width(buf.total_size());

    let mut pos = start;
    let mut count = 0u64;
    while let Some(off) = document::find_next(&buf, &pattern, pos) {
        count += 1;
        if !count_only {
            let (hex, text) = preview(&buf, off, pattern.len(), ctx);
            writeln!(io.stdout, "0x{off:0width$x}  {hex}  |{text}|").map_err(io_err)?;
        }
        if !all {
            break;
        }
        pos = off + 1; // overlapping matches count too
    }

    if count_only {
        writeln!(io.stdout, "{count}").map_err(io_err)?;
    }
    Ok(if count > 0 { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    #[test]
    fn finds_text_hex_and_utf16() {
        let mut data = b"xxELFxxELFxx".to_vec();
        data.extend_from_slice(&[b'H', 0, b'i', 0]);
        let t = TempFile::with_bytes("f.bin", &data);
        let f = t.path_str();

        let r = run_cli(&["find", f, "ELF", "--all"], b"");
        assert_eq!(r.code, 0);
        let lines: Vec<&str> = r.out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("0x00000002  [45 4c 46]  |ELF|"),
            "{}",
            lines[0]
        );
        assert!(lines[1].starts_with("0x00000007"));

        let r = run_cli(&["find", f, "-x", "45 4c 46"], b"");
        assert_eq!(r.out.lines().count(), 1, "first match only");

        let r = run_cli(&["find", f, "-u", "Hi"], b"");
        assert_eq!(r.code, 0);
        assert!(r.out.starts_with("0x0000000c"));

        let r = run_cli(&["find", f, "ELF", "-n"], b"");
        assert_eq!(r.out.trim(), "2");
    }

    #[test]
    fn not_found_exits_one_and_overlaps_count() {
        let t = TempFile::with_bytes("f.bin", b"aaaa");
        let f = t.path_str();
        assert_eq!(run_cli(&["find", f, "zzz"], b"").code, 1);
        assert_eq!(run_cli(&["find", f, "aa", "-n"], b"").out.trim(), "3");
    }

    #[test]
    fn context_and_start() {
        let t = TempFile::with_bytes("f.bin", b"abcdefghij");
        let f = t.path_str();
        let r = run_cli(&["find", f, "def", "-C", "2"], b"");
        assert!(r.out.contains("62 63 [64 65 66] 67 68"), "{}", r.out);
        assert!(r.out.contains("|bcdefgh|"));
        let r = run_cli(&["find", f, "def", "-s", "4"], b"");
        assert_eq!(r.code, 1);
    }

    #[test]
    fn errors() {
        let t = TempFile::with_bytes("f.bin", b"abc");
        assert_eq!(run_cli(&["find", t.path_str()], b"").code, 2);
        assert_eq!(run_cli(&["find", "/no/such/file", "a"], b"").code, 2);
        assert_eq!(run_cli(&["find", t.path_str(), "zz", "-x"], b"").code, 2);
    }
}
