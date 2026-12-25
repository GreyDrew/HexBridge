//! `hxb-cli diff`: byte-level comparison of two files.

use crate::args::{self, flag, opt, parse_size};
use crate::util::{fill, hex_string, io_err, offset_width};
use crate::Io;
use std::fs::File;
use std::io::Read;

/// Bytes of each side kept for display per differing range.
const SHOW: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub len: u64,
    pub a: Vec<u8>,
    pub b: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct DiffResult {
    pub ranges: Vec<Range>,
    pub total_ranges: u64,
    pub total_bytes: u64,
}

/// Compare the first `common` bytes of both readers. At most `max_ranges`
/// ranges are kept in full; the totals always cover everything.
pub fn compare(
    a: &mut dyn Read,
    b: &mut dyn Read,
    common: u64,
    max_ranges: usize,
) -> std::io::Result<DiffResult> {
    const CHUNK: usize = 64 * 1024;
    let mut res = DiffResult::default();
    let mut ba = vec![0u8; CHUNK];
    let mut bb = vec![0u8; CHUNK];
    let mut pos = 0u64;
    let mut open: Option<Range> = None;

    let close = |open: &mut Option<Range>, res: &mut DiffResult| {
        if let Some(r) = open.take() {
            res.total_ranges += 1;
            if res.ranges.len() < max_ranges {
                res.ranges.push(r);
            }
        }
    };

    while pos < common {
        let want = ((common - pos) as usize).min(CHUNK);
        let na = fill(a, &mut ba[..want])?;
        let nb = fill(b, &mut bb[..want])?;
        let n = na.min(nb);
        if n == 0 {
            break;
        }
        for i in 0..n {
            if ba[i] != bb[i] {
                res.total_bytes += 1;
                let r = open.get_or_insert_with(|| Range {
                    start: pos + i as u64,
                    len: 0,
                    a: Vec::new(),
                    b: Vec::new(),
                });
                r.len += 1;
                if r.a.len() < SHOW {
                    r.a.push(ba[i]);
                    r.b.push(bb[i]);
                }
            } else {
                close(&mut open, &mut res);
            }
        }
        pos += n as u64;
    }
    close(&mut open, &mut res);
    Ok(res)
}

const SPECS: &[args::OptSpec] = &[opt(Some('n'), "max"), flag(Some('q'), "quiet")];

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() != 2 {
        return Err("usage: hxb-cli diff FILE_A FILE_B [-n MAX_RANGES] [--quiet]".to_string());
    }
    let (pa, pb) = (&p.positional[0], &p.positional[1]);
    let max = match p.get("max") {
        Some(v) => parse_size(v)? as usize,
        None => 32,
    };
    let quiet = p.has("quiet");

    let mut fa = File::open(pa).map_err(|e| format!("{pa}: {e}"))?;
    let mut fb = File::open(pb).map_err(|e| format!("{pb}: {e}"))?;
    let la = fa.metadata().map_err(io_err)?.len();
    let lb = fb.metadata().map_err(io_err)?.len();
    let res = compare(&mut fa, &mut fb, la.min(lb), max).map_err(io_err)?;
    let width = offset_width(la.max(lb));

    let identical = res.total_bytes == 0 && la == lb;
    if quiet {
        return Ok(if identical { 0 } else { 1 });
    }
    if identical {
        writeln!(io.stdout, "files are identical ({la} bytes)").map_err(io_err)?;
        return Ok(0);
    }

    for r in &res.ranges {
        let end = r.start + r.len - 1;
        let more = if r.len as usize > SHOW { " ..." } else { "" };
        writeln!(
            io.stdout,
            "0x{:0width$x}..0x{:0width$x}  {:>4} byte(s)  a: {}{more}  b: {}{more}",
            r.start,
            end,
            r.len,
            hex_string(&r.a, false),
            hex_string(&r.b, false),
        )
        .map_err(io_err)?;
    }
    if res.total_ranges as usize > res.ranges.len() {
        writeln!(
            io.stdout,
            "... {} more range(s) not shown (use -n to show more)",
            res.total_ranges as usize - res.ranges.len()
        )
        .map_err(io_err)?;
    }
    if res.total_bytes > 0 {
        writeln!(
            io.stdout,
            "{} differing byte(s) in {} range(s)",
            res.total_bytes, res.total_ranges
        )
        .map_err(io_err)?;
    }
    if la != lb {
        let (longer, extra) = if la > lb {
            ("A", la - lb)
        } else {
            ("B", lb - la)
        };
        writeln!(
            io.stdout,
            "sizes differ: A is {la} bytes, B is {lb} bytes ({longer} has {extra} extra byte(s) at the end)"
        )
        .map_err(io_err)?;
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    #[test]
    fn groups_contiguous_differences() {
        let a = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let b = [1u8, 9, 9, 4, 5, 0, 7, 8];
        let r = compare(&mut &a[..], &mut &b[..], 8, 10).unwrap();
        assert_eq!(r.total_ranges, 2);
        assert_eq!(r.total_bytes, 3);
        assert_eq!(
            r.ranges[0],
            Range {
                start: 1,
                len: 2,
                a: vec![2, 3],
                b: vec![9, 9]
            }
        );
        assert_eq!(
            r.ranges[1],
            Range {
                start: 5,
                len: 1,
                a: vec![6],
                b: vec![0]
            }
        );
    }

    #[test]
    fn range_spanning_chunk_boundary_stays_one_range() {
        let n = 64 * 1024 + 100;
        let a = vec![0u8; n];
        let mut b = vec![0u8; n];
        for byte in b.iter_mut().skip(64 * 1024 - 5).take(10) {
            *byte = 1;
        }
        let r = compare(&mut &a[..], &mut &b[..], n as u64, 10).unwrap();
        assert_eq!(r.total_ranges, 1);
        assert_eq!(r.ranges[0].start, 64 * 1024 - 5);
        assert_eq!(r.ranges[0].len, 10);
    }

    #[test]
    fn max_ranges_caps_stored_ranges_not_totals() {
        let a = [0u8; 20];
        let b: Vec<u8> = (0..20).map(|i| (i % 2) as u8).collect();
        let r = compare(&mut &a[..], &mut &b[..], 20, 3).unwrap();
        assert_eq!(r.ranges.len(), 3);
        assert_eq!(r.total_ranges, 10);
        assert_eq!(r.total_bytes, 10);
    }

    #[test]
    fn cli_exit_codes_and_messages() {
        let a = TempFile::with_bytes("a.bin", &[1, 2, 3, 4]);
        let b = TempFile::with_bytes("b.bin", &[1, 2, 3, 4]);
        let r = run_cli(&["diff", a.path_str(), b.path_str()], b"");
        assert_eq!(r.code, 0);
        assert!(r.out.contains("identical"));

        let c = TempFile::with_bytes("c.bin", &[1, 9, 3, 4, 5, 6]);
        let r = run_cli(&["diff", a.path_str(), c.path_str()], b"");
        assert_eq!(r.code, 1);
        assert!(r.out.contains("0x00000001..0x00000001"), "{}", r.out);
        assert!(r.out.contains("a: 02  b: 09"));
        assert!(r.out.contains("1 differing byte(s) in 1 range(s)"));
        assert!(r.out.contains("B has 2 extra byte(s)"));

        let r = run_cli(&["diff", a.path_str(), c.path_str(), "-q"], b"");
        assert_eq!((r.code, r.out.as_str()), (1, ""));

        let d = TempFile::with_bytes("d.bin", &[1, 2, 3, 4, 5]);
        let r = run_cli(&["diff", a.path_str(), d.path_str()], b"");
        assert_eq!(
            r.code, 1,
            "a pure size difference still counts as different"
        );
        assert_eq!(run_cli(&["diff", a.path_str(), "/no/such"], b"").code, 2);
    }
}
