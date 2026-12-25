//! `hxb-cli info`: size, detected format and byte statistics.

use crate::args::{self, flag};
use crate::util::{fill, human_size, io_err};
use crate::Io;
use hexbridge_engine::formats as parsers;
use std::fs::File;
use std::io::Read;

const SPECS: &[args::OptSpec] = &[flag(None, "no-stats")];

pub struct Stats {
    pub counts: [u64; 256],
    pub total: u64,
}

impl Stats {
    pub fn collect(r: &mut dyn Read) -> std::io::Result<Stats> {
        let mut counts = [0u64; 256];
        let mut total = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = fill(r, &mut buf)?;
            if n == 0 {
                break;
            }
            for &b in &buf[..n] {
                counts[b as usize] += 1;
            }
            total += n as u64;
        }
        Ok(Stats { counts, total })
    }

    /// Shannon entropy in bits per byte (0 = constant, 8 = uniformly random).
    pub fn entropy(&self) -> f64 {
        hexbridge_engine::analysis::entropy_from_counts(&self.counts, self.total)
    }

    pub fn percent(&self, count: u64) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            count as f64 * 100.0 / self.total as f64
        }
    }

    pub fn printable(&self) -> u64 {
        (0x20..=0x7eusize).map(|i| self.counts[i]).sum::<u64>()
            + self.counts[9]
            + self.counts[10]
            + self.counts[13]
    }

    pub fn top(&self, n: usize) -> Vec<(u8, u64)> {
        let mut v: Vec<(u8, u64)> = (0..=255u8)
            .map(|b| (b, self.counts[b as usize]))
            .filter(|&(_, c)| c > 0)
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() != 1 {
        return Err("usage: hxb-cli info FILE [--no-stats]".to_string());
    }
    let path = &p.positional[0];
    let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let size = file.metadata().map_err(io_err)?.len();

    writeln!(io.stdout, "File:     {path}").map_err(io_err)?;
    writeln!(io.stdout, "Size:     {} ({size} bytes)", human_size(size)).map_err(io_err)?;
    if size == 0 {
        writeln!(io.stdout, "Format:   (empty file)").map_err(io_err)?;
        return Ok(0);
    }

    let mut head = vec![0u8; 4096];
    let n = fill(&mut file, &mut head).map_err(io_err)?;
    head.truncate(n);
    match parsers::parse_auto(&head) {
        Some((name, fields)) => {
            writeln!(io.stdout, "Format:   {name}").map_err(io_err)?;
            let w = fields.iter().map(|f| f.name.len()).max().unwrap_or(0);
            for f in &fields {
                writeln!(
                    io.stdout,
                    "  {:<w$}  0x{:04x}  {:>2}  {}",
                    f.name,
                    f.offset,
                    f.size,
                    f.value,
                    w = w
                )
                .map_err(io_err)?;
            }
        }
        None => {
            writeln!(io.stdout, "Format:   unrecognized (no parser matched)").map_err(io_err)?
        }
    }

    if p.has("no-stats") {
        return Ok(0);
    }
    let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let st = Stats::collect(&mut file).map_err(io_err)?;
    let entropy = st.entropy();
    writeln!(
        io.stdout,
        "Entropy:  {entropy:.3} bits/byte (0 = constant, 8 = random)"
    )
    .map_err(io_err)?;
    writeln!(io.stdout, "Zero:     {:.1}%", st.percent(st.counts[0])).map_err(io_err)?;
    writeln!(
        io.stdout,
        "Text:     {:.1}% printable ASCII",
        st.percent(st.printable())
    )
    .map_err(io_err)?;
    let top: Vec<String> = st
        .top(5)
        .iter()
        .map(|&(b, c)| format!("{b:02x} ({:.1}%)", st.percent(c)))
        .collect();
    writeln!(io.stdout, "Top:      {}", top.join(", ")).map_err(io_err)?;
    if entropy >= 7.5 {
        writeln!(
            io.stdout,
            "Hint:     very high entropy; often compressed or encrypted data (heuristic)"
        )
        .map_err(io_err)?;
    } else if entropy <= 1.0 {
        writeln!(
            io.stdout,
            "Hint:     very low entropy; mostly repeated bytes (heuristic)"
        )
        .map_err(io_err)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    #[test]
    fn entropy_extremes() {
        let zeros = Stats::collect(&mut &[0u8; 1000][..]).unwrap();
        assert_eq!(zeros.entropy(), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 4).collect();
        let uniform = Stats::collect(&mut &all[..]).unwrap();
        assert!((uniform.entropy() - 8.0).abs() < 1e-9);
        assert_eq!(Stats::collect(&mut &[][..]).unwrap().entropy(), 0.0);
    }

    #[test]
    fn top_and_printable() {
        let st = Stats::collect(&mut &b"aaab\n\x00"[..]).unwrap();
        assert_eq!(st.top(2), vec![(b'a', 3), (0x00, 1)]);
        assert_eq!(st.printable(), 5);
    }

    #[test]
    fn info_on_elf_header() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[18] = 62;
        let t = TempFile::with_bytes("e.bin", &elf);
        let r = run_cli(&["info", t.path_str()], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("Format:   ELF Header"));
        assert!(r.out.contains("62 (x86-64)"));
        assert!(r.out.contains("Entropy:"));
        let r = run_cli(&["info", t.path_str(), "--no-stats"], b"");
        assert!(!r.out.contains("Entropy:"));
    }

    #[test]
    fn info_edge_cases() {
        let t = TempFile::with_bytes("e.bin", b"");
        assert!(run_cli(&["info", t.path_str()], b"")
            .out
            .contains("(empty file)"));
        let t = TempFile::with_bytes("t.bin", b"just some text");
        assert!(run_cli(&["info", t.path_str()], b"")
            .out
            .contains("unrecognized"));
        assert_eq!(run_cli(&["info", "/no/such"], b"").code, 2);
    }
}
