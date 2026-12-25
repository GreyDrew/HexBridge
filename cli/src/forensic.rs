//! `hxb-cli hash` and `hxb-cli carve`: checksums and signature carving.

use crate::args::parse_size;
use crate::util::io_err;
use crate::Io;
use hexbridge_engine::analysis;
use hexbridge_engine::document::ChunkedBuffer;

fn open(path: &str) -> Result<ChunkedBuffer, String> {
    let mut buf = ChunkedBuffer::new();
    buf.open(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(buf)
}

/// `hxb-cli hash FILE [-s START] [-l LENGTH]`
pub fn hash_command(args: &[String], io: &mut Io) -> Result<i32, String> {
    let mut file = None;
    let (mut start, mut length) = (0u64, u64::MAX);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-s" | "--start" => start = parse_size(it.next().ok_or("-s needs a value")?)?,
            "-l" | "--length" => length = parse_size(it.next().ok_or("-l needs a value")?)?,
            _ if file.is_none() => file = Some(a.clone()),
            _ => return Err(format!("unexpected argument '{a}'")),
        }
    }
    let file = file.ok_or("usage: hxb-cli hash FILE [-s START] [-l LENGTH]")?;
    let buf = open(&file)?;
    for (name, value) in analysis::hash_range(&buf, start, length) {
        writeln!(io.stdout, "{name:<8} {value}").map_err(io_err)?;
    }
    Ok(0)
}

/// `hxb-cli carve FILE [-o DIR]`
pub fn carve_command(args: &[String], io: &mut Io) -> Result<i32, String> {
    let mut file = None;
    let mut out_dir = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--out" => out_dir = Some(it.next().ok_or("-o needs a directory")?.clone()),
            _ if file.is_none() => file = Some(a.clone()),
            _ => return Err(format!("unexpected argument '{a}'")),
        }
    }
    let file = file.ok_or("usage: hxb-cli carve FILE [-o DIR]")?;
    let buf = open(&file)?;
    let hits = analysis::carve(&buf, 100_000);
    if let Some(dir) = &out_dir {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    }
    for (i, h) in hits.iter().enumerate() {
        write!(
            io.stdout,
            "{:#010x}  {:>10} bytes  {}",
            h.offset, h.size, h.kind
        )
        .map_err(io_err)?;
        if let Some(dir) = &out_dir {
            let name = format!("{dir}/carved_{i:04}_{:x}.{}", h.offset, h.ext);
            buf.export_range(&name, h.offset, h.size)?;
            write!(io.stdout, "  -> {name}").map_err(io_err)?;
        }
        writeln!(io.stdout).map_err(io_err)?;
    }
    Ok(if hits.is_empty() { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    #[test]
    fn hash_prints_known_digests() {
        let t = TempFile::with_bytes("h.bin", b"abc");
        let r = run_cli(&["hash", t.path_str()], b"");
        assert_eq!(r.code, 0);
        assert!(r.out.contains("900150983cd24fb0d6963f7d28e17f72"));
        assert!(r.out.contains("a9993e364706816aba3e25717850c26c9cd0d89d"));
    }

    #[test]
    fn carve_lists_and_extracts() {
        let mut data = vec![0u8; 16];
        let mut png = b"\x89PNG\r\n\x1A\n".to_vec();
        png.extend(0u32.to_be_bytes());
        png.extend(b"IEND");
        png.extend([0; 4]);
        data.extend(&png);
        let t = TempFile::with_bytes("c.bin", &data);
        let out = t.dir().join("out");
        let r = run_cli(&["carve", t.path_str(), "-o", out.to_str().unwrap()], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("PNG image"));
        let saved = std::fs::read_dir(&out)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(std::fs::read(saved).unwrap(), png);
        let none = TempFile::with_bytes("n.bin", &[0u8; 32]);
        assert_eq!(run_cli(&["carve", none.path_str()], b"").code, 1);
    }
}
