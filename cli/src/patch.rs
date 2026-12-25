//! `hxb-cli patch`: overwrite bytes at an offset, safely.

use crate::args::{self, flag, opt, parse_size, pattern_bytes, pattern_mode, PatternMode};
use crate::util::{hex_string, io_err, offset_width};
use crate::Io;
use hexbridge_engine::document::{same_file, ChunkedBuffer, Document};
use std::fs;
use std::path::Path;

const SPECS: &[args::OptSpec] = &[
    flag(Some('x'), "hex"),
    flag(Some('t'), "text"),
    flag(Some('u'), "utf16"),
    opt(Some('o'), "output"),
    flag(Some('b'), "backup"),
    flag(Some('n'), "dry-run"),
];

pub fn command(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let p = args::parse(argv, SPECS)?;
    if p.positional.len() != 3 {
        return Err(
            "usage: hxb-cli patch FILE OFFSET BYTES [--text|--utf16] [-o OUT] [--backup] [--dry-run]"
                .to_string(),
        );
    }
    let file = &p.positional[0];
    let offset = parse_size(&p.positional[1])?;
    let mode = pattern_mode(&p, PatternMode::Hex)?;
    let new_bytes = pattern_bytes(&p.positional[2], mode)?;

    let mut src = ChunkedBuffer::new();
    src.open(file).map_err(|e| format!("{file}: {e}"))?;
    let size = src.total_size();
    let end = offset
        .checked_add(new_bytes.len() as u64)
        .filter(|&e| e <= size)
        .ok_or_else(|| {
            format!(
                "patch of {} byte(s) at offset {offset:#x} does not fit in a {size}-byte file \
                 (patching overwrites bytes; it cannot grow the file)",
                new_bytes.len()
            )
        })?;
    let old_bytes = src.read_slice(offset, new_bytes.len());
    let width = offset_width(size);

    if old_bytes == new_bytes {
        writeln!(
            io.stdout,
            "nothing to do: those bytes are already at 0x{offset:0width$x}"
        )
        .map_err(io_err)?;
        return Ok(0);
    }

    let describe = |io: &mut Io, verb: &str| -> Result<(), String> {
        writeln!(
            io.stdout,
            "{verb} {} byte(s) at 0x{offset:0width$x}..0x{end:0width$x}",
            new_bytes.len()
        )
        .map_err(io_err)?;
        writeln!(io.stdout, "  before: {}", hex_string(&old_bytes, false)).map_err(io_err)?;
        writeln!(io.stdout, "  after:  {}", hex_string(&new_bytes, false)).map_err(io_err)
    };

    if p.has("dry-run") {
        describe(io, "would patch")?;
        writeln!(io.stdout, "dry run: nothing was written").map_err(io_err)?;
        return Ok(0);
    }
    drop(src);

    if p.has("backup") {
        let backup = format!("{file}.bak");
        if Path::new(&backup).exists() {
            return Err(format!(
                "backup file '{backup}' already exists; move it away first"
            ));
        }
        fs::copy(file, &backup).map_err(|e| format!("cannot create backup '{backup}': {e}"))?;
    }

    let target: String = match p.get("output") {
        Some(out) => {
            if same_file(Path::new(out), Path::new(file)) {
                file.clone()
            } else {
                fs::copy(file, out).map_err(|e| format!("cannot write '{out}': {e}"))?;
                out.to_string()
            }
        }
        None => file.clone(),
    };

    let mut doc = Document::new();
    doc.open(&target).map_err(|e| format!("{target}: {e}"))?;
    for (i, &b) in new_bytes.iter().enumerate() {
        doc.write_byte(offset + i as u64, b)?;
    }
    doc.save().map_err(|e| format!("{target}: {e}"))?;

    // Read back to be sure the bytes really landed.
    let mut check = ChunkedBuffer::new();
    check.open(&target).map_err(|e| format!("{target}: {e}"))?;
    if check.read_slice(offset, new_bytes.len()) != new_bytes {
        return Err(format!(
            "verification failed: '{target}' does not contain the new bytes"
        ));
    }

    describe(io, "patched")?;
    if target != *file {
        writeln!(io.stdout, "  written to {target} (original untouched)").map_err(io_err)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;
    use std::fs;

    #[test]
    fn dry_run_changes_nothing() {
        let t = TempFile::with_bytes("p.bin", &[1, 2, 3, 4]);
        let r = run_cli(&["patch", t.path_str(), "1", "ff ee", "--dry-run"], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("would patch 2 byte(s)"));
        assert!(r.out.contains("before: 02 03"));
        assert!(r.out.contains("after:  ff ee"));
        assert_eq!(fs::read(t.path()).unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn patches_in_place_with_backup() {
        let t = TempFile::with_bytes("p.bin", &[1, 2, 3, 4]);
        let r = run_cli(&["patch", t.path_str(), "0x2", "aa", "--backup"], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(fs::read(t.path()).unwrap(), vec![1, 2, 0xaa, 4]);
        let bak = format!("{}.bak", t.path_str());
        assert_eq!(fs::read(&bak).unwrap(), vec![1, 2, 3, 4]);

        // A second backup must not clobber the first.
        let r = run_cli(&["patch", t.path_str(), "0", "bb", "--backup"], b"");
        assert_eq!(r.code, 2);
        assert_eq!(fs::read(t.path()).unwrap(), vec![1, 2, 0xaa, 4]);
    }

    #[test]
    fn output_naming_the_input_differently_patches_in_place() {
        let t = TempFile::with_bytes("p.bin", &[1, 2, 3]);
        let alias = t.dir().join(".").join("p.bin");
        let alias = alias.to_str().unwrap();
        let r = run_cli(&["patch", t.path_str(), "1", "00", "-o", alias], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(fs::read(t.path()).unwrap(), vec![1, 0, 3]);
    }

    #[test]
    fn output_leaves_original_alone() {
        let t = TempFile::with_bytes("p.bin", &[1, 2, 3]);
        let out = t.dir().join("patched.bin");
        let r = run_cli(
            &[
                "patch",
                t.path_str(),
                "1",
                "00",
                "-o",
                out.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(fs::read(t.path()).unwrap(), vec![1, 2, 3]);
        assert_eq!(fs::read(&out).unwrap(), vec![1, 0, 3]);
    }

    #[test]
    fn text_mode_and_utf16() {
        let t = TempFile::with_bytes("p.bin", &[0u8; 8]);
        assert_eq!(
            run_cli(&["patch", t.path_str(), "0", "AB", "--text"], b"").code,
            0
        );
        assert_eq!(
            run_cli(&["patch", t.path_str(), "4", "Z", "--utf16"], b"").code,
            0
        );
        assert_eq!(
            fs::read(t.path()).unwrap(),
            vec![0x41, 0x42, 0, 0, 0x5a, 0, 0, 0]
        );
    }

    #[test]
    fn refuses_out_of_range_and_noop() {
        let t = TempFile::with_bytes("p.bin", &[1, 2, 3]);
        let r = run_cli(&["patch", t.path_str(), "2", "aa bb"], b"");
        assert_eq!(r.code, 2);
        assert!(r.err.contains("does not fit"), "{}", r.err);
        assert_eq!(run_cli(&["patch", t.path_str(), "99", "aa"], b"").code, 2);
        let r = run_cli(&["patch", t.path_str(), "0", "01", "--backup"], b"");
        assert_eq!(r.code, 0);
        assert!(r.out.contains("nothing to do"));
        assert!(!std::path::Path::new(&format!("{}.bak", t.path_str())).exists());
    }
}
