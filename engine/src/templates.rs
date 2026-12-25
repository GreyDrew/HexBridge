//! Binary templates: a small declarative language that lays a structure over
//! a file, in the spirit of 010 Editor templates.
//!
//! ```text
//! endian little
//! magic "BM"
//! u32 file_size
//! skip 4
//! u32 data_offset hex
//! u32 header_size
//! repeat 3 entries {
//!     u16 id
//!     ascii[4] tag
//! }
//! ```
//!
//! Statements: `endian little|big`, `seek N`, `skip N`, `magic "text"` or
//! `magic 7F 45 4C 46`, scalar fields (`u8 u16 u32 u64 i8 i16 i32 i64 f32 f64`,
//! optional trailing `hex`), arrays (`bytes[N]`, `ascii[N]`, `utf16[N]`, where
//! N is a number or an earlier numeric field), and `repeat N name { ... }`.
//! Numbers may be decimal or `0x` hex; `#` starts a comment.

use crate::document::ChunkedBuffer;
use crate::formats::ParsedField;
use std::collections::HashMap;

const MAX_FIELDS: usize = 5000;
const MAX_REPEAT: u64 = 10_000;
const MAX_ARRAY: u64 = 1 << 20;

#[derive(Debug, Clone)]
enum Count {
    Num(u64),
    Field(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl Kind {
    fn parse(word: &str) -> Option<Kind> {
        Some(match word {
            "u8" | "byte" => Kind::U8,
            "u16" => Kind::U16,
            "u32" => Kind::U32,
            "u64" => Kind::U64,
            "i8" => Kind::I8,
            "i16" => Kind::I16,
            "i32" => Kind::I32,
            "i64" => Kind::I64,
            "f32" => Kind::F32,
            "f64" => Kind::F64,
            _ => return None,
        })
    }

    fn size(self) -> usize {
        match self {
            Kind::U8 | Kind::I8 => 1,
            Kind::U16 | Kind::I16 => 2,
            Kind::U32 | Kind::I32 | Kind::F32 => 4,
            Kind::U64 | Kind::I64 | Kind::F64 => 8,
        }
    }

    fn type_name(self) -> &'static str {
        match self {
            Kind::U8 => "u8",
            Kind::U16 => "u16",
            Kind::U32 => "u32",
            Kind::U64 => "u64",
            Kind::I8 => "i8",
            Kind::I16 => "i16",
            Kind::I32 => "i32",
            Kind::I64 => "i64",
            Kind::F32 => "f32",
            Kind::F64 => "f64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayKind {
    Bytes,
    Ascii,
    Utf16,
}

#[derive(Debug, Clone)]
enum Stmt {
    Endian(bool),
    Seek(u64),
    Skip(u64),
    Magic(Vec<u8>),
    Scalar {
        kind: Kind,
        name: String,
        hex: bool,
    },
    Array {
        kind: ArrayKind,
        len: Count,
        name: String,
    },
    Repeat {
        count: Count,
        name: String,
        body: Vec<Stmt>,
    },
}

fn parse_number(word: &str) -> Option<u64> {
    match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => word.parse().ok(),
    }
}

fn parse_count(word: &str) -> Count {
    parse_number(word)
        .map(Count::Num)
        .unwrap_or_else(|| Count::Field(word.to_string()))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

fn strip_comment(line: &str) -> &str {
    let mut in_quote = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quote = !in_quote,
            '#' if !in_quote => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_block(
    lines: &mut std::iter::Peekable<std::iter::Enumerate<std::str::Lines>>,
    nested: bool,
) -> Result<Vec<Stmt>, String> {
    let mut out = Vec::new();
    while let Some((idx, raw)) = lines.next() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let err = |msg: &str| format!("line {}: {}", idx + 1, msg);
        if line == "}" {
            return if nested {
                Ok(out)
            } else {
                Err(err("unexpected '}'"))
            };
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[0] {
            "endian" => match words.get(1).copied() {
                Some("little") => out.push(Stmt::Endian(false)),
                Some("big") => out.push(Stmt::Endian(true)),
                _ => return Err(err("endian needs 'little' or 'big'")),
            },
            "seek" | "skip" => {
                let n = words
                    .get(1)
                    .and_then(|w| parse_number(w))
                    .ok_or_else(|| err("expected a number"))?;
                out.push(if words[0] == "seek" {
                    Stmt::Seek(n)
                } else {
                    Stmt::Skip(n)
                });
            }
            "magic" => {
                let rest = line["magic".len()..].trim();
                if let Some(text) = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
                    out.push(Stmt::Magic(text.as_bytes().to_vec()));
                } else {
                    let mut bytes = Vec::new();
                    for w in rest.split_whitespace() {
                        let w = w.trim_start_matches("0x");
                        bytes.push(u8::from_str_radix(w, 16).map_err(|_| err("bad magic byte"))?);
                    }
                    if bytes.is_empty() {
                        return Err(err("magic needs bytes or \"text\""));
                    }
                    out.push(Stmt::Magic(bytes));
                }
            }
            "repeat" => {
                if words.len() != 4 || words[3] != "{" || !valid_name(words[2]) {
                    return Err(err("expected: repeat COUNT name {"));
                }
                let body = parse_block(lines, true)?;
                out.push(Stmt::Repeat {
                    count: parse_count(words[1]),
                    name: words[2].to_string(),
                    body,
                });
            }
            first => {
                if let Some(kind) = Kind::parse(first) {
                    let name = words.get(1).copied().unwrap_or("");
                    if !valid_name(name) {
                        return Err(err("expected a field name"));
                    }
                    let hex = words.get(2).copied() == Some("hex");
                    out.push(Stmt::Scalar {
                        kind,
                        name: name.to_string(),
                        hex,
                    });
                    continue;
                }
                let open = first.find('[');
                let close = first.rfind(']');
                if let (Some(o), Some(c)) = (open, close) {
                    let kind = match &first[..o] {
                        "bytes" => ArrayKind::Bytes,
                        "ascii" => ArrayKind::Ascii,
                        "utf16" => ArrayKind::Utf16,
                        other => return Err(err(&format!("unknown type '{other}'"))),
                    };
                    let name = words.get(1).copied().unwrap_or("");
                    if !valid_name(name) {
                        return Err(err("expected a field name"));
                    }
                    out.push(Stmt::Array {
                        kind,
                        len: parse_count(&first[o + 1..c]),
                        name: name.to_string(),
                    });
                } else {
                    return Err(err(&format!("unknown statement '{first}'")));
                }
            }
        }
    }
    if nested {
        Err("missing closing '}'".to_string())
    } else {
        Ok(out)
    }
}

struct Runner<'a> {
    buffer: &'a ChunkedBuffer,
    pos: u64,
    big: bool,
    values: HashMap<String, u64>,
    out: Vec<ParsedField>,
}

impl Runner<'_> {
    fn resolve(&self, count: &Count) -> Result<u64, String> {
        match count {
            Count::Num(n) => Ok(*n),
            Count::Field(name) => self
                .values
                .get(name)
                .copied()
                .ok_or_else(|| format!("'{name}' is not a numeric field defined earlier")),
        }
    }

    fn read(&self, len: usize) -> Result<Vec<u8>, String> {
        let bytes = self.buffer.read_slice(self.pos, len);
        if bytes.len() < len {
            Err(format!(
                "ran past the end of the file at 0x{:X} (needed {len} bytes)",
                self.pos
            ))
        } else {
            Ok(bytes)
        }
    }

    fn push(&mut self, name: &str, size: usize, value: String, ty: &str) -> Result<(), String> {
        if self.out.len() >= MAX_FIELDS {
            return Err(format!("stopped after {MAX_FIELDS} fields"));
        }
        self.out
            .push(ParsedField::new(name, self.pos, size, value, ty));
        self.pos += size as u64;
        Ok(())
    }

    fn run(&mut self, body: &[Stmt], prefix: &str) -> Result<(), String> {
        for stmt in body {
            match stmt {
                Stmt::Endian(big) => self.big = *big,
                Stmt::Seek(n) => self.pos = *n,
                Stmt::Skip(n) => self.pos = self.pos.saturating_add(*n),
                Stmt::Magic(expected) => {
                    let got = self.read(expected.len())?;
                    let shown = if expected.iter().all(|b| (0x20..0x7F).contains(b)) {
                        String::from_utf8_lossy(&got).into_owned()
                    } else {
                        got.iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    let name = format!("{prefix}magic");
                    if &got != expected {
                        self.push(
                            &name,
                            got.len(),
                            format!("{shown} (expected a different magic)"),
                            "magic",
                        )?;
                        return Err("magic bytes do not match".to_string());
                    }
                    self.push(&name, got.len(), shown, "magic")?;
                }
                Stmt::Scalar { kind, name, hex } => {
                    let bytes = self.read(kind.size())?;
                    let mut raw = 0u64;
                    if self.big {
                        for &b in &bytes {
                            raw = (raw << 8) | u64::from(b);
                        }
                    } else {
                        for &b in bytes.iter().rev() {
                            raw = (raw << 8) | u64::from(b);
                        }
                    }
                    let shift = 64 - 8 * kind.size() as u32;
                    let signed = ((raw << shift) as i64) >> shift;
                    let text = match kind {
                        Kind::F32 => f32::from_bits(raw as u32).to_string(),
                        Kind::F64 => f64::from_bits(raw).to_string(),
                        Kind::I8 | Kind::I16 | Kind::I32 | Kind::I64 if !*hex => signed.to_string(),
                        _ if *hex => format!("0x{raw:X}"),
                        _ => raw.to_string(),
                    };
                    self.values.insert(name.clone(), raw);
                    self.push(
                        &format!("{prefix}{name}"),
                        kind.size(),
                        text,
                        kind.type_name(),
                    )?;
                }
                Stmt::Array { kind, len, name } => {
                    let n = self.resolve(len)?;
                    if n > MAX_ARRAY {
                        return Err(format!("array '{name}' is too large ({n})"));
                    }
                    let unit = if *kind == ArrayKind::Utf16 { 2 } else { 1 };
                    let bytes = self.read(n as usize * unit)?;
                    let (text, ty) = match kind {
                        ArrayKind::Bytes => (
                            bytes
                                .iter()
                                .take(64)
                                .map(|b| format!("{b:02X}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                                + if bytes.len() > 64 { " ..." } else { "" },
                            "bytes",
                        ),
                        ArrayKind::Ascii => (
                            String::from_utf8_lossy(&bytes)
                                .trim_end_matches('\0')
                                .to_string(),
                            "ascii",
                        ),
                        ArrayKind::Utf16 => (
                            String::from_utf16_lossy(
                                &bytes
                                    .chunks_exact(2)
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect::<Vec<_>>(),
                            )
                            .trim_end_matches('\0')
                            .to_string(),
                            "utf16",
                        ),
                    };
                    self.push(&format!("{prefix}{name}"), bytes.len(), text, ty)?;
                }
                Stmt::Repeat { count, name, body } => {
                    let n = self.resolve(count)?;
                    if n > MAX_REPEAT {
                        return Err(format!("repeat '{name}' is too large ({n})"));
                    }
                    for i in 0..n {
                        self.run(body, &format!("{prefix}{name}[{i}]."))?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Run `source` over `buffer`, starting at `start`. On an error the fields
/// decoded so far are returned together with the message.
pub fn apply_template(
    buffer: &ChunkedBuffer,
    source: &str,
    start: u64,
) -> Result<Vec<ParsedField>, (Vec<ParsedField>, String)> {
    let mut lines = source.lines().enumerate().peekable();
    let program = parse_block(&mut lines, false).map_err(|e| (Vec::new(), e))?;
    let mut runner = Runner {
        buffer,
        pos: start,
        big: false,
        values: HashMap::new(),
        out: Vec::new(),
    };
    match runner.run(&program, "") {
        Ok(()) => Ok(runner.out),
        Err(e) => Err((runner.out, e)),
    }
}

/// Ready-made templates: `(name, source)`.
pub fn builtin_templates() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "BMP header",
            "endian little\nmagic \"BM\"\nu32 file_size\nskip 4\nu32 pixel_offset hex\nu32 dib_size\ni32 width\ni32 height\nu16 planes\nu16 bits_per_pixel\nu32 compression\nu32 image_size\n",
        ),
        (
            "WAV header",
            "endian little\nmagic \"RIFF\"\nu32 riff_size\nmagic \"WAVE\"\nmagic \"fmt \"\nu32 fmt_size\nu16 format\nu16 channels\nu32 sample_rate\nu32 byte_rate\nu16 block_align\nu16 bits_per_sample\n",
        ),
        (
            "GIF header",
            "endian little\nascii[6] signature\nu16 width\nu16 height\nu8 packed hex\nu8 background\nu8 aspect\n",
        ),
        (
            "PNG header",
            "endian big\nmagic 89 50 4E 47 0D 0A 1A 0A\nu32 ihdr_length\nmagic \"IHDR\"\nu32 width\nu32 height\nu8 bit_depth\nu8 color_type\nu8 compression\nu8 filter\nu8 interlace\n",
        ),
        (
            "ZIP local file header",
            "endian little\nmagic 50 4B 03 04\nu16 version\nu16 flags hex\nu16 method\nu16 mod_time\nu16 mod_date\nu32 crc32 hex\nu32 compressed_size\nu32 uncompressed_size\nu16 name_length\nu16 extra_length\nascii[name_length] name\nbytes[extra_length] extra\n",
        ),
        (
            "ELF64 header",
            "endian little\nmagic 7F 45 4C 46\nu8 class\nu8 data\nu8 version\nu8 osabi\nskip 8\nu16 type\nu16 machine\nu32 version2\nu64 entry hex\nu64 phoff hex\nu64 shoff hex\nu32 flags hex\nu16 ehsize\nu16 phentsize\nu16 phnum\nu16 shentsize\nu16 shnum\nu16 shstrndx\n",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn run(
        data: &[u8],
        src: &str,
        start: u64,
    ) -> Result<Vec<ParsedField>, (Vec<ParsedField>, String)> {
        let t = TempFile::with_bytes("t.bin", data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        apply_template(&b, src, start)
    }

    #[test]
    fn scalars_endianness_and_formats() {
        let data = [1, 0, 0, 0, 0, 0, 0, 2, 0xFF, 0xFE, 0x10, 0x00];
        let f = run(
            &data,
            "endian little\nu32 a\nendian big\nu32 b hex\ni8 c\nu8 d\n# comment\nu16 e\n",
            0,
        )
        .unwrap();
        assert_eq!(f[0].value, "1");
        assert_eq!(f[1].value, "0x2");
        assert_eq!(f[2].value, "-1");
        assert_eq!(f[3].value, "254");
        assert_eq!(f[4].value, "4096");
        assert_eq!(f[4].offset, 10);
    }

    #[test]
    fn arrays_counts_from_fields_and_repeat() {
        let mut data = vec![2u8];
        data.extend(b"abcd");
        data.extend([1, 2, 3, 4]);
        let f = run(
            &data,
            "u8 n\nascii[4] text\nrepeat n pair {\n  u8 x\n  u8 y\n}\n",
            0,
        )
        .unwrap();
        assert_eq!(f[1].value, "abcd");
        assert_eq!(f[2].name, "pair[0].x");
        assert_eq!(f[5].name, "pair[1].y");
        assert_eq!(f[5].value, "4");
    }

    #[test]
    fn start_offset_and_seek_skip() {
        let f = run(&[9, 9, 9, 5, 0, 7], "u8 a\nskip 1\nu8 b\nseek 5\nu8 c\n", 3).unwrap();
        assert_eq!(f[0].value, "5");
        assert_eq!(f[1].value, "7");
        assert_eq!(f[1].offset, 5);
        assert!(f.len() == 2 || f[2].offset == 5);
    }

    #[test]
    fn magic_mismatch_returns_partial_fields_and_error() {
        let (fields, err) = run(b"XX\x01\x00", "magic \"BM\"\nu16 v\n", 0).unwrap_err();
        assert_eq!(fields.len(), 1);
        assert!(err.contains("magic"));
    }

    #[test]
    fn syntax_and_runtime_errors() {
        assert!(run(b"abc", "bogus x\n", 0)
            .unwrap_err()
            .1
            .contains("line 1"));
        assert!(run(b"abc", "repeat 2 r {\nu8 x\n", 0).is_err());
        assert!(run(b"a", "u32 x\n", 0)
            .unwrap_err()
            .1
            .contains("past the end"));
        assert!(run(b"abc", "ascii[missing] x\n", 0).is_err());
    }

    #[test]
    fn builtin_templates_all_parse() {
        let mut bmp = b"BM".to_vec();
        bmp.extend([0u8; 60]);
        for (name, src) in builtin_templates() {
            let t = TempFile::with_bytes("b.bin", &[0u8; 128]);
            let mut b = ChunkedBuffer::new();
            b.open(t.path_str()).unwrap();
            match apply_template(&b, src, 0) {
                Ok(_) => {}
                Err((_, e)) => assert!(e.contains("magic") || e.contains("end"), "{name}: {e}"),
            }
        }
        let f = run(&bmp, builtin_templates()[0].1, 0).unwrap();
        assert_eq!(f[0].value, "BM");
    }
}
