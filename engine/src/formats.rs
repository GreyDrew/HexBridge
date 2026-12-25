//! Binary format decoders for the structure panel and `hxb-cli info`.
//!
//! Every parser works on a bounded header window, never panics on truncated
//! input, and reports the fields it could read. Add a format by implementing
//! [`BinaryParser`] and listing it in [`PARSERS`].

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedField {
    pub name: String,
    pub offset: u64,
    pub size: usize,
    pub value: String,
    pub type_name: String,
}

impl ParsedField {
    pub fn new(
        name: &str,
        offset: u64,
        size: usize,
        value: impl Into<String>,
        type_name: &str,
    ) -> Self {
        ParsedField {
            name: name.to_string(),
            offset,
            size,
            value: value.into(),
            type_name: type_name.to_string(),
        }
    }

    pub fn error(msg: &str) -> Self {
        ParsedField::new("Error", 0, 0, msg, "-")
    }
}

pub trait BinaryParser: Sync {
    fn name(&self) -> &'static str;
    /// Cheap signature check on the first bytes.
    fn matches(&self, data: &[u8]) -> bool;
    fn parse(&self, data: &[u8]) -> Vec<ParsedField>;
}

fn read_uint(data: &[u8], off: usize, size: usize, big: bool) -> Option<u64> {
    let bytes = data.get(off..off.checked_add(size)?)?;
    let mut v = 0u64;
    if big {
        for &b in bytes {
            v = (v << 8) | u64::from(b);
        }
    } else {
        for &b in bytes.iter().rev() {
            v = (v << 8) | u64::from(b);
        }
    }
    Some(v)
}

fn labelled(v: u64, table: &[(u64, &str)]) -> String {
    match table.iter().find(|(k, _)| *k == v) {
        Some((_, name)) => format!("0x{v:X} ({name})"),
        None => format!("0x{v:X}"),
    }
}

/// Collects the fields of one parse; reads that fall outside the data are
/// skipped instead of failing.
struct Fields<'a> {
    data: &'a [u8],
    out: Vec<ParsedField>,
}

impl<'a> Fields<'a> {
    fn new(data: &'a [u8]) -> Self {
        Fields {
            data,
            out: Vec::new(),
        }
    }

    fn int_as(
        &mut self,
        name: &str,
        off: usize,
        size: usize,
        big: bool,
        show: impl FnOnce(u64) -> String,
    ) -> Option<u64> {
        let v = read_uint(self.data, off, size, big)?;
        let ty = format!("u{}", size * 8);
        self.out
            .push(ParsedField::new(name, off as u64, size, show(v), &ty));
        Some(v)
    }

    fn int(&mut self, name: &str, off: usize, size: usize, big: bool) -> Option<u64> {
        self.int_as(name, off, size, big, |v| v.to_string())
    }

    fn hex_int(&mut self, name: &str, off: usize, size: usize, big: bool) -> Option<u64> {
        self.int_as(name, off, size, big, |v| format!("0x{v:X}"))
    }

    fn table(
        &mut self,
        name: &str,
        off: usize,
        size: usize,
        big: bool,
        names: &[(u64, &str)],
    ) -> Option<u64> {
        self.int_as(name, off, size, big, |v| labelled(v, names))
    }

    fn hex(&mut self, name: &str, off: usize, n: usize) -> bool {
        match self.data.get(off..off.saturating_add(n)) {
            Some(b) => {
                let text = b
                    .iter()
                    .map(|x| format!("{x:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                self.out
                    .push(ParsedField::new(name, off as u64, n, text, "hex"));
                true
            }
            None => false,
        }
    }

    fn text(&mut self, name: &str, off: usize, n: usize) -> Option<String> {
        let b = self.data.get(off..off.checked_add(n)?)?;
        let s = String::from_utf8_lossy(b)
            .trim_end_matches('\0')
            .to_string();
        self.out
            .push(ParsedField::new(name, off as u64, n, s.clone(), "ascii"));
        Some(s)
    }

    fn note(&mut self, name: &str, off: usize, size: usize, value: String, ty: &str) {
        self.out
            .push(ParsedField::new(name, off as u64, size, value, ty));
    }
}

pub struct PeParser;

impl BinaryParser for PeParser {
    fn name(&self) -> &'static str {
        "PE Executable (Windows)"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"MZ")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("DOS signature", 0, 2);
        let Some(pe) = f.hex_int("PE header offset (e_lfanew)", 0x3C, 4, false) else {
            f.note("Error", 0, 0, "Truncated DOS header".into(), "-");
            return f.out;
        };
        let pe = pe as usize;
        if d.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0".as_slice()) {
            f.note("Error", pe, 0, "No PE signature at e_lfanew".into(), "-");
            return f.out;
        }
        f.text("PE signature", pe, 4);

        let coff = pe + 4;
        f.table(
            "Machine",
            coff,
            2,
            false,
            &[
                (0x14C, "x86"),
                (0x8664, "x86-64"),
                (0x1C0, "ARM"),
                (0xAA64, "ARM64"),
                (0x200, "IA-64"),
            ],
        );
        let sections = f.int("Number of sections", coff + 2, 2, false).unwrap_or(0);
        f.int("Timestamp", coff + 4, 4, false);
        f.int("Symbol table pointer", coff + 8, 4, false);
        f.int("Number of symbols", coff + 12, 4, false);
        let opt_size = f
            .int("Optional header size", coff + 16, 2, false)
            .unwrap_or(0) as usize;
        f.hex_int("Characteristics", coff + 18, 2, false);

        let opt = coff + 20;
        let magic = f.table(
            "Optional header magic",
            opt,
            2,
            false,
            &[(0x10B, "PE32"), (0x20B, "PE32+")],
        );
        if let Some(m) = magic {
            f.int("Linker version (major)", opt + 2, 1, false);
            f.hex_int("Entry point (RVA)", opt + 16, 4, false);
            if m == 0x20B {
                f.hex_int("Image base", opt + 24, 8, false);
            } else {
                f.hex_int("Image base", opt + 28, 4, false);
            }
            f.hex_int("Section alignment", opt + 32, 4, false);
            f.hex_int("File alignment", opt + 36, 4, false);
            f.hex_int("Size of image", opt + 56, 4, false);
            f.hex_int("Size of headers", opt + 60, 4, false);
            f.table(
                "Subsystem",
                opt + 68,
                2,
                false,
                &[
                    (1, "Native"),
                    (2, "Windows GUI"),
                    (3, "Windows console"),
                    (9, "Windows CE"),
                ],
            );
        }

        let table = opt.saturating_add(opt_size);
        for i in 0..sections.min(24) as usize {
            let s = table + i * 40;
            let Some(raw) = d.get(s..s + 8) else { break };
            let name = String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .to_string();
            f.note(
                &format!("Section {name}"),
                s,
                40,
                "section header".into(),
                "struct",
            );
            f.hex_int(&format!("  {name} virtual size"), s + 8, 4, false);
            f.hex_int(&format!("  {name} virtual address"), s + 12, 4, false);
            f.hex_int(&format!("  {name} raw size"), s + 16, 4, false);
            f.hex_int(&format!("  {name} raw pointer"), s + 20, 4, false);
            f.hex_int(&format!("  {name} characteristics"), s + 36, 4, false);
        }
        f.out
    }
}

pub struct MachOParser;

impl BinaryParser for MachOParser {
    fn name(&self) -> &'static str {
        "Mach-O Executable (macOS/iOS)"
    }

    fn matches(&self, d: &[u8]) -> bool {
        [
            &b"\xFE\xED\xFA\xCE"[..],
            b"\xFE\xED\xFA\xCF",
            b"\xCE\xFA\xED\xFE",
            b"\xCF\xFA\xED\xFE",
            b"\xCA\xFE\xBA\xBE",
        ]
        .iter()
        .any(|m| d.starts_with(m))
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.hex("Magic", 0, 4);
        if d.len() < 8 {
            f.note("Error", 0, 0, "Data too short for Mach-O".into(), "-");
            return f.out;
        }
        let big = matches!(d[0], 0xFE | 0xCA);
        if d[0] == 0xCA {
            f.int("Architectures", 4, 4, true);
            return f.out;
        }
        f.table(
            "CPU type",
            4,
            4,
            big,
            &[
                (7, "x86"),
                (0x0100_0007, "x86-64"),
                (12, "ARM"),
                (0x0100_000C, "ARM64"),
            ],
        );
        f.int("CPU subtype", 8, 4, big);
        f.table(
            "File type",
            12,
            4,
            big,
            &[
                (1, "object"),
                (2, "executable"),
                (6, "dylib"),
                (8, "bundle"),
            ],
        );
        f.int("Load commands", 16, 4, big);
        f.int("Load commands size", 20, 4, big);
        f.hex_int("Flags", 24, 4, big);
        f.out
    }
}

pub struct PngParser;

impl BinaryParser for PngParser {
    fn name(&self) -> &'static str {
        "PNG Image"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"\x89PNG\r\n\x1A\n")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.hex("Signature", 0, 8);
        let mut off = 8usize;
        for _ in 0..64 {
            let Some(len) = read_uint(d, off, 4, true) else {
                break;
            };
            let Some(raw) = d.get(off + 4..off + 8) else {
                break;
            };
            let ty = String::from_utf8_lossy(raw).into_owned();
            let total = (len as usize).saturating_add(12);
            f.note(
                &format!("Chunk {ty}"),
                off,
                total,
                format!("{len} bytes"),
                "chunk",
            );
            if ty == "IHDR" {
                f.int("  Width", off + 8, 4, true);
                f.int("  Height", off + 12, 4, true);
                f.int("  Bit depth", off + 16, 1, true);
                f.table(
                    "  Color type",
                    off + 17,
                    1,
                    true,
                    &[
                        (0, "gray"),
                        (2, "RGB"),
                        (3, "palette"),
                        (4, "gray+alpha"),
                        (6, "RGBA"),
                    ],
                );
                f.int("  Interlace", off + 20, 1, true);
            }
            if ty == "IEND" {
                break;
            }
            match off.checked_add(total) {
                Some(next) => off = next,
                None => break,
            }
        }
        f.out
    }
}

pub struct JpegParser;

fn jpeg_marker_name(m: u8) -> String {
    match m {
        0xC0 => "SOF0 (baseline)".into(),
        0xC1 => "SOF1".into(),
        0xC2 => "SOF2 (progressive)".into(),
        0xC4 => "DHT".into(),
        0xDA => "SOS".into(),
        0xDB => "DQT".into(),
        0xDD => "DRI".into(),
        0xE0..=0xEF => format!("APP{}", m - 0xE0),
        0xFE => "COM".into(),
        _ => format!("FF{m:02X}"),
    }
}

impl BinaryParser for JpegParser {
    fn name(&self) -> &'static str {
        "JPEG Image"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"\xFF\xD8\xFF")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.hex("SOI", 0, 2);
        let mut off = 2usize;
        for _ in 0..64 {
            if d.get(off) != Some(&0xFF) {
                break;
            }
            let Some(&marker) = d.get(off + 1) else { break };
            if marker == 0xFF {
                off += 1;
                continue;
            }
            if marker == 0xD9 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
                f.note(
                    &jpeg_marker_name(marker),
                    off,
                    2,
                    "no payload".into(),
                    "marker",
                );
                off += 2;
                continue;
            }
            let Some(len) = read_uint(d, off + 2, 2, true) else {
                break;
            };
            let size = len as usize + 2;
            f.note(
                &jpeg_marker_name(marker),
                off,
                size,
                format!("{len} bytes"),
                "marker",
            );
            if matches!(marker, 0xC0..=0xC2) {
                f.int("  Precision", off + 4, 1, true);
                f.int("  Height", off + 5, 2, true);
                f.int("  Width", off + 7, 2, true);
                f.int("  Components", off + 9, 1, true);
            }
            if marker == 0xE0 {
                f.text("  Identifier", off + 4, 4);
            }
            if marker == 0xDA {
                break;
            }
            off += size;
        }
        f.out
    }
}

pub struct ZipParser;

impl BinaryParser for ZipParser {
    fn name(&self) -> &'static str {
        "ZIP Archive"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.hex("Signature", 0, 4);
        let mut off = 0usize;
        for i in 0..32 {
            if d.get(off..off + 4) != Some(b"PK\x03\x04".as_slice()) {
                break;
            }
            let name_len = read_uint(d, off + 26, 2, false).unwrap_or(0) as usize;
            let extra_len = read_uint(d, off + 28, 2, false).unwrap_or(0) as usize;
            let flags = read_uint(d, off + 6, 2, false).unwrap_or(0);
            let csize = read_uint(d, off + 18, 4, false).unwrap_or(0) as usize;
            let name =
                String::from_utf8_lossy(d.get(off + 30..off + 30 + name_len).unwrap_or_default())
                    .into_owned();
            let total = 30 + name_len + extra_len + csize;
            f.note(
                &format!("Entry {i}: {name}"),
                off,
                total,
                format!("{csize} bytes stored"),
                "entry",
            );
            f.table(
                "  Method",
                off + 8,
                2,
                false,
                &[
                    (0, "stored"),
                    (8, "deflate"),
                    (12, "bzip2"),
                    (14, "LZMA"),
                    (93, "zstd"),
                ],
            );
            f.hex_int("  CRC-32", off + 14, 4, false);
            f.int("  Uncompressed size", off + 22, 4, false);
            if flags & 8 != 0 {
                f.note(
                    "  Data descriptor",
                    off,
                    0,
                    "sizes follow the data; walk stopped".into(),
                    "-",
                );
                break;
            }
            match off.checked_add(total) {
                Some(next) => off = next,
                None => break,
            }
        }
        f.out
    }
}

pub struct SqliteParser;

impl BinaryParser for SqliteParser {
    fn name(&self) -> &'static str {
        "SQLite Database"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"SQLite format 3\0")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("Header string", 0, 15);
        f.int_as("Page size", 16, 2, true, |v| {
            if v == 1 {
                "65536".into()
            } else {
                v.to_string()
            }
        });
        f.int("Write version", 18, 1, true);
        f.int("Read version", 19, 1, true);
        f.int("Reserved bytes per page", 20, 1, true);
        f.int("File change counter", 24, 4, true);
        f.int("Database size (pages)", 28, 4, true);
        f.int("First freelist trunk page", 32, 4, true);
        f.int("Freelist pages", 36, 4, true);
        f.int("Schema cookie", 40, 4, true);
        f.int("Schema format", 44, 4, true);
        f.table(
            "Text encoding",
            56,
            4,
            true,
            &[(1, "UTF-8"), (2, "UTF-16le"), (3, "UTF-16be")],
        );
        f.int("User version", 60, 4, true);
        f.int("Application id", 68, 4, true);
        f.int("SQLite version number", 96, 4, true);
        f.out
    }
}

pub struct PdfParser;

impl BinaryParser for PdfParser {
    fn name(&self) -> &'static str {
        "PDF Document"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"%PDF-")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("Header", 0, d.len().min(8));
        f.out
    }
}

pub struct GzipParser;

impl BinaryParser for GzipParser {
    fn name(&self) -> &'static str {
        "GZIP Archive"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"\x1F\x8B")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.hex("Magic", 0, 2);
        f.table("Method", 2, 1, false, &[(8, "deflate")]);
        f.hex_int("Flags", 3, 1, false);
        f.int("Modification time", 4, 4, false);
        f.int("OS", 9, 1, false);
        f.out
    }
}

pub struct TarParser;

impl BinaryParser for TarParser {
    fn name(&self) -> &'static str {
        "TAR Archive"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.len() >= 262 && &d[257..262] == b"ustar"
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("Name", 0, 100);
        f.text("Mode", 100, 8);
        f.text("Size (octal)", 124, 12);
        f.text("Type flag", 156, 1);
        f.text("Magic", 257, 5);
        f.text("Version", 263, 2);
        f.out
    }
}

pub struct WebPParser;

impl BinaryParser for WebPParser {
    fn name(&self) -> &'static str {
        "WebP Image"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.len() >= 12 && d.starts_with(b"RIFF") && &d[8..12] == b"WEBP"
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("RIFF", 0, 4);
        f.int("File size - 8", 4, 4, false);
        f.text("Format", 8, 4);
        f.out
    }
}

pub struct BmpParser;

impl BinaryParser for BmpParser {
    fn name(&self) -> &'static str {
        "BMP Image"
    }

    fn matches(&self, d: &[u8]) -> bool {
        d.starts_with(b"BM")
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        f.text("Magic", 0, 2);
        f.int("File size", 2, 4, false);
        f.int("Pixel data offset", 10, 4, false);
        f.int("Header size", 14, 4, false);
        f.int("Width", 18, 4, false);
        f.int("Height", 22, 4, false);
        f.int("Bits per pixel", 28, 2, false);
        f.out
    }
}

pub struct GenericParser;

impl BinaryParser for GenericParser {
    fn name(&self) -> &'static str {
        "Generic / Unknown Format"
    }

    fn matches(&self, _d: &[u8]) -> bool {
        true
    }

    fn parse(&self, d: &[u8]) -> Vec<ParsedField> {
        let mut f = Fields::new(d);
        if d.is_empty() {
            f.note("Error", 0, 0, "Empty data".into(), "-");
            return f.out;
        }
        let mut off = 0;
        while off < d.len().min(64) {
            let n = (d.len() - off).min(8);
            f.hex(&format!("Bytes [{:#04X}..{:#04X}]", off, off + n), off, n);
            off += n;
        }
        f.out
    }
}

pub static PARSERS: &[&dyn BinaryParser] = &[
    &elf::ElfParser,
    &PeParser,
    &MachOParser,
    &PngParser,
    &JpegParser,
    &WebPParser,
    &SqliteParser,
    &BmpParser,
    &ZipParser,
    &GzipParser,
    &TarParser,
    &PdfParser,
];

/// Run the first parser whose signature matches; returns `(title, fields)`.
pub fn parse_auto(data: &[u8]) -> Option<(&'static str, Vec<ParsedField>)> {
    PARSERS
        .iter()
        .find(|p| p.matches(data))
        .map(|p| (p.name(), p.parse(data)))
}

/// Like [`parse_auto`], with a short generic byte view for unknown data.
pub fn identify_and_parse(data: &[u8]) -> (&'static str, Vec<ParsedField>) {
    parse_auto(data).unwrap_or_else(|| (GenericParser.name(), GenericParser.parse(data)))
}

/// Name of the detected format, if any.
pub fn identify(data: &[u8]) -> Option<&'static str> {
    PARSERS.iter().find(|p| p.matches(data)).map(|p| p.name())
}

mod elf {
    use super::{BinaryParser, ParsedField};

    pub struct ElfParser;

    #[derive(Clone, Copy)]
    enum Endian {
        Little,
        Big,
    }

    impl Endian {
        fn u16(self, b: &[u8]) -> u16 {
            let a = [b[0], b[1]];
            match self {
                Endian::Little => u16::from_le_bytes(a),
                Endian::Big => u16::from_be_bytes(a),
            }
        }

        fn u32(self, b: &[u8]) -> u32 {
            let a = [b[0], b[1], b[2], b[3]];
            match self {
                Endian::Little => u32::from_le_bytes(a),
                Endian::Big => u32::from_be_bytes(a),
            }
        }

        fn u64(self, b: &[u8]) -> u64 {
            let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
            match self {
                Endian::Little => u64::from_le_bytes(a),
                Endian::Big => u64::from_be_bytes(a),
            }
        }
    }

    const OS_ABI: &[(u64, &str)] = &[
        (0, "System V"),
        (1, "HP-UX"),
        (2, "NetBSD"),
        (3, "Linux"),
        (6, "Solaris"),
        (9, "FreeBSD"),
        (12, "OpenBSD"),
        (255, "Standalone"),
    ];

    const FILE_TYPE: &[(u64, &str)] = &[
        (0, "NONE"),
        (1, "REL (Relocatable)"),
        (2, "EXEC (Executable)"),
        (3, "DYN (Shared object / PIE)"),
        (4, "CORE"),
    ];

    const MACHINE: &[(u64, &str)] = &[
        (3, "x86"),
        (8, "MIPS"),
        (20, "PowerPC"),
        (21, "PowerPC64"),
        (22, "S/390"),
        (40, "ARM"),
        (42, "SuperH"),
        (50, "IA-64"),
        (62, "x86-64"),
        (183, "AArch64"),
        (243, "RISC-V"),
        (247, "eBPF"),
        (258, "LoongArch"),
    ];

    fn labelled(v: u64, table: &[(u64, &str)]) -> String {
        match table.iter().find(|(k, _)| *k == v) {
            Some((_, name)) => format!("{v} ({name})"),
            None => format!("{v} (unknown)"),
        }
    }

    fn plain(v: u64) -> String {
        v.to_string()
    }

    fn hex(v: u64) -> String {
        format!("0x{v:X}")
    }

    struct Reader<'a> {
        data: &'a [u8],
        endian: Endian,
        out: Vec<ParsedField>,
    }

    impl Reader<'_> {
        /// Decode an unsigned integer field if all of its bytes are available.
        fn uint(
            &mut self,
            name: &str,
            off: usize,
            size: usize,
            fmt: impl Fn(u64) -> String,
        ) -> Option<u64> {
            if self.data.len() < off + size {
                return None;
            }
            let bytes = &self.data[off..];
            let v = match size {
                1 => u64::from(bytes[0]),
                2 => u64::from(self.endian.u16(bytes)),
                4 => u64::from(self.endian.u32(bytes)),
                8 => self.endian.u64(bytes),
                _ => return None,
            };
            self.out.push(ParsedField::new(
                name,
                off as u64,
                size,
                fmt(v),
                &format!("u{}", size * 8),
            ));
            Some(v)
        }
    }

    impl BinaryParser for ElfParser {
        fn name(&self) -> &'static str {
            "ELF Header"
        }

        fn matches(&self, data: &[u8]) -> bool {
            data.starts_with(b"\x7FELF")
        }

        fn parse(&self, data: &[u8]) -> Vec<ParsedField> {
            if data.len() < 16 {
                return vec![ParsedField::error("File too small for an ELF header")];
            }
            if !self.matches(data) {
                return vec![ParsedField::error("Not an ELF file")];
            }

            let mut out = vec![ParsedField::new(
                "Magic",
                0,
                4,
                format!(
                    "{:02X} {:02X} {:02X} {:02X}",
                    data[0], data[1], data[2], data[3]
                ),
                "u8[4]",
            )];

            let class_name = match data[4] {
                1 => "ELF32",
                2 => "ELF64",
                _ => "invalid",
            };
            out.push(ParsedField::new(
                "Class",
                4,
                1,
                format!("{} ({})", data[4], class_name),
                "u8",
            ));

            let (endian, enc_name) = match data[5] {
                1 => (Some(Endian::Little), "little endian"),
                2 => (Some(Endian::Big), "big endian"),
                _ => (None, "invalid"),
            };
            out.push(ParsedField::new(
                "Data encoding",
                5,
                1,
                format!("{} ({})", data[5], enc_name),
                "u8",
            ));

            let (Some(endian), 1 | 2) = (endian, data[4]) else {
                out.push(ParsedField::error(
                    "Unrecognised class or byte order; remaining fields not decoded",
                ));
                return out;
            };
            let is64 = data[4] == 2;

            let mut r = Reader { data, endian, out };
            r.uint("Header version", 6, 1, plain);
            r.uint("OS/ABI", 7, 1, |v| labelled(v, OS_ABI));
            r.uint("ABI version", 8, 1, plain);
            r.uint("Type", 16, 2, |v| labelled(v, FILE_TYPE));
            r.uint("Machine", 18, 2, |v| labelled(v, MACHINE));
            r.uint("Version", 20, 4, plain);

            // Field offsets after the 24-byte common prefix depend on the class.
            let word = if is64 { 8 } else { 4 };
            let (phoff, shoff, flags, rest) = if is64 {
                (32, 40, 48, 52)
            } else {
                (28, 32, 36, 40)
            };
            r.uint("Entry point", 24, word, hex);
            r.uint("Program header offset", phoff, word, hex);
            r.uint("Section header offset", shoff, word, hex);
            r.uint("Flags", flags, 4, hex);
            r.uint("ELF header size", rest, 2, plain);
            r.uint("Program header entry size", rest + 2, 2, plain);
            r.uint("Program header count", rest + 4, 2, plain);
            r.uint("Section header entry size", rest + 6, 2, plain);
            r.uint("Section header count", rest + 8, 2, plain);
            r.uint("Section name string table index", rest + 10, 2, plain);
            r.out
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
            buf[off..off + bytes.len()].copy_from_slice(bytes);
        }

        fn elf64_le() -> Vec<u8> {
            let mut h = vec![0u8; 64];
            put(&mut h, 0, b"\x7FELF");
            h[4] = 2;
            h[5] = 1;
            h[6] = 1;
            h[7] = 3;
            put(&mut h, 16, &2u16.to_le_bytes());
            put(&mut h, 18, &62u16.to_le_bytes());
            put(&mut h, 20, &1u32.to_le_bytes());
            put(&mut h, 24, &0x401000u64.to_le_bytes());
            put(&mut h, 32, &64u64.to_le_bytes());
            put(&mut h, 40, &0x1000u64.to_le_bytes());
            put(&mut h, 52, &64u16.to_le_bytes());
            put(&mut h, 54, &56u16.to_le_bytes());
            put(&mut h, 56, &9u16.to_le_bytes());
            put(&mut h, 58, &64u16.to_le_bytes());
            put(&mut h, 60, &30u16.to_le_bytes());
            put(&mut h, 62, &29u16.to_le_bytes());
            h
        }

        fn value<'a>(fields: &'a [ParsedField], name: &str) -> &'a ParsedField {
            fields
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing field {name}"))
        }

        #[test]
        fn decodes_elf64_little_endian() {
            let f = ElfParser.parse(&elf64_le());
            assert_eq!(value(&f, "Class").value, "2 (ELF64)");
            assert_eq!(value(&f, "OS/ABI").value, "3 (Linux)");
            assert_eq!(value(&f, "Type").value, "2 (EXEC (Executable))");
            assert_eq!(value(&f, "Machine").value, "62 (x86-64)");
            let entry = value(&f, "Entry point");
            assert_eq!((entry.offset, entry.size), (24, 8));
            assert_eq!(entry.value, "0x401000");
            assert_eq!(value(&f, "Program header offset").value, "0x40");
            assert_eq!(value(&f, "Section header offset").value, "0x1000");
            assert_eq!(value(&f, "Program header count").value, "9");
            assert_eq!(value(&f, "Section header count").value, "30");
            assert_eq!(value(&f, "Section name string table index").value, "29");
            assert_eq!(value(&f, "Section name string table index").offset, 62);
        }

        #[test]
        fn decodes_elf32_big_endian() {
            let mut h = vec![0u8; 52];
            put(&mut h, 0, b"\x7FELF");
            h[4] = 1;
            h[5] = 2;
            h[6] = 1;
            put(&mut h, 16, &3u16.to_be_bytes());
            put(&mut h, 18, &20u16.to_be_bytes());
            put(&mut h, 24, &0x10000400u32.to_be_bytes());
            put(&mut h, 28, &52u32.to_be_bytes());
            put(&mut h, 32, &0x2000u32.to_be_bytes());
            put(&mut h, 40, &52u16.to_be_bytes());
            put(&mut h, 44, &7u16.to_be_bytes());
            put(&mut h, 50, &5u16.to_be_bytes());
            let f = ElfParser.parse(&h);
            assert_eq!(value(&f, "Machine").value, "20 (PowerPC)");
            assert_eq!(value(&f, "Type").value, "3 (DYN (Shared object / PIE))");
            let entry = value(&f, "Entry point");
            assert_eq!((entry.offset, entry.size), (24, 4));
            assert_eq!(entry.value, "0x10000400");
            assert_eq!(value(&f, "Program header offset").value, "0x34");
            assert_eq!(value(&f, "Section header offset").value, "0x2000");
            assert_eq!(value(&f, "Program header count").value, "7");
            assert_eq!(value(&f, "Section name string table index").value, "5");
        }

        #[test]
        fn truncated_header_yields_partial_fields() {
            let full = elf64_le();
            let f = ElfParser.parse(&full[..20]);
            assert!(f.iter().any(|x| x.name == "Machine"));
            assert!(f.iter().all(|x| x.name != "Entry point"));
        }

        #[test]
        fn invalid_encoding_stops_decoding() {
            let mut h = elf64_le();
            h[5] = 9;
            let f = ElfParser.parse(&h);
            assert_eq!(f.last().unwrap().name, "Error");
            assert!(f.iter().all(|x| x.name != "Machine"));
        }

        #[test]
        fn too_small_and_wrong_magic() {
            assert_eq!(ElfParser.parse(b"\x7FELF")[0].name, "Error");
            assert_eq!(ElfParser.parse(&[0u8; 32])[0].name, "Error");
            assert!(ElfParser.matches(b"\x7FELF"));
            assert!(!ElfParser.matches(b"MZ"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(fields: &'a [ParsedField], name: &str) -> &'a ParsedField {
        fields
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("missing field {name}"))
    }

    #[test]
    fn unknown_data_is_not_parsed() {
        assert!(parse_auto(b"not a recognized format").is_none());
        assert!(parse_auto(&[]).is_none());
    }

    #[test]
    fn all_registered_formats_are_detected() {
        let cases: &[(&[u8], &str)] = &[
            (b"\x7FELF", "ELF Header"),
            (b"MZ", "PE Executable (Windows)"),
            (b"\xFE\xED\xFA\xCE", "Mach-O Executable (macOS/iOS)"),
            (b"\x89PNG\r\n\x1A\n", "PNG Image"),
            (b"\xFF\xD8\xFF", "JPEG Image"),
            (b"PK\x03\x04", "ZIP Archive"),
            (b"%PDF-", "PDF Document"),
            (b"\x1F\x8B", "GZIP Archive"),
            (b"BM", "BMP Image"),
            (b"RIFF\x00\x00\x00\x00WEBP", "WebP Image"),
            (b"SQLite format 3\0", "SQLite Database"),
        ];
        for (header, expected) in cases {
            assert_eq!(parse_auto(header).expect("detected").0, *expected);
        }
        let mut tar = vec![0; 264];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(parse_auto(&tar).unwrap().0, "TAR Archive");
    }

    #[test]
    fn truncated_headers_never_panic() {
        let all: &[&[u8]] = &[
            b"MZ",
            b"BM",
            b"\xFF\xD8\xFF",
            b"\x89PNG\r\n\x1A\n",
            b"PK\x03\x04",
            b"PK\x05\x06",
            b"\x1F\x8B",
            b"\xCA\xFE\xBA\xBE",
            b"\xFE\xED\xFA\xCE",
            b"SQLite format 3\0",
            b"%PDF-",
            b"\x7FELF",
        ];
        for sample in all {
            for cut in 0..=sample.len() {
                let _ = parse_auto(&sample[..cut]);
            }
        }
        let mut pe = vec![0; 64];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = parse_auto(&pe);
    }

    #[test]
    fn generic_view_for_unknown_data() {
        let (name, fields) = identify_and_parse(b"abcdefgh");
        assert_eq!(name, "Generic / Unknown Format");
        assert_eq!(fields[0].value, "61 62 63 64 65 66 67 68");
    }

    #[test]
    fn png_walks_chunks() {
        let mut png = b"\x89PNG\r\n\x1A\n".to_vec();
        png.extend(13u32.to_be_bytes());
        png.extend(b"IHDR");
        png.extend(640u32.to_be_bytes());
        png.extend(480u32.to_be_bytes());
        png.extend([8, 6, 0, 0, 0]);
        png.extend([0; 4]);
        png.extend(0u32.to_be_bytes());
        png.extend(b"IEND");
        png.extend([0; 4]);
        let (_, f) = parse_auto(&png).unwrap();
        assert_eq!(find(&f, "  Width").value, "640");
        assert_eq!(find(&f, "  Height").value, "480");
        assert_eq!(find(&f, "  Color type").value, "0x6 (RGBA)");
        assert_eq!(find(&f, "Chunk IEND").offset, 33);
    }

    #[test]
    fn pe_sections_and_machine() {
        let mut d = vec![0u8; 0x200];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C] = 0x80;
        let pe = 0x80;
        d[pe..pe + 4].copy_from_slice(b"PE\0\0");
        d[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        d[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        d[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        d[pe + 24..pe + 26].copy_from_slice(&0x20Bu16.to_le_bytes());
        let sec = pe + 24 + 0xF0;
        d[sec..sec + 5].copy_from_slice(b".text");
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        let (name, f) = parse_auto(&d).unwrap();
        assert_eq!(name, "PE Executable (Windows)");
        assert_eq!(find(&f, "Machine").value, "0x8664 (x86-64)");
        assert_eq!(find(&f, "Optional header magic").value, "0x20B (PE32+)");
        assert_eq!(find(&f, "  .text virtual address").value, "0x1000");
    }

    #[test]
    fn zip_lists_entries() {
        let mut z = b"PK\x03\x04".to_vec();
        z.extend([20, 0, 0, 0, 0, 0]);
        z.extend([0; 4]);
        z.extend(0xDEADBEEFu32.to_le_bytes());
        z.extend(5u32.to_le_bytes());
        z.extend(5u32.to_le_bytes());
        z.extend(5u16.to_le_bytes());
        z.extend(0u16.to_le_bytes());
        z.extend(b"a.txt");
        z.extend(b"hello");
        z.extend(b"PK\x05\x06");
        let (_, f) = parse_auto(&z).unwrap();
        let entry = f.iter().find(|x| x.name.starts_with("Entry 0")).unwrap();
        assert!(entry.name.contains("a.txt"));
        assert_eq!(entry.size, 30 + 5 + 5);
        assert_eq!(find(&f, "  Method").value, "0x0 (stored)");
        assert_eq!(find(&f, "  CRC-32").value, "0xDEADBEEF");
    }

    #[test]
    fn jpeg_reads_frame_size() {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xC0, 0, 17, 8];
        j.extend(100u16.to_be_bytes());
        j.extend(200u16.to_be_bytes());
        j.extend([3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let (_, f) = parse_auto(&j).unwrap();
        assert_eq!(find(&f, "  Height").value, "100");
        assert_eq!(find(&f, "  Width").value, "200");
    }

    #[test]
    fn sqlite_header_fields() {
        let mut d = vec![0u8; 100];
        d[..16].copy_from_slice(b"SQLite format 3\0");
        d[16..18].copy_from_slice(&4096u16.to_be_bytes());
        d[56..60].copy_from_slice(&1u32.to_be_bytes());
        let (_, f) = parse_auto(&d).unwrap();
        assert_eq!(find(&f, "Page size").value, "4096");
        assert_eq!(find(&f, "Text encoding").value, "0x1 (UTF-8)");
    }
}
