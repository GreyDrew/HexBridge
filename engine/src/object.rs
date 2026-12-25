//! ELF sections and symbols, PE sections, imports and exports. Unlike the
//! header decoders in `formats`, these follow offsets anywhere in the file.

use crate::analysis::entropy_from_counts;
use crate::document::ChunkedBuffer;
use crate::formats::ParsedField;

const MAX_SECTIONS: u64 = 512;
const MAX_NAMES: u64 = 2000;
const ENTROPY_CAP: u64 = 64 << 20;

struct Reader<'a> {
    buf: &'a ChunkedBuffer,
    big: bool,
}

impl Reader<'_> {
    fn int(&self, off: u64, size: usize) -> Option<u64> {
        let b = self.buf.read_slice(off, size);
        if b.len() != size {
            return None;
        }
        let fold = |v: u64, x: &u8| (v << 8) | u64::from(*x);
        Some(if self.big {
            b.iter().fold(0, fold)
        } else {
            b.iter().rev().fold(0, fold)
        })
    }

    fn get(&self, off: u64, size: usize) -> u64 {
        self.int(off, size).unwrap_or(0)
    }

    fn cstr(&self, off: u64) -> String {
        let b = self.buf.read_slice(off, 256);
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }

    fn entropy(&self, off: u64, len: u64) -> f64 {
        let mut counts = [0u64; 256];
        let mut done = 0u64;
        let len = len.min(ENTROPY_CAP);
        while done < len {
            let chunk = self
                .buf
                .read_slice(off.saturating_add(done), (len - done).min(1 << 20) as usize);
            if chunk.is_empty() {
                break;
            }
            for &c in &chunk {
                counts[usize::from(c)] += 1;
            }
            done += chunk.len() as u64;
        }
        entropy_from_counts(&counts, done)
    }
}

fn field(name: String, offset: u64, size: u64, value: String, kind: &str) -> ParsedField {
    ParsedField::new(&name, offset, size as usize, value, kind)
}

fn truncated(out: &mut Vec<ParsedField>, what: &str, total: u64, shown: u64) {
    if total > shown {
        let value = format!("showing {shown} of {total}");
        out.push(field(format!("Note: {what}"), 0, 0, value, "-"));
    }
}

/// Sections, symbols, imports and exports of an ELF or PE file. Empty for
/// other files.
pub fn object_fields(buffer: &ChunkedBuffer) -> Vec<ParsedField> {
    let magic = buffer.read_slice(0, 6);
    if magic.starts_with(b"\x7fELF") && magic.len() == 6 {
        elf(
            &Reader {
                buf: buffer,
                big: magic[5] == 2,
            },
            magic[4] == 2,
        )
    } else if magic.starts_with(b"MZ") {
        pe(&Reader {
            buf: buffer,
            big: false,
        })
    } else {
        Vec::new()
    }
}

struct Section {
    name: u64,
    kind: u64,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u64,
    entsize: u64,
}

fn elf(r: &Reader, wide: bool) -> Vec<ParsedField> {
    let w = if wide { 8 } else { 4 };
    let pick = |a: u64, b: u64| if wide { a } else { b };
    let relocatable = r.get(16, 2) == 1;
    let entry = r.get(24, w);
    let shoff = r.get(pick(40, 32), w);
    let shentsize = r.get(pick(58, 46), 2);
    let shnum = r.get(pick(60, 48), 2);
    let shstrndx = r.get(pick(62, 50), 2);
    let mut out = Vec::new();
    if shoff == 0 || shentsize < pick(64, 40) {
        return out;
    }
    let mut sections = Vec::new();
    for i in 0..shnum.min(MAX_SECTIONS) {
        let h = shoff.saturating_add(i * shentsize);
        let at = |a: u64, b: u64, n: usize| r.get(h.saturating_add(pick(a, b)), n);
        sections.push(Section {
            name: at(0, 0, 4),
            kind: at(4, 4, 4),
            flags: at(8, 8, w),
            addr: at(16, 12, w),
            offset: at(24, 16, w),
            size: at(32, 20, w),
            link: at(40, 24, 4),
            entsize: at(56, 36, w),
        });
    }
    let names = sections.get(shstrndx as usize).map_or(0, |s| s.offset);
    for s in sections.iter().skip(1) {
        let name = r.cstr(names.saturating_add(s.name));
        let in_file = s.kind != 8; // SHT_NOBITS occupies no file space
        let size = if in_file { s.size } else { 0 };
        let value = format!(
            "address 0x{:X}, {} bytes, entropy {:.2}",
            s.addr,
            s.size,
            r.entropy(s.offset, size)
        );
        let code = in_file && s.flags & 0x4 != 0;
        let kind = if code { "code" } else { "section" };
        out.push(field(
            format!("Section {name}"),
            s.offset,
            size,
            value,
            kind,
        ));
    }
    truncated(&mut out, "sections", shnum, MAX_SECTIONS);

    // File position of a virtual address inside an executable section.
    let code_at = |addr: u64| {
        sections
            .iter()
            .find(|s| s.flags & 0x4 != 0 && addr >= s.addr && addr - s.addr < s.size)
            .map(|s| {
                (
                    s.offset.saturating_add(addr - s.addr),
                    s.size - (addr - s.addr),
                )
            })
    };
    if let Some((off, left)) = code_at(entry) {
        let value = format!("address 0x{entry:X}");
        out.push(field(
            "Entry point code".into(),
            off,
            left.min(512),
            value,
            "code",
        ));
    }

    for table in sections.iter().filter(|s| s.kind == 2 || s.kind == 11) {
        if table.entsize < pick(24, 16) {
            continue;
        }
        let strings = sections.get(table.link as usize).map_or(0, |s| s.offset);
        let count = table.size / table.entsize;
        for i in 1..count.min(MAX_NAMES) {
            let e = table.offset.saturating_add(i * table.entsize);
            let at = |a: u64, b: u64, n: usize| r.get(e.saturating_add(pick(a, b)), n);
            let name = r.cstr(strings.saturating_add(at(0, 0, 4)));
            if name.is_empty() {
                continue;
            }
            let value = at(8, 4, w);
            let size = at(16, 8, w);
            let is_func = at(4, 12, 1) & 0xF == 2;
            let section = sections.get(at(6, 14, 2) as usize);
            let target = match section {
                Some(s) if is_func && s.flags & 0x4 != 0 => {
                    let delta = if relocatable {
                        Some(value)
                    } else {
                        value.checked_sub(s.addr)
                    };
                    delta
                        .filter(|d| *d < s.size)
                        .map(|d| s.offset.saturating_add(d))
                }
                _ => None,
            };
            let text = format!("address 0x{value:X}, {size} bytes");
            let label = format!("Symbol {name}");
            out.push(match target {
                Some(off) => field(label, off, size, text, "code"),
                None => field(label, e, table.entsize, text, "symbol"),
            });
        }
        truncated(&mut out, "symbols", count, MAX_NAMES);
    }
    out
}

struct PeSection {
    vaddr: u64,
    vsize: u64,
    raw: u64,
    raw_size: u64,
}

fn pe(r: &Reader) -> Vec<ParsedField> {
    let mut out = Vec::new();
    let p = r.get(0x3C, 4);
    if r.int(p, 4) != Some(0x4550) {
        return out;
    }
    let count = r.get(p + 6, 2);
    let opt = p + 24;
    let opt_size = r.get(p + 20, 2);
    let plus = match r.get(opt, 2) {
        0x20B => true,
        0x10B => false,
        _ => return out,
    };
    let mut sections = Vec::new();
    for i in 0..count.min(MAX_SECTIONS) {
        let h = opt + opt_size + i * 40;
        let s = PeSection {
            vsize: r.get(h + 8, 4),
            vaddr: r.get(h + 12, 4),
            raw_size: r.get(h + 16, 4),
            raw: r.get(h + 20, 4),
        };
        let name = String::from_utf8_lossy(&r.buf.read_slice(h, 8))
            .trim_end_matches('\0')
            .to_string();
        let code = r.get(h + 36, 4) & 0x2000_0000 != 0;
        let value = format!(
            "RVA 0x{:X}, {} bytes, entropy {:.2}",
            s.vaddr,
            s.raw_size,
            r.entropy(s.raw, s.raw_size)
        );
        let kind = if code { "code" } else { "section" };
        out.push(field(
            format!("Section {name}"),
            s.raw,
            s.raw_size,
            value,
            kind,
        ));
        sections.push(s);
    }
    truncated(&mut out, "sections", count, MAX_SECTIONS);

    let file_at = |rva: u64| {
        sections
            .iter()
            .find(|s| rva >= s.vaddr && rva - s.vaddr < s.vsize.max(s.raw_size))
            .filter(|s| rva - s.vaddr < s.raw_size)
            .map(|s| s.raw + (rva - s.vaddr))
    };
    let entry = r.get(opt + 16, 4);
    if let Some(off) = file_at(entry).filter(|_| entry != 0) {
        let value = format!("RVA 0x{entry:X}");
        out.push(field("Entry point code".into(), off, 512, value, "code"));
    }

    let dirs = opt + if plus { 112 } else { 96 };
    let dir_count = r.get(dirs - 4, 4);

    if let Some(exp) = (dir_count > 0).then(|| file_at(r.get(dirs, 4))).flatten() {
        let total = r.get(exp + 24, 4);
        let funcs = file_at(r.get(exp + 28, 4));
        let names = file_at(r.get(exp + 32, 4));
        let ords = file_at(r.get(exp + 36, 4));
        if let (Some(funcs), Some(names), Some(ords)) = (funcs, names, ords) {
            for i in 0..total.min(MAX_NAMES) {
                let Some(name_at) = file_at(r.get(names + 4 * i, 4)) else {
                    continue;
                };
                let rva = r.get(funcs + 4 * r.get(ords + 2 * i, 2), 4);
                let label = format!("Export {}", r.cstr(name_at));
                let value = format!("RVA 0x{rva:X}");
                out.push(match file_at(rva) {
                    Some(off) => field(label, off, 1, value, "code"),
                    None => field(label, name_at, 1, value, "export"),
                });
            }
            truncated(&mut out, "exports", total, MAX_NAMES);
        }
    }

    if let Some(mut desc) = (dir_count > 1)
        .then(|| file_at(r.get(dirs + 8, 4)))
        .flatten()
    {
        let width: usize = if plus { 8 } else { 4 };
        let ordinal_bit = 1u64 << (width * 8 - 1);
        let mut shown = 0u64;
        for _ in 0..MAX_SECTIONS {
            let name_rva = r.get(desc + 12, 4);
            let Some(name_at) = file_at(name_rva).filter(|_| name_rva != 0) else {
                break;
            };
            let dll = r.cstr(name_at);
            let lookup = match r.get(desc, 4) {
                0 => r.get(desc + 16, 4),
                v => v,
            };
            if let Some(mut thunk) = file_at(lookup) {
                while shown < MAX_NAMES {
                    let v = r.get(thunk, width);
                    if v == 0 {
                        break;
                    }
                    let name = if v & ordinal_bit != 0 {
                        format!("#{}", v & 0xFFFF)
                    } else {
                        file_at(v).map_or_else(|| "?".to_string(), |o| r.cstr(o + 2))
                    };
                    let label = format!("Import {dll}!{name}");
                    out.push(field(label, thunk, width as u64, String::new(), "import"));
                    thunk += width as u64;
                    shown += 1;
                }
            }
            desc += 20;
        }
        if shown >= MAX_NAMES {
            let value = format!("stopped after {MAX_NAMES}");
            out.push(field("Note: imports".into(), 0, 0, value, "-"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn put(d: &mut [u8], off: usize, size: usize, v: u64) {
        d[off..off + size].copy_from_slice(&v.to_le_bytes()[..size]);
    }

    fn fields(data: &[u8]) -> Vec<ParsedField> {
        let t = TempFile::with_bytes("o.bin", data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        object_fields(&b)
    }

    #[test]
    fn elf_sections_and_entry_point() {
        let mut d = vec![0u8; 320];
        d[..6].copy_from_slice(b"\x7fELF\x02\x01");
        put(&mut d, 16, 2, 2);
        put(&mut d, 24, 8, 0x1000);
        put(&mut d, 40, 8, 128);
        put(&mut d, 58, 2, 64);
        put(&mut d, 60, 2, 3);
        put(&mut d, 62, 2, 2);
        d[64..81].copy_from_slice(b"\0.text\0.shstrtab\0");
        d[96..100].copy_from_slice(&[0x55, 0x48, 0x89, 0xC3]);
        for (at, name, kind, flags, addr, off, size) in
            [(192, 1, 1, 6, 0x1000, 96, 4), (256, 7, 3, 0, 0, 64, 17)]
        {
            put(&mut d, at, 4, name);
            put(&mut d, at + 4, 4, kind);
            put(&mut d, at + 8, 8, flags);
            put(&mut d, at + 16, 8, addr);
            put(&mut d, at + 24, 8, off);
            put(&mut d, at + 32, 8, size);
        }
        let f = fields(&d);
        let text = f.iter().find(|f| f.name == "Section .text").unwrap();
        assert_eq!(
            (text.offset, text.size, text.type_name.as_str()),
            (96, 4, "code")
        );
        let entry = f.iter().find(|f| f.name == "Entry point code").unwrap();
        assert_eq!(entry.offset, 96);
    }

    #[test]
    fn pe_imports() {
        let mut d = vec![0u8; 0x400];
        d[..2].copy_from_slice(b"MZ");
        put(&mut d, 0x3C, 4, 0x40);
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        put(&mut d, 0x46, 2, 1);
        put(&mut d, 0x54, 2, 0xF0);
        put(&mut d, 0x58, 2, 0x20B);
        put(&mut d, 0x58 + 108, 4, 16);
        put(&mut d, 0x58 + 120, 4, 0x1000);
        let h = 0x58 + 0xF0;
        d[h..h + 6].copy_from_slice(b".idata");
        put(&mut d, h + 8, 4, 0x200);
        put(&mut d, h + 12, 4, 0x1000);
        put(&mut d, h + 16, 4, 0x200);
        put(&mut d, h + 20, 4, 0x200);
        put(&mut d, 0x200, 4, 0x1040);
        put(&mut d, 0x20C, 4, 0x1060);
        put(&mut d, 0x240, 8, 0x1080);
        d[0x260..0x26C].copy_from_slice(b"KERNEL32.dll");
        d[0x282..0x28D].copy_from_slice(b"ExitProcess");
        let f = fields(&d);
        assert!(f
            .iter()
            .any(|f| f.name == "Import KERNEL32.dll!ExitProcess"));
    }

    #[test]
    fn damaged_files_do_not_panic() {
        assert!(fields(b"MZ").is_empty());
        let mut d = vec![0xFFu8; 128];
        d[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let _ = fields(&d);
    }
}
