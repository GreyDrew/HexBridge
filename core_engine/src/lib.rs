//! HexBridge core: the `cxx` bridge that exposes the pure-Rust engine
//! (`hexbridge_engine`) to the Qt UI.

use capstone::prelude::*;
use hexbridge_engine::analysis::{self, PatchFormat};
use hexbridge_engine::document::{self, Document};
use hexbridge_engine::document::{BookmarkPos, Control};
use hexbridge_engine::jobs::{self, JobSpec};
use hexbridge_engine::{formats, machine, object, regex, rules, templates};

#[cxx::bridge(namespace = "hexbridge")]
mod ffi {
    struct FileMeta {
        path: String,
        size: u64,
        is_dirty: bool,
    }

    struct FieldInfo {
        name: String,
        offset: u64,
        size: u64,
        value: String,
        type_name: String,
    }

    struct RangeInfo {
        offset: u64,
        length: u64,
    }

    struct HashInfo {
        name: String,
        value: String,
    }

    struct StringInfo {
        offset: u64,
        byte_len: u64,
        text: String,
        kind: String,
        wide: bool,
    }

    struct CarveInfo {
        offset: u64,
        size: u64,
        kind: String,
        ext: String,
    }

    struct JobRow {
        a: u64,
        b: u64,
        s1: String,
        s2: String,
        s3: String,
        flag: bool,
    }

    struct BookmarkInfo {
        id: u64,
        offset: u64,
        length: u64,
    }

    struct NamedText {
        name: String,
        text: String,
    }

    struct RuleInfo {
        rule: String,
        string_id: String,
        offset: u64,
        length: u64,
    }

    struct InsnInfo {
        offset: u64,
        length: u64,
        bytes: String,
        text: String,
    }

    extern "Rust" {
        type HexEngine;
        type Job;

        /// Describe a problem with a regular expression, or return an empty string.
        fn regex_error(pattern: &str) -> String;

        fn job_progress(job: &Job) -> u32;
        fn job_is_finished(job: &Job) -> bool;
        fn job_was_cancelled(job: &Job) -> bool;
        fn job_cancel(job: &Job);
        fn job_error(job: &Job) -> String;
        /// The result rows; call once after the job has finished.
        fn job_take_rows(job: &Job) -> Vec<JobRow>;

        /// Assemble x86 / x86-64 source (see `machine::assemble`).
        fn assemble_code(text: &str, address: u64, is64: bool) -> Result<Vec<u8>>;
        /// Built-in binary templates.
        fn builtin_templates() -> Vec<NamedText>;

        fn new_engine() -> Box<HexEngine>;

        fn load_file(self: &mut HexEngine, path: &str) -> Result<FileMeta>;
        fn save_file(self: &mut HexEngine) -> Result<()>;

        fn file_size(self: &HexEngine) -> u64;
        fn is_dirty(self: &HexEngine) -> bool;
        fn file_path(self: &HexEngine) -> String;

        /// Bytes `[offset, offset + len)` including unsaved edits; shorter at EOF.
        fn read_slice(self: &HexEngine, offset: u64, len: usize) -> Vec<u8>;
        /// Offsets inside the range whose bytes come from unsaved edits.
        fn modified_offsets(self: &HexEngine, offset: u64, len: usize) -> Vec<u64>;

        fn write_byte(self: &mut HexEngine, offset: u64, value: u8) -> Result<()>;
        fn overwrite_bytes(self: &mut HexEngine, offset: u64, data: &[u8]) -> Result<()>;
        fn insert_bytes(self: &mut HexEngine, offset: u64, data: &[u8]) -> Result<()>;
        fn insert_fill(self: &mut HexEngine, offset: u64, count: u64, value: u8) -> Result<()>;
        fn delete_range(self: &mut HexEngine, offset: u64, len: u64) -> Result<()>;
        fn fill_range(self: &mut HexEngine, offset: u64, len: u64, value: u8) -> Result<()>;
        /// Replace `remove` bytes at `offset` with `data` as one undo step.
        fn replace_bytes(self: &mut HexEngine, offset: u64, remove: u64, data: &[u8])
            -> Result<()>;

        fn can_undo(self: &HexEngine) -> bool;
        fn can_redo(self: &HexEngine) -> bool;
        /// Returns the affected offset, or -1 if there was nothing to undo.
        fn undo(self: &mut HexEngine) -> i64;
        /// Returns the affected offset, or -1 if there was nothing to redo.
        fn redo(self: &mut HexEngine) -> i64;

        /// Search. `mask` is empty (exact) or one byte per pattern byte,
        /// where set bits must match.
        fn find_next(self: &HexEngine, pattern: &[u8], mask: &[u8], start_offset: u64) -> i64;
        fn find_prev(self: &HexEngine, pattern: &[u8], mask: &[u8], start_offset: u64) -> i64;
        fn find_all(self: &HexEngine, pattern: &[u8], mask: &[u8], limit: usize) -> Vec<u64>;
        fn replace_all(
            self: &mut HexEngine,
            pattern: &[u8],
            mask: &[u8],
            with: &[u8],
            limit: usize,
        ) -> Result<u64>;

        fn structure_name(self: &HexEngine) -> String;
        fn parse_structure(self: &HexEngine) -> Vec<FieldInfo>;

        fn entropy_blocks(self: &HexEngine, blocks: usize) -> Vec<f32>;
        fn histogram(self: &HexEngine, offset: u64, len: u64) -> Vec<u64>;
        fn hashes(self: &HexEngine, offset: u64, len: u64) -> Vec<HashInfo>;
        fn strings(self: &HexEngine, min_len: usize, wide: bool, limit: usize) -> Vec<StringInfo>;
        fn carve(self: &HexEngine, limit: usize) -> Vec<CarveInfo>;
        fn export_range(self: &HexEngine, path: &str, offset: u64, len: u64) -> Result<u64>;
        fn diff_with(self: &HexEngine, path: &str, max_ranges: usize) -> Result<Vec<RangeInfo>>;
        /// Write an "ips", "bps" or "json" patch that turns `baseline` into the
        /// current (possibly unsaved) contents. Returns the patch size.
        fn write_patch(
            self: &HexEngine,
            baseline: &str,
            out_path: &str,
            format: &str,
        ) -> Result<u64>;
        /// Lay a template over the file at `start`. A problem is reported as a
        /// final field named "Error".
        fn apply_template(self: &HexEngine, source: &str, start: u64) -> Vec<FieldInfo>;
        fn scan_rules(self: &HexEngine, source: &str) -> Result<Vec<RuleInfo>>;

        /// Start a background scan over a snapshot of the current contents.
        /// `kind` is one of hash, entropy, histogram, strings, carve, rules,
        /// compare, findall, regex, report (see `hexbridge_engine::jobs`).
        fn start_job(
            self: &HexEngine,
            kind: &str,
            text: &str,
            data: &[u8],
            mask: &[u8],
            a: u64,
            b: u64,
            flag: bool,
        ) -> Result<Box<Job>>;

        /// Replace the tracked bookmarks (ids chosen by the caller).
        fn set_bookmarks(self: &mut HexEngine, ids: &[u64], offsets: &[u64], lengths: &[u64]);
        /// Where the tracked bookmarks are now, after edits and undo/redo.
        fn bookmark_positions(self: &HexEngine) -> Vec<BookmarkInfo>;

        /// Regex search from `start` (empty result when nothing matches).
        fn regex_next(self: &HexEngine, pattern: &str, start: u64) -> Result<Vec<RangeInfo>>;
        fn regex_prev(self: &HexEngine, pattern: &str, start: u64) -> Result<Vec<RangeInfo>>;
        fn disassemble(
            self: &HexEngine,
            offset: u64,
            len: usize,
            is64: bool,
            address: u64,
        ) -> Vec<InsnInfo>;
    }
}

/// How many bytes from the start of the file are given to structure parsers.
const HEADER_WINDOW: usize = 64 * 1024;

pub struct HexEngine {
    doc: Document,
}

/// Local wrapper: cxx can only bridge types defined in this crate.
pub struct Job(jobs::Job);

fn offset_or_minus_one(offset: Option<u64>) -> i64 {
    offset.and_then(|o| i64::try_from(o).ok()).unwrap_or(-1)
}

impl HexEngine {
    fn new() -> Self {
        HexEngine {
            doc: Document::new(),
        }
    }

    fn load_file(&mut self, path: &str) -> Result<ffi::FileMeta, String> {
        self.doc.open(path)?;
        Ok(ffi::FileMeta {
            path: self.file_path(),
            size: self.file_size(),
            is_dirty: self.doc.is_dirty(),
        })
    }

    fn save_file(&mut self) -> Result<(), String> {
        self.doc.save()
    }

    fn file_size(&self) -> u64 {
        self.doc.buffer().total_size()
    }

    fn is_dirty(&self) -> bool {
        self.doc.is_dirty()
    }

    fn file_path(&self) -> String {
        self.doc
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn read_slice(&self, offset: u64, len: usize) -> Vec<u8> {
        self.doc.buffer().read_slice(offset, len)
    }

    fn modified_offsets(&self, offset: u64, len: usize) -> Vec<u64> {
        self.doc.buffer().modified_in_range(offset, len)
    }

    fn write_byte(&mut self, offset: u64, value: u8) -> Result<(), String> {
        self.doc.write_byte(offset, value).map(|_| ())
    }

    fn overwrite_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        self.doc.overwrite(offset, data).map(|_| ())
    }

    fn insert_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        self.doc.insert(offset, data).map(|_| ())
    }

    fn insert_fill(&mut self, offset: u64, count: u64, value: u8) -> Result<(), String> {
        self.doc.insert_fill(offset, count, value).map(|_| ())
    }

    fn delete_range(&mut self, offset: u64, len: u64) -> Result<(), String> {
        self.doc.delete(offset, len).map(|_| ())
    }

    fn fill_range(&mut self, offset: u64, len: u64, value: u8) -> Result<(), String> {
        self.doc.fill(offset, len, value).map(|_| ())
    }

    fn replace_bytes(&mut self, offset: u64, remove: u64, data: &[u8]) -> Result<(), String> {
        self.doc.replace(offset, remove, data).map(|_| ())
    }

    fn can_undo(&self) -> bool {
        self.doc.can_undo()
    }

    fn can_redo(&self) -> bool {
        self.doc.can_redo()
    }

    fn undo(&mut self) -> i64 {
        offset_or_minus_one(self.doc.undo())
    }

    fn redo(&mut self) -> i64 {
        offset_or_minus_one(self.doc.redo())
    }

    fn find_next(&self, pattern: &[u8], mask: &[u8], start_offset: u64) -> i64 {
        offset_or_minus_one(document::find_next_masked(
            self.doc.buffer(),
            pattern,
            mask,
            start_offset,
        ))
    }

    fn find_prev(&self, pattern: &[u8], mask: &[u8], start_offset: u64) -> i64 {
        offset_or_minus_one(document::find_prev_masked(
            self.doc.buffer(),
            pattern,
            mask,
            start_offset,
        ))
    }

    fn find_all(&self, pattern: &[u8], mask: &[u8], limit: usize) -> Vec<u64> {
        document::find_all(self.doc.buffer(), pattern, mask, limit)
    }

    fn replace_all(
        &mut self,
        pattern: &[u8],
        mask: &[u8],
        with: &[u8],
        limit: usize,
    ) -> Result<u64, String> {
        self.doc.replace_all(pattern, mask, with, limit)
    }

    fn header(&self) -> Vec<u8> {
        self.doc.buffer().read_slice(0, HEADER_WINDOW)
    }

    fn structure_name(&self) -> String {
        formats::identify_and_parse(&self.header()).0.to_string()
    }

    fn parse_structure(&self) -> Vec<ffi::FieldInfo> {
        let (_, mut fields) = formats::identify_and_parse(&self.header());
        fields.extend(object::object_fields(self.doc.buffer()));
        fields.into_iter().map(field_info).collect()
    }

    fn entropy_blocks(&self, blocks: usize) -> Vec<f32> {
        analysis::entropy_blocks(self.doc.buffer(), blocks)
    }

    fn histogram(&self, offset: u64, len: u64) -> Vec<u64> {
        analysis::histogram(self.doc.buffer(), offset, len)
    }

    fn hashes(&self, offset: u64, len: u64) -> Vec<ffi::HashInfo> {
        analysis::hash_range(self.doc.buffer(), offset, len)
            .into_iter()
            .map(|(name, value)| ffi::HashInfo {
                name: name.to_string(),
                value,
            })
            .collect()
    }

    fn strings(&self, min_len: usize, wide: bool, limit: usize) -> Vec<ffi::StringInfo> {
        analysis::extract_strings(self.doc.buffer(), min_len, wide, limit)
            .into_iter()
            .map(|h| ffi::StringInfo {
                offset: h.offset,
                byte_len: h.byte_len,
                text: h.text,
                kind: h.kind.to_string(),
                wide: h.wide,
            })
            .collect()
    }

    fn carve(&self, limit: usize) -> Vec<ffi::CarveInfo> {
        analysis::carve(self.doc.buffer(), limit)
            .into_iter()
            .map(|h| ffi::CarveInfo {
                offset: h.offset,
                size: h.size,
                kind: h.kind.to_string(),
                ext: h.ext.to_string(),
            })
            .collect()
    }

    fn export_range(&self, path: &str, offset: u64, len: u64) -> Result<u64, String> {
        self.doc.buffer().export_range(path, offset, len)
    }

    fn diff_with(&self, path: &str, max_ranges: usize) -> Result<Vec<ffi::RangeInfo>, String> {
        analysis::diff_with_file(self.doc.buffer(), path, max_ranges).map(|v| {
            v.into_iter()
                .map(|(offset, length)| ffi::RangeInfo { offset, length })
                .collect()
        })
    }

    fn start_job(
        &self,
        kind: &str,
        text: &str,
        data: &[u8],
        mask: &[u8],
        a: u64,
        b: u64,
        flag: bool,
    ) -> Result<Box<Job>, String> {
        let spec = JobSpec {
            kind: kind.to_string(),
            text: text.to_string(),
            data: data.to_vec(),
            mask: mask.to_vec(),
            a,
            b,
            flag,
        };
        jobs::Job::start(self.doc.buffer().snapshot(), spec).map(|job| Box::new(Job(job)))
    }

    fn set_bookmarks(&mut self, ids: &[u64], offsets: &[u64], lengths: &[u64]) {
        let list = ids
            .iter()
            .zip(offsets)
            .zip(lengths)
            .map(|((&id, &offset), &length)| BookmarkPos { id, offset, length })
            .collect();
        self.doc.set_bookmarks(list);
    }

    fn bookmark_positions(&self) -> Vec<ffi::BookmarkInfo> {
        self.doc
            .bookmarks()
            .iter()
            .map(|b| ffi::BookmarkInfo {
                id: b.id,
                offset: b.offset,
                length: b.length,
            })
            .collect()
    }

    fn regex_next(&self, pattern: &str, start: u64) -> Result<Vec<ffi::RangeInfo>, String> {
        let re = regex::compile(pattern)?;
        let found = regex::find_next(self.doc.buffer(), &re, start, &Control::new());
        if re.gave_up() {
            return Err(regex::GAVE_UP.to_string());
        }
        Ok(found
            .into_iter()
            .map(|(offset, length)| ffi::RangeInfo { offset, length })
            .collect())
    }

    fn regex_prev(&self, pattern: &str, start: u64) -> Result<Vec<ffi::RangeInfo>, String> {
        let re = regex::compile(pattern)?;
        let found = regex::find_prev(self.doc.buffer(), &re, start, &Control::new());
        if re.gave_up() {
            return Err(regex::GAVE_UP.to_string());
        }
        Ok(found
            .into_iter()
            .map(|(offset, length)| ffi::RangeInfo { offset, length })
            .collect())
    }

    fn write_patch(&self, baseline: &str, out_path: &str, format: &str) -> Result<u64, String> {
        let format = match format {
            "ips" => PatchFormat::Ips,
            "bps" => PatchFormat::Bps,
            "json" => PatchFormat::Json,
            other => return Err(format!("unknown patch format '{other}'")),
        };
        let bytes = analysis::create_patch(self.doc.buffer(), baseline, format)?;
        std::fs::write(out_path, &bytes).map_err(|e| format!("{out_path}: {e}"))?;
        Ok(bytes.len() as u64)
    }

    fn apply_template(&self, source: &str, start: u64) -> Vec<ffi::FieldInfo> {
        let (fields, error) = match templates::apply_template(self.doc.buffer(), source, start) {
            Ok(fields) => (fields, None),
            Err((fields, message)) => (fields, Some(message)),
        };
        let mut out: Vec<ffi::FieldInfo> = fields.into_iter().map(field_info).collect();
        if let Some(message) = error {
            out.push(ffi::FieldInfo {
                name: "Error".to_string(),
                offset: start,
                size: 0,
                value: message,
                type_name: "-".to_string(),
            });
        }
        out
    }

    fn scan_rules(&self, source: &str) -> Result<Vec<ffi::RuleInfo>, String> {
        Ok(rules::scan_rules(self.doc.buffer(), source)?
            .into_iter()
            .map(|h| ffi::RuleInfo {
                rule: h.rule,
                string_id: h.string_id,
                offset: h.offset,
                length: h.length,
            })
            .collect())
    }

    fn disassemble(&self, offset: u64, len: usize, is64: bool, address: u64) -> Vec<ffi::InsnInfo> {
        let code = self.doc.buffer().read_slice(offset, len.min(1 << 16));
        let mode = if is64 {
            arch::x86::ArchMode::Mode64
        } else {
            arch::x86::ArchMode::Mode32
        };
        let Ok(cs) = Capstone::new()
            .x86()
            .mode(mode)
            .syntax(arch::x86::ArchSyntax::Intel)
            .build()
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < code.len() && out.len() < 5000 {
            let decoded = cs.disasm_count(&code[pos..], address.wrapping_add(pos as u64), 1);
            // A byte Capstone cannot decode is shown as data, then decoding resumes.
            let (len, text) = match decoded.as_ref().ok().and_then(|all| all.iter().next()) {
                Some(i) => {
                    let text = format!(
                        "{} {}",
                        i.mnemonic().unwrap_or(""),
                        i.op_str().unwrap_or("")
                    );
                    (i.bytes().len(), text.trim_end().to_string())
                }
                None => (1, format!("db 0x{:02x}", code[pos])),
            };
            out.push(ffi::InsnInfo {
                offset: offset + pos as u64,
                length: len as u64,
                bytes: code[pos..pos + len]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                text,
            });
            pos += len;
        }
        out
    }
}

fn regex_error(pattern: &str) -> String {
    regex::compile(pattern).err().unwrap_or_default()
}

fn job_progress(job: &Job) -> u32 {
    job.0.progress()
}

fn job_is_finished(job: &Job) -> bool {
    job.0.is_finished()
}

fn job_was_cancelled(job: &Job) -> bool {
    job.0.was_cancelled()
}

fn job_cancel(job: &Job) {
    job.0.cancel();
}

fn job_error(job: &Job) -> String {
    job.0.error()
}

fn job_take_rows(job: &Job) -> Vec<ffi::JobRow> {
    job.0
        .take_rows()
        .into_iter()
        .map(|r| ffi::JobRow {
            a: r.a,
            b: r.b,
            s1: r.s1,
            s2: r.s2,
            s3: r.s3,
            flag: r.flag,
        })
        .collect()
}

fn field_info(f: formats::ParsedField) -> ffi::FieldInfo {
    ffi::FieldInfo {
        name: f.name,
        offset: f.offset,
        size: f.size as u64,
        value: f.value,
        type_name: f.type_name,
    }
}

fn assemble_code(text: &str, address: u64, is64: bool) -> Result<Vec<u8>, String> {
    machine::assemble(text, address, is64)
}

fn builtin_templates() -> Vec<ffi::NamedText> {
    templates::builtin_templates()
        .into_iter()
        .map(|(name, text)| ffi::NamedText {
            name: name.to_string(),
            text: text.to_string(),
        })
        .collect()
}

fn new_engine() -> Box<HexEngine> {
    Box::new(HexEngine::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexbridge_engine::test_util::TempFile;

    fn engine_for(t: &TempFile) -> HexEngine {
        let mut eng = HexEngine::new();
        eng.load_file(t.path_str()).unwrap();
        eng
    }

    #[test]
    fn open_edit_undo_save() {
        let t = TempFile::with_bytes("engine.bin", &[0x10, 0x20, 0x30, 0x40]);
        let mut eng = HexEngine::new();
        let meta = eng.load_file(t.path_str()).unwrap();
        assert_eq!(meta.size, 4);
        assert!(!meta.is_dirty);

        eng.write_byte(1, 0xAA).unwrap();
        assert!(eng.is_dirty() && eng.can_undo());
        assert_eq!(eng.modified_offsets(0, 4), vec![1]);
        assert_eq!(eng.undo(), 1);
        assert_eq!(eng.undo(), -1);
        assert!(!eng.is_dirty());
        assert_eq!(eng.redo(), 1);

        eng.write_byte(2, 0xBB).unwrap();
        eng.save_file().unwrap();
        assert!(!eng.is_dirty());
        assert_eq!(
            std::fs::read(t.path()).unwrap(),
            vec![0x10, 0xAA, 0xBB, 0x40]
        );
    }

    #[test]
    fn insert_delete_and_replace_change_the_size() {
        let t = TempFile::with_bytes("e.bin", &[1, 2, 3, 4]);
        let mut eng = engine_for(&t);
        eng.insert_bytes(2, &[9, 9]).unwrap();
        assert_eq!(eng.file_size(), 6);
        eng.delete_range(0, 1).unwrap();
        eng.insert_fill(0, 2, 0xFF).unwrap();
        eng.fill_range(2, 1, 0).unwrap();
        assert_eq!(eng.read_slice(0, 10), vec![0xFF, 0xFF, 0, 9, 9, 3, 4]);
        eng.replace_bytes(3, 2, &[7]).unwrap();
        assert_eq!(eng.read_slice(0, 10), vec![0xFF, 0xFF, 0, 7, 3, 4]);
        assert!(eng.delete_range(5, 5).is_err());
    }

    #[test]
    fn find_and_structure() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2;
        elf[5] = 1;
        let t = TempFile::with_bytes("e.bin", &elf);
        let eng = engine_for(&t);

        assert_eq!(eng.find_next(b"ELF", &[], 0), 1);
        assert_eq!(eng.find_next(b"ELF", &[], 2), -1);
        assert_eq!(eng.find_prev(b"ELF", &[], 63), 1);
        assert_eq!(eng.find_all(b"\0", &[], 100).len(), 64 - 6);
        assert_eq!(eng.structure_name(), "ELF Header");
        assert!(eng
            .parse_structure()
            .iter()
            .any(|f| f.name == "Class" && f.value == "2 (ELF64)"));
    }

    #[test]
    fn analysis_calls_return_data() {
        let mut data = b"hello there ".to_vec();
        data.extend(b"\x89PNG\r\n\x1A\n");
        data.extend(0u32.to_be_bytes());
        data.extend(b"IEND");
        data.extend([0; 4]);
        let t = TempFile::with_bytes("a.bin", &data);
        let mut eng = engine_for(&t);

        assert_eq!(
            eng.hashes(0, 3)
                .iter()
                .find(|h| h.name == "MD5")
                .unwrap()
                .value
                .len(),
            32
        );
        assert_eq!(eng.histogram(0, 4).iter().sum::<u64>(), 4);
        assert_eq!(eng.entropy_blocks(2).len(), 2);
        assert_eq!(eng.strings(4, false, 10)[0].text, "hello there ");
        let carved = eng.carve(10);
        assert_eq!((carved[0].offset, carved[0].ext.as_str()), (12, "png"));

        let out = t.dir().join("carved.png");
        assert_eq!(
            eng.export_range(out.to_str().unwrap(), 12, carved[0].size)
                .unwrap(),
            carved[0].size
        );
        assert_eq!(std::fs::read(&out).unwrap().len() as u64, carved[0].size);

        let other = TempFile::with_bytes("b.bin", &data);
        assert!(eng.diff_with(other.path_str(), 10).unwrap().is_empty());
        eng.write_byte(0, b'J').unwrap();
        let d = eng.diff_with(other.path_str(), 10).unwrap();
        assert_eq!((d[0].offset, d[0].length), (0, 1));
    }

    #[test]
    fn templates_rules_disassembly_and_patches() {
        let mut data = b"BM".to_vec();
        data.extend([0u8; 60]);
        data[2] = 62;
        data.extend([0x55, 0x48, 0x89, 0xE5, 0xC3]);
        let t = TempFile::with_bytes("m.bin", &data);
        let mut eng = engine_for(&t);

        let tpl = builtin_templates();
        let bmp = tpl.iter().find(|n| n.name == "BMP header").unwrap();
        let fields = eng.apply_template(&bmp.text, 0);
        assert_eq!(fields[0].value, "BM");
        assert_eq!(fields[1].value, "62");
        let broken = eng.apply_template("u32 a\nbogus\n", 0);
        assert_eq!(broken.last().unwrap().name, "Error");

        let hits = eng
            .scan_rules("rule r { strings: $a = \"BM\" condition: $a at_start }")
            .unwrap();
        assert_eq!((hits[0].string_id.as_str(), hits[0].offset), ("$a", 0));
        assert!(eng.scan_rules("rule").is_err());

        let insns = eng.disassemble(62, 5, true, 0x1000);
        let text: Vec<_> = insns.iter().map(|i| i.text.as_str()).collect();
        assert_eq!(text, ["push rbp", "mov rbp, rsp", "ret"]);
        assert_eq!(insns[1].bytes, "48 89 E5");
        assert_eq!(insns[1].offset, 63);
        assert_eq!(
            assemble_code("push rbp; ret", 0, true).unwrap(),
            vec![0x55, 0xC3]
        );

        eng.write_byte(0, b'X').unwrap();
        let out = t.dir().join("p.ips");
        let size = eng
            .write_patch(t.path_str(), out.to_str().unwrap(), "ips")
            .unwrap();
        assert_eq!(std::fs::read(&out).unwrap().len() as u64, size);
        assert!(eng
            .write_patch(t.path_str(), out.to_str().unwrap(), "zip")
            .is_err());
    }

    #[test]
    fn jobs_bookmarks_and_regex_through_the_bridge() {
        let t = TempFile::with_bytes("j.bin", b"abc 123 abc 4567");
        let mut eng = engine_for(&t);

        let job = eng
            .start_job("regex", "[0-9]+", &[], &[], 10, 0, false)
            .unwrap();
        while !job_is_finished(&job) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let rows = job_take_rows(&job);
        assert_eq!(
            rows.iter().map(|r| (r.a, r.b)).collect::<Vec<_>>(),
            vec![(4, 3), (12, 4)]
        );
        assert_eq!(job_error(&job), "");
        assert!(eng.start_job("bogus", "", &[], &[], 0, 0, false).is_ok());

        assert_eq!(regex_error("("), "missing closing parenthesis");
        assert_eq!(regex_error("a+"), "");
        assert_eq!(eng.regex_next("[0-9]+", 5).unwrap()[0].offset, 5);
        assert_eq!(eng.regex_prev("abc", 11).unwrap()[0].offset, 8);
        assert!(eng.regex_next("zzz", 0).unwrap().is_empty());
        assert!(eng.regex_next("(", 0).is_err());

        eng.set_bookmarks(&[7, 9], &[4, 12], &[3, 4]);
        eng.insert_bytes(0, b"xx").unwrap();
        let moved = eng.bookmark_positions();
        assert_eq!((moved[0].id, moved[0].offset, moved[1].offset), (7, 6, 14));
        eng.undo();
        assert_eq!(eng.bookmark_positions()[0].offset, 4);
    }

    #[test]
    fn replace_all_through_the_bridge() {
        let t = TempFile::with_bytes("r.bin", b"abcabc");
        let mut eng = engine_for(&t);
        assert_eq!(eng.replace_all(b"b", &[], b"XY", 10).unwrap(), 2);
        assert_eq!(eng.read_slice(0, 20), b"aXYcaXYc".to_vec());
    }
}
