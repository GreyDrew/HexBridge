//! Piece-table document: a file-backed byte sequence with insert, delete and
//! overwrite, undo/redo (kept across saves), streaming save, bookmark tracking
//! and byte-pattern search.
//!
//! The original file is never loaded into memory. The document is a list of
//! pieces that point into open file handles, into an append-only buffer of
//! edited bytes, or at a run of one repeated byte. Memory use grows with the
//! amount of new data typed or pasted, not with the file size.
//!
//! A [`ChunkedBuffer`] is cheap to [`snapshot`](ChunkedBuffer::snapshot) and the
//! snapshot is `Send`, so long scans can run on a worker thread while the
//! document keeps being edited.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

const SAVE_CHUNK: usize = 1 << 20;
const SEARCH_CHUNK: usize = 1 << 20;
const MAX_PATTERN: usize = 1 << 20;
const MAX_HISTORY: usize = 100_000;

/// Upper bound for a single `read_slice` call.
pub const MAX_READ: usize = 64 << 20;

/// Progress and cancellation shared between a worker and the UI thread.
#[derive(Default)]
pub struct Control {
    cancel: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
}

impl Control {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn report(&self, done: u64, total: u64) {
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    /// Progress in thousandths (0 to 1000).
    pub fn permille(&self) -> u32 {
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 {
            return 0;
        }
        let done = self.done.load(Ordering::Relaxed).min(total);
        (u128::from(done) * 1000 / u128::from(total)) as u32
    }
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match read_at(file, &mut buf[done..], offset + done as u64) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    File(u32),
    Added,
    Fill(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    src: Src,
    start: u64,
    len: u64,
    epoch: u32,
}

impl Piece {
    fn tail(self, tail_len: u64) -> Piece {
        let start = match self.src {
            Src::Fill(_) => 0,
            _ => self.start + self.len - tail_len,
        };
        Piece {
            start,
            len: tail_len,
            ..self
        }
    }
}

fn push_piece(list: &mut Vec<Piece>, p: Piece) {
    if p.len == 0 {
        return;
    }
    if let Some(last) = list.last_mut() {
        let same = last.src == p.src && last.epoch == p.epoch;
        let contiguous = matches!(p.src, Src::Fill(_)) || last.start + last.len == p.start;
        if same && contiguous {
            last.len += p.len;
            return;
        }
    }
    list.push(p);
}

/// A tracked byte range (a bookmark) that follows edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BookmarkPos {
    pub id: u64,
    pub offset: u64,
    pub length: u64,
}

/// One reversible change of the piece list and of the bookmarks.
#[derive(Clone, Debug)]
struct Edit {
    lo: usize,
    old: Vec<Piece>,
    new: Vec<Piece>,
    old_len: u64,
    new_len: u64,
    offset: u64,
    bm_before: Vec<BookmarkPos>,
    bm_after: Vec<BookmarkPos>,
}

fn shift_bookmarks(list: &mut Vec<BookmarkPos>, at: u64, removed: u64, inserted: u64) {
    if removed == inserted {
        return;
    }
    list.retain_mut(|b| {
        let (s, e) = (b.offset, b.offset + b.length);
        let (new_s, new_e) = if removed == 0 {
            (
                if s >= at { s + inserted } else { s },
                if e > at { e + inserted } else { e },
            )
        } else {
            let end = at + removed;
            let map = |x: u64| {
                if x <= at {
                    x
                } else if x >= end {
                    x - removed + inserted
                } else {
                    at
                }
            };
            (map(s), map(e))
        };
        if new_e <= new_s {
            return false;
        }
        b.offset = new_s;
        b.length = new_e - new_s;
        true
    });
}

fn io_err(context: &str, e: io::Error) -> String {
    format!("{context}: {e}")
}

pub struct ChunkedBuffer {
    path: Option<PathBuf>,
    sources: Vec<Arc<File>>,
    base_len: u64,
    mtime: Option<SystemTime>,
    pieces: Vec<Piece>,
    added: Arc<Vec<u8>>,
    len: u64,
    epoch: u32,
    history_invalid: bool,
}

impl Default for ChunkedBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedBuffer {
    pub fn new() -> Self {
        ChunkedBuffer {
            path: None,
            sources: Vec::new(),
            base_len: 0,
            mtime: None,
            pieces: Vec::new(),
            added: Arc::new(Vec::new()),
            len: 0,
            epoch: 0,
            history_invalid: false,
        }
    }

    /// A cheap, independent copy for worker threads: pieces and file handles
    /// are shared, the edited bytes are copied on the next edit only.
    pub fn snapshot(&self) -> ChunkedBuffer {
        ChunkedBuffer {
            path: self.path.clone(),
            sources: self.sources.clone(),
            base_len: self.base_len,
            mtime: self.mtime,
            pieces: self.pieces.clone(),
            added: Arc::clone(&self.added),
            len: self.len,
            epoch: self.epoch,
            history_invalid: false,
        }
    }

    /// Open `path`, replacing any previously loaded file. On error the buffer
    /// is left untouched. Symlinks are resolved so that saving updates the
    /// link target instead of replacing the link.
    pub fn open(&mut self, path: &str) -> Result<(), String> {
        let mut resolved = PathBuf::from(path);
        let link_meta =
            fs::symlink_metadata(&resolved).map_err(|e| io_err("Cannot open file", e))?;
        if link_meta.file_type().is_symlink() {
            resolved =
                fs::canonicalize(&resolved).map_err(|e| io_err("Cannot resolve symlink", e))?;
        }
        let meta = fs::metadata(&resolved).map_err(|e| io_err("Cannot open file", e))?;
        if !meta.is_file() {
            return Err("Path is not a regular file".to_string());
        }
        let file = File::open(&resolved).map_err(|e| io_err("Cannot open file", e))?;

        self.path = Some(resolved);
        self.sources = vec![Arc::new(file)];
        self.mtime = meta.modified().ok();
        self.reset_to_source(0, meta.len());
        Ok(())
    }

    fn reset_to_source(&mut self, index: u32, len: u64) {
        self.base_len = len;
        self.len = len;
        self.added = Arc::new(Vec::new());
        self.epoch = 0;
        self.pieces.clear();
        if len > 0 {
            self.pieces.push(Piece {
                src: Src::File(index),
                start: 0,
                len,
                epoch: 0,
            });
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn total_size(&self) -> u64 {
        self.len
    }

    fn append_piece(&self, out: &mut Vec<u8>, p: &Piece, skip: u64, n: usize) {
        match p.src {
            Src::File(i) => {
                let at = out.len();
                out.resize(at + n, 0);
                if let Some(file) = self.sources.get(i as usize) {
                    let _ = read_exact_at(file, &mut out[at..], p.start + skip);
                }
            }
            Src::Added => {
                let from = (p.start + skip) as usize;
                out.extend_from_slice(&self.added[from..from + n]);
            }
            Src::Fill(b) => out.resize(out.len() + n, b),
        }
    }

    /// The current value at `offset`, including edits.
    pub fn byte(&self, offset: u64) -> Option<u8> {
        self.read_slice(offset, 1).first().copied()
    }

    /// Read up to `len` bytes starting at `offset`, including edits. The
    /// result is shorter than `len` only at the end of the data.
    pub fn read_slice(&self, offset: u64, len: usize) -> Vec<u8> {
        if len == 0 || offset >= self.len {
            return Vec::new();
        }
        let want = (len.min(MAX_READ) as u64).min(self.len - offset) as usize;
        let mut out = Vec::with_capacity(want);
        let mut pos = 0u64;
        for p in &self.pieces {
            if out.len() >= want {
                break;
            }
            let end = pos + p.len;
            let cur = offset + out.len() as u64;
            if end > cur {
                let skip = cur.saturating_sub(pos);
                let n = (p.len - skip).min((want - out.len()) as u64) as usize;
                self.append_piece(&mut out, p, skip, n);
            }
            pos = end;
        }
        out
    }

    /// Offsets inside `[offset, offset + len)` whose bytes were edited since the
    /// last save.
    pub fn modified_in_range(&self, offset: u64, len: usize) -> Vec<u64> {
        let end = offset
            .saturating_add(len.min(MAX_READ) as u64)
            .min(self.len);
        let mut out = Vec::new();
        let mut pos = 0u64;
        for p in &self.pieces {
            let piece_end = pos + p.len;
            if pos >= end {
                break;
            }
            let edited = !matches!(p.src, Src::File(_)) && p.epoch == self.epoch;
            if piece_end > offset && edited {
                out.extend(pos.max(offset)..piece_end.min(end));
            }
            pos = piece_end;
        }
        out
    }

    fn add_bytes(&mut self, data: &[u8]) -> Piece {
        let added = Arc::make_mut(&mut self.added);
        let start = added.len() as u64;
        added.extend_from_slice(data);
        Piece {
            src: Src::Added,
            start,
            len: data.len() as u64,
            epoch: self.epoch,
        }
    }

    fn fill_piece(&self, value: u8, count: u64) -> Piece {
        Piece {
            src: Src::Fill(value),
            start: 0,
            len: count,
            epoch: self.epoch,
        }
    }

    /// Replace the logical range `[start, end)` with `insert`.
    fn replace(&mut self, start: u64, end: u64, insert: Vec<Piece>) -> Edit {
        let n = self.pieces.len();
        let mut pos = 0u64;
        let mut i = 0;
        while i < n && pos + self.pieces[i].len <= start {
            pos += self.pieces[i].len;
            i += 1;
        }
        let first = i;

        let mut left_rem = None;
        let mut j = i;
        let mut jpos = pos;
        if i < n && start > pos {
            let p = self.pieces[i];
            left_rem = Some(Piece {
                len: start - pos,
                ..p
            });
            j = i + 1;
            jpos = pos + p.len;
        }
        while j < n && jpos < end {
            jpos += self.pieces[j].len;
            j += 1;
        }
        let right_rem = if j > first && jpos > end {
            Some(self.pieces[j - 1].tail(jpos - end))
        } else {
            None
        };

        let lo = first.saturating_sub(1);
        let hi = (j + 1).min(n);
        let ins_len: u64 = insert.iter().map(|p| p.len).sum();

        let mut window = Vec::new();
        let parts = self.pieces[lo..first]
            .iter()
            .copied()
            .chain(left_rem)
            .chain(insert)
            .chain(right_rem)
            .chain(self.pieces[j..hi].iter().copied());
        for p in parts {
            push_piece(&mut window, p);
        }

        let edit = Edit {
            lo,
            old: self.pieces[lo..hi].to_vec(),
            new: window,
            old_len: self.len,
            new_len: self.len - (end - start) + ins_len,
            offset: start,
            bm_before: Vec::new(),
            bm_after: Vec::new(),
        };
        self.apply_redo(&edit);
        edit
    }

    fn apply_undo(&mut self, e: &Edit) {
        drop(
            self.pieces
                .splice(e.lo..e.lo + e.new.len(), e.old.iter().copied()),
        );
        self.len = e.old_len;
    }

    fn apply_redo(&mut self, e: &Edit) {
        drop(
            self.pieces
                .splice(e.lo..e.lo + e.old.len(), e.new.iter().copied()),
        );
        self.len = e.new_len;
    }

    /// True once if the last save had to re-point the document at a new file,
    /// which makes the undo history unusable.
    fn take_history_invalid(&mut self) -> bool {
        std::mem::take(&mut self.history_invalid)
    }

    /// Write the whole document to disk (streamed through a temporary file
    /// next to the original, then renamed over it). Refuses to run if the
    /// file was changed on disk by someone else since it was opened.
    pub fn save(&mut self) -> Result<(), String> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| "No file loaded".to_string())?;

        let src_meta = fs::metadata(&path).map_err(|e| io_err("Cannot stat file", e))?;
        if src_meta.len() != self.base_len || src_meta.modified().ok() != self.mtime {
            return Err(
                "The file was modified on disk by another program; refusing to overwrite it"
                    .to_string(),
            );
        }

        let (tmp_path, tmp) = create_temp(&path)?;
        if let Err(e) = self.write_patched_copy(tmp, &src_meta) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        if fs::rename(&tmp_path, &path).is_err() {
            return self.save_by_switching(&tmp_path, &path);
        }
        let meta = fs::metadata(&path).map_err(|e| io_err("Cannot stat file", e))?;
        self.base_len = meta.len();
        self.mtime = meta.modified().ok();
        self.epoch += 1;
        Ok(())
    }

    /// Fallback for systems that refuse to replace a file we still hold open:
    /// continue from the new copy, release the old file, and rename again.
    fn save_by_switching(&mut self, tmp_path: &Path, path: &Path) -> Result<(), String> {
        let copy = File::open(tmp_path).map_err(|e| io_err("Cannot reopen the saved copy", e))?;
        let len = copy
            .metadata()
            .map_err(|e| io_err("Cannot stat the saved copy", e))?
            .len();
        self.sources = vec![Arc::new(copy)];
        self.reset_to_source(0, len);
        self.history_invalid = true;
        if let Err(e) = fs::rename(tmp_path, path) {
            return Err(io_err(
                "Cannot replace file (your edits are kept in memory)",
                e,
            ));
        }
        let meta = fs::metadata(path).map_err(|e| io_err("Cannot stat file", e))?;
        self.base_len = meta.len();
        self.mtime = meta.modified().ok();
        Ok(())
    }

    fn write_patched_copy(&self, mut tmp: File, src_meta: &fs::Metadata) -> Result<(), String> {
        let mut buf = vec![0u8; SAVE_CHUNK];

        for p in &self.pieces {
            let mut done = 0u64;
            while done < p.len {
                let n = (p.len - done).min(SAVE_CHUNK as u64) as usize;
                match p.src {
                    Src::File(i) => {
                        let file = self
                            .sources
                            .get(i as usize)
                            .ok_or_else(|| "Internal error: missing source file".to_string())?;
                        read_exact_at(file, &mut buf[..n], p.start + done)
                            .map_err(|e| io_err("Read failed while saving", e))?;
                    }
                    Src::Added => {
                        let from = (p.start + done) as usize;
                        buf[..n].copy_from_slice(&self.added[from..from + n]);
                    }
                    Src::Fill(b) => buf[..n].fill(b),
                }
                tmp.write_all(&buf[..n])
                    .map_err(|e| io_err("Write failed while saving", e))?;
                done += n as u64;
            }
        }

        tmp.set_permissions(src_meta.permissions())
            .map_err(|e| io_err("Cannot copy file permissions", e))?;
        tmp.sync_all()
            .map_err(|e| io_err("Cannot flush temp file", e))?;
        Ok(())
    }

    /// Write `[offset, offset + len)` (clamped to the data) to a new file.
    pub fn export_range(&self, path: &str, offset: u64, len: u64) -> Result<u64, String> {
        // Creating the file truncates it, which would destroy the bytes being read.
        if let Some(open) = &self.path {
            if same_file(open, Path::new(path)) {
                return Err("Cannot export over the open file; use Save instead".to_string());
            }
        }
        let mut out = File::create(path).map_err(|e| io_err("Cannot create file", e))?;
        let end = offset.saturating_add(len).min(self.len);
        let mut pos = offset;
        while pos < end {
            let n = (end - pos).min(SAVE_CHUNK as u64) as usize;
            let chunk = self.read_slice(pos, n);
            if chunk.is_empty() {
                break;
            }
            out.write_all(&chunk)
                .map_err(|e| io_err("Write failed", e))?;
            pos += chunk.len() as u64;
        }
        out.sync_all().map_err(|e| io_err("Cannot flush file", e))?;
        Ok(pos.saturating_sub(offset))
    }
}

/// Create a new, uniquely named temporary file next to `path`. An existing
/// file or symlink is never opened or overwritten.
fn create_temp(path: &Path) -> Result<(PathBuf, File), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let stem = path.file_name().unwrap_or_default();
    loop {
        let mut name = stem.to_os_string();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".{}.{n}.hexbridge.tmp", std::process::id()));
        let candidate = path.with_file_name(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err("Cannot create temp file", e)),
        }
    }
}

/// True when both paths name the same existing file.
#[cfg(unix)]
pub fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

/// True when both paths name the same existing file.
#[cfg(not(unix))]
pub fn same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

/// A document: a [`ChunkedBuffer`] plus undo/redo history and tracked bookmarks.
#[derive(Default)]
pub struct Document {
    buffer: ChunkedBuffer,
    undo_stack: Vec<Edit>,
    redo_stack: Vec<Edit>,
    saved_depth: Option<usize>,
    bookmarks: Vec<BookmarkPos>,
}

impl Document {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffer(&self) -> &ChunkedBuffer {
        &self.buffer
    }

    pub fn path(&self) -> Option<&Path> {
        self.buffer.path()
    }

    pub fn is_dirty(&self) -> bool {
        self.saved_depth != Some(self.undo_stack.len())
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Open a file. On failure the current document is left untouched.
    pub fn open(&mut self, path: &str) -> Result<(), String> {
        self.buffer.open(path)?;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.saved_depth = Some(0);
        self.bookmarks.clear();
        Ok(())
    }

    /// Save to disk. The undo history stays valid, so edits made before a save
    /// can still be undone afterwards (the document then becomes dirty again).
    pub fn save(&mut self) -> Result<(), String> {
        let result = self.buffer.save();
        if self.buffer.take_history_invalid() {
            self.undo_stack.clear();
            self.redo_stack.clear();
            self.saved_depth = None;
        }
        result?;
        self.saved_depth = Some(self.undo_stack.len());
        Ok(())
    }

    /// Replace the tracked bookmarks (the caller assigns unique ids).
    pub fn set_bookmarks(&mut self, list: Vec<BookmarkPos>) {
        self.bookmarks = list;
    }

    /// Current positions of the tracked bookmarks, after all edits.
    pub fn bookmarks(&self) -> &[BookmarkPos] {
        &self.bookmarks
    }

    fn push_edit(&mut self, mut edit: Edit, before: Vec<BookmarkPos>, removed: u64, inserted: u64) {
        shift_bookmarks(&mut self.bookmarks, edit.offset, removed, inserted);
        edit.bm_before = before;
        edit.bm_after = self.bookmarks.clone();
        self.redo_stack.clear();
        if self.saved_depth.is_some_and(|s| s > self.undo_stack.len()) {
            self.saved_depth = None;
        }
        self.undo_stack.push(edit);
        if self.undo_stack.len() > MAX_HISTORY {
            self.undo_stack.remove(0);
            self.saved_depth = self.saved_depth.and_then(|s| s.checked_sub(1));
        }
    }

    fn check_range(&self, offset: u64, len: u64) -> Result<(), String> {
        match offset.checked_add(len) {
            Some(end) if end <= self.buffer.total_size() => Ok(()),
            _ => Err(format!(
                "Range 0x{offset:X}+{len} is outside the data (size {})",
                self.buffer.total_size()
            )),
        }
    }

    /// Replace `remove` bytes at `offset` with `data` (a single undo step).
    pub fn replace(&mut self, offset: u64, remove: u64, data: &[u8]) -> Result<bool, String> {
        self.check_range(offset, remove)?;
        if remove == 0 && data.is_empty() {
            return Ok(false);
        }
        if remove == data.len() as u64 && self.buffer.read_slice(offset, data.len()) == data {
            return Ok(false);
        }
        let before = self.bookmarks.clone();
        let piece = self.buffer.add_bytes(data);
        let edit = self.buffer.replace(offset, offset + remove, vec![piece]);
        self.push_edit(edit, before, remove, data.len() as u64);
        Ok(true)
    }

    /// Overwrite one byte. Returns `false` when the value is unchanged.
    pub fn write_byte(&mut self, offset: u64, value: u8) -> Result<bool, String> {
        self.replace(offset, 1, &[value])
    }

    /// Overwrite `data.len()` bytes at `offset`.
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) -> Result<bool, String> {
        self.replace(offset, data.len() as u64, data)
    }

    /// Insert `data` before `offset` (`offset == size` appends).
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<bool, String> {
        self.replace(offset, 0, data)
    }

    /// Insert `count` copies of `value` before `offset`.
    pub fn insert_fill(&mut self, offset: u64, count: u64, value: u8) -> Result<bool, String> {
        self.fill_range(offset, 0, count, value)
    }

    /// Delete `len` bytes at `offset`.
    pub fn delete(&mut self, offset: u64, len: u64) -> Result<bool, String> {
        self.replace(offset, len, &[])
    }

    /// Overwrite `len` bytes at `offset` with `value`.
    pub fn fill(&mut self, offset: u64, len: u64, value: u8) -> Result<bool, String> {
        self.fill_range(offset, len, len, value)
    }

    fn fill_range(
        &mut self,
        offset: u64,
        remove: u64,
        count: u64,
        value: u8,
    ) -> Result<bool, String> {
        self.check_range(offset, remove)?;
        if count == 0 && remove == 0 {
            return Ok(false);
        }
        let before = self.bookmarks.clone();
        let piece = self.buffer.fill_piece(value, count);
        let edit = self.buffer.replace(offset, offset + remove, vec![piece]);
        self.push_edit(edit, before, remove, count);
        Ok(true)
    }

    /// Replace every match of the pattern (see [`find_next_masked`]).
    /// Returns the number of replacements.
    pub fn replace_all(
        &mut self,
        pattern: &[u8],
        mask: &[u8],
        with: &[u8],
        limit: usize,
    ) -> Result<u64, String> {
        let mut pos = 0u64;
        let mut count = 0u64;
        while (count as usize) < limit {
            let Some(m) = find_next_masked(&self.buffer, pattern, mask, pos) else {
                break;
            };
            self.replace(m, pattern.len() as u64, with)?;
            pos = m + with.len() as u64;
            count += 1;
        }
        Ok(count)
    }

    /// Undo the last edit; returns the offset where it happened.
    pub fn undo(&mut self) -> Option<u64> {
        let edit = self.undo_stack.pop()?;
        self.buffer.apply_undo(&edit);
        self.bookmarks = edit.bm_before.clone();
        let offset = edit.offset;
        self.redo_stack.push(edit);
        Some(offset)
    }

    /// Redo the last undone edit; returns the offset where it happens.
    pub fn redo(&mut self) -> Option<u64> {
        let edit = self.redo_stack.pop()?;
        self.buffer.apply_redo(&edit);
        self.bookmarks = edit.bm_after.clone();
        let offset = edit.offset;
        self.undo_stack.push(edit);
        Some(offset)
    }
}

fn matches_at(window: &[u8], pattern: &[u8], mask: &[u8]) -> bool {
    if mask.is_empty() {
        window == pattern
    } else {
        window
            .iter()
            .zip(pattern)
            .zip(mask)
            .all(|((a, b), m)| (a ^ b) & m == 0)
    }
}

fn pattern_ok(buffer: &ChunkedBuffer, pattern: &[u8], mask: &[u8]) -> bool {
    let plen = pattern.len();
    plen != 0
        && plen <= MAX_PATTERN
        && plen as u64 <= buffer.total_size()
        && (mask.is_empty() || mask.len() == plen)
}

/// First match whose start offset is `>= start`.
pub fn find_next(buffer: &ChunkedBuffer, pattern: &[u8], start: u64) -> Option<u64> {
    find_next_masked(buffer, pattern, &[], start)
}

/// Last match whose start offset is `<= start`.
pub fn find_prev(buffer: &ChunkedBuffer, pattern: &[u8], start: u64) -> Option<u64> {
    find_prev_masked(buffer, pattern, &[], start)
}

/// Like [`find_next`]; `mask` has one byte per pattern byte and a bit set to 1
/// means "this bit must match" (so `0x00` is a full wildcard). An empty mask
/// means an exact match.
pub fn find_next_masked(
    buffer: &ChunkedBuffer,
    pattern: &[u8],
    mask: &[u8],
    start: u64,
) -> Option<u64> {
    scan_forward(buffer, pattern, mask, start, SEARCH_CHUNK)
}

pub fn find_prev_masked(
    buffer: &ChunkedBuffer,
    pattern: &[u8],
    mask: &[u8],
    start: u64,
) -> Option<u64> {
    scan_backward(buffer, pattern, mask, start, SEARCH_CHUNK)
}

/// Start offsets of up to `limit` matches, ascending.
pub fn find_all(buffer: &ChunkedBuffer, pattern: &[u8], mask: &[u8], limit: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let mut pos = 0u64;
    while out.len() < limit {
        match find_next_masked(buffer, pattern, mask, pos) {
            Some(m) => {
                out.push(m);
                pos = m + 1;
            }
            None => break,
        }
    }
    out
}

/// Like [`find_all`], reporting progress and stopping early when `ctl` is cancelled.
pub fn find_all_ctl(
    buffer: &ChunkedBuffer,
    pattern: &[u8],
    mask: &[u8],
    limit: usize,
    ctl: &Control,
) -> Vec<u64> {
    let mut out = Vec::new();
    if !pattern_ok(buffer, pattern, mask) {
        return out;
    }
    let total = buffer.total_size();
    let plen = pattern.len();
    let want = SEARCH_CHUNK + plen - 1;
    let mut pos = 0u64;
    while pos < total && out.len() < limit && !ctl.cancelled() {
        let window = buffer.read_slice(pos, want);
        if window.len() < plen {
            break;
        }
        let last = if window.len() < want {
            window.len() - plen + 1
        } else {
            SEARCH_CHUNK
        };
        for i in 0..last {
            if matches_at(&window[i..i + plen], pattern, mask) {
                out.push(pos + i as u64);
                if out.len() >= limit {
                    return out;
                }
            }
        }
        if window.len() < want {
            break;
        }
        pos += SEARCH_CHUNK as u64;
        ctl.report(pos, total);
    }
    out
}

fn scan_forward(
    buffer: &ChunkedBuffer,
    pattern: &[u8],
    mask: &[u8],
    start: u64,
    chunk: usize,
) -> Option<u64> {
    if !pattern_ok(buffer, pattern, mask) {
        return None;
    }
    let total = buffer.total_size();
    let plen = pattern.len();
    if start > total - plen as u64 {
        return None;
    }
    let want = chunk + plen - 1;
    let mut pos = start;
    loop {
        let window = buffer.read_slice(pos, want);
        if window.len() < plen {
            return None;
        }
        if let Some(i) = window
            .windows(plen)
            .position(|w| matches_at(w, pattern, mask))
        {
            return Some(pos + i as u64);
        }
        if window.len() < want {
            return None;
        }
        pos += (window.len() - (plen - 1)) as u64;
    }
}

fn scan_backward(
    buffer: &ChunkedBuffer,
    pattern: &[u8],
    mask: &[u8],
    start: u64,
    chunk: usize,
) -> Option<u64> {
    if !pattern_ok(buffer, pattern, mask) {
        return None;
    }
    let total = buffer.total_size();
    let plen = pattern.len();
    let want = (chunk + plen - 1) as u64;
    let last_start = start.min(total - plen as u64);
    let mut end = last_start + plen as u64;
    loop {
        let lo = end.saturating_sub(want);
        let window = buffer.read_slice(lo, (end - lo) as usize);
        if window.len() < plen {
            return None;
        }
        if let Some(i) = window
            .windows(plen)
            .rposition(|w| matches_at(w, pattern, mask))
        {
            return Some(lo + i as u64);
        }
        if lo == 0 {
            return None;
        }
        end = lo + plen as u64 - 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn doc_for(t: &TempFile) -> Document {
        let mut d = Document::new();
        d.open(t.path_str()).unwrap();
        d
    }

    fn all(d: &Document) -> Vec<u8> {
        d.buffer().read_slice(0, d.buffer().total_size() as usize)
    }

    #[test]
    fn reads_and_clamps() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5]);
        let d = doc_for(&t);
        let b = d.buffer();
        assert_eq!(b.total_size(), 5);
        assert_eq!(b.read_slice(1, 3), vec![2, 3, 4]);
        assert_eq!(b.read_slice(3, 100), vec![4, 5]);
        assert!(b.read_slice(5, 1).is_empty());
        assert_eq!(b.byte(4), Some(5));
        assert_eq!(b.byte(5), None);
    }

    #[test]
    fn overwrite_insert_delete() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5, 6]);
        let mut d = doc_for(&t);
        assert!(d.write_byte(1, 0xAA).unwrap());
        assert_eq!(all(&d), vec![1, 0xAA, 3, 4, 5, 6]);
        assert!(d.insert(3, &[9, 9]).unwrap());
        assert_eq!(all(&d), vec![1, 0xAA, 3, 9, 9, 4, 5, 6]);
        assert!(d.delete(0, 2).unwrap());
        assert_eq!(all(&d), vec![3, 9, 9, 4, 5, 6]);
        assert!(d.insert(6, &[7]).unwrap());
        assert_eq!(all(&d), vec![3, 9, 9, 4, 5, 6, 7]);
        assert_eq!(d.buffer().total_size(), 7);
        assert!(d.delete(5, 2).unwrap());
        assert_eq!(all(&d), vec![3, 9, 9, 4, 5]);
    }

    #[test]
    fn fill_and_insert_fill() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4]);
        let mut d = doc_for(&t);
        d.fill(1, 2, 0xFF).unwrap();
        assert_eq!(all(&d), vec![1, 0xFF, 0xFF, 4]);
        d.insert_fill(2, 3, 0).unwrap();
        assert_eq!(all(&d), vec![1, 0xFF, 0, 0, 0, 0xFF, 4]);
        assert_eq!(d.buffer().read_slice(3, 10), vec![0, 0, 0xFF, 4]);
    }

    #[test]
    fn undo_redo_restore_every_step() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5, 6]);
        let mut d = doc_for(&t);
        let mut states = vec![all(&d)];
        d.write_byte(0, 9).unwrap();
        states.push(all(&d));
        d.insert(2, &[7, 7, 7]).unwrap();
        states.push(all(&d));
        d.delete(1, 4).unwrap();
        states.push(all(&d));
        d.fill(0, 2, 0xEE).unwrap();
        states.push(all(&d));

        for expected in states.iter().rev().skip(1) {
            assert!(d.undo().is_some());
            assert_eq!(&all(&d), expected);
        }
        assert!(d.undo().is_none());
        for expected in states.iter().skip(1) {
            assert!(d.redo().is_some());
            assert_eq!(&all(&d), expected);
        }
        assert!(d.redo().is_none());
    }

    #[test]
    fn noop_edits_are_not_recorded() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3]);
        let mut d = doc_for(&t);
        assert!(!d.write_byte(1, 2).unwrap());
        assert!(!d.insert(1, &[]).unwrap());
        assert!(!d.can_undo());
        assert!(!d.is_dirty());
    }

    #[test]
    fn out_of_range_edits_are_errors() {
        let t = TempFile::with_bytes("a.bin", &[1, 2]);
        let mut d = doc_for(&t);
        assert!(d.write_byte(2, 9).is_err());
        assert!(d.insert(3, &[1]).is_err());
        assert!(d.delete(1, 2).is_err());
        assert!(!d.is_dirty());
    }

    #[test]
    fn dirty_follows_the_save_point() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3]);
        let mut d = doc_for(&t);
        assert!(!d.is_dirty());
        d.write_byte(0, 9).unwrap();
        assert!(d.is_dirty());
        d.undo();
        assert!(!d.is_dirty());
        d.redo();
        assert!(d.is_dirty());
        d.save().unwrap();
        assert!(!d.is_dirty());
        assert!(d.can_undo());
        d.undo();
        assert!(d.is_dirty());
        assert_eq!(all(&d), vec![1, 2, 3]);
        d.redo();
        assert!(!d.is_dirty());
        d.insert(0, &[5]).unwrap();
        d.undo();
        assert!(!d.is_dirty());
        d.write_byte(0, 6).unwrap();
        d.undo();
        d.write_byte(1, 7).unwrap();
        d.undo();
        assert!(!d.is_dirty());
    }

    #[test]
    fn typing_in_sequence_keeps_the_piece_list_short() {
        let t = TempFile::with_bytes("a.bin", &[0u8; 64]);
        let mut d = doc_for(&t);
        for i in 0..32u64 {
            d.write_byte(i, i as u8 + 1).unwrap();
        }
        assert!(d.buffer().pieces.len() <= 3);
        assert_eq!(d.buffer().read_slice(0, 3), vec![1, 2, 3]);
    }

    #[test]
    fn modified_offsets_follow_edits() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4]);
        let mut d = doc_for(&t);
        d.write_byte(1, 0xAA).unwrap();
        assert_eq!(d.buffer().modified_in_range(0, 4), vec![1]);
        d.insert(3, &[8, 8]).unwrap();
        assert_eq!(d.buffer().modified_in_range(0, 10), vec![1, 3, 4]);
        assert!(d.buffer().modified_in_range(5, 1).is_empty());
    }

    #[test]
    fn save_writes_inserts_deletes_and_fills() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5]);
        let mut d = doc_for(&t);
        d.delete(1, 1).unwrap();
        d.insert(1, &[0xA, 0xB]).unwrap();
        d.insert_fill(5, 3, 0x20).unwrap();
        let expected = all(&d);
        d.save().unwrap();
        assert_eq!(std::fs::read(t.path()).unwrap(), expected);
        assert_eq!(d.buffer().total_size(), expected.len() as u64);
        assert_eq!(all(&d), expected);
        assert!(!d.is_dirty());
    }

    #[test]
    fn empty_file_supports_insert() {
        let t = TempFile::with_bytes("e.bin", &[]);
        let mut d = doc_for(&t);
        assert_eq!(d.buffer().total_size(), 0);
        d.insert(0, &[1, 2, 3]).unwrap();
        assert_eq!(all(&d), vec![1, 2, 3]);
        d.undo();
        assert_eq!(d.buffer().total_size(), 0);
    }

    #[test]
    fn open_missing_file_keeps_previous_state() {
        let t = TempFile::with_bytes("a.bin", &[7, 8]);
        let mut d = doc_for(&t);
        assert!(d.open(t.dir().join("nope.bin").to_str().unwrap()).is_err());
        assert_eq!(all(&d), vec![7, 8]);
    }

    #[test]
    fn save_refuses_when_the_file_changed_on_disk() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3]);
        let mut d = doc_for(&t);
        d.write_byte(0, 9).unwrap();
        std::fs::write(t.path(), [1, 2, 3, 4]).unwrap();
        assert!(d.save().is_err());
    }

    #[test]
    fn export_over_the_open_file_is_refused() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3]);
        let d = doc_for(&t);
        assert!(d.buffer().export_range(t.path_str(), 0, 3).is_err());
        assert_eq!(std::fs::read(t.path()).unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn temp_files_never_reuse_an_existing_name() {
        let t = TempFile::with_bytes("a.bin", &[1]);
        let (first, _a) = super::create_temp(t.path()).unwrap();
        let (second, _b) = super::create_temp(t.path()).unwrap();
        assert_ne!(first, second);
        let _ = std::fs::remove_file(first);
        let _ = std::fs::remove_file(second);
    }

    #[test]
    fn export_range_writes_the_requested_bytes() {
        let t = TempFile::with_bytes("a.bin", &[1, 2, 3, 4, 5]);
        let mut d = doc_for(&t);
        d.insert(2, &[9]).unwrap();
        let out = t.dir().join("part.bin");
        let n = d
            .buffer()
            .export_range(out.to_str().unwrap(), 1, 4)
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(std::fs::read(out).unwrap(), vec![2, 9, 3, 4]);
    }

    #[test]
    fn search_forward_backward_and_across_windows() {
        let mut data = vec![0u8; 100];
        data[10..13].copy_from_slice(b"abc");
        data[60..63].copy_from_slice(b"abc");
        let t = TempFile::with_bytes("s.bin", &data);
        let d = doc_for(&t);
        let b = d.buffer();
        assert_eq!(find_next(b, b"abc", 0), Some(10));
        assert_eq!(find_next(b, b"abc", 11), Some(60));
        assert_eq!(find_next(b, b"abc", 61), None);
        assert_eq!(find_prev(b, b"abc", 99), Some(60));
        assert_eq!(find_prev(b, b"abc", 59), Some(10));
        assert_eq!(find_prev(b, b"abc", 9), None);
        for chunk in [1usize, 2, 3, 7, 16] {
            assert_eq!(scan_forward(b, b"abc", &[], 0, chunk), Some(10));
            assert_eq!(scan_forward(b, b"abc", &[], 11, chunk), Some(60));
            assert_eq!(scan_backward(b, b"abc", &[], 99, chunk), Some(60));
            assert_eq!(scan_backward(b, b"abc", &[], 59, chunk), Some(10));
        }
    }

    #[test]
    fn search_sees_edits_and_wildcards() {
        let t = TempFile::with_bytes("s.bin", &[1, 2, 3, 4, 5, 6]);
        let mut d = doc_for(&t);
        d.insert(2, &[0xAA, 0xBB]).unwrap();
        assert_eq!(find_next(d.buffer(), &[0xAA, 0xBB], 0), Some(2));
        let pattern = [2, 0, 0xBB];
        let mask = [0xFF, 0x00, 0xFF];
        assert_eq!(find_next_masked(d.buffer(), &pattern, &mask, 0), Some(1));
        let nibble = [0xA0];
        assert_eq!(find_next_masked(d.buffer(), &nibble, &[0xF0], 0), Some(2));
        assert_eq!(find_all(d.buffer(), &[0xAA], &[], 10), vec![2]);
        assert!(find_next_masked(d.buffer(), &pattern, &[0xFF], 0).is_none());
    }

    #[test]
    fn replace_all_handles_different_lengths() {
        let t = TempFile::with_bytes("r.bin", b"aXbXc");
        let mut d = doc_for(&t);
        assert_eq!(d.replace_all(b"X", &[], b"--", 100).unwrap(), 2);
        assert_eq!(all(&d), b"a--b--c".to_vec());
        assert_eq!(d.replace_all(b"--", &[], b"", 100).unwrap(), 2);
        assert_eq!(all(&d), b"abc".to_vec());
        d.undo();
        d.undo();
        d.undo();
        d.undo();
        assert_eq!(all(&d), b"aXbXc".to_vec());
        assert!(!d.is_dirty());
    }

    #[test]
    fn history_survives_several_saves() {
        let t = TempFile::with_bytes("h.bin", &[1, 2, 3, 4]);
        let mut d = doc_for(&t);
        d.write_byte(0, 9).unwrap();
        d.save().unwrap();
        assert!(d.buffer().modified_in_range(0, 4).is_empty());
        d.insert(2, &[7, 7]).unwrap();
        assert_eq!(d.buffer().modified_in_range(0, 6), vec![2, 3]);
        d.save().unwrap();
        d.delete(0, 1).unwrap();
        d.save().unwrap();
        assert_eq!(std::fs::read(t.path()).unwrap(), vec![2, 7, 7, 3, 4]);
        d.undo();
        d.undo();
        d.undo();
        assert_eq!(all(&d), vec![1, 2, 3, 4]);
        assert!(d.is_dirty());
        d.save().unwrap();
        assert_eq!(std::fs::read(t.path()).unwrap(), vec![1, 2, 3, 4]);
        d.redo();
        d.redo();
        d.redo();
        assert_eq!(all(&d), vec![2, 7, 7, 3, 4]);
    }

    #[test]
    fn snapshots_are_independent_of_later_edits() {
        let t = TempFile::with_bytes("s.bin", &[1, 2, 3, 4]);
        let mut d = doc_for(&t);
        d.write_byte(0, 9).unwrap();
        let snap = d.buffer().snapshot();
        d.insert(1, &[8, 8]).unwrap();
        d.delete(0, 1).unwrap();
        assert_eq!(snap.read_slice(0, 10), vec![9, 2, 3, 4]);
        assert_eq!(all(&d), vec![8, 8, 2, 3, 4]);
        let handle = std::thread::spawn(move || snap.read_slice(0, 10));
        assert_eq!(handle.join().unwrap(), vec![9, 2, 3, 4]);
    }

    #[test]
    fn bookmarks_follow_edits_and_history() {
        let t = TempFile::with_bytes("b.bin", &[0u8; 100]);
        let mut d = doc_for(&t);
        d.set_bookmarks(vec![
            BookmarkPos {
                id: 1,
                offset: 10,
                length: 4,
            },
            BookmarkPos {
                id: 2,
                offset: 50,
                length: 10,
            },
            BookmarkPos {
                id: 3,
                offset: 80,
                length: 2,
            },
        ]);
        d.write_byte(12, 1).unwrap();
        assert_eq!(d.bookmarks()[0].offset, 10);
        d.insert(0, &[1, 2, 3]).unwrap();
        assert_eq!(d.bookmarks()[0].offset, 13);
        assert_eq!(d.bookmarks()[2].offset, 83);
        d.insert(55, &[9; 5]).unwrap();
        assert_eq!(
            d.bookmarks()[1],
            BookmarkPos {
                id: 2,
                offset: 53,
                length: 15
            }
        );
        d.delete(80, 10).unwrap();
        assert_eq!(d.bookmarks().len(), 2);
        d.delete(60, 5).unwrap();
        assert_eq!(d.bookmarks()[1].length, 10);
        d.undo();
        d.undo();
        assert_eq!(d.bookmarks().len(), 3);
        assert_eq!(d.bookmarks()[2].offset, 88);
        d.redo();
        assert_eq!(d.bookmarks().len(), 2);
    }

    #[test]
    fn find_all_ctl_reports_and_cancels() {
        let mut data = vec![0u8; 3 * SEARCH_CHUNK];
        data[5] = 7;
        data[SEARCH_CHUNK + 9] = 7;
        let t = TempFile::with_bytes("f.bin", &data);
        let d = doc_for(&t);
        let ctl = Control::new();
        assert_eq!(
            find_all_ctl(d.buffer(), &[7], &[], 10, &ctl),
            vec![5, SEARCH_CHUNK as u64 + 9]
        );
        assert!(ctl.permille() > 600);
        let stop = Control::new();
        stop.cancel();
        assert!(find_all_ctl(d.buffer(), &[7], &[], 10, &stop).is_empty());
    }
}
