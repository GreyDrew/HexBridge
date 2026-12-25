//! HexBridge engine: a piece-table document with undo/redo, byte-pattern
//! search, binary-format parsers, analysis tools (hashes, entropy, strings,
//! carving, diff, patches), binary templates, rule scanning and an x86
//! disassembler / assembler.
//!
//! This crate has no dependencies. It is used by the Qt GUI (through the
//! `core_engine` cxx bridge) and by the `hxb-cli` command-line tool.

pub mod analysis;
pub mod document;
pub mod formats;
pub mod jobs;
pub mod machine;
pub mod object;
pub mod regex;
pub mod report;
pub mod rules;
pub mod templates;

/// Self-cleaning temporary files for tests in this and dependent crates.
#[doc(hidden)]
pub mod test_util {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// A file inside its own unique temp directory, removed on drop.
    pub struct TempFile {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempFile {
        pub fn with_bytes(name: &str, bytes: &[u8]) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("hexbridge-test-{}-{}", std::process::id(), id));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            TempFile { dir, path }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn path_str(&self) -> &str {
            self.path.to_str().unwrap()
        }

        pub fn dir(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}
