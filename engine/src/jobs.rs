//! Background jobs: long scans run on a worker thread over a snapshot of the
//! document, with progress and cancellation. The GUI polls a [`Job`] from a
//! timer and takes the result rows when it is finished.

use crate::analysis;
use crate::document::{find_all_ctl, ChunkedBuffer, Control};
use crate::regex;
use crate::report::{build_report, ReportOptions};
use crate::rules;
use std::sync::{Arc, Mutex};
use std::thread;

/// One generic result row; the meaning of the fields depends on the job kind.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobRow {
    pub a: u64,
    pub b: u64,
    pub s1: String,
    pub s2: String,
    pub s3: String,
    pub flag: bool,
}

/// What to run. Kinds and their parameters:
///
/// | kind | inputs | rows |
/// | --- | --- | --- |
/// | `hash` | `a` offset, `b` length | `s1` name, `s2` digest |
/// | `entropy` | `a` blocks | `a` index, `s1` bits per byte |
/// | `histogram` | `a` offset, `b` length | `a` byte value, `b` count |
/// | `strings` | `a` min length, `b` limit, `flag` UTF-16 | `a` offset, `b` bytes, `s1` text, `s2` kind, `flag` wide |
/// | `carve` | `a` limit | `a` offset, `b` size, `s1` type, `s2` extension |
/// | `rules` | `text` rule source | `s1` rule, `s2` string id, `a` offset, `b` length |
/// | `compare` | `text` other path, `a` max ranges | `a` offset, `b` length |
/// | `findall` | `data` pattern, `mask`, `a` limit | `a` offset, `b` length |
/// | `regex` | `text` pattern, `a` limit | `a` offset, `b` length |
/// | `report` | `text` encoded options | one row, `s1` the report |
#[derive(Debug, Clone, Default)]
pub struct JobSpec {
    pub kind: String,
    pub text: String,
    pub data: Vec<u8>,
    pub mask: Vec<u8>,
    pub a: u64,
    pub b: u64,
    pub flag: bool,
}

#[derive(Default)]
struct State {
    finished: bool,
    rows: Vec<JobRow>,
    error: String,
}

pub struct Job {
    ctl: Arc<Control>,
    state: Arc<Mutex<State>>,
}

fn run(snap: &ChunkedBuffer, spec: &JobSpec, ctl: &Control) -> Result<Vec<JobRow>, String> {
    let row = JobRow::default;
    Ok(match spec.kind.as_str() {
        "hash" => analysis::hash_range_ctl(snap, spec.a, spec.b, ctl)
            .into_iter()
            .map(|(n, v)| JobRow {
                s1: n.to_string(),
                s2: v,
                ..row()
            })
            .collect(),
        "entropy" => analysis::entropy_blocks_ctl(snap, spec.a as usize, ctl)
            .into_iter()
            .enumerate()
            .map(|(i, v)| JobRow {
                a: i as u64,
                s1: format!("{v:.5}"),
                ..row()
            })
            .collect(),
        "histogram" => analysis::histogram_ctl(snap, spec.a, spec.b, ctl)
            .into_iter()
            .enumerate()
            .map(|(i, c)| JobRow {
                a: i as u64,
                b: c,
                ..row()
            })
            .collect(),
        "strings" => {
            analysis::extract_strings_ctl(snap, spec.a as usize, spec.flag, spec.b as usize, ctl)
                .into_iter()
                .map(|h| JobRow {
                    a: h.offset,
                    b: h.byte_len,
                    s1: h.text,
                    s2: h.kind.to_string(),
                    flag: h.wide,
                    ..row()
                })
                .collect()
        }
        "carve" => analysis::carve_ctl(snap, spec.a as usize, ctl)
            .into_iter()
            .map(|c| JobRow {
                a: c.offset,
                b: c.size,
                s1: c.kind.to_string(),
                s2: c.ext.to_string(),
                ..row()
            })
            .collect(),
        "rules" => rules::scan_rules_ctl(snap, &spec.text, ctl)?
            .into_iter()
            .map(|h| JobRow {
                a: h.offset,
                b: h.length,
                s1: h.rule,
                s2: h.string_id,
                ..row()
            })
            .collect(),
        "compare" => analysis::diff_with_file_ctl(snap, &spec.text, spec.a as usize, ctl)?
            .into_iter()
            .map(|(offset, length)| JobRow {
                a: offset,
                b: length,
                ..row()
            })
            .collect(),
        "findall" => find_all_ctl(snap, &spec.data, &spec.mask, spec.a as usize, ctl)
            .into_iter()
            .map(|o| JobRow {
                a: o,
                b: spec.data.len() as u64,
                ..row()
            })
            .collect(),
        "regex" => {
            let re = regex::compile(&spec.text)?;
            let found = regex::find_all(snap, &re, spec.a as usize, ctl);
            if re.gave_up() {
                return Err(regex::GAVE_UP.to_string());
            }
            found
                .into_iter()
                .map(|(o, l)| JobRow {
                    a: o,
                    b: l,
                    ..row()
                })
                .collect()
        }
        "report" => {
            let text = build_report(snap, &ReportOptions::parse(&spec.text), ctl);
            vec![JobRow { s1: text, ..row() }]
        }
        other => return Err(format!("unknown job kind '{other}'")),
    })
}

impl Job {
    /// Start `spec` on a worker thread over `snapshot`.
    pub fn start(snapshot: ChunkedBuffer, spec: JobSpec) -> Result<Job, String> {
        let ctl = Arc::new(Control::new());
        let state = Arc::new(Mutex::new(State::default()));
        let (worker_ctl, worker_state) = (Arc::clone(&ctl), Arc::clone(&state));
        thread::Builder::new()
            .name(format!("hexbridge-{}", spec.kind))
            .stack_size(32 << 20)
            .spawn(move || {
                let outcome = run(&snapshot, &spec, &worker_ctl);
                let mut st = worker_state.lock().unwrap_or_else(|e| e.into_inner());
                match outcome {
                    Ok(rows) if !worker_ctl.cancelled() => st.rows = rows,
                    Ok(_) => {}
                    Err(message) => st.error = message,
                }
                st.finished = true;
            })
            .map_err(|e| format!("Cannot start the background task: {e}"))?;
        Ok(Job { ctl, state })
    }

    /// Progress in thousandths.
    pub fn progress(&self) -> u32 {
        self.ctl.permille()
    }

    pub fn is_finished(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finished
    }

    pub fn was_cancelled(&self) -> bool {
        self.ctl.cancelled()
    }

    pub fn cancel(&self) {
        self.ctl.cancel();
    }

    pub fn error(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .error
            .clone()
    }

    /// The result rows (empty after a cancel or an error). Can be called once.
    pub fn take_rows(&self) -> Vec<JobRow> {
        std::mem::take(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()).rows)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.ctl.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;
    use std::time::{Duration, Instant};

    fn run_job(data: &[u8], spec: JobSpec) -> (Job, Vec<JobRow>) {
        let t = TempFile::with_bytes("j.bin", data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        let job = Job::start(b.snapshot(), spec).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !job.is_finished() {
            assert!(Instant::now() < deadline, "job did not finish");
            thread::sleep(Duration::from_millis(5));
        }
        let rows = job.take_rows();
        (job, rows)
    }

    fn spec(kind: &str) -> JobSpec {
        JobSpec {
            kind: kind.into(),
            ..Default::default()
        }
    }

    #[test]
    fn hash_and_histogram_jobs() {
        let (job, rows) = run_job(
            b"abc",
            JobSpec {
                b: 3,
                ..spec("hash")
            },
        );
        assert_eq!(
            rows.iter().find(|r| r.s1 == "MD5").unwrap().s2,
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(job.progress(), 1000);
        let (_, rows) = run_job(
            b"aab",
            JobSpec {
                b: 3,
                ..spec("histogram")
            },
        );
        assert_eq!(rows.len(), 256);
        assert_eq!(rows[b'a' as usize].b, 2);
    }

    #[test]
    fn search_jobs() {
        let (_, rows) = run_job(
            b"xx abc xx abc",
            JobSpec {
                data: b"abc".to_vec(),
                a: 10,
                ..spec("findall")
            },
        );
        assert_eq!(rows.iter().map(|r| r.a).collect::<Vec<_>>(), vec![3, 10]);
        let (_, rows) = run_job(
            b"id=12 id=345",
            JobSpec {
                text: "[0-9]+".into(),
                a: 10,
                ..spec("regex")
            },
        );
        assert_eq!(
            rows.iter().map(|r| (r.a, r.b)).collect::<Vec<_>>(),
            vec![(3, 2), (9, 3)]
        );
    }

    #[test]
    fn errors_come_back_as_messages() {
        let (job, rows) = run_job(
            b"abc",
            JobSpec {
                text: "(".into(),
                ..spec("regex")
            },
        );
        assert!(rows.is_empty());
        assert!(job.error().contains("parenthesis"));
        let (job, _) = run_job(b"abc", spec("nonsense"));
        assert!(job.error().contains("unknown job kind"));
        let (job, _) = run_job(
            b"abc",
            JobSpec {
                text: "rule".into(),
                ..spec("rules")
            },
        );
        assert!(!job.error().is_empty());
    }

    #[test]
    fn strings_carve_rules_and_report_jobs() {
        let mut data = b"hello world ".to_vec();
        data.extend(b"\x89PNG\r\n\x1A\n\0\0\0\0IEND\0\0\0\0");
        let (_, rows) = run_job(
            &data,
            JobSpec {
                a: 5,
                b: 100,
                ..spec("strings")
            },
        );
        assert_eq!(rows[0].s1, "hello world ");
        let (_, rows) = run_job(
            &data,
            JobSpec {
                a: 10,
                ..spec("carve")
            },
        );
        assert_eq!((rows[0].a, rows[0].s2.as_str()), (12, "png"));
        let (_, rows) = run_job(
            &data,
            JobSpec {
                text: "rule r { strings: $a = \"hello\" condition: $a }".into(),
                ..spec("rules")
            },
        );
        assert_eq!((rows[0].s1.as_str(), rows[0].a), ("r", 0));
        let (_, rows) = run_job(
            &data,
            JobSpec {
                text: "html\u{1F}\u{1F}\u{1F}\u{1F}1.0.0\u{1F}0\u{1F}".into(),
                ..spec("report")
            },
        );
        assert!(rows[0].s1.contains("HexBridge analysis report"));
    }

    #[test]
    fn cancel_discards_results_and_the_job_still_finishes() {
        let t = TempFile::with_bytes("c.bin", &vec![0u8; 8 << 20]);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        let job = Job::start(
            b.snapshot(),
            JobSpec {
                a: 1000,
                b: u64::MAX,
                ..spec("strings")
            },
        )
        .unwrap();
        job.cancel();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !job.is_finished() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(job.was_cancelled());
        assert!(job.take_rows().is_empty());
    }
}
