//! The `hxb-cli` command line. All logic lives here so it can be tested with
//! in-memory streams; `main.rs` only wires up the real process streams.

pub mod args;
pub mod diff;
pub mod dump;
pub mod find;
pub mod forensic;
pub mod help;
pub mod info;
pub mod patch;
pub mod strings;
pub mod unhex;
pub mod util;

use std::io::{Read, Write};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The process streams and terminal facts a command needs.
pub struct Io<'a> {
    pub stdin: &'a mut dyn Read,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    pub stdout_is_tty: bool,
    pub color_default: bool,
}

/// Run `hxb-cli` with `argv` (without the program name). Returns the exit code.
pub fn run(argv: &[String], io: &mut Io) -> i32 {
    match dispatch(argv, io) {
        Ok(code) => code,
        Err(msg) if msg == util::BROKEN_PIPE => 0,
        Err(msg) => {
            let _ = writeln!(io.stderr, "hxb-cli: {msg}");
            2
        }
    }
}

fn dispatch(argv: &[String], io: &mut Io) -> Result<i32, String> {
    let Some(first) = argv.first() else {
        write!(io.stdout, "{}", help::OVERVIEW).map_err(util::io_err)?;
        return Ok(0);
    };
    let rest = &argv[1..];
    match first.as_str() {
        "-h" | "--help" => {
            write!(io.stdout, "{}", help::OVERVIEW).map_err(util::io_err)?;
            Ok(0)
        }
        "-V" | "--version" => {
            writeln!(io.stdout, "hxb-cli {VERSION}").map_err(util::io_err)?;
            Ok(0)
        }
        "help" => match rest.first() {
            None => {
                write!(io.stdout, "{}", help::OVERVIEW).map_err(util::io_err)?;
                Ok(0)
            }
            Some(c) => match help::for_command(c) {
                Some(text) => {
                    write!(io.stdout, "{text}").map_err(util::io_err)?;
                    Ok(0)
                }
                None => Err(format!("no such command '{c}' (try 'hxb-cli help')")),
            },
        },
        cmd @ ("dump" | "plain" | "unhex" | "find" | "patch" | "info" | "strings" | "diff"
        | "hash" | "carve") => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                write!(io.stdout, "{}", help::for_command(cmd).unwrap_or(""))
                    .map_err(util::io_err)?;
                return Ok(0);
            }
            match cmd {
                "dump" => dump::command(rest, io),
                "plain" => dump::plain_command(rest, io),
                "unhex" => unhex::command(rest, io),
                "find" => find::command(rest, io),
                "patch" => patch::command(rest, io),
                "info" => info::command(rest, io),
                "strings" => strings::command(rest, io),
                "hash" => forensic::hash_command(rest, io),
                "carve" => forensic::carve_command(rest, io),
                _ => diff::command(rest, io),
            }
        }
        other => {
            // `hxb-cli FILE [options]` is shorthand for dump.
            if !other.starts_with('-') && std::path::Path::new(other).is_file() {
                dump::command(argv, io)
            } else if other.starts_with('-') {
                Err(format!("unknown option '{other}' (try 'hxb-cli --help')"))
            } else {
                Err(format!(
                    "unknown command or file '{other}' (try 'hxb-cli --help')"
                ))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    pub struct Ran {
        pub code: i32,
        pub out: String,
        pub err: String,
        pub out_bytes: Vec<u8>,
    }

    pub fn run_cli(args: &[&str], stdin: &[u8]) -> Ran {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut input = stdin;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = {
            let mut io = Io {
                stdin: &mut input,
                stdout: &mut out,
                stderr: &mut err,
                stdout_is_tty: false,
                color_default: false,
            };
            run(&argv, &mut io)
        };
        Ran {
            code,
            out: String::from_utf8_lossy(&out).into_owned(),
            err: String::from_utf8_lossy(&err).into_owned(),
            out_bytes: out,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::run_cli;
    use hexbridge_engine::test_util::TempFile;

    #[test]
    fn overview_version_and_help() {
        let r = run_cli(&[], b"");
        assert_eq!(r.code, 0);
        assert!(r.out.contains("COMMANDS"));
        assert!(run_cli(&["--version"], b"")
            .out
            .starts_with(&format!("hxb-cli {}", super::VERSION)));
        for c in [
            "dump", "plain", "unhex", "find", "patch", "info", "strings", "diff", "hash", "carve",
        ] {
            let r = run_cli(&["help", c], b"");
            assert_eq!(r.code, 0, "{c}");
            assert!(r.out.contains(&format!("hxb-cli {c}")), "{c}");
            assert_eq!(run_cli(&[c, "--help"], b"").out, r.out);
        }
        assert_eq!(run_cli(&["help", "nope"], b"").code, 2);
    }

    #[test]
    fn errors_go_to_stderr_with_exit_2() {
        let r = run_cli(&["frobnicate"], b"");
        assert_eq!(r.code, 2);
        assert!(r.err.starts_with("hxb-cli: unknown command"));
        assert!(r.out.is_empty());
        assert_eq!(run_cli(&["--bogus"], b"").code, 2);
    }

    #[test]
    fn bare_file_falls_back_to_dump() {
        let t = TempFile::with_bytes("a.bin", b"ABC");
        let r = run_cli(&[t.path_str()], b"");
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("41 42 43"));
    }

    #[test]
    fn dump_unhex_roundtrip_through_cli() {
        let data: Vec<u8> = (0..=255u8).chain(std::iter::repeat_n(0, 100)).collect();
        let t = TempFile::with_bytes("a.bin", &data);
        let d = run_cli(&["dump", t.path_str()], b"");
        assert!(d.out.contains('*'), "zeros should be squeezed");
        let back = run_cli(&["unhex"], d.out.as_bytes());
        // stdout is not a tty in tests, so binary goes to the writer
        assert_eq!(back.code, 0, "{}", back.err);
        assert_eq!(back.out_bytes, data);
    }
}
