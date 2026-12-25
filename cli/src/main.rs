use hexbridge_cli::{run, Io};
use std::io::{BufWriter, IsTerminal, Write};

fn color_default(tty: bool) -> bool {
    if !tty || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if cfg!(windows) {
        // Be conservative: only terminals known to understand ANSI escapes.
        ["WT_SESSION", "TERM", "ANSICON", "ConEmuANSI"]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
    } else {
        std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let tty = std::io::stdout().is_terminal();
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    let mut stdout = BufWriter::new(std::io::stdout().lock());
    let mut stderr = std::io::stderr();
    let code = {
        let mut io = Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdout_is_tty: tty,
            color_default: color_default(tty),
        };
        run(&argv, &mut io)
    };
    let _ = stdout.flush();
    drop(stdout);
    std::process::exit(code);
}
