//! A tiny dependency-free option parser plus number / pattern parsing.

/// One accepted option of a command.
pub struct OptSpec {
    pub short: Option<char>,
    pub long: &'static str,
    pub value: bool,
}

pub const fn flag(short: Option<char>, long: &'static str) -> OptSpec {
    OptSpec {
        short,
        long,
        value: false,
    }
}

pub const fn opt(short: Option<char>, long: &'static str) -> OptSpec {
    OptSpec {
        short,
        long,
        value: true,
    }
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub positional: Vec<String>,
    opts: Vec<(&'static str, Option<String>)>,
}

impl Parsed {
    pub fn has(&self, long: &str) -> bool {
        self.opts.iter().any(|(l, _)| *l == long)
    }

    /// Value of the last occurrence of an option that takes a value.
    pub fn get(&self, long: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(l, _)| *l == long)
            .and_then(|(_, v)| v.as_deref())
    }
}

/// Parse `args` against `specs`. Supports `-c 8`, `-c8`, `--cols 8`,
/// `--cols=8`, combined flags (`-va`) and `--` to end option parsing. A lone
/// `-` is a positional argument (stdin / stdout).
pub fn parse(args: &[String], specs: &[OptSpec]) -> Result<Parsed, String> {
    let mut out = Parsed::default();
    let mut i = 0;
    let mut only_positional = false;

    while i < args.len() {
        let a = &args[i];
        i += 1;

        if only_positional || a == "-" || !a.starts_with('-') {
            out.positional.push(a.clone());
            continue;
        }
        if a == "--" {
            only_positional = true;
            continue;
        }

        if let Some(body) = a.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let spec = specs
                .iter()
                .find(|s| s.long == name)
                .ok_or_else(|| format!("unknown option '--{name}'"))?;
            if spec.value {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        let v = args
                            .get(i)
                            .ok_or_else(|| format!("option '--{name}' needs a value"))?
                            .clone();
                        i += 1;
                        v
                    }
                };
                out.opts.push((spec.long, Some(v)));
            } else {
                if inline.is_some() {
                    return Err(format!("option '--{name}' does not take a value"));
                }
                out.opts.push((spec.long, None));
            }
        } else {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut k = 0;
            while k < chars.len() {
                let c = chars[k];
                k += 1;
                let spec = specs
                    .iter()
                    .find(|s| s.short == Some(c))
                    .ok_or_else(|| format!("unknown option '-{c}'"))?;
                if spec.value {
                    let rest: String = chars[k..].iter().collect();
                    let v = if rest.is_empty() {
                        let v = args
                            .get(i)
                            .ok_or_else(|| format!("option '-{c}' needs a value"))?
                            .clone();
                        i += 1;
                        v
                    } else {
                        rest
                    };
                    out.opts.push((spec.long, Some(v)));
                    break;
                }
                out.opts.push((spec.long, None));
            }
        }
    }
    Ok(out)
}

/// Offsets and lengths: decimal by default, `0x` for hex, and an optional
/// `k`/`m`/`g`/`t` suffix (powers of 1024) on decimal numbers.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Err("empty number".to_string());
    }
    if let Some(hex) = t.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex number '{s}'"));
    }
    let (digits, shift) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 10),
        Some('m') => (&t[..t.len() - 1], 20),
        Some('g') => (&t[..t.len() - 1], 30),
        Some('t') => (&t[..t.len() - 1], 40),
        _ => (&t[..], 0),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid number '{s}'"))?;
    n.checked_mul(1u64 << shift)
        .ok_or_else(|| format!("number too large: '{s}'"))
}

/// "7f 45", "7F,45", "0x7f 0x45" and "7f45" all give `[0x7f, 0x45]`.
pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for token in s.split(|c: char| c.is_whitespace() || c == ',') {
        if token.is_empty() {
            continue;
        }
        let t = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if t.is_empty() || t.len() % 2 != 0 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "'{token}' is not a hex byte string (use an even number of hex digits)"
            ));
        }
        for pair in t.as_bytes().chunks(2) {
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hi << 4 | lo);
        }
    }
    if out.is_empty() {
        return Err("empty hex pattern".to_string());
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternMode {
    Hex,
    Utf8,
    Utf16,
}

pub fn pattern_bytes(text: &str, mode: PatternMode) -> Result<Vec<u8>, String> {
    match mode {
        PatternMode::Hex => parse_hex_bytes(text),
        PatternMode::Utf8 => {
            if text.is_empty() {
                Err("empty pattern".to_string())
            } else {
                Ok(text.as_bytes().to_vec())
            }
        }
        PatternMode::Utf16 => {
            if text.is_empty() {
                return Err("empty pattern".to_string());
            }
            Ok(text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect())
        }
    }
}

/// Resolve `--hex` / `--text` / `--utf16`; at most one may be given.
pub fn pattern_mode(p: &Parsed, default: PatternMode) -> Result<PatternMode, String> {
    let chosen: Vec<PatternMode> = [
        (p.has("hex"), PatternMode::Hex),
        (p.has("text"), PatternMode::Utf8),
        (p.has("utf16"), PatternMode::Utf16),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, m)| *m)
    .collect();
    match chosen.len() {
        0 => Ok(default),
        1 => Ok(chosen[0]),
        _ => Err("choose only one of --hex, --text and --utf16".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    const SPECS: &[OptSpec] = &[
        opt(Some('c'), "cols"),
        flag(Some('v'), "verbose"),
        flag(Some('a'), "all"),
        opt(None, "color"),
    ];

    #[test]
    fn parses_all_option_styles() {
        let p = parse(&v(&["-c", "8", "file", "--color=always", "-va"]), SPECS).unwrap();
        assert_eq!(p.positional, vec!["file"]);
        assert_eq!(p.get("cols"), Some("8"));
        assert_eq!(p.get("color"), Some("always"));
        assert!(p.has("verbose") && p.has("all"));

        let p = parse(&v(&["-c8", "--cols", "4"]), SPECS).unwrap();
        assert_eq!(p.get("cols"), Some("4"), "last occurrence wins");
    }

    #[test]
    fn dash_and_double_dash_are_positional() {
        let p = parse(&v(&["-", "--", "-v"]), SPECS).unwrap();
        assert_eq!(p.positional, vec!["-", "-v"]);
        assert!(!p.has("verbose"));
    }

    #[test]
    fn rejects_bad_options() {
        assert!(parse(&v(&["--nope"]), SPECS).is_err());
        assert!(parse(&v(&["-z"]), SPECS).is_err());
        assert!(parse(&v(&["-c"]), SPECS).is_err());
        assert!(parse(&v(&["--verbose=1"]), SPECS).is_err());
        assert!(parse(&v(&["--cols"]), SPECS).is_err());
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size("16").unwrap(), 16);
        assert_eq!(parse_size("0x1F").unwrap(), 31);
        assert_eq!(parse_size("2k").unwrap(), 2048);
        assert_eq!(parse_size("1M").unwrap(), 1 << 20);
        assert!(parse_size("").is_err());
        assert!(parse_size("abc").is_err());
        assert!(parse_size("0xZZ").is_err());
        assert!(parse_size("99999999999999t").is_err());
    }

    #[test]
    fn hex_bytes_parse() {
        assert_eq!(parse_hex_bytes("7f 45").unwrap(), vec![0x7f, 0x45]);
        assert_eq!(parse_hex_bytes("7F,45").unwrap(), vec![0x7f, 0x45]);
        assert_eq!(parse_hex_bytes("0x7f 0X45").unwrap(), vec![0x7f, 0x45]);
        assert_eq!(parse_hex_bytes("7f45").unwrap(), vec![0x7f, 0x45]);
        assert!(parse_hex_bytes("7f4").is_err());
        assert!(parse_hex_bytes("zz").is_err());
        assert!(parse_hex_bytes("  ").is_err());
    }

    #[test]
    fn patterns() {
        assert_eq!(pattern_bytes("ab", PatternMode::Utf8).unwrap(), b"ab");
        assert_eq!(
            pattern_bytes("Hi", PatternMode::Utf16).unwrap(),
            vec![0x48, 0x00, 0x69, 0x00]
        );
        assert!(pattern_bytes("", PatternMode::Utf8).is_err());

        let p = parse(
            &v(&["--hex", "--text"]),
            &[flag(None, "hex"), flag(None, "text")],
        )
        .unwrap();
        assert!(pattern_mode(&p, PatternMode::Utf8).is_err());
    }
}
