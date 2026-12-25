//! A small YARA-style rule scanner.
//!
//! Supported syntax:
//!
//! ```text
//! rule suspicious_pe {
//!     strings:
//!         $mz   = { 4D 5A ?? ?? }
//!         $url  = "http://" nocase
//!         $wide = "cmd.exe" wide
//!     condition:
//!         $mz at_start and ($url or #wide >= 2) and filesize < 5000000
//! }
//! ```
//!
//! Strings: `"text"` with optional `nocase`, `wide`, `ascii`; hex strings in
//! braces with `??` and `A?` wildcards. Conditions: `$x`, `#x OP N`,
//! `$x at_start`, `any of them`, `all of them`, `N of them`, `filesize OP N`,
//! `true`, `false`, parentheses, `and`, `or`, `not`. This is a subset of YARA,
//! not a replacement for it: no modules, regular expressions, or `of ($a*)`.

use crate::document::{find_all_ctl, ChunkedBuffer, Control};
use std::collections::HashMap;

const MAX_HITS_PER_STRING: usize = 10_000;
const SCAN_CHUNK: usize = 1 << 20;

#[derive(Debug, Clone)]
enum Matcher {
    Exact(Vec<u8>),
    Masked(Vec<u8>, Vec<u8>),
    NoCase(Vec<u8>),
}

#[derive(Debug, Clone)]
struct PatternDef {
    id: String,
    variants: Vec<Matcher>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Debug, Clone)]
enum Expr {
    Bool(bool),
    Found(String),
    AtStart(String),
    Count(String, Cmp, u64),
    FileSize(Cmp, u64),
    Of(Option<u64>, bool),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

#[derive(Debug, Clone)]
pub struct Rule {
    name: String,
    patterns: Vec<PatternDef>,
    condition: Expr,
}

/// One string match inside a matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: String,
    pub string_id: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Hex(String),
    Sym(char),
    Op(Cmp),
    Num(u64),
}

fn tokenize(src: &str) -> Result<Vec<(Tok, usize)>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_whitespace() => i += 1,
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                loop {
                    match chars.get(i) {
                        None | Some('\n') => {
                            return Err(format!("line {line}: unterminated string"))
                        }
                        Some('"') => break,
                        Some('\\') => {
                            i += 1;
                            match chars.get(i) {
                                Some('n') => s.push('\n'),
                                Some('t') => s.push('\t'),
                                Some('r') => s.push('\r'),
                                Some('0') => s.push('\0'),
                                Some(&other) => s.push(other),
                                None => return Err(format!("line {line}: bad escape")),
                            }
                        }
                        Some(&ch) => s.push(ch),
                    }
                    i += 1;
                }
                i += 1;
                toks.push((Tok::Str(s), line));
            }
            '{' => {
                // A hex string if the brace holds only hex digits, '?' and spaces.
                let mut j = i + 1;
                let mut body = String::new();
                while j < chars.len() && chars[j] != '}' {
                    body.push(chars[j]);
                    j += 1;
                }
                let hexish = j < chars.len()
                    && !body.trim().is_empty()
                    && body
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || c == '?' || c.is_whitespace());
                if hexish {
                    line += body.matches('\n').count();
                    toks.push((Tok::Hex(body), line));
                    i = j + 1;
                } else {
                    toks.push((Tok::Sym('{'), line));
                    i += 1;
                }
            }
            '}' | '(' | ')' | ':' | '=' if c != '=' || chars.get(i + 1) != Some(&'=') => {
                toks.push((Tok::Sym(c), line));
                i += 1;
            }
            '<' | '>' | '=' | '!' => {
                let two = chars.get(i + 1) == Some(&'=');
                let op = match (c, two) {
                    ('<', true) => Cmp::Le,
                    ('<', false) => Cmp::Lt,
                    ('>', true) => Cmp::Ge,
                    ('>', false) => Cmp::Gt,
                    ('=', true) => Cmp::Eq,
                    ('!', true) => Cmp::Ne,
                    _ => return Err(format!("line {line}: unexpected '{c}'")),
                };
                toks.push((Tok::Op(op), line));
                i += if two { 2 } else { 1 };
            }
            c if c.is_ascii_digit() => {
                let mut j = i;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric()) {
                    j += 1;
                }
                let word: String = chars[i..j].iter().collect();
                let lower = word.to_ascii_lowercase();
                let n = if let Some(h) = lower.strip_prefix("0x") {
                    u64::from_str_radix(h, 16).ok()
                } else if let Some(k) = lower.strip_suffix("kb") {
                    k.parse::<u64>().ok().map(|v| v * 1024)
                } else if let Some(m) = lower.strip_suffix("mb") {
                    m.parse::<u64>().ok().map(|v| v * 1024 * 1024)
                } else {
                    lower.parse().ok()
                };
                toks.push((
                    Tok::Num(n.ok_or_else(|| format!("line {line}: bad number '{word}'"))?),
                    line,
                ));
                i = j;
            }
            c if c.is_ascii_alphabetic() || c == '_' || c == '$' || c == '#' => {
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                toks.push((Tok::Word(chars[i..j].iter().collect()), line));
                i = j;
            }
            other => return Err(format!("line {line}: unexpected '{other}'")),
        }
    }
    Ok(toks)
}

fn hex_pattern(body: &str, line: usize) -> Result<Matcher, String> {
    let digits: Vec<char> = body.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(format!("line {line}: hex string needs pairs of digits"));
    }
    let (mut bytes, mut mask) = (Vec::new(), Vec::new());
    let mut wildcard = false;
    for pair in digits.chunks(2) {
        let nib = |c: char| {
            if c == '?' {
                Some(0u8)
            } else {
                c.to_digit(16).map(|d| d as u8)
            }
        };
        let (hi, lo) = (
            nib(pair[0]).ok_or("bad hex")?,
            nib(pair[1]).ok_or("bad hex")?,
        );
        bytes.push((hi << 4) | lo);
        let m = (if pair[0] == '?' { 0 } else { 0xF0 }) | (if pair[1] == '?' { 0 } else { 0x0F });
        wildcard |= m != 0xFF;
        mask.push(m);
    }
    Ok(if wildcard {
        Matcher::Masked(bytes, mask)
    } else {
        Matcher::Exact(bytes)
    })
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    pos: usize,
}

impl Parser {
    fn line(&self) -> usize {
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map(|t| t.1)
            .unwrap_or(1)
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.0)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|t| t.0.clone());
        self.pos += 1;
        t
    }

    fn word_is(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }

    fn expect_sym(&mut self, c: char) -> Result<(), String> {
        match self.next() {
            Some(Tok::Sym(x)) if x == c => Ok(()),
            _ => Err(format!("line {}: expected '{c}'", self.line())),
        }
    }

    fn rule(&mut self) -> Result<Rule, String> {
        if !self.word_is("rule") {
            return Err(format!("line {}: expected 'rule'", self.line()));
        }
        self.pos += 1;
        let name = match self.next() {
            Some(Tok::Word(n)) => n,
            _ => return Err(format!("line {}: expected a rule name", self.line())),
        };
        self.expect_sym('{')?;
        let mut patterns = Vec::new();
        if self.word_is("strings") {
            self.pos += 1;
            self.expect_sym(':')?;
            while let Some(Tok::Word(id)) = self.peek().cloned() {
                if !id.starts_with('$') {
                    break;
                }
                self.pos += 1;
                self.expect_sym('=')?;
                let line = self.line();
                match self.next() {
                    Some(Tok::Str(text)) => {
                        let (mut nocase, mut wide, mut ascii) = (false, false, false);
                        while let Some(Tok::Word(m)) = self.peek().cloned() {
                            match m.as_str() {
                                "nocase" => nocase = true,
                                "wide" => wide = true,
                                "ascii" => ascii = true,
                                _ => break,
                            }
                            self.pos += 1;
                        }
                        let mut variants = Vec::new();
                        let base = text.into_bytes();
                        let mut push = |bytes: Vec<u8>| {
                            variants.push(if nocase {
                                Matcher::NoCase(bytes.to_ascii_lowercase())
                            } else {
                                Matcher::Exact(bytes)
                            })
                        };
                        if ascii || !wide {
                            push(base.clone());
                        }
                        if wide {
                            push(base.iter().flat_map(|&b| [b, 0]).collect());
                        }
                        patterns.push(PatternDef { id, variants });
                    }
                    Some(Tok::Hex(body)) => patterns.push(PatternDef {
                        id,
                        variants: vec![hex_pattern(&body, line)?],
                    }),
                    _ => return Err(format!("line {line}: expected a string or {{ hex }}")),
                }
            }
        }
        if !self.word_is("condition") {
            return Err(format!("line {}: expected 'condition:'", self.line()));
        }
        self.pos += 1;
        self.expect_sym(':')?;
        let condition = self.or_expr()?;
        self.expect_sym('}')?;
        Ok(Rule {
            name,
            patterns,
            condition,
        })
    }

    fn or_expr(&mut self) -> Result<Expr, String> {
        let mut left = self.and_expr()?;
        while self.word_is("or") {
            self.pos += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and_expr()?));
        }
        Ok(left)
    }

    fn and_expr(&mut self) -> Result<Expr, String> {
        let mut left = self.not_expr()?;
        while self.word_is("and") {
            self.pos += 1;
            left = Expr::And(Box::new(left), Box::new(self.not_expr()?));
        }
        Ok(left)
    }

    fn not_expr(&mut self) -> Result<Expr, String> {
        if self.word_is("not") {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.not_expr()?)));
        }
        self.primary()
    }

    fn compare(&mut self) -> Result<(Cmp, u64), String> {
        match (self.next(), self.next()) {
            (Some(Tok::Op(op)), Some(Tok::Num(n))) => Ok((op, n)),
            _ => Err(format!(
                "line {}: expected a comparison like '>= 2'",
                self.line()
            )),
        }
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.next() {
            Some(Tok::Sym('(')) => {
                let e = self.or_expr()?;
                self.expect_sym(')')?;
                Ok(e)
            }
            Some(Tok::Num(n)) => {
                if self.word_is("of") {
                    self.pos += 1;
                    if !self.word_is("them") {
                        return Err(format!("line {line}: only 'of them' is supported"));
                    }
                    self.pos += 1;
                    Ok(Expr::Of(Some(n), false))
                } else {
                    Err(format!("line {line}: unexpected number"))
                }
            }
            Some(Tok::Word(w)) => match w.as_str() {
                "true" => Ok(Expr::Bool(true)),
                "false" => Ok(Expr::Bool(false)),
                "any" | "all" => {
                    if !self.word_is("of") {
                        return Err(format!("line {line}: expected 'of them'"));
                    }
                    self.pos += 1;
                    if !self.word_is("them") {
                        return Err(format!("line {line}: only 'of them' is supported"));
                    }
                    self.pos += 1;
                    Ok(if w == "all" {
                        Expr::Of(None, true)
                    } else {
                        Expr::Of(Some(1), false)
                    })
                }
                "filesize" => {
                    let (op, n) = self.compare()?;
                    Ok(Expr::FileSize(op, n))
                }
                _ if w.starts_with('$') => {
                    if self.word_is("at_start") {
                        self.pos += 1;
                        Ok(Expr::AtStart(w))
                    } else {
                        Ok(Expr::Found(w))
                    }
                }
                _ if w.starts_with('#') => {
                    let (op, n) = self.compare()?;
                    Ok(Expr::Count(format!("${}", &w[1..]), op, n))
                }
                _ => Err(format!("line {line}: unexpected '{w}'")),
            },
            _ => Err(format!("line {line}: unexpected token in condition")),
        }
    }
}

/// Parse all rules in `source`.
pub fn parse_rules(source: &str) -> Result<Vec<Rule>, String> {
    let mut parser = Parser {
        toks: tokenize(source)?,
        pos: 0,
    };
    let mut rules = Vec::new();
    while parser.peek().is_some() {
        rules.push(parser.rule()?);
    }
    if rules.is_empty() {
        return Err("no rules found".to_string());
    }
    Ok(rules)
}

fn scan_nocase(buffer: &ChunkedBuffer, lower: &[u8], limit: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let total = buffer.total_size();
    if lower.is_empty() || lower.len() as u64 > total {
        return out;
    }
    let mut pos = 0u64;
    while pos < total && out.len() < limit {
        let window = buffer.read_slice(pos, SCAN_CHUNK + lower.len() - 1);
        if window.len() < lower.len() {
            break;
        }
        let last_start = if window.len() < SCAN_CHUNK + lower.len() - 1 {
            window.len() - lower.len() + 1
        } else {
            SCAN_CHUNK
        };
        for i in 0..last_start {
            if window[i..i + lower.len()]
                .iter()
                .zip(lower)
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
            {
                out.push(pos + i as u64);
                if out.len() >= limit {
                    break;
                }
            }
        }
        if window.len() < SCAN_CHUNK + lower.len() - 1 {
            break;
        }
        pos += SCAN_CHUNK as u64;
    }
    out
}

fn compare(op: Cmp, a: u64, b: u64) -> bool {
    match op {
        Cmp::Lt => a < b,
        Cmp::Le => a <= b,
        Cmp::Gt => a > b,
        Cmp::Ge => a >= b,
        Cmp::Eq => a == b,
        Cmp::Ne => a != b,
    }
}

fn eval(expr: &Expr, hits: &HashMap<String, Vec<(u64, u64)>>, ids: &[String], size: u64) -> bool {
    let found = |id: &String| hits.get(id).is_some_and(|h| !h.is_empty());
    match expr {
        Expr::Bool(b) => *b,
        Expr::Found(id) => found(id),
        Expr::AtStart(id) => hits.get(id).is_some_and(|h| h.iter().any(|x| x.0 == 0)),
        Expr::Count(id, op, n) => compare(*op, hits.get(id).map_or(0, |h| h.len() as u64), *n),
        Expr::FileSize(op, n) => compare(*op, size, *n),
        Expr::Of(n, all) => {
            let matched = ids.iter().filter(|id| found(id)).count() as u64;
            if *all {
                matched == ids.len() as u64 && !ids.is_empty()
            } else {
                matched >= n.unwrap_or(1)
            }
        }
        Expr::And(a, b) => eval(a, hits, ids, size) && eval(b, hits, ids, size),
        Expr::Or(a, b) => eval(a, hits, ids, size) || eval(b, hits, ids, size),
        Expr::Not(a) => !eval(a, hits, ids, size),
    }
}

/// Scan the whole buffer with `source`. Returns the matches of every rule whose
/// condition holds; a matching rule without string hits yields one hit with an
/// empty `string_id`.
pub fn scan_rules(buffer: &ChunkedBuffer, source: &str) -> Result<Vec<RuleHit>, String> {
    scan_rules_ctl(buffer, source, &Control::new())
}

pub fn scan_rules_ctl(
    buffer: &ChunkedBuffer,
    source: &str,
    ctl: &Control,
) -> Result<Vec<RuleHit>, String> {
    let rules = parse_rules(source)?;
    let steps: u64 = rules
        .iter()
        .map(|r| r.patterns.len() as u64)
        .sum::<u64>()
        .max(1);
    let mut step = 0u64;
    let size = buffer.total_size();
    let mut out = Vec::new();
    for rule in &rules {
        let mut hits: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
        for pat in &rule.patterns {
            let mut found: Vec<(u64, u64)> = Vec::new();
            for variant in &pat.variants {
                if ctl.cancelled() {
                    return Ok(out);
                }
                let (offsets, len) = match variant {
                    Matcher::Exact(b) => (
                        find_all_ctl(buffer, b, &[], MAX_HITS_PER_STRING, ctl),
                        b.len(),
                    ),
                    Matcher::Masked(b, m) => (
                        find_all_ctl(buffer, b, m, MAX_HITS_PER_STRING, ctl),
                        b.len(),
                    ),
                    Matcher::NoCase(b) => (scan_nocase(buffer, b, MAX_HITS_PER_STRING), b.len()),
                };
                found.extend(offsets.into_iter().map(|o| (o, len as u64)));
            }
            found.sort_unstable();
            found.dedup();
            hits.insert(pat.id.clone(), found);
            step += 1;
            ctl.report(step, steps);
        }
        let ids: Vec<String> = rule.patterns.iter().map(|p| p.id.clone()).collect();
        if eval(&rule.condition, &hits, &ids, size) {
            let mut any = false;
            for id in &ids {
                for &(offset, length) in hits.get(id).into_iter().flatten() {
                    any = true;
                    out.push(RuleHit {
                        rule: rule.name.clone(),
                        string_id: id.clone(),
                        offset,
                        length,
                    });
                }
            }
            if !any {
                out.push(RuleHit {
                    rule: rule.name.clone(),
                    string_id: String::new(),
                    offset: 0,
                    length: 0,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn scan(data: &[u8], rules: &str) -> Result<Vec<RuleHit>, String> {
        let t = TempFile::with_bytes("r.bin", data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        scan_rules(&b, rules)
    }

    #[test]
    fn text_hex_and_wildcards() {
        let data = b"MZ\x90\x00 hello HeLLo end";
        let r = scan(
            data,
            "rule a { strings: $t = \"hello\" $h = { 4D 5A ?? 00 } condition: $t and $h }",
        )
        .unwrap();
        let ids: Vec<_> = r.iter().map(|h| (h.string_id.as_str(), h.offset)).collect();
        assert_eq!(ids, vec![("$t", 5), ("$h", 0)]);
    }

    #[test]
    fn nocase_wide_and_counts() {
        let mut data = b"abc ABC aBc ".to_vec();
        for c in "wide".bytes() {
            data.extend([c, 0]);
        }
        let r = scan(
            &data,
            "rule n { strings: $a = \"abc\" nocase $w = \"wide\" wide condition: #a == 3 and $w }",
        )
        .unwrap();
        assert_eq!(r.iter().filter(|h| h.string_id == "$a").count(), 3);
        let w = r.iter().find(|h| h.string_id == "$w").unwrap();
        assert_eq!((w.offset, w.length), (12, 8));
    }

    #[test]
    fn conditions() {
        let data = b"MZ-body-PK";
        let cases = [
            ("$a at_start", true),
            ("$b at_start", false),
            ("any of them", true),
            ("all of them", false),
            ("2 of them", true),
            ("not $c", true),
            ("$a and not $b", false),
            ("$c or $a", true),
            ("filesize < 100 and filesize >= 10", true),
            ("filesize > 1kb", false),
            ("($a or $c) and ($b or $c)", true),
            ("false or true", true),
        ];
        for (cond, expected) in cases {
            let rule = format!(
                "rule x {{ strings: $a = \"MZ\" $b = \"PK\" $c = \"nope\" condition: {cond} }}"
            );
            let got = !scan(data, &rule).unwrap().is_empty();
            assert_eq!(got, expected, "{cond}");
        }
    }

    #[test]
    fn non_matching_rule_returns_nothing_and_condition_only_rules_report() {
        assert!(
            scan(b"abc", "rule r { strings: $a = \"zzz\" condition: $a }")
                .unwrap()
                .is_empty()
        );
        let r = scan(b"abc", "rule only { condition: filesize == 3 }").unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].string_id, "");
    }

    #[test]
    fn several_rules_and_comments() {
        let src = "// first\nrule one { strings: $a = \"a\" condition: $a }\nrule two { strings: $b = \"b\" condition: $b }\n";
        let r = scan(b"ab", src).unwrap();
        let names: Vec<_> = r.iter().map(|h| h.rule.as_str()).collect();
        assert_eq!(names, vec!["one", "two"]);
    }

    #[test]
    fn syntax_errors_are_reported_with_lines() {
        assert!(parse_rules("").is_err());
        assert!(parse_rules("rule r { condition: }").is_err());
        assert!(
            parse_rules("rule r {\n strings:\n $a = \"x\n condition: $a }")
                .unwrap_err()
                .contains("line 3")
        );
        assert!(parse_rules("rule r { strings: $a = { 4D 5 } condition: $a }").is_err());
        assert!(parse_rules("rule r { condition: bogus }").is_err());
    }
}
