//! A small backtracking regular-expression engine that works on bytes, used
//! for regex search in the editor.
//!
//! Supported: literals, `.` (any byte), classes `[a-z\x00-\x1f]` and `[^...]`,
//! escapes `\xHH \d \D \w \W \s \S \n \r \t \0`, groups `( )` and `(?: )`,
//! alternation `|`, repeats `* + ? {n} {n,} {n,m}` with lazy variants (`*?`), and
//! a leading `(?i)` for case-insensitive matching. Anchors, lookaround and
//! back-references are not supported. Empty matches are ignored.

use crate::document::{ChunkedBuffer, Control};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const STEP_LIMIT: u64 = 2_000_000;
const WINDOW: usize = 1 << 20;
const OVERLAP: usize = 4096;
const INF: u32 = u32::MAX;

type Set = Box<[bool; 256]>;

#[derive(Debug, Clone)]
enum Node {
    Empty,
    Byte(u8),
    Any,
    Class(Set),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: u32,
        greedy: bool,
    },
}

#[derive(Debug, Clone)]
pub struct Regex {
    root: Node,
    first: Option<Set>,
    gave_up: Arc<AtomicBool>,
}

/// Shown when the step limit means a match may have been missed.
pub const GAVE_UP: &str = "Pattern too complex: some positions were not checked. Simplify it.";

fn empty_set() -> Set {
    Box::new([false; 256])
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    icase: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn literal(&self, b: u8) -> Node {
        if self.icase && b.is_ascii_alphabetic() {
            let mut set = empty_set();
            set[usize::from(b.to_ascii_lowercase())] = true;
            set[usize::from(b.to_ascii_uppercase())] = true;
            Node::Class(set)
        } else {
            Node::Byte(b)
        }
    }

    fn alt(&mut self) -> Result<Node, String> {
        let mut alts = vec![self.cat()?];
        while self.peek() == Some(b'|') {
            self.i += 1;
            alts.push(self.cat()?);
        }
        Ok(if alts.len() == 1 {
            alts.remove(0)
        } else {
            Node::Alt(alts)
        })
    }

    fn cat(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == b'|' || c == b')' {
                break;
            }
            items.push(self.repeat()?);
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.remove(0),
            _ => Node::Cat(items),
        })
    }

    fn counts(&mut self) -> Option<(u32, u32)> {
        let save = self.i;
        let number = |p: &mut Self| {
            let start = p.i;
            while p.peek().is_some_and(|c| c.is_ascii_digit()) {
                p.i += 1;
            }
            std::str::from_utf8(&p.s[start..p.i])
                .ok()?
                .parse::<u32>()
                .ok()
        };
        self.i += 1;
        let min = number(self);
        let result = match (min, self.peek()) {
            (Some(n), Some(b'}')) => {
                self.i += 1;
                Some((n, n))
            }
            (Some(n), Some(b',')) => {
                self.i += 1;
                let max = number(self);
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    Some((n, max.unwrap_or(INF)))
                } else {
                    None
                }
            }
            _ => None,
        };
        if result.is_none() {
            self.i = save;
        }
        result
    }

    fn repeat(&mut self) -> Result<Node, String> {
        let mut node = self.atom()?;
        loop {
            let (min, max) = match self.peek() {
                Some(b'*') => {
                    self.i += 1;
                    (0, INF)
                }
                Some(b'+') => {
                    self.i += 1;
                    (1, INF)
                }
                Some(b'?') => {
                    self.i += 1;
                    (0, 1)
                }
                Some(b'{') => match self.counts() {
                    Some(c) => c,
                    None => return Ok(node),
                },
                _ => return Ok(node),
            };
            if max < min {
                return Err("repeat count has min greater than max".to_string());
            }
            let greedy = if self.peek() == Some(b'?') {
                self.i += 1;
                false
            } else {
                true
            };
            node = Node::Repeat {
                node: Box::new(node),
                min,
                max,
                greedy,
            };
        }
    }

    fn hex_escape(&mut self) -> Result<u8, String> {
        let digits = self
            .s
            .get(self.i..self.i + 2)
            .ok_or("incomplete \\x escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\x escape")?;
        let v = u8::from_str_radix(text, 16).map_err(|_| "bad \\x escape".to_string())?;
        self.i += 2;
        Ok(v)
    }

    /// An escape inside or outside a class. `Ok(Err(set))` is a shorthand class.
    fn escape(&mut self) -> Result<Result<u8, Set>, String> {
        let c = self.peek().ok_or("pattern ends with a backslash")?;
        self.i += 1;
        let shorthand = |f: fn(u8) -> bool, negate: bool| {
            let mut set = empty_set();
            for b in 0..=255u8 {
                set[usize::from(b)] = f(b) != negate;
            }
            Err(set)
        };
        Ok(match c {
            b'x' => Ok(self.hex_escape()?),
            b'n' => Ok(b'\n'),
            b'r' => Ok(b'\r'),
            b't' => Ok(b'\t'),
            b'0' => Ok(0),
            b'd' => shorthand(|b| b.is_ascii_digit(), false),
            b'D' => shorthand(|b| b.is_ascii_digit(), true),
            b'w' => shorthand(|b| b.is_ascii_alphanumeric() || b == b'_', false),
            b'W' => shorthand(|b| b.is_ascii_alphanumeric() || b == b'_', true),
            b's' => shorthand(
                |b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C),
                false,
            ),
            b'S' => shorthand(
                |b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C),
                true,
            ),
            other => Ok(other),
        })
    }

    fn class(&mut self) -> Result<Node, String> {
        let negate = self.peek() == Some(b'^');
        if negate {
            self.i += 1;
        }
        let mut set = empty_set();
        let mut first = true;
        loop {
            let c = self.peek().ok_or("unterminated character class")?;
            self.i += 1;
            if c == b']' && !first {
                break;
            }
            first = false;
            let lo = if c == b'\\' {
                match self.escape()? {
                    Ok(b) => b,
                    Err(shorthand) => {
                        for (slot, on) in set.iter_mut().zip(shorthand.iter()) {
                            *slot |= *on;
                        }
                        continue;
                    }
                }
            } else {
                c
            };
            let mut hi = lo;
            if self.peek() == Some(b'-') && self.s.get(self.i + 1).is_some_and(|&n| n != b']') {
                self.i += 1;
                let n = self.peek().ok_or("unterminated character class")?;
                self.i += 1;
                hi = if n == b'\\' {
                    match self.escape()? {
                        Ok(b) => b,
                        Err(_) => return Err("a class shorthand cannot end a range".to_string()),
                    }
                } else {
                    n
                };
                if hi < lo {
                    return Err("class range is reversed".to_string());
                }
            }
            for b in lo..=hi {
                set[usize::from(b)] = true;
                if self.icase && b.is_ascii_alphabetic() {
                    set[usize::from(b.to_ascii_lowercase())] = true;
                    set[usize::from(b.to_ascii_uppercase())] = true;
                }
            }
        }
        if negate {
            for slot in set.iter_mut() {
                *slot = !*slot;
            }
        }
        Ok(Node::Class(set))
    }

    fn atom(&mut self) -> Result<Node, String> {
        let c = self.peek().ok_or("unexpected end of pattern")?;
        self.i += 1;
        match c {
            b'(' => {
                if self.s[self.i..].starts_with(b"?:") {
                    self.i += 2;
                } else if self.s[self.i..].starts_with(b"?") {
                    return Err("only (?:...) and a leading (?i) are supported".to_string());
                }
                let inner = self.alt()?;
                if self.peek() != Some(b')') {
                    return Err("missing closing parenthesis".to_string());
                }
                self.i += 1;
                Ok(inner)
            }
            b'[' => self.class(),
            b'.' => Ok(Node::Any),
            b'\\' => Ok(match self.escape()? {
                Ok(b) => self.literal(b),
                Err(set) => Node::Class(set),
            }),
            b'*' | b'+' | b'?' => Err("nothing to repeat".to_string()),
            b'^' | b'$' => Err("anchors (^ and $) are not supported".to_string()),
            other => Ok(self.literal(other)),
        }
    }
}

fn first_set(node: &Node, set: &mut [bool; 256]) -> bool {
    match node {
        Node::Empty => true,
        Node::Byte(b) => {
            set[usize::from(*b)] = true;
            false
        }
        Node::Any => {
            set.fill(true);
            false
        }
        Node::Class(c) => {
            for (slot, on) in set.iter_mut().zip(c.iter()) {
                *slot |= *on;
            }
            false
        }
        Node::Cat(items) => {
            for n in items {
                if !first_set(n, set) {
                    return false;
                }
            }
            true
        }
        Node::Alt(items) => {
            let mut nullable = false;
            for n in items {
                nullable |= first_set(n, set);
            }
            nullable
        }
        Node::Repeat { node, min, .. } => first_set(node, set) || *min == 0,
    }
}

/// Compile `pattern`. Matching is on raw bytes; non-ASCII text matches its
/// UTF-8 bytes.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let (body, icase) = match pattern.strip_prefix("(?i)") {
        Some(rest) => (rest, true),
        None => (pattern, false),
    };
    if body.is_empty() {
        return Err("Enter a pattern".to_string());
    }
    let mut parser = Parser {
        s: body.as_bytes(),
        i: 0,
        icase,
    };
    let root = parser.alt()?;
    if parser.i < parser.s.len() {
        return Err("unmatched closing parenthesis".to_string());
    }
    let mut set = empty_set();
    let nullable = first_set(&root, &mut set);
    Ok(Regex {
        root,
        first: if nullable { None } else { Some(set) },
        gave_up: Arc::default(),
    })
}

struct Matcher<'a> {
    s: &'a [u8],
    steps: u64,
}

type Cont<'c, 'a> = &'c mut dyn FnMut(&mut Matcher<'a>, usize) -> bool;

impl<'a> Matcher<'a> {
    fn run(&mut self, node: &Node, i: usize, k: Cont<'_, 'a>) -> bool {
        self.steps += 1;
        if self.steps > STEP_LIMIT {
            return false;
        }
        match node {
            Node::Empty => k(self, i),
            Node::Byte(b) => i < self.s.len() && self.s[i] == *b && k(self, i + 1),
            Node::Any => i < self.s.len() && k(self, i + 1),
            Node::Class(set) => i < self.s.len() && set[usize::from(self.s[i])] && k(self, i + 1),
            Node::Cat(items) => self.cat(items, 0, i, k),
            Node::Alt(items) => {
                for n in items {
                    if self.run(n, i, k) {
                        return true;
                    }
                }
                false
            }
            Node::Repeat {
                node,
                min,
                max,
                greedy,
            } => self.rep(node, *min, *max, *greedy, 0, i, k),
        }
    }

    fn cat(&mut self, items: &[Node], idx: usize, i: usize, k: Cont<'_, 'a>) -> bool {
        if idx == items.len() {
            return k(self, i);
        }
        self.run(&items[idx], i, &mut |m, j| m.cat(items, idx + 1, j, k))
    }

    #[allow(clippy::too_many_arguments)]
    fn rep(
        &mut self,
        node: &Node,
        min: u32,
        max: u32,
        greedy: bool,
        count: u32,
        i: usize,
        k: Cont<'_, 'a>,
    ) -> bool {
        if self.steps > STEP_LIMIT {
            return false;
        }
        let can_more = count < max;
        if greedy {
            if can_more {
                let hit = self.run(node, i, &mut |m, j| {
                    if j == i && count >= min {
                        false
                    } else {
                        m.rep(node, min, max, greedy, count + 1, j, k)
                    }
                });
                if hit {
                    return true;
                }
            }
            count >= min && k(self, i)
        } else {
            if count >= min && k(self, i) {
                return true;
            }
            can_more
                && self.run(node, i, &mut |m, j| {
                    if j == i && count >= min {
                        false
                    } else {
                        m.rep(node, min, max, greedy, count + 1, j, k)
                    }
                })
        }
    }
}

impl Regex {
    /// True if any position hit the step limit during a search.
    pub fn gave_up(&self) -> bool {
        self.gave_up.load(Ordering::Relaxed)
    }

    fn match_at(&self, hay: &[u8], i: usize) -> Option<usize> {
        let mut m = Matcher { s: hay, steps: 0 };
        let mut end = None;
        let found = m.run(&self.root, i, &mut |_, j| {
            if j > i {
                end = Some(j);
                true
            } else {
                false
            }
        });
        if m.steps > STEP_LIMIT {
            self.gave_up.store(true, Ordering::Relaxed);
        }
        if found {
            end
        } else {
            None
        }
    }

    /// First non-empty match starting at or after `start`: `(start, end)`.
    pub fn find_at(&self, hay: &[u8], start: usize) -> Option<(usize, usize)> {
        for i in start..hay.len() {
            if let Some(first) = &self.first {
                if !first[usize::from(hay[i])] {
                    continue;
                }
            }
            if let Some(end) = self.match_at(hay, i) {
                return Some((i, end));
            }
        }
        None
    }
}

/// All matches as `(offset, length)`, in order.
pub fn find_all(
    buffer: &ChunkedBuffer,
    re: &Regex,
    limit: usize,
    ctl: &Control,
) -> Vec<(u64, u64)> {
    let total = buffer.total_size();
    let mut out = Vec::new();
    let mut pos = 0u64;
    while pos < total && out.len() < limit && !ctl.cancelled() {
        let window = buffer.read_slice(pos, WINDOW + OVERLAP);
        if window.is_empty() {
            break;
        }
        let end_reached = window.len() < WINDOW + OVERLAP;
        let limit_start = if end_reached { window.len() } else { WINDOW };
        let mut i = 0;
        while i < limit_start {
            match re.find_at(&window, i) {
                Some((s, e)) if s < limit_start => {
                    out.push((pos + s as u64, (e - s) as u64));
                    if out.len() >= limit {
                        return out;
                    }
                    i = e.max(s + 1);
                }
                _ => break,
            }
        }
        if end_reached {
            break;
        }
        pos += WINDOW as u64;
        ctl.report(pos, total);
    }
    out
}

/// First match starting at or after `start`.
pub fn find_next(
    buffer: &ChunkedBuffer,
    re: &Regex,
    start: u64,
    ctl: &Control,
) -> Option<(u64, u64)> {
    let total = buffer.total_size();
    let mut pos = start;
    while pos < total && !ctl.cancelled() {
        let window = buffer.read_slice(pos, WINDOW + OVERLAP);
        if window.is_empty() {
            break;
        }
        let end_reached = window.len() < WINDOW + OVERLAP;
        let limit_start = if end_reached { window.len() } else { WINDOW };
        if let Some((s, e)) = re.find_at(&window, 0) {
            if s < limit_start {
                return Some((pos + s as u64, (e - s) as u64));
            }
        }
        if end_reached {
            break;
        }
        pos += WINDOW as u64;
        ctl.report(pos, total);
    }
    None
}

/// Last match starting at or before `start`.
pub fn find_prev(
    buffer: &ChunkedBuffer,
    re: &Regex,
    start: u64,
    ctl: &Control,
) -> Option<(u64, u64)> {
    let total = buffer.total_size();
    if total == 0 {
        return None;
    }
    let mut hi = start.min(total - 1) + 1;
    while hi > 0 && !ctl.cancelled() {
        let lo = hi.saturating_sub(WINDOW as u64);
        let window = buffer.read_slice(lo, (hi - lo) as usize + OVERLAP);
        let limit_start = (hi - lo) as usize;
        let mut best = None;
        let mut i = 0;
        while i < limit_start {
            match re.find_at(&window, i) {
                Some((s, e)) if s < limit_start => {
                    best = Some((lo + s as u64, (e - s) as u64));
                    i = e.max(s + 1);
                }
                _ => break,
            }
        }
        if best.is_some() {
            return best;
        }
        hi = lo;
        ctl.report(total.saturating_sub(hi), total);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    fn find(pattern: &str, text: &[u8]) -> Option<(usize, usize)> {
        compile(pattern).unwrap().find_at(text, 0)
    }

    #[test]
    fn literals_classes_and_escapes() {
        assert_eq!(find("abc", b"xxabcxx"), Some((2, 5)));
        assert_eq!(find("a.c", b"xabcx"), Some((1, 4)));
        assert_eq!(find("[0-9]+", b"id=1234;"), Some((3, 7)));
        assert_eq!(find("[^a-c]+", b"abcxyzabc"), Some((3, 6)));
        assert_eq!(find(r"\x41\x42", b"zABz"), Some((1, 3)));
        assert_eq!(find(r"\d\d", b"a12b"), Some((1, 3)));
        assert_eq!(find(r"\w+", b"  foo_1 "), Some((2, 7)));
        assert_eq!(find(r"[\x00-\x08]", b"ab\x05"), Some((2, 3)));
        assert_eq!(find(r"a\.b", b"axb a.b"), Some((4, 7)));
        assert_eq!(find("zzz", b"abc"), None);
    }

    #[test]
    fn groups_alternation_and_repeats() {
        assert_eq!(find("cat|dog", b"hotdog"), Some((3, 6)));
        assert_eq!(find("(ab)+", b"xababab"), Some((1, 7)));
        assert_eq!(find("(?:ab|cd)e", b"xcde"), Some((1, 4)));
        assert_eq!(find("a{2,3}", b"caaaa"), Some((1, 4)));
        assert_eq!(find("a{2}", b"aaa"), Some((0, 2)));
        assert_eq!(find("a{2,}", b"baaaa"), Some((1, 5)));
        assert_eq!(find("ab?c", b"ac abc"), Some((0, 2)));
        assert_eq!(find("a.*c", b"abcabc"), Some((0, 6)));
        assert_eq!(find("a.*?c", b"abcabc"), Some((0, 3)));
        assert_eq!(find("x{", b"x{"), Some((0, 2)));
    }

    #[test]
    fn case_insensitive_and_non_empty() {
        assert_eq!(find("(?i)http", b"see HtTp"), Some((4, 8)));
        assert_eq!(find("(?i)[a-c]+", b"xxABc"), Some((2, 5)));
        assert_eq!(find("a*", b"bbb"), None);
        assert_eq!(find("a*", b"bab"), Some((1, 2)));
        assert_eq!(find("(a|ab)(c|bcd)", b"abcd"), Some((0, 4)));
    }

    #[test]
    fn errors_are_reported() {
        for bad in [
            "", "(", ")", "[a", "*a", "a**b", "^a", "a$", r"\", "[z-a]", "(?=a)", "a{3,2}",
        ] {
            if bad == "a**b" {
                assert!(compile(bad).is_ok(), "stacked repeats are allowed");
            } else {
                assert!(compile(bad).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn catastrophic_patterns_terminate() {
        let hay = vec![b'a'; 28];
        let re = compile("(a+)+b").unwrap();
        assert_eq!(re.find_at(&hay, 0), None);
    }

    fn buffer(data: &[u8]) -> (TempFile, ChunkedBuffer) {
        let t = TempFile::with_bytes("r.bin", data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        (t, b)
    }

    #[test]
    fn search_over_a_buffer_in_both_directions() {
        let (_t, b) = buffer(b"one 12 two 345 three 6789");
        let re = compile("[0-9]+").unwrap();
        let ctl = Control::new();
        assert_eq!(find_all(&b, &re, 10, &ctl), vec![(4, 2), (11, 3), (21, 4)]);
        assert_eq!(find_all(&b, &re, 2, &ctl).len(), 2);
        assert_eq!(find_next(&b, &re, 6, &ctl), Some((11, 3)));
        assert_eq!(find_next(&b, &re, 25, &ctl), None);
        assert_eq!(find_prev(&b, &re, 20, &ctl), Some((11, 3)));
        assert_eq!(find_prev(&b, &re, 3, &ctl), None);
        assert_eq!(find_prev(&b, &re, 1000, &ctl), Some((21, 4)));
    }

    #[test]
    fn matches_across_window_boundaries_are_found_once() {
        let mut data = vec![b'.'; 2 * WINDOW + 100];
        let at = WINDOW - 3;
        data[at..at + 6].copy_from_slice(b"needle");
        data[2 * WINDOW + 50..2 * WINDOW + 56].copy_from_slice(b"needle");
        let (_t, b) = buffer(&data);
        let re = compile("need.e").unwrap();
        let ctl = Control::new();
        assert_eq!(
            find_all(&b, &re, 10, &ctl),
            vec![(at as u64, 6), ((2 * WINDOW + 50) as u64, 6)]
        );
        assert_eq!(
            find_next(&b, &re, (at + 1) as u64, &ctl),
            Some(((2 * WINDOW + 50) as u64, 6))
        );
        assert_eq!(
            find_prev(&b, &re, (2 * WINDOW) as u64, &ctl),
            Some((at as u64, 6))
        );
    }

    #[test]
    fn cancelled_search_returns_nothing() {
        let (_t, b) = buffer(b"abc");
        let ctl = Control::new();
        ctl.cancel();
        assert!(find_all(&b, &compile("b").unwrap(), 10, &ctl).is_empty());
    }
}
