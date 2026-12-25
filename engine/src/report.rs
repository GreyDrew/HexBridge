//! Analysis reports (HTML or JSON) for a file: identification, hashes,
//! entropy, indicators, carved files and bookmarks.

use crate::analysis;
use crate::document::{ChunkedBuffer, Control};
use crate::formats;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct ReportOptions {
    pub json: bool,
    pub case_name: String,
    pub examiner: String,
    pub notes: String,
    pub version: String,
    pub dirty: bool,
    pub bookmarks: Vec<(u64, u64, String)>,
}

impl ReportOptions {
    /// Parse the unit-separator encoded form used by the GUI bridge:
    /// `format \x1F case \x1F examiner \x1F notes \x1F version \x1F dirty \x1F
    /// bookmarks`, where bookmarks are `offset|length|name` joined by `\x1E`.
    pub fn parse(text: &str) -> ReportOptions {
        let mut parts = text.split('\u{1F}');
        let mut next = || parts.next().unwrap_or("").to_string();
        let format = next();
        let case_name = next();
        let examiner = next();
        let notes = next();
        let version = next();
        let dirty = next() == "1";
        let bookmarks = next()
            .split('\u{1E}')
            .filter(|l| !l.is_empty())
            .filter_map(|l| {
                let mut f = l.splitn(3, '|');
                Some((
                    f.next()?.parse().ok()?,
                    f.next()?.parse().ok()?,
                    f.next()?.to_string(),
                ))
            })
            .collect();
        ReportOptions {
            json: format == "json",
            case_name,
            examiner,
            notes,
            version,
            dirty,
            bookmarks,
        }
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `YYYY-MM-DD HH:MM:SS UTC` for seconds since the Unix epoch.
pub fn format_utc(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Facts {
    path: String,
    size: u64,
    modified: String,
    format_name: String,
    hashes: Vec<(&'static str, String)>,
    entropy_mean: f32,
    entropy_high: usize,
    entropy_blocks: usize,
    indicators: Vec<analysis::StringHit>,
    string_count: usize,
    carved: Vec<analysis::CarveHit>,
}

const MAX_INDICATORS: usize = 1000;

fn gather(buffer: &ChunkedBuffer, ctl: &Control) -> Facts {
    let size = buffer.total_size();
    let path = buffer
        .path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let modified = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .map(|t| format_utc(unix_secs(t)))
        .unwrap_or_else(|_| "unknown".to_string());
    let format_name = formats::identify_and_parse(&buffer.read_slice(0, 64 * 1024))
        .0
        .to_string();

    let mut hashes = Vec::new();
    let mut blocks = Vec::new();
    let mut strings = Vec::new();
    let mut carved = Vec::new();
    ctl.report(0, 5);
    if !ctl.cancelled() {
        hashes = analysis::hash_range_ctl(buffer, 0, size, ctl);
        ctl.report(1, 5);
    }
    if !ctl.cancelled() {
        blocks = analysis::entropy_blocks_ctl(buffer, 256, ctl);
        ctl.report(2, 5);
    }
    if !ctl.cancelled() {
        strings = analysis::extract_strings_ctl(buffer, 5, true, 200_000, ctl);
        ctl.report(3, 5);
    }
    if !ctl.cancelled() {
        carved = analysis::carve_ctl(buffer, 5000, ctl);
        ctl.report(4, 5);
    }

    let entropy_mean = if blocks.is_empty() {
        0.0
    } else {
        blocks.iter().sum::<f32>() / blocks.len() as f32
    };
    let string_count = strings.len();
    let indicators = strings
        .into_iter()
        .filter(|s| !s.kind.is_empty())
        .take(MAX_INDICATORS)
        .collect();
    Facts {
        path,
        size,
        modified,
        format_name,
        hashes,
        entropy_mean,
        entropy_high: blocks.iter().filter(|&&v| v >= 7.2).count(),
        entropy_blocks: blocks.len(),
        indicators,
        string_count,
        carved,
    }
}

fn html(f: &Facts, o: &ReportOptions, generated: &str) -> String {
    let mut h = String::new();
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<title>HexBridge analysis report</title>\n<style>\n");
    h.push_str(
        ":root{color-scheme:light dark;--bg:#fff;--fg:#1d2125;--muted:#6b7480;--line:#d7dce1;--head:#f1f3f5;--accent:#c27a00}\n\
@media (prefers-color-scheme:dark){:root{--bg:#1b1d1f;--fg:#dfe1e3;--muted:#8d949b;--line:#3a3e42;--head:#2a2d30;--accent:#f5a623}}\n\
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);max-width:960px;margin:2rem auto;padding:0 1rem}\n\
h1{font-size:1.6rem;margin-bottom:.2rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:2px solid var(--accent);padding-bottom:.2rem}\n\
.muted{color:var(--muted)}table{border-collapse:collapse;width:100%;margin:.6rem 0}th,td{border:1px solid var(--line);padding:.35rem .6rem;text-align:left;vertical-align:top}\n\
th{background:var(--head)}td.mono,.mono{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:.9em;word-break:break-all}\n\
.warn{border-left:4px solid var(--accent);padding:.4rem .8rem;background:var(--head)}\n",
    );
    h.push_str("</style></head><body>\n<h1>HexBridge analysis report</h1>\n");
    h.push_str(&format!(
        "<p class=\"muted\">Generated {} by HexBridge {}</p>\n",
        html_escape(generated),
        html_escape(&o.version)
    ));
    if o.dirty {
        h.push_str("<p class=\"warn\">The analysed contents include edits that were not saved to disk.</p>\n");
    }
    h.push_str("<h2>File</h2>\n<table>\n");
    let mut row = |k: &str, v: &str, mono: bool| {
        h.push_str(&format!(
            "<tr><th>{}</th><td{}>{}</td></tr>\n",
            html_escape(k),
            if mono { " class=\"mono\"" } else { "" },
            html_escape(v)
        ));
    };
    if !o.case_name.is_empty() {
        row("Case", &o.case_name, false);
    }
    if !o.examiner.is_empty() {
        row("Examiner", &o.examiner, false);
    }
    row("Path", &f.path, true);
    row("Size", &format!("{} bytes", f.size), false);
    row("Modified", &f.modified, false);
    row("Detected format", &f.format_name, false);
    row(
        "Entropy",
        &format!(
            "average {:.2} bits/byte; {} of {} blocks at or above 7.2 (compressed or encrypted)",
            f.entropy_mean, f.entropy_high, f.entropy_blocks
        ),
        false,
    );
    row("Strings found", &f.string_count.to_string(), false);
    h.push_str("</table>\n<h2>Hashes</h2>\n<table>\n");
    for (name, value) in &f.hashes {
        h.push_str(&format!(
            "<tr><th>{}</th><td class=\"mono\">{}</td></tr>\n",
            name, value
        ));
    }
    h.push_str("</table>\n");
    if !o.notes.trim().is_empty() {
        h.push_str(&format!(
            "<h2>Notes</h2>\n<p style=\"white-space:pre-wrap\">{}</p>\n",
            html_escape(&o.notes)
        ));
    }
    if !o.bookmarks.is_empty() {
        h.push_str(
            "<h2>Bookmarks</h2>\n<table><tr><th>Offset</th><th>Length</th><th>Name</th></tr>\n",
        );
        for (off, len, name) in &o.bookmarks {
            h.push_str(&format!(
                "<tr><td class=\"mono\">0x{off:X}</td><td>{len}</td><td>{}</td></tr>\n",
                html_escape(name)
            ));
        }
        h.push_str("</table>\n");
    }
    h.push_str(&format!("<h2>Indicators ({})</h2>\n", f.indicators.len()));
    if f.indicators.is_empty() {
        h.push_str("<p class=\"muted\">No URLs, e-mail addresses, IP addresses, domains, paths or registry keys found.</p>\n");
    } else {
        h.push_str("<table><tr><th>Kind</th><th>Offset</th><th>Encoding</th><th>Text</th></tr>\n");
        for s in &f.indicators {
            let text: String = s.text.chars().take(200).collect();
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">0x{:X}</td><td>{}</td><td class=\"mono\">{}</td></tr>\n",
                s.kind,
                s.offset,
                if s.wide { "UTF-16" } else { "ASCII" },
                html_escape(&text)
            ));
        }
        h.push_str("</table>\n");
        if f.indicators.len() >= MAX_INDICATORS {
            h.push_str("<p class=\"muted\">List truncated at 1000 indicators.</p>\n");
        }
    }
    h.push_str(&format!(
        "<h2>Embedded files found by signature ({})</h2>\n",
        f.carved.len()
    ));
    if f.carved.is_empty() {
        h.push_str("<p class=\"muted\">None.</p>\n");
    } else {
        h.push_str("<table><tr><th>Offset</th><th>Size</th><th>Type</th></tr>\n");
        for c in &f.carved {
            h.push_str(&format!(
                "<tr><td class=\"mono\">0x{:X}</td><td>{} bytes</td><td>{}</td></tr>\n",
                c.offset, c.size, c.kind
            ));
        }
        h.push_str("</table>\n");
    }
    h.push_str("<p class=\"muted\">Hashes are CRC-32, MD5, SHA-1, SHA-256 and SHA-512 of the whole file. Verify important results with a second tool.</p>\n</body></html>\n");
    h
}

fn json(f: &Facts, o: &ReportOptions, generated: &str) -> String {
    let mut j = String::from("{\n");
    j.push_str(&format!(
        "  \"generated\": {},\n  \"tool\": {},\n",
        json_escape(generated),
        json_escape(&format!("HexBridge {}", o.version))
    ));
    j.push_str(&format!(
        "  \"case\": {},\n  \"examiner\": {},\n  \"notes\": {},\n",
        json_escape(&o.case_name),
        json_escape(&o.examiner),
        json_escape(&o.notes)
    ));
    j.push_str(&format!("  \"unsaved_edits_included\": {},\n", o.dirty));
    j.push_str(&format!(
        "  \"file\": {{ \"path\": {}, \"size\": {}, \"modified\": {}, \"format\": {} }},\n",
        json_escape(&f.path),
        f.size,
        json_escape(&f.modified),
        json_escape(&f.format_name)
    ));
    j.push_str("  \"hashes\": {");
    for (i, (name, value)) in f.hashes.iter().enumerate() {
        j.push_str(&format!(
            "{} {}: {}",
            if i == 0 { "" } else { "," },
            json_escape(name),
            json_escape(value)
        ));
    }
    j.push_str(" },\n");
    j.push_str(&format!(
        "  \"entropy\": {{ \"mean\": {:.4}, \"blocks\": {}, \"blocks_at_or_above_7_2\": {} }},\n  \"string_count\": {},\n",
        f.entropy_mean, f.entropy_blocks, f.entropy_high, f.string_count
    ));
    j.push_str("  \"bookmarks\": [");
    for (i, (off, len, name)) in o.bookmarks.iter().enumerate() {
        j.push_str(&format!(
            "{} {{ \"offset\": {off}, \"length\": {len}, \"name\": {} }}",
            if i == 0 { "" } else { "," },
            json_escape(name)
        ));
    }
    j.push_str(" ],\n  \"indicators\": [");
    for (i, s) in f.indicators.iter().enumerate() {
        j.push_str(&format!(
            "{} {{ \"kind\": {}, \"offset\": {}, \"wide\": {}, \"text\": {} }}",
            if i == 0 { "" } else { "," },
            json_escape(s.kind),
            s.offset,
            s.wide,
            json_escape(&s.text.chars().take(200).collect::<String>())
        ));
    }
    j.push_str(" ],\n  \"carved\": [");
    for (i, c) in f.carved.iter().enumerate() {
        j.push_str(&format!(
            "{} {{ \"offset\": {}, \"size\": {}, \"type\": {}, \"ext\": {} }}",
            if i == 0 { "" } else { "," },
            c.offset,
            c.size,
            json_escape(c.kind),
            json_escape(c.ext)
        ));
    }
    j.push_str(" ]\n}\n");
    j
}

/// Build the report text. Returns an empty string if `ctl` was cancelled.
pub fn build_report(buffer: &ChunkedBuffer, opts: &ReportOptions, ctl: &Control) -> String {
    let facts = gather(buffer, ctl);
    if ctl.cancelled() {
        return String::new();
    }
    let generated = format_utc(unix_secs(SystemTime::now()));
    if opts.json {
        json(&facts, opts, &generated)
    } else {
        html(&facts, opts, &generated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempFile;

    #[test]
    fn utc_formatting_matches_known_dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_000_000_000), "2001-09-09 01:46:40 UTC");
        assert_eq!(format_utc(1_709_164_800), "2024-02-29 00:00:00 UTC");
        assert_eq!(format_utc(4_102_444_800), "2100-01-01 00:00:00 UTC");
    }

    #[test]
    fn options_round_trip_from_the_bridge_encoding() {
        let text = "json\u{1F}Case 7\u{1F}Alex\u{1F}line1\nline2\u{1F}1.0.0\u{1F}1\u{1F}16|4|header\u{1E}32|8|a|b";
        let o = ReportOptions::parse(text);
        assert!(o.json && o.dirty);
        assert_eq!(
            (o.case_name.as_str(), o.examiner.as_str()),
            ("Case 7", "Alex")
        );
        assert_eq!(o.notes, "line1\nline2");
        assert_eq!(
            o.bookmarks,
            vec![(16, 4, "header".to_string()), (32, 8, "a|b".to_string())]
        );
        assert!(!ReportOptions::parse("html").json);
    }

    fn sample() -> (TempFile, ChunkedBuffer) {
        let mut data = b"MZ".to_vec();
        data.extend(b" visit http://evil.example.com/x <b>& 10.0.0.1 ");
        let t = TempFile::with_bytes("rep.bin", &data);
        let mut b = ChunkedBuffer::new();
        b.open(t.path_str()).unwrap();
        (t, b)
    }

    #[test]
    fn html_report_contains_the_facts_and_escapes() {
        let (t, b) = sample();
        let opts = ReportOptions {
            case_name: "C-1".into(),
            examiner: "<Examiner>".into(),
            notes: "a & b".into(),
            version: "1.0.0".into(),
            bookmarks: vec![(2, 4, "start".into())],
            ..Default::default()
        };
        let html = build_report(&b, &opts, &Control::new());
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("&lt;Examiner&gt;"));
        assert!(html.contains("a &amp; b"));
        assert!(html.contains("http://evil.example.com/x"));
        assert!(html.contains("10.0.0.1"));
        assert!(html.contains("PE Executable (Windows)"));
        assert!(html.contains("start"));
        assert!(html.contains(&t.path_str().replace('&', "&amp;")));
        assert!(html.contains("SHA-256"));
    }

    #[test]
    fn json_report_is_well_formed_enough() {
        let (_t, b) = sample();
        let opts = ReportOptions {
            json: true,
            notes: "quote \" and \\ slash\nnewline".into(),
            ..Default::default()
        };
        let text = build_report(&b, &opts, &Control::new());
        assert!(text.contains("\"notes\": \"quote \\\" and \\\\ slash\\nnewline\""));
        assert!(text.contains("\"kind\": \"URL\""));
        let opens = text.matches('{').count();
        assert_eq!(opens, text.matches('}').count());
        assert_eq!(text.matches('[').count(), text.matches(']').count());
    }

    #[test]
    fn cancelled_report_is_empty() {
        let (_t, b) = sample();
        let ctl = Control::new();
        ctl.cancel();
        assert!(build_report(&b, &ReportOptions::default(), &ctl).is_empty());
    }
}
