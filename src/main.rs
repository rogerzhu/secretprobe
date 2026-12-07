// secretprobe — a fast secret & token scanner (Shannon entropy + regex rules + weak-password dictionary)
//
// Scans files for high-entropy lines (candidate secrets) using Shannon entropy,
// plus a gitleaks-style regex rule library that identifies known secret types
// (see the `rules` module). The base behavior mirrors the original Go
// implementation (main.go): same CLI flags, filters, top-K ranking and output
// formats. Intentional deviations from the Go original are noted inline with
// "DEVIATION".

mod dictionary;
mod rules;

use regex::Regex;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Character-frequency map with a FIXED-seed hasher. The default
/// `RandomState` is seeded per thread *and* per process, so a map's iteration
/// order — and thus the ulp-level float sum in the entropy calculation — would
/// otherwise differ between threads and runs. A fixed seed makes the sum
/// bit-identical for the same input, which the result sort relies on. Hash
/// function is the same SipHash13, so speed is unaffected.
type CharCounts = HashMap<char, i64, BuildHasherDefault<DefaultHasher>>;

// ---------- defaults (same as Go) ----------

const MIN_CHARACTERS_DEFAULT: i64 = 8;
const RESULT_COUNT_DEFAULT: i64 = 10;
const EXTENSIONS_TO_IGNORE_DEFAULT: &str =
    ".pyc,yarn.lock,go.mod,go.sum,go.work.sum,package-lock.json,.wasm,.pdf";
// bufio.Scanner's default max token size; a longer line stops the scan (same as Go).
const MAX_SCAN_TOKEN: usize = 64 * 1024;

const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz";
const ALPHABET_PAIRS: &str = "aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz";

// ---------- CLI ----------

#[derive(Default)]
struct Config {
    binaries: bool,
    csv: bool,
    dict: String,
    discrete: bool,
    dumb: bool,
    ext: String,
    ignore_ext: String,
    ignore_ext_no_defaults: bool,
    include_hidden: bool,
    json: bool,
    list_rules: bool,
    min: i64,
    no_rules: bool,
    top: i64,
}

impl Config {
    fn with_defaults() -> Self {
        Config {
            min: MIN_CHARACTERS_DEFAULT,
            top: RESULT_COUNT_DEFAULT,
            ..Default::default()
        }
    }
}

/// Parses arguments with the same semantics as Go's flag package:
/// `-name`, `--name`, `-name=value`, `-name value`; bool flags take an
/// optional `=value`; parsing stops at the first non-flag argument or `--`.
fn parse_args(argv: &[String]) -> (Config, Vec<String>) {
    let mut cfg = Config::with_defaults();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].clone();
        if arg == "--" {
            positional.extend_from_slice(&argv[i + 1..]);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            positional.extend_from_slice(&argv[i..]);
            break;
        }
        let body = match arg.strip_prefix("--") {
            Some(rest) => rest,
            None => &arg[1..],
        };
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (body.to_string(), None),
        };
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            fail(&format!("bad flag syntax: {}", arg));
        }
        match name.as_str() {
            "binaries" => cfg.binaries = bool_val(&value, &name),
            "csv" => cfg.csv = bool_val(&value, &name),
            "discrete" => cfg.discrete = bool_val(&value, &name),
            "dumb" => cfg.dumb = bool_val(&value, &name),
            "ignore-ext-no-defaults" => cfg.ignore_ext_no_defaults = bool_val(&value, &name),
            "include-hidden" => cfg.include_hidden = bool_val(&value, &name),
            "json" => cfg.json = bool_val(&value, &name),
            "list-rules" => cfg.list_rules = bool_val(&value, &name),
            "no-rules" => cfg.no_rules = bool_val(&value, &name),
            "ext" => cfg.ext = next_value(argv, &mut i, &name, value),
            "dict" => cfg.dict = next_value(argv, &mut i, &name, value),
            "ignore-ext" => cfg.ignore_ext = next_value(argv, &mut i, &name, value),
            "min" => cfg.min = next_int(argv, &mut i, &name, value),
            "top" => cfg.top = next_int(argv, &mut i, &name, value),
            "h" | "help" => {
                print_usage();
                std::process::exit(0);
            }
            _ => fail(&format!("flag provided but not defined: -{}", name)),
        }
        i += 1;
    }
    (cfg, positional)
}

/// Value of a bool flag: absent value means true; `=value` must parse.
fn bool_val(value: &Option<String>, name: &str) -> bool {
    match value {
        None => true,
        Some(v) => match parse_bool(v) {
            Some(b) => b,
            None => fail(&format!(
                "invalid boolean value {:?} for -{}: parse error",
                v, name
            )),
        },
    }
}

fn next_value(argv: &[String], i: &mut usize, name: &str, value: Option<String>) -> String {
    match value {
        Some(v) => v,
        None => {
            if *i + 1 < argv.len() {
                *i += 1;
                argv[*i].clone()
            } else {
                fail(&format!("flag needs an argument: -{}", name));
            }
        }
    }
}

fn next_int(argv: &[String], i: &mut usize, name: &str, value: Option<String>) -> i64 {
    let v = next_value(argv, i, name, value);
    match v.parse::<i64>() {
        Ok(n) => n,
        Err(_) => fail(&format!("invalid value {:?} for flag -{}: parse error", v, name)),
    }
}

/// Go's strconv.ParseBool accepted values.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// failf equivalent: print error + usage to stderr, exit 2.
fn fail(msg: &str) -> ! {
    eprintln!("{}", msg);
    print_usage();
    std::process::exit(2);
}

fn print_usage() {
    let argv0 = std::env::args()
        .next()
        .unwrap_or_else(|| "secretprobe".to_string());
    let mut out = String::new();
    out.push_str(&format!("{} [flags] file1 file2 file3 ...\n", argv0));
    out.push_str("Example: secretprobe -top 10 -ext go,py,js,yaml,json .\n");
    out.push_str("Scans files for likely secrets: high-entropy strings, known secret formats (regex rules), and weak passwords. Each finding is tagged with a confidence tier (high/medium/low).\n");
    // Flag blocks in lexicographic order, like Go's flag.PrintDefaults
    // ("    \t" = four spaces + tab, matching Go's alignment).
    out.push_str("  -binaries\n    \tInclude binary files in search. Slows down the search and creates many false positives. A file is considered binary if the first line is not valid utf8.\n");
    out.push_str("  -csv\n    \tOutput results in CSV format\n");
    out.push_str("  -dict string\n    \tComma-separated paths to additional weak-password dictionary files (one entry per line). The embedded curated dictionary is always active; use -dict for large lists (e.g. rockyou).\n");
    out.push_str("  -discrete\n    \tOnly show the entropy and file, not the line containing the possible secret\n");
    out.push_str("  -dumb\n    \tJust dumb entropy. Disable filters that removes alphabets, urls, base64 encoded images and other false positives.\n");
    out.push_str("  -ext string\n    \tSearch only in files with these extensions. Comma separated list, e.g. -ext go,py,js (default all files)\n");
    out.push_str("  -ignore-ext string\n    \tIgnore files with these suffixes. Comma separated list, e.g. -ignore-ext min.css,_test.go,pdf,Test.php. Adds ignored extensions to the default ones.\n");
    out.push_str("  -ignore-ext-no-defaults\n    \tRemove the default ignored extensions (default .pyc,yarn.lock,go.mod,go.sum,go.work.sum,package-lock.json,.wasm,.pdf)\n");
    out.push_str("  -include-hidden\n    \tSearch in hidden files and folders (.git, .env...). Slows down the search.\n");
    out.push_str("  -json\n    \tOutput results in JSON format\n");
    out.push_str("  -list-rules\n    \tList the secret-type rules (name: description) and exit\n");
    out.push_str("  -min int\n    \tMinimum number of characters in the line to consider computing entropy (default 8)\n");
    out.push_str("  -no-rules\n    \tDisable secret-type rule detection and weak-password dictionary checks (entropy-only mode). Rules identify known secret formats (AWS, GitHub, JWT, private keys, ...).\n");
    out.push_str("  -top int\n    \tNumber of results to display (default 10)\n");
    eprint!("{}", out);
}

// ---------- entropy ----------

#[derive(Clone)]
struct Entropy {
    entropy: f64,
    file: String,
    line_num: usize,
    line: String,
    /// Names of secret-type rules matched on this line (empty if none).
    rules: Vec<&'static str>,
}

// Shannon entropy H = -sum(p * log2(p)) over character frequencies. The
// denominator is the byte length of the text (Go's len(text)), not the
// character count — kept for parity with the original, which matters only
// for non-ASCII text.
//
// A text field and a raw-byte field run through the same counter
// (entropy_raw): for valid-UTF-8 text the per-rune count and the byte-length
// denominator are identical, so one thread-local frequency table serves both
// instead of two.
fn entropy_of(text: &str) -> f64 {
    entropy_raw(text.as_bytes())
}

/// Canonical output order for entropy findings: entropy desc, then file asc,
/// then line asc, then the field text asc. A strict total order — two entries
/// rank "equal" only when they are identical — so neither top-K membership nor
/// output order can depend on the order fields happened to be collected in.
#[inline]
fn ranks_before(a: (f64, &str, usize, &str), b: (f64, &str, usize, &str)) -> bool {
    let (ae, af, al, at) = a;
    let (be, bf, bl, bt) = b;
    ae > be
        || (ae == be
            && (af < bf || (af == bf && (al < bl || (al == bl && at < bt)))))
}

/// Ordered top-K list of entropies, highest first (like Go's Entropies).
struct TopK {
    max: usize,
    items: Mutex<Vec<Entropy>>,
}

impl TopK {
    fn new(max: usize) -> Self {
        TopK {
            max,
            items: Mutex::new(Vec::with_capacity(max)),
        }
    }

    /// Add a field. The Entropy record is built only when it actually
    /// enters the top-K — a scan calls this millions of times and most
    /// fields are rejected, so building the record upfront would waste
    /// ~5 allocations per field (measured: the single biggest cost inside
    /// containers, where musl's allocator is slower than macOS's).
    ///
    /// Membership is decided by the canonical order (ranks_before), not by the
    /// order fields arrive in: a full list drops its worst entry only when the
    /// new field ranks before it. Ties are therefore broken by path/line/text
    /// instead of by the order threads finished in — the old "reject anything
    /// not strictly greater than the lowest" kept whichever tied fields
    /// happened to arrive first, so the same input produced a different
    /// finding set on every run.
    fn add(&self, entropy: f64, file: &str, line_num: usize, line: &str, disable_advanced_mode: bool) {
        // DEVIATION: Go panics on -top 0 (index out of range); we treat
        // top <= 0 as "show nothing".
        if self.max == 0 {
            return;
        }
        if !disable_advanced_mode && !passes_filters(line) {
            return;
        }
        let mut items = self.items.lock().unwrap();
        if items.len() == self.max {
            let worst = &items[items.len() - 1];
            // Borrow ends with this call, so items.pop() below is free to
            // mutate.
            let displaces = ranks_before(
                (entropy, file, line_num, line),
                (worst.entropy, worst.file.as_str(), worst.line_num, worst.line.as_str()),
            );
            if !displaces {
                return;
            }
            items.pop(); // drop the current worst
        } else if entropy <= 0.0 {
            // A not-yet-filled slot counts as entropy 0.0 (Go's zero value),
            // so zero-entropy words never enter the list.
            return;
        }
        let pos = items.partition_point(|x| {
            ranks_before(
                (x.entropy, x.file.as_str(), x.line_num, x.line.as_str()),
                (entropy, file, line_num, line),
            )
        });
        items.insert(
            pos,
            Entropy {
                entropy,
                file: file.to_string(),
                line_num,
                line: line.to_string(),
                rules: vec![],
            },
        );
    }

    fn results(&self) -> Vec<Entropy> {
        self.items.lock().unwrap().clone()
    }
}

/// Advanced-mode false-positive filters (disabled with -dumb).
/// Applied to the lowercased field with quotes removed, like Go.
fn passes_filters(line: &str) -> bool {
    let lower = line.to_lowercase();
    let stripped: String = lower.chars().filter(|c| *c != '\'' && *c != '"').collect();
    if media_base64_match(&stripped) {
        return false;
    }
    if stripped.starts_with("http") {
        return false;
    }
    if stripped.contains(ALPHABET) {
        return false;
    }
    if stripped.contains(ALPHABET_PAIRS) {
        return false;
    }
    true
}

/// True when `s` contains a base64 data URL: a media type (audio/video/image/
/// font), a `/`, a run of ASCII word-ish characters, then `;base64`. The
/// character class is spelled out because the regex crate's `\w` is
/// Unicode-aware; the input is pre-lowercased, so the lowercase prefixes match
/// case-sensitively. The pattern is compiled once.
fn media_base64_match(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(audio|video|image|font)/[-+.A-Za-z0-9_]+;base64").unwrap()
    })
    .is_match(s)
}

// ---------- file walking ----------

struct Opts {
    min_characters: i64,
    include_binary_files: bool,
    disable_advanced_mode: bool,
    rules_enabled: bool,
    extensions: Vec<String>,
    extensions_to_ignore: Vec<String>,
}

/// Serial metadata-only walk. The Go version interleaves walking and scanning
/// with goroutines; the result set is identical, so we walk first and then
/// scan files in parallel (bounded thread count).
fn collect_files(path: &str, explore_hidden: bool, out: &mut Vec<String>) {
    let info = match fs::metadata(path) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("Error reading file {}: {}", path, e);
            return;
        }
    };
    let name = base_name(path);
    if is_file_hidden(&name) && !explore_hidden {
        return;
    }
    if info.is_dir() {
        let entries = match fs::read_dir(path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error reading file {}: {}", path, e);
                return;
            }
        };
        for entry in entries {
            match entry {
                Ok(e) => {
                    let child = format!("{}/{}", path, e.file_name().to_string_lossy());
                    collect_files(&child, explore_hidden, out);
                }
                Err(e) => eprintln!("Error reading file {}: {}", path, e),
            }
        }
        // Go opens the directory itself here; the read fails silently and
        // produces no output, so we simply stop.
        return;
    }
    out.push(path.to_string());
}

/// filepath.Base semantics.
fn base_name(p: &str) -> String {
    if p == "/" {
        return "/".to_string();
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(i) => trimmed[i + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

fn is_file_hidden(filename: &str) -> bool {
    if filename == "." {
        return false;
    }
    let filename = filename.strip_prefix("./").unwrap_or(filename);
    filename.starts_with('.') || filename == "node_modules"
}

fn is_file_included(filename: &str, opts: &Opts) -> bool {
    for ext in &opts.extensions_to_ignore {
        if filename.ends_with(ext.as_str()) {
            return false;
        }
    }
    if opts.extensions.is_empty() {
        return true;
    }
    opts.extensions
        .iter()
        .any(|ext| filename.ends_with(ext.as_str()))
}

fn process_file(topk: &TopK, collector: &rules::Collector, file_name: &str, opts: &Opts) {
    if !is_file_included(&base_name(file_name), opts) {
        return;
    }
    let file = match File::open(file_name) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error reading file {}: {}", file_name, e);
            return;
        }
    };
    // 256KB read buffer: semantically identical to BufReader's 8KB default
    // (read_until assembles lines the same way), but cuts the number of
    // read syscalls ~32x — which matters inside containers, where file I/O
    // goes through virtiofs with ~0.4ms round-trip latency (measured: a
    // 26MB/500-file tree scans ~5x faster with the larger buffer).
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut buf: Vec<u8> = Vec::new();
    let mut line_num: usize = 0;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break, // EOF
            Ok(_) => {
                // Go's bufio.Scanner gives up on tokens (lines) longer than
                // 64KB ("token too long"); the error is unchecked, so the
                // file scan just ends there. The token excludes the trailing
                // newline (and CR).
                let mut tlen = buf.len();
                if tlen > 0 && buf[tlen - 1] == b'\n' {
                    tlen -= 1;
                }
                if tlen > 0 && buf[tlen - 1] == b'\r' {
                    tlen -= 1;
                }
                if tlen > MAX_SCAN_TOKEN {
                    break;
                }
            }
            Err(_) => break, // Go never checks scanner errors
        }
        line_num += 1;
        let valid = std::str::from_utf8(&buf).is_ok();
        if line_num == 1 && !opts.include_binary_files && !valid {
            break; // binary file
        }
        if valid {
            // Fast path: byte-identical to Go.
            let line = std::str::from_utf8(&buf).unwrap().trim(); // Go's strings.TrimSpace
            if opts.rules_enabled {
                collector.scan_line(file_name, line_num, line);
            }
            for field in line.split_whitespace() {
                if (field.len() as i64) < opts.min_characters {
                    continue;
                }
                let h = entropy_of(field);
                topk.add(h, file_name, line_num, field, opts.disable_advanced_mode);
            }
        } else {
            // Binary line (only reachable with -binaries): split fields on
            // the raw bytes with rune-aware whitespace detection, and use
            // the original byte length as the entropy denominator, exactly
            // like Go. The stored line is the U+FFFD-decoded rendering
            // (Go would print the raw invalid bytes; both render as garbage).
            if opts.rules_enabled {
                let whole = decode_go_runes(&buf);
                collector.scan_line(file_name, line_num, whole.trim());
            }
            for field in split_fields_raw(&buf) {
                if (field.len() as i64) < opts.min_characters {
                    continue;
                }
                let h = entropy_raw(field);
                let decoded = decode_go_runes(field);
                topk.add(h, file_name, line_num, &decoded, opts.disable_advanced_mode);
            }
        }
    }
}

/// Decode one rune at bytes[i] the way Go's `range string` does:
/// returns (rune, bytes consumed). Invalid byte -> (U+FFFD, 1).
fn decode_rune_at(bytes: &[u8], i: usize) -> (char, usize) {
    let b = bytes[i];
    if b < 0x80 {
        return (char::from(b), 1);
    }
    let seq = utf8_seq_len(b);
    if seq > 1 && i + seq <= bytes.len() {
        if let Ok(s) = std::str::from_utf8(&bytes[i..i + seq]) {
            if let Some(c) = s.chars().next() {
                return (c, seq);
            }
        }
    }
    ('\u{FFFD}', 1)
}

/// Split raw bytes into fields like Go's strings.Fields: maximal runs of
/// non-whitespace runes (invalid bytes count as U+FFFD, i.e. non-whitespace).
fn split_fields_raw(bytes: &[u8]) -> Vec<&[u8]> {
    let mut fields = Vec::new();
    let mut i = 0;
    let mut field_start: Option<usize> = None;
    while i < bytes.len() {
        let (c, len) = decode_rune_at(bytes, i);
        if c.is_whitespace() {
            if let Some(start) = field_start.take() {
                fields.push(&bytes[start..i]);
            }
        } else if field_start.is_none() {
            field_start = Some(i);
        }
        i += len;
    }
    if let Some(start) = field_start {
        fields.push(&bytes[start..]);
    }
    fields
}

// Shannon entropy over raw bytes: runes are counted (invalid byte -> U+FFFD)
// and the denominator is the original byte length (Go's len(text)). This is
// the single entropy counter — entropy_of delegates here.
//
// The frequency map is reused per thread and cleared between fields, so a scan
// does not allocate a fresh map per field. It uses a FIXED-seed hasher (see
// CharCounts): the float sum below iterates the map, and float addition is not
// associative, so the raw f64 result depends on iteration order. A
// per-thread/per-process RandomState would jitter that order at the ulp level
// between threads and runs, making the result sort (and top-K membership)
// non-deterministic; a fixed seed pins the order, so the same input always
// yields bit-identical entropy. Displayed at {:.3f} the value is unchanged
// either way.
thread_local! {
    static RAW_COUNTS: std::cell::RefCell<CharCounts> =
        std::cell::RefCell::new(CharCounts::default());
}

fn entropy_raw(bytes: &[u8]) -> f64 {
    RAW_COUNTS.with(|cell| {
        let mut counts = cell.borrow_mut();
        counts.clear();
        let mut i = 0;
        while i < bytes.len() {
            let (c, len) = decode_rune_at(bytes, i);
            *counts.entry(c).or_insert(0) += 1;
            i += len;
        }
        let total = bytes.len() as f64;
        let mut h = 0.0f64;
        for count in counts.values() {
            let res = *count as f64 / total;
            if res == 0.0 {
                continue;
            }
            h -= res * res.log2();
        }
        h
    })
}

/// Decodes bytes the way Go's `range string` does: valid UTF-8 sequences
/// become their rune, each invalid byte becomes one U+FFFD.
fn decode_go_runes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let (c, len) = decode_rune_at(bytes, i);
        out.push(c);
        i += len;
    }
    out
}

fn utf8_seq_len(b: u8) -> usize {
    match b {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1, // 0x80-0xC1, 0xF5-0xFF: invalid lead byte
    }
}

// ---------- output ----------

enum Format {
    Text,
    Json,
    Csv,
}

/// How confident we are that a finding is a real secret, derived from the
/// rules that matched — the better we can confirm what it is, the higher the
/// tier. A recognized secret format (or a dictionary-confirmed weak password)
/// is the strongest signal; a generic credential assignment is weaker; a bare
/// high-entropy string is weakest. Only surfaced when rules are enabled;
/// `-no-rules` keeps its plain entropy-only output.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    fn from_rules(rules: &[&str]) -> Severity {
        if rules.is_empty() {
            return Severity::Low;
        }
        if rules
            .iter()
            .any(|&r| r == "weak-password" || !is_generic_rule(r))
        {
            Severity::High
        } else {
            Severity::Medium
        }
    }

    /// User-facing label (text output + summary).
    fn label(&self) -> &'static str {
        match self {
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }

    /// Machine-readable value (JSON/CSV).
    fn as_str(&self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }

    /// ANSI color for the label (red / yellow / gray).
    fn color(&self) -> &'static str {
        match self {
            Severity::High => "\x1b[31m",
            Severity::Medium => "\x1b[33m",
            Severity::Low => "\x1b[90m",
        }
    }
}

/// The two context-free "generic" rules; every other rule is a concrete
/// secret format.
fn is_generic_rule(r: &str) -> bool {
    r == "generic-api-key" || r == "generic-password"
}

fn output_text(results: &[Entropy], show_severity: bool) {
    let on_terminal = io::stdout().is_terminal();
    let (red, yellow, reset) = if on_terminal {
        ("\x1b[31m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "")
    };
    let mut out = String::new();
    for e in results {
        // Confidence badge; omitted entirely in -no-rules mode so the output
        // stays byte-identical to the Go original.
        let sev = if show_severity {
            let s = Severity::from_rules(&e.rules);
            if on_terminal {
                format!("{}{}{} ", s.color(), s.label(), reset)
            } else {
                format!("{} ", s.label())
            }
        } else {
            String::new()
        };
        // Rule tag after the entropy score; empty when no rule matched,
        // keeping the output byte-identical to the Go original.
        let tag = if e.rules.is_empty() {
            String::new()
        } else {
            format!(" {}[{}]{}", yellow, e.rules.join(","), reset)
        };
        out.push_str(&format!(
            "{}{:.3}{}: {}{}:{}{} {}\n",
            sev, e.entropy, tag, red, e.file, e.line_num, reset, e.line
        ));
    }
    print!("{}", out);
}

fn output_json(results: &[Entropy], show_severity: bool) {
    if results.is_empty() {
        // Go marshals the nil slice as null.
        println!("null");
        return;
    }
    let mut out = String::from("[\n");
    for (idx, e) in results.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!("    \"entropy\": {},\n", e.entropy));
        out.push_str(&format!("    \"file\": {},\n", json_escape(&e.file)));
        out.push_str(&format!("    \"line_num\": {},\n", e.line_num));
        out.push_str(&format!("    \"line\": {},\n", json_escape(&e.line)));
        if show_severity {
            out.push_str(&format!(
                "    \"severity\": \"{}\",\n",
                Severity::from_rules(&e.rules).as_str()
            ));
        }
        let rules_json: Vec<String> = e.rules.iter().map(|r| json_escape(r)).collect();
        out.push_str(&format!("    \"rules\": [{}]\n", rules_json.join(", ")));
        out.push_str(if idx + 1 == results.len() {
            "  }\n"
        } else {
            "  },\n"
        });
    }
    out.push_str("]\n");
    print!("{}", out);
}

/// JSON string escaping matching Go's encoding/json (HTML escaping on by
/// default: <, >, & become \u003c, \u003e, \u0026).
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
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn output_csv(results: &[Entropy], show_severity: bool) {
    let mut out = String::from(if show_severity {
        "entropy,file,line_num,line,severity,rules\n"
    } else {
        "entropy,file,line_num,line,rules\n"
    });
    for e in results {
        out.push_str(&csv_field(&format!("{:.3}", e.entropy)));
        out.push(',');
        out.push_str(&csv_field(&e.file));
        out.push(',');
        out.push_str(&e.line_num.to_string());
        out.push(',');
        out.push_str(&csv_field(&e.line));
        out.push(',');
        if show_severity {
            out.push_str(Severity::from_rules(&e.rules).as_str());
            out.push(',');
        }
        out.push_str(&csv_field(&e.rules.join(";")));
        out.push('\n');
    }
    print!("{}", out);
}

fn csv_field(f: &str) -> String {
    if f.contains(',') || f.contains('"') || f.contains('\n') || f.contains('\r') {
        format!("\"{}\"", f.replace('"', "\"\""))
    } else {
        f.to_string()
    }
}

// ---------- helpers ----------

/// Comma-separated list with empty entries dropped (Go: Split + filter).
fn csv_list(s: &str) -> Vec<String> {
    s.split(',').filter(|x| !x.is_empty()).map(String::from).collect()
}

/// One-line confidence tally for the summary (stderr, rules mode only).
fn severity_summary(results: &[Entropy]) -> String {
    let (high, medium, low) = results.iter().fold((0, 0, 0), |(h, m, l), e| {
        match Severity::from_rules(&e.rules) {
            Severity::High => (h + 1, m, l),
            Severity::Medium => (h, m + 1, l),
            Severity::Low => (h, m, l + 1),
        }
    });
    let on_terminal = io::stderr().is_terminal();
    let (red, yellow, gray, reset) = if on_terminal {
        ("\x1b[31m", "\x1b[33m", "\x1b[90m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    format!(
        "{} findings: {}High{} {} / {}Medium{} {} / {}Low{} {}",
        results.len(),
        red,
        reset,
        high,
        yellow,
        reset,
        medium,
        gray,
        reset,
        low
    )
}

// ---------- main ----------

fn main() {
    // Optional phase timing: SECRETPROBE_TIMING=1 prints per-phase durations to
    // stderr (diagnostics only; never affects results).
    let timing = std::env::var_os("SECRETPROBE_TIMING").is_some();
    let t_start = Instant::now();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cfg, positional) = parse_args(&argv);

    if cfg.list_rules {
        for (name, description) in rules::rule_descriptions() {
            println!("{}: {}", name, description);
        }
        println!("weak-password: password-assignment value found in the weak-password dictionary (embedded: {} entries; add more with -dict)", dictionary::embedded_count());
        return;
    }

    if cfg.json && cfg.csv {
        eprintln!("Error: -json and -csv are mutually exclusive");
        std::process::exit(1);
    }

    // Weak-password dictionary: embedded curated set + any -dict files.
    let mut dictionary = dictionary::Dictionary::new();
    if !cfg.dict.is_empty() {
        for path in csv_list(&cfg.dict) {
            match dictionary.load_file(&path) {
                Ok(_) => {}
                Err(e) => {
                    eprintln!("Error loading dictionary: {}", e);
                    std::process::exit(2);
                }
            }
        }
    }
    let output_format = if cfg.json {
        Format::Json
    } else if cfg.csv {
        Format::Csv
    } else {
        Format::Text
    };

    let extensions = csv_list(&cfg.ext);
    let ignore_str = if cfg.ignore_ext_no_defaults {
        cfg.ignore_ext.clone()
    } else {
        format!("{},{}", cfg.ignore_ext, EXTENSIONS_TO_IGNORE_DEFAULT)
    };
    let extensions_to_ignore = csv_list(&ignore_str);

    let opts = Opts {
        min_characters: cfg.min,
        include_binary_files: cfg.binaries,
        disable_advanced_mode: cfg.dumb,
        rules_enabled: !cfg.no_rules,
        extensions,
        extensions_to_ignore,
    };

    let mut file_names = positional;
    if file_names.is_empty() {
        println!("No files provided, defaults to current folder.");
        file_names = vec![".".to_string()];
    }

    // Phase 1: walk (metadata only).
    let mut files = Vec::new();
    for name in &file_names {
        collect_files(name, cfg.include_hidden, &mut files);
    }
    if timing {
        eprintln!("[timing] walk: {:?} ({} files)", t_start.elapsed(), files.len());
    }

    // Phase 2: scan files in parallel.
    let topk = TopK::new(cfg.top.max(0) as usize);
    let collector = rules::Collector::new();
    let parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(files.len());
    if !files.is_empty() {
        let chunk_len = files.len().div_ceil(parallelism);
        let topk_ref = &topk;
        let collector_ref = &collector;
        let opts_ref = &opts;
        std::thread::scope(|s| {
            for chunk in files.chunks(chunk_len) {
                s.spawn(move || {
                    for f in chunk {
                        process_file(topk_ref, collector_ref, f, opts_ref);
                    }
                });
            }
        });
    }
    if timing {
        eprintln!(
            "[timing] scan: cumulative {:?} (parallelism cap {})",
            t_start.elapsed(),
            parallelism
        );
    }

    let mut results = topk.results();

    // Secret-type rule detection: tag entropy entries whose line matched a
    // rule, and report rule matches that didn't make the entropy top-K.
    if opts.rules_enabled {
        let mut matches = collector.take();
        // Deterministic order: file path, then line number.
        matches.sort_by(|a, b| (a.file.as_str(), a.line_num).cmp(&(b.file.as_str(), b.line_num)));

        // Weak-password check: for password-assignment matches, look the
        // assigned value up in the dictionary. A hit adds the weak-password
        // tag (the credential is a known weak password).
        for m in &mut matches {
            if m.rules.contains(&"generic-password") {
                if let Some(value) = &m.password_value {
                    if dictionary.is_weak(value) {
                        m.rules.push("weak-password");
                    }
                }
            }
        }

        // Borrowed keys: lookups don't clone file paths. Rule names are
        // &'static str, so they are shared (not cloned) into the tags.
        let mut tags: HashMap<(&str, usize), Vec<&'static str>> = HashMap::new();
        for m in &matches {
            tags.entry((&m.file, m.line_num))
                .or_default()
                .extend(m.rules.iter().copied());
        }
        for e in &mut results {
            if let Some(rs) = tags.get(&(e.file.as_str(), e.line_num)) {
                e.rules = rs.clone();
            }
        }

        // Rule-only entries: also capped by -top (documented deviation from
        // gitleaks, which reports every match).
        let shown: HashSet<(&str, usize)> = results
            .iter()
            .map(|e| (e.file.as_str(), e.line_num))
            .collect();
        let cap = cfg.top.max(0) as usize;
        let mut extra: Vec<Entropy> = Vec::new();
        for m in &matches {
            if extra.len() >= cap {
                break;
            }
            if shown.contains(&(m.file.as_str(), m.line_num)) {
                continue;
            }
            extra.push(Entropy {
                entropy: entropy_of(&m.matched),
                file: m.file.clone(),
                line_num: m.line_num,
                line: m.line.clone(),
                rules: m.rules.clone(),
            });
        }
        results.extend(extra);
    }

    if cfg.discrete {
        for e in &mut results {
            e.line.clear();
        }
    }
    if timing {
        eprintln!("[timing] post: cumulative {:?} ({} results)", t_start.elapsed(), results.len());
    }
    match output_format {
        Format::Json => output_json(&results, opts.rules_enabled),
        Format::Csv => output_csv(&results, opts.rules_enabled),
        Format::Text => output_text(&results, opts.rules_enabled),
    }
    // Confidence tally (rules mode) on stderr, after the results so it reads
    // naturally in a terminal and never pollutes the stdout data stream.
    if opts.rules_enabled {
        let _ = io::stdout().flush();
        eprintln!("{}", severity_summary(&results));
    }
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    // --- parse_args: lock in Go flag-package semantics before refactoring ---

    #[test]
    fn parse_defaults() {
        let (cfg, pos) = parse_args(&argv(&[]));
        assert_eq!(cfg.min, MIN_CHARACTERS_DEFAULT);
        assert_eq!(cfg.top, RESULT_COUNT_DEFAULT);
        assert!(pos.is_empty());
        assert!(!cfg.dumb);
        assert!(!cfg.json);
    }

    #[test]
    fn parse_space_separated_flags() {
        let (cfg, pos) = parse_args(&argv(&["-top", "5", "-min", "12", "-dumb", "a", "b"]));
        assert_eq!(cfg.top, 5);
        assert_eq!(cfg.min, 12);
        assert!(cfg.dumb);
        assert_eq!(pos, argv(&["a", "b"]));
    }

    #[test]
    fn parse_equals_and_double_dash_forms() {
        let (cfg, pos) = parse_args(&argv(&["--top=3", "-json=true", "-ext=go,py", "--"]));
        assert_eq!(cfg.top, 3);
        assert!(cfg.json);
        assert_eq!(cfg.ext, "go,py");
        assert!(pos.is_empty());
    }

    #[test]
    fn parse_bool_with_explicit_value() {
        let (cfg, _) = parse_args(&argv(&["-dumb=false", "-json=1", "-csv=T"]));
        assert!(!cfg.dumb);
        assert!(cfg.json);
        assert!(cfg.csv);
    }

    #[test]
    fn parse_stops_at_first_positional() {
        // Go's flag package: the first non-flag argument ends flag parsing;
        // everything after it (even flag-looking tokens) is positional.
        let (cfg, pos) = parse_args(&argv(&["dir", "-top", "5"]));
        assert_eq!(cfg.top, RESULT_COUNT_DEFAULT); // -top was NOT parsed
        assert_eq!(pos, argv(&["dir", "-top", "5"]));
    }

    #[test]
    fn parse_double_dash_separator() {
        let (cfg, pos) = parse_args(&argv(&["-dumb", "--", "-top", "5"]));
        assert!(cfg.dumb);
        assert_eq!(pos, argv(&["-top", "5"]));
    }

    #[test]
    fn parse_bare_dash_is_positional() {
        let (_, pos) = parse_args(&argv(&["-"]));
        assert_eq!(pos, argv(&["-"]));
    }

    #[test]
    fn severity_from_rules() {
        // Entropy only -> lowest confidence.
        assert_eq!(Severity::from_rules(&[]), Severity::Low);
        // A concrete secret format -> highest.
        assert_eq!(
            Severity::from_rules(&["aws-access-key-id"]),
            Severity::High
        );
        // Dictionary-confirmed weak password -> highest (overrides generic).
        assert_eq!(
            Severity::from_rules(&["generic-password", "weak-password"]),
            Severity::High
        );
        // Generic credential assignment only -> middle.
        assert_eq!(
            Severity::from_rules(&["generic-password"]),
            Severity::Medium
        );
        assert_eq!(
            Severity::from_rules(&["generic-api-key"]),
            Severity::Medium
        );
    }

    #[test]
    fn entropy_of_repeated_char_is_zero() {
        assert_eq!(entropy_of("aaaaaaaa"), 0.0);
    }

    #[test]
    fn entropy_of_alphabet_is_log2_26() {
        let h = entropy_of(ALPHABET);
        assert!((h - 4.700439718141092).abs() < 1e-9, "got {}", h);
    }

    #[test]
    fn entropy_of_jwt_field() {
        // Field from testdata/random.js:7 — the Go tool reports 5.536.
        let field = "\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV3ZW4iLCJpYXQiOjE1MTYyMzkwMjJ9.BPqjdIG7zp-j9CUEZ-EcYQXplbhzo-2QNMG_QwcAgfk\";";
        let h = entropy_of(field);
        assert!((h - 5.536).abs() < 0.001, "got {}", h);
    }

    #[test]
    fn filters_reject_urls_and_alphabets() {
        assert!(!passes_filters("https://example.com/some/long/path"));
        assert!(!passes_filters(ALPHABET));
        assert!(!passes_filters("data:image/png;base64,iVBORw0KGgo="));
        assert!(passes_filters("BPqjdIG7zp-j9CUEZ-EcYQXplbhzo-2QNMG_QwcAgfk"));
    }

    #[test]
    fn media_base64_detection() {
        assert!(media_base64_match("image/png;base64,AAAA"));
        assert!(media_base64_match("x audio/mp4;base64 y"));
        assert!(!media_base64_match("image/png; something"));
        assert!(!media_base64_match("font/;base64")); // needs 1+ word chars
    }

    #[test]
    fn topk_keeps_highest() {
        let tk = TopK::new(2);
        tk.add(1.0, "f", 1, "a", true);
        tk.add(5.0, "f", 2, "b", true);
        tk.add(3.0, "f", 3, "c", true);
        tk.add(0.5, "f", 4, "d", true);
        let r = tk.results();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].line, "b");
        assert_eq!(r[1].line, "c");
    }

    #[test]
    fn topk_rejects_zero_entropy() {
        let tk = TopK::new(5);
        tk.add(0.0, "f", 1, "zero", true);
        assert!(tk.results().is_empty());
    }

    #[test]
    fn topk_ties_break_by_path_line_text_not_arrival() {
        // ranks_before is a strict total order: equal entropy is broken by
        // path, then line number, then field text — never by the order fields
        // arrive. topk_keeps_highest only exercises distinct scores; this locks
        // in the tie-break so top-K membership cannot depend on the order
        // threads happened to finish in.
        //
        // Same entropy, different paths: "a.rs" precedes "b.rs" whichever order
        // they are added in.
        let forward = {
            let tk = TopK::new(2);
            tk.add(3.0, "b.rs", 1, "x", true);
            tk.add(3.0, "a.rs", 1, "y", true);
            tk.results()
        };
        let reversed = {
            let tk = TopK::new(2);
            tk.add(3.0, "a.rs", 1, "y", true);
            tk.add(3.0, "b.rs", 1, "x", true);
            tk.results()
        };
        assert_eq!(forward[0].file, "a.rs");
        assert_eq!(forward[1].file, "b.rs");
        assert_eq!(reversed[0].file, "a.rs");
        assert_eq!(reversed[1].file, "b.rs");

        // Same entropy and path, different lines: lower line number first.
        let tk = TopK::new(2);
        tk.add(3.0, "f.rs", 9, "q", true);
        tk.add(3.0, "f.rs", 2, "p", true);
        let r = tk.results();
        assert_eq!(r[0].line_num, 2);
        assert_eq!(r[1].line_num, 9);

        // Same entropy, path, and line: lexicographically smaller text first.
        let tk = TopK::new(2);
        tk.add(3.0, "f.rs", 1, "zzz", true);
        tk.add(3.0, "f.rs", 1, "aaa", true);
        let r = tk.results();
        assert_eq!(r[0].line, "aaa");
        assert_eq!(r[1].line, "zzz");

        // The membership-replacement branch (items.len() == max). The cases
        // above all fit within capacity, so they never reach the code that
        // decides whether a newcomer evicts the current worst — that branch is
        // the one whose outcome could otherwise depend on the order threads
        // finished in. With capacity 1 and two same-score files, the canonical
        // winner is the lone member whichever order they arrive in: the
        // higher-ranked file evicts the lower-ranked one, and the lower-ranked
        // file is rejected instead of displacing it.
        let b_first = {
            let tk = TopK::new(1);
            tk.add(3.0, "b.rs", 1, "x", true);
            tk.add(3.0, "a.rs", 1, "y", true);
            tk.results()
        };
        let a_first = {
            let tk = TopK::new(1);
            tk.add(3.0, "a.rs", 1, "y", true);
            tk.add(3.0, "b.rs", 1, "x", true);
            tk.results()
        };
        assert_eq!(b_first.len(), 1);
        assert_eq!(a_first.len(), 1);
        assert_eq!(b_first[0].file, "a.rs");
        assert_eq!(a_first[0].file, "a.rs");
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn json_escaping_html() {
        assert_eq!(json_escape("<a>&"), "\"\\u003ca\\u003e\\u0026\"");
    }

    #[test]
    fn decode_invalid_utf8() {
        assert_eq!(decode_go_runes(&[0xFF, b'a']), "\u{FFFD}a");
        assert_eq!(decode_go_runes("héllo".as_bytes()), "héllo");
    }

    #[test]
    fn base_name_semantics() {
        assert_eq!(base_name("."), ".");
        assert_eq!(base_name("./foo"), "foo");
        assert_eq!(base_name("/data/testdata/"), "testdata");
        assert_eq!(base_name("/"), "/");
    }
}