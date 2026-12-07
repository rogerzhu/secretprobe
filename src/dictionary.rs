// Weak-password dictionary.
//
// The embedded dictionary (src/dict/weak_passwords.txt) is a curated,
// deduplicated merge of two public password-dictionary repositories:
//   - https://github.com/k8gege/PasswordDic   (top1000, top100_cn, top25 by year, ...)
//   - https://github.com/wwl012345/PasswordDic (weak-password dictionary:
//     passwd-CN/EN-Top10000, Top25/200 by year, SSH-passwd-Top30, keyboard
//     walks; rockyou excluded — too large to embed, load it via -dict if you
//     have it)
//
// Usage: when a line matches the `generic-password` rule, the assigned value
// is checked here. A hit means the credential is a *known weak password* —
// reported with the `weak-password` tag. The dictionary is only consulted in
// password-assignment context, never against arbitrary words (that would be
// pure noise).
//
// The dictionary is built and consulted entirely on the main thread (never
// during the parallel scan), so a plain HashSet needs no synchronization.
//
// Memory/performance notes for large lists (rockyou: 14.3M lines):
//   - ONE case-folded set is enough: probes are lowercased before lookup, so
//     an additional exact-match set would be redundant (it would double the
//     memory for no behavioral change).
//   - The set is pre-sized from the line count to avoid incremental rehashing
//     (measured: dominant cost when loading multi-million-entry files).
//   - Files with >= 200k lines print progress to stderr while loading.

use std::collections::HashSet;
use std::fs;
use std::sync::OnceLock;
use std::time::Instant;

const EMBEDDED: &str = include_str!("dict/weak_passwords.txt");

/// Files with at least this many lines report progress while loading.
const PROGRESS_THRESHOLD: usize = 200_000;
/// Report every N lines once progress reporting is on.
const PROGRESS_EVERY: usize = 2_000_000;

pub struct Dictionary {
    /// Case-folded entries only (probes are lowercased before lookup).
    lower: HashSet<String>,
}

impl Dictionary {
    /// New dictionary pre-loaded with the embedded curated set.
    pub fn new() -> Self {
        let n = embedded_count();
        // Pre-size for ~n entries (load factor headroom avoids rehashing).
        let mut lower: HashSet<String> = HashSet::with_capacity(n + n / 2);
        for line in EMBEDDED.lines() {
            let e = line.trim();
            if e.is_empty() {
                continue;
            }
            lower.insert(e.to_lowercase());
        }
        Dictionary { lower }
    }

    /// Load an additional dictionary file (one entry per line). Returns the
    /// number of newly added entries. Non-UTF-8 files are lossily decoded so
    /// that e.g. GBK-encoded lists still contribute their ASCII entries.
    /// Large files (>= 200k lines) report progress on stderr.
    pub fn load_file(&mut self, path: &str) -> Result<usize, String> {
        let data = fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        let text = String::from_utf8_lossy(&data);
        let total = text.lines().count();
        let progress = total >= PROGRESS_THRESHOLD;
        let start = Instant::now();
        if progress {
            eprintln!("[dict] loading {} ({} lines)...", path, total);
        }
        let mut added = 0;
        for (i, line) in text.lines().enumerate() {
            let e = line.trim();
            if e.is_empty() {
                continue;
            }
            if self.lower.insert(e.to_lowercase()) {
                added += 1;
            }
            if progress && i > 0 && i % PROGRESS_EVERY == 0 {
                eprintln!(
                    "[dict] {}: {} / {} lines ({} new, {:?})",
                    path,
                    i,
                    total,
                    added,
                    start.elapsed()
                );
            }
        }
        if progress {
            eprintln!(
                "[dict] {} done: {} new entries ({:?})",
                path,
                added,
                start.elapsed()
            );
        }
        Ok(added)
    }

    /// Is `value` a known weak password? (case-insensitive exact match)
    pub fn is_weak(&self, value: &str) -> bool {
        self.lower.contains(&value.to_lowercase())
    }
}

/// Number of entries in the embedded dictionary (compile-time constant view).
pub fn embedded_count() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| EMBEDDED.lines().filter(|l| !l.trim().is_empty()).count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_contains_classics() {
        let d = Dictionary::new();
        assert!(d.is_weak("123456"));
        assert!(d.is_weak("password"));
        assert!(d.is_weak("admin"));
        assert!(d.is_weak("qwerty"));
        assert!(d.is_weak("123456789"));
        // Chinese-locale classics from the curated sources
        assert!(d.is_weak("woaini1314"));
        assert!(d.is_weak("5201314"));
        assert!(d.is_weak("a123456789"));
    }

    #[test]
    fn case_insensitive() {
        let d = Dictionary::new();
        assert!(d.is_weak("PASSWORD"));
        assert!(d.is_weak("Password"));
        assert!(d.is_weak("pAsSwOrD"));
    }

    #[test]
    fn strong_passwords_not_weak() {
        let d = Dictionary::new();
        assert!(!d.is_weak("Xk9#mP2vL8qR5wN7jM4z"));
        assert!(!d.is_weak("correct-horse-battery-staple-xyz"));
        assert!(!d.is_weak("V9!kL2$mN8#pQ4&rT7^wZ1@x"));
    }

    #[test]
    fn load_extra_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("secretprobe-test-dict.txt");
        fs::write(&path, "zznotarealpassword91357\n\n  spaced-entry-92468  \n").unwrap();
        let mut d = Dictionary::new();
        let added = d.load_file(path.to_str().unwrap()).unwrap();
        assert_eq!(added, 2);
        assert!(d.is_weak("zznotarealpassword91357"));
        assert!(d.is_weak("spaced-entry-92468")); // trimmed on load
        // Case-insensitive across embedded + external entries
        assert!(d.is_weak("ZZNOTAREALPASSWORD91357"));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn load_missing_file_errors() {
        let mut d = Dictionary::new();
        assert!(d.load_file("/nonexistent/dict/file.txt").is_err());
    }

    #[test]
    fn duplicate_entries_counted_once() {
        let dir = std::env::temp_dir();
        let path = dir.join("secretprobe-test-dict-dup.txt");
        fs::write(
            &path,
            "dup-entry-11111\ndup-entry-11111\nDUP-ENTRY-11111\n",
        )
        .unwrap();
        let mut d = Dictionary::new();
        let added = d.load_file(path.to_str().unwrap()).unwrap();
        // "dup-entry-11111" and "DUP-ENTRY-11111" fold to the same key.
        assert_eq!(added, 1);
        fs::remove_file(&path).unwrap();
    }
}