// Secret-type detection via a curated regex rule library, modeled after
// gitleaks/trufflehog. Complements the entropy-based detection:
//   - entropy finds things that look random (may or may not be secrets)
//   - rules find things with known secret formats (even low-entropy ones,
//     e.g. `password = "hunter2"`)
//
// Rules are compiled once (lazily) and shared across all scan threads.

use regex::Regex;
use std::sync::{Mutex, OnceLock};

pub struct Rule {
    pub name: &'static str,
    pub description: &'static str,
    pub regex: Regex,
}

/// One entry per scanned line that matched at least one rule.
pub struct LineMatch {
    pub file: String,
    pub line_num: usize,
    pub line: String,
    /// Text matched by the first matching rule (used for entropy scoring
    /// of rule-only entries).
    pub matched: String,
    /// Assigned value for `generic-password` matches (quoted or unquoted),
    /// captured in the same pass as the rule match; feeds the weak-password
    /// dictionary. None for every other rule.
    pub password_value: Option<String>,
    pub rules: Vec<&'static str>,
}

/// Thread-safe collector of rule matches across all scan threads.
pub struct Collector {
    inner: Mutex<Vec<LineMatch>>,
}

impl Collector {
    pub fn new() -> Self {
        Collector {
            inner: Mutex::new(Vec::new()),
        }
    }

    /// Check one (trimmed) line against every rule. At most one entry per
    /// line; all matching rule names are recorded together.
    pub fn scan_line(&self, file: &str, line_num: usize, line: &str) {
        let mut rules: Vec<&'static str> = Vec::new();
        let mut matched: Option<String> = None;
        let mut password_value: Option<String> = None;
        for rule in compiled_rules() {
            // generic-password is the only rule whose capture groups matter
            // (the assigned value); find() suffices for every other rule.
            // captures() on all rules would allocate capture slots per rule
            // per line and measurably slow the scan, so only this one rule
            // pays for it.
            if rule.name == "generic-password" {
                if let Some(caps) = rule.regex.captures(line) {
                    rules.push(rule.name);
                    if matched.is_none() {
                        matched = caps.get(0).map(|m| m.as_str().to_string());
                    }
                    password_value = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str().to_string());
                }
            } else if let Some(m) = rule.regex.find(line) {
                rules.push(rule.name);
                if matched.is_none() {
                    matched = Some(m.as_str().to_string());
                }
            }
        }
        if rules.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.push(LineMatch {
            file: file.to_string(),
            line_num,
            line: line.to_string(),
            matched: matched.unwrap_or_default(),
            password_value,
            rules,
        });
    }

    /// Take all collected matches (leaves the collector empty).
    pub fn take(&self) -> Vec<LineMatch> {
        let mut inner = self.inner.lock().unwrap();
        std::mem::take(&mut *inner)
    }
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

/// Pattern of the `generic-password` rule. The keyword group is
/// non-capturing; groups 1 (quoted) and 2 (unquoted) hold the assigned value,
/// which `scan_line` captures in the same pass to feed the weak-password
/// dictionary.
const PASSWORD_PATTERN: &str =
    r##"(?i)(?:^|[^0-9A-Za-z])(?:password|passwd|pwd)\s*[:=]\s*(?:['\"]([^'\"]{4,150})['\"]|([^\s'\"#]{4,150}))"##;

fn compiled_rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            rule(
                "aws-access-key-id",
                "AWS access key ID",
                r"\b(A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AOA|AROA)[A-Z0-9]{16}\b",
            ),
            github_token("ghp", "github-classic-pat", "GitHub classic personal access token (ghp_)"),
            github_token("ghs", "github-app-token", "GitHub App installation / GitHub Actions token (ghs_)"),
            github_token("gho", "github-oauth-token", "GitHub OAuth access token (gho_)"),
            github_token("ghu", "github-user-to-server-token", "GitHub user-to-server token (ghu_)"),
            github_token("ghr", "github-refresh-token", "GitHub refresh token (ghr_)"),
            rule(
                "github-fine-grained-pat",
                "GitHub fine-grained personal access token",
                r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
            ),
            rule(
                "gitlab-pat",
                "GitLab personal access token",
                r"\bglpat-[A-Za-z0-9_-]{20,}\b",
            ),
            rule(
                "slack-token",
                "Slack token",
                r"\bxox[baprs]-[A-Za-z0-9-]{10,255}\b",
            ),
            rule(
                "slack-webhook",
                "Slack incoming webhook",
                r"https://hooks\.slack\.com/services/T[A-Z0-9_]+/B[A-Z0-9_]+/[A-Za-z0-9_]+",
            ),
            rule(
                "jwt",
                "JSON Web Token",
                r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b",
            ),
            rule(
                "private-key",
                "Private key (PEM/OpenSSH/PGP)",
                r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----",
            ),
            rule(
                "google-api-key",
                "Google API key",
                r"\bAIza[0-9A-Za-z_-]{35}\b",
            ),
            rule(
                "stripe-secret-key",
                "Stripe secret key",
                r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{10,}\b",
            ),
            rule(
                "openai-api-key",
                "OpenAI API key",
                r"\bsk-(?:proj-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{48})\b",
            ),
            rule(
                "anthropic-api-key",
                "Anthropic API key",
                r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            ),
            rule(
                "sendgrid-api-key",
                "SendGrid API key",
                r"\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}\b",
            ),
            rule(
                "npm-token",
                "npm access token",
                r"\bnpm_[A-Za-z0-9]{36,}\b",
            ),
            rule(
                "pypi-upload-token",
                "PyPI upload token",
                r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b",
            ),
            rule(
                "hashicorp-vault-token",
                "HashiCorp Vault service token",
                r"\bhvs\.[A-Za-z0-9_-]{24,}\b",
            ),
            rule(
                "docker-pat",
                "Docker personal access token",
                r"\bdckr_pat_[A-Za-z0-9_]{20,}\b",
            ),
            rule(
                "postman-api-key",
                "Postman API key",
                r"\bPMAK-[A-Za-z0-9-]{30,}\b",
            ),
            rule(
                "square-access-token",
                "Square access token",
                r"\bsq0at-[A-Za-z0-9_-]{22,255}\b",
            ),
            rule(
                "telegram-bot-token",
                "Telegram bot token",
                r"\b[0-9]{5,10}:[A-Za-z0-9_-]{35}\b",
            ),
            rule(
                "discord-webhook",
                "Discord webhook",
                r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
            ),
            rule(
                "mailchimp-api-key",
                "Mailchimp API key",
                r"\b[0-9a-f]{32}-us21\b",
            ),
            rule(
                "mailgun-private-api-key",
                "Mailgun private API key",
                r"\bkey-[0-9a-zA-Z]{32}\b",
            ),
            rule(
                "twilio-api-key",
                "Twilio API key",
                r#"(?i)twilio.{0,30}['\"]?SK[0-9a-fA-F]{32}\b"#,
            ),
            rule(
                "huggingface-access-token",
                "Hugging Face access token",
                r"\bhf_[A-Za-z0-9]{34,}\b",
            ),
            rule(
                "digitalocean-personal-access-token",
                "DigitalOcean personal access token",
                r"\bdop_v1_[a-f0-9]{64}\b",
            ),
            rule(
                "gcp-service-account-key",
                "GCP service account / authorized-user key (JSON marker)",
                r#""type"\s*:\s*"(?:service_account|authorized_user)""#,
            ),
            rule(
                "azure-storage-account-key",
                "Azure storage account key (connection string)",
                r"AccountKey=[A-Za-z0-9+/=]{60,}",
            ),
            rule(
                "firebase-cloud-messaging-token",
                "Firebase Cloud Messaging legacy server key",
                r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}\b",
            ),
            rule(
                "generic-api-key",
                "Generic API key / secret assignment",
                r#"(?i)(?:^|[^0-9A-Za-z])(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|app[_-]?secret)\b\s*[:=]\s*['\"][0-9A-Za-z_+/=.,-]{16,150}['\"]"#,
            ),
            rule(
                "generic-password",
                "Generic password assignment (quoted or unquoted)",
                PASSWORD_PATTERN,
            ),
        ]
    })
}

fn rule(name: &'static str, description: &'static str, pattern: &str) -> Rule {
    Rule {
        name,
        description,
        regex: Regex::new(pattern).expect("invalid rule regex"),
    }
}

/// The five GitHub token types (ghp_/ghs_/gho_/ghu_/ghr_) all share one
/// template: `\b<prefix>_[A-Za-z0-9]{36,255}\b`. This helper is the single
/// source of truth for that template; rule names, count and order are
/// unchanged. (A const table would require re-expressing the other thirty
/// rules as pushes, so the shared template lives here instead.)
fn github_token(prefix: &str, name: &'static str, description: &'static str) -> Rule {
    let pattern = format!(r"\b{}_[A-Za-z0-9]{{36,255}}\b", prefix);
    rule(name, description, &pattern)
}

/// Rule names and descriptions, for documentation/help purposes.
pub fn rule_descriptions() -> Vec<(&'static str, &'static str)> {
    compiled_rules()
        .iter()
        .map(|r| (r.name, r.description))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches_rules(line: &str) -> Vec<&'static str> {
        let c = Collector::new();
        c.scan_line("f", 1, line);
        let m = c.take();
        if m.is_empty() {
            return vec![];
        }
        m[0].rules.clone()
    }

    /// The `generic-password` value captured for `line` (via scan_line), or
    /// None when the line matches no rule / no password value.
    fn matched_password_value(line: &str) -> Option<String> {
        let c = Collector::new();
        c.scan_line("f", 1, line);
        c.take().first().and_then(|m| m.password_value.clone())
    }

    /// Join a fixture at runtime. GitHub push protection (GH013) scans the
    /// commit blob for a contiguous token, so the full value must not appear
    /// as one string literal. Parts are split at the prefix boundary.
    fn sample(parts: &[&str]) -> String {
        parts.concat()
    }

    // Documented example values only — no real secrets. Built with sample()
    // wherever the literal would match a push-protected provider pattern.

    #[test]
    fn aws_access_key_id() {
        assert!(matches_rules(&sample(&["AKIA", "IOSFODNN7EXAMPLE"]))
            .contains(&"aws-access-key-id"));
        assert!(matches_rules(&format!(
            "export AWS_KEY={}",
            sample(&["ASIA", "IOSFODNN7EXAMPLE"])
        ))
        .contains(&"aws-access-key-id"));
    }

    #[test]
    fn github_tokens() {
        // Classic PAT (ghp_) — highest-risk personal token
        let pat = format!("ghp_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd");
        assert!(matches_rules(&pat).contains(&"github-classic-pat"));
        // App installation / Actions token (ghs_)
        let app = format!("ghs_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd");
        assert!(matches_rules(&app).contains(&"github-app-token"));
        // Fine-grained PAT
        assert!(matches_rules(&sample(&["github_pat_", "11111111112222222222aaa"]))
            .contains(&"github-fine-grained-pat"));
        // Other GitHub token types
        let oauth = format!("gho_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd");
        assert!(matches_rules(&oauth).contains(&"github-oauth-token"));
        let u2s = format!("ghu_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd");
        assert!(matches_rules(&u2s).contains(&"github-user-to-server-token"));
        let refresh = format!("ghr_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd");
        assert!(matches_rules(&refresh).contains(&"github-refresh-token"));
    }

    #[test]
    fn gitlab_and_slack() {
        assert!(matches_rules(&sample(&["glpat-", "abcdefghij1234567890"])).contains(&"gitlab-pat"));
        assert!(matches_rules(&sample(&[
            "xoxb-",
            "123456789012-",
            "123456789012-",
            "abcdefghij1234",
        ]))
        .contains(&"slack-token"));
        assert!(matches_rules(&sample(&[
            "https://hooks.slack.com/services/T02345ABC/B01234567/",
            "xYz123AbcDeFgHiJkLmNoPqR",
        ]))
        .contains(&"slack-webhook"));
    }

    #[test]
    fn jwt_from_testdata() {
        // The exact token from the entropy repo's testdata/random.js.
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV3ZW4iLCJpYXQiOjE1MTYyMzkwMjJ9.BPqjdIG7zp-j9CUEZ-EcYQXplbhzo-2QNMG_QwcAgfk";
        assert!(matches_rules(jwt).contains(&"jwt"));
    }

    #[test]
    fn private_keys() {
        for header in [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        ] {
            assert!(matches_rules(header).contains(&"private-key"), "missed {}", header);
        }
    }

    #[test]
    fn cloud_and_saas_keys() {
        // AIza + exactly 35 chars. Google API keys are not push-protected
        // today; still split so the literal is not one blob span.
        assert!(matches_rules(&sample(&[
            "AIza",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345678",
        ]))
        .contains(&"google-api-key"));
        assert!(matches_rules(&sample(&["sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"]))
            .contains(&"stripe-secret-key"));
        assert!(matches_rules(&sample(&["rk_test_", "4eC39HqLyjWDarjtT1zdp7dc"]))
            .contains(&"stripe-secret-key"));
        assert!(matches_rules(&sample(&[
            "SG.abcdefghijklmnopqrst.",
            "auvwxz0123456789ABC",
        ]))
        .contains(&"sendgrid-api-key"));
        assert!(matches_rules(&sample(&[
            "npm_",
            "1234567890abcdefghijklmnopqrstuvwxyz",
        ]))
        .contains(&"npm-token"));
        assert!(matches_rules(&sample(&[
            "pypi-AgEIcHlwaS5vcmc",
            "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6",
        ]))
        .contains(&"pypi-upload-token"));
        assert!(matches_rules(&sample(&["hvs.", "aBcDeFgHiJkLmNoPqRsTuVwXy"]))
            .contains(&"hashicorp-vault-token"));
        assert!(matches_rules(&sample(&["dckr_pat_", "abcdefghij1234567890"]))
            .contains(&"docker-pat"));
        assert!(matches_rules(&sample(&[
            "PMAK-",
            "1234567890abcdef1234567890abcdef",
        ]))
        .contains(&"postman-api-key"));
        assert!(matches_rules(&sample(&["sq0at-", "aBcDeFgHiJkLmNoPqRsTuV"]))
            .contains(&"square-access-token"));
        assert!(matches_rules("123456789:AAHdqTcvCH1vGWJxfSeof5DsDl555555555")
            .contains(&"telegram-bot-token"));
        assert!(matches_rules("https://discord.com/api/webhooks/123456789012345678/aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcde")
            .contains(&"discord-webhook"));
        assert!(matches_rules(&sample(&[
            "0123456789abcdef0123456789abcdef",
            "-us21",
        ]))
        .contains(&"mailchimp-api-key"));
        assert!(matches_rules(&sample(&[
            "key-",
            "abcdefghijklmnopqrstuvwxyz012345",
        ]))
        .contains(&"mailgun-private-api-key"));
        assert!(matches_rules(&format!(
            "twilio auth token {}",
            sample(&["SK", "1234567890abcdef1234567890abcdef"])
        ))
        .contains(&"twilio-api-key"));
    }

    #[test]
    fn modern_saas_tokens() {
        // Hugging Face: hf_ + 34+ alphanumerics
        assert!(matches_rules(&sample(&[
            "hf_",
            "abcdefghij1234567890ABCDEFGHIJ12345",
        ]))
        .contains(&"huggingface-access-token"));
        // Too short must not match
        assert!(!matches_rules("hf_abcdefghij1234567890")
            .contains(&"huggingface-access-token"));
        // DigitalOcean: dop_v1_ + exactly 64 lowercase hex
        let dop = format!("dop_v1_{}", "a1b2c3d4e5f60718".repeat(4));
        assert!(matches_rules(&dop).contains(&"digitalocean-personal-access-token"));
        assert!(!matches_rules("dop_v1_tooshort")
            .contains(&"digitalocean-personal-access-token"));
        // GCP service-account / authorized-user JSON markers
        assert!(matches_rules(r#"{"type": "service_account", "project_id": "x"}"#)
            .contains(&"gcp-service-account-key"));
        assert!(matches_rules(r#"{"type":"authorized_user","client_id":"x"}"#)
            .contains(&"gcp-service-account-key"));
        // Azure storage connection string
        let az = format!(
            "DefaultEndpointsProtocol=https;AccountName=mystorage;AccountKey={};EndpointSuffix=core.windows.net",
            "K9x".repeat(30) // 90 chars of base64-ish
        );
        assert!(matches_rules(&az).contains(&"azure-storage-account-key"));
        // Firebase Cloud Messaging legacy key: AAAA + 7 + ':' + 140+
        let fcm = format!("AAAAab12345:{}", "y".repeat(150));
        assert!(matches_rules(&fcm).contains(&"firebase-cloud-messaging-token"));
        assert!(!matches_rules("AAAAab12345:short")
            .contains(&"firebase-cloud-messaging-token"));
    }

    #[test]
    fn openai_and_anthropic_dont_collide() {
        // Legacy OpenAI key: sk- + exactly 48 alphanumerics
        assert!(matches_rules(&sample(&[
            "sk-",
            "0123456789abcdefghijklmnopqrstuvwxyz0123456789ab",
        ]))
        .contains(&"openai-api-key"));
        // New-style project key
        assert!(matches_rules(&sample(&["sk-proj-", "aBcDeFgHiJkLmNoPqRsTu"]))
            .contains(&"openai-api-key"));
        // Anthropic key must NOT be tagged as OpenAI
        let r = matches_rules(&sample(&["sk-ant-api03-", "aBcDeFgHiJkLmNoPqRsTu"]));
        assert!(r.contains(&"anthropic-api-key"));
        assert!(!r.contains(&"openai-api-key"));
    }

    #[test]
    fn generic_rules() {
        assert!(matches_rules("api_key = \"aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456\"")
            .contains(&"generic-api-key"));
        assert!(matches_rules("CLIENT_SECRET: 'some-value-with-16-chars'")
            .contains(&"generic-api-key"));
        assert!(matches_rules("password = \"hunter2-secret\"")
            .contains(&"generic-password"));
        assert!(matches_rules("pwd: 'correct horse battery staple'")
            .contains(&"generic-password"));
        // Unquoted values (YAML/ENV style)
        assert!(matches_rules("password: 123456").contains(&"generic-password"));
        assert!(matches_rules("passwd = admin888").contains(&"generic-password"));
        // Snake-case / prefixed identifiers (db_password, admin_pwd, ...)
        assert!(matches_rules("db_password = \"123456\"")
            .contains(&"generic-password"));
        assert!(matches_rules("admin_pwd: \"a123456789\"")
            .contains(&"generic-password"));
        assert!(matches_rules("config.password = \"hunter2\"")
            .contains(&"generic-password"));
        // YAML comment after the value must not be part of it
        let r = matches_rules("password: hunter2 # legacy value");
        assert!(r.contains(&"generic-password"));
        assert_eq!(
            matched_password_value("password: hunter2 # legacy value").as_deref(),
            Some("hunter2")
        );
    }

    #[test]
    fn password_value_extraction() {
        assert_eq!(matched_password_value("password = \"hunter2\"").as_deref(), Some("hunter2"));
        assert_eq!(matched_password_value("password: 123456").as_deref(), Some("123456"));
        assert_eq!(matched_password_value("pwd='abc123xyz'").as_deref(), Some("abc123xyz"));
        assert_eq!(matched_password_value("PASSWORD = \"Upper Keyword\"").as_deref(), Some("Upper Keyword"));
        assert_eq!(matched_password_value("db_password = \"123456\"").as_deref(), Some("123456"));
        assert_eq!(matched_password_value("nothing here"), None);
        assert_eq!(matched_password_value("password = \"ab\""), None); // too short
    }

    #[test]
    fn multiple_rules_one_line() {
        let line = format!(
            "aws={} jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV3ZW4iLCJpYXQiOjE1MTYyMzkwMjJ9.BPqjdIG7zp-j9CUEZ-EcYQXplbhzo-2QNMG_QwcAgfk",
            sample(&["AKIA", "IOSFODNN7EXAMPLE"])
        );
        let r = matches_rules(&line);
        assert!(r.contains(&"aws-access-key-id"));
        assert!(r.contains(&"jwt"));
    }

    #[test]
    fn negatives_do_not_match() {
        for s in [
            "AKIAIOSFODNN7EXAMPL",      // one char short
            "ghp_short",                 // too short
            "glpat-",                    // empty body
            "AIzashort",                 // wrong length
            "password = \"ab\"",         // value too short
            "sk-ant-x",                  // too short
            "hello world, nothing to see here",
            "https://example.com/path",
            "the quick brown fox jumps over the lazy dog",
            "12345:short",               // telegram-ish but body too short
        ] {
            assert!(matches_rules(s).is_empty(), "false positive on: {}", s);
        }
    }
}