# secretprobe

**English** | [中文](README.zh-CN.md)

**A fast secret & token scanner for your codebase.**

secretprobe finds likely-leaked credentials in your files using three complementary
detectors — Shannon entropy, a library of regex rules for known secret formats, and a
built-in weak-password dictionary — then labels every finding with a confidence tier so
you can triage at a glance.

- **Single static binary**, one dependency (`regex`), nothing to configure.
- **35 secret-format rules** (AWS, GitHub, GitLab, Google, Stripe, OpenAI, Anthropic,
  private keys, JWT, …) plus a **21,717-entry weak-password dictionary** compiled in.
- **Confidence tiers** — `High` / `Medium` / `Low` — based on how much the detectors can
  confirm *what* the secret is.
- **text / JSON / CSV** output; a 26 MB / 500-file tree scans in ~0.3 s on 18 cores.

## Build

```bash
cargo build --release
# binary: target/release/secretprobe
```

Requires a stable Rust toolchain. The only dependency is `regex`; the weak-password
dictionary is compiled in, so there is nothing to set up.

## Usage

```bash
secretprobe -top 10 -ext go,py,js .     # scan a tree for the top 10 findings
secretprobe -list-rules                  # show all rules + dictionary info
secretprobe -dict rockyou.txt .          # add an external dictionary (e.g. rockyou)
secretprobe -csv -top 20 my-folder file1 # CSV output
secretprobe -no-rules .                  # entropy-only mode
secretprobe -h                           # full flag reference
```

## Output

Every finding carries a confidence badge (colored on a terminal):

```
High 4.880 [huggingface-access-token]: ./x.py:6 hf_abc…
Medium 4.369 [generic-password]: ./app.py:5 password="Xk9#…"
Low 5.056: ./misc.txt:9 MIIBVhIB…
8 findings: High 6 / Medium 1 / Low 1
```

- **text** — confidence badge + entropy + `[rule names]` + `file:line` + content.
- **JSON** — each finding has `entropy`, `file`, `line_num`, `line`, `severity`
  (`high`/`medium`/`low`), and `rules`.
- **CSV** — columns `entropy,file,line_num,line,severity,rules`.
- The summary line goes to **stderr**, so it never pollutes the stdout data stream.

Findings come in two segments: the top `-top` by entropy, then up to `-top` more
**rule-only** hits (sorted by path + line number, deduplicated against the entropy
ranking). `-top 0` yields nothing.

## How it works

Leaked credentials rarely look alike: some are random strings, some follow a
vendor-specific format, and some are just weak passwords. secretprobe therefore runs
three detectors and merges their results.

### 1. Entropy — "this looks random"

Each line is split into whitespace-separated fields. For every field, secretprobe
computes **Shannon entropy** over the field's character frequencies:

```
H = -Σ pᵢ · log₂(pᵢ)
```

where `pᵢ` is the relative frequency of character `i`. Entropy measures randomness: a
field that uses many distinct characters roughly uniformly scores high (~4–6 bits per
character), while repeated or patterned text scores low. Secrets — keys, tokens, hashes
— tend to be high-entropy, so fields are ranked by entropy and the top *N* are reported.

On its own this is noisy, so built-in filters drop common false positives (URLs, alphabet
runs, base64-encoded images, …). `-dumb` disables the filters.

### 2. Rules — "this is a known secret format"

Independently, every line is matched against **35 regex rules**, each recognizing a
concrete secret format — e.g. `AKIA…` (AWS access key ID), `ghp_…` (GitHub classic PAT),
`glpat-…` (GitLab PAT), `-----BEGIN … PRIVATE KEY-----` (PEM key), `hf_…` (Hugging Face
token). A formatted secret can be low-entropy, so this layer catches what entropy alone
misses — and it names the secret type.

Two context-free **generic** rules (`generic-password`, `generic-api-key`) catch
credential *assignments* by keyword (`password = "…"`, `api_key: "…"`) even when the value
isn't a recognizable format.

### 3. Weak passwords — "this is a confirmed weak credential"

When a `generic-password` rule matches, the assigned value is looked up in a built-in
dictionary of **21,717 common weak passwords** (multilingual — English, Chinese, Japanese,
Korean, Vietnamese; keyboard walks, year combinations, pinyin number passcodes like
`woaini1314`). A hit adds a `weak-password` tag.

This is what both entropy and format rules miss: `password = "123456"` is low-entropy and
has no recognizable format, but it is definitely a weak credential.

### Confidence tiers

Each finding gets a tier based on which detectors fired — the more we can confirm *what*
it is, the higher the tier:

| Tier | When |
|---|---|
| **High** (red) | a concrete secret format was recognized, or a weak password was confirmed |
| **Medium** (yellow) | only a generic credential assignment matched (type unconfirmed) |
| **Low** (gray) | high entropy only — no format recognized (could be a secret, could be noise) |

## Rules

### Cloud & SaaS

`aws-access-key-id`, `google-api-key`, `stripe-secret-key`, `openai-api-key`,
`anthropic-api-key`, `sendgrid-api-key`, `npm-token`, `pypi-upload-token`,
`hashicorp-vault-token`, `docker-pat`, `postman-api-key`, `square-access-token`,
`mailchimp-api-key`, `mailgun-private-api-key`, `twilio-api-key`,
`huggingface-access-token` (`hf_`), `digitalocean-personal-access-token` (`dop_v1_`),
`gcp-service-account-key` (JSON marker `"type": "service_account"/"authorized_user"`),
`azure-storage-account-key` (connection string `AccountKey=`),
`firebase-cloud-messaging-token` (legacy FCM server key `AAAA…:…`),
`gitlab-pat` (`glpat-`)

### GitHub tokens (by type)

| Rule | Prefix | Type | Risk |
|---|---|---|---|
| `github-classic-pat` | `ghp_` | Classic PAT | High (broad permission scope) |
| `github-fine-grained-pat` | `github_pat_` | Fine-grained PAT | Medium (can be repo-scoped + expiry) |
| `github-app-token` | `ghs_` | App installation / Actions token | Medium (not tied to a user) |
| `github-oauth-token` | `gho_` | OAuth access token | Medium |
| `github-user-to-server-token` | `ghu_` | User-to-server token | Medium |
| `github-refresh-token` | `ghr_` | Refresh token | Medium |

### Messaging & credentials

`slack-token`, `slack-webhook`, `discord-webhook`, `telegram-bot-token`,
`jwt`, `private-key` (RSA/EC/DSA/OPENSSH/PGP/ENCRYPTED PEM)

### Generic (context) rules

`generic-api-key`, `generic-password` — keyword assignment detection. The keyword boundary
is widened to `(?:^|[^0-9A-Za-z])`, so `db_password`, `admin_pwd`, `config.password`, and
`"password": "..."` (JSON) all match; `passwordless = true` does not. **These have a higher
false-positive rate by design** (test fixtures, doc examples); use `-no-rules` or human
review to triage.

### Weak-password dictionary

- 21,717 deduplicated entries compiled in (multilingual: EN/ZH/JA/KO/VI, keyboard walks,
  year combinations, Chinese number passcodes like `woaini1314`/`5201314`), matched
  case-insensitively.
- Only consulted when a `generic-password` rule matches, against the **assigned value** —
  never against arbitrary words (that would be pure noise). A hit adds `weak-password`.
- `-dict file1,file2` adds external dictionaries (one entry per line). Large lists such as
  rockyou (14M entries) are not embedded; download and load them with `-dict` when needed.
- Large-dictionary loading is optimized: a single case-folded set (probed values are
  lowercased before lookup, halving memory vs. keeping both original and lowercase),
  capacity pre-reserved by line count (no incremental rehash), and progress on stderr for
  files ≥ 200K lines. rockyou needs ~1 GB RAM and a few seconds to load.

## Performance

Small benchmark tree — 26.6 MB / 500 files (18 cores):

| Scenario | Time |
|---|---|
| Native macOS (rules on) | ~0.27 s |
| Native macOS (`-no-rules`) | ~0.07 s |
| Docker container (rules on, incl. ~0.14 s container startup) | ~1.0 s |

Real-world scale — a full Linux kernel source checkout (~2.1 GB of source, rules on) scans
in **~23 s** on the same machine, surfacing 20 findings (1 High / 9 Medium / 10 Low). Throughput
here is dominated by raw I/O and the per-line rule engine rather than allocation.

The container is slower than native mainly because of the musl allocator. The scan hot
path no longer pays any `HashMap` getrandom seeding: the character-frequency tables are
thread-local and use a fixed-seed hasher (which also makes entropy bit-reproducible
across runs), so nothing seeds a random hasher per field. getrandom now appears only in
one-time setup such as the dictionary load. Remaining optimizations: lazy construction of
Top-K result objects, and a 256 KB read buffer. Diagnostics: set `SECRETPROBE_TIMING=1`
to print walk/scan/post phase timings to stderr.

## Known limitations

- **camelCase keywords** (`myPassword = "123456"`) do not match the generic rules — the
  `regex` crate has no lookaround, so a word boundary can't be asserted at a case change.
  snake_case, kebab-case, dot.notation, and JSON all match.
- **Generic rules** are intentionally noisy (see above); treat `Medium` findings as a
  review queue rather than confirmed leaks.

## Release

`./release.sh` builds all-platform artifacts into `dist/`:

| Artifact | Platform | Built with |
|---|---|---|
| `secretprobe-*-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon | local rustc |
| `secretprobe-*-x86_64-apple-darwin.tar.gz` | macOS Intel | rustup cross target |
| `secretprobe-*-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64 (static) | Docker (rust:alpine amd64) |
| `secretprobe-*-aarch64-unknown-linux-musl.tar.gz` | Linux ARM64 (static) | Docker (rust:alpine arm64) |
| `secretprobe-*-checksums.txt` | — | SHA-256 of all tar.gz |
| `secretprobe-docker-*.tar.gz` | — | `docker save` (optional) |

Each tar.gz contains the binary + README + LICENSE. Linux artifacts are musl static
binaries with zero dependencies, copyable to any x86_64/ARM64 Linux. If Docker is
unavailable, Linux artifacts and the image export are skipped automatically.

## License

MIT — see [LICENSE](LICENSE).
