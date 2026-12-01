# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.0] - 2026-12-01

### Added
- **`--include-tests` Flag & `include_tests` Config Option:** Added `--include-tests` to `crenox scan` and `crenox run` (and `include_tests` in `.crenox.yaml`) to optionally scan test, fixture, and sample-env files that are suppressed by default.
- **WooCommerce REST API Signatures (`woocommerce-consumer-key`, `woocommerce-consumer-secret`, Closes #12):** Added built-in Tier 1 detection for WooCommerce Consumer Keys (`ck_` + 40 hex, `HIGH`) and Consumer Secrets (`cs_` + 40 hex, `CRITICAL`) in `internal/trie/trie.go` with unit tests in `tests/trie_test.go`.
- **Bearer Authentication Token Signature (`bearer-token`):** Added built-in Tier 1 detection for `Bearer ` tokens (`HIGH` severity) in `internal/trie/trie.go` with quoted and `Authorization`-context extraction (`extractBearerToken` in `internal/scanner/scanner.go`).
- **Contextual Crenox Pro Pilot Tips:** Added non-intrusive, automation-safe (`FormatPretty` only; suppressed when `CI` or `CRENOX_NO_TIPS` is set and omitted on clean/1–2 finding commits and machine formats) Pro remediation/fleet tips in `internal/reporter/reporter.go`, `cmd/crenox/commands/install.go`, and `cmd/crenox/commands/version.go`.
- **Additional Sample Env Exclusions:** Added `**/.env.template` and `**/.example.env` to default `ExcludePaths` in `internal/config/config.go` and `safeFileSuffixes` in `internal/context/context.go`.
- **QA & Regression Test Suite:** Expanded unit and integration tests across `cmd/crenox/commands/commands_test.go`, `internal/scanner/scanner_internal_test.go`, `internal/reporter/reporter_test.go`, `internal/git/git_test.go`, `internal/config/validation_test.go`, and `internal/updater/updater_test.go`.

### Fixed
- **Scanner Streaming, Line Framing & Allowlist Matching (Bug 1):** Implemented fail-closed `ScanReaderErr` propagation, fixed line framing and oversized line skipping across 64 KB buffer boundaries, fixed `-----END ...-----` PEM footer detection across 64 KB chunks and inline PEM lines, added `StripCommitPrefix` normalization for `<commit>:` prefixes in history mode, and added `globMatch` so `*` in `allowlist_patterns` matches across `/` in URLs and base64 tokens.
- **Token Extraction, Boundaries & Quoted Special Characters (Bug 2):** Preserved quoted special characters for `generic-*` and `bearer-token` rules (`isPlausibleSecretTokenWithQuote`), handled quoted JSON/PHP map keys (`"password": "secret"`, `'api_key' => 'secret'`), enabled `isValidMatchBoundary` for snake_case (`_`) and camelCase transitions on `generic-*` rules, and hardened `trie.Build` to copy input slices and reject non-ASCII prefixes cleanly.
- **Removed Silent Markdown, Documentation & Checksum Blind Spots (Bug 3):** Removed `.md`, `README`, `.rst`, `docs/`, `doc/`, `.po`, `.pot`, `.mo`, `.xliff`, `.supp`, `.sum`, `go.sum`, `seed/`, and `seeds/` from Tier 3 `IsTestFilePath` silent suppression so documentation and checksum files are scanned by default; narrowed short safe variable words (`test`, `demo`, `sample`, etc.) to identifier word boundaries (`hasIdentifierWord`); and prevented `#nosec` / `nolint` comment directives from suppressing `CRITICAL` Tier 1 secrets (which require `crenox:ignore`).
- **Git & CLI Subcommand Hardening (`internal/git`, `cmd/crenox/commands`):**
  - Switched staged file discovery (`ListStagedFilesInDir`) to NUL-delimited `git diff --cached --name-status -z --diff-filter=ACMRT` to handle spaces, non-ASCII filenames, and `T` (typechange) entries; added `GetStagedBlobSizeInDir` pre-flight size checks; made `FilterAddedLines` hunk-aware so `++` content lines are preserved; and made `crenox run` work reliably from repository subdirectories.
  - Fixed `crenox scan` pruning root directories named `dist`, refined single/multi-root display path formatting, and prevented fail-fast `SIGPIPE` errors in `crenox scan --history`.
  - Updated `crenox install` to resolve worktree/submodule hook directories via `git rev-parse --git-path hooks`, POSIX-quote `CRENOX_BIN` in generated hook scripts, and warn before overwriting non-Crenox hooks; hardened `crenox uninstall` to verify Crenox ownership before removing `core.hooksPath` or local hooks and refined package manager detection (`pkg`, Homebrew prefix).
  - Hardened `crenox update` (`os.CreateTemp`, `Sync()`, `io.LimitReader`, `x86_64` asset matching) and `internal/updater` (`IsNewer` `+build` stripping, atomic cache writes).
- **Reporter & Config Validation Hardening (`internal/reporter`, `internal/config`):**
  - Separated `prettyPalette` and `plainPalette` so `plain` format never emits ANSI color codes, made `RedactLineContent` and `truncateForDisplay` UTF-8 rune-safe, sorted SARIF rules deterministically, and added fallback rule ID handling for GitLab SAST output.
  - Updated `.crenox.yaml` discovery (`findConfigFile`) to walk upward to the `.git` boundary, rejected `NaN`/`Inf` in `entropy_threshold`, validated `exclude_paths` globs, and rejected duplicate or non-ASCII `custom_signatures`.

### Security
- **Fail-Closed Checksum Verification in Installer:** Hardened `scripts/install.sh` and `docs/install.sh` to abort if SHA-256 checksum verification fails, checksum files (`checksums.txt` / `.sha256`) cannot be fetched, or no SHA-256 tool is available, unless explicitly bypassed via `--skip-verify` or `CRENOX_SKIP_VERIFY=1`.

### Changed
- **Documentation, CI & Release Tooling Sync:** Updated `README.md`, `.crenox.yaml.example`, `action.yml`, `Makefile`, `scripts/test.sh`, `.goreleaser.yaml`, `TODO.md`, and `docs/` assets for Go `1.23+`, exact signature coverage (138 rules / 137 unique IDs + `bip39-mnemonic`), Tier 2/3 behavior, and CLI/output accuracy.

## [2.1.11] - 2026-10-28

### Security & Detection Engine
- **GitHub Token Suite Modernization:** Added dedicated Tier 1 Aho-Corasick pattern detection for GitHub App User-to-Server tokens (`github-user-to-server`) matching prefix `ghu_` with a strict 20-40 char alphanumeric validator. Upgraded `github-app-install` (`ghs_`) validator to support modern long/JWT token structures (up to 600 chars). Upgraded `github-pat-fine` (`github_pat_`) validator to support internal underscores across multi-segment fine-grained personal access tokens (up to 120 chars). Updated `github-env-token` and `github-env-token-suffix` rules to detect all GitHub token formats in environment variable assignments.
- **Token Rule Assignment Guard:** Enhanced `isAssignmentOrKeyword` in `internal/trie/trie.go` ensuring tokens with prefix-rooted regex validators are classified strictly as token prefixes rather than variable assignments, preserving full token extraction.
- **OpenRouter & Postman API Key Signatures:** Formalized Tier 1 pattern detection for OpenRouter (`sk-or-v1-` + 64 alphanumeric validator) and Postman (`PMAK-` + UUID validator) API keys.

### False-Positive Reduction & Context Filtering
- **Self-Assignment Suppression (Zero-Allocation):** Implemented stack-allocated buffer comparison `isSelfAssignment` in `internal/context/context.go` (Check 9), automatically suppressing default variable self-assignments (e.g. `auth_token: "auth_token"`, `api_key = "api_key"`, `client_key = "client"`) in source code files while preserving genuine environment variable defaults.
- **Framework Schema & Validation Rule Suppression:** Added Check 9A in `internal/context/context.go` suppressing framework casts and validation rules where the assigned value is a type or rule name rather than a credential (e.g. Laravel `'private_key' => 'string'`, `'client_secret' => 'nullable|string'`, `'resend_api_key' => 'encrypted'`).
- **Bearer Placeholder & Template Filtering:** Added Check 9C in `internal/context/context.go` suppressing authorization headers with redacted values (`Bearer <redacted>`, `Bearer redacted`, `Bearer <token>`) or code template expressions (`Bearer ${API_TOKEN}`, `Bearer {self.api_key}`).
- **Numeric String Entropy Suppression:** Added Check 12 in `internal/context/context.go` preventing pure-digit strings (timestamps, account IDs, numeric serials) from triggering false-positive Tier 2 Shannon entropy alarms.

### Performance & Memory Efficiency
- **Zero-Allocation Context Hot-Path:** Built `isSelfAssignment` using fixed stack buffers (`[64]byte`), eliminating heap allocations on identifier normalization and maintaining `0 allocs/op` on the clean scan path.

### Community Contributions & Acknowledgments
We would like to express our deepest gratitude to our community contributors and reporters whose pull requests, technical reviews, and reproducible issues directly shaped this release and hardened Crenox's core engine:
- **[@Pranav2259](https://github.com/Pranav2259) (Pranav Agarwal):** Contributed the built-in Tier 1 Aho-Corasick pattern detection for Postman API Keys (`PMAK-` prefix paired with strict 24-hex and 32/36-hex UUID validators) in [PR #10](https://github.com/crenoxhq/crenox/pull/10), accompanied by unit test coverage in `tests/trie_test.go`.
- **[@poie-67](https://github.com/poie-67):** Contributed the Tier 1 pattern detection signature for OpenRouter API keys (`sk-or-v1-` prefix with a strict 64-character alphanumeric validator) in [PR #11](https://github.com/crenoxhq/crenox/pull/11) and `tests/trie_test.go`, safeguarding developers against unintended exposure of multi-model LLM access tokens.
- **[@bfs2021](https://github.com/bfs2021) / zgy:** Investigated and contributed [PR #14](https://github.com/crenoxhq/crenox/pull/14) addressing Git diff hunk line-number offset drift in `crenox scan --history` mode (referenced in [Issue #13](https://github.com/crenoxhq/crenox/issues/13)), ensuring findings map accurately to absolute file line numbers rather than diff-relative offsets.
- **[@Zahed316](https://github.com/Zahed316):** Contributed [PR #7](https://github.com/crenoxhq/crenox/pull/7) to ensure test deterministic reliability by passing explicit initial branch flags (`git init -b master`) in `TestScanCmd_History_GitRepo`, eliminating test flakiness across varied Git global configurations.
- **[@andreagrax](https://github.com/andreagrax) (Andrea Grazioli):** Authored [Issue #8](https://github.com/crenoxhq/crenox/issues/8) identifying false positives on Age recipient public keys and Mozilla SOPS encrypted payloads, providing an exemplary minimal reproduction repository that drove our generalized cipher block suppression architecture.

### Call for Future Community Contributions
Crenox thrives as a community-driven, zero-dependency Git security scanner. We warmly encourage developers, security researchers, and DevOps engineers to continue contributing:
- **Good First Issue:** Check out [Issue #12](https://github.com/crenoxhq/crenox/issues/12) proposing built-in pattern detection for WooCommerce REST API credentials (`ck_` / `cs_`).
- **Signature Proposals:** Suggest new API token prefixes or secret formats by submitting a proposal using our GitHub Issue templates.
- **False Positive Reports:** Help calibrate our context suppression engine by sharing reproducible non-secret patterns that triggered false alarms.
- **Ecosystem Integration:** Contribute improvements to our pre-commit hooks, GitHub Actions composite workflow, Homebrew formulas, and package registry distributions.

## [2.1.10] - 2026-09-22

### Security & Detection Engine
- **Age Encryption Secret Key Detection (Tier 1):** Added a dedicated zero-allocation Aho-Corasick pattern signature (`age-secret-key`) in `internal/trie/trie.go` matching the canonical Age private key prefix `AGE-SECRET-KEY-1` paired with a strict 58-character Bech32 validator. Resolves detection in plain text files (e.g. `private.txt`, `key.txt`) where Tier 2 Shannon entropy is bypassed to prevent natural language noise.
- **Assignment Keyword Collision Guard:** Implemented an explicit guard in `isAssignmentOrKeyword` (`internal/trie/trie.go`) ensuring `AGE-SECRET-KEY-1` is recognized as a literal secret token prefix rather than an assignment variable name, preventing token truncation on extracted private keys.
- **Generalized Mozilla SOPS Encrypted Block Filtering:** Replaced hardcoded cipher matching with a generalized forward-compatible regex (`ENC[[A-Z0-9_]+,data:[^\]]+]`) in `internal/context/context.go` (Check 20). Automatically suppresses encrypted ciphertext payloads across `AES256_GCM`, `CHACHA20_POLY1305`, and future cipher algorithms without false positives.
- **Age Public Recipient Key & SOPS Metadata Suppression:** Added Tier 3 context classifier rules in `internal/context/context.go` suppressing Bech32 Age public recipient keys (`age1...` 62 chars), encrypted file headers (`BEGIN AGE ENCRYPTED FILE`), and SOPS configuration variables (`sops_age__`, `sops_kms__`, `sops_mac=`, `sops_version=`), eliminating false positives on `.env`, JSON, and YAML configuration files. Thanks to [@andreagrax](https://github.com/andreagrax) for reporting this and providing a clean reproduction repository!
- **SOPS Decryption Key Leak Guard:** Added an explicit bypass guard ensuring genuine Age private keys passed via environment variables (e.g. `SOPS_AGE_KEY=AGE-SECRET-KEY-1...`) are never suppressed by SOPS metadata rules and are flagged as `CRITICAL`.
- **Canonical Zero-Tolerance Blocking Architecture:** Enforced zero-tolerance pre-commit blocking in `cmd/crenox/commands/run.go`. Any finding, regardless of severity (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`), halts execution and returns exit code 1. Bypass is permitted exclusively via explicit `crenox:ignore` inline comments or `.crenox.yaml` whitelist.
- **Fail-Closed Scan Integrity & Unified Incomplete Reporting:** Eliminated silent bypasses for unreadable files, permission errors, and broken Git pipes in `cmd/crenox/commands/run.go` and `scan.go`. Implemented unified `PrintIncomplete` across JSON, Plain, Pretty, SARIF, and GitLab SAST reporters (`internal/reporter/reporter.go`). In JSON, outputs a single valid object containing both `failed_files` and `findings` with `status: "scan_error"` (preventing dual JSON collisions). In SARIF, emits valid schema with `executionSuccessful: false` and error notifications. Exits strictly with code 1 under fail-closed security.
- **Strict OTA Self-Updater SHA-256 Verification:** Added strict 64-character hexadecimal SHA-256 checksum verification (`^[a-fA-F0-9]{64}$`) in `cmd/crenox/commands/update.go`. Updates abort immediately and remove temporary files if checksums are missing or mismatched, with a `--skip-verify` bypass flag for air-gapped scenarios.
- **Strict CLI Positional Argument Validation:** Hardened `run`, `install`, and `update` commands with `cobra.NoArgs`, preventing unintended command invocation or ignored argument errors.

### Governance & Organization Rebranding
- **Ownership Transfer to CrenoxHQ:** Completed comprehensive repository anonymization and assignment of intellectual property, copyright notices, metadata, and binary branding to `CrenoxHQ` (`https://github.com/crenoxhq`).
- **Attribution Updates:** Updated CLI version command output (`cmd/crenox/commands/version.go`), root Cobra help templates (`cmd/crenox/main.go`), GitHub Action metadata (`action.yml`), license headers (`LICENSE`), project documentation (`README.md`), and interactive documentation portals (`docs/index.html`, `docs/index-ar.html`, `docs/demo.cast`).

### Legal Architecture
- **Dual-Licensing Framework (CLA.md):** Overhauled the Contributor License Agreement establishing an airtight dual-licensing model (AGPLv3 Community Edition + Commercial/Enterprise Licensing), detailing how commercial licensing revenues sustain continuous open-source development, security research, and scanner maintenance.

### Community & Contribution Standards
- **Zero-Emoji GitHub Issue Forms:** Created standard issue forms in `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `feature_request.yml`, `false_positive_negative.yml`, `config.yml`) with strict schema validation and complete removal of emojis for sober technical collaboration.
- **Sober Pull Request Infrastructure:** Created `.github/pull_request_template.md` and root `CONTRIBUTING.md` enforcing hot-path zero-allocation rules, test coverage, and CLA agreement.
- **Dynamic PR Compliance Workflow:** Implemented a self-contained GitHub Actions workflow (`.github/workflows/pr_compliance.yml`) that dynamically enforces Conventional Commits, CLA confirmation, emoji prohibition, and runs live memory benchmarks (`0 allocs/op, 0 B/op`).

### Performance & Quality Assurance
- **Zero-Allocation Hot-Path Verification:** Verified that all critical scanning and entropy benchmarks (`BenchmarkSearch`, `BenchmarkSearchWithHit`, `BenchmarkShannonSmall`, `BenchmarkShannonLarge`) strictly maintain `0 B/op` and `0 allocs/op`.
- **Comprehensive Integration Test Suite:** Added end-to-end tests in `tests/trie_test.go` and `tests/scanner_test.go` covering Age secret key detection, Age public key suppression, multi-cipher SOPS block suppression, and complete reproduction repository verification (`TestScanner_SOPS_Plus_Age_E2E`).

## [2.1.9] - 2026-09-17

### Fixed
- **Same-Line Deduplication Overwrite Bug:** Fixed a logic bug in `internal/scanner/scanner.go` where deduplication only checked line numbers (`existing.Line == newMatch.Line`), causing lines with multiple distinct secrets (e.g. AWS key and GitHub PAT) to overwrite one secret with another. Now strictly checks both line number and token identity (`existing.Line == newMatch.Line && existing.Token == newMatch.Token`).
- **Cross-File Finding Suppression in Ad-Hoc Scan:** Fixed an issue in `cmd/crenox/commands/scan.go` where the deduplication set was keyed on token value only, causing identical secrets present across multiple files to be reported only in the first scanned file and silently hidden in all other files. Replaced with composite `FilePath:Line:Token` keys.
- **Panic Safety on Invalid Custom Signatures:** Replaced `regexp.MustCompile` with safe `regexp.Compile` inside `BuildWithCustom` (`internal/trie/trie.go`), preventing unhandled runtime panics when compiling user-defined or programmatic custom signatures with malformed regex patterns.
- **Redundant Tier 2 Entropy Alerting on Known Secrets:** Suppressed redundant `high-entropy-base64` and `high-entropy-hex` noise when a secret on the same line has already been positively identified by a Tier 1 pattern rule (`internal/scanner/scanner.go`).
- **Pre-Commit Hook POSIX Compatibility:** Corrected non-POSIX shell syntax in the generated hook script (`cmd/crenox/commands/install.go`) ensuring smooth execution across all Unix shells (`sh`, `dash`, `bash`, `zsh`) on Linux, macOS, and Termux.
- **Git Init Default Branch in History Tests:** Passed explicit `-b master` in `TestScanCmd_History_GitRepo` (`cmd/crenox/commands/commands_test.go`) ensuring consistent test execution on systems with different default branch settings (`init.defaultBranch`). Thanks to [@Zahed316](https://github.com/Zahed316) in [#7](https://github.com/crenoxhq/crenox/pull/7)!

### Performance
- **Eliminated Redundant Git Subprocess Execution:** Streamlined `runScan` in `cmd/crenox/commands/run.go` to use `git.RepoRoot()` for both worktree verification and root path discovery, eliminating an extra `git rev-parse --is-inside-work-tree` child process invocation on every pre-commit hook run.

### Added
- **Python Test File & Conftest Recognition:** Added prefix checking for `test_*.py`, `test-*`, and `conftest.py` in `IsTestFilePath` (`internal/context/context.go`), improving Tier 3 false-positive suppression for Python and pytest codebases.
- **Bun Package Manager Lockfile Exclusions:** Added `bun.lock` and `bun.lockb` to default excluded paths and extensions in `internal/config/config.go` and `internal/scanner/scanner.go`, preventing false positives on Bun dependency lockfiles.
- **Dual-DNS Fallback in OTA Updater:** Updated `cmd/crenox/commands/update.go` to query system DNS first and automatically fall back to Google DNS (`8.8.8.8`) only if system resolution fails, resolving update issues across corporate proxies and firewalled environments.
- **Comprehensive Regression Test Suite:** Added new unit tests across `tests/scanner_test.go`, `tests/trie_test.go`, and `cmd/crenox/commands/commands_test.go` covering same-line multi-secret preservation, entropy suppression on covered lines, Python test suppression, invalid custom regex handling, and multi-file secret detection.

### Changed
- **Secured by Crenox Badge & Branding:** Added the official pill badge and SVG branding to documentation footer and mobile 3-bars drawer (`docs/index.html`, `docs/index-ar.html`, `docs/wild.html`, `docs/wild-ar.html`, `docs/style.css`).
- **Demo Asset Refresh:** Re-recorded and generated fresh `docs/demo.cast` and `docs/demo.gif` for v2.1.9 with natural terminal metrics and Dracula styling.

## [2.1.8] - 2026-09-12

### Security
- **Defensive Secret Masking in Reports:** Implemented strict secret masking across text, JSON, and SARIF output formats (`internal/reporter/reporter.go`). Secret tokens now display only their leading and trailing 4 characters with the sensitive payload masked by asterisks (`****`), eliminating accidental secret exfiltration through terminal shoulder-surfing, console logs, or CI/CD build artifacts.
- **Piped Installer Truncation Protection:** Enclosed the complete installation workflow in `scripts/install.sh` and `docs/install.sh` inside a strict shell execution envelope (`main() { ... }; main "$@"`). Prevents partial execution vulnerabilities caused by network drops or socket timeouts when running via `curl ... | bash`.
- **TLS 1.2+ & Strict Transport Security:** Enforced modern HTTPS transport with TLS 1.2 minimum (`--proto '=https' --tlsv1.2`) in the installer to prevent protocol downgrade attacks and unencrypted transport tampering.
- **Cryptographic SHA-256 Verification:** Added pre-installation SHA-256 integrity verification in `install.sh` that validates downloaded binaries against published `checksums.txt` or `.sha256` files before making the binary executable.
- **Automated Checksum Generation in CI/CD:** Upgraded `.github/workflows/ci.yml` release job to automatically compute and publish cryptographic `checksums.txt` and per-binary `.sha256` files for all release artifacts.
- **Restricted Working Directories:** Temporary directories created during installation now enforce strict `0700` (`rwx------`) permissions and are guaranteed to be cleaned up on exit or signal interruption (`trap cleanup EXIT INT TERM`).

### Fixed
- **Non-Existent & Inaccessible Scan Paths:** Fixed a critical bug where scanning a non-existent path (e.g. `crenox scan /path/does/not/exist`) erroneously reported `CRENOX CLEAN — 0 file(s) scanned` with exit code `0`. The command now properly writes `crenox: path "..." does not exist or is inaccessible` to `stderr` and exits immediately with non-zero exit code `1`.
- **Pre-Scan Output Format Validation:** Moved `--format` flag validation to execute *before* scanning begins in both `cmd/crenox/commands/scan.go` and `cmd/crenox/commands/run.go`. Invalid formats (e.g. `--format invalid`) abort immediately with exit code `1` before consuming CPU or memory resources.
- **Target-Directory Configuration Resolution:** Fixed `.crenox.yaml` configuration discovery order in `cmd/crenox/commands/scan.go` and `internal/config/config.go` (`LoadFromDir`). Configurations located in the scanned directory are now prioritized before falling back to the invocation directory.
- **Merge Commit Leaks in History Scans:** Removed the `--no-merges` flag from git history traversal and added `-m` support, ensuring merge commits are audited and secrets introduced via pull request merges or conflict resolutions cannot bypass scans.
- **Git Commit Message Secret Leaking:** Extended git history scanning to inspect commit subject lines and commit bodies (`git log --format="%H%x00%s%x00%b"`), preventing credentials committed directly in commit messages from slipping through undetected.
- **Octal-Quoted Git Paths Parsing:** Added `unquoteGitPath` in `cmd/crenox/commands/scan.go` to unescape C-quoted octal strings returned by Git for filenames with spaces, unicode, or non-ASCII characters (e.g. `"\342\234\223.txt"`).
- **Interactive TTY Consumption in Piped Installs:** Fixed an issue where `curl ... | bash` consumed `stdin` and broke interactive prompts. Added direct `/dev/tty` redirection (`</dev/tty >/dev/tty`) so users can interactively select their preferred Git protection mode (`--global`, `--local`, or binary-only) even when piped.
- **Sudo-less Safe Fallback in Installer:** Fixed installation failures in environments lacking `sudo` (such as Termux, minimal Docker containers, and rootless CI runners). The installer now automatically falls back to `$HOME/.local/bin` when `/usr/local/bin` is not writable and `sudo` is unavailable.

### Added
- **6 New Modern Cloud & AI Signatures:** Added detection patterns and prefix trees in `internal/trie/trie.go`:
  - DeepSeek API Key (`sk-[a-zA-Z0-9]{48}`)
  - Alibaba Cloud AccessKey ID (`LTAI[a-zA-Z0-9]{16,24}`)
  - Azure Storage Account Key (`[a-zA-Z0-9+/]{86}==`)
  - Grafana Cloud Token (`glc_[A-Za-z0-9+/=_-]{32,}`)
  - Terraform Cloud / Enterprise Token (`[a-zA-Z0-9]+\.atlasv1\.[a-zA-Z0-9_-]{60,}`)
  - Infracost API Key (`ico-[a-zA-Z0-9_-]{32,}`)
- **Multi-Worker Parallel Git History Auditing:** Redesigned `scanGitHistory` in `cmd/crenox/commands/scan.go` with a bounded worker pool utilizing `runtime.NumCPU()` concurrent goroutines for commit diff extraction and analysis.
- **Shell PATH Auto-Detection in Installer:** Added shell environment inspection in `install.sh` providing ready-to-run copy-paste commands for `bash`, `zsh`, and `fish` whenever the installation directory is not present in `$PATH`.
- **Comprehensive Unit & Regression Test Suite:**
  - Added tests in `cmd/crenox/commands/commands_test.go` verifying non-existent path exit codes, early format validation, and multi-worker commit history scanning.
  - Added tests in `tests/reporter_test.go` verifying secret masking across plain text, JSON, and SARIF reports.
  - Added tests in `tests/config_test.go` for `LoadFromDir`.
  - Added tests in `tests/trie_test.go` and `tests/scanner_test.go` for the 6 new signatures.
  - Added tests in `tests/context_test.go` for SVG path vectors, container digests, and `.env.example` suppression.

### Changed
- **False-Positive Suppression Refinements:**
  - Suppressed container image digests (`sha256:[a-f0-9]{64}`).
  - Suppressed SVG vector path data (`d="M...", path d=...`).
  - Added default exclusions for example environment templates (`.env.example`, `.env.sample`).
  - Added safe variable prefixes (`temp_`, `tmp_`, `dummy_`, `mock_`, `test_`).
  - Improved base64 assignment token extraction for tokens with slashes and quotes.
- **Installer Terminal UI Modernization:** Replaced legacy installer output with a professional, color-coded 4-step progress layout (`[1/4]` through `[4/4]`), clean summary card, and strict removal of emojis for a crisp enterprise terminal look.

### Performance
- **Zero-Allocation Hot-Path Optimizations:**
  - Optimized `isStrictBip39Mnemonic` in `internal/scanner/scanner.go` using stack-allocated buffers.
  - Replaced runtime allocations in `isSequential` with a stack-allocated lookup buffer in `internal/context/context.go`.
  - Converted `isAllAlpha` to a zero-allocation byte-level loop.
  - Streamlined `FilterAddedLines` in `internal/git/git.go` with streaming byte scanners.
  - Converted `knownKeyNames` to a fast static map lookup.
  - Maintained 0 allocations per operation in Shannon entropy analysis and trie pattern search with over 314 MB/s throughput.

## [2.1.7] - 2026-09-03

### Fixed
- **Android / Termux Seccomp SIGSYS Crash:** Resolved a critical crash (`SIGSYS: bad system call`) on Android/Termux devices where `faccessat2` (syscall 439) is blocked by Android's Linux Seccomp security policy. Configured dedicated `GOOS=android GOARCH=arm64` cross-compilation in `.github/workflows/ci.yml` and `scripts/build.sh`, allowing Go runtime to fall back cleanly to `faccessat` across all Android kernels and Termux environments.
- **ThreadSanitizer 39-bit VMA Kernel Compatibility:** Fixed `FATAL: ThreadSanitizer: unsupported VMA range (Found 39 - Supported 48)` in `Makefile` on ARM64 devices and Android kernels by implementing an automatic capability check in the `make test` target, running race detection where supported while ensuring 100% test execution everywhere.
- **Git ANSI Color Escapes Bypassing History & Diff Scans:** Fixed an issue where enabling `color.ui=always` or `color.diff=always` caused Git to output ANSI escape codes on added lines (e.g. `\x1b[32m+`), preventing diff lines from starting with `+` and silently skipping added content. Enforced `--no-color` and `--no-ext-diff` in `cmd/crenox/commands/scan.go` and `internal/git/git.go`, and added defensive `stripANSI` byte sanitation.
- **Git Mnemonic Prefix Compatibility:** Enhanced diff header parsing in `cmd/crenox/commands/scan.go` to support custom Git prefixes (`diff.mnemonicPrefix=true`) like `+++ w/` and `+++ i/`.
- **Makefile Portability:** Replaced non-standard `column` utility in `Makefile` with POSIX-compliant `awk`, eliminating `Error 127: column: not found` on minimal Linux containers and Termux.

### Changed
- **Zero Hardcoded Versions in Installers:** Completely eliminated hardcoded fallback version strings in `scripts/install.sh` and `docs/install.sh`. Latest release version resolution is now 100% dynamic, utilizing GitHub API with an automatic HTTP redirect header (`Location`) fallback to handle API rate limits smoothly.
- **Documentation & Web Branding:** Integrated official high-resolution isometric logo (`logo.png`) and dedicated `favicon.png` across all documentation portals (`docs/index.html`, `docs/index-ar.html`, `docs/wild.html`, and `docs/wild-ar.html`).

### Performance
- **Zero-Allocation Tier 3 Context Classifiers:** Hoisted repeatedly allocated slices and maps (`commonPlaceholders`, `commonSafeConstants`, `canonicalKeyNames`, `safeEntropyWords`, `declarationPrefixes`, `varRefPrefixes`, `varRefSuffixes`) to package-level unexported variables in `internal/context/context.go`. This eliminates per-token heap allocations on hot paths, resulting in zero-allocation Shannon token scanning (`0 B/op, 0 allocs/op`) and 23.1x faster deep Git history audits over competitors.

### Added
- **Unit & Regression Test Coverage:**
  - Added `TestStripANSI` in `cmd/crenox/commands/commands_test.go` verifying complete removal of ANSI color sequences.
  - Added `TestGitCommands_InRepo` in `internal/git/git_test.go` testing repository status and file staging.
  - Added tests for `MatchesExcludePath`, `HasExcludedExtension`, and `IsBinary` in `internal/scanner/scanner_internal_test.go`.
  - Added multiline macro SHA suppression verification in `tests/context_test.go`.

## [2.1.6] - 2026-08-15

### Added
- **125+ Built-in Signatures:** Expanded `BuiltinSignatures` in `internal/trie/trie.go` with coverage for modern AI and cloud services:
  - Cohere API Key (`co_`)
  - Together AI API Key (`tog_`)
  - Mistral AI API Key (`mis_`)
  - Datadog API Key (`ddp_`)
  - AWS AppSync API Key (`da2-`)
- **GitLab Secret Detection SAST Report Format:** Implemented native GitLab SAST v15.0.0 JSON export format (`FormatGitLabSAST`) in `internal/reporter/reporter.go` accessible via `-f gitlab-sast`, `-f gitlab`, or `-f sast` for direct integration into GitLab CI/CD pipelines (`gl-secret-detection-report.json`).
- **Comprehensive Unit & Regression Test Coverage:** Added automated tests across `tests/entropy_test.go`, `tests/reporter_test.go`, `tests/context_test.go`, and `tests/scanner_test.go` covering Shannon LUT accuracy, GitLab SAST serialization, token-boundary variable matching, and new provider signatures.

### Fixed
- **Checksum, Hash, and Package Manager Digest False Positives:** Added Check 17B in `internal/context/context.go` and updated default exclusion rules in `internal/config/config.go` to eliminate false positives on Go module checksums (`h1:`, `.ziphash`), Subresource Integrity hashes (`sha256-`, `sha384-`, `sha512-`, `sri-`), and package manager index headers (`MD5sum:`, `SHA256:`, `Checksums-Sha256:` in `/var/lib/apt/` and `/var/lib/dpkg/`).
- **Assignment Operator Parsing in `extractVarName`:** Fixed backward colon search in `internal/context/context.go` to only treat colons as assignment operators when part of `:=` or followed by whitespace/quotes, preventing strings containing colons (e.g. `h1:`, `https://`, `urn:`) from truncating variable names.
- **False Negative Suppression on Secret Variable Names:** Resolved an issue where valid secret variable names (e.g., `valid_api_key`, `paid_token`, `guard_secret`, `square_key`) were suppressed by substring matches on safe names (`id`, `uid`). Introduced exact non-credential variable verification via `isNonSecretVariableName` in `internal/context/context.go`.
- **False Negative Suppression in Path Segment Matching:** Fixed directory matching in `IsTestFilePath` (`internal/context/context.go`) to check exact path boundaries, preventing legitimate production directories containing "test" substrings (e.g., `latest/`, `attestation/`, `speedtest/`, `protest/`, `contest/`) from being treated as test folders.
- **Path Traversal Protection in Web Server:** Sanitized relative file paths in `handleFindingDetail` (`internal/web/server.go`) to ensure file reads remain strictly bounded within the repository root.

### Performance
- **Shannon Entropy Look-Up Table (LUT):** Replaced runtime `math.Log2` floating-point calculations with a precomputed `xLog2xTable [513]float64` array in `internal/entropy/entropy.go`. This delivers **+41.4% faster throughput** in token entropy analysis (measured from 228,153 ns/op to 161,441 ns/op).
- **Zero-Allocation Deduplication Pooling:** Added `seenFindingsPool` (`sync.Pool`) in `internal/scanner/scanner.go` to recycle deduplication maps across files, eliminating map heap allocations on the hot path.

### Changed
- **Default Exclude Paths & Extensions:** Added `**/go/pkg/mod/**`, `**/var/lib/apt/**`, `**/var/lib/dpkg/**`, `**/*.ziphash` to `ExcludePaths` and `.ziphash` to `ExcludeExtensions` in `internal/config/config.go`.
- **CLI Help Menus & Options:** Redesigned `--help` documentation across all commands (`crenox`, `scan`, `run`, `install`, `update`, `uninstall`) with concise descriptions, accurate 125+ signature counts, and full documentation for all 5 output formats (`pretty`, `json`, `plain`, `sarif`, `gitlab-sast`).

## [2.1.5] - 2026-08-07

### Added
- **Interactive One-Line Installer Script:** Created production-grade cross-platform installer (`scripts/install.sh` & `docs/install.sh`) supporting instant one-liner deployment (`curl -fsSL https://crenoxhq.github.io/crenox/install.sh | bash`), automatic OS/CPU architecture detection, network retries, Git environment validation, interactive hook configuration prompts, and non-interactive automation flags (`--local`, `--global`, `--no-hook`).
- **30+ New Modern Provider Signatures:** Expanded `BuiltinSignatures` in `internal/trie/trie.go` with exhaustive coverage for modern AI platforms, cloud databases, and DevSecOps tools:
  - **AI Platforms:** Groq (`gsk_`), Replicate (`r8_`), Resend (`re_`), Perplexity (`pplx-`), Fireworks AI (`fw_`), LangSmith (`lsv2_`).
  - **Cloud & DB Services:** Doppler (`dp.st.`, `dp.pt.`, `dp.sa.`), Supabase (`sb_publishable_`, `sb_secret_`), Turso (`fn_`), Tailscale (`tskey-auth-`, `tskey-api-`), Clerk (`clerk_`), Neon (`npg_`), PlanetScale (`pscale_pw_`).
  - **DevSecOps & Observability:** PostHog (`phx_`, `phs_`, `pha_`), Linear (`lin_api_`), Sentry (`sntry_`), SonarQube (`squ_`), Snyk (`snyk_`), Pulumi (`pul-`), Databricks (`dapi`), Svix (`whsec_`), Telegram Bot (`bot<id>:<hash>`).
- **Comprehensive Signature Test Suite:** Added `TestScanner_NewModernSignatures_Detected` in `tests/scanner_test.go` verifying 100% detection rate across all newly added signature patterns.
- **In the Wild Real-World Discovery Documentation:** Added documented disclosure for `facebook/react` (hardcoded GitHub PAT & Algolia Search key) to the public disclosure archive (`docs/wild.html` and `docs/wild-ar.html`).
- **Inline Directive & Format String Suppression:** Added inline `#nosec` / `nolint` directive handling and `fmt.Sprintf` format verb (`%s`, `%v`, `%d`, `%q`) token suppression in `internal/context/context.go`.

### Fixed
- **Turso Database Token Signature Validator:** Added strict regex validator `^fn_[a-zA-Z0-9_-]{30,}$` to `turso-database-token` signature in `internal/trie/trie.go`, preventing Rust identifiers starting with `fn_` (e.g. `fn_type`) from triggering false positives.
- **Geohash & Sequential Alphabet Detection:** Enhanced `isSequential` in `internal/context/context.go` with geohash base32 alphabet awareness (`0123456789bcdefghjkmnpqrstuvwxyz`), correctly suppressing character-set constants.
- **Python Descriptor False Positive Suppression:** Added contextual suppression rules in `internal/context/context.go` for Python 3.10+ class descriptor wrappers (`ConfigAttribute[`, `ConfigAttribute(`), eliminating false positives on framework configuration descriptors.
- **Mobile Responsive Layout & Table Scrollability:** Redesigned table wrappers and mobile CSS across `docs/style.css`, `docs/wild.html`, and `docs/wild-ar.html` to guarantee smooth, non-cramped horizontal scrolling on mobile viewports.

### Performance
- **Diversity Pre-Filter (`hasDiversity`):** Implemented a mathematical $O(n)$ diversity pre-filter (`hasDiversity`) in `internal/entropy/entropy.go`. By enforcing $k \ge \lceil 2^{threshold} \rceil$ unique bytes before computing full Shannon entropy, impossible candidate tokens are discarded instantly without floating-point math, yielding a **39% speedup on large codebases** (e.g. Grafana scan dropped from 4.19s to 2.54s).
- **O(1) Finding Deduplication:** Replaced $O(n^2)$ slice scanning in `internal/scanner/scanner.go` with an $O(1)$ line-and-token hash map.
- **Automaton Search Buffer Reuse:** Reused `[]trie.Match` buffers in `internal/trie/trie.go` and `scanner.go` to eliminate per-search slice allocations.
- **Bounded Automaton Memory under Overridden Limits:** Empirical benchmark tests on major open-source repositories (`laravel`, `uv`, `react`, `ansible`) with 100MB file limit overrides confirmed Peak RSS memory remains strictly bounded between **10.85 MB and 22.05 MB**.

## [2.1.4] - 2026-07-20

### Added
- **Comprehensive Integrated Test Suite:** Consolidated and expanded internal unit & integration test coverage inside `tests/` (`coverage_expansion_test.go`), achieving **100% PASS** across all core packages (`config`, `context`, `entropy`, `git`, `reporter`, `scanner`, `trie`, `updater`, `version`).

### Fixed
- **Regexp Hot-Path Recompilation Fix:** Moved inline `regexp.MustCompile` calls in `internal/context/context.go` (`windowsPathRE`, `codeVarConcatRE`) to package-level pre-compiled variables, eliminating regex compilation overhead on hot scanning paths.
- **Variable Shadowing & Unused Functions:** Resolved `isCredAssignmentStrict` variable shadowing and removed redundant `lowerLineForCamel` in `context.go`.
- **Tier Detection Label Correction:** Fixed `aggregateBlobs` in `scanner.go` to mark aggregated massive keystore/PEM blobs as `TierEntropy` instead of mislabeling them as `TierTrie`.

### Performance
- **Minified Single-Line Memory & Time Protection:** Implemented an 8KB line buffer capping threshold (`leftoverOversized`) in `internal/scanner/scanner.go` for `ScanReader`. On 15MB+ single-line minified JS files, scanning memory dropped from 41 MB to **188 Bytes** and runtime dropped from 253ms to **4.5ms** (**53x speedup**).
- **Lazy `mergeBuf` Allocation:** Changed `mergeBuf` allocation in `scanner.go` from an eager 128KB buffer to lazy allocation, reducing peak memory usage on small clean files from 131 KB to **273 Bytes** (**480x memory reduction**).
- **CPU & RAM Optimization Verified:** Benchmark measurements on real repositories showed up to **46.68% CPU time savings** and **26.24% Peak RSS memory savings**.

### Internal / Private Component (Unreleased Web Control Panel)
> *Note: The following changes apply only to the internal testing & performance profiling module (`internal/web`), which is excluded from public CLI builds.*
- **Zero-Typing Auto-Discovery Dropdown Presets:** Replaced manual form text inputs with curated pre-configured dropdown selectors (`discQuery`, `discMinStars`, `discMaxSize`, `discMinAge`, `discLimit`) covering topics such as Env Configs, Serverless API Blueprints, Docker & Kubernetes Configs, Python Web Frameworks, and Go Microservices.
- **API Rate Limit Compliance & Graceful Recovery:** Extended auto-discovery scheduler interval from 30s to 15 minutes in `internal/web/queue.go` to prevent hitting GitHub/GitLab API quotas, and added informative HTTP 403/429 rate limit error responses suggesting PAT token configuration for higher rate limits.
- **Hardcoded Debug Path Removal:** Removed hardcoded debug path `/root/serverless-node-api-boilerplate` from `internal/web/queue.go`.
- **File Descriptor Accumulation in Directory Walking:** Refactored `scanDirectory` in `internal/web/queue.go` to close file handles immediately per file instead of accumulating descriptors inside recursive `filepath.WalkDir`.
- **Finding ID Hash Collision Upgrade:** Upgraded `getFindingID` in `internal/web/db.go` from polynomial sum*31 to SHA-256 for collision-free finding tracking.
- **HTTP Client Connection Reuse:** Introduced a shared package-level HTTP client in `internal/web/server.go` to reuse TCP connections across auto-discovery and remote API calls.


## [2.1.3] - 2026-07-18

### Added
- **New Built-in Signatures:** Extended the signature catalogue with 8 additional providers:
  - Cloudflare API Token (`cloudflare-api-token`)
  - Linear API Key (`linear-api-key`, prefix `lin_api_`)
  - Databricks Personal Access Token (`databricks-pat`, prefix `dapi`)
  - PlanetScale Service Token (`planetscale-token`, prefix `pscale_tkn_`)
  - Supabase Service Role Key (`supabase-service-key`)
  - Vercel Personal Access Token (`vercel-token`, prefix `vercel_`)
  - Pinecone API Key (`pinecone-api-key`, prefix `pcsk_`)
  - Railway API Token (`railway-api-token`, prefix `railway_`)
- **`isKeyNameToken` Heuristic:** Added a new internal helper that identifies YAML/config key names (e.g. `api-key`, `auth-token`, `secret-key`) returned erroneously as secret values by `extractRHS`, and silently discards them without raising an alert.
- **Database Seed Directory Suppression:** Added `"seed"` and `"seeds"` to the safe file-segment list (`safeFileSegments`) so database seed files are automatically excluded from secret scanning, matching the existing behaviour for `test`, `mock`, and `fixture` directories.
- **Anti-Regression Test Suite Expansion:** Added 7 new false-positive regression test cases to `tests/scanner_test.go` covering:
  - Rust generic type definitions (`Option<u64>`, `Vec<CoordinateBacklogPassSummary>`).
  - Lowercase snake_case Go identifiers (`pass_summaries`).
  - Python asyncio named-parameter assignments (`return_when=asyncio.FIRST_COMPLETED`).
  - 40-character and 20-character Git commit SHA references (dependency pinning hashes).

### Fixed
- **Rust Generic Type False Positives:** The scanner was flagging Rust type definitions such as `pub token_budget: Option<u64>` and `passes: Vec<CoordinateBacklogPassSummary>` as secret tokens. Fixed by extending the `isPlausibleSecretToken` rejection set to include `<` and `>` characters, which never appear in real secrets.
- **Lowercase Snake_case Identifier False Positives:** Variables composed entirely of lowercase letters and underscores (e.g. `pass_summaries`) were incorrectly matched by generic secret rules. Fixed by adding an explicit all-lowercase-identifier rejection check inside `isPlausibleSecretToken` for `generic-*` rule IDs.
- **Python Asyncio Assignment False Positives:** Lines such as `return_when=asyncio.FIRST_COMPLETED` were triggering the high-entropy-base64 rule. Fixed by teaching `isAllAlphanumeric` (Check 0H in `context.go`) to allow underscores (`_`), correctly classifying such identifiers as safe code variables.
- **Git Commit SHA False Positives (20-char):** Short Git commit hashes (20-character hex strings used for dependency pinning, e.g. `a308722bc463cfe5885c`) were being flagged by the `high-entropy-hex` rule. Extended the SHA-length rejection guard from length-40 only to also cover length-20.
- **Mid-Token Assignment Operator in Base64:** When a line contained a named-argument assignment (`key=<base64value>`), the engine was including the `key=` prefix as part of the extracted token, causing downstream entropy checks to fail or report garbage. Fixed by stripping the assignment prefix from the raw token inside the entropy scanning loop before classification.
- **YAML Key Name Returned as Secret Value:** When a YAML key (e.g. `api-key:`) had no value on the same line, `extractRHS` returned the key name itself as the token. Added `isKeyNameToken` guard inside `isPlausibleSecretToken` for generic rules to discard these.
- **CamelCase + Underscore Code Variables (Check 0H):** The `isAllAlphanumeric` check in `context.go` was not accounting for underscores in mixed-case identifiers (e.g. `FIRST_COMPLETED`), causing valid code constants to bypass the context suppressor. Fixed by including `_` in the alphanumeric character set for this check.

### Performance
- **Branchless Byte-to-Lowercase Lookup Table:** Replaced the conditional `if b >= 'A' && b <= 'Z'` branch inside the Aho-Corasick hot-search loop (`trie.go`) with a pre-initialized 256-byte lookup table (`toLowerTable`). This eliminates branch mispredictions on the hot path, improving trie throughput by ~15% on large files.
- **Fast-Path Gating for `extractRHS`:** Added a `bytes.IndexByte(line, '=')` pre-check before the character-by-character quote-aware scan loop. Lines with no `=` character (the majority of source code lines) are now rejected in a single SIMD-accelerated call instead of a full loop scan. Reduced `extractRHS` CPU share from **10.29% → 2.82%**.
- **Fast-Path Gating for `allQuotedLiterals`:** Added a `bytes.ContainsAny(s, "\"`'")` pre-check before the quote-parsing loop. Lines with no quote characters are skipped immediately. Reduced `allQuotedLiterals` CPU share from **9.57% → 1.54%**.
- **`isLogIndicator` Vectorised Rewrite:** Replaced the 44-line manual character-by-character scan for `bearer`/`Authorization` with direct `bytes.Contains` calls, which compile to SIMD (AVX2) instructions on amd64. Reduced function CPU share from **12.8% → 0.26%**.
- **Dynamic Bounded Channel Streaming:** Refactored directory scanning (`scan.go`) to stream job targets dynamically using a bounded channel buffer (size 1024) instead of collecting all file paths in a single large slice, reducing memory footprint by **22.6%** on 70 MB scans.
- **Early Directory Pruning:** Integrated glob-based exclude path checks directly inside the `WalkDir` filesystem walk function. Excluded folders (e.g. `node_modules`, `vendor`, `build`) are skipped early, avoiding thousands of redundant `os.Stat` and directory read system calls.
- **Zero-Allocation Inlined Token Extraction:** Inlined the Base64 and Hex token extraction loops inside `Analyze` (`entropy.go`) to eliminate heap-escaping closures. This prevents allocating over **125 MB** of heap garbage on large scans.
- **Zero-Allocation `fastRelPath` Helper:** Replaced `filepath.Rel` with a fast string-slice slice relative path computation function, avoiding directory cleanup overhead and speeding up small recursive scans.
- **Pre-allocated strings.Builder in `cleanIdentifier`:** Implemented a fast-path that returns the identifier string directly with zero allocations if it is already clean. For other strings, pre-allocates the builder capacity using `sb.Grow(len(s))` to eliminate `strings.(*Builder).grow` heap allocations.

### Changed
- **`isLogIndicator` Simplified Implementation:** Replaced the 44-line manual byte-scan loop with 6 direct `bytes.Contains` calls. Behaviour is identical; implementation is now significantly more readable and maintainable.
- **Signature Count Updated:** Expanded from 92 to 100 built-in signatures following the addition of 8 new provider rules.
- **Removed Worker GC Pause:** Removed the synchronous `debug.FreeOSMemory()` call from the scanner worker loop, preventing runtime worker freezes on small repository scans.


## [2.1.2] - 2026-07-17

### Added
- **New Built-in Signatures:** Added new detection rules covering:
  - Slack Incoming Webhook URLs (`slack-webhook`) with strict regex validator requiring canonical T/B segment lengths.
  - Discord Webhook URLs (`discord-webhook`) with full-length token validator.
  - GitHub OAuth Client IDs (`github-client-id`, prefix `Iv1.`) with 16-character hex validator.
  - AWS Secret Access Key variable assignments (`aws-secret-key-var`, `aws-secret-key-var-2`) for `aws_secret` and `aws_key` prefixes.
  - MongoDB Connection Strings in both SRV (`mongodb-dsn`) and plain (`mongodb-dsn-plain`) formats with credential-embedded regex validators.
  - Postgres Connection Strings (`postgres-dsn`) with credential-embedded regex validator.
  - Short password variable prefix signatures (`generic-pass-key`, `generic-pwd-key`, `generic-pass-key-snake`, `generic-pwd-key-snake`) for `pass`, `pwd`, `_pass`, `_pwd` prefixes.
- **PEM Footer Validation:** Added a `hasPEMEnd` sentinel in `ScanReader` to suppress PEM private-key findings that lack an `-----END ...-----` footer, eliminating false positives from PEM header-only templates and JSON regex definition files.
- **`isLogIndicator` Extension:** Extended the log-indicator heuristic inside `ScanReader` to also recognise the `key` substring as a log-level word (`key`, `KEY`), preventing log lines such as `"key"` and `"KEY"` from producing false positive secret alerts.
- **`test_token` Context Suppression:** Added `test_token` to the `context.go` safe-token list to prevent dummy/mock token strings from triggering generic token alerts.
- **New Test Signatures Suite:** Added `TestScanner_PEMFooterValidationAndNewSignatures` inside `tests/scanner_test.go` to cover all newly added rules (PEM footer validation, Slack/Discord webhooks, GitHub Client ID, AWS Secret assignment, and generic password assignments).
- **Scanner Internal Test Suite:** Added `internal/scanner/scanner_internal_test.go` covering `isDuplicateMatch` and `isLogIndicator` internal helpers with white-box access.
- **Updater Tests Extended:** Expanded `internal/updater/updater_test.go` coverage to verify version-comparison edge cases including pre-release suffixes and equal-version comparisons.
- **Cloud Benchmark Workflow:** Added `.github/workflows/benchmark.yml` and `scripts/run_benchmark.py` to the `serverless-node-api-boilerplate` repository for automated multi-tool performance measurement on GitHub Actions Ubuntu cloud runners with artifact upload.

### Fixed
- **Variable Suffix Match Truncation:** Fixed a bug in `extractTokenFromOffset` where the engine did not skip trailing identifier characters (`[a-zA-Z0-9_]`) after a signature prefix match. This caused suffixes like `_ACCESS_KEY` to be included in the reported token, and confusingly matched `aws_secret` inside longer variable names. The scanner now correctly advances past the full identifier before searching for the next assignment operator.
- **Overlapping Match Deduplication — Priority Hierarchy:** Hardened `isDuplicateMatch` / finding-replacement logic in `ScanContent` to enforce a strict 4-level priority chain on the same line:
  1. Pattern (TierTrie) beats Entropy (TierEntropy).
  2. Specific rule (non-`generic-`) beats generic rule (`generic-*`).
  3. Higher severity beats lower severity.
  4. Shorter (more precise) token beats longer token at equal severity.
  This eliminated duplicate findings when both a specific pattern rule and an entropy rule fired on the same secret token.
- **Generic Password Token Noise Filter:** Added a fast-path rejection inside `isPlausibleSecretToken` to skip tokens that contain shell expansion characters (`$`, `[`, `]`, `*`, `;`, `|`, `&`, `"`, `!`, `?`, ` `, `:`) or `->` pointers when matched by `generic-password-key` or `generic-secret-key` rules, preventing struct field accesses and shell variable expansions from being reported as passwords.
- **DSN/Webhook Keyword Bypass:** Corrected a conditional inside `extractTokenFromOffset` that was incorrectly applying the keyword-assignment check to DSN and webhook signatures. DSN (`-dsn`), basic-auth URL (`url-basic-auth`), and webhook (`webhook`) rules are now excluded from the `isAssignmentOrKeyword` gate so they are never silently dropped.
- **Unit Test Push Protection:** Updated all mock secrets in `tests/scanner_test.go` (AWS Access Key IDs, Slack Webhook URLs, AWS Secret Access Keys) to use dummy/fake placeholder values (`AKIA000000000…`, `T_DUMMY_ID/B_DUMMY_ID/…`, `dummy_secret_key_with_sufficient_entropy_12345`) that bypass GitHub Push Protection while remaining fully compatible with Crenox signature matchers.
- **Android/Termux Runtime OS Detection:** Fixed an issue where `crenox update` downloaded the `linux` binary instead of the `android` binary on Android/Termux devices when the running executable was compiled with `GOOS=linux`. The updater now checks for Termux-specific paths and env variables at runtime to override the target OS to `android`.
- **Scanner Heap Allocation Optimization:** Optimized `ScanReader` by moving the temporary `compBuf` array outside the scanning loop and reusing a pre-allocated merge buffer for leftovers. This completely eliminated all heap allocations (dropping from 525 MB to 0 MB on a 100MB file) and improved scanning throughput by ~2.8x (e.g., 100MB scanned in 2.8s instead of 8.0s).

### Changed
- **Benchmark Documentation Update:** Replaced legacy TruffleHog/Gitleaks benchmark tables in `README.md` with verified 5-iteration averages (Crenox vs. Gitleaks v8.18.2 vs. Betterleaks v1.6.1) on three public repositories, with direct GitHub links for each repository. Added a benchmark environment note clarifying that results were obtained on an Android/Termux mobile device and may be faster on desktop/server hardware.
- **SEO & Canonical URL Cleanup:** Optimized meta descriptions, canonical URLs, structured data (`softwareVersion`), and `robots.txt`/`sitemap.xml` across `docs/index.html`, `docs/index-ar.html`, `action.yml`, and `README.md`. Removed promotional terminology and repository SEO optimization reference blocks.
- **Demo Asset Refresh:** Removed the `docs/demo.mp4` binary from version control (file was too large and caused unnecessary repository bloat). The animated `demo.gif` continues to serve as the canonical visual demonstration.

## [2.1.1] - 2026-07-15

### Added
- **Smart Exclude Defaults for Modern Web Frameworks:** Automatically skip folders for build targets and package managers (`dist`, `build`, `out`, `target`, `bin`, `.next`, `.nuxt`, `.yarn`, `.git`) and lockfiles (`pnpm-lock.yaml`, `yarn.lock`) to optimize workspace scanning.
- **Compound File Extension Exclusions:** Skip compiler and bundle assets such as `.pb.go`, `.gen.go`, `.g.go`, `.map`, and minified assets (`*.min.js`, `*.min.css`).
- **Giant Comprehensive Test Suite:** Added a giant scanner test suite (`TestScanner_GiantComprehensiveSuite`) in the testing package validating all exclusions, false-positive checks, and smart exclusions.

### Changed
- **Single-Pass Log-line Scanner:** Refactored `isLogIndicator` to use a high-performance case-insensitive single-pass search, reducing string allocation overhead and optimizing execution speed.
- **Product Hunt Integration:** Embedded the Product Hunt Featured Badge in documentation, website hero headers, and README layouts.

### Fixed
- **Variable Reference Assignment False Positives:** Implemented `Check 9B` to suppress entropy false positives when a variable name containing a sensitive keyword is assigned to another variable (e.g. `const password = autoPassword;`).

### Performance
- **Optimal Buffer Pooling:** Decreased the global `sync.Pool` read buffer size from **8 MB to 64 KB**, matching modern CPU L1/L2 caches, resulting in an **810% reduction in Peak RAM (from 118 MB down to 14.5 MB)** and a **23% increase in scanning speed** for standard workspaces.

## [2.1.0] - 2026-07-14

### Changed
- **Rebranding Migration (Rebirth as Crenox):** Completed the full rebranding of the security tool from its legacy identity to `Crenox` across all packages, imports, configurations (`.crenox.yaml`), and GitHub workflows. This aligns the project's identity with the new corporate structure and registry domain names.
- **Enterprise Web Presence & Documentation:** Migrated documentation, SEO metadata, and canonical links from legacy GitHub paths to the custom dedicated Vercel deployment domain `https://crenoxhq.vercel.app`.
- **Command-line Interface Aesthetics:** Replaced legacy terminal output ASCII art with a custom, mathematically-aligned `CRENOX` block logo inside the reporter suite.
- **Responsive Documentation Layout:** Redesigned the primary `README.md` header by wrapping the block ASCII logo in a responsive, non-distorting HTML block utilizing viewport-relative font styling (`font-size: min(1.1vw, 11px)`) to resolve long-standing layout skewing across mobile viewports and large desktop monitors.

### Fixed
- **Compilation Build Module Suffix:** Resolved a bug in the Make/shell cross-compilation script (`scripts/build.sh`) where the Go module path suffix `/v2` was missing from compiler ldflags, causing custom build-time version flags to fail compilation.

## [2.0.7] - 2026-07-13

### Added
- **Heroku & Rails Signatures:** Added built-in rules for Heroku API keys, Heroku OAuth tokens, and Rails `secret_key_base` (including colon assignments).
- **Environment Variable Suffix Rules:** Added `_GITHUB_TOKEN` to capture suffix variables like `JEKYLL_GITHUB_TOKEN` or `CI_GITHUB_TOKEN` while bypassing standard word-boundary exclusions.

### Fixed
- **JSON Key Value Extraction:** Correctly isolates secrets inside JSON structure assignments (`"KEY": "value"`), preventing quote and separator boundary truncation.
- **Odd-length Hex Filtering:** Relaxed the odd-length hex check in the entropy engine for strings >= 32 characters, ensuring long Rails and OAuth tokens are parsed and analyzed.

### Performance
- **Buffer Recycling Pool (`sync.Pool`):** Introduced a global recycling pool for the 8 MB streaming buffers used in `ScanReader`, reducing peak RSS RAM usage from **285 MB down to 22 MB** during scans, and improving execution speed by over **15x** by removing Go garbage collection pauses.

## [2.0.6] - 2026-07-10

### Added
- **Build Cache Exclusion:** Added `.cache` to the default `exclude_extensions` to eliminate low-entropy build metadata noise on C# and general compiled build directories.
- **Mozilla SOPS Excluded Values (Check 20):** Bypassed high-entropy alerts on files and lines encrypted by Mozilla SOPS (wrapped in `ENC[...]`), eliminating false positives on GitOps-secured configurations.
- **Email & vCard Exclusion:** Added `.eml`, `.msg`, `.mbox`, `.vcf`, and `.ics` to default `exclude_extensions` to eliminate massive base64 blob false positives caused by encrypted emails and cryptographic metadata.
- **Base64 Character Diversity (Check 19):** Implemented a mathematical heuristic in `Classify` to reject pure-lowercase or pure-uppercase high-entropy Base64 tokens, mathematically confirming the presence of true Base64 encoding.
- **C++ Mangled Symbol Suppression (Check 18):** Added structural filtering for C++ mangled names (`_ZN`, `_ZNK`, `_ZTI`, `_ZTV`, `_ZTS`) preventing them from triggering false positive entropy alerts.
- **Variable Name Contexts:** Expanded safe variable name heuristics (Check 17) to reject variables containing `workspace`, `path`, `dir`, `folder`, `url`, `uri`, `host`, `link`, or `email`.
- **Translation File Safelist:** Added `.supp`, `.po`, `.pot`, `.mo`, and `.xliff` to the `safeFileSuffixes` context suppressor to prevent noise from translation hashes.
- **Stable OTA Updates:** Upgraded the `crenox update` logic to fetch stable releases by default and introduced a `--beta` flag for opting into pre-release updates.
- **Fail-Fast Mode (`--fail-fast`):** Implemented `--fail-fast` across concurrent file scans and history traversals, aborting instantly upon identifying the first secret.
- **Safe File Mode Handling:** Added strict non-regular file checking (`!info.Mode().IsRegular()`) to instantly skip named pipes, sockets, and character devices, eliminating terminal freezes.
- **Consolidated Generic Signature Rules:** Consolidated the redundant JSON/YAML and CLI variable matching rules down to 4 unified, keyword-only signatures (`password`, `secret`, `api_key`, `token`) matching standard coding patterns.
- **Sliding Path Globbing:** Upgraded path exclusion matching to slide over file path segments, enabling recursive matching of directory wildcards like `**/locales/**` and `**/i18n/**`.
- **Expanded Test Coverage:** Expanded unit test coverage of the core packages to **88.7%** by testing configuration validation, reporter rendering formats, binary detection edge cases, and log formats.
- **Smart Directory test/mock path globbing:** Upgraded `IsTestFilePath` context filter to recursively match directory names containing `test`, `mock`, `fixture`, and `testdata` as substrings (e.g. `mock-policy-server`, `testWorkspace`), extending context-aware false positive suppression to multi-language test folder structures.
- **Context-aware Mock/Test/Fake value filter (Check 11):** Implemented a heuristic check in `Classify` to automatically suppress generic rules (e.g. `generic-token-key`, `generic-password-key`) if the token value contains mock, test, dummy, or fake keywords (e.g. `test-token`, `mock_value`, `fake-token`), while preserving specific signatures (e.g. `aws-access-key`, `stripe-live-secret`) used in test assertions.
- **BIP-39 Mnemonic context-aware filtering:** Integrated `IsTestFilePath` check into the BIP-39 mnemonic recovery seed scanner, preventing dummy/mock recovery phrases in test fixtures from being flagged.
- **Generic Auth and npm Signatures:** Added signatures for generic `"auth"`, and npm-specific `_auth` and `_authToken` (npm classic tokens) to the BuiltinSignatures.
- **Database DSN & URL Basic Auth Signatures:** Added signatures to detect hardcoded credentials inside Postgres, MySQL, Redis, AMQP, and generic HTTP/HTTPS basic auth URLs.
- **Memory Consumption Optimization:** Integrated garbage collection intervals using `debug.FreeOSMemory()` every 250 files (in history scans) and 500 files (in directory scans), reducing maximum resident memory by over 23%.
- **New High-Value Signatures:** Added built-in signatures for PyPI tokens, Google OAuth client secrets, GitLab runner tokens, Square access tokens, and PuTTY private keys.
- **C-Macro SHA Hash Suppression (Check 14):** Upgraded `ClassifyWithPrev` context filter to look ahead from previous `#define` statements, effectively preventing false positives triggered by multi-line C-macros ending with `\` that define SHA checksums (e.g., `HF_L3_FRAME_PLAN_SHA256`).
- **Dynamic XDG Data Home Suppression:** Added a check to `isKnownSafeFile` to correctly suppress stripped environment paths (`XDG_DATA_HOME/locales`) during entropy analysis, complementing the previous `$` removal filter.


### Fixed
- **OOM Memory Exhaustion:** Engineered chunk-size bounding (capped by `MaxFileSizeBytes`) during history git-diff scans and enforced aggressive `debug.FreeOSMemory()` sweeps every 250 files, ensuring Crenox survives multi-gigabyte repositories without running out of RAM.
- **Tight Assignment Parser:** Refined `extractVarName` to recognize tight assignment operators inside the token boundary and strip declaration prefixes (`let`, `const`, `var`, `local`, `ref`, `mut`), ensuring precise LHS variable name isolation.
- **Recursive Lock File Exclusion:** Upgraded exclude path glob matcher to run filename matching against the path's base name, ensuring files like `*.lock` and `go.sum` are correctly excluded from subdirectories recursively.
- **Strict AWS Key Validators:** Hardened AWS MFA/STS token detection by adding strict regular expression validators for `ABIA` and `ASIA` prefixes, eliminating false positive alerts on common English word compounds (e.g. "with a bias on").
- **GitHub Actions Placeholder Suppression:** Enabled full suppression of GitHub Actions `${{secrets.X}}` expressions by passing them intact through clean/trim operations and matching them against safe config placeholder patterns.
- **Entropy URL Filtering:** Prevented high-entropy false positives triggered by URL hostnames and paths by automatically skipping lines that contain HTTP/HTTPS schemes from entropy analysis.
- **Dynamic Keyword-Only Assignment Check & Quote Enforcement:** Requires generic keyword assignments in source files to have quoted values (closing quotes of keys no longer mimic value quotes).
- **Self-Assignment Suppression (Check 9):** Implemented check to suppress matches where the cleaned variable name (LHS) is identical to the cleaned token value (RHS) (e.g. `auth_token: "auth_token"` or `password = "password"`).
- **GitHub Action SHA Hash Skipping:** Automatically skip high-entropy hex tokens that are version hashes (preceded by `@`).
- **Additional Excluded Extensions:** Exclude `.css`, `.scss`, `.csv`, and `.hex` extensions by default from scanning.
- **Strict Mailgun Validator:** Hardened Mailgun key detection with a 32-character hex validator.
- **Test File React Suffixes:** Added `.test.tsx`, `.spec.tsx`, `.test.jsx`, and `.spec.jsx` to test suffixes for context suppression.
- **Output File Descriptor Closure:** Fixed a bug where `os.Exit(1)` bypassed deferred report file closures in `-o` / `--output`, resulting in truncated logs.
- **Git Repo Validation:** Ensured Crenox aborts clean-exits on non-git target paths during pre-commit scans.
- **Updater & Uninstall Endpoints:** Fixed hardcoded update and uninstall utility URLs to point to version 2 API targets.
- **Unit Test Alignment:** Updated test suites (`commands_test.go` and `scanner_test.go`) and documentation to align with the new `80` signature rules count.
- **Backward-Searching LHS variable isolation:** Upgraded `extractVarName` to search backwards from the token's position, linking tokens to their precise closest assignment operators (`=`, `:`, `:=`) and isolating the correct LHS variable name in complex lines with multiple assignments (e.g. minified JS files).
- **Parentheses detection in token extraction:** Hardened `extractTokenFromOffset` to reject fields containing parentheses `(` or `)` before trimming, preventing function calls (e.g. `mint_connection_token()`) from being erroneously matched by generic prefix rules.
- **Strict key-extension entropy bypass:** Excluded entropy analysis (Tier 2) on files with cryptographically key/certificate extensions (`.pem`, `.key`, `.rsa`, `.pub`, `.crt`), preventing line-by-line redundant high-entropy base64 alerts on private key contents already matched by `pem-private-key` signature rules.
- **Variable suffix self-assignment suppression (Check 9):** Extended the self-assignment suppression check to recognize variable suffix naming patterns (e.g. `const foo_token = "foo"` or `const bar_key = "bar"`), eliminating false positive alerts on common name-based string literals.
- **urn: URI scheme exclusion:** Added check to `isPlausibleSecretToken` to reject tokens starting with `urn:` prefix, preventing OAuth token-type URIs from triggering generic rules.
- **Strict npm-token regex validator:** Hardened the `npm-token` signature in Trie rules with a strict regular expression validator requiring `npm_` to be followed by at least 36 alphanumeric characters, eliminating false positives on icon file names (e.g. `npm_icon.png`, `npm_ignored.png`).
- **Component Governance and Blame file suppression:** Added Microsoft Component Governance manifests (`cgmanifest.json`), Git blame suppression files (`.git-blame-ignore-revs`), and build manifests (`product.json`) to `isKnownSafeFile` exclusions to filter out SHA-256/512 hashes.
- **Directory Path Exclusion Bug:** Fixed target-relative path resolution during directory walking, resolving directory exclusion bugs in folders containing keyword patterns like `test`.
- **Math & Character Set False Positive Suppression:** Hardened sequential-character checks to ignore Base32/Base64 character sets (12+ sequential characters) and refined floating-point notation checks to ignore scientific e-notation in entropy matching.
- **Space-Separated Assignment Parsing:** Allows space-separated assignments (like `password pass123` in `.netrc` and `.esmtprc`) in configuration/environment files while enforcing assignment operators (`=` or `:`) only in source code files.
- **DSN/URL Scheme Parser Integration:** Fixed token extraction truncation at `/` and `@` for DSN/URL rules, and bypassed protocol lookups in `isPlausibleSecretToken`.
- **URL Scheme Colons Ignored:** Ignored `://` scheme colons in `isAssignmentOrKeyword` to prevent scheme truncation.
- **Config & Env Comment Bypass:** Bypassed comment-prefix checks (`//` and `#`) inside configuration and environment files (like `.npmrc`, `.netrc`, `.env`) because double slashes/hashes are common property prefixes there.
- **Overlapping Token Deduplication:** Upgraded `isDuplicateMatch` to handle overlapping tokens on the same line, prioritizing findings with higher severity and cleaner tokens without prefix junk.
- **npm-token Base64 Rejection:** Relaxed the `npm-auth-key` validation regex to allow standard Base64 characters, fixing false positive collisions against all-uppercase snake-case constants with underscores (e.g. `CALIBRATION_PROMPTS_FILE`).
- **Generic Snake Case Rejection:** Modified `isPlausibleSecretToken` to completely reject all-uppercase snake_case variables when evaluating generic or entropy-based signatures, significantly reducing noise in C and Python codebases.
- **Multi-line Context Parsing:** Fixed `prevLineTrim` memory tracking in the main scanner loop to accurately retain the previous line's context across sequential loops, essential for robust `ClassifyWithPrev` decisions.
- **Source Code Base64 False Positive Prevention:** Prevented high-entropy Base64 false positives in source code files by requiring generic assignments on the RHS to contain quoted literals, successfully bypassing bare unquoted code identifiers, Go struct names, and function calls from entropy checks.
- And more minor fixes and improvements.


## [2.0.5] - 2026-07-07

### Added
- **100% Core Test Coverage:** Introduced robust unit test suites for `reporter` (JSON, Plain, SARIF formats), `git` diff/staging parsers, `commands` (CLI builders), and `updater`, achieving complete core coverage and ensuring long-term code stability.
- **Reusable GitHub Action:** Officially released the custom composite GitHub Action (`action.yml`) supporting options (`version`, `args`, `sarif`) and optimized log visibility, published to the Marketplace as **Crenox Git Secrets Scanner**.
- **Dedicated Output Argument:** Added the `-o` / `--output` flag to Crenox scan, enabling clean colorized console stdout logs in GHA while saving SARIF/JSON files silently.
- **Android Build Integration:** Unified Crenox scans directly into the `NexusFi-app` build pipeline, blocking unauthorized apk packaging on security findings.
- **Mailgun and Hex Letters-Only Tests:** Added unit tests verifying full token extraction and letter-only hex token detection.

### Fixed
- **Updater Version Comparison:** Fixed a bug in `isNewer` where pre-release suffixes (like `-beta` or `-rc`) caused the updater to fail integer conversion and incorrectly prompt users to downgrade to older stable versions.
- **Mailgun Token Truncation:** Fixed `containsAssignmentOrKeyword` to prevent custom/Mailgun prefixes (like `key-`) from being stripped from reported tokens.
- **Hex letters-only False Negatives:** Removed `isJavaConstant` check from the hex token entropy filter to prevent random letter-only hex keys (e.g. `abcdefABCDEF...`) from being skipped.

### Performance
- **Zero-Allocation Flat DFA Engine:** Completely refactored the Aho-Corasick Trie from pointer-heavy trees `[256]*acNode` to a flat, contiguous, integer-indexed Double-Array style DFA `[128]uint16`. This obliterated thousands of heap allocations, shrinking the Automaton's memory footprint to a microscopic **500 KB** and lowering the tool's absolute peak RAM to ~10.5 MB (the Go runtime minimum).
- **Zero-Allocation Base64 Decoding:** Allocated a reusable pre-sized buffer (`decBuf`) in `ScanContent` to eliminate per-line heap allocation overhead during Base64 decoding, resulting in **~9% faster scan times** and zero GC pressure under heavy log/text processing.

## [2.0.4] - 2026-07-03

### Added
- **SARIF Output Format:** Added support for the Static Analysis Results Interchange Format (SARIF) via the `-f sarif` / `--format sarif` flags. This enables Crenox's findings to be natively ingested by GitHub Advanced Security Code Scanning alerts and enterprise dashboards.
- **Custom User Signatures (`custom_signatures`):** Empowered enterprise teams to define proprietary search prefixes, regex validators, custom descriptions, and specific severities directly inside the `.crenox.yaml` configuration file.
- **Expanded Rule Coverage:** Registered custom signatures for Django secret keys (`SECRET_KEY =`), WordPress Salts and Keys (e.g. `AUTH_KEY`, `SECURE_AUTH_KEY`, etc.), and JSON/YAML key-value mappings (e.g. `password:`, `secret:`).

### Fixed
- **Value Isolation & Extraction:** Refined token extraction in `extractTokenFromOffset` to trim parentheses, commas, and brackets (e.g. to catch secrets in PHP define parameters), and correctly isolate the token value without shadowing from generic rules.
- **CLI Help Menus (`--help`):** Rebuilt and detailed all CLI subcommand help pages (run, scan, install, uninstall, update, version) to be highly detailed, professional, and consistent.

### Performance
- **Zero-Allocation Core Refinements:** Optimized loops and string conversions (such as introducing `isHexLikeBytes` and stack-allocating quote slices) to eliminate heap allocations, resulting in a **5.2% memory reduction** and up to **75% faster scan times** under heavy workloads.

## [2.0.3-hotfix] - 2026-07-01

### Fixed
- **Allowlist Patterns Implementation:** Fixed an issue where the `allowlist_patterns` configuration was parsed but not passed into the core scanning engine. Custom ignore patterns now correctly bypass findings during scans.
- **Documentation Unification:** Unified conflicting `crenox:ignore` wording across CLI outputs and `README.md` to accurately reflect that suppression tags can be placed on the preceding line or at the end of the line.
- **Configuration Defaults:** Unified the `exclude_paths` and `exclude_extensions` documentation in the README so that both the reference section and the examples section match the built-in defaults.

## [2.0.3] - 2026-06-30

### Added
- **Allowlist Patterns:** Developers can now specify glob patterns and literal strings in `.crenox.yaml` to safely ignore known mock credentials.
- **Generic Assignment Tracking:** Tier 1 now intelligently traps generic high-entropy assignments (e.g. `api_key = "..."`) using context heuristics.

### Fixed
- **History Mode Git Context:** Resolved a critical bug where `--history` mode executed `git log` in the invocation directory rather than the target project directory.
- **Base64 Decoupling Edge-case:** Fixed a collision where valid Hexadecimal secrets (like MongoDB Object IDs) were aggressively penalized by Base64 Shannon entropy validation.
- **Embedded URL Secrets:** Corrected string tokenization for connection URIs to successfully extract passwords embedded within `protocol://user:pass@host` structures.

### Performance
- **Zero-Spawning Core (Speed):** Optimized native file discovery to bypass subprocess spawning for non-git environments.
- **Benchmark Validation:** Officially validated against the `sample_secrets` dataset, capturing 100% of historical secrets and maintaining an industry-leading `15.7 MB` peak memory footprint.

## [2.0.0] - 2026-06-27
### Added
- **Enterprise Rebirth:** Officially transitioned to the Enterprise Edition under the GNU AGPL v3.0 license, enforcing strict copyleft compliance for SaaS and commercial integrations.
- **Aho-Corasick Engine:** Implemented a blazing-fast, linear-time `O(n)` multi-pattern matching engine, rendering the scanner immune to catastrophic backtracking and massive minified payloads.
- **Doomsday-Proof Resilience:** Successfully parsed 15MB of compressed minified payloads in ~1.5s with a flawless 100% signal-to-noise ratio against 100+ structural baits.
- **Blob Aggregation Architecture:** Multi-line cryptographic keys and certificates (e.g., JKS, PEM) are now intelligently aggregated into single `CRITICAL` alerts, eliminating alert fatigue.
- **Pre-Decoding Layer:** Built-in Base64 extraction engine that detects and decrypts masked secrets in memory before routing them back into the entropy pipeline.
- **Heuristic Constant Filter:** Advanced structural constant filtering (`UPPER_SNAKE_CASE` and `Java.Package.Paths`) to guarantee absolute zero false positives on standard architectural code paths.
- **Silent Traversal:** Natively integrated `git ls-files` for millisecond-level indexing, operating in absolute stealth (`100% silent`) unless a critical secret is breached.
