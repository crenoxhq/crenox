// Package scanner orchestrates the three-tier Crenox detection pipeline
// for a single staged file.  It coordinates:
//
//   - Tier 1 (trie)    — Aho-Corasick pattern matching
//   - Tier 2 (entropy) — Shannon entropy analysis
//   - Tier 3 (context) — Context-aware false-positive filtering
//
// The scanner is intentionally stateless: the same Scanner value can be reused
// concurrently across multiple goroutines.
package scanner

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	crenoxcontext "github.com/crenoxhq/crenox/v2/internal/context"
	"github.com/crenoxhq/crenox/v2/internal/entropy"
	"github.com/crenoxhq/crenox/v2/internal/trie"
)

// ──────────────────────────────────────────────────────────────────────────────
// Finding — the universal result type
// ──────────────────────────────────────────────────────────────────────────────

// Tier identifies which detection tier produced a finding.
// Note: "Tier 3 (Context)" is implemented as a suppression/filtering layer
// via the crenoxcontext package, which is why it doesn't have a direct
// TierContext constant representing a detection source here.
type Tier int

const (
	TierTrie    Tier = 1
	TierEntropy Tier = 2
)

// String returns a short label for the tier.
func (t Tier) String() string {
	switch t {
	case TierTrie:
		return "PATTERN"
	case TierEntropy:
		return "ENTROPY"
	default:
		return "UNKNOWN"
	}
}

// Finding is a confirmed detection after all three tiers have been applied.
type Finding struct {
	// FilePath is the repository-relative path of the file.
	FilePath string

	// Line is the 1-indexed line number.
	Line int

	// LineContent is the text of the triggering line (≤512 bytes).
	LineContent string

	// Token is the specific value that triggered the detector.
	Token string

	// Entropy is the Shannon entropy of Token (0 for Tier 1 pattern hits).
	Entropy float64

	// DetectionTier records which pipeline stage found this secret.
	DetectionTier Tier

	// SignatureID is the Signature.ID (Tier 1) or "high-entropy-{kind}" (Tier 2).
	SignatureID string

	// Description is a human-readable label.
	Description string

	// Severity is one of CRITICAL / HIGH / MEDIUM / LOW.
	Severity string
}

// ──────────────────────────────────────────────────────────────────────────────
// Scanner
// ──────────────────────────────────────────────────────────────────────────────

// Options controls what the scanner does during a scan.
type Options struct {
	EntropyThreshold  float64
	MinSecretLength   int
	DisableTrie       bool
	DisableEntropy    bool
	DisableContext    bool
	IncludeTests      bool
	AllowlistPatterns []string
}

const maxScanLineLen = 8192

// Scanner is the central scanning engine.
type Scanner struct {
	automaton *trie.Automaton
	opts      Options
}

// New builds a Scanner from the compiled Aho-Corasick automaton and options.
func New(automaton *trie.Automaton, opts Options) *Scanner {
	return &Scanner{
		automaton: automaton,
		opts:      opts,
	}
}

// isDuplicateMatch checks if a new Finding's token already exists in the seen map for this scan.
// It uses an O(1) map lookup keyed by line number and token to avoid O(n²) linear scans.
func (s *Scanner) isDuplicateMatch(seen map[string]bool, newMatch Finding) bool {
	key := strconv.Itoa(newMatch.Line) + "::" + newMatch.Token
	if seen[key] {
		return true
	}
	seen[key] = true
	return false
}

// isAllowed checks if the token matches any of the glob patterns in the allowlist.
// Unlike filepath.Match, '*' is allowed to match across '/' characters so base64
// tokens and URLs containing '/' match glob allowlist patterns cleanly.
func (s *Scanner) isAllowed(token string) bool {
	if len(s.opts.AllowlistPatterns) == 0 {
		return false
	}
	for _, pattern := range s.opts.AllowlistPatterns {
		if pattern == token || globMatch(pattern, token) {
			return true
		}
		if !strings.ContainsRune(token, '/') && !strings.ContainsRune(pattern, '/') {
			if matched, err := filepath.Match(pattern, token); err == nil && matched {
				return true
			}
		}
	}
	return false
}

// globMatch matches s against pattern where '*' matches any sequence of bytes
// (including '/') and '?' matches any single byte.
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	nextPx, nextSx := 0, 0
	for px < len(pattern) || sx < len(s) {
		if px < len(pattern) {
			c := pattern[px]
			if c == '?' {
				if sx < len(s) {
					px++
					sx++
					continue
				}
			} else if c == '*' {
				nextPx = px
				nextSx = sx + 1
				px++
				continue
			} else {
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(s) {
			px = nextPx + 1
			sx = nextSx
			nextSx++
			continue
		}
		return false
	}
	return true
}

// fmtVerbRE matches printf-style format verbs so they can be rejected as tokens.
var fmtVerbRE = regexp.MustCompile(`^%[+\-# 0-9]*[vTtbcdoOqxXUeEfFgGsSpw]`)

// isLogIndicator checks if a line clearly indicates structured log/trace output
// with an explicit authentication credential present (Bearer token, auth header, etc.).
// We require STRONG signals (bearer or explicit auth: / Authorization:) and NOT
// just the generic word "key" or "token", which appears in almost every config file.
func isLogIndicator(line []byte) bool {
	if len(line) < 30 {
		return false
	}
	return bytesContainsLower(line, "bearer ") || bytesContainsLower(line, "authorization:")
}

// bytesContainsLower checks whether b contains lowerSub (which must be lowercase ASCII)
// with zero heap allocations.
func bytesContainsLower(b []byte, lowerSub string) bool {
	if len(lowerSub) == 0 {
		return true
	}
	if len(b) < len(lowerSub) {
		return false
	}
	sub0 := lowerSub[0]
	max := len(b) - len(lowerSub)
	for i := 0; i <= max; i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c == sub0 {
			match := true
			for j := 1; j < len(lowerSub); j++ {
				cj := b[i+j]
				if cj >= 'A' && cj <= 'Z' {
					cj += 32
				}
				if cj != lowerSub[j] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

var (
	crenoxIgnoreBytes = []byte("crenox:ignore")
	prefixSlash       = []byte("//")
	prefixHash        = []byte("#")
	prefixBlock       = []byte("/*")
	prefixHtml        = []byte("<!--")
	prefixDashDash    = []byte("--")
	prefixSemi        = []byte(";")
	prefixPercent     = []byte("%")
)

// scanBufPool caches the streaming buffers to avoid heap thrashing and reduce peak RSS.
var scanBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 64*1024) // 64 KB
		return &buf
	},
}

// seenFindingsPool caches deduplication maps to prevent map allocations per file.
var seenFindingsPool = sync.Pool{
	New: func() interface{} {
		m := make(map[string]bool, 64)
		return &m
	},
}

// ScanContent runs the full three-tier pipeline against the given raw content
// and returns all confirmed Findings.
//
// filePath is used only for Tier 3 context decisions (test-file suppression).
func (s *Scanner) ScanContent(filePath string, content []byte) []Finding {
	return s.ScanReader(filePath, bytes.NewReader(content))
}

// ScanReader runs the full three-tier pipeline against content streamed from an io.Reader
// and returns all confirmed Findings.
func (s *Scanner) ScanReader(filePath string, r io.Reader) []Finding {
	findings, _ := s.ScanReaderErr(filePath, r)
	return findings
}

// ScanReaderErr runs the full three-tier pipeline against content streamed from an io.Reader
// and returns all confirmed Findings or an error if reading fails (fail-closed on non-EOF errors).
func (s *Scanner) ScanReaderErr(filePath string, r io.Reader) ([]Finding, error) {
	normPath := crenoxcontext.StripCommitPrefix(filePath)

	// Fast-path: skip files that are known to never contain production secrets.
	if isKnownSafeFile(normPath) {
		return nil, nil
	}

	var findings []Finding
	isSource := isSourceCodeFile(normPath)
	ext := strings.ToLower(filepath.Ext(normPath))
	isNetrc := filepath.Base(normPath) == ".netrc"
	isAlwaysEntropyExcluded := ext == ".pem" || ext == ".rsa" || ext == ".crt" || ext == ".pub" ||
		ext == ".nix" || ext == ".lock" || ext == ".sum" ||
		ext == ".xml" || ext == ".html" || ext == ".md" ||
		ext == ".gradle" || ext == ".kts" || ext == ".cmake" ||
		ext == ".patch" || ext == ".diff" || ext == ".plist" || ext == ".editorconfig" ||
		strings.Contains(normPath, "package-lock.json") ||
		strings.Contains(normPath, "yarn.lock") ||
		strings.Contains(normPath, "pnpm-lock.yaml") ||
		strings.Contains(normPath, "bun.lock")
	isNonAssignEntropyExcluded := ext == ".json" || ext == ".yaml" || ext == ".yml" ||
		ext == ".toml" || ext == ".sql" || ext == ".txt" || ext == ".log"

	var decBufArray [8192]byte
	decBuf := decBufArray[:]
	var searchMatches []trie.Match

	seenFindingsPtr := seenFindingsPool.Get().(*map[string]bool)
	seenFindings := *seenFindingsPtr
	clear(seenFindings)
	defer seenFindingsPool.Put(seenFindingsPtr)

	// Retrieve a reusable 64 KB streaming buffer from the pool.
	bufPtr := scanBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer scanBufPool.Put(bufPtr)

	lineNum := 0
	skipNextLine := false
	hasPEMEnd := false
	var prevLineTrim []byte // track the previous trimmed line for multiline macro context
	var compBuf [512]byte

	processLine := func(rawLine []byte) {
		// Strip trailing '\r' if present.
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}

		lineTrim := bytes.TrimSpace(rawLine)
		if !hasPEMEnd {
			if idx := bytes.Index(lineTrim, []byte("-----END ")); idx != -1 && bytes.Contains(lineTrim[idx+9:], []byte("-----")) {
				hasPEMEnd = true
			}
		}

		// ── Speed: skip extremely long lines (data-URLs, minified JS, base64 blobs)
		// Lines > 4096 bytes cannot realistically contain a typed secret token.
		if len(lineTrim) > 4096 {
			skipNextLine = false
			prevLineTrim = prevLineTrim[:0]
			return
		}

		// ── Inline Suppression (crenox:ignore) ──────────────────────────────
		if bytes.Contains(lineTrim, crenoxIgnoreBytes) {
			isCommentIgnore := bytes.HasPrefix(lineTrim, prefixSlash) ||
				bytes.HasPrefix(lineTrim, prefixHash) ||
				bytes.HasPrefix(lineTrim, prefixBlock) ||
				bytes.HasPrefix(lineTrim, prefixHtml) ||
				bytes.HasPrefix(lineTrim, prefixDashDash) ||
				bytes.HasPrefix(lineTrim, prefixSemi) ||
				bytes.HasPrefix(lineTrim, prefixPercent)
			if isCommentIgnore {
				skipNextLine = true
			} else {
				skipNextLine = false
			}
			prevLineTrim = append(prevLineTrim[:0], lineTrim...)
			return
		}
		if skipNextLine {
			skipNextLine = false
			prevLineTrim = append(prevLineTrim[:0], lineTrim...)
			return
		}

		// ── Strip code comment prefixes (// and #) so Tier 1/2 still run;
		// Tier 3 Classify handles SafeComment suppression cleanly.
		if bytes.HasPrefix(lineTrim, prefixSlash) {
			lineTrim = bytes.TrimSpace(bytes.TrimPrefix(lineTrim, prefixSlash))
		} else if bytes.HasPrefix(lineTrim, prefixHash) {
			lineTrim = bytes.TrimSpace(bytes.TrimPrefix(lineTrim, prefixHash))
		}

		// ── Value isolation ───────────────────────────────────────────────────
		val, isAssignment := extractSecretValue(lineTrim, isSource)
		targetStr := val
		if targetStr == nil {
			targetStr = lineTrim
		} else {
			targetStr = bytes.TrimSpace(targetStr)
		}

		vLen := len(targetStr)

		// ── Build the compact form (strip string-joining noise) ───────────────
		var compVal []byte
		var cLen int
		minCompLen := 16
		if s.opts.MinSecretLength > 0 && s.opts.MinSecretLength < minCompLen {
			minCompLen = s.opts.MinSecretLength
		}
		if vLen >= minCompLen && vLen <= 400 {
			for _, b := range targetStr {
				if b != ' ' && b != '+' && b != '.' && b != '"' && b != '\'' && b != '`' {
					if cLen < len(compBuf) {
						compBuf[cLen] = b
						cLen++
					}
				}
			}
			compVal = compBuf[:cLen]
		}

		hasSpace := bytes.ContainsRune(targetStr, ' ')

		if !s.opts.DisableTrie {
			if hasSpace {
				spaceCount := bytes.Count(targetStr, []byte{' '})
				// Space counts of 11, 14, 17, 20, and 23 correspond strictly to
				// 12, 15, 18, 21, and 24-word BIP-39 crypto wallet recovery phrases.
				if spaceCount == 11 || spaceCount == 14 || spaceCount == 17 || spaceCount == 20 || spaceCount == 23 {
					if isStrictBip39Mnemonic(string(targetStr)) {
						if s.opts.DisableContext || s.opts.IncludeTests || !crenoxcontext.IsTestFilePath(normPath) {
							tok := cleanToken(string(targetStr))
							if !s.isAllowed(tok) {
								newMatch := Finding{
									FilePath:      filePath,
									Line:          lineNum,
									LineContent:   string(rawLine),
									Token:         tok,
									Entropy:       0,
									DetectionTier: TierTrie,
									SignatureID:   "bip39-mnemonic",
									Description:   "BIP-39 Crypto Recovery Seed",
									Severity:      "CRITICAL",
								}
								if !s.isDuplicateMatch(seenFindings, newMatch) {
									findings = append(findings, newMatch)
								}
							}
						}
						prevLineTrim = append(prevLineTrim[:0], lineTrim...)
						return
					}
				}
			}

			if s.automaton != nil {
				hasMatches := s.processTrieMatches(lineTrim, rawLine, prevLineTrim, filePath, normPath, lineNum, isSource, isNetrc, "", &searchMatches, seenFindings, &findings)
				if !hasMatches && cLen > 0 && cLen < vLen {
					s.processTrieMatches(compVal, rawLine, prevLineTrim, filePath, normPath, lineNum, isSource, isNetrc, "", &searchMatches, seenFindings, &findings)
				}
			}
		}

		// ── Single-Layer Base64 Decoding ─────────────────────────────────────
		if cLen >= 20 && !s.opts.DisableTrie && s.automaton != nil {
			if decodedVal, ok := decodeBase64Candidate(compVal, decBuf); ok {
				s.processTrieMatches(decodedVal, rawLine, prevLineTrim, filePath, normPath, lineNum, false, false, " (Base64 Decoded)", &searchMatches, seenFindings, &findings)
			}
		}

		// ── Tier 2: Shannon Entropy Analysis ─────────────────────────────────
		if !s.opts.DisableEntropy && !isAlwaysEntropyExcluded && (!isNonAssignEntropyExcluded || isAssignment) {
			if !hasSpace && cLen >= s.opts.MinSecretLength {
				threshold := s.opts.EntropyThreshold
				isCredLHS := false
				if isAssignment {
					var lhs []byte
					if idx := bytes.Index(lineTrim, []byte(":=")); idx >= 0 {
						lhs = lineTrim[:idx]
					} else if idx := bytes.Index(lineTrim, []byte("=")); idx >= 0 {
						lhs = lineTrim[:idx]
					} else if idx := bytes.Index(lineTrim, []byte(":")); idx >= 0 {
						lhs = lineTrim[:idx]
					}
					if len(lhs) > 0 && isCredentialLHS(lhs) {
						isCredLHS = true
						if threshold == 4.5 {
							threshold = 4.0
						}
					}
				}
				hits := entropy.Analyze(compVal, threshold, s.opts.MinSecretLength)
				for i := range hits {
					h := &hits[i]
					idx := strings.Index(h.Token, "=")
					if idx != -1 && idx < len(h.Token)-2 {
						h.Token = h.Token[idx+1:]
					}
					if s.isAllowed(h.Token) {
						continue
					}
					if !isPlausibleSecretToken(h.Token, "", "high-entropy-"+h.Kind, s.opts.MinSecretLength) {
						continue
					}
					if isSource && !isAssignment && h.Kind == "base64" {
						continue
					}
					decision := crenoxcontext.Real
					if !s.opts.DisableContext {
						ctxOpts := crenoxcontext.Options{IncludeTests: s.opts.IncludeTests}
						decision = crenoxcontext.ClassifyWithOptions(normPath, string(rawLine), h.Token, h.Kind, ctxOpts)
						if decision == crenoxcontext.Real {
							decision = crenoxcontext.ClassifyWithPrev(normPath, string(rawLine), string(prevLineTrim), h.Token, h.Kind)
						}
					}
					if decision != crenoxcontext.Real {
						continue
					}
					expectedThresh := threshold
					if h.Kind == "hex" {
						expectedThresh = threshold * (4.0 / 6.0)
						if expectedThresh < 3.0 {
							expectedThresh = 3.0
						}
					}
					e := entropy.Shannon([]byte(h.Token))
					if e < expectedThresh {
						continue
					}
					h.Entropy = e

					if shouldFilterEntropyHit(rawLine, compVal, h, isCredLHS) {
						continue
					}

					newMatch := Finding{
						FilePath:      filePath,
						Line:          lineNum,
						LineContent:   string(rawLine),
						Token:         cleanToken(h.Token), // crenox:ignore
						Entropy:       h.Entropy,
						DetectionTier: TierEntropy,
						SignatureID:   fmt.Sprintf("high-entropy-%s", h.Kind),
						Description:   fmt.Sprintf("High-entropy %s string (entropy=%.2f)", strings.ToUpper(h.Kind), h.Entropy),
						Severity:      entropySeverity(h.Entropy),
					}
					if s.isDuplicateMatch(seenFindings, newMatch) || isCoveredByTier1(findings, newMatch) {
						continue
					}
					findings = append(findings, newMatch)
				}
			}
		}

		// ── Log-line heuristic: Bearer / Authorization: indicators ────────────
		if !s.opts.DisableEntropy && isLogIndicator(lineTrim) {
			logThresh := s.opts.EntropyThreshold
			if logThresh <= 0 {
				logThresh = 4.5
			}
			startTok := 0
			for i := 0; i <= len(lineTrim); i++ {
				if i == len(lineTrim) || lineTrim[i] == ' ' || lineTrim[i] == '\t' || lineTrim[i] == '\n' || lineTrim[i] == '\r' {
					if i > startTok {
						tok := lineTrim[startTok:i]
						if len(tok) >= s.opts.MinSecretLength {
							tokStr := cleanTokenBytes(tok)
							if len(tokStr) >= 20 && len(tokStr) >= s.opts.MinSecretLength {
								hits := entropy.Analyze(tokStr, logThresh, s.opts.MinSecretLength)
								for _, h := range hits {
									if s.isAllowed(h.Token) {
										continue
									}
									decision := crenoxcontext.Real
									if !s.opts.DisableContext {
										ctxOpts := crenoxcontext.Options{IncludeTests: s.opts.IncludeTests}
										decision = crenoxcontext.ClassifyWithOptions(normPath, string(rawLine), h.Token, h.Kind, ctxOpts)
									}
									if decision != crenoxcontext.Real {
										continue
									}
									expectedThresh := logThresh
									if h.Kind == "hex" {
										expectedThresh = logThresh * (4.0 / 6.0)
										if expectedThresh < 3.0 {
											expectedThresh = 3.0
										}
									}
									e := entropy.Shannon([]byte(h.Token))
									if e < expectedThresh {
										continue
									}
									h.Entropy = e

									newMatch := Finding{
										FilePath:      filePath,
										Line:          lineNum,
										LineContent:   string(rawLine),
										Token:         cleanToken(h.Token), // crenox:ignore
										Entropy:       h.Entropy,
										DetectionTier: TierEntropy,
										SignatureID:   fmt.Sprintf("log-high-entropy-%s", h.Kind),
										Description:   fmt.Sprintf("High-entropy %s in log auth context (entropy=%.2f)", strings.ToUpper(h.Kind), h.Entropy),
										Severity:      entropySeverity(h.Entropy),
									}
									if !s.isDuplicateMatch(seenFindings, newMatch) && !isCoveredByTier1(findings, newMatch) {
										findings = append(findings, newMatch)
									}
								}
							}
						}
					}
					startTok = i + 1
				}
			}
		}

		prevLineTrim = append(prevLineTrim[:0], lineTrim...)
	}

	var leftover []byte
	var mergeBuf []byte
	skippingOversized := false
	emptyReads := 0

	for {
		n, err := r.Read(buf)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if n == 0 && err == nil {
			emptyReads++
			if emptyReads > 100 {
				return nil, io.ErrNoProgress
			}
			continue
		}
		emptyReads = 0

		if n > 0 {
			chunk := buf[:n]

			if skippingOversized {
				nl := bytes.IndexByte(chunk, '\n')
				if nl == -1 {
					chunk = nil
				} else {
					lineNum++
					skipNextLine = false
					prevLineTrim = prevLineTrim[:0]
					skippingOversized = false
					chunk = chunk[nl+1:]
				}
			} else if len(leftover) > 0 {
				nl := bytes.IndexByte(chunk, '\n')
				if nl == -1 {
					if len(leftover)+len(chunk) > maxScanLineLen {
						leftover = leftover[:0]
						skippingOversized = true
					} else {
						leftover = append(leftover, chunk...)
					}
					chunk = nil
				} else {
					if len(leftover)+nl <= maxScanLineLen {
						needed := len(leftover) + nl
						if needed > len(mergeBuf) {
							mergeBuf = make([]byte, needed)
						}
						copy(mergeBuf, leftover)
						copy(mergeBuf[len(leftover):], chunk[:nl])
						lineNum++
						processLine(mergeBuf[:needed])
					} else {
						lineNum++
						skipNextLine = false
						prevLineTrim = prevLineTrim[:0]
					}
					leftover = leftover[:0]
					chunk = chunk[nl+1:]
				}
			}

			for len(chunk) > 0 {
				nl := bytes.IndexByte(chunk, '\n')
				if nl == -1 {
					if len(chunk) > maxScanLineLen {
						skippingOversized = true
						leftover = leftover[:0]
					} else {
						leftover = append(leftover, chunk...)
					}
					break
				}
				lineNum++
				if nl <= maxScanLineLen {
					processLine(chunk[:nl])
				} else {
					skipNextLine = false
					prevLineTrim = prevLineTrim[:0]
				}
				chunk = chunk[nl+1:]
			}
		}

		if err == io.EOF {
			if !skippingOversized && len(leftover) > 0 {
				lineNum++
				processLine(leftover)
				leftover = leftover[:0]
			}
			break
		}
	}

	// ── Filter out PEM private keys that do not have a matching END footer ──
	if len(findings) > 0 {
		filtered := findings[:0]
		for _, f := range findings {
			if (strings.Contains(f.SignatureID, "private-key") || strings.Contains(f.SignatureID, "pem-")) && !hasPEMEnd {
				continue
			}
			filtered = append(filtered, f)
		}
		findings = filtered
	}

	// ── Apply Allowlist Patterns ────────────────────────────────────────────
	if len(s.opts.AllowlistPatterns) > 0 {
		filtered := findings[:0]
		for _, f := range findings {
			if !s.isAllowed(f.Token) {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	return aggregateBlobs(findings), nil
}

// IsBinary performs a fast binary-file check by scanning the first 8 KB of
// content for null bytes — a reliable heuristic used by git itself.
func IsBinary(content []byte) bool {
	sample := content
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0x00) != -1
}

// isKnownSafeFile returns true for file types that are architecturally
// incapable of containing production secrets. These include security-tool
// suppression configs, generated code, and package documentation.
func isKnownSafeFile(filePath string) bool {
	base := strings.ToLower(filepath.Base(filePath))
	ext := strings.ToLower(filepath.Ext(filePath))

	switch ext {
	case ".gdnsuppress", ".snyk", ".dotsettings":
		return true
	}
	switch base {
	case "doc.go", "cgmanifest.json", ".git-blame-ignore-revs", "product.json", ".terraform.lock.hcl":
		return true
	}
	if strings.HasSuffix(base, ".pb.go") || strings.HasSuffix(base, ".pb.gw.go") ||
		strings.HasSuffix(base, "_pb2.py") || strings.HasSuffix(base, "_pb2_grpc.py") {
		return true
	}
	if strings.HasPrefix(base, "zz_generated") {
		return true
	}
	return false
}

// HasExcludedExtension returns true when the file's extension is in the
// excluded list.
func HasExcludedExtension(filePath string, excluded []string) bool {
	lowerPath := strings.ToLower(filePath)
	for _, e := range excluded {
		if strings.HasSuffix(lowerPath, strings.ToLower(e)) {
			return true
		}
	}
	return false
}

// MatchesExcludePath returns true when filePath matches any of the given glob
// patterns.
func MatchesExcludePath(filePath string, patterns []string) bool {
	base := filepath.Base(filePath)
	for _, pattern := range patterns {
		if !strings.ContainsRune(pattern, '/') && !strings.ContainsRune(pattern, '\\') {
			matched, err := filepath.Match(pattern, base)
			if err == nil && matched {
				return true
			}
		}
		matched, err := filepath.Match(pattern, filePath)
		if err == nil && matched {
			return true
		}
		// Also check if the pattern matches any path component.
		if matchesPathComponent(filePath, pattern) {
			return true
		}
	}
	return false
}

// matchesPathComponent checks whether pattern matches any directory segment or
// suffix of filePath, enabling patterns like "vendor/**" to work correctly.
func matchesPathComponent(filePath, pattern string) bool {
	filePath = strings.ReplaceAll(filePath, "\\", "/")
	pattern = strings.ReplaceAll(pattern, "\\", "/")

	trimmedPattern := strings.TrimSuffix(pattern, "/**")
	trimmedPattern = strings.TrimSuffix(trimmedPattern, "/*")
	trimmedPattern = strings.TrimPrefix(trimmedPattern, "**/")

	patternSegs := strings.Split(trimmedPattern, "/")
	fileSegs := strings.Split(filePath, "/")

	if len(patternSegs) == 0 || len(fileSegs) == 0 || patternSegs[0] == "" {
		return false
	}

	for i := 0; i <= len(fileSegs)-len(patternSegs); i++ {
		match := true
		for j := 0; j < len(patternSegs); j++ {
			matched, err := filepath.Match(patternSegs[j], fileSegs[i+j])
			if err != nil || !matched {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// ──────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ──────────────────────────────────────────────────────────────────────────────

// extractSecretValue isolates the portion of a line that could plausibly
// contain a secret value, returning (value, isAssignment).
//
// Rules:
//  1. If the line has a Go-style ":=" or shell/YAML "=" assignment, return
//     the isolated RHS token (first quoted literal or first space-delimited
//     word on the RHS). isAssignment = true.
//  2. Otherwise, collect and concatenate the content of every quoted string
//     literal on the line separated by spaces. isAssignment = false.
//
// This ensures that:
//   - Format strings like "token=%s" are never returned as values.
//   - Variable names like "ACAccountSID" are never returned as values.
//   - Only the actual RHS of an assignment or an inline literal is evaluated.
func extractSecretValue(lineTrim []byte, isSource bool) (val []byte, isAssignment bool) {
	if isSource {
		if bytes.HasPrefix(lineTrim, []byte("type ")) ||
			bytes.HasPrefix(lineTrim, []byte("export type ")) ||
			bytes.HasPrefix(lineTrim, []byte("interface ")) ||
			bytes.HasPrefix(lineTrim, []byte("export interface ")) {
			return nil, false
		}
	}
	// ── Assignment branch ─────────────────────────────────────────────────────
	// Detect ":=" (Go) or "=" (shell/env/YAML/generic) assignment operators.
	// We must be careful not to trigger on "==" (comparison) or inside quotes.
	rhsStr, ok := extractRHS(lineTrim)
	if ok {
		// From the RHS, prefer the first quoted literal. If none, take the first
		// whitespace-delimited token (could be a bare value like an API key).
		quoted := firstQuotedLiteral(rhsStr)
		if len(quoted) > 0 {
			return quoted, true
		}
		if isSource {
			// In programming source files, a bare (unquoted) RHS is a variable, type, or function call,
			// never a raw secret string. Do not fall back to bare tokens.
			return nil, true
		}
		// Bare token: find the first whitespace to isolate the first word
		endIdx := -1
		for i, b := range rhsStr {
			if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
				endIdx = i
				break
			}
		}
		var firstWord []byte
		if endIdx == -1 {
			firstWord = rhsStr
		} else {
			firstWord = rhsStr[:endIdx]
		}

		if len(firstWord) > 0 {
			bare := bytes.TrimRight(firstWord, `"'`+"`,;)")
			if len(bare) > 0 {
				return bare, true
			}
		}
		return nil, true
	}

	// ── Quoted-literal branch (non-assignment lines) ───────────────────────────
	// Only scan what is inside quoted strings on the line. Never the raw tokens
	// like variable names or format verbs outside quotes.
	quoted := allQuotedLiterals(lineTrim)
	if len(quoted) == 0 {
		return nil, false
	}
	return quoted, false
}

var (
	opColonEqual = []byte(":=")
	opColon      = []byte(":")
	urlProto     = []byte("//")
)

// extractRHS detects an assignment operator on the line and returns the RHS.
// It returns ("", false) if no assignment is present.
// It correctly handles:
//   - ":="  Go short variable declaration
//   - "="   shell / env / YAML / generic (but not "==" or "!=")
//   - ":"   YAML key: value (but only when "=" is absent)
func extractRHS(line []byte) ([]byte, bool) {
	// :=  — highest priority (Go)
	if idx := bytes.Index(line, opColonEqual); idx >= 0 {
		return bytes.TrimSpace(line[idx+2:]), true
	}

	// = — but not == or !=
	// Fast path: if the line doesn't contain '=' at all, we can skip the loop.
	if bytes.IndexByte(line, '=') >= 0 {
		inQuote := false
		var quoteChar byte
		for i := 0; i < len(line); i++ {
			b := line[i]
			if inQuote {
				if b == quoteChar && (i == 0 || line[i-1] != '\\') {
					inQuote = false
				}
				continue
			}
			if b == '"' || b == '\'' || b == '`' {
				inQuote = true
				quoteChar = b
				continue
			}
			if b == '=' {
				// Reject "==" and "!=" and ">=" and "<="
				prev := byte(0)
				if i > 0 {
					prev = line[i-1]
				}
				next := byte(0)
				if i+1 < len(line) {
					next = line[i+1]
				}
				if next == '=' || prev == '!' || prev == '<' || prev == '>' || prev == '=' {
					continue
				}
				if i+1 >= len(line) {
					return nil, false
				}
				return bytes.TrimSpace(line[i+1:]), true
			}
		}
	}

	// : YAML-style — only if there is no = on the line at all.
	if idx := bytes.Index(line, opColon); idx >= 0 {
		// Make sure it is not inside a quoted string or URL (://).
		after := bytes.TrimSpace(line[idx+1:])
		if bytes.HasPrefix(after, urlProto) {
			return nil, false // URL protocol like https://
		}
		return after, true
	}

	return nil, false
}

// firstQuotedLiteral returns the content of the first quoted string (using
// double-quote, single-quote, or backtick delimiters) found in s.
func firstQuotedLiteral(s []byte) []byte {
	inQuote := false
	var quoteChar byte
	var start int
	for i := 0; i < len(s); i++ {
		b := s[i]
		if inQuote {
			if b == quoteChar && (i == 0 || s[i-1] != '\\') {
				return s[start:i]
			}
		} else if b == '"' || b == '\'' || b == '`' {
			inQuote = true
			quoteChar = b
			start = i + 1
		}
	}
	return nil
}

// allQuotedLiterals returns the concatenated content of every quoted string
// literal found in s, separated by spaces.  Used for non-assignment lines
// where we want to scan only what is inside string literals.
func allQuotedLiterals(s []byte) []byte {
	if !bytes.ContainsAny(s, "\"`'") {
		return nil
	}
	var partsBuf [8][]byte
	parts := partsBuf[:0]
	inQuote := false
	var quoteChar byte
	var start int
	for i := 0; i < len(s); i++ {
		b := s[i]
		if inQuote {
			if b == quoteChar && (i == 0 || s[i-1] != '\\') {
				inQuote = false
				if i > start {
					parts = append(parts, s[start:i])
				}
			}
		} else if b == '"' || b == '\'' || b == '`' {
			inQuote = true
			quoteChar = b
			start = i + 1
		}
	}
	if len(parts) == 0 {
		return nil
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return bytes.Join(parts, []byte(" "))
}

// ── Pipeline helpers ────────────────────────────────────────────────────────

func (s *Scanner) processTrieMatches(
	scanBuf, rawLine, prevLineTrim []byte,
	filePath, normPath string,
	lineNum int,
	isSourceArg, isNetrcArg bool,
	descSuffix string,
	searchMatches *[]trie.Match,
	seenFindings map[string]bool,
	findings *[]Finding,
) bool {
	*searchMatches = s.automaton.Search(scanBuf, *searchMatches)
	matches := *searchMatches
	for _, m := range matches {
		if !isValidMatchBoundary(scanBuf, m) {
			continue
		}
		token, isQuoted := extractTokenFromOffset(scanBuf, m.Sig, m.Offset, isSourceArg, isNetrcArg)
		if token == "" {
			continue
		}
		if !isPlausibleSecretTokenWithQuote(token, m.Sig.Prefix, m.Sig.ID, s.opts.MinSecretLength, isQuoted) {
			continue
		}
		if m.Sig.Validator != nil && !m.Sig.Validator.MatchString(token) {
			continue
		}
		if len(token) > 0 && token[0] == '%' && fmtVerbRE.MatchString(token) {
			continue
		}
		decision := crenoxcontext.Real
		if !s.opts.DisableContext {
			ctxOpts := crenoxcontext.Options{
				IncludeTests: s.opts.IncludeTests,
				Severity:     m.Sig.Severity,
			}
			decision = crenoxcontext.ClassifyWithOptions(normPath, string(rawLine), token, m.Sig.ID, ctxOpts)
			if decision == crenoxcontext.Real {
				decision = crenoxcontext.ClassifyWithPrev(normPath, string(rawLine), string(prevLineTrim), token, m.Sig.ID)
			}
		}
		if decision != crenoxcontext.Real {
			continue
		}
		if s.isAllowed(token) {
			continue
		}
		finalTok := token
		if !(isQuoted && strings.HasPrefix(m.Sig.ID, "generic-")) {
			finalTok = cleanToken(token)
		}
		newMatch := Finding{
			FilePath:      filePath,
			Line:          lineNum,
			LineContent:   string(rawLine),
			Token:         finalTok,
			Entropy:       entropy.Shannon([]byte(token)),
			DetectionTier: TierTrie,
			SignatureID:   m.Sig.ID,
			Description:   m.Sig.Description + descSuffix,
			Severity:      m.Sig.Severity,
		}
		s.mergeTrieFinding(seenFindings, findings, newMatch)
	}
	return len(matches) > 0
}

func (s *Scanner) mergeTrieFinding(seenFindings map[string]bool, findings *[]Finding, newMatch Finding) {
	newIsGeneric := strings.HasPrefix(newMatch.SignatureID, "generic-")
	for idx, existing := range *findings {
		if existing.Line != newMatch.Line {
			continue
		}
		existingIsGeneric := strings.HasPrefix(existing.SignatureID, "generic-")
		if existing.Token == newMatch.Token {
			if existing.DetectionTier == TierEntropy && newMatch.DetectionTier == TierTrie {
				(*findings)[idx] = newMatch
				return
			}
			if existing.DetectionTier == TierTrie && newMatch.DetectionTier == TierEntropy {
				return
			}
			if existingIsGeneric && !newIsGeneric {
				(*findings)[idx] = newMatch
				return
			}
			if !existingIsGeneric && newIsGeneric {
				return
			}
			if severityWeight(newMatch.Severity) > severityWeight(existing.Severity) {
				(*findings)[idx] = newMatch
				return
			}
			if severityWeight(newMatch.Severity) == severityWeight(existing.Severity) && len(newMatch.Token) < len(existing.Token) {
				(*findings)[idx] = newMatch
				return
			}
			return
		}
		if existing.DetectionTier == TierTrie && (strings.Contains(existing.Token, newMatch.Token) || strings.Contains(newMatch.Token, existing.Token)) {
			if existingIsGeneric && !newIsGeneric {
				(*findings)[idx] = newMatch
				seenFindings[strconv.Itoa(newMatch.Line)+"::"+newMatch.Token] = true
				return
			}
			if !existingIsGeneric && newIsGeneric {
				return
			}
		}
	}
	if s.isDuplicateMatch(seenFindings, newMatch) {
		return
	}
	*findings = append(*findings, newMatch)
}

func isValidMatchBoundary(buf []byte, m trie.Match) bool {
	if len(m.Sig.Prefix) == 0 || m.Sig.Prefix[0] == '_' {
		return true
	}
	startIdx := m.Offset - len(m.Sig.Prefix) + 1
	if startIdx <= 0 {
		return true
	}
	prevChar := buf[startIdx-1]
	isIdentPrev := (prevChar >= 'a' && prevChar <= 'z') || (prevChar >= 'A' && prevChar <= 'Z') || (prevChar >= '0' && prevChar <= '9') || prevChar == '_'
	if !isIdentPrev {
		return true
	}
	// Allow generic-* assignment rules to match after '_' (snake_case) or
	// camelCase transitions (e.g. db_password, dbPassword, clientSecret).
	if m.Sig.IsAssignmentOrKeyword && strings.HasPrefix(m.Sig.ID, "generic-") {
		if prevChar == '_' {
			return true
		}
		firstChar := buf[startIdx]
		if ((prevChar >= 'a' && prevChar <= 'z') || (prevChar >= '0' && prevChar <= '9')) && (firstChar >= 'A' && firstChar <= 'Z') {
			return true
		}
	}
	return false
}

func decodeBase64Candidate(compVal []byte, decBuf []byte) ([]byte, bool) {
	if len(compVal) < 20 || len(compVal)%4 == 1 {
		return nil, false
	}
	hasStd := false
	hasURL := false
	hasPad := false
	for i, b := range compVal {
		switch {
		case (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9'):
		case b == '+' || b == '/':
			if hasPad {
				return nil, false
			}
			hasStd = true
		case b == '-' || b == '_':
			if hasPad {
				return nil, false
			}
			hasURL = true
		case b == '=':
			if i < len(compVal)-2 {
				return nil, false
			}
			hasPad = true
		default:
			return nil, false
		}
	}
	if hasStd && hasURL {
		return nil, false
	}

	var enc *base64.Encoding
	if hasURL {
		if hasPad {
			enc = base64.URLEncoding
		} else {
			enc = base64.RawURLEncoding
		}
	} else {
		if hasPad {
			enc = base64.StdEncoding
		} else {
			enc = base64.RawStdEncoding
		}
	}

	decLen := enc.DecodedLen(len(compVal))
	var dst []byte
	if decLen <= len(decBuf) {
		dst = decBuf[:decLen]
	} else {
		dst = make([]byte, decLen)
	}
	n, err := enc.Decode(dst, compVal)
	if err != nil || n == 0 {
		return nil, false
	}
	return dst[:n], true
}

func isCredentialLHS(lhs []byte) bool {
	return bytesContainsLower(lhs, "token") ||
		bytesContainsLower(lhs, "secret") ||
		bytesContainsLower(lhs, "password") ||
		bytesContainsLower(lhs, "passwd") ||
		bytesContainsLower(lhs, "pass") ||
		bytesContainsLower(lhs, "pwd") ||
		bytesContainsLower(lhs, "auth") ||
		bytesContainsLower(lhs, "credential") ||
		bytesContainsLower(lhs, "api_key") ||
		bytesContainsLower(lhs, "apikey") ||
		bytesContainsLower(lhs, "secret_key") ||
		bytesContainsLower(lhs, "secretkey") ||
		bytesContainsLower(lhs, "private_key") ||
		bytesContainsLower(lhs, "privatekey") ||
		bytesContainsLower(lhs, "access_key") ||
		bytesContainsLower(lhs, "accesskey") ||
		bytesContainsLower(lhs, "auth_key") ||
		bytesContainsLower(lhs, "authkey") ||
		bytesContainsLower(lhs, "app_key") ||
		bytesContainsLower(lhs, "appkey") ||
		bytesContainsLower(lhs, "master_key") ||
		bytesContainsLower(lhs, "masterkey")
}

func shouldFilterEntropyHit(rawLine, compVal []byte, h *entropy.EntropyHit, isCredLHS bool) bool {
	idx := bytes.Index(rawLine, []byte(h.Token))
	if idx > 0 && rawLine[idx-1] == '@' {
		return true
	}
	if h.Kind == "hex" && bytesContainsLower(rawLine, "sha256:") {
		return true
	}
	if h.Kind == "hex" && (len(h.Token) == 40 || len(h.Token) == 64) {
		if bytesContainsLower(rawLine, "hash") || bytesContainsLower(rawLine, "sha") ||
			bytesContainsLower(rawLine, "digest") || bytesContainsLower(rawLine, "commit") ||
			bytesContainsLower(rawLine, "parent") || bytesContainsLower(rawLine, "rev") ||
			bytesContainsLower(rawLine, "fingerprint") || bytesContainsLower(rawLine, "checksum") ||
			bytesContainsLower(rawLine, "manifest") {
			return true
		}
	}
	if h.Kind == "hex" {
		if bytesContainsLower(rawLine, "client_id") || bytesContainsLower(rawLine, "client-id") ||
			bytesContainsLower(rawLine, "clientid") || bytesContainsLower(rawLine, "appid") ||
			bytesContainsLower(rawLine, "app_id") {
			return true
		}
		if bytesContainsLower(rawLine, "sha256sum") || bytesContainsLower(rawLine, "sha512sum") ||
			bytesContainsLower(rawLine, "--sha256") || bytesContainsLower(rawLine, "--checksum") ||
			bytesContainsLower(rawLine, "checksum:") || bytesContainsLower(rawLine, "integrity:") {
			return true
		}
		if bytes.Contains(rawLine, []byte("hex.DecodeString(")) || bytes.Contains(rawLine, []byte("hex.Decode(")) {
			return true
		}
		onlyDecimal := true
		for _, c := range h.Token {
			if c < '0' || c > '9' {
				onlyDecimal = false
				break
			}
		}
		if onlyDecimal {
			return true
		}
		if bytesContainsLower(rawLine, `"signature":`) || bytesContainsLower(rawLine, `"digest":`) ||
			bytesContainsLower(rawLine, `"checksum":`) || bytesContainsLower(rawLine, `"fingerprint":`) {
			return true
		}
	}
	if h.Kind == "base64" {
		if strings.IndexByte(h.Token, '.') != -1 {
			return true
		}
		if !isCredLHS {
			isPureIdent := true
			hasUpper := false
			for _, c := range h.Token {
				if c >= 'A' && c <= 'Z' {
					hasUpper = true
				} else if !((c >= 'a' && c <= 'z') || c == '.' || c == '_') {
					isPureIdent = false
					break
				}
			}
			if isPureIdent && hasUpper {
				maxLower, cur := 0, 0
				for _, c := range h.Token {
					if c >= 'a' && c <= 'z' {
						cur++
						if cur > maxLower {
							maxLower = cur
						}
					} else {
						cur = 0
					}
				}
				if maxLower >= 4 {
					return true
				}
			}
		}
	}
	if bytes.HasPrefix(compVal, []byte("/sys/")) {
		return true
	}
	if bytes.Contains(rawLine, []byte(`"$ref":`)) || bytes.Contains(rawLine, []byte(`"operationId":`)) {
		return true
	}
	return false
}

func isCoveredByTier1(findings []Finding, newMatch Finding) bool {
	for _, existing := range findings {
		if existing.Line == newMatch.Line && existing.DetectionTier == TierTrie {
			if existing.Token == newMatch.Token || strings.Contains(existing.Token, newMatch.Token) || strings.Contains(newMatch.Token, existing.Token) {
				return true
			}
		}
	}
	return false
}

func isGenericPasswordSig(sigID string) bool {
	return sigID == "generic-password-key" ||
		strings.Contains(sigID, "password") ||
		strings.HasPrefix(sigID, "generic-pass-") ||
		strings.HasPrefix(sigID, "generic-pwd-")
}

func findClosingQuote(b []byte, quoteCh byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == quoteCh {
			bs := 0
			for j := i - 1; j >= 0 && b[j] == '\\'; j-- {
				bs++
			}
			if bs%2 == 0 {
				return i
			}
		}
	}
	return -1
}

func extractBearerToken(val []byte, start, offset int) (string, bool) {
	inQuote := false
	var quoteCh byte
	for i := 0; i < start; i++ {
		b := val[i]
		if inQuote {
			if b == quoteCh {
				bs := 0
				for j := i - 1; j >= 0 && val[j] == '\\'; j-- {
					bs++
				}
				if bs%2 == 0 {
					inQuote = false
				}
			}
		} else if b == '"' || b == '\'' || b == '`' {
			inQuote = true
			quoteCh = b
		}
	}

	if !inQuote && !bytesContainsLower(val[:start], "auth") {
		return "", false
	}

	after := bytes.TrimLeft(val[offset+1:], " \t")
	if len(after) == 0 {
		return "", false
	}

	if inQuote {
		if endIdx := findClosingQuote(after, quoteCh); endIdx >= 0 {
			after = after[:endIdx]
		}
		for i, b := range after {
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				after = after[:i]
				break
			}
		}
		after = bytes.TrimSpace(after)
		if len(after) == 0 {
			return "", false
		}
		return string(after), true
	}

	for i, b := range after {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '"' || b == '\'' || b == '`' {
			after = after[:i]
			break
		}
	}
	after = bytes.TrimRight(after, ",;")
	after = bytes.TrimSpace(after)
	if len(after) == 0 {
		return "", false
	}
	return string(after), false
}

func extractTokenFromOffset(val []byte, sig *trie.Signature, offset int, isSourceFile bool, isNetrc bool) (string, bool) {
	prefix := sig.Prefix
	start := offset - len(prefix) + 1
	if start < 0 || offset >= len(val) {
		return "", false
	}

	if sig.ID == "bearer-token" {
		return extractBearerToken(val, start, offset)
	}

	var after []byte
	if sig.IsAssignmentOrKeyword {
		if strings.HasSuffix(sig.Prefix, "=") || strings.HasSuffix(sig.Prefix, ":") {
			after = bytes.TrimSpace(val[offset+1:])
			if strings.HasSuffix(sig.Prefix, "=") && len(after) > 0 && after[0] == '=' {
				return "", false
			}
		} else {
			after = val[offset+1:]
			i := 0
			for i < len(after) {
				b := after[i]
				if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' {
					i++
				} else {
					break
				}
			}
			after = bytes.TrimSpace(after[i:])

			// Handle quoted keys/labels like `"password": "secret"`, `'api_key' => 'secret'`,
			// or Markdown backticked rule names like `` `authorization:` `` and `` `AUTH_KEY`, `SECURE_AUTH_KEY` ``.
			if start > 0 && (val[start-1] == '"' || val[start-1] == '\'' || val[start-1] == '`') {
				openQ := val[start-1]
				if len(after) > 0 && after[0] == openQ {
					rest := bytes.TrimLeft(after[1:], " \t")
					if len(rest) > 0 && (rest[0] == ':' || rest[0] == '=' || (!strings.HasPrefix(sig.ID, "generic-") && !strings.HasPrefix(sig.ID, "wordpress-") && rest[0] == ',')) {
						after = rest
					} else if strings.HasPrefix(sig.ID, "generic-") || strings.HasPrefix(sig.ID, "wordpress-") {
						return "", false
					}
				} else if len(after) >= 2 && (after[0] == ':' || after[0] == '=') && after[1] == openQ {
					// Separator sits inside the closing quote (e.g. "`authorization:` are scanned").
					return "", false
				}
			}
		}

		if strings.HasPrefix(sig.ID, "generic-") && !isNetrc {
			if !strings.HasSuffix(sig.Prefix, "=") && !strings.HasSuffix(sig.Prefix, ":") {
				if len(after) == 0 {
					return "", false
				}
				if bytes.HasPrefix(after, []byte(":=")) || bytes.HasPrefix(after, []byte("=>")) {
					after = bytes.TrimSpace(after[2:])
				} else if after[0] == ':' {
					after = bytes.TrimSpace(after[1:])
				} else if after[0] == '=' {
					if len(after) > 1 && after[1] == '=' {
						return "", false
					}
					after = bytes.TrimSpace(after[1:])
				} else {
					return "", false
				}
			}
			if isSourceFile {
				if len(after) == 0 || (after[0] != '"' && after[0] != '\'' && after[0] != '`') {
					return "", false
				}
			}
		} else if !strings.HasSuffix(sig.Prefix, "=") && !strings.HasSuffix(sig.Prefix, ":") {
			if bytes.HasPrefix(after, []byte(":=")) || bytes.HasPrefix(after, []byte("=>")) {
				after = bytes.TrimSpace(after[2:])
			} else if len(after) > 0 && (after[0] == '=' || after[0] == ':' || after[0] == ',') {
				if after[0] == '=' && len(after) > 1 && after[1] == '=' {
					return "", false
				}
				after = bytes.TrimSpace(after[1:])
			}
		}
	} else {
		after = bytes.TrimSpace(val[start:])
	}

	// Strict bypass for PEM headers (don't break on spaces, keep dashes)
	if bytes.HasPrefix(after, []byte("-----BEGIN ")) {
		endIdx := bytes.Index(after[11:], []byte("-----"))
		if endIdx != -1 {
			return string(after[:11+endIdx+5]), false
		}
		return string(after), false
	}

	hasQuote := false
	var quoteCh byte
	isEscapedOpenQuote := false
	if !sig.IsAssignmentOrKeyword && start > 0 && (val[start-1] == '"' || val[start-1] == '\'' || val[start-1] == '`') {
		hasQuote = true
		quoteCh = val[start-1]
		isEscapedOpenQuote = start >= 2 && val[start-2] == '\\'
	}

	if !hasQuote && len(after) > 0 && (after[0] == '"' || after[0] == '\'' || after[0] == '`') {
		hasQuote = true
		quoteCh = after[0]
		after = after[1:]
	}

	// Early return for GitHub Actions / Jinja / Helm expressions like ${{...}} or {{...}}
	if bytes.HasPrefix(after, []byte("${{")) {
		end := bytes.Index(after, []byte("}}"))
		if end != -1 {
			return string(after[:end+2]), hasQuote
		}
		return string(after), hasQuote
	}
	if bytes.HasPrefix(after, []byte("{{")) {
		end := bytes.Index(after, []byte("}}"))
		if end != -1 {
			return string(after[:end+2]), hasQuote
		}
		return string(after), hasQuote
	}

	if hasQuote {
		if isEscapedOpenQuote {
			for i := 0; i < len(after); i++ {
				if after[i] == quoteCh {
					if i > 0 && after[i-1] == '\\' {
						after = after[:i-1]
						break
					}
					after = after[:i]
					break
				}
			}
		} else if endIdx := findClosingQuote(after, quoteCh); endIdx >= 0 {
			after = after[:endIdx]
		}
	} else {
		if qIdx := bytes.IndexAny(after, "\"'`"); qIdx > 0 {
			after = after[:qIdx]
		}
	}

	isGeneric := strings.HasPrefix(sig.ID, "generic-")
	preserveExactQuoted := hasQuote && (isGeneric || (!isGeneric && sig.Validator == nil))

	endIdx := -1
	if !preserveExactQuoted {
		for i, b := range after {
			isTerm := b == ' ' || b == '\t' || b == '\n' || b == '\r' || (!hasQuote && b == ';')
			if !strings.Contains(sig.ID, "-dsn") && !strings.Contains(sig.ID, "url-basic-auth") && !strings.Contains(sig.ID, "webhook") {
				if !hasQuote && (b == '@' || b == '/' || b == '?' || b == '&') {
					isTerm = true
				}
			}
			if isTerm {
				endIdx = i
				break
			}
		}
	}

	var firstField []byte
	if endIdx == -1 {
		firstField = after
	} else {
		firstField = after[:endIdx]
	}

	if !hasQuote && bytes.ContainsAny(firstField, "()") {
		return "", false
	}

	var cleaned []byte
	if hasQuote && isGeneric {
		cleaned = firstField
	} else {
		cleaned = cleanTokenBytes(firstField)
	}
	if len(cleaned) == 0 {
		return "", false
	}

	if isGeneric && !isNetrc {
		idx := bytes.Index(val[offset+1:], cleaned)
		if idx != -1 {
			between := val[offset+1 : offset+1+idx]
			if bytes.IndexByte(between, '=') == -1 && bytes.IndexByte(between, ':') == -1 {
				return "", false
			}
		} else {
			return "", false
		}
	}
	return string(cleaned), hasQuote
}

// cleanTokenBytes strips non-alphanumeric characters commonly found trailing or leading
// in code, JSON, and string literals directly on byte slices (no allocation).
func cleanTokenBytes(tok []byte) []byte {
	tok = bytes.TrimSpace(tok)
	return bytes.Trim(tok, "\\\"'`{}[](),;:.<>")
}

// cleanToken strips non-alphanumeric characters commonly found trailing or leading
// in code, JSON, and string literals to prevent token leakage.
func cleanToken(tok string) string {
	tok = strings.TrimSpace(tok)
	return strings.Trim(tok, "\\\"'`{}[](),;:.<>")
}

// isStrictBip39Mnemonic verifies that the value is an exact BIP-39 mnemonic phrase.
// It must be precisely 12, 15, 18, 21, or 24 words long, separated by single spaces,
// and contain ONLY valid words from the BIP-39 list. No punctuation allowed.
func isStrictBip39Mnemonic(val string) bool {
	count := 0
	start := 0
	valLen := len(val)
	for start < valLen {
		end := strings.IndexByte(val[start:], ' ')
		var word string
		if end == -1 {
			word = val[start:]
			start = valLen
		} else {
			word = val[start : start+end]
			start += end + 1
		}
		if word == "" {
			return false
		}
		if !trie.IsBIP39Word(word) {
			return false
		}
		count++
	}
	return count == 12 || count == 15 || count == 18 || count == 21 || count == 24
}

var (
	envPlaceholderRE    = regexp.MustCompile(`^\$\{?[A-Z_][A-Z0-9_]*\}?$`)
	configPlaceholderRE = regexp.MustCompile(`^<[^>]+>$|^\[\[.+\]\]$|^\{\{.+\}\}$|^\$\{\{.+\}\}$`)
)

func isPlaceholderExpression(token string) bool {
	return envPlaceholderRE.MatchString(token) || configPlaceholderRE.MatchString(token)
}

// isPlausibleSecretToken returns true when the token is a plausible secret
// rather than a code identifier or format verb.
func isPlausibleSecretToken(token, prefix, sigID string, minLen int) bool {
	return isPlausibleSecretTokenWithQuote(token, prefix, sigID, minLen, false)
}

// isPlausibleSecretTokenWithQuote evaluates token plausibility while respecting
// whether the token was extracted from an explicit quoted string literal.
func isPlausibleSecretTokenWithQuote(token, prefix, sigID string, minLen int, isQuoted bool) bool {
	if len(token) > 400 {
		return false
	}
	if strings.HasPrefix(token, "http://") || strings.HasPrefix(token, "https://") ||
		strings.HasPrefix(token, "//") || strings.HasPrefix(token, "www.") ||
		strings.HasPrefix(token, "urn:") || strings.HasPrefix(token, "vless://") ||
		strings.HasPrefix(token, "vmess://") || strings.HasPrefix(token, "ss://") ||
		strings.HasPrefix(token, "trojan://") || strings.HasPrefix(token, "shadowsocks://") {
		if !strings.Contains(sigID, "-dsn") && !strings.Contains(sigID, "url-basic-auth") && !strings.Contains(sigID, "webhook") {
			return false
		}
	}
	// Filter out public cryptocurrency wallet addresses (e.g., Ethereum)
	// and Git SHAs, which are exactly 40 or 20 characters long (hex)
	if (len(token) == 40 || len(token) == 20) && sigID == "high-entropy-hex" {
		return false
	}
	minAllowed := minLen / 2
	if sigID == "generic-secret-key" || isGenericPasswordSig(sigID) {
		minAllowed = 6
	} else if sigID == "bearer-token" {
		minAllowed = 12
	} else if sigID == "vercel-token" || sigID == "cloudflare-api-token" {
		if minAllowed < 16 {
			minAllowed = 16
		}
	}
	if len(token) < minAllowed {
		return false
	}

	allowQuotedSpecials := isQuoted && (strings.HasPrefix(sigID, "generic-") || sigID == "bearer-token")

	if isPlaceholderExpression(token) {
		return false
	}

	// 1. Reject function-call expressions and unquoted brackets/braces.
	if !allowQuotedSpecials && strings.ContainsAny(token, "(){}<>") {
		return false
	}

	// 1B. Base64 sanity checks:
	// - Real base64 secrets only contain '=' as padding at the very end.
	// - Real base64 secrets never mix standard (+, /) and URL-safe (-, _) alphabets.
	if sigID == "base64" || strings.Contains(sigID, "base64") {
		idx := strings.Index(token, "=")
		if idx != -1 && idx < len(token)-2 {
			rhs := token[idx+1:]
			if len(rhs) < 6 || strings.Contains(rhs, "=") {
				return false
			}
			token = rhs
		}
		hasStd := strings.Contains(token, "+") || strings.Contains(token, "/")
		hasUrlSafe := strings.Contains(token, "-") || strings.Contains(token, "_")
		if hasStd && hasUrlSafe {
			return false
		}
	}

	// 2. Reject common variable references (e.g. settings.SECRET_KEY, process.env.PASSWORD)
	lowerToken := strings.ToLower(token)
	if strings.Contains(lowerToken, "settings.") || strings.Contains(lowerToken, "config.") ||
		strings.Contains(lowerToken, "env.") || strings.Contains(lowerToken, "process.env.") {
		return false
	}

	// 3. Stricter checks for generic rules and bearer-token
	if strings.HasPrefix(sigID, "generic-") || sigID == "bearer-token" {
		isLowercaseId := true
		for _, r := range token {
			if !((r >= 'a' && r <= 'z') || r == '_') {
				isLowercaseId = false
				break
			}
		}
		if isLowercaseId {
			return false
		}
		if !allowQuotedSpecials && sigID != "bearer-token" {
			if strings.ContainsAny(token, "$[]*;|&\"!? :") || strings.Contains(token, "->") {
				return false
			}
			if strings.Contains(token, ".") {
				return false
			}
		} else if sigID == "bearer-token" && !isQuoted {
			if strings.Contains(token, "->") || strings.Contains(token, "::") {
				return false
			}
		}
		if isKeyNameToken(token) {
			return false
		}
		if strings.HasPrefix(sigID, "generic-") && !isGenericPasswordSig(sigID) {
			isOnlyLetters := true
			for _, r := range token {
				if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
					isOnlyLetters = false
					break
				}
			}
			if isOnlyLetters {
				return false
			}
		} else if sigID == "bearer-token" {
			isOnlyLetters := true
			upperCount := 0
			for _, r := range token {
				if r >= 'A' && r <= 'Z' {
					upperCount++
				} else if !(r >= 'a' && r <= 'z') {
					isOnlyLetters = false
					break
				}
			}
			if isOnlyLetters && upperCount <= 1 {
				return false
			}
		}
	}

	// 4. Reject common dummy passwords and HTML form attributes
	if isGenericPasswordSig(sigID) {
		if lowerToken == "password" || lowerToken == "new-password" || lowerToken == "current-password" ||
			lowerToken == "false" || lowerToken == "true" || lowerToken == "null" || lowerToken == "undefined" ||
			lowerToken == "dummy" || lowerToken == "test" || lowerToken == "secret" || lowerToken == "example" ||
			lowerToken == "changeme" || lowerToken == "password123" {
			return false
		}
	}

	// 5. Reject all-uppercase snake_case constants (e.g. CALIBRATION_PROMPTS_FILE)
	if strings.HasPrefix(sigID, "generic-") || strings.HasPrefix(sigID, "wordpress-") || sigID == "bearer-token" || sigID == "hex" || sigID == "base64" || strings.Contains(sigID, "high-entropy") {
		isAllCapsConstant := true
		hasLetter := false
		for _, r := range token {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				hasLetter = true
			}
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				isAllCapsConstant = false
				break
			}
		}
		if isAllCapsConstant && hasLetter {
			return false
		}
	}
	if !allowQuotedSpecials && (strings.Contains(token, "::") || strings.Contains(token, "->")) {
		return false
	}
	// Reject TextMate grammar scope names: all-lowercase dotted words like
	// "entity.name.type.class" found in editor theme definitions.
	if strings.Contains(token, ".") {
		isGrammarScope := true
		for _, r := range token {
			if !((r >= 'a' && r <= 'z') || r == '.' || r == '-') {
				isGrammarScope = false
				break
			}
		}
		if isGrammarScope {
			return false
		}
	}
	// Reject tokens that contain obvious regex syntax (False Positive reduction)
	if !allowQuotedSpecials {
		if strings.Contains(token, "[") && strings.Contains(token, "]") {
			return false
		}
		if strings.Contains(token, "{") && strings.Contains(token, "}") {
			return false
		}
	}
	if strings.Contains(token, "(?:") || strings.Contains(token, ".*") {
		return false
	}
	if token == prefix {
		return false
	}
	if !strings.HasPrefix(sigID, "generic-") && len(prefix) > 0 && len(prefix) <= 3 && isPureIdentifier(prefix) {
		suffix := token
		if strings.HasPrefix(strings.ToLower(token), strings.ToLower(prefix)) {
			suffix = token[len(prefix):]
		}
		if len(suffix) < minLen {
			return false
		}
		if isPureIdentifier(suffix) {
			return false
		}
	}
	return true
}

// isPureIdentifier returns true when s consists only of ASCII letters and
// digits (a Go/Java-style identifier with no separators or special chars).
// Real API tokens always contain at least one non-alphanumeric character
// (dash, underscore, dot) or mix of case + digits typical of base64/hex.
func isPureIdentifier(s string) bool {
	hasNonAlpha := false
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			hasNonAlpha = true
			break
		}
	}
	return !hasNonAlpha
}

// knownKeyNames identifies YAML/JSON keys mistakenly parsed as token values.
var knownKeyNames = map[string]bool{
	"api-key": true, "api_key": true, "auth-key": true, "auth_key": true,
	"auth-password": true, "auth_password": true, "access-key": true, "access_key": true,
	"secret-key": true, "secret_key": true, "private-key": true, "private_key": true,
	"api-token": true, "api_token": true, "auth-token": true, "auth_token": true,
	"access-token": true, "access_token": true, "secret-token": true, "secret_token": true,
	"bearer-token": true, "bearer_token": true, "client-id": true, "client_id": true,
	"client-secret": true, "client_secret": true, "app-key": true, "app_key": true,
	"app-secret": true, "app_secret": true, "db-password": true, "db_password": true,
	"database-password": true, "database_password": true, "redis-password": true, "redis_password": true,
	"mysql-password": true, "mysql_password": true, "admin-password": true, "admin_password": true,
	"user-password": true, "user_password": true, "webhook-secret": true, "webhook_secret": true,
	"signing-secret": true, "signing_key": true,
}

// isKeyNameToken returns true when a token looks like a YAML/config key name
// rather than a secret value. Key names are typically short, hyphenated or
// underscored lowercase words (e.g. "api-key", "auth-password", "secret-key").
// These appear when a YAML key has no value and the scanner mistakenly returns
// the key name itself as the extracted token.
func isKeyNameToken(token string) bool {
	if len(token) > 30 {
		return false
	}
	hasSep := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c == '-' || c == '_' {
			hasSep = true
		} else if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	if !hasSep {
		return false
	}
	return knownKeyNames[strings.ToLower(token)]
}

// entropySeverity maps an entropy value to a severity level.
func entropySeverity(e float64) string {
	switch {
	case e >= 7.0:
		return "CRITICAL"
	case e >= 6.0:
		return "HIGH"
	case e >= 5.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// aggregateBlobs finds consecutive lines of high-entropy base64 and merges them
// into a single massive blob finding, preventing alert fragmentation.
// This mitigates alert fatigue by squashing multi-line high-entropy strings
// (like JKS keystores or PEM certs) into a single CRITICAL finding.
func aggregateBlobs(findings []Finding) []Finding {
	if len(findings) < 3 {
		return findings
	}
	var result []Finding
	var currentBlob []Finding

	flushBlob := func() {
		if len(currentBlob) >= 3 {
			first := currentBlob[0]
			kind := "Base64"
			if strings.Contains(first.SignatureID, "hex") {
				kind = "Hex"
			}
			result = append(result, Finding{
				FilePath:      first.FilePath,
				Line:          first.Line,
				LineContent:   fmt.Sprintf("[... %d consecutive lines of %s ...]", len(currentBlob), kind),
				Token:         fmt.Sprintf("<%d lines aggregated>", len(currentBlob)),
				Entropy:       first.Entropy,
				DetectionTier: TierEntropy,
				SignatureID:   fmt.Sprintf("massive-%s-blob", strings.ToLower(kind)),
				Description:   fmt.Sprintf("Massive %s/Cryptographic Blob Detected (Potential Keystore/Vault)", kind),
				Severity:      "CRITICAL",
			})
		} else {
			result = append(result, currentBlob...)
		}
		currentBlob = nil
	}

	for _, f := range findings {
		if f.SignatureID == "high-entropy-base64" || f.SignatureID == "high-entropy-hex" {
			if len(currentBlob) == 0 {
				currentBlob = append(currentBlob, f)
			} else {
				lastLine := currentBlob[len(currentBlob)-1].Line
				if (f.Line == lastLine+1 || f.Line == lastLine) && f.SignatureID == currentBlob[0].SignatureID {
					currentBlob = append(currentBlob, f)
				} else {
					flushBlob()
					currentBlob = append(currentBlob, f)
				}
			}
		} else {
			flushBlob()
			result = append(result, f)
		}
	}
	flushBlob()

	return result
}

// isSourceCodeFile returns true if the filePath has an extension of a programming language source file.
func isSourceCodeFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".go", ".rb", ".js", ".ts", ".jsx", ".tsx", ".py", ".java", ".scala", ".kt", ".c", ".cpp", ".h", ".cs", ".php", ".pl", ".sh", ".bash", ".zsh", ".rs", ".swift", ".dart", ".lua", ".m", ".mm", ".ex", ".exs", ".erl":
		return true
	}
	return false
}

func severityWeight(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
