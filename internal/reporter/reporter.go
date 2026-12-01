// Package reporter handles all output rendering for the Crenox pre-commit
// hook.  It supports three output modes:
//
//   - Pretty (default): ANSI-coloured, human-friendly terminal output with
//     severity badges, file paths, line numbers, and a summary banner.
//   - JSON: machine-readable structured output for CI system integration.
//   - Plain: no ANSI escapes, suitable for log files and non-TTY environments.
package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crenoxhq/crenox/v2/internal/scanner"
	"github.com/crenoxhq/crenox/v2/pkg/version"
	"github.com/fatih/color"
)

// ──────────────────────────────────────────────────────────────────────────────
// Output format type
// ──────────────────────────────────────────────────────────────────────────────

// Format controls how findings are rendered.
type Format int

const (
	FormatPretty Format = iota
	FormatJSON
	FormatPlain
	FormatSARIF
	FormatGitLabSAST
)

// ValidateFormat validates the format string and returns the parsed Format or an error.
func ValidateFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "pretty", "":
		return FormatPretty, nil
	case "json":
		return FormatJSON, nil
	case "plain", "text":
		return FormatPlain, nil
	case "sarif":
		return FormatSARIF, nil
	case "gitlab", "gitlab-sast", "sast":
		return FormatGitLabSAST, nil
	default:
		return FormatPretty, fmt.Errorf("unsupported output format: %s\nSupported formats: pretty, plain, json, sarif, gitlab-sast", s)
	}
}

// ParseFormat converts a string to a Format constant.
func ParseFormat(s string) Format {
	f, _ := ValidateFormat(s)
	return f
}

// ──────────────────────────────────────────────────────────────────────────────
// Reporter
// ──────────────────────────────────────────────────────────────────────────────

// Reporter writes scan results to an output stream.
type Reporter struct {
	w      io.Writer
	format Format
}

// New returns a Reporter writing to w in the given format.
func New(w io.Writer, format Format) *Reporter {
	return &Reporter{w: w, format: format}
}

// Default returns a Reporter writing to os.Stderr in Pretty format, which is
// the standard for git hooks (stdout may be captured by git).
func Default() *Reporter {
	return &Reporter{w: os.Stderr, format: FormatPretty}
}

// ──────────────────────────────────────────────────────────────────────────────
// Severity colours
// ──────────────────────────────────────────────────────────────────────────────

type colorPalette struct {
	criticalBadge *color.Color
	highBadge     *color.Color
	mediumBadge   *color.Color
	lowBadge      *color.Color

	fileColor    *color.Color
	lineColor    *color.Color
	tokenColor   *color.Color
	tierColor    *color.Color
	successColor *color.Color
	errorColor   *color.Color
	dimColor     *color.Color
	headerColor  *color.Color
}

func newPalette(disableColor bool) *colorPalette {
	p := &colorPalette{
		criticalBadge: color.New(color.BgRed, color.FgWhite, color.Bold),
		highBadge:     color.New(color.BgHiRed, color.FgBlack, color.Bold),
		mediumBadge:   color.New(color.BgYellow, color.FgBlack, color.Bold),
		lowBadge:      color.New(color.BgHiBlack, color.FgWhite, color.Bold),

		fileColor:    color.New(color.FgHiCyan, color.Bold),
		lineColor:    color.New(color.FgHiWhite),
		tokenColor:   color.New(color.FgHiMagenta, color.Bold),
		tierColor:    color.New(color.FgHiBlue),
		successColor: color.New(color.FgHiGreen, color.Bold),
		errorColor:   color.New(color.FgHiRed, color.Bold),
		dimColor:     color.New(color.FgHiBlack),
		headerColor:  color.New(color.FgHiWhite, color.Bold),
	}
	if disableColor {
		for _, c := range []*color.Color{
			p.criticalBadge, p.highBadge, p.mediumBadge, p.lowBadge,
			p.fileColor, p.lineColor, p.tokenColor, p.tierColor,
			p.successColor, p.errorColor, p.dimColor, p.headerColor,
		} {
			c.DisableColor()
		}
	}
	return p
}

var (
	prettyPalette = newPalette(false)
	plainPalette  = newPalette(true)
)

func (r *Reporter) palette() *colorPalette {
	if r.format == FormatPlain {
		return plainPalette
	}
	return prettyPalette
}

// ──────────────────────────────────────────────────────────────────────────────
// Public reporting methods
// ──────────────────────────────────────────────────────────────────────────────

// PrintHeader prints the Crenox startup banner.
func (r *Reporter) PrintHeader() {
	switch r.format {
	case FormatJSON, FormatSARIF, FormatGitLabSAST:
		// No header in machine-readable modes.
	case FormatPlain:
		fmt.Fprintf(r.w, "crenox %s — pre-commit security scan\n", version.Version)
		fmt.Fprintln(r.w, strings.Repeat("-", 60))
	default:
		r.prettyHeader()
	}
}

// PrintFindings renders all findings.  Returns true if any CRITICAL or HIGH
// severity findings were emitted (useful for exit-code logic).
func (r *Reporter) PrintFindings(findings []scanner.Finding) bool {
	if r.format == FormatJSON || r.format == FormatSARIF || r.format == FormatGitLabSAST {
		return r.jsonFindings(findings)
	}
	hasBlocker := false
	for _, f := range findings {
		if f.Severity == "CRITICAL" || f.Severity == "HIGH" {
			hasBlocker = true
		}
		r.printOneFinding(f)
	}
	return hasBlocker
}

// PrintSummary renders the final summary line.
func (r *Reporter) PrintSummary(findings []scanner.Finding, elapsed time.Duration, scannedFiles int) {
	switch r.format {
	case FormatJSON:
		r.jsonSummary(findings, elapsed, scannedFiles)
	case FormatSARIF:
		r.sarifSummary(findings)
	case FormatGitLabSAST:
		r.gitlabSummary(findings)
	case FormatPlain:
		r.plainSummary(findings, elapsed, scannedFiles)
	default:
		r.prettySummary(findings, elapsed, scannedFiles)
	}
}

// PrintClean renders the success message when no findings are detected.
func (r *Reporter) PrintClean(elapsed time.Duration, scannedFiles int) {
	switch r.format {
	case FormatJSON:
		fmt.Fprintf(r.w, `{"status":"clean","scanned_files":%d,"elapsed_ms":%d}`+"\n",
			scannedFiles, elapsed.Milliseconds())
	case FormatSARIF:
		r.sarifSummary(nil)
	case FormatGitLabSAST:
		r.gitlabSummary(nil)
	case FormatPlain:
		fmt.Fprintf(r.w, "crenox: clean — %d file(s) scanned in %s\n",
			scannedFiles, elapsed.Round(time.Millisecond))
	default:
		pal := r.palette()
		fmt.Fprintln(r.w)
		pal.successColor.Fprintf(r.w, "  CRENOX CLEAN")
		pal.dimColor.Fprintf(r.w, "  —  %d file(s) scanned in %s\n",
			scannedFiles, elapsed.Round(time.Microsecond))
		fmt.Fprintln(r.w)
	}
}

// PrintSkipped logs a file that was skipped with a reason.
func (r *Reporter) PrintSkipped(filePath, reason string) {
	if r.format == FormatPretty || r.format == FormatPlain {
		r.palette().dimColor.Fprintf(r.w, "  skipping %s (%s)\n", filePath, reason)
	}
}

// FailedFile records a file that could not be read or processed during scanning.
type FailedFile struct {
	Path string
	Err  error
}

// PrintIncomplete renders a unified error summary when a scan could not complete due to file read or environment errors.
// It includes any findings discovered before the error, ensuring a single cohesive report is emitted across all formats.
func (r *Reporter) PrintIncomplete(failedFiles []FailedFile, findings []scanner.Finding, elapsed time.Duration, scannedFiles int) {
	switch r.format {
	case FormatJSON:
		ff := make([]jsonFailedFile, 0, len(failedFiles))
		for _, f := range failedFiles {
			errMsg := "unknown error"
			if f.Err != nil {
				errMsg = f.Err.Error()
			}
			ff = append(ff, jsonFailedFile{Path: f.Path, Error: errMsg})
		}
		jf := make([]jsonFinding, 0, len(findings))
		for _, f := range findings {
			jf = append(jf, jsonFinding{
				FilePath:    f.FilePath,
				Line:        f.Line,
				Severity:    f.Severity,
				Tier:        f.DetectionTier.String(),
				SignatureID: f.SignatureID,
				Description: f.Description,
				Token:       maskToken(f.Token),
				Entropy:     f.Entropy,
				LineSnippet: truncateForDisplay(RedactLineContent(f.LineContent, f.Token), 200),
			})
		}
		report := jsonReport{
			Version:      version.Version,
			Status:       "scan_error",
			ScannedFiles: scannedFiles,
			ElapsedMs:    elapsed.Milliseconds(),
			FailedFiles:  ff,
			Findings:     jf,
		}
		r.writeJSON(report)
	case FormatSARIF:
		r.sarifIncomplete(failedFiles, findings)
	case FormatGitLabSAST:
		r.gitlabIncomplete(failedFiles, findings)
	case FormatPlain:
		if len(findings) > 0 {
			r.plainSummary(findings, elapsed, scannedFiles)
		}
		fmt.Fprintf(r.w, "crenox: scan incomplete — %d file(s) failed, %d file(s) scanned in %s\n",
			len(failedFiles), scannedFiles, elapsed.Round(time.Millisecond))
		for _, f := range failedFiles {
			fmt.Fprintf(r.w, "  failed: %s: %v\n", f.Path, f.Err)
		}
		fmt.Fprintln(r.w, "commit blocked because the scan was incomplete")
	default:
		pal := r.palette()
		if len(findings) > 0 {
			for _, f := range findings {
				r.printOneFinding(f)
			}
			r.prettySummary(findings, elapsed, scannedFiles)
		}
		fmt.Fprintln(r.w)
		pal.errorColor.Fprintf(r.w, "  SCAN INCOMPLETE — %d file(s) failed to be read or processed:\n", len(failedFiles))
		for _, f := range failedFiles {
			fmt.Fprintf(r.w, "      • %s: ", f.Path)
			pal.dimColor.Fprintf(r.w, "%v\n", f.Err)
		}
		fmt.Fprintln(r.w)
		pal.errorColor.Fprintf(r.w, "  Commit blocked because the scan was incomplete (fail-closed security policy).\n\n")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Pretty-format internals
// ──────────────────────────────────────────────────────────────────────────────

const crenoxLogo = `
  ██████╗██████╗ ███████╗███╗   ██╗ ██████╗ ██╗  ██╗
 ██╔════╝██╔══██╗██╔════╝████╗  ██║██╔═══██╗╚██╗██╔╝
 ██║     ██████╔╝█████╗  ██╔██╗ ██║██║   ██║ ╚███╔╝ 
 ██║     ██╔══██╗██╔══╝  ██║╚██╗██║██║   ██║ ██╔██╗ 
 ╚██████╗██║  ██║███████╗██║ ╚████║╚██████╔╝██╔╝ ██╗
  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝`

func (r *Reporter) prettyHeader() {
	pal := r.palette()
	pal.dimColor.Fprintln(r.w, crenoxLogo)
	pal.dimColor.Fprintf(r.w, "  Pre-Commit Security Hook  %s  %s\n\n",
		pal.dimColor.Sprint("│"), version.Version)
}

func (r *Reporter) printOneFinding(f scanner.Finding) {
	pal := r.palette()
	badge := r.severityBadge(f.Severity)

	fmt.Fprintln(r.w)
	fmt.Fprintf(r.w, "  %s  ", badge)
	pal.fileColor.Fprintf(r.w, "%s", f.FilePath)
	pal.lineColor.Fprintf(r.w, ":%d\n", f.Line)

	fmt.Fprintf(r.w, "  %s    ", strings.Repeat(" ", len(f.Severity)+2))
	pal.dimColor.Fprintf(r.w, "[%s] ", pal.tierColor.Sprint(f.DetectionTier.String()))
	fmt.Fprintf(r.w, "%s\n", f.Description)

	if f.Token != "" {
		displayToken := maskToken(f.Token)
		fmt.Fprintf(r.w, "  %s    Token:  ", strings.Repeat(" ", len(f.Severity)+2))
		pal.tokenColor.Fprintf(r.w, "%s\n", displayToken)
	}

	if f.DetectionTier == scanner.TierEntropy {
		fmt.Fprintf(r.w, "  %s    Entropy: %.4f bits/symbol\n",
			strings.Repeat(" ", len(f.Severity)+2), f.Entropy)
	}

	// Print a snippet of the offending line, redacting the token.
	snippet := truncateForDisplay(RedactLineContent(f.LineContent, f.Token), 120)
	fmt.Fprintf(r.w, "  %s    %s %s\n",
		strings.Repeat(" ", len(f.Severity)+2),
		pal.dimColor.Sprint("→"),
		pal.dimColor.Sprint(snippet))
}

func (r *Reporter) prettySummary(findings []scanner.Finding, elapsed time.Duration, scanned int) {
	pal := r.palette()
	critical, high, medium, low := countBySeverity(findings)
	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, strings.Repeat("─", 68))
	pal.headerColor.Fprintf(r.w, "  CRENOX SCAN COMPLETE\n")
	fmt.Fprintf(r.w, "  Files scanned : %d\n", scanned)
	fmt.Fprintf(r.w, "  Elapsed       : %s\n", elapsed.Round(time.Microsecond))
	fmt.Fprintf(r.w, "  Findings      : ")
	pal.criticalBadge.Fprintf(r.w, " CRITICAL:%d ", critical)
	fmt.Fprintf(r.w, " ")
	pal.highBadge.Fprintf(r.w, " HIGH:%d ", high)
	fmt.Fprintf(r.w, " ")
	pal.mediumBadge.Fprintf(r.w, " MEDIUM:%d ", medium)
	fmt.Fprintf(r.w, " ")
	pal.lowBadge.Fprintf(r.w, " LOW:%d ", low)
	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, strings.Repeat("─", 68))
	fmt.Fprintln(r.w)

	pal.errorColor.Fprintf(r.w, "  COMMIT BLOCKED — remove the secrets above and try again.\n")
	pal.dimColor.Fprintf(r.w, "    Hint: If this is a false positive, append '// crenox:ignore' to the preceding line or at the end of the line.\n")
	if os.Getenv("CI") == "" && os.Getenv("CRENOX_NO_TIPS") == "" {
		if hasHistoricalFindings(findings) {
			pal.dimColor.Fprintf(r.w, "    Pro Tip: Need automated Git history redaction with restore points & audit logs? → https://crenoxhq.github.io/crenox/pro.html\n")
		} else if len(findings) >= 3 {
			pal.dimColor.Fprintf(r.w, "    Pro Tip: Enforce rules across all workstations & block --no-verify with Crenox Pro (30-day pilot) → https://crenoxhq.github.io/crenox/pro.html\n")
		}
	}
	fmt.Fprintln(r.w)
}

func hasHistoricalFindings(findings []scanner.Finding) bool {
	for _, f := range findings {
		colon := strings.IndexByte(f.FilePath, ':')
		if colon >= 7 && colon <= 40 {
			isHex := true
			for i := 0; i < colon; i++ {
				c := f.FilePath[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					isHex = false
					break
				}
			}
			if isHex {
				return true
			}
		}
	}
	return false
}

func (r *Reporter) plainSummary(findings []scanner.Finding, elapsed time.Duration, scanned int) {
	critical, high, medium, low := countBySeverity(findings)
	fmt.Fprintf(r.w, "crenox: %d finding(s) — CRITICAL:%d HIGH:%d MEDIUM:%d LOW:%d — %d file(s) in %s\n",
		len(findings), critical, high, medium, low, scanned, elapsed.Round(time.Millisecond))
	fmt.Fprintln(r.w, "commit blocked")
}

// ──────────────────────────────────────────────────────────────────────────────
// JSON output internals
// ──────────────────────────────────────────────────────────────────────────────

type jsonFinding struct {
	FilePath    string  `json:"file_path"`
	Line        int     `json:"line"`
	Severity    string  `json:"severity"`
	Tier        string  `json:"tier"`
	SignatureID string  `json:"signature_id"`
	Description string  `json:"description"`
	Token       string  `json:"token"`
	Entropy     float64 `json:"entropy,omitempty"`
	LineSnippet string  `json:"line_snippet"`
}

type jsonFailedFile struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type jsonReport struct {
	Version      string           `json:"crenox_version"`
	Status       string           `json:"status"`
	ScannedFiles int              `json:"scanned_files"`
	ElapsedMs    int64            `json:"elapsed_ms"`
	FailedFiles  []jsonFailedFile `json:"failed_files,omitempty"`
	Findings     []jsonFinding    `json:"findings"`
}

func (r *Reporter) jsonFindings(findings []scanner.Finding) bool {
	// Findings are batched; actual JSON output happens in jsonSummary.
	// This method just determines whether there are blockers.
	for _, f := range findings {
		if f.Severity == "CRITICAL" || f.Severity == "HIGH" {
			return true
		}
	}
	return false
}

func (r *Reporter) jsonSummary(findings []scanner.Finding, elapsed time.Duration, scanned int) {
	status := "clean"
	if len(findings) > 0 {
		status = "blocked"
	}

	jf := make([]jsonFinding, 0, len(findings))
	for _, f := range findings {
		jf = append(jf, jsonFinding{
			FilePath:    f.FilePath,
			Line:        f.Line,
			Severity:    f.Severity,
			Tier:        f.DetectionTier.String(),
			SignatureID: f.SignatureID,
			Description: f.Description,
			Token:       maskToken(f.Token),
			Entropy:     f.Entropy,
			LineSnippet: truncateForDisplay(RedactLineContent(f.LineContent, f.Token), 200),
		})
	}

	report := jsonReport{
		Version:      version.Version,
		Status:       status,
		ScannedFiles: scanned,
		ElapsedMs:    elapsed.Milliseconds(),
		Findings:     jf,
	}
	r.writeJSON(report)
}

func (r *Reporter) writeJSON(v any) {
	enc := json.NewEncoder(r.w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "crenox: failed to encode report JSON: %v\n", err)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Utility helpers
// ──────────────────────────────────────────────────────────────────────────────

// MaskToken partially redacts a token for display, preserving the first 6 and
// last 4 characters. Short tokens are fully masked.
func MaskToken(tok string) string {
	return maskToken(tok)
}

// maskToken partially redacts a token for display, preserving the first 6 and
// last 4 characters.  Short tokens are fully masked.
func maskToken(tok string) string {
	runes := []rune(tok)
	if len(runes) <= 10 {
		return strings.Repeat("*", len(runes))
	}
	visible := 6
	suffix := 4
	return string(runes[:visible]) + strings.Repeat("*", len(runes)-visible-suffix) + string(runes[len(runes)-suffix:])
}

// RedactLineContent masks occurrences of token within lineContent using maskToken.
func RedactLineContent(lineContent, token string) string {
	if token == "" || lineContent == "" {
		return lineContent
	}
	masked := maskToken(token)
	if strings.Contains(lineContent, token) {
		return strings.ReplaceAll(lineContent, token, masked)
	}

	tokenLen := utf8.RuneCountInString(token)
	if tokenLen == 0 {
		return lineContent
	}

	// Collect rune start byte offsets so slicing never splits a UTF-8 rune
	// or uses byte indices from a case-folded copy with different UTF-8 length.
	offsets := make([]int, 0, len(lineContent)+1)
	for idx := range lineContent {
		offsets = append(offsets, idx)
	}
	offsets = append(offsets, len(lineContent))

	numRunes := len(offsets) - 1
	if numRunes < tokenLen {
		return lineContent
	}

	var b strings.Builder
	b.Grow(len(lineContent))
	lastCopy := 0
	for i := 0; i <= numRunes-tokenLen; {
		sub := lineContent[offsets[i]:offsets[i+tokenLen]]
		if strings.EqualFold(sub, token) {
			b.WriteString(lineContent[lastCopy:offsets[i]])
			b.WriteString(masked)
			i += tokenLen
			lastCopy = offsets[i]
			continue
		}
		i++
	}
	if lastCopy == 0 {
		return lineContent
	}
	b.WriteString(lineContent[lastCopy:])
	return b.String()
}

// severityBadge returns a coloured badge for the given severity string.
func (r *Reporter) severityBadge(severity string) string {
	pal := r.palette()
	label := fmt.Sprintf(" %-8s ", severity)
	switch severity {
	case "CRITICAL":
		return pal.criticalBadge.Sprint(label)
	case "HIGH":
		return pal.highBadge.Sprint(label)
	case "MEDIUM":
		return pal.mediumBadge.Sprint(label)
	default:
		return pal.lowBadge.Sprint(label)
	}
}

// countBySeverity tallies findings by severity bucket.
func countBySeverity(findings []scanner.Finding) (critical, high, medium, low int) {
	for _, f := range findings {
		switch f.Severity {
		case "CRITICAL":
			critical++
		case "HIGH":
			high++
		case "MEDIUM":
			medium++
		default:
			low++
		}
	}
	return
}

// truncateForDisplay returns up to maxLen visible runes from a line.
func truncateForDisplay(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	count := 0
	for i := range s {
		if count == maxLen {
			return s[:i] + "…"
		}
		count++
	}
	return s
}

// SARIF output structures
type sarifRule struct {
	ID               string               `json:"id"`
	ShortDescription sarifRuleDescription `json:"shortDescription"`
}

type sarifRuleDescription struct {
	Text string `json:"text"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

func buildSarifRulesAndResults(findings []scanner.Finding) ([]sarifRule, []sarifResult) {
	seenRules := make(map[string]string)
	for _, f := range findings {
		ruleID := f.SignatureID
		if ruleID == "" {
			ruleID = "generic-secret"
		}
		seenRules[ruleID] = f.Description
	}

	rules := make([]sarifRule, 0, len(seenRules))
	for rID, rDesc := range seenRules {
		rules = append(rules, sarifRule{
			ID: rID,
			ShortDescription: sarifRuleDescription{
				Text: rDesc,
			},
		})
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		ruleID := f.SignatureID
		if ruleID == "" {
			ruleID = "generic-secret"
		}
		results = append(results, sarifResult{
			RuleID: ruleID,
			Message: sarifMessage{
				Text: fmt.Sprintf("Secret detected: %s (Severity: %s)", f.Description, f.Severity),
			},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: f.FilePath,
						},
						Region: sarifRegion{
							StartLine:   f.Line,
							StartColumn: 1,
						},
					},
				},
			},
		})
	}
	return rules, results
}

func (r *Reporter) sarifSummary(findings []scanner.Finding) {
	rules, results := buildSarifRulesAndResults(findings)

	report := sarifReport{
		Schema:  "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Crenox",
						Version:        version.Version,
						InformationURI: "https://github.com/crenoxhq/crenox",
						Rules:          rules,
					},
				},
				Invocations: []sarifInvocation{
					{
						ExecutionSuccessful: true,
					},
				},
				Results: results,
			},
		},
	}

	r.writeJSON(report)
}

func (r *Reporter) sarifIncomplete(failedFiles []FailedFile, findings []scanner.Finding) {
	rules, results := buildSarifRulesAndResults(findings)

	notifications := make([]sarifNotification, 0, len(failedFiles))
	for _, f := range failedFiles {
		errMsg := "unknown error"
		if f.Err != nil {
			errMsg = f.Err.Error()
		}
		notifications = append(notifications, sarifNotification{
			Level: "error",
			Message: sarifMessage{
				Text: fmt.Sprintf("Failed to read or process %s: %s", f.Path, errMsg),
			},
		})
	}

	report := sarifReport{
		Schema:  "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Crenox",
						Version:        version.Version,
						InformationURI: "https://github.com/crenoxhq/crenox",
						Rules:          rules,
					},
				},
				Invocations: []sarifInvocation{
					{
						ExecutionSuccessful:        false,
						ToolExecutionNotifications: notifications,
					},
				},
				Results: results,
			},
		},
	}

	r.writeJSON(report)
}

// ──────────────────────────────────────────────────────────────────────────────
// GitLab SAST Report structures
// ──────────────────────────────────────────────────────────────────────────────

type gitlabIdentifier struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type gitlabLocation struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

type gitlabScannerInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type gitlabVulnerability struct {
	ID          string             `json:"id"`
	Category    string             `json:"category"`
	Name        string             `json:"name"`
	Message     string             `json:"message"`
	Description string             `json:"description"`
	Severity    string             `json:"severity"`
	Confidence  string             `json:"confidence"`
	Scanner     gitlabScannerInfo  `json:"scanner"`
	Location    gitlabLocation     `json:"location"`
	Identifiers []gitlabIdentifier `json:"identifiers"`
}

type gitlabScanMeta struct {
	Scanner struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Vendor  struct {
			Name string `json:"name"`
		} `json:"vendor"`
	} `json:"scanner"`
	Type      string `json:"type"`
	Status    string `json:"status"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
}

type gitlabReport struct {
	Schema          string                `json:"schema"`
	Version         string                `json:"version"`
	Vulnerabilities []gitlabVulnerability `json:"vulnerabilities"`
	Scan            gitlabScanMeta        `json:"scan"`
}

func buildGitlabReport(findings []scanner.Finding, status string) gitlabReport {
	vulns := make([]gitlabVulnerability, 0, len(findings))
	for idx, f := range findings {
		sev := "Info"
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL":
			sev = "Critical"
		case "HIGH":
			sev = "High"
		case "MEDIUM":
			sev = "Medium"
		case "LOW":
			sev = "Low"
		}

		sigID := f.SignatureID
		if sigID == "" {
			sigID = "unknown"
		}

		vulns = append(vulns, gitlabVulnerability{
			ID:          fmt.Sprintf("crenox-%s-%d", sigID, idx+1),
			Category:    "secret_detection",
			Name:        f.Description,
			Message:     fmt.Sprintf("Secret detected: %s", f.Description),
			Description: fmt.Sprintf("Found exposed secret [%s] with %s severity at %s:%d", sigID, f.Severity, f.FilePath, f.Line),
			Severity:    sev,
			Confidence:  "Confirmed",
			Scanner: gitlabScannerInfo{
				ID:   "crenox",
				Name: "Crenox",
			},
			Location: gitlabLocation{
				File:      f.FilePath,
				StartLine: f.Line,
				EndLine:   f.Line,
			},
			Identifiers: []gitlabIdentifier{
				{
					Type:  "crenox_rule_id",
					Name:  fmt.Sprintf("Crenox Rule %s", sigID),
					Value: sigID,
				},
			},
		})
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	var scanMeta gitlabScanMeta
	scanMeta.Scanner.ID = "crenox"
	scanMeta.Scanner.Name = "Crenox"
	scanMeta.Scanner.Version = version.Version
	scanMeta.Scanner.Vendor.Name = "Crenox Security"
	scanMeta.Type = "secret_detection"
	scanMeta.Status = status
	scanMeta.StartTime = nowStr
	scanMeta.EndTime = nowStr

	return gitlabReport{
		Schema:          "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.0.0/dist/secret-detection-report-format.json",
		Version:         "15.0.0",
		Vulnerabilities: vulns,
		Scan:            scanMeta,
	}
}

func (r *Reporter) gitlabSummary(findings []scanner.Finding) {
	r.writeJSON(buildGitlabReport(findings, "success"))
}

func (r *Reporter) gitlabIncomplete(_ []FailedFile, findings []scanner.Finding) {
	r.writeJSON(buildGitlabReport(findings, "failed"))
}
