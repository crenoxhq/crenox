// Package commands contains all cobra sub-command implementations.
package commands

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/crenoxhq/crenox/v2/internal/config"
	crenoxcontext "github.com/crenoxhq/crenox/v2/internal/context"
	"github.com/crenoxhq/crenox/v2/internal/git"
	"github.com/crenoxhq/crenox/v2/internal/reporter"
	"github.com/crenoxhq/crenox/v2/internal/scanner"
	"github.com/crenoxhq/crenox/v2/internal/trie"
	"github.com/crenoxhq/crenox/v2/internal/updater"
)

// NewRunCmd builds the `crenox run` sub-command, which is the actual
// pre-commit hook entry point.  Git calls this with no arguments; Crenox
// reads the staged files from git's index and scans only the new content.
func NewRunCmd() *cobra.Command {
	var (
		configPath   string
		format       string
		failFast     bool
		verbose      bool
		includeTests bool
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the pre-commit security scan on staged files (called by Git hook)",
		Long: `Execute the core Crenox scanning pipeline against all staged Git changes.
This command is executed automatically by Git during pre-commit (or via the Python 'pre-commit' framework).
It extracts staged file modifications, runs the Aho-Corasick automaton (135+ signatures), Shannon entropy analysis, and context filtering.

Zero-Tolerance Security Policy:
  • All findings (CRITICAL, HIGH, MEDIUM, LOW) block the commit (exit code 1).
  • Any unreadable file, failed Git operation, or incomplete scan blocks the commit (fail-closed policy).
  • A clean result (exit code 0) is valid only when every eligible file has been scanned successfully with zero findings.

Inline Suppression:
  Append '// crenox:ignore' or '# crenox:ignore' on or above any line to suppress false positives.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScanWithOptions(configPath, format, failFast, verbose, includeTests)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to .crenox.yaml configuration file")
	cmd.Flags().StringVarP(&format, "format", "f", "pretty", "output format: pretty | json | plain | sarif | gitlab-sast")
	cmd.Flags().BoolVar(&failFast, "fail-fast", false, "stop scanning immediately after the first finding")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose diagnostic output")
	cmd.Flags().BoolVar(&includeTests, "include-tests", false, "scan test, fixture, and documentation files normally skipped")

	return cmd
}

// runScan is the core scanning logic used by `crenox run` and tests.
func runScan(configPath, format string, failFast, verbose bool) error {
	return runScanWithOptions(configPath, format, failFast, verbose, false)
}

func runScanWithOptions(configPath, format string, failFast, verbose, includeTests bool) error {
	parsedFormat, err := reporter.ValidateFormat(format)
	if err != nil {
		return err
	}

	updateChan := updater.CheckForUpdateAsync()
	startTime := time.Now()
	isHumanFormat := parsedFormat == reporter.FormatPretty || parsedFormat == reporter.FormatPlain

	// ── Verify we are inside a git repository and get root ─────────────────
	repoRoot, err := git.RepoRoot()
	if err != nil {
		return fmt.Errorf("not inside a git repository. Please navigate to a repository or use 'crenox scan' for ad-hoc scanning")
	}

	// ── Load configuration ────────────────────────────────────────────────────
	cfg, err := config.Load(configPath, repoRoot)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if failFast {
		cfg.FailFast = true
	}
	if verbose {
		cfg.Verbose = true
	}
	if includeTests {
		cfg.IncludeTests = true
	}

	// ── Initialise reporter ───────────────────────────────────────────────────
	rep := reporter.New(os.Stderr, parsedFormat)
	rep.PrintHeader()

	// ── List staged files ─────────────────────────────────────────────────────
	stagedFiles, err := git.ListStagedFilesInDir(repoRoot)
	if err != nil {
		return fmt.Errorf("could not list staged files: %w", err)
	}
	if len(stagedFiles) == 0 {
		rep.PrintClean(time.Since(startTime), 0)
		if isHumanFormat {
			printUpdateNotice(updateChan)
		}
		return nil
	}

	// ── Build Aho-Corasick automaton once ─────────────────────────────────────
	automaton := trie.BuildWithCustom(cfg.CustomSignatures)

	// ── Construct scanner ─────────────────────────────────────────────────────
	scanOpts := scanner.Options{
		EntropyThreshold:  cfg.EntropyThreshold,
		MinSecretLength:   cfg.MinSecretLength,
		DisableTrie:       cfg.DisableTiers.Trie,
		DisableEntropy:    cfg.DisableTiers.Entropy,
		DisableContext:    cfg.DisableTiers.Context,
		IncludeTests:      cfg.IncludeTests,
		AllowlistPatterns: cfg.AllowlistPatterns,
	}
	sec := scanner.New(automaton, scanOpts)

	// ── Scan each staged file ─────────────────────────────────────────────────
	var allFindings []scanner.Finding
	var failedFiles []reporter.FailedFile
	scannedCount := 0

	logVerbose := func(msg string) {
		if cfg.Verbose && isHumanFormat {
			fmt.Fprintln(os.Stderr, "  [verbose]", msg)
		}
	}

	for _, sf := range stagedFiles {
		// ── Skip excluded extensions ────────────────────────────────────────
		if scanner.HasExcludedExtension(sf.Path, cfg.ExcludeExtensions) {
			rep.PrintSkipped(sf.Path, "excluded extension")
			logVerbose("skipped " + sf.Path + " (excluded extension)")
			continue
		}

		// ── Skip excluded paths ─────────────────────────────────────────────
		if scanner.MatchesExcludePath(sf.Path, cfg.ExcludePaths) {
			rep.PrintSkipped(sf.Path, "excluded path")
			logVerbose("skipped " + sf.Path + " (excluded path)")
			continue
		}

		// ── Skip test/fixture files unless --include-tests is set ───────────
		if !cfg.IncludeTests && crenoxcontext.IsTestFilePath(sf.Path) {
			rep.PrintSkipped(sf.Path, "test/fixture file")
			logVerbose("skipped " + sf.Path + " (test/fixture file)")
			continue
		}

		// ── Retrieve content ────────────────────────────────────────────────
		var content []byte
		var skipped bool
		if sf.Status == "A" || sf.Status == "T" {
			// Newly added or typechanged file: check blob size before loading into RAM.
			content, skipped, err = fetchStagedBlob(repoRoot, sf.Path, cfg.MaxFileSizeBytes, rep)
		} else {
			// Modified/renamed/copied: scan only the added lines from the diff.
			content, err = git.GetStagedDiffInDir(repoRoot, sf.Path)
			if err == nil && len(content) == 0 && strings.HasPrefix(sf.Status, "C") {
				// Pure copy with no diff modifications: scan full staged blob.
				content, skipped, err = fetchStagedBlob(repoRoot, sf.Path, cfg.MaxFileSizeBytes, rep)
			}
		}
		if err != nil {
			failedFiles = append(failedFiles, reporter.FailedFile{Path: sf.Path, Err: err})
			logVerbose(fmt.Sprintf("failed %s: %v", sf.Path, err))
			continue
		}
		if skipped {
			logVerbose("skipped " + sf.Path + " (exceeds max_file_size_bytes)")
			continue
		}

		// ── Skip empty content (e.g. pure deletions that slipped through) ───
		if len(content) == 0 {
			logVerbose("skipped " + sf.Path + " (no added lines)")
			continue
		}

		// ── Skip files exceeding max size ───────────────────────────────────
		if int64(len(content)) > cfg.MaxFileSizeBytes {
			rep.PrintSkipped(sf.Path, fmt.Sprintf("file too large (%d bytes)", len(content)))
			logVerbose(fmt.Sprintf("skipped %s (%d bytes > max_file_size_bytes)", sf.Path, len(content)))
			continue
		}

		// ── Skip binary files ───────────────────────────────────────────────
		if !cfg.ScanBinaryFiles && scanner.IsBinary(content) {
			rep.PrintSkipped(sf.Path, "binary file")
			logVerbose("skipped " + sf.Path + " (binary file)")
			continue
		}

		logVerbose(fmt.Sprintf("scanning %s (status=%s, %d bytes)", sf.Path, sf.Status, len(content)))
		scannedCount++
		findings := sec.ScanContent(sf.Path, content)
		allFindings = append(allFindings, findings...)

		if cfg.FailFast && len(allFindings) > 0 {
			break
		}
	}

	elapsed := time.Since(startTime)

	// ── Report results ────────────────────────────────────────────────────────
	// Fail-Closed: If any file failed to be read or processed, the scan is incomplete.
	// We strictly prohibit emitting a clean status.
	if len(failedFiles) > 0 {
		rep.PrintIncomplete(failedFiles, allFindings, elapsed, scannedCount)
		if isHumanFormat {
			printUpdateNotice(updateChan)
		}
		exitFunc(1)
		return nil
	}

	if len(allFindings) == 0 {
		rep.PrintClean(elapsed, scannedCount)
		if isHumanFormat {
			printUpdateNotice(updateChan)
		}
		return nil
	}

	rep.PrintFindings(allFindings)
	rep.PrintSummary(allFindings, elapsed, scannedCount)
	if isHumanFormat {
		printUpdateNotice(updateChan)
	}

	// Exit 1 to block the commit (zero-tolerance policy on all severities).
	exitFunc(1)
	return nil
}

func fetchStagedBlob(repoRoot, path string, maxSize int64, rep *reporter.Reporter) ([]byte, bool, error) {
	size, err := git.GetStagedBlobSizeInDir(repoRoot, path)
	if err != nil {
		return nil, false, err
	}
	if size == 0 {
		return nil, false, nil
	}
	if size > maxSize {
		rep.PrintSkipped(path, fmt.Sprintf("file too large (%d bytes)", size))
		return nil, true, nil
	}
	content, err := git.GetStagedContentInDir(repoRoot, path)
	if err != nil {
		return nil, false, err
	}
	return content, false, nil
}

func printUpdateNotice(updateChan <-chan string) {
	select {
	case msg := <-updateChan:
		if msg != "" {
			fmt.Fprintln(os.Stderr, msg)
		}
	default:
	}
}
