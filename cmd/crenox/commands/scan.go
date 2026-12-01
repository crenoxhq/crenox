package commands

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/crenoxhq/crenox/v2/internal/config"
	crenoxcontext "github.com/crenoxhq/crenox/v2/internal/context"
	"github.com/crenoxhq/crenox/v2/internal/reporter"
	"github.com/crenoxhq/crenox/v2/internal/scanner"
	"github.com/crenoxhq/crenox/v2/internal/trie"
	"github.com/crenoxhq/crenox/v2/internal/updater"
)

// NewScanCmd builds the `crenox scan` sub-command for ad-hoc scanning
// of arbitrary files or directories outside of the git hook workflow.
func NewScanCmd() *cobra.Command {
	var (
		configPath   string
		format       string
		recursive    bool
		verbose      bool
		history      bool
		outputPath   string
		failFast     bool
		includeTests bool
	)

	cmd := &cobra.Command{
		Use:   "scan [path...]",
		Short: "Scan files, directories, or Git history for secrets (ad-hoc mode)",
		Long: `Scan arbitrary files, directories, or historical Git commits for secrets in ad-hoc mode.
Unlike the 'run' command (which only inspects Git-staged modifications), 'scan' allows you to audit entire folders recursively or scan the full commit history of a repository to locate historical credentials leaks.

Scanning Modes:
  1. Files & Directories (Default):
     Pass specific files or directories as arguments. Directories are scanned recursively when the '--recursive' flag is active.
  
  2. Git History (--history):
     Audits the entire Git commit log history of the repository. Findings will be prefixed with the triggering Git commit hash (e.g. 5906dee:config/app.json).

Output Formats:
  • pretty       — Human-readable ANSI colored terminal output (default).
  • json         — Structured machine-readable JSON object.
  • plain        — Unformatted text output suitable for logs.
  • sarif        — OASIS SARIF 2.1.0 standard for GitHub Advanced Security.
  • gitlab-sast  — GitLab Secret Detection SAST report format.

Inline Suppression:
  Append '// crenox:ignore' or '# crenox:ignore' on or above any line to suppress false positives.

Examples:
  # Scan a folder recursively
  crenox scan -r ./src
  
  # Scan specific configuration files
  crenox scan config.yaml secrets.env

  # Scan and save GitHub SARIF report directly to file (keeps pretty terminal logs)
  crenox scan -f sarif -o crenox.sarif .
  
  # Scan and generate GitLab Secret Detection SAST report
  crenox scan -f gitlab-sast -o gl-secret-detection-report.json .
  
  # Scan the entire Git commit tree history of the current repository
  crenox scan --history .`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !history && len(args) == 0 {
				return fmt.Errorf("requires at least 1 arg(s), only received 0")
			}
			return runAdHocScanWithOptions(args, configPath, format, recursive, verbose, history, outputPath, failFast, includeTests)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to .crenox.yaml configuration file")
	cmd.Flags().StringVarP(&format, "format", "f", "pretty", "output format: pretty | json | plain | sarif | gitlab-sast")
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "scan subdirectories recursively")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose diagnostic output")
	cmd.Flags().BoolVar(&history, "history", false, "deep scan entire Git commit log history")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "write scan report directly to file")
	cmd.Flags().BoolVar(&failFast, "fail-fast", false, "stop scanning after first finding")
	cmd.Flags().BoolVar(&includeTests, "include-tests", false, "scan test, fixture, and documentation files normally skipped")

	return cmd
}

func runAdHocScan(paths []string, configPath, format string, recursive, verbose, history bool, outputPath string, failFast bool) error {
	return runAdHocScanWithOptions(paths, configPath, format, recursive, verbose, history, outputPath, failFast, false)
}

func runAdHocScanWithOptions(paths []string, configPath, format string, recursive, verbose, history bool, outputPath string, failFast, includeTests bool) error {
	parsedFormat, err := reporter.ValidateFormat(format)
	if err != nil {
		return err
	}

	historyTargetDir := "."
	if !history {
		for _, p := range paths {
			if _, err := os.Stat(p); err != nil {
				return fmt.Errorf("the path %q does not exist or is inaccessible", p)
			}
		}
	} else {
		if len(paths) > 0 {
			historyTargetDir = paths[0]
		}
		if err := verifyGitRepo(historyTargetDir); err != nil {
			return err
		}
	}

	updateChan := updater.CheckForUpdateAsync()
	startTime := time.Now()

	cfg, err := config.Load(configPath, paths...)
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

	var fileReporter *reporter.Reporter
	var file *os.File
	if outputPath != "" {
		var err error
		file, err = os.Create(outputPath)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer file.Close()
		fileReporter = reporter.New(file, parsedFormat)
		parsedFormat = reporter.FormatPretty
	}

	// Machine-readable formats (JSON, SARIF, GitLab SAST) write to stdout so they
	// can be piped/redirected. Human-readable formats (pretty, plain) go to stderr
	// so progress messages and findings are visible even when stdout is redirected.
	outStream := os.Stderr
	if parsedFormat == reporter.FormatJSON || parsedFormat == reporter.FormatSARIF || parsedFormat == reporter.FormatGitLabSAST {
		outStream = os.Stdout
	}
	rep := reporter.New(outStream, parsedFormat)
	rep.PrintHeader()

	automaton := trie.BuildWithCustom(cfg.CustomSignatures)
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

	var allFindings []scanner.Finding
	var failedFiles []reporter.FailedFile
	var failedMu sync.Mutex
	scannedCount := 0
	seenTokens := make(map[string]struct{})

	if history {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// --full-history prevents Git from pruning merge histories.
		// -m expands merge commits so secrets committed during merges are caught.
		cmd := exec.CommandContext(ctx, "git", "log", "--all", "--full-history", "-p", "-m", "--no-color", "--no-ext-diff")
		cmd.Dir = historyTargetDir
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return fmt.Errorf("git log pipe: %w", err)
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("git log start: %w", err)
		}

		type historyJob struct {
			displayPath string
			content     []byte
			// lineNums maps each line of content to its absolute line number
			// in the new file; it stays nil for commit-message chunks.
			lineNums []int
		}

		var wg sync.WaitGroup
		var mu sync.Mutex

		numWorkers := runtime.NumCPU()
		if numWorkers < 4 {
			numWorkers = 4
		}

		jobs := make(chan historyJob, 512)

		// Concurrent workers for parallel history scanning
		for i := 0; i < numWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for job := range jobs {
					if cfg.FailFast {
						mu.Lock()
						hasFindings := len(allFindings) > 0
						mu.Unlock()
						if hasFindings {
							continue
						}
					}

					findings := sec.ScanContent(job.displayPath, job.content)
					if len(job.lineNums) > 0 {
						for i, f := range findings {
							if f.Line >= 1 && f.Line-1 < len(job.lineNums) {
								findings[i].Line = job.lineNums[f.Line-1]
							}
						}
					}
					if len(findings) > 0 {
						mu.Lock()
						for _, f := range findings {
							if _, exists := seenTokens[f.Token]; !exists {
								seenTokens[f.Token] = struct{}{}
								allFindings = append(allFindings, f)
							}
						}
						mu.Unlock()
					}
				}
			}()
		}

		bufScanner := bufio.NewScanner(stdout)
		buf := make([]byte, 64*1024)
		bufScanner.Buffer(buf, 10*1024*1024) // 10MB max line length

		var currentChunk []byte
		var currentFile string
		var currentCommit string
		var commitMsgChunk []byte
		var chunkTooLarge bool
		// Track the new-file line number so findings from `git log -p` hunks
		// report absolute file lines instead of hunk-relative ones.
		var inHunk bool
		var hunkNewLine int
		var chunkLineNums []int
		abortedFailFast := false

		processFileChunk := func() {
			defer func() {
				currentChunk = currentChunk[:0]
				chunkLineNums = chunkLineNums[:0]
			}()
			if chunkTooLarge {
				currentChunk = currentChunk[:0]
				chunkTooLarge = false
				return
			}
			if len(currentChunk) == 0 || currentFile == "" {
				currentChunk = currentChunk[:0]
				return
			}
			if cfg.FailFast {
				mu.Lock()
				hasFindings := len(allFindings) > 0
				mu.Unlock()
				if hasFindings {
					currentChunk = currentChunk[:0]
					return
				}
			}
			displayPath := currentCommit + ":" + currentFile
			if scanner.HasExcludedExtension(displayPath, cfg.ExcludeExtensions) {
				currentChunk = currentChunk[:0]
				return
			}
			if scanner.MatchesExcludePath(currentFile, cfg.ExcludePaths) {
				currentChunk = currentChunk[:0]
				return
			}
			if !cfg.IncludeTests && crenoxcontext.IsTestFilePath(currentFile) {
				mu.Lock()
				rep.PrintSkipped(displayPath, "test/fixture file")
				mu.Unlock()
				currentChunk = currentChunk[:0]
				return
			}
			if int64(len(currentChunk)) > cfg.MaxFileSizeBytes {
				currentChunk = currentChunk[:0]
				return
			}

			mu.Lock()
			scannedCount++
			mu.Unlock()

			contentCopy := make([]byte, len(currentChunk))
			copy(contentCopy, currentChunk)
			numsCopy := make([]int, len(chunkLineNums))
			copy(numsCopy, chunkLineNums)
			jobs <- historyJob{displayPath: displayPath, content: contentCopy, lineNums: numsCopy}
			currentChunk = currentChunk[:0]
		}

		processCommitMsg := func() {
			if len(commitMsgChunk) == 0 || currentCommit == "" {
				commitMsgChunk = commitMsgChunk[:0]
				return
			}
			if cfg.FailFast {
				mu.Lock()
				hasFindings := len(allFindings) > 0
				mu.Unlock()
				if hasFindings {
					commitMsgChunk = commitMsgChunk[:0]
					return
				}
			}
			displayPath := currentCommit + ":commit-message"
			contentCopy := make([]byte, len(commitMsgChunk))
			copy(contentCopy, commitMsgChunk)
			jobs <- historyJob{displayPath: displayPath, content: contentCopy}
			commitMsgChunk = commitMsgChunk[:0]
		}

		for bufScanner.Scan() {
			if cfg.FailFast {
				mu.Lock()
				hasFindings := len(allFindings) > 0
				mu.Unlock()
				if hasFindings {
					abortedFailFast = true
					cancel()
					break
				}
			}
			line := bufScanner.Bytes()

			// Strip any unexpected ANSI escape sequences defensively
			if bytes.Contains(line, []byte("\x1b[")) {
				line = stripANSI(line)
			}

			if bytes.HasPrefix(line, []byte("commit ")) {
				processFileChunk()
				processCommitMsg()
				currentFile = ""
				inHunk = false
				rawCommit := string(line[7:])
				if idx := strings.IndexByte(rawCommit, ' '); idx != -1 {
					rawCommit = rawCommit[:idx]
				}
				currentCommit = rawCommit
				if len(currentCommit) > 7 {
					currentCommit = currentCommit[:7]
				}
				continue
			}

			if bytes.HasPrefix(line, []byte("diff --git")) {
				processFileChunk()
				processCommitMsg()
				currentFile = ""
				inHunk = false
				continue
			}

			// Capture commit message lines (indented with 4 spaces) before any diff
			if currentFile == "" && currentCommit != "" && bytes.HasPrefix(line, []byte("    ")) {
				commitMsgChunk = append(commitMsgChunk, line[4:]...)
				commitMsgChunk = append(commitMsgChunk, '\n')
				continue
			}

			if !inHunk && bytes.HasPrefix(line, []byte("+++ ")) {
				currentFile = parseGitDiffPath(line[4:])
				continue
			}

			if bytes.HasPrefix(line, []byte("@@ ")) {
				inHunk = true
				hunkNewLine = 0
				if start, ok := hunkNewStart(line); ok {
					hunkNewLine = start
				} else {
					inHunk = false
				}
				continue
			}

			// Context lines occupy a line in the new file; count them so the
			// next added line is padded to its real position.
			if inHunk && len(line) > 0 && line[0] == ' ' {
				hunkNewLine++
				continue
			}

			if inHunk && len(line) > 0 && line[0] == '+' {
				if !chunkTooLarge {
					if int64(len(currentChunk)+len(line)-1) > cfg.MaxFileSizeBytes {
						chunkTooLarge = true
						currentChunk = nil
						chunkLineNums = chunkLineNums[:0]
					} else {
						currentChunk = append(currentChunk, line[1:]...)
						currentChunk = append(currentChunk, '\n')
						chunkLineNums = append(chunkLineNums, hunkNewLine)
					}
				}
				hunkNewLine++
				continue
			}
		}

		if err := bufScanner.Err(); err != nil && !abortedFailFast {
			failedMu.Lock()
			failedFiles = append(failedFiles, reporter.FailedFile{Path: "git log --history", Err: err})
			failedMu.Unlock()
		}

		stdout.Close()
		processFileChunk()
		processCommitMsg()
		close(jobs)
		wg.Wait()
		if err := cmd.Wait(); err != nil && !abortedFailFast {
			failedMu.Lock()
			failedFiles = append(failedFiles, reporter.FailedFile{Path: "git log --history", Err: err})
			failedMu.Unlock()
		}
	} else {
		type scanJob struct {
			filePath    string
			displayPath string
		}

		var wg sync.WaitGroup
		var mu sync.Mutex

		numWorkers := runtime.NumCPU()
		if numWorkers < 4 {
			numWorkers = 4
		}

		// Buffer of 1024 keeps RAM footprint low on large repositories
		// by not queuing too many files in memory at once.
		jobs := make(chan scanJob, 1024)

		// Start concurrent workers
		for i := 0; i < numWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for job := range jobs {
					filePath := job.filePath
					if cfg.FailFast {
						mu.Lock()
						hasFindings := len(allFindings) > 0
						mu.Unlock()
						if hasFindings {
							continue
						}
					}
					displayPath := job.displayPath

					if scanner.HasExcludedExtension(displayPath, cfg.ExcludeExtensions) {
						continue
					}
					if scanner.MatchesExcludePath(displayPath, cfg.ExcludePaths) {
						continue
					}
					if !cfg.IncludeTests && crenoxcontext.IsTestFilePath(displayPath) {
						mu.Lock()
						rep.PrintSkipped(displayPath, "test/fixture file")
						mu.Unlock()
						continue
					}

					info, err := os.Stat(filePath)
					if err != nil {
						failedMu.Lock()
						failedFiles = append(failedFiles, reporter.FailedFile{Path: displayPath, Err: err})
						failedMu.Unlock()
						continue
					}
					if !info.Mode().IsRegular() {
						continue
					}
					if info.Size() == 0 || info.Size() > cfg.MaxFileSizeBytes {
						continue
					}

					file, err := os.Open(filePath)
					if err != nil {
						failedMu.Lock()
						failedFiles = append(failedFiles, reporter.FailedFile{Path: displayPath, Err: err})
						failedMu.Unlock()
						if cfg.Verbose {
							mu.Lock()
							fmt.Fprintf(os.Stderr, "  [verbose] cannot open %s: %v\n", filePath, err)
							mu.Unlock()
						}
						continue
					}

					var head [8192]byte
					n, err := file.Read(head[:])
					if err != nil && err != io.EOF {
						file.Close()
						failedMu.Lock()
						failedFiles = append(failedFiles, reporter.FailedFile{Path: displayPath, Err: err})
						failedMu.Unlock()
						continue
					}
					if !cfg.ScanBinaryFiles && scanner.IsBinary(head[:n]) {
						file.Close()
						continue
					}

					if _, err := file.Seek(0, 0); err != nil {
						file.Close()
						failedMu.Lock()
						failedFiles = append(failedFiles, reporter.FailedFile{Path: displayPath, Err: err})
						failedMu.Unlock()
						continue
					}

					mu.Lock()
					scannedCount++
					mu.Unlock()

					findings, err := sec.ScanReaderErr(displayPath, file)
					file.Close()
					if err != nil {
						failedMu.Lock()
						failedFiles = append(failedFiles, reporter.FailedFile{Path: displayPath, Err: err})
						failedMu.Unlock()
						continue
					}
					if len(findings) > 0 {
						mu.Lock()
						for _, f := range findings {
							key := f.FilePath + ":" + strconv.Itoa(f.Line) + ":" + f.Token
							if _, exists := seenTokens[key]; !exists {
								seenTokens[key] = struct{}{}
								allFindings = append(allFindings, f)
							}
						}
						mu.Unlock()
					}
				}
			}()
		}

		// Stream files to workers on the fly to avoid allocating a huge slice of all files in memory.
		// Excluded directories are pruned early during the WalkDir to avoid unnecessary system calls.
		go func() {
			defer close(jobs)
			cwd, cwdErr := os.Getwd()
			multiRoot := len(paths) > 1

			dirDisplayPrefix := func(absP string) string {
				if cwdErr == nil {
					if rel, err := filepath.Rel(cwd, absP); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
						return rel
					}
				}
				return filepath.Base(absP)
			}

			singleFileDisplayPath := func(rawPath, absP string) string {
				if cwdErr == nil {
					if rel, err := filepath.Rel(cwd, absP); err == nil && !strings.HasPrefix(rel, "..") {
						return rel
					}
				}
				return filepath.Clean(rawPath)
			}

			for _, p := range paths {
				info, err := os.Stat(p)
				if err != nil {
					continue
				}
				absP, err := filepath.Abs(p)
				if err != nil {
					absP = p
				}
				if info.IsDir() {
					prefix := ""
					if multiRoot {
						prefix = dirDisplayPrefix(absP)
					}
					if recursive {
						_ = filepath.WalkDir(absP, func(path string, d fs.DirEntry, err error) error {
							if err != nil {
								failedMu.Lock()
								failedFiles = append(failedFiles, reporter.FailedFile{Path: path, Err: err})
								failedMu.Unlock()
								return nil
							}
							if path == absP {
								return nil
							}
							rel := fastRelPath(absP, path)
							if d.IsDir() {
								name := d.Name()
								if name == ".git" {
									return fs.SkipDir
								}
								if rel != "." && rel != "" {
									if scanner.MatchesExcludePath(rel, cfg.ExcludePaths) {
										return fs.SkipDir
									}
								}
								return nil
							}
							disp := rel
							if multiRoot {
								disp = filepath.Join(prefix, rel)
							}
							jobs <- scanJob{filePath: path, displayPath: disp}
							return nil
						})
					} else {
						entries, err := os.ReadDir(absP)
						if err != nil {
							failedMu.Lock()
							failedFiles = append(failedFiles, reporter.FailedFile{Path: absP, Err: err})
							failedMu.Unlock()
						}
						for _, e := range entries {
							if !e.IsDir() {
								disp := e.Name()
								if multiRoot {
									disp = filepath.Join(prefix, e.Name())
								}
								jobs <- scanJob{filePath: filepath.Join(absP, e.Name()), displayPath: disp}
							}
						}
					}
				} else {
					jobs <- scanJob{filePath: absP, displayPath: singleFileDisplayPath(p, absP)}
				}
			}
		}()

		wg.Wait()
	}

	elapsed := time.Since(startTime)

	// Fail-Closed: If any file failed to be read or processed, the scan is incomplete.
	// We strictly prohibit emitting a clean status.
	if len(failedFiles) > 0 {
		rep.PrintIncomplete(failedFiles, allFindings, elapsed, scannedCount)
		if fileReporter != nil {
			fileReporter.PrintIncomplete(failedFiles, allFindings, elapsed, scannedCount)
			if file != nil {
				file.Close()
			}
		}
		select {
		case msg := <-updateChan:
			if msg != "" {
				fmt.Fprintln(os.Stderr, msg)
			}
		default:
		}
		exitFunc(1)
		return nil
	}

	if len(allFindings) == 0 {
		rep.PrintClean(elapsed, scannedCount)
		if fileReporter != nil {
			fileReporter.PrintClean(elapsed, scannedCount)
			if file != nil {
				file.Close()
			}
		}
		select {
		case msg := <-updateChan:
			if msg != "" {
				fmt.Fprintln(os.Stderr, msg)
			}
		default:
		}
		return nil
	}

	rep.PrintFindings(allFindings)
	rep.PrintSummary(allFindings, elapsed, scannedCount)
	if fileReporter != nil {
		fileReporter.PrintFindings(allFindings)
		fileReporter.PrintSummary(allFindings, elapsed, scannedCount)
		if file != nil {
			file.Close()
		}
	}
	exitFunc(1)
	return nil
}

var exitFunc = os.Exit

func verifyGitRepo(targetDir string) error {
	info, err := os.Stat(targetDir)
	if err != nil {
		return fmt.Errorf("the path %q does not exist or is inaccessible", targetDir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%q is not a git repository (not a directory)", targetDir)
	}
	if err := exec.Command("git", "-C", targetDir, "rev-parse", "--git-dir").Run(); err != nil {
		return fmt.Errorf("%q is not a git repository", targetDir)
	}
	return nil
}

// parseGitDiffPath unquotes git C-escaped diff paths (e.g. "a/\342\234\223.txt")
// and strips standard 1-char git prefixes (a/, b/, w/, i/, c/, o/).
func parseGitDiffPath(raw []byte) string {
	target := string(bytes.TrimSpace(raw))
	if len(target) >= 2 && target[0] == '"' && target[len(target)-1] == '"' {
		if unquoted, err := strconv.Unquote(target); err == nil {
			target = unquoted
		} else {
			target = target[1 : len(target)-1]
		}
	}
	if target == "/dev/null" {
		return ""
	}
	if len(target) >= 2 && target[1] == '/' {
		switch target[0] {
		case 'a', 'b', 'w', 'i', 'c', 'o':
			target = target[2:]
		}
	}
	return target
}

func fastRelPath(root, path string) string {
	cleanRoot := filepath.Clean(root)
	cleanPath := filepath.Clean(path)
	if cleanPath == cleanRoot {
		return "."
	}
	if cleanRoot == string(filepath.Separator) {
		if strings.HasPrefix(cleanPath, cleanRoot) {
			return cleanPath[len(cleanRoot):]
		}
	} else if len(cleanPath) > len(cleanRoot) && strings.HasPrefix(cleanPath, cleanRoot) &&
		(cleanPath[len(cleanRoot)] == filepath.Separator || cleanPath[len(cleanRoot)] == '/') {
		return cleanPath[len(cleanRoot)+1:]
	}
	if rel, err := filepath.Rel(cleanRoot, cleanPath); err == nil {
		return rel
	}
	return path
}

// stripANSI removes ANSI escape color sequences from byte slices
// to prevent git log or diff color codes from breaking scanner parsing.
func stripANSI(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inEscape := false
	for i := 0; i < len(b); i++ {
		if b[i] == 0x1b && i+1 < len(b) && b[i+1] == '[' {
			inEscape = true
			i++
			continue
		}
		if inEscape {
			if (b[i] >= 'a' && b[i] <= 'z') || (b[i] >= 'A' && b[i] <= 'Z') {
				inEscape = false
			}
			continue
		}
		out = append(out, b[i])
	}
	return out
}

// hunkNewStart parses the new-file start line from a unified diff hunk header
// such as `@@ -47,6 +47,7 @@`.
func hunkNewStart(line []byte) (int, bool) {
	plus := bytes.IndexByte(line, '+')
	if plus < 0 {
		return 0, false
	}
	rest := line[plus+1:]
	end := bytes.IndexAny(rest, ", ")
	if end < 0 {
		return 0, false
	}
	start, err := strconv.Atoi(string(rest[:end]))
	if err != nil {
		return 0, false
	}
	return start, true
}
