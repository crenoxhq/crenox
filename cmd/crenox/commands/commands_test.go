package commands

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewVersionCmd(t *testing.T) {
	cmd := NewVersionCmd()

	if cmd.Use != "version" {
		t.Errorf("expected Use 'version', got %q", cmd.Use)
	}

	if cmd.Short == "" || cmd.Long == "" {
		t.Errorf("expected Short and Long descriptions to be populated")
	}

	buf := new(bytes.Buffer)
	cmd.SetOut(buf)

	// Execute the command without arguments
	cmd.SetArgs([]string{})
	err := cmd.Execute()

	if err != nil {
		t.Fatalf("unexpected error running version command: %v", err)
	}

	// We can't capture the fmt.Printf easily without os.Stdout redirection,
	// but we can ensure it executes cleanly without panic.
}

func TestNewScanCmd(t *testing.T) {
	cmd := NewScanCmd()

	if cmd.Use != "scan [path...]" {
		t.Errorf("expected Use 'scan [path...]', got %q", cmd.Use)
	}

	// Verify flags are registered
	flags := []string{"config", "format", "recursive", "verbose", "history", "output", "fail-fast", "include-tests"}
	for _, f := range flags {
		if flag := cmd.Flag(f); flag == nil {
			t.Errorf("expected flag %q to be defined", f)
		}
	}
}

func TestNewRunCmd(t *testing.T) {
	cmd := NewRunCmd()

	if cmd.Use != "run" {
		t.Errorf("expected Use 'run', got %q", cmd.Use)
	}

	// Verify flags are registered
	flags := []string{"config", "format", "verbose", "fail-fast", "include-tests"}
	for _, f := range flags {
		if flag := cmd.Flag(f); flag == nil {
			t.Errorf("expected flag %q to be defined", f)
		}
	}
}

func TestNewUpdateCmd(t *testing.T) {
	cmd := NewUpdateCmd()

	if !strings.HasPrefix(cmd.Use, "update") {
		t.Errorf("expected Use to start with 'update', got %q", cmd.Use)
	}
}

func TestNewInstallCmd(t *testing.T) {
	cmd := NewInstallCmd()

	if !strings.HasPrefix(cmd.Use, "install") {
		t.Errorf("expected Use to start with 'install', got %q", cmd.Use)
	}
}

func TestNewUninstallCmd(t *testing.T) {
	cmd := NewUninstallCmd()

	if !strings.HasPrefix(cmd.Use, "uninstall") {
		t.Errorf("expected Use to start with 'uninstall', got %q", cmd.Use)
	}
}

func TestStripANSI(t *testing.T) {
	input := []byte("\x1b[32m+apiKey := \"sk_live_1234567890abcdef\"\x1b[m")
	want := []byte("+apiKey := \"sk_live_1234567890abcdef\"")
	got := stripANSI(input)
	if !bytes.Equal(got, want) {
		t.Errorf("stripANSI() = %q; want %q", string(got), string(want))
	}
}

func TestScanCmd_NonExistentPath(t *testing.T) {
	err := runAdHocScan([]string{"/tmp/path-that-does-not-exist-123456"}, "", "pretty", false, false, false, "", false)
	if err == nil {
		t.Fatalf("expected error for non-existent path, got nil")
	}
	if !strings.Contains(err.Error(), "does not exist or is inaccessible") {
		t.Errorf("expected error message mentioning 'does not exist or is inaccessible', got: %v", err)
	}
}

func TestScanCmd_InvalidFormat(t *testing.T) {
	err := runAdHocScan([]string{"."}, "", "nope", false, false, false, "", false)
	if err == nil {
		t.Fatalf("expected error for invalid format 'nope', got nil")
	}
	if !strings.Contains(err.Error(), "unsupported output format: nope") {
		t.Errorf("expected error message mentioning 'unsupported output format: nope', got: %v", err)
	}
}

func TestRunCmd_InvalidFormat(t *testing.T) {
	err := runScan("", "nope", false, false)
	if err == nil {
		t.Fatalf("expected error for invalid format 'nope', got nil")
	}
	if !strings.Contains(err.Error(), "unsupported output format: nope") {
		t.Errorf("expected error message mentioning 'unsupported output format: nope', got: %v", err)
	}
}

func TestScanCmd_History_NonGitRepo(t *testing.T) {
	tmpDir := t.TempDir()
	err := runAdHocScan([]string{tmpDir}, "", "pretty", false, false, true, "", false)
	if err == nil {
		t.Fatalf("expected error running --history on non-git directory, got nil")
	}
	if !strings.Contains(err.Error(), "is not a git repository") {
		t.Errorf("expected error to mention 'is not a git repository', got: %v", err)
	}
}

func TestScanCmd_History_GitRepo(t *testing.T) {
	tmpDir := t.TempDir()

	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v, out: %s", args, err, string(out))
		}
	}

	runGit("init", "-b", "master")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	// Commit 1: Secret in regular file
	f1 := filepath.Join(tmpDir, "file1.txt")
	if err := os.WriteFile(f1, []byte("AKIAIOSFODNN7EXAMPLE\n"), 0644); err != nil {
		t.Fatalf("write file1: %v", err)
	}
	runGit("add", "file1.txt")
	runGit("commit", "-m", "initial commit with secret")

	// Commit 2: Secret in commit message
	cleanFile := filepath.Join(tmpDir, "clean.txt")
	if err := os.WriteFile(cleanFile, []byte("clean content\n"), 0644); err != nil {
		t.Fatalf("write clean.txt: %v", err)
	}
	runGit("add", "clean.txt")
	runGit("commit", "-m", "fix: updated token to AKIAIOSFODNN7EXAMPLB")

	// Commit 3 & 4 on separate branches, then merge commit with resolution secret
	runGit("checkout", "-b", "feature")
	f2 := filepath.Join(tmpDir, "feature.txt")
	if err := os.WriteFile(f2, []byte("feature branch text\n"), 0644); err != nil {
		t.Fatalf("write feature.txt: %v", err)
	}
	runGit("add", "feature.txt")
	runGit("commit", "-m", "feature commit")

	runGit("checkout", "master")
	f3 := filepath.Join(tmpDir, "feature.txt")
	if err := os.WriteFile(f3, []byte("master branch text\n"), 0644); err != nil {
		t.Fatalf("write master feature.txt: %v", err)
	}
	runGit("add", "feature.txt")
	runGit("commit", "-m", "master commit")

	// Merge feature into master (conflict)
	cmd := exec.Command("git", "merge", "--no-ff", "feature", "-m", "merge conflict")
	cmd.Dir = tmpDir
	_ = cmd.Run()

	// Resolve conflict with a secret
	if err := os.WriteFile(f3, []byte("resolved: AKIAIOSFODNN7EXAMPLC\n"), 0644); err != nil {
		t.Fatalf("write resolved feature.txt: %v", err)
	}
	runGit("add", "feature.txt")
	runGit("commit", "-m", "Merge branch feature with secret resolution")

	// Intercept exitFunc so the test runner doesn't exit
	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	// Output report to a temp file
	outFile := filepath.Join(tmpDir, "report.json")
	err := runAdHocScan([]string{tmpDir}, "", "json", true, false, true, outFile, false)
	if err != nil {
		t.Fatalf("runAdHocScan error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 due to detected secrets, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read report file: %v", err)
	}
	reportStr := string(reportBytes)

	// Verify all 3 secrets are reported in JSON
	if !strings.Contains(reportStr, "AKIAIO**********MPLE") {
		t.Errorf("expected commit 1 secret in history scan report: %s", reportStr)
	}
	if !strings.Contains(reportStr, "AKIAIO**********MPLB") {
		t.Errorf("expected commit message secret in history scan report: %s", reportStr)
	}
	if !strings.Contains(reportStr, "AKIAIO**********MPLC") {
		t.Errorf("expected merge commit secret in history scan report: %s", reportStr)
	}
}

func TestScanCmd_History_ReportsAbsoluteLineNumbers(t *testing.T) {
	tmpDir := t.TempDir()

	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	lines := make([]string, 60)
	for i := range lines {
		lines[i] = fmt.Sprintf("// line %d", i+1)
	}
	file := filepath.Join(tmpDir, "server.go")
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write server.go: %v", err)
	}
	runGit("add", "server.go")
	runGit("commit", "-m", "add server")

	// Replace line 50 in a follow-up commit; the diff hunk starts earlier,
	// so the finding must still point at the absolute file line.
	lines[49] = `token := "AKIAIOSFODNN7EXAMPLE"`
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("rewrite server.go: %v", err)
	}
	runGit("add", "server.go")
	runGit("commit", "-m", "add token")

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) { exitCode = code }
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.json")
	if err := runAdHocScan([]string{tmpDir}, "", "json", false, false, true, outFile, false); err != nil {
		t.Fatalf("runAdHocScan error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 due to detected secret, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read report file: %v", err)
	}
	var report struct {
		Findings []struct {
			FilePath string `json:"file_path"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatalf("failed to parse report: %v", err)
	}
	for _, f := range report.Findings {
		if strings.HasSuffix(f.FilePath, ":server.go") && f.Line == 50 {
			return
		}
	}
	t.Fatalf("expected a finding at line 50 of server.go, got %+v", report.Findings)
}

func TestScanCmd_MultipleFilesWithSameSecret_AllReported(t *testing.T) {
	tmpDir := t.TempDir()
	f1 := filepath.Join(tmpDir, "file1.txt")
	f2 := filepath.Join(tmpDir, "file2.txt")
	secretContent := []byte("aws_key = \"AKIAIOSFODNN7EXAMPLE\"\n")
	if err := os.WriteFile(f1, secretContent, 0644); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	if err := os.WriteFile(f2, secretContent, 0644); err != nil {
		t.Fatalf("write f2: %v", err)
	}

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.json")
	err := runAdHocScan([]string{f1, f2}, "", "json", false, false, false, outFile, false)
	if err != nil {
		t.Fatalf("runAdHocScan error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read report file: %v", err)
	}
	reportStr := string(reportBytes)

	if !strings.Contains(reportStr, "file1.txt") {
		t.Errorf("expected report to contain file1.txt, got: %s", reportStr)
	}
	if !strings.Contains(reportStr, "file2.txt") {
		t.Errorf("expected report to contain file2.txt, got: %s", reportStr)
	}
}

func TestCommands_RejectUnexpectedArguments(t *testing.T) {
	// 1. Run command rejects unexpected arguments
	runCmd := NewRunCmd()
	runCmd.SetArgs([]string{"extra-arg"})
	if err := runCmd.Execute(); err == nil {
		t.Errorf("expected NewRunCmd to reject unexpected arguments, got nil")
	}

	// 2. Install command rejects unexpected arguments
	installCmd := NewInstallCmd()
	installCmd.SetArgs([]string{"unexpected-arg"})
	if err := installCmd.Execute(); err == nil {
		t.Errorf("expected NewInstallCmd to reject unexpected arguments, got nil")
	}

	// 3. Update command rejects unexpected arguments
	updateCmd := NewUpdateCmd()
	updateCmd.SetArgs([]string{"unexpected-arg"})
	if err := updateCmd.Execute(); err == nil {
		t.Errorf("expected NewUpdateCmd to reject unexpected arguments, got nil")
	}

	// 4. Uninstall command rejects unexpected arguments
	uninstallCmd := NewUninstallCmd()
	uninstallCmd.SetArgs([]string{"unexpected-arg"})
	if err := uninstallCmd.Execute(); err == nil {
		t.Errorf("expected NewUninstallCmd to reject unexpected arguments, got nil")
	}
}

func TestUpdateCmd_Hex64Regex(t *testing.T) {
	validHashes := []string{
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, h := range validHashes {
		if !hex64Regex.MatchString(h) {
			t.Errorf("expected valid hash %q to match hex64Regex", h)
		}
	}

	invalidHashes := []string{
		"",         // empty
		"e3b0c442", // too short
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855aa", // too long (66 chars)
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85g",   // non-hex char 'g'
		"not-a-hash",
	}
	for _, h := range invalidHashes {
		if hex64Regex.MatchString(h) {
			t.Errorf("expected invalid hash %q to be rejected by hex64Regex", h)
		}
	}
}

func TestScanCmd_FailClosedOnUnreadableFile(t *testing.T) {
	tmpDir := t.TempDir()
	cleanFile := filepath.Join(tmpDir, "clean.txt")
	if err := os.WriteFile(cleanFile, []byte("clean regular text\n"), 0644); err != nil {
		t.Fatalf("write clean.txt: %v", err)
	}

	unreadableFile := filepath.Join(tmpDir, "locked.txt")
	if err := os.WriteFile(unreadableFile, []byte("secret text\n"), 0644); err != nil {
		t.Fatalf("write locked.txt: %v", err)
	}
	if err := os.Chmod(unreadableFile, 0000); err != nil {
		t.Skip("skipping test: chmod 0000 not supported in this filesystem")
	}
	defer os.Chmod(unreadableFile, 0644)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.json")
	err := runAdHocScan([]string{tmpDir}, "", "json", true, false, false, outFile, false)
	if err != nil {
		t.Fatalf("runAdHocScan returned unexpected Go error: %v", err)
	}

	// Must fail-closed with exitCode 1
	if exitCode != 1 {
		t.Errorf("expected exit code 1 on unreadable file, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read report file: %v", err)
	}
	reportStr := string(reportBytes)

	// Must report status "scan_error" and record the failed file
	if !strings.Contains(reportStr, `"scan_error"`) {
		t.Errorf("expected report status 'scan_error', got: %s", reportStr)
	}
	if !strings.Contains(reportStr, "locked.txt") {
		t.Errorf("expected report to contain unreadable file locked.txt, got: %s", reportStr)
	}
}

func TestScanCmd_SimultaneousFindingAndUnreadableFile_SingleJSON(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. File with finding
	findingFile := filepath.Join(tmpDir, "leak.txt")
	if err := os.WriteFile(findingFile, []byte("export AWS_ACCESS_KEY_ID=\"AKIAIOSFODNN7EXAMPLE\"\n"), 0644); err != nil {
		t.Fatalf("write leak.txt: %v", err)
	}

	// 2. Unreadable file
	unreadableFile := filepath.Join(tmpDir, "unreadable.key")
	if err := os.WriteFile(unreadableFile, []byte("super secret binary\n"), 0644); err != nil {
		t.Fatalf("write unreadable.key: %v", err)
	}
	if err := os.Chmod(unreadableFile, 0000); err != nil {
		t.Skip("skipping test: chmod 0000 not supported")
	}
	defer os.Chmod(unreadableFile, 0644)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.json")
	err := runAdHocScan([]string{tmpDir}, "", "json", true, false, false, outFile, false)
	if err != nil {
		t.Fatalf("runAdHocScan returned unexpected error: %v", err)
	}

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read report file: %v", err)
	}

	// Verify report is valid single JSON object (no dual JSON collision)
	var report map[string]interface{}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatalf("dual JSON collision detected! Output is not valid single JSON: %v, raw:\n%s", err, string(reportBytes))
	}

	// Status must be scan_error due to fail-closed policy
	if report["status"] != "scan_error" {
		t.Errorf("expected status 'scan_error', got %v", report["status"])
	}

	// Both findings and failed files must be populated in the same JSON object
	findings, ok := report["findings"].([]interface{})
	if !ok || len(findings) == 0 {
		t.Errorf("expected findings to be present, got %v", report["findings"])
	}

	failedFiles, ok := report["failed_files"].([]interface{})
	if !ok || len(failedFiles) == 0 {
		t.Errorf("expected failed_files to be present, got %v", report["failed_files"])
	}
}

func TestScanCmd_SARIF_ScanError(t *testing.T) {
	tmpDir := t.TempDir()

	unreadableFile := filepath.Join(tmpDir, "locked.env")
	if err := os.WriteFile(unreadableFile, []byte("SECRET=123\n"), 0644); err != nil {
		t.Fatalf("write locked.env: %v", err)
	}
	if err := os.Chmod(unreadableFile, 0000); err != nil {
		t.Skip("skipping test: chmod 0000 not supported")
	}
	defer os.Chmod(unreadableFile, 0644)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.sarif")
	err := runAdHocScan([]string{tmpDir}, "", "sarif", true, false, false, outFile, false)
	if err != nil {
		t.Fatalf("runAdHocScan returned unexpected error: %v", err)
	}

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read report file: %v", err)
	}

	var sarif map[string]interface{}
	if err := json.Unmarshal(reportBytes, &sarif); err != nil {
		t.Fatalf("failed to parse SARIF JSON on scan_error: %v, raw:\n%s", err, string(reportBytes))
	}

	runs := sarif["runs"].([]interface{})
	if len(runs) == 0 {
		t.Fatalf("expected runs in SARIF")
	}
	run := runs[0].(map[string]interface{})
	invocations, ok := run["invocations"].([]interface{})
	if !ok || len(invocations) == 0 {
		t.Fatalf("expected invocations in SARIF scan_error run")
	}
	inv := invocations[0].(map[string]interface{})
	if inv["executionSuccessful"] != false {
		t.Errorf("expected executionSuccessful false in SARIF on scan_error")
	}
}

func TestScanCmd_History_GitLogFailure_EmitsScanError(t *testing.T) {
	tmpDir := t.TempDir()

	// Initialize git repo and commit a file
	runGit := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = tmpDir
		c.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		_ = c.Run()
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	_ = os.WriteFile(filepath.Join(tmpDir, "file.txt"), []byte("content\n"), 0644)
	runGit("add", "file.txt")
	runGit("commit", "-m", "init")

	// Corrupt ref so git log fails with exit code 128 (bad object)
	_ = os.WriteFile(filepath.Join(tmpDir, ".git", "refs", "heads", "main"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0644)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(tmpDir, "report.json")
	err := runAdHocScan([]string{tmpDir}, "", "json", false, false, true, outFile, false)
	if err != nil {
		t.Fatalf("unexpected Go error from scan: %v", err)
	}

	if exitCode != 1 {
		t.Errorf("expected exit code 1 on git history failure, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read report file: %v", err)
	}

	var report map[string]interface{}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatalf("failed to parse JSON from git log failure: %v, raw:\n%s", err, string(reportBytes))
	}

	if report["status"] != "scan_error" {
		t.Errorf("expected status 'scan_error' on git log failure, got %v", report["status"])
	}
}

func TestUpdate_MissingChecksum_AbortsAndCleansUp(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/binary" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fake-binary-content"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "crenox-bin")

	err := verifyAndInstallBinary(server.Client(), targetPath, server.URL+"/binary", "", false)
	if err == nil {
		t.Fatalf("expected error when sha256 checksum asset is missing, got nil")
	}
	if !strings.Contains(err.Error(), "checksum asset not found") {
		t.Errorf("expected error message about checksum asset not found, got: %v", err)
	}

	// Verify temp file was cleaned up
	tmpPath := targetPath + ".tmp"
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Errorf("expected temp file %s to be deleted after abort, but it exists", tmpPath)
	}
	leftover, _ := filepath.Glob(filepath.Join(targetDir, ".crenox-tmp-*"))
	if len(leftover) > 0 {
		t.Errorf("expected no .crenox-tmp-* files left after abort, found: %v", leftover)
	}
}

func TestUpdate_MalformedChecksum_AbortsAndCleansUp(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/binary" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fake-binary-content"))
			return
		}
		if r.URL.Path == "/sha256" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-a-valid-64-hex-hash"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "crenox-bin")

	err := verifyAndInstallBinary(server.Client(), targetPath, server.URL+"/binary", server.URL+"/sha256", false)
	if err == nil {
		t.Fatalf("expected error on malformed checksum, got nil")
	}
	if !strings.Contains(err.Error(), "invalid SHA-256 checksum format") {
		t.Errorf("expected invalid SHA-256 format error, got: %v", err)
	}

	tmpPath := targetPath + ".tmp"
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Errorf("expected temp file %s to be deleted after abort, but it exists", tmpPath)
	}
	leftover, _ := filepath.Glob(filepath.Join(targetDir, ".crenox-tmp-*"))
	if len(leftover) > 0 {
		t.Errorf("expected no .crenox-tmp-* files left after abort, found: %v", leftover)
	}
}

func TestUpdate_MismatchedChecksum_AbortsAndCleansUp(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/binary" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fake-binary-content"))
			return
		}
		if r.URL.Path == "/sha256" {
			w.WriteHeader(http.StatusOK)
			// Valid 64-hex format, but completely wrong hash
			_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  binary"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "crenox-bin")

	err := verifyAndInstallBinary(server.Client(), targetPath, server.URL+"/binary", server.URL+"/sha256", false)
	if err == nil {
		t.Fatalf("expected error on mismatched checksum, got nil")
	}
	if !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("expected checksum mismatch error, got: %v", err)
	}

	tmpPath := targetPath + ".tmp"
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Errorf("expected temp file %s to be deleted after abort, but it exists", tmpPath)
	}
	leftover, _ := filepath.Glob(filepath.Join(targetDir, ".crenox-tmp-*"))
	if len(leftover) > 0 {
		t.Errorf("expected no .crenox-tmp-* files left after abort, found: %v", leftover)
	}
}

func TestUpdate_SkipVerify_BypassesMissingOrMismatchedChecksum(t *testing.T) {
	binaryContent := []byte("executable-binary-payload")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/binary" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(binaryContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "crenox-bin")

	// Even with empty sha256URL, skipVerify=true must succeed
	err := verifyAndInstallBinary(server.Client(), targetPath, server.URL+"/binary", "", true)
	if err != nil {
		t.Fatalf("expected skip-verify to succeed, got: %v", err)
	}

	installed, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("failed to read installed binary: %v", err)
	}
	if !bytes.Equal(installed, binaryContent) {
		t.Errorf("installed binary content mismatch")
	}
}

func TestUpdate_ValidChecksum_InstallsSuccessfully(t *testing.T) {
	binaryContent := []byte("verified-binary-payload-v2")
	hashBytes := sha256.Sum256(binaryContent)
	expectedHex := hex.EncodeToString(hashBytes[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/binary" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(binaryContent)
			return
		}
		if r.URL.Path == "/sha256" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(fmt.Sprintf("%s  crenox-linux-amd64\n", expectedHex)))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "crenox-bin")

	err := verifyAndInstallBinary(server.Client(), targetPath, server.URL+"/binary", server.URL+"/sha256", false)
	if err != nil {
		t.Fatalf("expected valid checksum update to succeed, got: %v", err)
	}

	installed, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("failed to read installed binary: %v", err)
	}
	if !bytes.Equal(installed, binaryContent) {
		t.Errorf("installed binary content mismatch")
	}
}

func TestRunCmd_ZeroTolerance_LowSeverityBlocks(t *testing.T) {
	tmpDir := t.TempDir()

	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v, out: %s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	// Create file with LOW severity finding (Stripe test key)
	f := filepath.Join(tmpDir, "stripe.py")
	if err := os.WriteFile(f, []byte("stripe_key = \"sk_test_51MzZ1234567890abcdefghijklmnopqrstuvwxyz\"\n"), 0644); err != nil {
		t.Fatalf("write stripe.py: %v", err)
	}
	runGit("add", "stripe.py")

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir tmpDir: %v", err)
	}
	defer os.Chdir(origWd)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	// Intercept stderr to keep test output clean and verify JSON output
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w

	err = runScan("", "json", false, false)
	w.Close()
	os.Stderr = oldStderr

	var outBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, r)

	if err != nil {
		t.Fatalf("runScan returned unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 for LOW severity finding under zero-tolerance, got %d", exitCode)
	}

	var rep map[string]interface{}
	if err := json.Unmarshal(outBuf.Bytes(), &rep); err != nil {
		t.Fatalf("failed to parse JSON from runScan: %v, raw:\n%s", err, outBuf.String())
	}

	if rep["status"] != "blocked" {
		t.Errorf("expected status 'blocked', got %v", rep["status"])
	}
}

func TestRunCmd_FailClosedOnDiffOrShowFailure(t *testing.T) {
	tmpDir := t.TempDir()

	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v, out: %s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	// Create and stage a clean file
	cleanFile := filepath.Join(tmpDir, "staged.txt")
	if err := os.WriteFile(cleanFile, []byte("initial clean text\n"), 0644); err != nil {
		t.Fatalf("write staged.txt: %v", err)
	}
	runGit("add", "staged.txt")

	// Corrupt git objects by removing the blob object, causing git show :staged.txt to fail
	objDirs, _ := filepath.Glob(filepath.Join(tmpDir, ".git", "objects", "??"))
	for _, dir := range objDirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, file := range files {
			_ = os.Remove(file)
		}
	}

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir tmpDir: %v", err)
	}
	defer os.Chdir(origWd)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
	}
	defer func() { exitFunc = oldExit }()

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w

	err = runScan("", "json", false, false)
	w.Close()
	os.Stderr = oldStderr

	var outBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, r)

	if err != nil {
		t.Fatalf("runScan returned unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 for git blob read failure, got %d", exitCode)
	}

	var rep map[string]interface{}
	if err := json.Unmarshal(outBuf.Bytes(), &rep); err != nil {
		t.Fatalf("failed to parse JSON from runScan: %v, raw:\n%s", err, outBuf.String())
	}

	if rep["status"] != "scan_error" {
		t.Errorf("expected status 'scan_error', got %v", rep["status"])
	}

	failedFiles, ok := rep["failed_files"].([]interface{})
	if !ok || len(failedFiles) == 0 {
		t.Errorf("expected failed_files to be present in scan_error, got: %v", rep["failed_files"])
	}
}

func TestInstall_ShellSingleQuote_And_Worktree(t *testing.T) {
	quoted := shellSingleQuote(`/tmp/it's $(evil) "bin"/crenox`)
	if quoted != `'/tmp/it'\''s $(evil) "bin"/crenox'` {
		t.Errorf("unexpected shellSingleQuote result: %s", quoted)
	}

	// Verify git worktree installation works via rev-parse --git-path hooks
	repoDir := t.TempDir()
	runGit := func(dir string, args ...string) {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit(repoDir, "init", "-b", "main")
	runGit(repoDir, "config", "user.email", "test@example.com")
	runGit(repoDir, "config", "user.name", "Test")
	runGit(repoDir, "config", "core.hooksPath", "")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hi\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "README.md")
	runGit(repoDir, "commit", "-m", "init")

	worktreeDir := filepath.Join(t.TempDir(), "wt")
	runGit(repoDir, "worktree", "add", worktreeDir, "-b", "wt-branch")

	if err := installLocal(worktreeDir, false); err != nil {
		t.Fatalf("installLocal on worktree failed: %v", err)
	}
	hooksDir, err := resolveGitHooksDir(worktreeDir)
	if err != nil {
		t.Fatalf("resolveGitHooksDir on worktree failed: %v", err)
	}
	hookBytes, err := os.ReadFile(filepath.Join(hooksDir, "pre-commit"))
	if err != nil {
		t.Fatalf("expected pre-commit hook at %s: %v", hooksDir, err)
	}
	if !strings.Contains(string(hookBytes), "CRENOX_BIN='") {
		t.Errorf("expected single-quoted CRENOX_BIN in hook script, got:\n%s", string(hookBytes))
	}
}

func TestUpdate_MatchReleaseAsset(t *testing.T) {
	assets := []releaseAsset{
		{Name: "crenox_linux_arm64.deb", BrowserDownloadURL: "https://example.com/deb"},
		{Name: "crenox_linux_arm64.rpm", BrowserDownloadURL: "https://example.com/rpm"},
		{Name: "crenox_linux_arm64.apk", BrowserDownloadURL: "https://example.com/apk"},
		{Name: "crenox-linux-arm64.sig", BrowserDownloadURL: "https://example.com/sig"},
		{Name: "crenox-linux-arm64.pem", BrowserDownloadURL: "https://example.com/pem"},
		{Name: "checksums.txt", BrowserDownloadURL: "https://example.com/checksums"},
		{Name: "crenox-linux-arm64", BrowserDownloadURL: "https://example.com/linux-arm64"},
		{Name: "crenox-linux-arm64.sha256", BrowserDownloadURL: "https://example.com/linux-arm64.sha256"},
		{Name: "crenox-linux-armv7", BrowserDownloadURL: "https://example.com/linux-armv7"},
		{Name: "crenox-linux-x86_64", BrowserDownloadURL: "https://example.com/linux-x86_64"},
		{Name: "crenox-linux-i386", BrowserDownloadURL: "https://example.com/linux-i386"},
	}

	dl, _, sha := matchReleaseAsset(assets, "linux", "arm")
	if dl != "https://example.com/linux-armv7" {
		t.Errorf("linux/arm matched wrong asset: %q", dl)
	}
	if sha != "" {
		t.Errorf("expected no sha for armv7, got %q", sha)
	}

	dl, _, sha = matchReleaseAsset(assets, "linux", "arm64")
	if dl != "https://example.com/linux-arm64" || sha != "https://example.com/linux-arm64.sha256" {
		t.Errorf("linux/arm64 matched wrong asset: %q, sha=%q", dl, sha)
	}

	dl, _, _ = matchReleaseAsset(assets, "linux", "386")
	if dl != "https://example.com/linux-i386" {
		t.Errorf("linux/386 matched wrong asset: %q", dl)
	}

	dl, _, _ = matchReleaseAsset(assets, "linux", "amd64")
	if dl != "https://example.com/linux-x86_64" {
		t.Errorf("linux/amd64 matched wrong asset: %q", dl)
	}
}

func TestFastRelPath_And_ParseGitDiffPath(t *testing.T) {
	if got := fastRelPath("/tmp/dist", "/tmp/dist"); got != "." {
		t.Errorf("fastRelPath equal root = %q; want '.'", got)
	}
	if got := fastRelPath("/tmp/foo", "/tmp/foobar/a.go"); !strings.HasPrefix(got, "..") {
		t.Errorf("fastRelPath sibling prefix = %q; expected relative path starting with '..'", got)
	}
	if got := fastRelPath("/tmp/foo", "/tmp/foo/bar/a.go"); got != filepath.Join("bar", "a.go") {
		t.Errorf("fastRelPath child = %q; want bar/a.go", got)
	}

	if got := parseGitDiffPath([]byte(`"a/\342\234\223 \"test\".txt"`)); got != `✓ "test".txt` {
		t.Errorf("parseGitDiffPath quoted = %q; want %q", got, `✓ "test".txt`)
	}
	if got := parseGitDiffPath([]byte(`v/secret.go`)); got != `v/secret.go` {
		t.Errorf("parseGitDiffPath noprefix = %q; want v/secret.go", got)
	}
	if got := parseGitDiffPath([]byte(`w/secret.go`)); got != `secret.go` {
		t.Errorf("parseGitDiffPath w/ = %q; want secret.go", got)
	}
	if got := parseGitDiffPath([]byte(`/dev/null`)); got != "" {
		t.Errorf("parseGitDiffPath /dev/null = %q; want empty", got)
	}
}

func TestScanCmd_RootNamedDist_And_SingleAndMultiRootPaths_And_IncludeTests(t *testing.T) {
	baseDir := t.TempDir()

	// 1. Directory literally named "dist" must NOT be excluded when passed as scan root!
	distRoot := filepath.Join(baseDir, "dist")
	if err := os.MkdirAll(distRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distRoot, "app.go"), []byte("package main\nvar k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) { exitCode = code }
	defer func() { exitFunc = oldExit }()

	outFile := filepath.Join(baseDir, "dist-report.json")
	if err := runAdHocScan([]string{distRoot}, "", "json", true, false, false, outFile, false); err != nil {
		t.Fatalf("runAdHocScan on distRoot failed: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exitCode 1 for secret in distRoot, got %d", exitCode)
	}

	// 2. Single-file scan preserves user-relative directory path instead of stripping to basename.
	subDir := filepath.Join(baseDir, "nested", "pkg")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	singleFile := filepath.Join(subDir, "cfg.go")
	if err := os.WriteFile(singleFile, []byte("package pkg\nvar k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(baseDir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWd)

	exitCode = 0
	singleReport := filepath.Join(baseDir, "single.json")
	if err := runAdHocScan([]string{filepath.Join("nested", "pkg", "cfg.go")}, "", "json", false, false, false, singleReport, false); err != nil {
		t.Fatalf("single file scan failed: %v", err)
	}
	singleBytes, _ := os.ReadFile(singleReport)
	if !strings.Contains(string(singleBytes), filepath.ToSlash(filepath.Join("nested", "pkg", "cfg.go"))) &&
		!strings.Contains(string(singleBytes), filepath.Join("nested", "pkg", "cfg.go")) {
		t.Errorf("expected full relative path nested/pkg/cfg.go in report, got:\n%s", string(singleBytes))
	}

	// 3. Multi-root directory scan distinguishes identically named files in dir1 vs dir2.
	dir1 := filepath.Join(baseDir, "dir1")
	dir2 := filepath.Join(baseDir, "dir2")
	_ = os.MkdirAll(dir1, 0o755)
	_ = os.MkdirAll(dir2, 0o755)
	_ = os.WriteFile(filepath.Join(dir1, "same.go"), []byte("package a\nvar k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir2, "same.go"), []byte("package b\nvar k = \"AKIAIOSFODNN7EXAMPLB\"\n"), 0o644)

	multiReport := filepath.Join(baseDir, "multi.json")
	if err := runAdHocScan([]string{dir1, dir2}, "", "json", true, false, false, multiReport, false); err != nil {
		t.Fatalf("multi-root scan failed: %v", err)
	}
	multiBytes, _ := os.ReadFile(multiReport)
	if !strings.Contains(string(multiBytes), "dir1") || !strings.Contains(string(multiBytes), "dir2") {
		t.Errorf("expected dir1 and dir2 prefixes in multi-root report, got:\n%s", string(multiBytes))
	}

	// 4. --include-tests=false skips *_test.go (scanned_files=0), --include-tests=true scans it.
	testOnlyDir := filepath.Join(baseDir, "testonly")
	_ = os.MkdirAll(testOnlyDir, 0o755)
	_ = os.WriteFile(filepath.Join(testOnlyDir, "auth_test.go"), []byte("package auth\nvar testKey = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644)

	exitCode = 0
	noTestsReport := filepath.Join(baseDir, "notests.json")
	if err := runAdHocScanWithOptions([]string{testOnlyDir}, "", "json", true, false, false, noTestsReport, false, false); err != nil {
		t.Fatalf("scan without include-tests failed: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exitCode 0 when test file skipped, got %d", exitCode)
	}
	var noTestsParsed map[string]any
	noTestsBytes, _ := os.ReadFile(noTestsReport)
	if err := json.Unmarshal(noTestsBytes, &noTestsParsed); err != nil {
		t.Fatalf("parse noTestsReport: %v", err)
	}
	if noTestsParsed["scanned_files"] != float64(0) {
		t.Errorf("expected scanned_files=0 when test file skipped, got %v", noTestsParsed["scanned_files"])
	}

	exitCode = 0
	withTestsReport := filepath.Join(baseDir, "withtests.json")
	if err := runAdHocScanWithOptions([]string{testOnlyDir}, "", "json", true, false, false, withTestsReport, false, true); err != nil {
		t.Fatalf("scan with include-tests failed: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exitCode 1 when test file scanned with --include-tests, got %d", exitCode)
	}
}

func TestScanCmd_History_PlusPlusLine_Subdir_And_FailFastNoSIGPIPE(t *testing.T) {
	tmpDir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	subDir := filepath.Join(tmpDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Line starts with "++" so diff line is "+++AKIAIOSFODNN7EXAMPLE"
	f1 := filepath.Join(subDir, "notes.txt")
	if err := os.WriteFile(f1, []byte("++AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "sub/notes.txt")
	runGit("commit", "-m", "add plusplus line")

	// Regular file must be rejected cleanly in --history mode.
	if err := runAdHocScan([]string{f1}, "", "json", false, false, true, "", false); err == nil {
		t.Errorf("expected error when running --history on a regular file")
	}

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) { exitCode = code }
	defer func() { exitFunc = oldExit }()

	// Running --history on subDir must succeed via rev-parse --git-dir and catch the ++ line.
	reportPath := filepath.Join(tmpDir, "history.json")
	if err := runAdHocScan([]string{subDir}, "", "json", false, false, true, reportPath, true); err != nil {
		t.Fatalf("runAdHocScan --history --fail-fast failed: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exitCode 1, got %d", exitCode)
	}

	reportBytes, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatalf("unmarshal history report: %v\nraw:\n%s", err, string(reportBytes))
	}
	if report["status"] != "blocked" {
		t.Errorf("expected status 'blocked' (not 'scan_error' from SIGPIPE), got %v\nraw:\n%s", report["status"], string(reportBytes))
	}
}

func TestRunCmd_FromSubdir_And_IncludeTests(t *testing.T) {
	tmpDir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("config", "core.hooksPath", "")

	subDir := filepath.Join(tmpDir, "sub")
	_ = os.MkdirAll(subDir, 0o755)
	_ = os.WriteFile(filepath.Join(tmpDir, "root_secret.py"), []byte("k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmpDir, "auth_test.go"), []byte("package auth\nvar k = \"AKIAIOSFODNN7EXAMPLB\"\n"), 0o644)
	runGit("add", "root_secret.py", "auth_test.go")

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(subDir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWd)

	oldExit := exitFunc
	exitCode := 0
	exitFunc = func(code int) { exitCode = code }
	defer func() { exitFunc = oldExit }()

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	err = runScanWithOptions("", "json", false, false, false)
	w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	if err != nil {
		t.Fatalf("runScanWithOptions failed: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exitCode 1, got %d", exitCode)
	}

	var rep map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatalf("parse run JSON: %v\nraw:\n%s", err, buf.String())
	}
	if rep["status"] != "blocked" {
		t.Errorf("expected status 'blocked', got %v", rep["status"])
	}
	if rep["scanned_files"] != float64(1) {
		t.Errorf("expected scanned_files=1 (root_secret.py scanned, auth_test.go skipped), got %v", rep["scanned_files"])
	}
}
