package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crenoxhq/crenox/v2/internal/scanner"
	"github.com/crenoxhq/crenox/v2/internal/trie"
)

// ──────────────────────────────────────────────────────────────────────────────
// Compiled CLI harness & shared test helpers
// ──────────────────────────────────────────────────────────────────────────────

var (
	qaBinOnce sync.Once
	qaBinPath string
	qaBinDir  string
	qaBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if qaBinDir != "" {
		_ = os.RemoveAll(qaBinDir)
	}
	os.Exit(code)
}

func getCompiledCLI(t *testing.T) string {
	t.Helper()
	qaBinOnce.Do(func() {
		qaBinDir, qaBinErr = os.MkdirTemp("", "crenox-fresh-qa-*")
		if qaBinErr != nil {
			return
		}
		qaBinPath = filepath.Join(qaBinDir, "crenox")
		cmd := exec.Command("go", "build", "-o", qaBinPath, "../cmd/crenox")
		if out, err := cmd.CombinedOutput(); err != nil {
			qaBinErr = &cliBuildError{err: err, out: string(out)}
		}
	})
	if qaBinErr != nil {
		t.Fatalf("failed to compile crenox binary for E2E tests: %v", qaBinErr)
	}
	return qaBinPath
}

type cliBuildError struct {
	err error
	out string
}

func (e *cliBuildError) Error() string {
	return e.err.Error() + "\n" + e.out
}

func runCLI(t *testing.T, workDir string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	bin := getCompiledCLI(t)
	cmd := exec.Command(bin, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	// Strip NO_COLOR or CI overrides only when testing ANSI? Leave clean deterministic env.
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed to execute %s %v: %v", bin, args, err)
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

type qaJSONFinding struct {
	FilePath    string  `json:"file_path"`
	Line        int     `json:"line"`
	Severity    string  `json:"severity"`
	Tier        string  `json:"tier"`
	SignatureID string  `json:"signature_id"`
	Token       string  `json:"token"`
	LineSnippet string  `json:"line_snippet"`
	Entropy     float64 `json:"entropy"`
}

type qaJSONReport struct {
	Status       string          `json:"status"`
	ScannedFiles int             `json:"scanned_files"`
	Total        int             `json:"total_findings"`
	Findings     []qaJSONFinding `json:"findings"`
}

func parseQAJSON(t *testing.T, raw string) qaJSONReport {
	t.Helper()
	var rep qaJSONReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("failed to parse JSON report: %v\nraw:\n%s", err, raw)
	}
	return rep
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=QA Test",
		"GIT_AUTHOR_EMAIL=qa@example.com",
		"GIT_COMMITTER_NAME=QA Test",
		"GIT_COMMITTER_EMAIL=qa@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func initTempGitRepo(t *testing.T, dir string) {
	t.Helper()
	runGitCmd(t, dir, "init", "-b", "main")
	runGitCmd(t, dir, "config", "user.email", "qa@example.com")
	runGitCmd(t, dir, "config", "user.name", "QA Test")
	runGitCmd(t, dir, "config", "core.hooksPath", "")
}

func newDefaultQAScanner() *scanner.Scanner {
	return scanner.New(trie.Build(trie.BuiltinSignatures), scanner.Options{
		EntropyThreshold: 4.5,
		MinSecretLength:  20,
	})
}

func writeQAFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type smallChunkReader struct {
	r         io.Reader
	chunkSize int
}

func (s *smallChunkReader) Read(p []byte) (int, error) {
	if len(p) > s.chunkSize {
		p = p[:s.chunkSize]
	}
	return s.r.Read(p)
}

// buildFillerLines returns count lines of 64 bytes each ("// ...filler...\n").
func buildFillerLines(count int) string {
	line := "// " + strings.Repeat("a", 60) + "\n" // 64 bytes
	return strings.Repeat(line, count)
}

// ──────────────────────────────────────────────────────────────────────────────
// Fresh QA Bug 1: 64KB+ files, streaming boundaries, exact line numbers
// ──────────────────────────────────────────────────────────────────────────────

func TestFreshQA_Bug1_64KBPlusOffsets_CLI(t *testing.T) {
	dir := t.TempDir()
	offsets := []int{65000, 79000, 89000, 99000, 130000}

	for _, offset := range offsets {
		t.Run("offset_"+strconv.Itoa(offset), func(t *testing.T) {
			line := "// " + strings.Repeat("b", 96) + "\n" // 100 bytes
			numLines := offset / len(line)
			content := strings.Repeat(line, numLines) + `aws_key = "AKIAIOSFODNN7EXAMPLE"` + "\n"
			if len(content) <= offset {
				t.Fatalf("expected file size > %d, got %d", offset, len(content))
			}

			fpath := filepath.Join(dir, "payload_"+strconv.Itoa(offset)+".go")
			writeQAFile(t, fpath, "package main\n"+content)

			stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", filepath.Base(fpath))
			if code != 1 {
				t.Fatalf("offset %d: expected exit code 1, got %d (stderr=%s, stdout=%s)", offset, code, stderr, stdout)
			}
			rep := parseQAJSON(t, stdout)
			if rep.Status != "blocked" || len(rep.Findings) == 0 {
				t.Fatalf("offset %d: expected blocked finding, got %+v", offset, rep)
			}
			expectedLine := numLines + 2 // +1 for "package main\n", +1 for 1-based line
			if rep.Findings[0].Line != expectedLine {
				t.Errorf("offset %d: expected line %d, got %d", offset, expectedLine, rep.Findings[0].Line)
			}
		})
	}
}

func TestFreshQA_Bug1_Lines4000_5000_And_150000Lines_ExactLineNumbers(t *testing.T) {
	dir := t.TempDir()

	// 1. Secret at line 4,000 and line 5,000 via CLI.
	var sb strings.Builder
	for i := 1; i <= 5005; i++ {
		switch i {
		case 4000:
			sb.WriteString(`k1 = "AKIAIOSFODNN7EXAMPLE"` + "\n")
		case 5000:
			sb.WriteString(`k2 = "ghp_REALTOKEN1234567890abcdef"` + "\n")
		default:
			sb.WriteString("// normal filler line for offset testing\n")
		}
	}
	f5k := filepath.Join(dir, "five_thousand.go")
	writeQAFile(t, f5k, sb.String())

	stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", filepath.Base(f5k))
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%s)", code, stderr)
	}
	rep := parseQAJSON(t, stdout)
	seenLines := map[int]bool{}
	for _, f := range rep.Findings {
		seenLines[f.Line] = true
	}
	if !seenLines[4000] || !seenLines[5000] {
		t.Errorf("expected findings at exact lines 4000 and 5000, got %+v", rep.Findings)
	}

	// 2. 150,000-line file with secret at line 1 and line 75,000.
	var big strings.Builder
	big.Grow(150000 * 18)
	for i := 1; i <= 150000; i++ {
		switch i {
		case 1:
			big.WriteString(`s1 = "AKIAIOSFODNN7EXAMPLE"` + "\n")
		case 75000:
			big.WriteString(`s2 = "ghp_SEVENTYFIVETHOUSAND1234567"` + "\n")
		default:
			big.WriteString("// padding line\n")
		}
	}
	f150k := filepath.Join(dir, "huge_150k.go")
	writeQAFile(t, f150k, big.String())

	stdout, stderr, code = runCLI(t, dir, "scan", "-f", "json", filepath.Base(f150k))
	if code != 1 {
		t.Fatalf("150k file: expected exit 1, got %d (stderr=%s)", code, stderr)
	}
	rep150 := parseQAJSON(t, stdout)
	seen150 := map[int]bool{}
	for _, f := range rep150.Findings {
		seen150[f.Line] = true
	}
	if !seen150[1] || !seen150[75000] {
		t.Errorf("150k file: expected exact lines 1 and 75000, got %+v", rep150.Findings)
	}
}

func TestFreshQA_Bug1_TrailingNewlineAndNoTrailingNewlineOver70KB(t *testing.T) {
	dir := t.TempDir()
	padLines := 1150 // 1150 * 64 = 73,600 bytes (>70KB)
	padding := buildFillerLines(padLines)
	secretLine := `aws_key = "AKIAIOSFODNN7EXAMPLE"`

	for _, withNL := range []bool{true, false} {
		name := "without_nl.go"
		content := padding + secretLine
		if withNL {
			name = "with_nl.go"
			content += "\n"
		}
		fpath := filepath.Join(dir, name)
		writeQAFile(t, fpath, content)

		stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", name)
		if code != 1 {
			t.Fatalf("%s: expected exit 1, got %d (stderr=%s)", name, code, stderr)
		}
		rep := parseQAJSON(t, stdout)
		if len(rep.Findings) != 1 || rep.Findings[0].Line != padLines+1 {
			t.Errorf("%s: expected 1 finding at line %d, got %+v", name, padLines+1, rep.Findings)
		}
	}
}

func TestFreshQA_Bug1_PreCommitRun_Over75KBStagedFile(t *testing.T) {
	repo := t.TempDir()
	initTempGitRepo(t, repo)

	content := buildFillerLines(1250) + // 80,000 bytes (>75KB)
		`aws_key = "AKIAIOSFODNN7EXAMPLE"` + "\n"
	writeQAFile(t, filepath.Join(repo, "big_staged.go"), content)
	runGitCmd(t, repo, "add", "big_staged.go")

	_, stderr, code := runCLI(t, repo, "run", "-f", "json")
	if code != 1 {
		t.Fatalf("expected crenox run to block >75KB staged secret (exit 1), got %d\nstderr:\n%s", code, stderr)
	}
	rep := parseQAJSON(t, stderr)
	if rep.Status != "blocked" || len(rep.Findings) == 0 {
		t.Errorf("expected blocked status with findings, got %+v", rep)
	}
}

func TestFreshQA_Bug1_PEMSplitAcross64KB_And_Exact65536Split_And_13ByteChunks_And_EmptyLines(t *testing.T) {
	s := newDefaultQAScanner()

	// 1. PEM private key split across 64KB chunk boundary (BEGIN in chunk 1, END in chunk 2+).
	var pemBuf strings.Builder
	pemBuf.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	bodyLine := strings.Repeat("M", 64) + "\n"
	for i := 0; i < 1100; i++ { // > 70KB
		pemBuf.WriteString(bodyLine)
	}
	pemBuf.WriteString("-----END RSA PRIVATE KEY-----\n")
	findings, err := s.ScanReaderErr("id_rsa.pem", &smallChunkReader{r: strings.NewReader(pemBuf.String()), chunkSize: 13})
	if err != nil {
		t.Fatalf("PEM scan error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatalf("expected PEM finding when END footer is past 64KB and read in 13-byte chunks")
	}

	// 2. Secret split directly across the 65536-byte read boundary + empty lines across 64KB boundary.
	// 1023 lines * 64 bytes = 65,472 bytes; add 56 bytes of prefix + "\n\n" (2 empty lines) = 65,530 bytes
	// so `AKIAIOSFODNN7EXAMPLE` (20 bytes) spans byte 65530..65550 directly across 65536!
	var splitBuf strings.Builder
	splitBuf.WriteString(buildFillerLines(1023)) // lines 1..1023, 65472 bytes
	// Empty lines across the boundary:
	// First put 62 bytes on line 1024 -> 65534 bytes, then "\n\n" -> bytes 65534..65536, then secret!
	splitBuf.WriteString("// " + strings.Repeat("z", 58) + "\n") // line 1024 (62 bytes -> total 65534)
	splitBuf.WriteString("\n")                                   // line 1025 empty (byte 65535)
	splitBuf.WriteString("\n")                                   // line 1026 empty (byte 65536)
	splitBuf.WriteString(`k = "AKIAIOSFODNN7EXAMPLE"` + "\n")    // line 1027 spans across 65536!

	// Also construct one where the token itself literally straddles byte 65536:
	exactPad := strings.Repeat("// "+strings.Repeat("x", 60)+"\n", 1023) + // 65472 bytes (1023 lines)
		"// " + strings.Repeat("y", 55) + "\n" + // +59 = 65531 bytes (line 1024)
		`k = "AKIAIOSFODNN7EXAMPLE"` + "\n" // starts at 65531, token starts at 65536-ish!

	for name, payload := range map[string]struct {
		data     string
		wantLine int
	}{
		"empty_lines_across_64KB": {data: splitBuf.String(), wantLine: 1027},
		"token_straddles_65536":   {data: exactPad, wantLine: 1025},
	} {
		for readerName, r := range map[string]io.Reader{
			"full":    strings.NewReader(payload.data),
			"13bytes": &smallChunkReader{r: strings.NewReader(payload.data), chunkSize: 13},
		} {
			t.Run(name+"_"+readerName, func(t *testing.T) {
				got, err := s.ScanReaderErr("split.go", r)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(got) != 1 {
					t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
				}
				if got[0].Line != payload.wantLine {
					t.Errorf("expected line %d, got %d", payload.wantLine, got[0].Line)
				}
				if got[0].Token != "AKIAIOSFODNN7EXAMPLE" {
					t.Errorf("expected full AKIAIOSFODNN7EXAMPLE token, got %q", got[0].Token)
				}
			})
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Fresh QA Bug 2: All 15 special chars + generic credentials + negative controls
// ──────────────────────────────────────────────────────────────────────────────

func TestFreshQA_Bug2_AllSpecialCharsAndGenericCredentials(t *testing.T) {
	s := newDefaultQAScanner()

	// 1. Baseline + every single one of the 15 special characters (! $ ( ) * . : ; < > [ ] { | })
	//    plus @, ?, &, spaces, and escaped quotes (\").
	specialChars := []struct {
		name string
		ch   string
	}{
		{"bang", "!"},
		{"dollar", "$"},
		{"lparen", "("},
		{"rparen", ")"},
		{"star", "*"},
		{"dot", "."},
		{"colon", ":"},
		{"semi", ";"},
		{"lt", "<"},
		{"gt", ">"},
		{"lbracket", "["},
		{"rbracket", "]"},
		{"lbrace", "{"},
		{"pipe", "|"},
		{"rbrace", "}"},
		{"at", "@"},
		{"question", "?"},
		{"amp", "&"},
		{"space", " "},
		{"escaped_quote", `\"`},
	}

	// Plain baseline without special chars:
	if findings := s.ScanContent("cfg.go", []byte(`password = "Ab1Cd2Ef3Gh4Ij5"`)); len(findings) == 0 {
		t.Errorf("baseline password = \"Ab1Cd2Ef3Gh4Ij5\" was not detected")
	}

	for _, sc := range specialChars {
		t.Run("special_"+sc.name, func(t *testing.T) {
			line := `password = "Ab1Cd2` + sc.ch + `Ef3Gh4Ij5"`
			findings := s.ScanContent("cfg.go", []byte(line))
			if len(findings) == 0 {
				t.Errorf("failed to detect password containing %s (%q): %s", sc.name, sc.ch, line)
			}
		})
	}

	// Combined string containing all 15 + extras:
	allCombined := `password = "Ab1!Cd2$Ef3(Gh4)*.:;<>[]{|}?@& \"5"`
	if findings := s.ScanContent("cfg.go", []byte(allCombined)); len(findings) == 0 {
		t.Errorf("failed to detect password with combined special chars: %s", allCombined)
	}

	// 2. Named Fresh QA cases & generic credential aliases:
	positiveCases := []struct {
		name    string
		file    string
		content string
	}{
		{"SuperSecret123!", "app.py", `password = "SuperSecret123!"`},
		{"db_password snake_case $ @", "db.py", `db_password = "xK9#mQ2$vL8@nR4"`},
		{"token", "cfg.py", `token = "Ab1Cd2Ef3Gh4Ij!"`},
		{"auth_token", "cfg.py", `auth_token = "Ab1Cd2Ef3Gh4Ij!"`},
		{"client_secret", "cfg.py", `client_secret = "Ab1Cd2Ef3Gh4Ij!"`},
		{"api_key", "cfg.py", `api_key = "Ab1Cd2Ef3Gh4Ij!"`},
		{"pass", "cfg.py", `pass = "Ab1Cd2Ef3Gh4Ij!"`},
		{"pwd", "cfg.py", `pwd = "Ab1Cd2Ef3Gh4Ij!"`},
		{"pwd_20plus", "cfg.py", `pwd = "Ab1Cd2Ef3Gh4IjKlMnOp!"`},
		{"db_pwd_snake", "cfg.py", `db_pwd = "Ab1Cd2Ef3Gh4Ij!"`},
		{"dbPassword", "cfg.ts", `const dbPassword = "Ab1Cd2Ef3Gh4Ij!";`},
		{"clientSecret", "cfg.ts", `const clientSecret = "Ab1Cd2Ef3Gh4Ij!";`},
		{"JSON password", "config.json", `{"password": "Ab1Cd2Ef3Gh4Ij!"}`},
		{"Authorization Bearer", "client.go", `req.Header.Set("Authorization", "Bearer Ab1Cd2Ef3Gh4Ij!")`},
		{"Authorization Bearer raw header", "req.http", `Authorization: Bearer Ab1Cd2Ef3Gh4Ij!`},
	}

	for _, tc := range positiveCases {
		t.Run("pos_"+tc.name, func(t *testing.T) {
			findings := s.ScanContent(tc.file, []byte(tc.content))
			if len(findings) == 0 {
				t.Errorf("expected finding for %s (%q in %s), got 0", tc.name, tc.content, tc.file)
			}
		})
	}

	// 3. Negative controls — must produce ZERO findings:
	negativeCases := []struct {
		name    string
		file    string
		content string
	}{
		{"env placeholder ${MY_PASS}", "config.yaml", `password: "${MY_PASS}"`},
		{"redacted angle brackets", "headers.json", `{"Authorization": "Bearer <redacted>", "password": "<redacted>"}`},
		{"settings.PASSWORD reference", "views.py", `password = settings.PASSWORD`},
		{"settings.PASSWORD quoted", "views.py", `password = "settings.PASSWORD"`},
		{"TextMate grammar scope", "theme.json", `{"token": "entity.name.type.class"}`},
		{"autoPassword identifier", "signup.js", `const password = autoPassword;`},
		{"xsrf_token Cookie", "req.json", `{"Cookie": "xsrf_token=PlEcin8s5H600toD4Swngg; sc-cookies-accepted=true;"}`},
	}

	for _, tc := range negativeCases {
		t.Run("neg_"+tc.name, func(t *testing.T) {
			findings := s.ScanContent(tc.file, []byte(tc.content))
			if len(findings) != 0 {
				t.Errorf("expected 0 findings for %s, got %d: %+v", tc.name, len(findings), findings)
			}
		})
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Fresh QA Bug 3: No silent exclusions + transparent skip reporting + --include-tests
// ──────────────────────────────────────────────────────────────────────────────

func TestFreshQA_Bug3_PreviouslyExcludedPathsCaughtByScanAndRun(t *testing.T) {
	paths := []string{
		"README.md",
		"leak.md",
		"docs/setup.md",
		"notes.rst",
		"messages.po",
		"checksums.sum",
		"seed/config.go",
		"download/creds.env",
		"mock_secret.env",
		"testbed/config.go",
	}

	for _, rel := range paths {
		t.Run("scan_and_run_"+rel, func(t *testing.T) {
			repo := t.TempDir()
			initTempGitRepo(t, repo)

			fullPath := filepath.Join(repo, filepath.FromSlash(rel))
			writeQAFile(t, fullPath, "aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"\n")

			// 1. crenox scan -f json
			stdout, stderr, code := runCLI(t, repo, "scan", "-f", "json", "-r", ".")
			if code != 1 {
				t.Fatalf("scan %s: expected exit 1, got %d (stderr=%s, stdout=%s)", rel, code, stderr, stdout)
			}
			scanRep := parseQAJSON(t, stdout)
			if scanRep.Status != "blocked" || len(scanRep.Findings) == 0 {
				t.Fatalf("scan %s: expected blocked finding, got %+v", rel, scanRep)
			}

			// 2. crenox run on staged file
			runGitCmd(t, repo, "add", rel)
			_, runStderr, runCode := runCLI(t, repo, "run", "-f", "json")
			if runCode != 1 {
				t.Fatalf("run %s: expected exit 1, got %d (stderr=%s)", rel, runCode, runStderr)
			}
			runRep := parseQAJSON(t, runStderr)
			if runRep.Status != "blocked" || len(runRep.Findings) == 0 {
				t.Fatalf("run %s: expected blocked finding, got %+v", rel, runRep)
			}
		})
	}
}

func TestFreshQA_Bug3_GoSumExcludedByDefault_CaughtWhenCleared(t *testing.T) {
	dir := t.TempDir()
	writeQAFile(t, filepath.Join(dir, "go.sum"), "example.com/pkg v1.0.0 AKIAIOSFODNN7EXAMPLE\n")

	// 1. Default config skips go.sum cleanly: scanned_files=0 (not "1 file(s) scanned, clean").
	stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", "go.sum")
	if code != 0 {
		t.Fatalf("expected exit 0 when go.sum skipped, got %d (stderr=%s)", code, stderr)
	}
	rep := parseQAJSON(t, stdout)
	if rep.Status != "clean" || rep.ScannedFiles != 0 {
		t.Errorf("expected status=clean and scanned_files=0, got %+v", rep)
	}

	_, plainStderr, plainCode := runCLI(t, dir, "scan", "-f", "plain", "go.sum")
	if plainCode != 0 {
		t.Fatalf("plain scan expected exit 0, got %d", plainCode)
	}
	if !strings.Contains(plainStderr, "0 file(s) scanned") {
		t.Errorf("expected plain output to report 0 file(s) scanned, got:\n%s", plainStderr)
	}

	// 2. When exclude_paths is cleared in .crenox.yaml, go.sum MUST be scanned and caught.
	cfgPath := filepath.Join(dir, ".crenox.yaml")
	writeQAFile(t, cfgPath, "exclude_paths: []\n")

	stdout2, stderr2, code2 := runCLI(t, dir, "scan", "-c", cfgPath, "-f", "json", "go.sum")
	if code2 != 1 {
		t.Fatalf("expected exit 1 with cleared exclude_paths, got %d (stderr=%s, stdout=%s)", code2, stderr2, stdout2)
	}
	rep2 := parseQAJSON(t, stdout2)
	if rep2.Status != "blocked" || len(rep2.Findings) == 0 {
		t.Errorf("expected go.sum finding when exclude_paths cleared, got %+v", rep2)
	}
}

func TestFreshQA_Bug3_TestFilesAndEnvExample_IncludeTestsToggle(t *testing.T) {
	testFiles := []string{
		"auth_test.go",
		"app.test.js",
		"app.spec.js",
		"app.test.ts",
		"app.spec.ts",
		"auth_spec.rb",
		"auth_test.py",
		"auth_test.rb",
	}

	for _, name := range testFiles {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeQAFile(t, filepath.Join(dir, name), `key = "AKIAIOSFODNN7EXAMPLE"`+"\n")

			// Without --include-tests: skipped cleanly, scanned_files == 0.
			stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", name)
			if code != 0 {
				t.Fatalf("%s without --include-tests: expected exit 0, got %d (stderr=%s)", name, code, stderr)
			}
			rep := parseQAJSON(t, stdout)
			if rep.ScannedFiles != 0 || rep.Status != "clean" {
				t.Errorf("%s without --include-tests: expected scanned_files=0 clean, got %+v", name, rep)
			}

			// With --include-tests: scanned and CAUGHT (exit 1).
			stdoutInc, stderrInc, codeInc := runCLI(t, dir, "scan", "--include-tests", "-f", "json", name)
			if codeInc != 1 {
				t.Fatalf("%s with --include-tests: expected exit 1, got %d (stderr=%s)", name, codeInc, stderrInc)
			}
			repInc := parseQAJSON(t, stdoutInc)
			if repInc.Status != "blocked" || len(repInc.Findings) == 0 {
				t.Errorf("%s with --include-tests: expected blocked finding, got %+v", name, repInc)
			}
		})
	}

	// .env.example: skipped cleanly by default (scanned_files == 0);
	// when exclude_paths is cleared, skipped when --include-tests=false and caught when --include-tests=true.
	t.Run(".env.example", func(t *testing.T) {
		dir := t.TempDir()
		writeQAFile(t, filepath.Join(dir, ".env.example"), "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")

		stdout, stderr, code := runCLI(t, dir, "scan", "-f", "json", ".env.example")
		if code != 0 {
			t.Fatalf("expected exit 0 for .env.example default, got %d (stderr=%s)", code, stderr)
		}
		rep := parseQAJSON(t, stdout)
		if rep.ScannedFiles != 0 || rep.Status != "clean" {
			t.Errorf("expected scanned_files=0 clean for .env.example, got %+v", rep)
		}

		// With exclude_paths cleared, IsTestFilePath still skips when --include-tests=false,
		// and catches when --include-tests=true.
		cfgPath := filepath.Join(dir, ".crenox.yaml")
		writeQAFile(t, cfgPath, "exclude_paths: []\n")

		stdoutNoInc, _, codeNoInc := runCLI(t, dir, "scan", "-c", cfgPath, "-f", "json", ".env.example")
		if codeNoInc != 0 {
			t.Fatalf("expected exit 0 when --include-tests=false even with exclude_paths=[], got %d", codeNoInc)
		}
		if repNoInc := parseQAJSON(t, stdoutNoInc); repNoInc.ScannedFiles != 0 {
			t.Errorf("expected scanned_files=0 for .env.example without --include-tests, got %+v", repNoInc)
		}

		stdoutInc, stderrInc, codeInc := runCLI(t, dir, "scan", "-c", cfgPath, "--include-tests", "-f", "json", ".env.example")
		if codeInc != 1 {
			t.Fatalf("expected exit 1 for .env.example with --include-tests, got %d (stderr=%s)", codeInc, stderrInc)
		}
		repInc := parseQAJSON(t, stdoutInc)
		if repInc.Status != "blocked" || len(repInc.Findings) == 0 {
			t.Errorf("expected blocked finding for .env.example with --include-tests, got %+v", repInc)
		}
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// CLI / Git / Hardening E2E tests
// ──────────────────────────────────────────────────────────────────────────────

func TestFreshQA_CLI_AncestorBuildDir_And_SingleFileRelativePath(t *testing.T) {
	base := t.TempDir()
	// Repo located under an ancestor directory literally named "build"
	repo := filepath.Join(base, "build", "myrepo")
	writeQAFile(t, filepath.Join(repo, "src", "app.go"), "package main\nvar k = \"AKIAIOSFODNN7EXAMPLE\"\n")
	writeQAFile(t, filepath.Join(repo, "tests", "app_test_helper.go"), "package tests\nvar tk = \"AKIAIOSFODNN7EXAMPLE\"\n")

	// 1. `crenox scan -r` inside <tmp>/build/myrepo must scan files instead of skipping the whole repo.
	stdout, stderr, code := runCLI(t, repo, "scan", "-r", "-f", "json", ".")
	if code != 1 {
		t.Fatalf("expected exit 1 scanning inside ancestor 'build' dir, got %d (stderr=%s, stdout=%s)", code, stderr, stdout)
	}
	rep := parseQAJSON(t, stdout)
	if rep.ScannedFiles != 1 || len(rep.Findings) != 1 || rep.Findings[0].FilePath != filepath.ToSlash(filepath.Join("src", "app.go")) && rep.Findings[0].FilePath != filepath.Join("src", "app.go") {
		t.Errorf("expected only src/app.go scanned and caught (tests/ skipped), got %+v", rep)
	}

	// 2. Single file scan preserves relative path context (tests/... vs src/...).
	stdoutTest, _, codeTest := runCLI(t, repo, "scan", "-f", "json", filepath.Join("tests", "app_test_helper.go"))
	if codeTest != 0 {
		t.Errorf("expected single file scan of tests/app_test_helper.go to preserve tests/ context and skip (exit 0), got %d\n%s", codeTest, stdoutTest)
	}
	if repTest := parseQAJSON(t, stdoutTest); repTest.ScannedFiles != 0 {
		t.Errorf("expected scanned_files=0 for tests/app_test_helper.go, got %+v", repTest)
	}

	stdoutSrc, _, codeSrc := runCLI(t, repo, "scan", "-f", "json", filepath.Join("src", "app.go"))
	if codeSrc != 1 {
		t.Errorf("expected single file scan of src/app.go to block (exit 1), got %d", codeSrc)
	}
	if repSrc := parseQAJSON(t, stdoutSrc); len(repSrc.Findings) != 1 || !strings.Contains(repSrc.Findings[0].FilePath, "src") {
		t.Errorf("expected relative path containing 'src' preserved, got %+v", repSrc)
	}
}

func TestFreshQA_CLI_RunFromSubdir_BlocksAddedAndModifiedStagedSecrets(t *testing.T) {
	repo := t.TempDir()
	initTempGitRepo(t, repo)

	// Commit an initial clean file and create a subdirectory.
	writeQAFile(t, filepath.Join(repo, "existing.go"), "package main\nvar ok = true\n")
	subDir := filepath.Join(repo, "services", "api")
	writeQAFile(t, filepath.Join(subDir, "keep.txt"), "ok\n")
	runGitCmd(t, repo, "add", ".")
	runGitCmd(t, repo, "commit", "-m", "initial")

	// Stage a modified file (M) in root and a newly added file (A) in another dir.
	writeQAFile(t, filepath.Join(repo, "existing.go"), "package main\nvar ok = true\nvar m = \"AKIAIOSFODNN7EXAMPLE\"\n")
	writeQAFile(t, filepath.Join(repo, "added", "secret.py"), "password = \"SuperSecret123!\"\n")
	runGitCmd(t, repo, "add", "existing.go", "added/secret.py")

	// Invoke `crenox run` from subDir.
	_, stderr, code := runCLI(t, subDir, "run", "-f", "json")
	if code != 1 {
		t.Fatalf("expected crenox run from subdir to exit 1, got %d\nstderr:\n%s", code, stderr)
	}
	rep := parseQAJSON(t, stderr)
	if rep.Status != "blocked" || rep.ScannedFiles != 2 || len(rep.Findings) < 2 {
		t.Fatalf("expected both M and A staged files scanned and blocked, got %+v", rep)
	}
	files := map[string]bool{}
	for _, f := range rep.Findings {
		files[f.FilePath] = true
	}
	if !files["existing.go"] || !files["added/secret.py"] {
		t.Errorf("expected findings for existing.go (M) and added/secret.py (A), got %+v", rep.Findings)
	}
}

func TestFreshQA_CLI_RunAndHistory_PlusPlusLines(t *testing.T) {
	repo := t.TempDir()
	initTempGitRepo(t, repo)

	// Commit baseline file so modifying it produces unified diff lines starting with "+++".
	target := filepath.Join(repo, "lines.txt")
	writeQAFile(t, target, "baseline\n")
	runGitCmd(t, repo, "add", "lines.txt")
	runGitCmd(t, repo, "commit", "-m", "baseline")

	// Modify file adding lines starting with "++".
	payload := strings.Join([]string{
		"baseline",
		"++AKIAIOSFODNN7EXAMPLE",
		`++i; // ghp_REALTOKEN1234567890abcdef`,
		`++password = "SuperSecret123!"`,
	}, "\n") + "\n"
	writeQAFile(t, target, payload)
	runGitCmd(t, repo, "add", "lines.txt")

	// 1. `crenox run` on modified file (diff mode -> FilterAddedLines)
	_, runStderr, runCode := runCLI(t, repo, "run", "-f", "json")
	if runCode != 1 {
		t.Fatalf("crenox run on ++ lines expected exit 1, got %d\nstderr:\n%s", runCode, runStderr)
	}
	runRep := parseQAJSON(t, runStderr)
	if runRep.Status != "blocked" || len(runRep.Findings) < 2 {
		t.Errorf("crenox run expected >=2 findings on ++ lines (AWS + password), got %+v", runRep)
	}

	// Commit and verify `crenox scan --history` also catches them!
	runGitCmd(t, repo, "commit", "-m", "add plusplus secrets")
	histStdout, histStderr, histCode := runCLI(t, repo, "scan", "--history", "-f", "json", ".")
	if histCode != 1 {
		t.Fatalf("crenox scan --history on ++ lines expected exit 1, got %d\nstderr:\n%s\nstdout:\n%s", histCode, histStderr, histStdout)
	}
	histRep := parseQAJSON(t, histStdout)
	if histRep.Status != "blocked" || len(histRep.Findings) < 2 {
		t.Errorf("crenox scan --history expected >=2 findings on ++ lines, got %+v", histRep)
	}
}

func TestFreshQA_CLI_History_Npmrc_TestsDir_And_FailFastStatusBlocked(t *testing.T) {
	repo := t.TempDir()
	initTempGitRepo(t, repo)

	// Commit 1: .npmrc with auth secret
	writeQAFile(t, filepath.Join(repo, ".npmrc"), "_auth = YWRtaW46YWRtaW4=\n")
	// Commit 1 also includes tests/secret_fixture.go which must be skipped when --include-tests is false
	writeQAFile(t, filepath.Join(repo, "tests", "secret_fixture.go"), "package tests\nvar k = \"ghp_TESTONLYIGNORE1234567890123\"\n")
	runGitCmd(t, repo, "add", ".npmrc", "tests/secret_fixture.go")
	runGitCmd(t, repo, "commit", "-m", "commit 1")

	// Add more commits to ensure git log pipe handles --fail-fast without SIGPIPE scan_error.
	for i := 0; i < 10; i++ {
		f := filepath.Join(repo, "file_"+strconv.Itoa(i)+".txt")
		writeQAFile(t, f, strings.Repeat("clean history line\n", 100))
		runGitCmd(t, repo, "add", filepath.Base(f))
		runGitCmd(t, repo, "commit", "-m", "clean "+strconv.Itoa(i))
	}

	// 1. Default history scan: catches <commit>:.npmrc, skips <commit>:tests/secret_fixture.go.
	stdout, stderr, code := runCLI(t, repo, "scan", "--history", "-f", "json", ".")
	if code != 1 {
		t.Fatalf("history scan expected exit 1, got %d (stderr=%s)", code, stderr)
	}
	rep := parseQAJSON(t, stdout)
	if rep.Status != "blocked" {
		t.Fatalf("expected status blocked, got %q", rep.Status)
	}
	hasNpmrc := false
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.FilePath, ":.npmrc") {
			hasNpmrc = true
		}
		if strings.Contains(f.FilePath, "tests/secret_fixture.go") {
			t.Errorf("expected <commit>:tests/secret_fixture.go to be skipped, but found %+v", f)
		}
	}
	if !hasNpmrc {
		t.Errorf("expected <commit>:.npmrc finding, got %+v", rep.Findings)
	}

	// 2. --history --fail-fast must report status="blocked" (NOT "scan_error").
	ffStdout, ffStderr, ffCode := runCLI(t, repo, "scan", "--history", "--fail-fast", "-f", "json", ".")
	if ffCode != 1 {
		t.Fatalf("history --fail-fast expected exit 1, got %d (stderr=%s)", ffCode, ffStderr)
	}
	ffRep := parseQAJSON(t, ffStdout)
	if ffRep.Status != "blocked" || len(ffRep.Findings) == 0 {
		t.Errorf("expected status='blocked' (not scan_error) on --history --fail-fast, got %+v", ffRep)
	}
}

func TestFreshQA_CLI_GitLabSASTStdout_And_PlainZeroANSI(t *testing.T) {
	dir := t.TempDir()
	writeQAFile(t, filepath.Join(dir, "app.go"), "package main\nvar awsKey = \"AKIAIOSFODNN7EXAMPLE\"\n")

	// 1. -f gitlab-sast writes valid JSON to stdout.
	stdout, stderr, code := runCLI(t, dir, "scan", "-f", "gitlab-sast", "app.go")
	if code != 1 {
		t.Fatalf("gitlab-sast scan expected exit 1, got %d (stderr=%s)", code, stderr)
	}
	var gitlab map[string]any
	if err := json.Unmarshal([]byte(stdout), &gitlab); err != nil {
		t.Fatalf("expected valid GitLab SAST JSON on stdout, got error %v\nstdout:\n%s", err, stdout)
	}
	if gitlab["version"] != "15.0.0" {
		t.Errorf("expected GitLab SAST version 15.0.0, got %v", gitlab["version"])
	}
	vulns, ok := gitlab["vulnerabilities"].([]any)
	if !ok || len(vulns) == 0 {
		t.Errorf("expected non-empty vulnerabilities in GitLab SAST output, got %v", gitlab["vulnerabilities"])
	}

	// 2. -f plain emits zero ANSI codes.
	plainOut, plainErr, plainCode := runCLI(t, dir, "scan", "-f", "plain", "app.go")
	if plainCode != 1 {
		t.Fatalf("plain scan expected exit 1, got %d", plainCode)
	}
	combined := plainOut + plainErr
	if strings.Contains(combined, "\x1b[") {
		t.Errorf("expected zero ANSI escape codes in -f plain output, got:\n%s", combined)
	}
	if !strings.Contains(plainErr, "app.go") {
		t.Errorf("expected plain report on stderr mentioning app.go, got:\n%s", plainErr)
	}
}
