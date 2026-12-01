package scanner

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	crenoxcontext "github.com/crenoxhq/crenox/v2/internal/context"
	"github.com/crenoxhq/crenox/v2/internal/entropy"
	"github.com/crenoxhq/crenox/v2/internal/trie"
)

func TestSeverityWeight(t *testing.T) {
	cases := []struct {
		sev  string
		want int
	}{
		{"CRITICAL", 4},
		{"HIGH", 3},
		{"MEDIUM", 2},
		{"LOW", 1},
		{"UNKNOWN", 0},
		{"critical", 4},
	}
	for _, tc := range cases {
		if got := severityWeight(tc.sev); got != tc.want {
			t.Errorf("severityWeight(%q) = %d; want %d", tc.sev, got, tc.want)
		}
	}
}

func TestEntropySeverity(t *testing.T) {
	cases := []struct {
		entropy float64
		want    string
	}{
		{7.5, "CRITICAL"},
		{6.5, "HIGH"},
		{5.5, "MEDIUM"},
		{4.5, "LOW"},
	}
	for _, tc := range cases {
		if got := entropySeverity(tc.entropy); got != tc.want {
			t.Errorf("entropySeverity(%f) = %q; want %q", tc.entropy, got, tc.want)
		}
	}
}

func TestIsKnownSafeFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"test.gdnsuppress", true},
		{"test.snyk", true},
		{"test.dotsettings", true},
		{"doc.go", true},
		{"api.pb.go", true},
		{"api.pb.gw.go", true},
		{"api_pb2.py", true},
		{"api_pb2_grpc.py", true},
		{"zz_generated.go", true},
		{"cgmanifest.json", true},
		{".git-blame-ignore-revs", true},
		{"product.json", true},
		{".terraform.lock.hcl", true},
		{"normal.go", false},
	}
	for _, tc := range cases {
		if got := isKnownSafeFile(tc.path); got != tc.want {
			t.Errorf("isKnownSafeFile(%q) = %t; want %t", tc.path, got, tc.want)
		}
	}
}

func TestIsSourceCodeFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"main.go", true},
		{"main.rb", true},
		{"main.js", true},
		{"main.ts", true},
		{"main.jsx", true},
		{"main.tsx", true},
		{"main.py", true},
		{"main.java", true},
		{"main.scala", true},
		{"main.kt", true},
		{"main.c", true},
		{"main.cpp", true},
		{"main.h", true},
		{"main.cs", true},
		{"main.php", true},
		{"main.pl", true},
		{"main.sh", true},
		{"main.bash", true},
		{"main.zsh", true},
		{"main.txt", false},
	}
	for _, tc := range cases {
		if got := isSourceCodeFile(tc.path); got != tc.want {
			t.Errorf("isSourceCodeFile(%q) = %t; want %t", tc.path, got, tc.want)
		}
	}
}

func TestIsPureIdentifier(t *testing.T) {
	cases := []struct {
		s    string
		want bool
	}{
		{"ACAccountSID", true},
		{"SKStatusCode", true},
		{"SK_Status", false},
		{"SK-Status", false},
	}
	for _, tc := range cases {
		if got := isPureIdentifier(tc.s); got != tc.want {
			t.Errorf("isPureIdentifier(%q) = %t; want %t", tc.s, got, tc.want)
		}
	}
}

func TestIsPlausibleSecretToken(t *testing.T) {
	// Let's test URL schemes
	if isPlausibleSecretToken("https://google.com", "", "generic-key", 20) {
		t.Error("expected URL to be implausible")
	}
	// Check minLen
	if isPlausibleSecretToken("short", "", "generic-key", 20) {
		t.Error("expected short token to be implausible")
	}
	// Check parentheses
	if isPlausibleSecretToken("token()", "", "generic-key", 20) {
		t.Error("expected function call to be implausible")
	}
	// Check env references
	if isPlausibleSecretToken("config.PASSWORD", "", "generic-key", 20) {
		t.Error("expected config reference to be implausible")
	}
	// Check all-caps snake case
	if isPlausibleSecretToken("CALIBRATION_PROMPTS_FILE", "", "generic-key", 20) {
		t.Error("expected all caps constant to be implausible")
	}
	// Check common dummy passwords
	if isPlausibleSecretToken("password123", "", "generic-password", 8) {
		t.Error("expected dummy password to be implausible")
	}
}

func TestExtractRHS(t *testing.T) {
	cases := []struct {
		line []byte
		want []byte
		ok   bool
	}{
		{[]byte("key := \"value\""), []byte("\"value\""), true},
		{[]byte("key == \"value\""), nil, false},
		{[]byte("key = \"value\""), []byte("\"value\""), true},
		{[]byte("key: value"), []byte("value"), true},
	}
	for _, tc := range cases {
		got, ok := extractRHS(tc.line)
		if ok != tc.ok || !bytes.Equal(got, tc.want) {
			t.Errorf("extractRHS(%q) = (%q, %t); want (%q, %t)", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHasExcludedExtension(t *testing.T) {
	excluded := []string{".png", ".jpg", ".zip"}
	if !HasExcludedExtension("image.PNG", excluded) {
		t.Error("expected case-insensitive extension match")
	}
	if !HasExcludedExtension("/path/to/archive.zip", excluded) {
		t.Error("expected .zip to be excluded")
	}
	if HasExcludedExtension("main.go", excluded) {
		t.Error("did not expect .go to be excluded")
	}
}

func TestMatchesExcludePath(t *testing.T) {
	patterns := []string{
		"vendor/**",
		"node_modules/**",
		"dist/*",
		"*.lock",
	}

	cases := []struct {
		path string
		want bool
	}{
		{"vendor/github.com/pkg/errors/errors.go", true},
		{"src/node_modules/express/index.js", true},
		{"dist/crenox", true},
		{"yarn.lock", true},
		{"package.json", false},
		{"src/main.go", false},
	}

	for _, tc := range cases {
		if got := MatchesExcludePath(tc.path, patterns); got != tc.want {
			t.Errorf("MatchesExcludePath(%q) = %t; want %t", tc.path, got, tc.want)
		}
	}
}

func TestIsBinary(t *testing.T) {
	text := []byte("package main\n\nfunc main() {}\n")
	if IsBinary(text) {
		t.Error("expected text to not be identified as binary")
	}

	bin := []byte("GIF89a\x00\x01\x00\x01\x80\x00\x00")
	if !IsBinary(bin) {
		t.Error("expected null bytes to be identified as binary")
	}
}

func newTestScanner(opts ...func(*Options)) *Scanner {
	o := Options{
		EntropyThreshold: 4.5,
		MinSecretLength:  20,
	}
	for _, fn := range opts {
		fn(&o)
	}
	return New(trie.Build(trie.BuiltinSignatures), o)
}

type failingReader struct {
	data []byte
	err  error
	sent bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent && len(f.data) > 0 {
		f.sent = true
		n := copy(p, f.data)
		return n, nil
	}
	return 0, f.err
}

func TestScanReaderErr_Past64KB_AndLineFraming(t *testing.T) {
	s := newTestScanner()

	// Build a >100KB file with empty lines, split lines across 64KB, and secret past 64KB.
	fillerLine := strings.Repeat("a", 63) + "\n" // 64 bytes
	// 1200 lines * 64 bytes = 76,800 bytes (> 64KB)
	var sb strings.Builder
	for i := 0; i < 1200; i++ {
		sb.WriteString(fillerLine)
	}
	sb.WriteString("\n\n") // lines 1201, 1202 empty
	sb.WriteString(`api_token := "ghp_PAST64KBSECRET1234567890abcd"` + "\n")
	content := sb.String()

	// Also test small-chunk reader (n < len(buf)) via iotest.HalfReader.
	for name, r := range map[string]io.Reader{
		"bytes": strings.NewReader(content),
		"half":  iotest.HalfReader(strings.NewReader(content)),
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := s.ScanReaderErr("config.go", r)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
			}
			if findings[0].Line != 1203 {
				t.Errorf("expected line 1203, got %d", findings[0].Line)
			}
			if findings[0].Token != "ghp_PAST64KBSECRET1234567890abcd" {
				t.Errorf("unexpected token %q", findings[0].Token)
			}
		})
	}
}

func TestScanReaderErr_OversizedLineAndReadError(t *testing.T) {
	s := newTestScanner()

	// 1. Oversized line (>8192 bytes) followed immediately by a secret on line 2.
	oversized := strings.Repeat("x", 10000) + "\n" + `secret := "ghp_AFTEROVERSIZED1234567890abcd"`
	findings, err := s.ScanReaderErr("main.go", strings.NewReader(oversized))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 || findings[0].Line != 2 {
		t.Fatalf("expected 1 finding on line 2 after oversized line, got %+v", findings)
	}

	// 2. Oversized line split across reads (5KB + 5KB + \n + secret).
	r := iotest.DataErrReader(strings.NewReader(oversized))
	findings, err = s.ScanReaderErr("main.go", r)
	if err != nil {
		t.Fatalf("unexpected error with DataErrReader: %v", err)
	}
	if len(findings) != 1 || findings[0].Line != 2 {
		t.Fatalf("expected 1 finding on line 2 with DataErrReader, got %+v", findings)
	}

	// 3. Non-EOF read error must fail closed.
	wantErr := errors.New("disk I/O failure")
	_, err = s.ScanReaderErr("main.go", &failingReader{
		data: []byte(`secret := "ghp_PAST64KBSECRET1234567890abcd"` + "\n"),
		err:  wantErr,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}

func TestScanReaderErr_PEMFooterPast64KBAndInline(t *testing.T) {
	s := newTestScanner()

	// PEM BEGIN on line 1, >70KB of body, END footer past 64KB.
	var sb strings.Builder
	sb.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	bodyLine := strings.Repeat("A", 64) + "\n"
	for i := 0; i < 1100; i++ {
		sb.WriteString(bodyLine)
	}
	sb.WriteString("-----END RSA PRIVATE KEY-----\n")

	findings, err := s.ScanReaderErr("key.pem", strings.NewReader(sb.String()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hasPEM := false
	for _, f := range findings {
		if f.SignatureID == "rsa-private-key" || f.SignatureID == "pem-private-key" {
			hasPEM = true
		}
	}
	if !hasPEM {
		t.Errorf("expected PEM private key finding when END footer is past 64KB, got %+v", findings)
	}

	// Inline quoted PEM string.
	inlinePEM := `key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----"`
	findings = s.ScanContent("config.py", []byte(inlinePEM))
	hasInline := false
	for _, f := range findings {
		if f.SignatureID == "pkcs8-private-key" || f.SignatureID == "pem-private-key" {
			hasInline = true
		}
	}
	if !hasInline {
		t.Errorf("expected PEM private key finding for inline quoted PEM, got %+v", findings)
	}
}

func TestScanReaderErr_CommitPrefixStripping(t *testing.T) {
	s := newTestScanner()

	// 1. History .npmrc path must allow npm-auth-key while preserving Finding.FilePath.
	findings := s.ScanContent("5906dee:.npmrc", []byte("_auth = YWRtaW46YWRtaW4=\n"))
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for 5906dee:.npmrc, got %+v", findings)
	}
	if findings[0].FilePath != "5906dee:.npmrc" {
		t.Errorf("expected FilePath preserved as 5906dee:.npmrc, got %q", findings[0].FilePath)
	}

	// 2. History test file path must still be suppressed when IncludeTests=false.
	findings = s.ScanContent("5906dee:tests/a.go", []byte(`token := "ghp_REALTOKEN1234567890abcdef"`))
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for 5906dee:tests/a.go, got %+v", findings)
	}

	// 3. Windows drive letter must NOT be stripped.
	if got := crenoxcontext.StripCommitPrefix(`C:\Users\alice\tests\a.go`); got != `C:\Users\alice\tests\a.go` {
		t.Errorf("unexpectedly stripped Windows drive path: %q", got)
	}
}

func TestBug2_QuotedSpecialChars_JSON_SnakeCamel_Bearer(t *testing.T) {
	s := newTestScanner()

	cases := []struct {
		name         string
		file         string
		content      string
		wantToken    string
		wantSigPrefx string
	}{
		{
			name:         "15 special chars in quoted password",
			file:         "app.go",
			content:      `password := "Ab1!Cd2$Ef3(Gh4)*.:;<>[]{|}?&@ "`,
			wantToken:    `Ab1!Cd2$Ef3(Gh4)*.:;<>[]{|}?&@ `,
			wantSigPrefx: "generic-",
		},
		{
			name:         "leading dot and trailing bang preserved in quoted generic secret",
			file:         "config.json",
			content:      `{"password": ".Ab1Cd2Ef3Gh4Ij!"}`,
			wantToken:    `.Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "generic-",
		},
		{
			name:         "JSON quoted api_key",
			file:         "config.json",
			content:      `{"api_key": "Ab1Cd2Ef3Gh4Ij!"}`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "generic-api-key",
		},
		{
			name:         "escaped quotes in JSON password",
			file:         "config.json",
			content:      `{"password": "Ab1\"Cd2\\Ef3Gh4!"}`,
			wantToken:    `Ab1\"Cd2\\Ef3Gh4!`,
			wantSigPrefx: "generic-",
		},
		{
			name:         "snake_case db_password",
			file:         "app.py",
			content:      `db_password = "Ab1Cd2Ef3Gh4Ij!"`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "generic-",
		},
		{
			name:         "camelCase clientSecret",
			file:         "app.ts",
			content:      `const clientSecret = "Ab1Cd2Ef3Gh4Ij!";`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "generic-secret-key",
		},
		{
			name:         "snake_case auth_token",
			file:         "app.go",
			content:      `auth_token := "Ab1Cd2Ef3Gh4Ij!"`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "generic-",
		},
		{
			name:         "all-letter pass-key",
			file:         "app.go",
			content:      `pass := "CorrectHorseBatteryStaple"`,
			wantToken:    `CorrectHorseBatteryStaple`,
			wantSigPrefx: "generic-pass-key",
		},
		{
			name:         "all-letter pwd-key",
			file:         "app.go",
			content:      `pwd := "my-secret-passphrase-value"`,
			wantToken:    `my-secret-passphrase-value`,
			wantSigPrefx: "generic-pwd-key",
		},
		{
			name:         "unquoted Authorization Bearer with !",
			file:         "headers.txt",
			content:      `Authorization: Bearer Ab1Cd2Ef3Gh4Ij!`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "bearer-token",
		},
		{
			name:         "quoted Authorization Bearer with !",
			file:         "client.go",
			content:      `req.Header.Set("Authorization", "Bearer Ab1Cd2Ef3Gh4Ij!")`,
			wantToken:    `Ab1Cd2Ef3Gh4Ij!`,
			wantSigPrefx: "bearer-token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := s.ScanContent(tc.file, []byte(tc.content))
			if len(findings) == 0 {
				t.Fatalf("expected finding for %s, got 0", tc.name)
			}
			matched := false
			for _, f := range findings {
				if f.Token == tc.wantToken && strings.HasPrefix(f.SignatureID, tc.wantSigPrefx) {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("expected (sigPrefix=%s, token=%q), got %+v", tc.wantSigPrefx, tc.wantToken, findings)
			}
		})
	}
}

func TestBug3_NoSilentExclusions_AndIncludeTests(t *testing.T) {
	s := newTestScanner()

	nonExcludedPaths := []string{
		"README.md",
		"docs/guide.md",
		"notes.rst",
		"seed/init.sql",
		"testbed/app.go",
		"testimonial/app.go",
		"testament/app.go",
		"testflight/app.go",
		"mock_secret.env",
	}
	for _, p := range nonExcludedPaths {
		findings := s.ScanContent(p, []byte(`api_key = "ghp_REALTOKEN1234567890abcdef"`))
		if len(findings) == 0 {
			t.Errorf("expected finding in %q, got 0", p)
		}
	}

	// IncludeTests=true should scan test files.
	sWithTests := newTestScanner(func(o *Options) { o.IncludeTests = true })
	if findings := sWithTests.ScanContent("auth_test.go", []byte(`tok := "ghp_REALTOKEN1234567890abcdef"`)); len(findings) == 0 {
		t.Errorf("expected finding in auth_test.go when IncludeTests=true")
	}

	// Tier 2 entropy in config files when isAssignment is true.
	if findings := s.ScanContent("config.json", []byte(`{"x_custom": "9kLm2pQx7vR4zW8nB3cT6yH1jD5fG0sA9kLm2pQx7vR4zW8nB3cT6yH1jD5fG0sA"}`)); len(findings) == 0 {
		t.Errorf("expected Tier 2 entropy finding for assignment in config.json")
	}
}

func TestContextAndScannerHardening(t *testing.T) {
	s := newTestScanner()

	// 1. safeVariableWords boundary matching: no false negatives on substring overlaps.
	noFNCases := []string{
		`attestation_secret := "ghp_REALTOKEN1234567890abcdef"`,
		`latest_api_key := "ghp_REALTOKEN1234567890abcdef"`,
		`contest_token := "ghp_REALTOKEN1234567890abcdef"`,
		`demographics_key := "ghp_REALTOKEN1234567890abcdef"`,
		`datatable_token := "ghp_REALTOKEN1234567890abcdef"`,
		`provider_pwd := "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8KvM2nXpQrYsT"`,
		`signature_key := "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8KvM2nXpQrYsT"`,
	}
	for _, line := range noFNCases {
		if findings := s.ScanContent("prod.go", []byte(line)); len(findings) == 0 {
			t.Errorf("false negative on %q", line)
		}
	}

	// 2. #nosec / nolint must NOT suppress CRITICAL Tier 1 or non-comment string values.
	if findings := s.ScanContent("prod.go", []byte(`tok := "ghp_REALTOKEN1234567890abcdef" // #nosec G101`)); len(findings) == 0 {
		t.Errorf("#nosec must not suppress CRITICAL Tier 1 secret")
	}
	if findings := s.ScanContent("prod.go", []byte(`password := "nolint_Ab1Cd2Ef3Gh4!"`)); len(findings) == 0 {
		t.Errorf("nolint inside string literal must not suppress")
	}

	// 3. Check 10 ("if ") must not suppress CRITICAL Tier 1.
	if findings := s.ScanContent("prod.go", []byte(`if tok == "ghp_REALTOKEN1234567890abcdef" {`)); len(findings) == 0 {
		t.Errorf("if-statement must not suppress CRITICAL Tier 1 secret")
	}

	// 4. crenox:ignore supports --, ;, % and consecutive ignore lines.
	ignoreContent := strings.Join([]string{
		"-- crenox:ignore",
		"; crenox:ignore",
		`api := "ghp_IGNOREDBYSEMICOLON12345678"`,
		"% crenox:ignore",
		`api := "ghp_IGNOREDBYPERCENT1234567890"`,
		`api := "ghp_REALDETECTED1234567890abcd"`,
	}, "\n")
	findings := s.ScanContent("query.sql", []byte(ignoreContent))
	if len(findings) != 1 || findings[0].Token != "ghp_REALDETECTED1234567890abcd" {
		t.Errorf("expected only ghp_REALDETECTED1234567890abcd, got %+v", findings)
	}

	// 5. Base64 URL-safe decoding (RawURLEncoding) with isSource=false.
	rawB64 := base64.RawURLEncoding.EncodeToString([]byte(`password="Ab1?Cd2>Ef3!"`))
	if !strings.ContainsAny(rawB64, "-_") {
		t.Fatalf("expected URL-safe base64 chars in %q", rawB64)
	}
	if findings := s.ScanContent("main.go", []byte(`blob := "`+rawB64+`"`)); len(findings) == 0 {
		t.Errorf("expected base64 URL-safe decoded finding for %q", rawB64)
	}

	// 6. Allowlist glob matching across '/'.
	sAllow := newTestScanner(func(o *Options) {
		o.AllowlistPatterns = []string{"wJalr*EXAMPLEKEY"}
	})
	if findings := sAllow.ScanContent("cfg.go", []byte(`secret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`)); len(findings) != 0 {
		t.Errorf("expected glob allowlist with '/' to suppress finding, got %+v", findings)
	}

	// 7. BIP-39 gated on !DisableTrie.
	sNoTrie := newTestScanner(func(o *Options) { o.DisableTrie = true })
	if findings := sNoTrie.ScanContent("seed.txt", []byte("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")); len(findings) != 0 {
		t.Errorf("expected BIP-39 to be disabled when DisableTrie=true, got %+v", findings)
	}

	// 8. Entropy: // inside base64 or trailing comment, and 20+ mixed-case alpha secrets.
	hits := entropy.Analyze([]byte(`secret = "aBcDeFgHiJkLmNoPqRsTuVwX" // prod`), 4.5, 20)
	if len(hits) == 0 {
		t.Errorf("expected entropy hit for mixed-case 24-char alpha secret with trailing comment")
	}

	// 9. Trie Build does not mutate BuiltinSignatures and skips non-ASCII prefix cleanly.
	_ = trie.Build([]trie.Signature{{ID: "non-ascii", Prefix: "ééé", Severity: "LOW"}})
	for _, sig := range trie.BuiltinSignatures {
		if sig.IsAssignmentOrKeyword {
			t.Errorf("BuiltinSignatures[%q].IsAssignmentOrKeyword was mutated", sig.ID)
			break
		}
	}

	// 10. Markdown backticked rule labels and masked '****' tokens do not cause false positives.
	mdProse := "- lines containing `bearer ` or `authorization:` are scanned; also `AUTH_KEY`, `SECURE_AUTH_KEY`, `secret_key_base:`"
	if findings := s.ScanContent("README.md", []byte(mdProse)); len(findings) != 0 {
		t.Errorf("expected 0 findings for backticked Markdown rule names, got %+v", findings)
	}
	if findings := s.ScanContent("README.md", []byte(`token := "ghp_AB****************************cdef"`)); len(findings) != 0 {
		t.Errorf("expected 0 findings for **** redacted example token, got %+v", findings)
	}
}
