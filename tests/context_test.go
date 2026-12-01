// Package tests contains unit and boundary tests for the Tier 3
// context-aware false-positive suppression engine.
package tests

import (
	"testing"

	crenoxcontext "github.com/crenoxhq/crenox/v2/internal/context"
)

// ──────────────────────────────────────────────────────────────────────────────
// True positives — Classify should return Real
// ──────────────────────────────────────────────────────────────────────────────

func TestClassify_RealSecret_ProductionFile(t *testing.T) {
	d := crenoxcontext.Classify("internal/auth/client.go", `token := "ghp_REALAPITOKEN1234567890abcdef"`, "ghp_REALAPITOKEN1234567890abcdef", "")
	if d != crenoxcontext.Real {
		t.Errorf("expected Real, got %s", d)
	}
}

func TestClassify_RealSecret_ConfigFile(t *testing.T) {
	d := crenoxcontext.Classify("config/production.yaml", `stripe_secret: sk_live_fake_key_for_testing_purposes`, "sk_live_fake_key_for_testing_purposes", "")
	if d != crenoxcontext.Real {
		t.Errorf("expected Real for production config, got %s", d)
	}
}

func TestClassify_RealSecret_EnvFile(t *testing.T) {
	d := crenoxcontext.Classify(".env", `OPENAI_TOKEN=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef`, "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", "")
	if d != crenoxcontext.Real {
		t.Errorf("expected Real for .env file, got %s", d)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// True negatives — Classify should suppress the finding
// ──────────────────────────────────────────────────────────────────────────────

func TestClassify_SafeComment_HashStyle(t *testing.T) {
	d := crenoxcontext.Classify("main.go", `  # token = "ghp_OLDTOKEN123456"`, "ghp_OLDTOKEN123456", "")
	if d != crenoxcontext.SafeComment {
		t.Errorf("expected SafeComment for hash-comment line, got %s", d)
	}
}

func TestClassify_SafeComment_SlashStyle(t *testing.T) {
	d := crenoxcontext.Classify("main.go", `  // apiKey = "sk_live_example"`, "sk_live_example", "")
	if d != crenoxcontext.SafeComment {
		t.Errorf("expected SafeComment for slash-comment line, got %s", d)
	}
}

func TestClassify_SafeTestFile_GoTest(t *testing.T) {
	d := crenoxcontext.Classify("auth/auth_test.go", `token := "ghp_TESTTOKEN123456789012345678"`, "ghp_TESTTOKEN123456789012345678", "")
	if d != crenoxcontext.SafeTestFile {
		t.Errorf("expected SafeTestFile for _test.go, got %s", d)
	}
}

func TestClassify_SafeTestFile_TestDirectory(t *testing.T) {
	d := crenoxcontext.Classify("tests/fixtures/creds.go", `key := "sk_live_TESTTOKEN1234567890"`, "sk_live_TESTTOKEN1234567890", "")
	if d != crenoxcontext.SafeTestFile {
		t.Errorf("expected SafeTestFile for tests/ directory, got %s", d)
	}
}

func TestClassify_SafeTestFile_SpecFile(t *testing.T) {
	d := crenoxcontext.Classify("spec/auth_spec.rb", `let(:token) { "xoxb-12345-67890-testvalue" }`, "xoxb-12345-67890-testvalue", "")
	if d != crenoxcontext.SafeTestFile {
		t.Errorf("expected SafeTestFile for _spec.rb, got %s", d)
	}
}

func TestClassify_SafeVariableName_Dummy(t *testing.T) {
	d := crenoxcontext.Classify("cmd/setup.go", `dummy_key = "ghp_DUMMYTOKEN123456789012"`, "ghp_DUMMYTOKEN123456789012", "")
	if d != crenoxcontext.SafeVariableName {
		t.Errorf("expected SafeVariableName for 'dummy_key', got %s", d)
	}
}

func TestClassify_SafeVariableName_Placeholder(t *testing.T) {
	// This file is in docs/ which triggers SafeTestFile — that is still valid
	// suppression. Accept any non-Real decision.
	d := crenoxcontext.Classify("docs/setup.go", `example_key = "xoxb-XXXXXXXXXX-YYYYYYY"`, "xoxb-XXXXXXXXXX-YYYYYYY", "")
	if d == crenoxcontext.Real {
		t.Errorf("expected suppression for docs/ file with example varname, got Real")
	}
}

func TestClassify_SafeVariableName_FakeToken(t *testing.T) {
	d := crenoxcontext.Classify("cmd/main.go", `fake_token := "sk_test_1234567890abcdefghij"`, "sk_test_1234567890abcdefghij", "")
	if d != crenoxcontext.SafeVariableName {
		t.Errorf("expected SafeVariableName for 'fake_token', got %s", d)
	}
}

func TestClassify_SafeVariableName_Mock(t *testing.T) {
	d := crenoxcontext.Classify("internal/client.go", `mock_api_key := "AKIAIOSFODNN7EXAMPLE"`, "AKIAIOSFODNN7EXAMPLE", "")
	if d != crenoxcontext.SafeVariableName {
		t.Errorf("expected SafeVariableName for 'mock_api_key', got %s", d)
	}
}

func TestClassify_SafePlaceholder_EnvVar(t *testing.T) {
	d := crenoxcontext.Classify("deploy.sh", `TOKEN=$MY_SECRET_TOKEN`, "$MY_SECRET_TOKEN", "")
	if d != crenoxcontext.SafePlaceholder {
		t.Errorf("expected SafePlaceholder for env var reference, got %s", d)
	}
}

func TestClassify_SafePlaceholder_BraceEnvVar(t *testing.T) {
	d := crenoxcontext.Classify("config.yaml", `token: "${SECRET_TOKEN}"`, "${SECRET_TOKEN}", "")
	if d != crenoxcontext.SafePlaceholder {
		t.Errorf("expected SafePlaceholder for brace env var, got %s", d)
	}
}

func TestClassify_SafeUUID(t *testing.T) {
	d := crenoxcontext.Classify("internal/service.go", `id := "550e8400-e29b-41d4-a716-446655440000"`, "550e8400-e29b-41d4-a716-446655440000", "")
	if d != crenoxcontext.SafeUUID {
		t.Errorf("expected SafeUUID for UUID pattern, got %s", d)
	}
}

func TestClassify_SafeReadme(t *testing.T) {
	d := crenoxcontext.Classify("README.md", `export GITHUB_TOKEN=ghp_YOURTOKENHERE`, "ghp_YOURTOKENHERE", "")
	// README.md is NOT blanket-excluded; placeholder tokens are suppressed via SafePlaceholder.
	if d != crenoxcontext.SafePlaceholder {
		t.Errorf("expected SafePlaceholder for placeholder token in README.md, got %s", d)
	}

	realCases := []struct {
		file  string
		line  string
		token string
		sigID string
	}{
		{"README.md", `AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"`, "AKIAIOSFODNN7EXAMPLE", "aws-access-key"},
		{"docs/setup.md", `stripe_key = "` + "sk_live_" + `51RealKeyExample1234567890abcd"`, "sk_live_" + "51RealKeyExample1234567890abcd", "stripe-live-secret"},
	}
	for _, tc := range realCases {
		if got := crenoxcontext.Classify(tc.file, tc.line, tc.token, tc.sigID); got != crenoxcontext.Real {
			t.Errorf("expected Real for real secret in %s, got %s", tc.file, got)
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// IsTestFilePath
// ──────────────────────────────────────────────────────────────────────────────

func TestIsTestFilePath_GoTest(t *testing.T) {
	if !crenoxcontext.IsTestFilePath("pkg/auth/auth_test.go") {
		t.Error("expected IsTestFilePath=true for *_test.go")
	}
}

func TestIsTestFilePath_TestsDir(t *testing.T) {
	if !crenoxcontext.IsTestFilePath("tests/unit/runner.go") {
		t.Error("expected IsTestFilePath=true for tests/ directory")
	}
}

func TestIsTestFilePath_ProductionFile(t *testing.T) {
	if crenoxcontext.IsTestFilePath("internal/auth/client.go") {
		t.Error("expected IsTestFilePath=false for production file")
	}
}

func TestIsTestFilePath_MarkdownDoc(t *testing.T) {
	if crenoxcontext.IsTestFilePath("docs/setup.md") {
		t.Error("expected IsTestFilePath=false for docs/setup.md")
	}
	if crenoxcontext.IsTestFilePath("README.md") {
		t.Error("expected IsTestFilePath=false for README.md")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Decision.String()
// ──────────────────────────────────────────────────────────────────────────────

func TestDecisionString(t *testing.T) {
	cases := []struct {
		d    crenoxcontext.Decision
		want string
	}{
		{crenoxcontext.Real, "real"},
		{crenoxcontext.SafeComment, "safe:comment"},
		{crenoxcontext.SafeTestFile, "safe:test-file"},
		{crenoxcontext.SafeVariableName, "safe:variable-name"},
		{crenoxcontext.SafePlaceholder, "safe:placeholder"},
		{crenoxcontext.SafeUUID, "safe:uuid"},
		{crenoxcontext.SafeVersionString, "safe:version"},
	}
	for _, tc := range cases {
		if got := tc.d.String(); got != tc.want {
			t.Errorf("Decision(%d).String() = %q; want %q", tc.d, got, tc.want)
		}
	}
}

func TestClassify_SafeComment_Nosec(t *testing.T) {
	d := crenoxcontext.Classify("main.go", `const authTokenHeader = "X-Auth-Token" //#nosec G101 -- This is a false positive`, "X-Auth-Token", "high-entropy")
	if d != crenoxcontext.SafeComment {
		t.Errorf("expected SafeComment for #nosec, got %s", d)
	}
}

func TestClassify_SafePlaceholder_FormatString(t *testing.T) {
	d := crenoxcontext.Classify("db.go", `dsn := fmt.Sprintf("postgres://%s:%s@%s", user, pass, host)`, "postgres://%s:%s@%s", "high-entropy")
	if d != crenoxcontext.SafePlaceholder {
		t.Errorf("expected SafePlaceholder for format string, got %s", d)
	}
}

func TestClassify_SafeVariableName_FakeTokens(t *testing.T) {
	d := crenoxcontext.Classify("auth.go", `token := "completely_fake_token_xxx"`, "completely_fake_token_xxx", "hex")
	if !crenoxcontext.IsSuppressed(d) {
		t.Errorf("expected completely_fake_token_xxx to be suppressed, got %s", d)
	}
}

func TestClassify_SafeVersionString_Geohash(t *testing.T) {
	d := crenoxcontext.Classify("geo.go", `my_secret := "0123456789bcdefghjkmnpqrstuvwxyz"`, "0123456789bcdefghjkmnpqrstuvwxyz", "hex")
	if d != crenoxcontext.SafeVersionString {
		t.Errorf("expected SafeVersionString for geohash base32, got %s", d)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Precision Enhancements — Zero False Negatives on valid key names and paths
// ──────────────────────────────────────────────────────────────────────────────

func TestClassify_VariableNames_NoFalseNegatives(t *testing.T) {
	validKeyLines := []struct {
		varName string
		line    string
		token   string
		sigID   string
	}{
		{"valid_api_key", `valid_api_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4", "high-entropy-hex"},
		{"paid_token", `paid_token := "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8KvM2nXpQrYsT"`, "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8KvM2nXpQrYsT", "high-entropy-base64"},
		{"guard_secret", `guard_secret := "a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90", "hex"},
		{"square_key", `square_key = "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8"`, "Yvk9pNXQJLzR3cW1mEqsTGbHuaOfidw8", "base64"},
		{"redirect_secret", `redirect_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90", "hex"},
	}

	for _, tc := range validKeyLines {
		d := crenoxcontext.Classify("app/service.go", tc.line, tc.token, tc.sigID)
		if d != crenoxcontext.Real {
			t.Errorf("expected Real for variable %q with secret, got %s", tc.varName, d)
		}
	}
}

func TestClassify_VariableNames_TrueNegatives(t *testing.T) {
	safeIdLines := []struct {
		varName string
		line    string
		token   string
		sigID   string
	}{
		{"client_uuid", `client_uuid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90", "high-entropy-hex"},
		{"user_id", `user_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90", "high-entropy-hex"},
		{"sha256_hash", `sha256_hash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", "high-entropy-hex"},
		{"file_checksum", `file_checksum = "a1b2c3d4e5f60718293a4b5c6d7e8f90"`, "a1b2c3d4e5f60718293a4b5c6d7e8f90", "hex"},
	}

	for _, tc := range safeIdLines {
		d := crenoxcontext.Classify("app/service.go", tc.line, tc.token, tc.sigID)
		if d != crenoxcontext.SafeVariableName {
			t.Errorf("expected SafeVariableName for %q, got %s", tc.varName, d)
		}
	}
}

func TestIsTestFilePath_NonTestDirectoriesWithTestSubstring(t *testing.T) {
	productionPaths := []string{
		"src/latest/auth.go",
		"pkg/attestation/keys.go",
		"services/speedtest/client.go",
		"app/protest/config.go",
		"internal/contest/winner.go",
		"pkg/fastest/algo.go",
	}

	for _, p := range productionPaths {
		if crenoxcontext.IsTestFilePath(p) {
			t.Errorf("expected IsTestFilePath=false for production path %q", p)
		}
	}
}

func TestClassifyWithPrev(t *testing.T) {
	prev := `#define HF_L3_FRAME_PLAN_SHA256 \`
	curr := `"b4422b629310b822c54f5c6e8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b"`
	tok := `b4422b629310b822c54f5c6e8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b`

	d := crenoxcontext.ClassifyWithPrev("driver/core.c", curr, prev, tok, "high-entropy-hex")
	if d != crenoxcontext.SafeVariableName {
		t.Errorf("expected SafeVariableName for multiline C macro SHA, got %s", d)
	}

	dReal := crenoxcontext.ClassifyWithPrev("driver/core.c", curr, prev, tok, "github-pat")
	if dReal != crenoxcontext.Real {
		t.Errorf("expected Real for pattern signature, got %s", dReal)
	}
}

func TestClassify_ContainerImageDigest_Suppressed(t *testing.T) {
	line := `image: "ghcr.io/crenoxhq/crenox@sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b3f7d5830f0f917e4f3a74313f4"`
	tok := "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b3f7d5830f0f917e4f3a74313f4"
	d := crenoxcontext.Classify("deploy/k8s.yaml", line, tok, "high-entropy-hex")
	if d != crenoxcontext.SafeVersionString {
		t.Errorf("expected SafeVersionString for container digest, got %s", d)
	}
}

func TestClassify_SVGPathData_Suppressed(t *testing.T) {
	line := `<path d="M12 34 L56 78 M90 12 L34 56 Z" fill="currentColor" />`
	tok := "M1234L5678M9012L3456Z"
	d := crenoxcontext.Classify("assets/icon.svg", line, tok, "high-entropy-base64")
	if d != crenoxcontext.SafePlaceholder {
		t.Errorf("expected SafePlaceholder for SVG path vector, got %s", d)
	}
}

func TestIsTestFilePath_SampleEnvFiles(t *testing.T) {
	sampleFiles := []string{
		".env.example",
		".env.sample",
		".env.template",
		"config/.example.env",
	}
	for _, sf := range sampleFiles {
		if !crenoxcontext.IsTestFilePath(sf) {
			t.Errorf("expected IsTestFilePath=true for sample env file %q", sf)
		}
	}
}

func TestClassify_SafeVariableName_TempPrefix(t *testing.T) {
	tests := []struct {
		line  string
		token string
	}{
		{`temp_secret := "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"`, "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"},
		{`tmp_token = "ghp_1234567890abcdef1234567890abcdef"`, "ghp_1234567890abcdef1234567890abcdef"},
	}
	for _, tc := range tests {
		d := crenoxcontext.Classify("service.go", tc.line, tc.token, "generic-token")
		if d != crenoxcontext.SafeVariableName {
			t.Errorf("expected SafeVariableName for line %q, got %s", tc.line, d)
		}
	}
}

func TestClassify_SelfAssignment_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		filePath string
		line     string
		token    string
		suppress bool
	}{
		{
			name:     "identical assignment",
			filePath: "auth/service.go",
			line:     `auth_token: "auth_token"`,
			token:    "auth_token",
			suppress: true,
		},
		{
			name:     "casing difference",
			filePath: "pkg/client.go",
			line:     `API_KEY = "api_key"`,
			token:    "api_key",
			suppress: true,
		},
		{
			name:     "suffix key match",
			filePath: "config/defaults.go",
			line:     `client_key = "client"`,
			token:    "client",
			suppress: true,
		},
		{
			name:     "suffix password match",
			filePath: "handlers/user.go",
			line:     `user_password = "user"`,
			token:    "user",
			suppress: true,
		},
		{
			name:     "genuine production token is Real",
			filePath: "auth/service.go",
			line:     `api_key := "ghp_1234567890abcdef1234567890abcdef"`,
			token:    "ghp_1234567890abcdef1234567890abcdef",
			suppress: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := crenoxcontext.Classify(tc.filePath, tc.line, tc.token, "generic-key")
			isSupp := crenoxcontext.IsSuppressed(d)
			if isSupp != tc.suppress {
				t.Errorf("[%s] expected suppressed=%v, got decision %s (suppressed=%v)", tc.name, tc.suppress, d, isSupp)
			}
		})
	}
}

func TestClassify_SchemaTypeAndValidation_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		token    string
		suppress bool
	}{
		{
			name:     "Laravel string cast",
			line:     `'private_key' => 'string'`,
			token:    "string",
			suppress: true,
		},
		{
			name:     "Laravel encrypted cast",
			line:     `'resend_api_key' => 'encrypted'`,
			token:    "encrypted",
			suppress: true,
		},
		{
			name:     "validation rule nullable string",
			line:     `'client_secret' => 'nullable|string'`,
			token:    "nullable|string",
			suppress: true,
		},
		{
			name:     "validation rule required string",
			line:     `'secret_token' => 'required|string'`,
			token:    "required|string",
			suppress: true,
		},
		{
			name:     "type boolean",
			line:     `'has_api_key' => 'boolean'`,
			token:    "boolean",
			suppress: true,
		},
		{
			name:     "genuine secret in cast array is Real",
			line:     `'api_key' => '` + "sk_live_" + `1234567890abcdef1234567890'`,
			token:    "sk_live_" + "1234567890abcdef1234567890",
			suppress: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := crenoxcontext.Classify("models/user.php", tc.line, tc.token, "generic-key")
			isSupp := crenoxcontext.IsSuppressed(d)
			if isSupp != tc.suppress {
				t.Errorf("[%s] expected suppressed=%v, got decision %s", tc.name, tc.suppress, d)
			}
		})
	}
}

func TestClassify_BearerPlaceholder_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		token    string
		suppress bool
	}{
		{
			name:     "explicit redacted tag",
			line:     `headers = {"Authorization": "Bearer <redacted>"}`,
			token:    "<redacted>",
			suppress: true,
		},
		{
			name:     "redacted word",
			line:     `'Authorization' => 'Bearer redacted'`,
			token:    "redacted",
			suppress: true,
		},
		{
			name:     "template variable self.token",
			line:     `req.headers["Authorization"] = f"Bearer {self.api_key}"`,
			token:    "{self.api_key}",
			suppress: true,
		},
		{
			name:     "shell template variable",
			line:     `curl -H "Authorization: Bearer ${API_TOKEN}" https://api.com`,
			token:    "${API_TOKEN}",
			suppress: true,
		},
		{
			name:     "real bearer token is Real",
			line:     `curl -H "Authorization: Bearer ghp_1234567890abcdef1234567890abcdef" https://api.com`,
			token:    "ghp_1234567890abcdef1234567890abcdef",
			suppress: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := crenoxcontext.Classify("client/api.py", tc.line, tc.token, "bearer-token")
			isSupp := crenoxcontext.IsSuppressed(d)
			if isSupp != tc.suppress {
				t.Errorf("[%s] expected suppressed=%v, got decision %s", tc.name, tc.suppress, d)
			}
		})
	}
}

func TestClassify_AllDigits_EntropySuppression(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		sigID    string
		suppress bool
	}{
		{
			name:     "16-digit non-sequential integer string",
			token:    "7381928472918274",
			sigID:    "high-entropy-base64",
			suppress: true,
		},
		{
			name:     "24-digit timestamp or account ID",
			token:    "948271849201948273819283",
			sigID:    "high-entropy-hex",
			suppress: true,
		},
		{
			name:     "random hex secret containing letters and digits is Real",
			token:    "4f8a9b2c3d1e70a5",
			sigID:    "high-entropy-hex",
			suppress: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line := `val := "` + tc.token + `"`
			d := crenoxcontext.Classify("service.go", line, tc.token, tc.sigID)
			isSupp := crenoxcontext.IsSuppressed(d)
			if isSupp != tc.suppress {
				t.Errorf("[%s] expected suppressed=%v, got decision %s", tc.name, tc.suppress, d)
			}
		})
	}
}

func TestStripCommitPrefix_And_NonTestPaths(t *testing.T) {
	if got := crenoxcontext.StripCommitPrefix("5906dee:.npmrc"); got != ".npmrc" {
		t.Errorf("StripCommitPrefix(5906dee:.npmrc) = %q; want .npmrc", got)
	}
	if got := crenoxcontext.StripCommitPrefix("0123456789abcdef0123456789abcdef01234567:src/app.go"); got != "src/app.go" {
		t.Errorf("StripCommitPrefix(40-char hash) = %q; want src/app.go", got)
	}
	if got := crenoxcontext.StripCommitPrefix(`C:\Users\alice\tests\a.go`); got != `C:\Users\alice\tests\a.go` {
		t.Errorf("StripCommitPrefix stripped Windows drive path: %q", got)
	}

	nonTestPaths := []string{
		"seed/config.go",
		"download/creds.env",
		"mock_secret.env",
		"testbed/config.go",
		"notes.rst",
		"messages.po",
		"checksums.sum",
	}
	for _, p := range nonTestPaths {
		if crenoxcontext.IsTestFilePath(p) {
			t.Errorf("expected IsTestFilePath(%q) = false", p)
		}
	}

	dDefault := crenoxcontext.ClassifyWithOptions("tests/auth_test.go", `tok := "AKIAIOSFODNN7EXAMPLE"`, "AKIAIOSFODNN7EXAMPLE", "aws-access-key", crenoxcontext.Options{IncludeTests: false})
	if dDefault != crenoxcontext.SafeTestFile {
		t.Errorf("expected SafeTestFile when IncludeTests=false, got %s", dDefault)
	}
	dInclude := crenoxcontext.ClassifyWithOptions("tests/auth_test.go", `tok := "AKIAIOSFODNN7EXAMPLE"`, "AKIAIOSFODNN7EXAMPLE", "aws-access-key", crenoxcontext.Options{IncludeTests: true})
	if dInclude != crenoxcontext.Real {
		t.Errorf("expected Real when IncludeTests=true, got %s", dInclude)
	}
}
