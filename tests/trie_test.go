// Package tests contains exhaustive unit, boundary, and stress tests for
// the Crenox detection pipeline components.
package tests

import (
	"strings"
	"testing"
	"time"

	"github.com/crenoxhq/crenox/v2/internal/config"
	"github.com/crenoxhq/crenox/v2/internal/trie"
)

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

// buildDefaultAutomaton returns an automaton built from the production
// signature set.
func buildDefaultAutomaton() *trie.Automaton {
	return trie.Build(trie.BuiltinSignatures)
}

// search is a convenience wrapper.
func search(a *trie.Automaton, content string) []trie.Match {
	return a.Search([]byte(content), nil)
}

// ──────────────────────────────────────────────────────────────────────────────
// Unit tests — true positives
// ──────────────────────────────────────────────────────────────────────────────

func TestTrie_GithubPATClassic(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcd"`)
	assertAtLeastOneMatch(t, matches, "github-pat-classic")
}

func TestTrie_GithubPATFineGrained(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `export GITHUB_TOKEN=github_pat_11ABCDE_longrandombitshere`)
	assertAtLeastOneMatch(t, matches, "github-pat-fine")
}

func TestTrie_GitLabPAT(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `GITLAB_TOKEN=glpat-xXyYzZaAbBcC`)
	assertAtLeastOneMatch(t, matches, "gitlab-pat")
}

func TestTrie_AWSAccessKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`)
	assertAtLeastOneMatch(t, matches, "aws-access-key")
}

func TestTrie_AWSSTSKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `key: "ASIAIOSFODNN7EXAMPLE"`)
	assertAtLeastOneMatch(t, matches, "aws-sts")
}

func TestTrie_RSAPrivateKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...")
	assertAtLeastOneMatch(t, matches, "rsa-private-key")
}

func TestTrie_OpenSSHPrivateKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=")
	assertAtLeastOneMatch(t, matches, "openssh-private-key")
}

func TestTrie_OpenAIKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `openai_key = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"`)
	assertAtLeastOneMatch(t, matches, "openai-project-key")
}

func TestTrie_SlackBotToken(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `SLACK_BOT_TOKEN = "xoxb-12345-67890-abcdefghijklmnop"`)
	assertAtLeastOneMatch(t, matches, "slack-bot-token")
}

func TestTrie_StripeLiveKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `stripe.Key = "sk_live_fake_key_for_testing_purposes"`)
	assertAtLeastOneMatch(t, matches, "stripe-live-secret")
}

func TestTrie_HuggingFaceToken(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `HF_TOKEN=hf_ABCDEFGHIJKLMNOPQRSTUVWXYZabcd`)
	assertAtLeastOneMatch(t, matches, "huggingface-token")
}

func TestTrie_VaultToken(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `VAULT_TOKEN=hvs.CAESINmit8yOJGZNY2dnYjhsU`)
	assertAtLeastOneMatch(t, matches, "vault-token")
}

func TestTrie_PostgresDSN(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `DSN="postgresql://user:supersecret@localhost/mydb"`)
	assertAtLeastOneMatch(t, matches, "postgres-dsn")
}

func TestTrie_CaseInsensitive(t *testing.T) {
	a := buildDefaultAutomaton()
	// "GHP_" in uppercase — should still match because the trie is case-insensitive.
	matches := search(a, `TOKEN = "GHP_ABCDEFGHabcdefgh123456789012"`)
	assertAtLeastOneMatch(t, matches, "github-pat-classic")
}

func TestTrie_MultipleMatchesSameLine(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `x="ghp_abc123" and y="xoxb-12345-abc"`)
	if len(matches) < 2 {
		t.Errorf("expected at least 2 matches, got %d", len(matches))
	}
}

func TestTrie_MultipleMatchesMultipleLines(t *testing.T) {
	a := buildDefaultAutomaton()
	content := "line1=ghp_TOKEN123\nline2=xoxb-SLACKTOKEN\nline3=AKIAIOSFODNN7"
	matches := search(a, content)
	if len(matches) < 3 {
		t.Errorf("expected at least 3 matches across 3 lines, got %d", len(matches))
	}
}

func TestTrie_LineNumberTracking(t *testing.T) {
	a := buildDefaultAutomaton()
	content := "nothing here\ntoken=ghp_ABCDEFGH12345678\nmore stuff"
	matches := search(a, content)
	// Search no longer tracks line numbers (caller responsibility), so we
	// only verify the match is found.
	assertAtLeastOneMatch(t, matches, "github-pat-classic")
}

func TestTrie_AlibabaAccessKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `ALIBABA_KEY=LTAI5t7example123456789`)
	assertAtLeastOneMatch(t, matches, "alibaba-access-key")
}

func TestTrie_AzureStorageKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=dGhpcy1pcy1hLWZha2UtYXp1cmUtc3RvcmFnZS1rZXktZm9yLXRlc3RpbmctcHVycG9zZXMtb25seQ==;EndpointSuffix=core.windows.net`)
	assertAtLeastOneMatch(t, matches, "azure-storage-key")
}

func TestTrie_GrafanaCloudToken(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `GRAFANA_TOKEN=glc_eyJvIjoiMTIzNDUiLCJuIjoiYWRtaW4iLCJrIjoi`)
	assertAtLeastOneMatch(t, matches, "grafana-cloud-token")
}

func TestTrie_TerraformCloudToken(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `TFC_TOKEN=atlasv1.abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz12`)
	assertAtLeastOneMatch(t, matches, "terraform-cloud-token")
}

func TestTrie_InfracostAPIKey(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, `INFRACOST_API_KEY=ico_abcdefghijklmnopqrstuvwxyz1234`)
	assertAtLeastOneMatch(t, matches, "infracost-api-key")
}

func TestTrie_DeepSeekAPIKey(t *testing.T) {
	a := buildDefaultAutomaton()
	mockKey := strings.Join([]string{"sk", "0123456789abcdef0123456789abcdef"}, "-")
	matches := search(a, "key := \""+mockKey+"\"")
	assertAtLeastOneMatch(t, matches, "deepseek-api-key")
}

func TestTrie_OpenRouterAPIKey(t *testing.T) {
	a := buildDefaultAutomaton()
	mockKey := "sk-or-v1-" + strings.Repeat("a", 64)
	matches := search(a, `OPENROUTER_API_KEY="`+mockKey+`"`)
	assertAtLeastOneMatch(t, matches, "openrouter-api-key")

}
func TestTrie_PostmanAPIKey(t *testing.T) {
	tr := buildDefaultAutomaton()
	content := []byte("POSTMAN_API_KEY=PMAK-64b5f8c8d8b94876b6d51084-3c81e8b74c0b48a0a8e10b17b6200259")
	matches := search(tr, string(content))
	assertAtLeastOneMatch(t, matches, "postman-api-key")
}

func TestTrie_AgeSecretKey(t *testing.T) {
	a := buildDefaultAutomaton()
	mockKey := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)
	matches := search(a, "identity = \""+mockKey+"\"")
	assertAtLeastOneMatch(t, matches, "age-secret-key")

	// Also case-insensitive prefix match
	lowerKey := "age-secret-key-1" + strings.Repeat("q", 58)
	lowerMatches := search(a, "identity = \""+lowerKey+"\"")
	assertAtLeastOneMatch(t, lowerMatches, "age-secret-key")
}

func TestTrie_BuildWithCustom(t *testing.T) {
	customSigs := []config.CustomSignature{
		{
			ID:          "my-custom-token",
			Description: "Custom Company Token",
			Prefix:      "corp_token_",
			Severity:    "CRITICAL",
			Regex:       `^corp_token_[a-zA-Z0-9]{16}$`,
		},
	}
	a := trie.BuildWithCustom(customSigs)
	matches := search(a, `token = "corp_token_1234567890abcdef"`)
	assertAtLeastOneMatch(t, matches, "my-custom-token")
}

func TestTrie_BuildWithCustom_InvalidRegexNoPanic(t *testing.T) {
	customSigs := []config.CustomSignature{
		{
			ID:          "invalid-regex-sig",
			Description: "Invalid Regex Signature",
			Prefix:      "bad_token_",
			Severity:    "HIGH",
			Regex:       `[invalid-regex(`,
		},
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("BuildWithCustom panicked on invalid regex: %v", r)
		}
	}()
	a := trie.BuildWithCustom(customSigs)
	if a == nil {
		t.Fatal("expected non-nil automaton")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Unit tests — true negatives (should NOT trigger)
// ──────────────────────────────────────────────────────────────────────────────

func TestTrie_NoMatchOnCleanContent(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, "Hello, world! This is a normal commit message.")
	count := 0
	for _, m := range matches {
		if m.Sig.ID != "bip39-word" {
			count++
		}
	}
	if count != 0 {
		t.Errorf("expected 0 matches on clean content, got %d", count)
	}
}

func TestTrie_NoMatchOnEmptyContent(t *testing.T) {
	a := buildDefaultAutomaton()
	matches := search(a, "")
	if len(matches) != 0 {
		t.Errorf("expected 0 matches on empty content, got %d", len(matches))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Boundary tests
// ──────────────────────────────────────────────────────────────────────────────

func TestTrie_LargeInput(t *testing.T) {
	a := buildDefaultAutomaton()
	// 5 MB of random-looking text with one secret buried in the middle.
	chunk := strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz\n", 10000)
	content := chunk[:len(chunk)/2] + "ghp_SECRETTOKEN1234567890123456" + chunk[len(chunk)/2:]

	start := time.Now()
	matches := search(a, content)
	elapsed := time.Since(start)

	if len(matches) == 0 {
		t.Error("expected to find the secret in large input")
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("large-input scan too slow: %s (limit: 500ms)", elapsed)
	}
}

func TestTrie_BinaryLikeInput(t *testing.T) {
	a := buildDefaultAutomaton()
	// Binary-like content with embedded secret.
	buf := make([]byte, 4096)
	for i := range buf {
		buf[i] = byte(i % 256)
	}
	// Embed a pattern.
	copy(buf[2000:], []byte("ghp_TESTTOKEN1234567890"))
	matches := search(a, string(buf))
	if len(matches) == 0 {
		t.Error("should find secret even in byte-soup content")
	}
}

func TestTrie_PrefixAtEndOfInput(t *testing.T) {
	a := buildDefaultAutomaton()
	// Secret prefix at the very end of the buffer — no segfault.
	matches := search(a, "some padding ghp_")
	// A partial match at EOF — may or may not fire depending on completeness.
	// The important thing is no panic.
	_ = matches
}

// ──────────────────────────────────────────────────────────────────────────────
// Performance benchmark
// ──────────────────────────────────────────────────────────────────────────────

// BenchmarkAutomatonBuild measures how fast the automaton is constructed.
func BenchmarkAutomatonBuild(b *testing.B) {
	for i := 0; i < b.N; i++ {
		trie.Build(trie.BuiltinSignatures)
	}
}

// BenchmarkSearch measures scan throughput for a 100 KB clean file.
func BenchmarkSearch(b *testing.B) {
	a := buildDefaultAutomaton()
	content := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog.\n", 2500))
	buf := make([]trie.Match, 0, 32)
	b.SetBytes(int64(len(content)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = a.Search(content, buf)
	}
}

// BenchmarkSearchWithHit measures scan throughput when there is one match.
func BenchmarkSearchWithHit(b *testing.B) {
	a := buildDefaultAutomaton()
	base := strings.Repeat("normal code line here\n", 2500)
	content := []byte(base + "token=ghp_TESTTOKEN1234567890abcdef\n")
	buf := make([]trie.Match, 0, 32)
	b.SetBytes(int64(len(content)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = a.Search(content, buf)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Assertion helpers
// ──────────────────────────────────────────────────────────────────────────────

func assertAtLeastOneMatch(t *testing.T, matches []trie.Match, sigID string) {
	t.Helper()
	for _, m := range matches {
		if m.Sig.ID == sigID {
			return
		}
	}
	t.Errorf("expected match with signature ID %q but got %d matches: %v",
		sigID, len(matches), matchIDs(matches))
}

func matchIDs(matches []trie.Match) []string {
	ids := make([]string, len(matches))
	for i, m := range matches {
		ids[i] = m.Sig.ID
	}
	return ids
}

func TestTrie_BuildOverflowPanic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("expected panic for state space overflow (> 65535 nodes), but build did not panic")
		} else {
			errStr := r.(string)
			if !strings.Contains(errStr, "state space limit") {
				t.Errorf("expected state space limit panic, got: %v", r)
			}
		}
	}()

	// Build an automaton with a prefix that exceeds the uint16 state space limit (65535 nodes).
	// A single prefix of length 65536 will create 65536 nodes.
	sigs := []trie.Signature{
		{
			ID:       "overflow-test",
			Prefix:   strings.Repeat("a", 65536),
			Severity: "LOW",
		},
	}
	trie.Build(sigs)
}

func TestTrie_GitHubUserToServerToken(t *testing.T) {
	a := buildDefaultAutomaton()

	// Valid ghu_ tokens match trie
	validCases := []string{
		`token := "ghu_1234567890abcdef1234567890abcdef"`,
		`export GH_USER_TOKEN=ghu_ABCDEFGHIJKLMNOPQRST`, // exactly 20 chars
		`ghu_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890`,      // exactly 40 chars
	}
	for _, tc := range validCases {
		matches := search(a, tc)
		assertAtLeastOneMatch(t, matches, "github-user-to-server")
	}

	// Validator regex edge cases
	var ghuSig *trie.Signature
	for i := range trie.BuiltinSignatures {
		if trie.BuiltinSignatures[i].ID == "github-user-to-server" {
			ghuSig = &trie.BuiltinSignatures[i]
			break
		}
	}
	if ghuSig == nil || ghuSig.Validator == nil {
		t.Fatalf("github-user-to-server signature or validator not found")
	}

	// Valid token passes validator
	if !ghuSig.Validator.MatchString("ghu_1234567890abcdef1234567890abcdef") {
		t.Errorf("expected valid ghu_ token to match validator")
	}
	if !ghuSig.Validator.MatchString("ghu_ABCDEFGHIJKLMNOPQRST") { // 20 chars
		t.Errorf("expected 20-char ghu_ token to match validator")
	}
	if !ghuSig.Validator.MatchString("ghu_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890") { // 40 chars
		t.Errorf("expected 40-char ghu_ token to match validator")
	}

	// Invalid tokens fail validator
	invalidTokens := []string{
		"ghu_short", // < 20 chars
		"ghu_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890EXTRA123", // > 40 chars
		"ghu_with_special!chars123",                        // invalid char '!'
		"ghu_with_spaces in_token",                         // invalid spaces
	}
	for _, inv := range invalidTokens {
		if ghuSig.Validator.MatchString(inv) {
			t.Errorf("expected invalid token %q to fail validator, but matched", inv)
		}
	}
}

func TestTrie_GitHubAppInstallationToken_JWT(t *testing.T) {
	a := buildDefaultAutomaton()

	// Classic length (36-40 chars)
	matchesClassic := search(a, `app_token = "ghs_1234567890abcdef1234567890abcdef"`)
	assertAtLeastOneMatch(t, matchesClassic, "github-app-install")

	// Modern long JWT format token with underscores (250+ chars)
	jwtToken := "ghs_" + strings.Repeat("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_", 5) + "abcdef123456"
	matchesJWT := search(a, `GITHUB_APP_TOKEN="`+jwtToken+`"`)
	assertAtLeastOneMatch(t, matchesJWT, "github-app-install")
}

func TestTrie_GitHubFineGrainedPAT_Underscores(t *testing.T) {
	a := buildDefaultAutomaton()

	// Modern fine-grained PAT with internal underscores and 90+ characters
	finePAT := "github_pat_11ABCDE1234567890_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBBBB"
	matches := search(a, `pat := "`+finePAT+`"`)
	assertAtLeastOneMatch(t, matches, "github-pat-fine")
}

func TestTrie_GitHubEnvToken_Variants(t *testing.T) {
	a := buildDefaultAutomaton()

	cases := []struct {
		input string
		sigID string
	}{
		{`export GITHUB_TOKEN="ghu_1234567890abcdef1234567890abcdef"`, "github-env-token"},
		{`export GITHUB_TOKEN="ghp_1234567890abcdef1234567890abcdef"`, "github-env-token"},
		{`CI_GITHUB_TOKEN="ghu_1234567890abcdef1234567890abcdef"`, "github-env-token-suffix"},
		{`JEKYLL_GITHUB_TOKEN=0123456789abcdef0123456789abcdef01234567`, "github-env-token-suffix"}, // 40 hex
	}

	for _, tc := range cases {
		matches := search(a, tc.input)
		assertAtLeastOneMatch(t, matches, tc.sigID)
	}
}

func TestTrie_IsAssignmentOrKeyword_PrefixRuleGuards(t *testing.T) {
	sigs := trie.BuiltinSignatures
	for _, sig := range sigs {
		// Token prefix rules that have regex validators starting with their prefix
		// must NOT be treated as variable assignments or keywords
		if sig.ID == "github-user-to-server" || sig.ID == "github-pat-classic" || sig.ID == "age-secret-key" {
			if sig.IsAssignmentOrKeyword {
				t.Errorf("signature %q should have IsAssignmentOrKeyword=false, but was true", sig.ID)
			}
		}
	}
}

func TestTrie_BuildImmutability(t *testing.T) {
	// Record initial IsAssignmentOrKeyword states of BuiltinSignatures.
	before := make([]bool, len(trie.BuiltinSignatures))
	for i, sig := range trie.BuiltinSignatures {
		before[i] = sig.IsAssignmentOrKeyword
	}

	_ = trie.Build(trie.BuiltinSignatures)
	for i, sig := range trie.BuiltinSignatures {
		if sig.IsAssignmentOrKeyword != before[i] {
			t.Fatalf("trie.Build mutated BuiltinSignatures[%d] (%s).IsAssignmentOrKeyword from %v to %v",
				i, sig.ID, before[i], sig.IsAssignmentOrKeyword)
		}
	}

	// Custom slice with assignment-style prefix must also remain unmutated.
	custom := []trie.Signature{
		{ID: "custom-pw", Prefix: "password=", Severity: "HIGH"},
		{ID: "non-ascii", Prefix: "clé_secrète_", Severity: "LOW"},
	}
	a := trie.Build(custom)
	if custom[0].IsAssignmentOrKeyword {
		t.Errorf("trie.Build mutated caller slice element custom[0].IsAssignmentOrKeyword")
	}
	if matches := search(a, `password="Ab1Cd2Ef3Gh4!"`); len(matches) == 0 {
		t.Errorf("expected custom-pw match from built automaton")
	}
}

func TestTrie_VercelAndCloudflareToken(t *testing.T) {
	a := buildDefaultAutomaton()

	// Vercel token with lowercase characters matches trie and validator.
	vercelMatches := search(a, `VERCEL_TOKEN="vercel_aBcDeFgHiJkLmNoPqRsTuVwX"`)
	assertAtLeastOneMatch(t, vercelMatches, "vercel-token")

	// Cloudflare API token with lowercase characters matches trie and validator.
	cfMatches := search(a, `CF_API_TOKEN="CF_aBcDeFgHiJkLmNoPqRsTuVwX"`)
	assertAtLeastOneMatch(t, cfMatches, "cloudflare-api-token")

	var vercelSig, cfSig *trie.Signature
	for i := range trie.BuiltinSignatures {
		switch trie.BuiltinSignatures[i].ID {
		case "vercel-token":
			vercelSig = &trie.BuiltinSignatures[i]
		case "cloudflare-api-token":
			cfSig = &trie.BuiltinSignatures[i]
		}
	}
	if vercelSig == nil || vercelSig.Validator == nil {
		t.Fatal("vercel-token signature or validator not found")
	}
	if cfSig == nil || cfSig.Validator == nil {
		t.Fatal("cloudflare-api-token signature or validator not found")
	}

	// ALL_UPPERCASE identifiers must be rejected by validators.
	if vercelSig.Validator.MatchString("VERCEL_OUTPUT_DIR") {
		t.Error("expected ALL_UPPERCASE VERCEL_OUTPUT_DIR to fail vercel-token validator")
	}
	if vercelSig.Validator.MatchString("vercel_ALLCAPS123456") {
		// lowercase 'vercel_' prefix actually has lowercase in 'vercel_', wait: validator requires lowercase after vercel_!
		t.Error("expected vercel_ALLCAPS123456 (no lowercase after prefix) to fail vercel-token validator")
	}
	if !vercelSig.Validator.MatchString("vercel_aBc123XyZ4567890") {
		t.Error("expected valid vercel_ token to match validator")
	}

	if cfSig.Validator.MatchString("CF_FUNCTION_TABLE_PRESENT") {
		t.Error("expected ALL_UPPERCASE CF_FUNCTION_TABLE_PRESENT to fail cloudflare-api-token validator")
	}
	if !cfSig.Validator.MatchString("CF_aBc123XyZ4567890") {
		t.Error("expected valid CF_ token to match validator")
	}
}

func TestTrie_WooCommerceRESTKeys(t *testing.T) {
	a := buildDefaultAutomaton()

	validCK := "ck_0123456789abcdef0123456789abcdef01234567"
	validCS := "cs_0123456789ABCDEF0123456789abcdef01234567"

	ckMatches := search(a, `WC_KEY="`+validCK+`"`)
	assertAtLeastOneMatch(t, ckMatches, "woocommerce-consumer-key")

	csMatches := search(a, `WC_SECRET="`+validCS+`"`)
	assertAtLeastOneMatch(t, csMatches, "woocommerce-consumer-secret")

	var ckSig, csSig *trie.Signature
	for i := range trie.BuiltinSignatures {
		switch trie.BuiltinSignatures[i].ID {
		case "woocommerce-consumer-key":
			ckSig = &trie.BuiltinSignatures[i]
		case "woocommerce-consumer-secret":
			csSig = &trie.BuiltinSignatures[i]
		}
	}
	if ckSig == nil || ckSig.Validator == nil || ckSig.Severity != "HIGH" {
		t.Fatalf("woocommerce-consumer-key signature missing or misconfigured: %+v", ckSig)
	}
	if csSig == nil || csSig.Validator == nil || csSig.Severity != "CRITICAL" {
		t.Fatalf("woocommerce-consumer-secret signature missing or misconfigured: %+v", csSig)
	}

	if !ckSig.Validator.MatchString(validCK) || !ckSig.Validator.MatchString(strings.ToUpper(validCK)) {
		t.Errorf("expected valid ck_ tokens to pass validator")
	}
	if !csSig.Validator.MatchString(validCS) || !csSig.Validator.MatchString(strings.ToLower(validCS)) {
		t.Errorf("expected valid cs_ tokens to pass validator")
	}

	invalidTokens := []string{
		"ck_short123",
		"cs_short123",
		"ck_0123456789abcdef0123456789abcdef0123456",   // 39 hex
		"ck_0123456789abcdef0123456789abcdef012345678", // 41 hex
		"cs_0123456789abcdef0123456789abcdef0123456z",  // non-hex 'z'
	}
	for _, inv := range invalidTokens {
		if ckSig.Validator.MatchString(inv) || csSig.Validator.MatchString(inv) {
			t.Errorf("expected malformed WooCommerce token %q to fail validator", inv)
		}
	}
}
