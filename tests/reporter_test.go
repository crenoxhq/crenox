package tests

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/crenoxhq/crenox/v2/internal/reporter"
	"github.com/crenoxhq/crenox/v2/internal/scanner"
)

// Simple structures to unmarshal and validate SARIF output
type testSarifReport struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Rules   []struct {
					ID               string `json:"id"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func TestSARIFReporter(t *testing.T) {
	// 1. Verify ParseFormat
	if reporter.ParseFormat("sarif") != reporter.FormatSARIF {
		t.Fatalf("expected ParseFormat('sarif') to be FormatSARIF")
	}

	// 2. Mock findings
	mockFindings := []scanner.Finding{
		{
			FilePath:      "main.go",
			Line:          15,
			Severity:      "HIGH",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "slack-webhook",
			Description:   "Slack Webhook URL",
			Token:         "https://hooks.slack.com/services/T_MOCK_VAL/B_MOCK_VAL/MOCK_SECRET_XYZ",
		},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatSARIF)

	// Print summary
	rep.PrintSummary(mockFindings, 120*time.Millisecond, 5)

	// Validate JSON structure
	var report testSarifReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("failed to unmarshal SARIF report: %v", err)
	}

	if report.Version != "2.1.0" {
		t.Errorf("expected version 2.1.0, got %s", report.Version)
	}
	if len(report.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(report.Runs))
	}
	run := report.Runs[0]
	if run.Tool.Driver.Name != "Crenox" {
		t.Errorf("expected driver name Crenox, got %s", run.Tool.Driver.Name)
	}
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].ID != "slack-webhook" {
		t.Errorf("expected rule ID slack-webhook, got %+v", run.Tool.Driver.Rules)
	}
	if len(run.Results) != 1 || run.Results[0].RuleID != "slack-webhook" {
		t.Errorf("expected 1 result with rule ID slack-webhook")
	}
	res := run.Results[0]
	if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "main.go" {
		t.Errorf("expected location main.go, got %+v", res.Locations)
	}
	if res.Locations[0].PhysicalLocation.Region.StartLine != 15 {
		t.Errorf("expected line 15, got %d", res.Locations[0].PhysicalLocation.Region.StartLine)
	}
}

func TestJSONReporter(t *testing.T) {
	if reporter.ParseFormat("json") != reporter.FormatJSON {
		t.Fatalf("expected ParseFormat('json') to be FormatJSON")
	}

	mockFindings := []scanner.Finding{
		{
			FilePath:      "config.json",
			Line:          10,
			Severity:      "CRITICAL",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "aws-access-key",
			Description:   "AWS Access Key",
			Token:         "AKIAIOSFODNN7EXAMPLE",
		},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatJSON)
	rep.PrintSummary(mockFindings, 50*time.Millisecond, 1)

	var output map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &output); err != nil {
		t.Fatalf("failed to unmarshal JSON report: %v", err)
	}

	findingsRaw, ok := output["findings"].([]interface{})
	if !ok || len(findingsRaw) != 1 {
		t.Fatalf("expected 1 finding in JSON, got %v", output["findings"])
	}
	finding := findingsRaw[0].(map[string]interface{})
	if finding["file_path"] != "config.json" {
		t.Errorf("expected file config.json, got %v", finding["file_path"])
	}
}

func TestPlainReporter(t *testing.T) {
	if reporter.ParseFormat("plain") != reporter.FormatPlain {
		t.Fatalf("expected ParseFormat('plain') to be FormatPlain")
	}

	mockFindings := []scanner.Finding{
		{
			FilePath:      "README.md",
			Line:          5,
			Severity:      "LOW",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "test-key",
			Description:   "Test Key",
			Token:         "TEST1234",
		},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatPlain)
	rep.PrintFindings(mockFindings)

	outStr := buf.String()
	if !bytes.Contains(buf.Bytes(), []byte("README.md:5")) {
		t.Errorf("expected plain output to contain 'README.md:5', got %s", outStr)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Test Key")) {
		t.Errorf("expected plain output to contain 'Test Key'")
	}
}

func TestParseFormat_Default(t *testing.T) {
	if reporter.ParseFormat("unknown") != reporter.FormatPretty {
		t.Fatalf("expected unknown format to default to FormatPretty")
	}
	if reporter.ParseFormat("") != reporter.FormatPretty {
		t.Fatalf("expected empty format to default to FormatPretty")
	}
}

func TestGitLabSASTReporter(t *testing.T) {
	if reporter.ParseFormat("gitlab-sast") != reporter.FormatGitLabSAST {
		t.Fatalf("expected ParseFormat('gitlab-sast') to be FormatGitLabSAST")
	}
	if reporter.ParseFormat("sast") != reporter.FormatGitLabSAST {
		t.Fatalf("expected ParseFormat('sast') to be FormatGitLabSAST")
	}

	mockFindings := []scanner.Finding{
		{
			FilePath:      "server/main.go",
			Line:          42,
			Severity:      "CRITICAL",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "github-pat",
			Description:   "GitHub Personal Access Token",
			Token:         "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
		},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatGitLabSAST)
	rep.PrintSummary(mockFindings, 80*time.Millisecond, 3)

	var report map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("failed to unmarshal GitLab SAST JSON report: %v", err)
	}

	if report["version"] != "15.0.0" {
		t.Errorf("expected version 15.0.0, got %v", report["version"])
	}

	vulns, ok := report["vulnerabilities"].([]interface{})
	if !ok || len(vulns) != 1 {
		t.Fatalf("expected 1 vulnerability in GitLab SAST, got %v", report["vulnerabilities"])
	}

	vuln := vulns[0].(map[string]interface{})
	if vuln["category"] != "secret_detection" {
		t.Errorf("expected category secret_detection, got %v", vuln["category"])
	}
	if vuln["severity"] != "Critical" {
		t.Errorf("expected severity Critical, got %v", vuln["severity"])
	}

	loc := vuln["location"].(map[string]interface{})
	if loc["file"] != "server/main.go" || loc["start_line"] != float64(42) {
		t.Errorf("expected location server/main.go:42, got %+v", loc)
	}
}

func TestValidateFormat(t *testing.T) {
	tests := []struct {
		input   string
		wantFmt reporter.Format
		wantErr bool
	}{
		{"pretty", reporter.FormatPretty, false},
		{"", reporter.FormatPretty, false},
		{"json", reporter.FormatJSON, false},
		{"plain", reporter.FormatPlain, false},
		{"text", reporter.FormatPlain, false},
		{"sarif", reporter.FormatSARIF, false},
		{"gitlab", reporter.FormatGitLabSAST, false},
		{"gitlab-sast", reporter.FormatGitLabSAST, false},
		{"sast", reporter.FormatGitLabSAST, false},
		{"nope", reporter.FormatPretty, true},
		{"invalid", reporter.FormatPretty, true},
	}

	for _, tc := range tests {
		got, err := reporter.ValidateFormat(tc.input)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateFormat(%q) expected error, got nil", tc.input)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateFormat(%q) unexpected error: %v", tc.input, err)
		}
		if !tc.wantErr && got != tc.wantFmt {
			t.Errorf("ValidateFormat(%q) = %v; want %v", tc.input, got, tc.wantFmt)
		}
	}
}

func TestRedactLineContent(t *testing.T) {
	rawSecret := "AKIAIOSFODNN7EXAMPLE"
	rawLine := "AWS_ACCESS_KEY_ID=" + rawSecret
	redacted := reporter.RedactLineContent(rawLine, rawSecret)

	expected := "AWS_ACCESS_KEY_ID=AKIAIO**********MPLE"
	if redacted != expected {
		t.Errorf("RedactLineContent() = %q; want %q", redacted, expected)
	}
	if bytes.Contains([]byte(redacted), []byte(rawSecret)) {
		t.Errorf("RedactLineContent still contains raw secret: %s", redacted)
	}
}

func TestJSONReporter_RedactsSecret(t *testing.T) {
	rawSecret := "AKIAIOSFODNN7EXAMPLE"
	mockFindings := []scanner.Finding{
		{
			FilePath:      "config.env",
			Line:          1,
			Severity:      "CRITICAL",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "aws-access-key",
			Description:   "AWS Access Key",
			Token:         rawSecret,
			LineContent:   "AWS_ACCESS_KEY_ID=" + rawSecret,
		},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatJSON)
	rep.PrintSummary(mockFindings, 50*time.Millisecond, 1)

	output := buf.String()
	if bytes.Contains([]byte(output), []byte(rawSecret)) {
		t.Fatalf("JSON report leaked raw secret: %s", output)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
	findings := parsed["findings"].([]interface{})
	f0 := findings[0].(map[string]interface{})
	if f0["token"] != "AKIAIO**********MPLE" {
		t.Errorf("expected masked token in JSON, got %v", f0["token"])
	}
	if f0["line_snippet"] != "AWS_ACCESS_KEY_ID=AKIAIO**********MPLE" {
		t.Errorf("expected masked line_snippet in JSON, got %v", f0["line_snippet"])
	}
}

func TestPlainReporter_ZeroANSIAndIncomplete(t *testing.T) {
	mockFindings := []scanner.Finding{
		{
			FilePath:      "main.go",
			Line:          3,
			Severity:      "CRITICAL",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "aws-access-key",
			Description:   "AWS Access Key",
			Token:         "AKIAIOSFODNN7EXAMPLE",
			LineContent:   `k := "AKIAIOSFODNN7EXAMPLE"`,
		},
	}
	failed := []reporter.FailedFile{
		{Path: "unreadable.env", Err: bytes.ErrTooLarge},
	}

	buf := new(bytes.Buffer)
	rep := reporter.New(buf, reporter.FormatPlain)
	rep.PrintHeader()
	rep.PrintSkipped("vendor/a.go", "excluded path")
	rep.PrintFindings(mockFindings)
	rep.PrintSummary(mockFindings, 10*time.Millisecond, 1)
	rep.PrintClean(10*time.Millisecond, 0)
	rep.PrintIncomplete(failed, mockFindings, 10*time.Millisecond, 1)

	out := buf.String()
	if bytes.Contains(buf.Bytes(), []byte("\x1b[")) {
		t.Errorf("FormatPlain output contained ANSI escape sequence: %q", out)
	}
	if !bytes.Contains(buf.Bytes(), []byte("scan incomplete")) {
		t.Errorf("expected PrintIncomplete text in plain output, got %q", out)
	}
}

func TestReporters_PrintIncomplete_JSON_SARIF_GitLab(t *testing.T) {
	failed := []reporter.FailedFile{
		{Path: "secret.env", Err: bytes.ErrTooLarge},
	}
	mockFindings := []scanner.Finding{
		{
			FilePath:      "app.go",
			Line:          7,
			Severity:      "HIGH",
			DetectionTier: scanner.TierTrie,
			SignatureID:   "github-pat-classic",
			Description:   "GitHub PAT",
			Token:         "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
			LineContent:   `tok := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"`,
		},
	}

	// JSON
	var jsonBuf bytes.Buffer
	reporter.New(&jsonBuf, reporter.FormatJSON).PrintIncomplete(failed, mockFindings, 20*time.Millisecond, 1)
	var jsonOut map[string]interface{}
	if err := json.Unmarshal(jsonBuf.Bytes(), &jsonOut); err != nil {
		t.Fatalf("JSON PrintIncomplete invalid JSON: %v", err)
	}
	if jsonOut["status"] != "scan_error" {
		t.Errorf("expected status scan_error, got %v", jsonOut["status"])
	}

	// SARIF
	var sarifBuf bytes.Buffer
	reporter.New(&sarifBuf, reporter.FormatSARIF).PrintIncomplete(failed, mockFindings, 20*time.Millisecond, 1)
	var sarifOut map[string]interface{}
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarifOut); err != nil {
		t.Fatalf("SARIF PrintIncomplete invalid JSON: %v", err)
	}
	runs := sarifOut["runs"].([]interface{})
	run0 := runs[0].(map[string]interface{})
	invs := run0["invocations"].([]interface{})
	inv0 := invs[0].(map[string]interface{})
	if inv0["executionSuccessful"] != false {
		t.Errorf("expected SARIF executionSuccessful=false, got %v", inv0["executionSuccessful"])
	}

	// GitLab SAST
	var gitlabBuf bytes.Buffer
	reporter.New(&gitlabBuf, reporter.FormatGitLabSAST).PrintIncomplete(failed, mockFindings, 20*time.Millisecond, 1)
	var gitlabOut map[string]interface{}
	if err := json.Unmarshal(gitlabBuf.Bytes(), &gitlabOut); err != nil {
		t.Fatalf("GitLab PrintIncomplete invalid JSON: %v", err)
	}
	scanMeta := gitlabOut["scan"].(map[string]interface{})
	if scanMeta["status"] != "failed" {
		t.Errorf("expected GitLab scan.status='failed', got %v", scanMeta["status"])
	}
}
