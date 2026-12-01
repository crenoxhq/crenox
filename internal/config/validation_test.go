package config

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestConfig_ValidatePrivate(t *testing.T) {
	// Valid configs
	c1 := &Config{EntropyThreshold: 4.5}
	if _, err := c1.validate(); err != nil {
		t.Errorf("unexpected validation error: %v", err)
	}

	// Invalid threshold < 0
	c2 := &Config{EntropyThreshold: -0.1}
	if _, err := c2.validate(); err == nil {
		t.Error("expected error for negative entropy threshold")
	}

	// Invalid threshold > 8
	c3 := &Config{EntropyThreshold: math.Log2(256) + 0.1}
	if _, err := c3.validate(); err == nil {
		t.Error("expected error for entropy threshold > 8")
	}

	// MinSecretLength < 1 adjustment
	c4 := &Config{EntropyThreshold: 4.5, MinSecretLength: 0}
	cfg4, err := c4.validate()
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if cfg4.MinSecretLength != 1 {
		t.Errorf("expected MinSecretLength to reset to 1, got %d", cfg4.MinSecretLength)
	}

	// MaxFileSizeBytes < 0 adjustment
	c5 := &Config{EntropyThreshold: 4.5, MaxFileSizeBytes: -1}
	cfg5, err := c5.validate()
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if cfg5.MaxFileSizeBytes != DefaultMaxFileSizeBytes {
		t.Errorf("expected MaxFileSizeBytes to reset to default, got %d", cfg5.MaxFileSizeBytes)
	}

	// Custom signature empty ID
	c6 := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "", Prefix: "abc"},
		},
	}
	if _, err := c6.validate(); err == nil {
		t.Error("expected error for empty custom signature ID")
	}

	// Custom signature empty prefix
	c7 := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "sig-1", Prefix: ""},
		},
	}
	if _, err := c7.validate(); err == nil {
		t.Error("expected error for empty custom signature prefix")
	}

	// Custom signature invalid regex
	c8 := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "sig-1", Prefix: "abc", Regex: "["},
		},
	}
	if _, err := c8.validate(); err == nil {
		t.Error("expected error for invalid custom signature regex")
	}

	// Custom signature invalid severity
	c9 := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "sig-1", Prefix: "abc", Severity: "CRIT"},
		},
	}
	if _, err := c9.validate(); err == nil {
		t.Error("expected error for invalid custom signature severity")
	}

	// Custom signature valid severity CRITICAL
	c10 := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "sig-1", Prefix: "abc", Severity: "CRITICAL"},
		},
	}
	if _, err := c10.validate(); err != nil {
		t.Errorf("unexpected error for CRITICAL severity: %v", err)
	}

	// NaN / Inf threshold rejected
	if _, err := (&Config{EntropyThreshold: math.NaN()}).validate(); err == nil {
		t.Error("expected error for NaN entropy threshold")
	}
	if _, err := (&Config{EntropyThreshold: math.Inf(1)}).validate(); err == nil {
		t.Error("expected error for +Inf entropy threshold")
	}

	// MaxFileSizeBytes == 0 resets to DefaultMaxFileSizeBytes
	cfgZero, err := (&Config{EntropyThreshold: 4.5, MaxFileSizeBytes: 0}).validate()
	if err != nil {
		t.Fatalf("unexpected validation error for zero MaxFileSizeBytes: %v", err)
	}
	if cfgZero.MaxFileSizeBytes != DefaultMaxFileSizeBytes {
		t.Errorf("expected MaxFileSizeBytes=0 to reset to %d, got %d", DefaultMaxFileSizeBytes, cfgZero.MaxFileSizeBytes)
	}

	// Invalid ExcludePaths glob rejected
	if _, err := (&Config{EntropyThreshold: 4.5, ExcludePaths: []string{"["}}).validate(); err == nil {
		t.Error("expected error for invalid ExcludePaths glob")
	}
	if _, err := (&Config{EntropyThreshold: 4.5, ExcludePaths: []string{""}}).validate(); err == nil {
		t.Error("expected error for empty ExcludePaths entry")
	}

	// Duplicate custom signature ID rejected
	cDup := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "dup-id", Prefix: "abc"},
			{ID: "dup-id", Prefix: "def"},
		},
	}
	if _, err := cDup.validate(); err == nil {
		t.Error("expected error for duplicate custom signature ID")
	}

	// Non-ASCII custom signature prefix rejected
	cNonASCII := &Config{
		EntropyThreshold: 4.5,
		CustomSignatures: []CustomSignature{
			{ID: "non-ascii", Prefix: "key_✓"},
		},
	}
	if _, err := cNonASCII.validate(); err == nil {
		t.Error("expected error for non-ASCII custom signature prefix")
	}
}

func TestFindConfigFile_WalksUpwardToGitBoundary(t *testing.T) {
	outerDir := t.TempDir()
	// Place a config outside the git repo that must NOT be picked up.
	if err := os.WriteFile(filepath.Join(outerDir, DefaultConfigFileName), []byte("entropy_threshold: 1.0\n"), 0644); err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(outerDir, "repo")
	subDir := filepath.Join(repoDir, "a", "b")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Without a config inside repoDir, walking up from subDir must stop at repoDir/.git
	// and NOT return outerDir/.crenox.yaml.
	if got := findConfigFile(subDir); got == filepath.Join(outerDir, DefaultConfigFileName) {
		t.Fatalf("findConfigFile escaped .git boundary and found %s", got)
	}

	// Now place .crenox.yaml in repoDir; walking up from subDir must find it.
	repoCfg := filepath.Join(repoDir, DefaultConfigFileName)
	if err := os.WriteFile(repoCfg, []byte("entropy_threshold: 3.3\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := findConfigFile(subDir); got != repoCfg {
		t.Fatalf("findConfigFile(%q) = %q; want %q", subDir, got, repoCfg)
	}
}
