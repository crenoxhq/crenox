package git

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestParseStagedFiles(t *testing.T) {
	raw := []byte("M\tmodified_file.go\nA\tnew_file.txt\nR100\told_name.go\tnew_name.go\n")
	expected := []StagedFile{
		{Status: "M", Path: "modified_file.go"},
		{Status: "A", Path: "new_file.txt"},
		{Status: "R100", Path: "new_name.go"}, // Keeps the full status text
	}

	result := parseStagedFiles(raw)

	if len(result) != len(expected) {
		t.Fatalf("expected %d staged files, got %d", len(expected), len(result))
	}

	for i := range expected {
		if result[i].Status != expected[i].Status || result[i].Path != expected[i].Path {
			t.Errorf("expected %+v, got %+v", expected[i], result[i])
		}
	}
}

func TestFilterAddedLines(t *testing.T) {
	diff := []byte(`
diff --git a/test.go b/test.go
index 83db48f..1234567 100644
--- a/test.go
+++ b/test.go
@@ -1,3 +1,4 @@
 func main() {
-	fmt.Println("Old")
+	fmt.Println("New")
+	secret := "AKIAIOSFODNN7EXAMPLE"
 }
`)
	expected := []byte("\tfmt.Println(\"New\")\n\tsecret := \"AKIAIOSFODNN7EXAMPLE\"\n")

	result := FilterAddedLines(diff)
	if !bytes.Equal(result, expected) {
		t.Errorf("expected %q, got %q", string(expected), string(result))
	}
}

func TestGitCommands_InRepo(t *testing.T) {
	if !IsInsideWorkTree() {
		t.Skip("not running inside a git repository")
	}

	root, err := RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot failed: %v", err)
	}
	if root == "" {
		t.Fatal("expected non-empty RepoRoot")
	}

	staged, err := ListStagedFiles()
	if err != nil {
		t.Fatalf("ListStagedFiles failed: %v", err)
	}
	_ = staged
}

func TestParseStagedFilesZ(t *testing.T) {
	raw := []byte("M\x00file with spaces.go\x00A\x00dir/✓ \"quoted\".txt\x00R100\x00old name.go\x00new name.go\x00C095\x00src.txt\x00copy.txt\x00T\x00link_to_file\x00")
	expected := []StagedFile{
		{Status: "M", Path: "file with spaces.go"},
		{Status: "A", Path: "dir/✓ \"quoted\".txt"},
		{Status: "R100", Path: "new name.go"},
		{Status: "C095", Path: "copy.txt"},
		{Status: "T", Path: "link_to_file"},
	}

	got := parseStagedFilesZ(raw)
	if len(got) != len(expected) {
		t.Fatalf("expected %d staged files, got %d (%+v)", len(expected), len(got), got)
	}
	for i := range expected {
		if got[i] != expected[i] {
			t.Errorf("index %d: expected %+v, got %+v", i, expected[i], got[i])
		}
	}
}

func TestFilterAddedLines_PlusPlusContentInsideHunk(t *testing.T) {
	diff := []byte(`diff --git a/notes.txt b/notes.txt
index 83db48f..1234567 100644
--- a/notes.txt
+++ b/notes.txt
@@ -1,2 +1,4 @@
 existing
+++secret_token_AKIAIOSFODNN7EXAMPLE
+++ another added line
`)
	expected := []byte("++secret_token_AKIAIOSFODNN7EXAMPLE\n++ another added line\n")
	got := FilterAddedLines(diff)
	if !bytes.Equal(got, expected) {
		t.Errorf("expected %q, got %q", string(expected), string(got))
	}
}

func TestGitInDir_FromSubdirectory(t *testing.T) {
	tmpDir := t.TempDir()
	runGitCmd := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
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

	runGitCmd(tmpDir, "init", "-b", "main")
	runGitCmd(tmpDir, "config", "user.email", "test@example.com")
	runGitCmd(tmpDir, "config", "user.name", "Test")
	runGitCmd(tmpDir, "config", "core.hooksPath", "")

	subDir := filepath.Join(tmpDir, "sub", "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	targetFile := filepath.Join(tmpDir, "other dir", "file name.txt")
	if err := os.MkdirAll(filepath.Dir(targetFile), 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello staged world\n")
	if err := os.WriteFile(targetFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(tmpDir, "add", "other dir/file name.txt")

	// Simulate running from nested subdirectory while querying repo root.
	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(subDir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWd)

	root, err := RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot from subdir failed: %v", err)
	}

	staged, err := ListStagedFilesInDir(root)
	if err != nil {
		t.Fatalf("ListStagedFilesInDir failed: %v", err)
	}
	if len(staged) != 1 || staged[0].Path != "other dir/file name.txt" || staged[0].Status != "A" {
		t.Fatalf("unexpected staged files: %+v", staged)
	}

	size, err := GetStagedBlobSizeInDir(root, staged[0].Path)
	if err != nil {
		t.Fatalf("GetStagedBlobSizeInDir failed: %v", err)
	}
	if size != int64(len(payload)) {
		t.Errorf("expected blob size %d, got %d", len(payload), size)
	}

	gotContent, err := GetStagedContentInDir(root, staged[0].Path)
	if err != nil {
		t.Fatalf("GetStagedContentInDir failed: %v", err)
	}
	if !bytes.Equal(gotContent, payload) {
		t.Errorf("expected content %q, got %q", string(payload), string(gotContent))
	}
}
