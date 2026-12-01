// Package git provides interoperability with the local git binary: listing
// staged files and retrieving their diff content as it will be committed.
package git

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// StagedFile represents a single file that has changes staged for commit.
type StagedFile struct {
	// Path is the repo-relative path of the file.
	Path string

	// Status is the single-letter git status code: A (added), M (modified),
	// D (deleted), R (renamed), C (copied), T (typechange), etc.
	Status string
}

// ListStagedFiles returns all files currently staged for the next commit.
// It runs `git diff --cached --name-status -z` and parses the output.
// Files with status "D" (deleted) are excluded — there is nothing to scan.
func ListStagedFiles() ([]StagedFile, error) {
	return ListStagedFilesInDir("")
}

// ListStagedFilesInDir runs `git diff --cached --name-status -z --diff-filter=ACMRT`
// inside dir (typically the repository root) so paths with spaces, quotes, or
// non-ASCII characters are returned verbatim without C-quoting corruption.
func ListStagedFilesInDir(dir string) ([]StagedFile, error) {
	out, err := runGitInDir(dir, "diff", "--cached", "--name-status", "-z", "--diff-filter=ACMRT")
	if err != nil {
		return nil, fmt.Errorf("git diff: %w", err)
	}

	return parseStagedFilesZ(out), nil
}

// GetStagedDiff returns the unified diff of staged changes for the given path.
// Only the added lines (lines beginning with '+') are returned, because those
// represent new content being introduced into the repository.
func GetStagedDiff(path string) ([]byte, error) {
	return GetStagedDiffInDir("", path)
}

// GetStagedDiffInDir returns added lines from the staged diff for path inside dir.
func GetStagedDiffInDir(dir, path string) ([]byte, error) {
	out, err := runGitInDir(dir, "diff", "--no-color", "--cached", "--", path)
	if err != nil {
		return nil, fmt.Errorf("git diff for %q: %w", path, err)
	}
	return FilterAddedLines(out), nil
}

// GetStagedContent returns the full staged blob content for a file.
// This is used for newly added files (status "A") where there is no base to
// diff against.
func GetStagedContent(path string) ([]byte, error) {
	return GetStagedContentInDir("", path)
}

// GetStagedContentInDir returns the full staged blob content for path inside dir.
func GetStagedContentInDir(dir, path string) ([]byte, error) {
	// Use :path notation to reference the staged (index) version.
	out, err := runGitInDir(dir, "show", ":"+path)
	if err != nil {
		return nil, fmt.Errorf("git show staged %q: %w", path, err)
	}
	return out, nil
}

// GetStagedBlobSizeInDir returns the byte size of the staged index blob for path
// inside dir via `git cat-file -s :<path>` without loading the blob into memory.
func GetStagedBlobSizeInDir(dir, path string) (int64, error) {
	out, err := runGitInDir(dir, "cat-file", "-s", ":"+path)
	if err != nil {
		return 0, fmt.Errorf("git cat-file -s %q: %w", path, err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid staged blob size for %q: %w", path, err)
	}
	return size, nil
}

// RepoRoot returns the absolute path to the top-level repository directory.
func RepoRoot() (string, error) {
	out, err := runGit("rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("git rev-parse: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// IsInsideWorkTree returns true when the current directory is inside a git repo.
func IsInsideWorkTree() bool {
	out, err := runGit("rev-parse", "--is-inside-work-tree")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "true"
}

// runGit executes git with the supplied arguments and returns stdout.
func runGit(args ...string) ([]byte, error) {
	return runGitInDir("", args...)
}

// runGitInDir executes git in dir (when non-empty) and returns stdout.
func runGitInDir(dir string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if exitErr, ok := err.(*exec.ExitError); ok {
			stderr = exitErr.Stderr
		}
		return nil, fmt.Errorf("%w — stderr: %s", err, string(stderr))
	}
	return out, nil
}

// parseStagedFilesZ parses NUL-delimited `git diff --cached --name-status -z` output.
// Normal entries are `STATUS\0PATH\0`; rename/copy entries are `STATUS\0SRC\0DST\0`.
func parseStagedFilesZ(raw []byte) []StagedFile {
	var files []StagedFile
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i < len(parts); {
		status := string(parts[i])
		if status == "" {
			i++
			continue
		}
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+2 >= len(parts) {
				break
			}
			dst := string(parts[i+2])
			files = append(files, StagedFile{
				Path:   dst,
				Status: status,
			})
			i += 3
			continue
		}
		if i+1 >= len(parts) {
			break
		}
		files = append(files, StagedFile{
			Path:   string(parts[i+1]),
			Status: status,
		})
		i += 2
	}
	return files
}

// parseStagedFiles splits the raw `git diff --name-status` output into
// StagedFile records.  Rename/copy entries have two paths separated by a tab;
// we take the destination path.
func parseStagedFiles(raw []byte) []StagedFile {
	var files []StagedFile
	lines := bytes.Split(raw, []byte("\n"))
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		// Format: STATUS\tPATH  or  STATUS\tSRC\tDST (for renames/copies)
		parts := bytes.SplitN(line, []byte("\t"), 3)
		if len(parts) < 2 {
			continue
		}
		status := string(bytes.TrimSpace(parts[0]))
		// For renames: R100\told\tnew — pick destination.
		path := string(bytes.TrimSpace(parts[len(parts)-1]))

		files = append(files, StagedFile{
			Path:   path,
			Status: status,
		})
	}
	return files
}

// FilterAddedLines extracts only the lines introduced by the diff (those
// starting with '+') excluding the diff header lines ('+++').
func FilterAddedLines(diff []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(diff) / 2)
	start := 0
	diffLen := len(diff)
	inHunk := false
	for start < diffLen {
		end := bytes.IndexByte(diff[start:], '\n')
		var line []byte
		if end == -1 {
			line = diff[start:]
			start = diffLen
		} else {
			line = diff[start : start+end]
			start += end + 1
		}
		if bytes.HasPrefix(line, []byte("diff --git ")) {
			inHunk = false
			continue
		}
		if bytes.HasPrefix(line, []byte("@@ ")) {
			inHunk = true
			continue
		}
		if inHunk {
			if len(line) > 0 && line[0] == '+' {
				// Strip the leading '+' so the scanner sees the raw content,
				// including lines whose content itself starts with "++".
				buf.Write(line[1:])
				buf.WriteByte('\n')
			}
			continue
		}
		if len(line) > 0 && line[0] == '+' && !bytes.HasPrefix(line, []byte("+++")) {
			// Strip the leading '+' so the scanner sees the raw content.
			buf.Write(line[1:])
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}
