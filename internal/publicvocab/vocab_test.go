package publicvocab

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// maxScanBytes bounds one file: anything larger is not prose.
const maxScanBytes = 2 << 20

// TestNoGovernanceVocabulary guards this repository's public
// vocabulary. The repo is public: its prose — comments, tool
// descriptions, refusals, docs, scripts — must speak for itself and
// never lean on the project's internal decision record, so the
// governance words this test assembles by concatenation — and the
// first one's plural — are banned from every file git would publish,
// in both their contents and their paths: the tracked files plus the
// untracked ones git does not ignore (a new file is caught before it
// is ever committed; build output and local transcripts that
// .gitignore excludes are not prose). Outside a git checkout the
// whole tree below the go.mod directory is walked instead. Only
// files that cannot hold prose are skipped — paths missing from disk
// (tracked but deleted), non-regular files, go.sum (its base64
// digests could accidentally contain a token), and any file holding
// a NUL byte or larger than 2 MiB — while any other stat error (e.g.
// an unreadable parent directory) and every read error fail the test
// loudly. This file needs no exemption of its own — it never spells
// the banned words.
func TestNoGovernanceVocabulary(t *testing.T) {
	re := regexp.MustCompile(`(?i)\b(?:` + "ru" + `lings?|` + "ru" + `led)\b`)
	top, paths := filesToScan(t)
	for _, path := range paths {
		rel, err := filepath.Rel(top, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := scanFile(path, rel, re, t); err != nil {
			t.Fatal(err)
		}
	}
}

// filesToScan answers the repository root and the files git would
// publish, as absolute paths; outside a git checkout it falls back to
// every file below the go.mod directory the test runs in (skipping
// the .git and .worktrees trees).
func filesToScan(t *testing.T) (string, []string) {
	t.Helper()
	raw, err := gitOutput("rev-parse", "--show-toplevel")
	top := strings.TrimSpace(raw)
	if err == nil && top != "" {
		out, err := gitOutput("-C", top, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
		if err != nil {
			t.Fatalf("git ls-files in %s: %v", top, err)
		}
		var paths []string
		for _, rel := range strings.Split(out, "\x00") {
			if rel != "" {
				paths = append(paths, filepath.Join(top, rel))
			}
		}
		return top, paths
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("no go.mod found walking up from the working directory")
		}
		root = parent
	}
	var paths []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".worktrees" {
				return filepath.SkipDir
			}
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return root, paths
}

func gitOutput(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// scanFile reports every banned whole-word match in one file — in
// the path itself and, for prose files, in each line of its
// contents. Missing paths (tracked but deleted from disk) and files
// that are not prose (non-regular files, go.sum, NUL-bearing or
// oversized files) are skipped; any other stat error (e.g. an
// unreadable parent directory) and any read error is returned and
// fails the test loudly.
func scanFile(path, rel string, re *regexp.Regexp, t *testing.T) error {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // tracked-but-deleted-from-disk path
		}
		return err // permission/stat errors (e.g. unreadable parent dir) must fail loudly
	}
	if re.MatchString(rel) {
		t.Errorf("%s: path matches banned vocabulary", rel)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if filepath.Base(path) == "go.sum" || info.Size() > maxScanBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil
	}
	for i, line := range strings.Split(string(data), "\n") {
		if re.MatchString(line) {
			t.Errorf("%s:%d: %s", rel, i+1, strings.TrimSpace(line))
		}
	}
	return nil
}
