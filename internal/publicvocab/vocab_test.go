// Package publicvocab holds the repository-wide vocabulary guard.
package publicvocab

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestNoGovernanceVocabulary guards this repository's public
// vocabulary. The repo is public: its prose — comments, tool
// descriptions, refusals, docs, scripts — must speak for itself and
// never lean on the project's internal decision record, so the
// governance words it assembles by concatenation — and the first
// one's plural — are banned from every tracked text file and this
// test walks the whole tree to keep it that way. Exemptions: this
// guard file itself (it builds the banned tokens by concatenation),
// go.sum (its base64 digests could accidentally contain a token),
// anything that is not a regular file (symlinks and special files
// are not tracked prose), and any file holding a NUL byte or larger
// than 2 MiB (not prose).
func TestNoGovernanceVocabulary(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller could not locate this test's source file")
	}
	guardPath := filepath.Clean(thisFile)
	root := filepath.Dir(guardPath)
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatalf("no go.mod found walking up from %s", guardPath)
		}
		root = parent
	}
	re := regexp.MustCompile(`(?i)\b(?:` + "ru" + `lings?|` + "ru" + `led)\b`)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".worktrees" {
				return filepath.SkipDir
			}
			return nil
		}
		if path == guardPath || d.Name() == "go.sum" {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks and special files are not tracked prose
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > 2<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return nil // binary-looking content, not prose
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			if re.MatchString(line) {
				t.Errorf("%s:%d: %s", rel, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
