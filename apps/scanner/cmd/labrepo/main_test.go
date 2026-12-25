package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// anyTemplate is deliberately looser than templateRe: it finds every
// {{secret:...}} in the corpus, so a kind or seed templateRe cannot parse is
// caught here and not served to the lab as literal template text.
var anyTemplate = regexp.MustCompile(`\{\{\s*secret:[^}\s.]+\}\}`) // "{{secret:...}}" in prose is skipped

func TestEveryCorpusTemplateFills(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "test_corpus")
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil || !bytes.Contains(data, []byte("{{")) {
			return err
		}
		for _, m := range anyTemplate.FindAll(data, -1) {
			n++
			if !templateRe.Match(m) {
				t.Errorf("%s: %s is not a template materialize can parse", p, m)
			}
		}
		out, err := fill(data)
		if err != nil {
			t.Errorf("%s: %v", p, err)
		}
		if left := anyTemplate.Find(out); left != nil {
			t.Errorf("%s: %s left unfilled", p, left)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no templates found: the corpus path is wrong")
	}
}
