package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	root := t.TempDir()
	put := func(n, s string) {
		if err := os.WriteFile(filepath.Join(root, n), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(want int, pattern string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := Run(args, &out, &stderr); code != want || !strings.Contains(out.String(), pattern) {
			t.Fatalf("%v got %d, %s %s", args, code, out.String(), stderr.String())
		}
	}
	run(0, "0 findings", "check", root)
	put("Dockerfile", "")
	run(0, "IGN-005", "check", root)
	run(1, "IGN-005", "check", "--strict", root)
	put(".gitignore", "foo/\n!foo/bar")
	run(1, "IGN-001", "check", root, "--no-disk-walk")
	run(0, "schema_version", "check", "--format=json", root, "--fail-on", "none")
	run(0, "0 findings", "check", root, "--ignore-rule", "IGN-005,IGN-001", "--ignore-rule=IGN-002")
	run(0, "prunedByParent=true", "explain", "foo/bar", "--dir", root)
	run(0, "included", "explain", "--dir", root, "foo/bar", "--dialect", "docker")
	run(0, "IGN-010", "rules")
	run(0, Version, "--version")
	run(0, "Usage", "-h")
	run(0, "", "check", "--help")
	for _, args := range [][]string{nil, {"bogus"}, {"rules", "a"}, {"check", "--unknown"}, {"check", "--format", "bad"}, {"check", "--fail-on", "bad"}, {"check", "--ignore-rule", "bad"}, {"check", "a", "b"}, {"check", "--", "a", "b"}, {"explain"}, {"explain", "a", "--dialect", "bad"}, {"explain", "a", "--dir", filepath.Join(root, "bad")}, {"check", filepath.Join(root, "bad")}, {"check", root, "--output", root}} {
		run(2, "", args...)
	}
	dest := filepath.Join(root, "report")
	put("report", "old")
	run(1, "", "check", root, "--format", "sarif", "--output", dest)
	data, err := os.ReadFile(dest)
	if err != nil || !json.Valid(data) {
		t.Fatal(err, string(data))
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(dest, link); err == nil {
		run(2, "", "check", root, "--output", link)
	}
	run(2, "", "check", root, "--output", filepath.Join(root, "missing", "file"))
}

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, os.ErrClosed }
func TestOutputFailure(t *testing.T) {
	var errs bytes.Buffer
	if Run([]string{"rules"}, brokenOutput{}, &errs) != 2 || errs.Len() == 0 {
		t.Fatal(errs.String())
	}
}
