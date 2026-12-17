package analyzer

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/omimibot/ignoreproof/internal/ignore"
)

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for n, s := range files {
		p := filepath.Join(root, n)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestAll(t *testing.T) {
	root := fixture(t, map[string]string{
		".gitignore": "# test\n.env \nprivate/\n!private/a\n*.key\nfoo.key\n*.key\n!nothing\n[open\nfoo/**\nfoo/a*\n*.js\n*.min.js\n/build/*\n!build/keep\n",
		".npmignore": "*.txt\n", ".helmignore": "!foo", "app.Dockerfile": "", "sub/.gitignore": "real*.log", "sub/real1.log": "", "sub/x/.npmignore": "tmp", ".git/hidden.key": "", "private/a": "", "private/.gitignore": "!a",
	})
	c := Config{}
	ff, err := Analyze(root, c)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Analyze(root, c)
	if err != nil || !reflect.DeepEqual(ff, again) {
		t.Fatal("unstable results", err)
	}
	seen := map[string]bool{}
	for _, f := range ff {
		if f.Line < 1 || f.File == "" || f.Witness == ".git/hidden.key" {
			t.Error(f)
		}
		seen[f.ID] = true
		if f.ID == "IGN-009" && f.Witness == "sub/real1.log" && f.File == "sub/.gitignore" {
			seen["nested"] = true
		}
	}
	for _, r := range Rules() {
		if !seen[r.ID] && r.ID != "IGN-003" {
			t.Error(r)
		}
	}
	if !seen["nested"] || !c.Fails(ff) {
		t.Error(ff)
	}
	c = Config{NoDiskWalk: true, IgnoreRules: []string{"IGN-001"}, FailOn: "none"}
	ff, err = Analyze(root, c)
	if err != nil || c.Fails(ff) {
		t.Fatal(err)
	}
	for _, f := range ff {
		if f.ID == "IGN-001" || f.ID == "IGN-009" {
			t.Fatal(f)
		}
	}
}

func TestDocker(t *testing.T) {
	root := fixture(t, map[string]string{".dockerignore": ".env\n*.pem\n**/*.pem\n*.key\n!sample.key\nnode_modules\nother", ".gitignore": "*.key\n.env\n*.pem", "package.json": `{"files":["dist"]}`, ".npmignore": ""})
	ff, err := Analyze(root, Config{})
	if err != nil {
		t.Fatal(err)
	}
	var traps []string
	for _, f := range ff {
		if f.ID == "IGN-003" {
			traps = append(traps, f.Witness)
		}
		if f.Dialect == "npm" || f.Witness == "sample.pem" {
			t.Fatal(f)
		}
	}
	if !reflect.DeepEqual(traps, []string{"subdir/.env", "subdir/sample.key", "subdir/node_modules"}) {
		t.Fatal(ff)
	}
}

func TestWitnesses(t *testing.T) {
	for s, w := range map[string][]string{
		"secrets/*.key": {"secrets/sample.key"}, "**/*.pem": {"a/sample.pem", "sample.pem"}, ".env.*": {".env.local"},
		"foo/": {"foo/sample"}, "[a-z]?[!a-z]": {"aa0"}, "\\!": {"!"}, "[": nil, "../bad": nil,
	} {
		r := ignore.Parse(".gitignore", s, "git")[0]
		if got := Witnesses(r); !reflect.DeepEqual(got, w) {
			t.Error(s, got)
		}
	}
}

func TestSafety(t *testing.T) {
	root := fixture(t, map[string]string{".gitignore": "*.key", ".dockerignore": ""})
	outside := fixture(t, map[string]string{"secret.key": ""})
	if _, err := Analyze(filepath.Join(root, "bad"), Config{}); err == nil {
		t.Fatal("missing root")
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	ff, err := Analyze(root, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range ff {
		if f.ID == "IGN-009" {
			t.Fatal(f)
		}
	}
}

func TestExceptionsAndNestedWitness(t *testing.T) {
	root := fixture(t, map[string]string{
		".gitignore":    "*.key\nprivate.txt\n!*.txt\ncache/\n!cache\n!*.missing\n",
		".dockerignore": "*.key",
	})
	ff, err := Analyze(root, Config{})
	if err != nil {
		t.Fatal(err)
	}
	var nested, noOp bool
	for _, f := range ff {
		if f.ID == "IGN-008" {
			if f.Line != 6 {
				t.Errorf("valid exception reported: %+v", f)
			}
			noOp = true
		}
		if f.ID == "IGN-001" && f.Witness == "subdir/sample.key" {
			nested = true
		}
	}
	if !nested || !noOp {
		t.Fatal(ff)
	}
}
