package ignore

import (
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, root, name, data string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestPatterns(t *testing.T) {
	for _, tc := range []struct {
		d, pattern, p string
		want          bool
	}{
		{Git, "#comment", "comment", false}, {Git, "\\#hash", "#hash", true}, {Git, "\\!bang", "a/!bang", true},
		{Git, "abc   ", "abc", true}, {Git, "abc\\  ", "abc ", true}, {Git, "abc\\\\ ", "abc\\", true},
		{Git, "abc/", "abc", false}, {Git, "abc/", "a/abc/", true}, {Git, "abc/", "a/abc/f", true},
		{Git, "/abc", "a/abc", false}, {Git, "abc/d", "x/abc/d", false}, {Git, "abc/d", "abc/d", true},
		{Git, "a/**/b", "a/b", true}, {Git, "a/**/b", "a/c/d/b", true}, {Git, "a/**", "a", false}, {Git, "a/**", "a/c/d", true},
		{Git, "**/a", "a", true}, {Git, "a/*/b", "a/c/d/b", false}, {Git, "x?", "xy", true},
		{Git, "[a-c][!a-z][^0-9]", "a0a", true}, {Git, "[!a-z]", "b", false}, {Git, "[]a]", "]", true}, {Git, "[\\*]", "*", true},
		{Git, "dir/*\n!dir/file", "dir/file", false}, {Git, "dir\n!dir/file", "dir/file", true},
		{Docker, "./.env", "sub/.env", false}, {Docker, "/.env/", ".env", true}, {Docker, "**/.env", "sub/.env", true},
		{Docker, "**/.env", ".env", true}, {Docker, ".\n #foo ", "#foo", true}, {Docker, "tmp\n!tmp/keep", "tmp/keep", true},
		{Docker, "*.txt\n! keep.txt", "keep.txt", false}, {Docker, "foo**bar", "foo/a/bar", true},
		{Helm, "!foo", "foo", false}, {Helm, " !foo ", "d/!foo", true}, {Helm, "/foo", "d/foo", false},
		{Helm, "a/b", "a/b", true}, {Helm, "*.tgz", "charts/a.tgz", true}, {Helm, "a/", "a", false},
	} {
		e := Engine{Rules: map[string][]Rule{tc.d: Parse("rules", tc.pattern, tc.d)}}
		if got := e.Eval(tc.p, tc.d).Ignored; got != tc.want {
			t.Errorf("%s %q on %q = %v", tc.d, tc.pattern, tc.p, got)
		}
	}
	for _, s := range []string{"[", "[ab", "[a/]", "[a\\", "bad\\", "[z-a]", "!"} {
		if !Parse("rules", s, Git)[0].Malformed {
			t.Error(s)
		}
	}
}

func TestTrace(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".gitignore", "\ufeff# hello\r\n*.key\r\n")
	put(t, root, "sub/.gitignore", "!keep.key\nprivate/\n!private/file.key")
	r, err := Explain(root, "sub/private/file.key", Git)
	if err != nil || !r.Ignored || r.Parent != "sub/private" || len(r.Trace) != 4 || r.Source.Line != 2 || r.Source.File != "sub/.gitignore" || !r.Trace[2].Matched || r.Trace[2].PrunedByParent || !r.Trace[3].PrunedByParent || !r.Trace[3].Matched || !r.Trace[3].Negated {
		t.Fatal(r, err)
	}
	e, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{Git, NPM} {
		r, err = e.Explain("sub/keep.key", d)
		if err != nil || r.Ignored {
			t.Fatal(r, err)
		}
	}
	if _, err = e.Explain("sub", Git); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Explain("../file", Git); err == nil {
		t.Fatal("escaped root")
	}
	if _, err = e.Explain("file", "bad"); err == nil {
		t.Fatal("bad dialect")
	}
	put(t, root, "file", "")
	if _, err = e.Explain("file", Git); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(filepath.Join(root, "file")); err == nil {
		t.Fatal("file root")
	}
	if _, err = Explain(filepath.Join(root, "missing"), "a", Git); err == nil {
		t.Fatal("missing root")
	}
}

func TestNpm(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".gitignore", ".env")
	check := func(p string, want bool) {
		t.Helper()
		r, err := Explain(root, p, NPM)
		if err != nil || r.Ignored != want {
			t.Fatal(p, r, err)
		}
	}
	check(".env", true)
	put(t, root, ".npmignore", "")
	check(".env", false)
	put(t, root, ".npmignore", "dist")
	put(t, root, "package.json", `{"files":["./dist","*.js","!bad.js"],"main":"src/main.js"}`)
	for _, p := range []string{"dist/a/b", "index.js", "README.md", "LICENSE", "package.json", "src/main.js"} {
		check(p, false)
	}
	for _, p := range []string{"bad.js", ".env", "dist/node_modules/foo", "dist/.npmrc", "package-lock.json", "sub/index.js"} {
		check(p, true)
	}
	put(t, root, "package.json", "{")
	if _, err := Load(root); err == nil {
		t.Fatal("invalid manifest")
	}
	if err := os.Mkdir(filepath.Join(root, ".helmignore"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root); err == nil {
		t.Fatal("directory as ignore file")
	}
}

func TestManifestLinesAndDefaults(t *testing.T) {
	root := t.TempDir()
	put(t, root, "package.json", `{
 "name":"dist",
 "files":[
 "dist",
 "a.js"
 ]
}`)
	r, err := Explain(root, "dist/a", NPM)
	if err != nil || r.Ignored || r.Source.Line != 4 || len(r.Trace) != 2 || r.Trace[1].Line != 5 {
		t.Fatal(r, err)
	}
	r, err = Explain(root, "templates/.temp", Helm)
	if err != nil || !r.Ignored {
		t.Fatal(r, err)
	}
	put(t, root, ".gitignore", "[[:digit:]].txt\n[\\-].js\n")
	for _, p := range []string{"5.txt", "-.js"} {
		r, err = Explain(root, p, Git)
		if err != nil || !r.Ignored {
			t.Fatal(r, err)
		}
	}
	put(t, root, "package.json", `{"files":[]}`)
	r, err = Explain(root, "file.txt", NPM)
	if err != nil || !r.Ignored {
		t.Fatal(r, err)
	}
}
