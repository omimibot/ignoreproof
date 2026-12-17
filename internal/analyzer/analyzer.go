// Package analyzer checks ignore policies and verifies concrete counterexamples.
package analyzer

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/omimibot/ignoreproof/internal/ignore"
)

type Rule struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

func Rules() []Rule {
	return []Rule{
		{"IGN-001", "critical", "Git-ignored path included in a distribution context"},
		{"IGN-002", "high", "Negation blocked by an ignored parent"},
		{"IGN-003", "high", "Root-only Docker pattern exposes nested paths"},
		{"IGN-004", "high", "npm ignore file replaces Git exclusions"},
		{"IGN-005", "medium", "Dockerfile without a .dockerignore"},
		{"IGN-006", "medium", "Redundant ignore rule"},
		{"IGN-007", "medium", "Trailing space changes Git matching"},
		{"IGN-008", "medium", "Malformed glob or ineffective negation"},
		{"IGN-009", "high", "Git-ignored workspace file included in a distribution context"},
		{"IGN-010", "medium", "Helm interprets a leading ! literally"},
	}
}

type Config struct {
	NoDiskWalk  bool
	IgnoreRules []string
	FailOn      string
}

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Dialect  string `json:"dialect"`
	Witness  string `json:"witness,omitempty"`
	Message  string `json:"message"`
}

func Rank(s string) int {
	return map[string]int{"none": 5, "critical": 4, "high": 3, "medium": 2, "low": 1}[s]
}

func (c Config) Fails(ff []Finding) bool {
	t := c.FailOn
	if t == "" {
		t = "high"
	}
	for _, f := range ff {
		if Rank(f.Severity) >= Rank(t) {
			return true
		}
	}
	return false
}

var probes = []string{".env", ".env.local", "subdir/.env", "secrets/api.key", "certs/server.pem", "id_rsa", ".aws/credentials", ".npmrc", ".pypirc", "credentials.json", ".git/config", "app.sqlite", "terraform.tfstate"}

func sample(s string) string {
	if s == ".env.*" {
		return ".env.local"
	}
	var b strings.Builder
	a := []rune(s)
	for i := 0; i < len(a); i++ {
		switch a[i] {
		case '*':
			b.WriteString("sample")
		case '?':
			b.WriteByte('a')
		case '\\':
			if i+1 < len(a) {
				i++
				b.WriteRune(a[i])
			}
		case '[':
			j := i + 1
			for j < len(a) && a[j] != ']' {
				j++
			}
			if j < len(a) && j > i+1 {
				if a[i+1] == '!' || a[i+1] == '^' {
					for _, c := range "a0Z_-9" {
						ok, _ := path.Match("[^"+string(a[i+2:j])+"]", string(c))
						if ok {
							b.WriteRune(c)
							break
						}
					}
				} else {
					b.WriteRune(a[i+1])
				}
				i = j
			}
		default:
			b.WriteRune(a[i])
		}
	}
	return b.String()
}

func Witnesses(r ignore.Rule) []string {
	if r.Malformed {
		return nil
	}
	parts := strings.Split(r.Glob, "/")
	var deep, short []string
	for i, s := range parts {
		if s == "**" && i < len(parts)-1 {
			deep = append(deep, "a")
			continue
		}
		v := sample(s)
		deep = append(deep, v)
		short = append(short, v)
	}
	var out []string
	for _, p := range []string{path.Join(r.Base, strings.Join(deep, "/")), path.Join(r.Base, strings.Join(short, "/"))} {
		if p == "." || !filepath.IsLocal(filepath.FromSlash(p)) || !r.Matches(p, r.DirOnly) {
			continue
		}
		if r.DirOnly {
			p += "/sample"
		}
		if len(out) == 0 || p != out[0] {
			out = append(out, p)
		}
	}
	return out
}

func sensitive(s string) bool {
	for _, part := range []string{".env", ".pem", ".key", "id_rsa", "sqlite", "node_modules", "credential", "secret", "token", "password", ".aws", ".npmrc", ".pypirc", ".git", "tfstate", ".p12", ".pfx", "cert", "*.db", "id_ed25519", ".ssh", "*.log", "kubeconfig"} {
		if strings.Contains(strings.ToLower(s), part) {
			return true
		}
	}
	return false
}

func subsumes(a, b ignore.Rule) bool {
	if a.Malformed || a.Base != b.Base || a.DirOnly && !b.DirOnly || a.Anchored && !b.Anchored {
		return false
	}
	if a.Glob == b.Glob || a.Glob == "**" || a.Glob == "*" && (!a.Anchored || !strings.Contains(b.Glob, "/")) {
		return true
	}
	if prefix, ok := strings.CutSuffix(a.Glob, "/*"); ok && strings.HasPrefix(b.Glob, prefix+"/") && path.Dir(b.Glob) == prefix {
		return true
	}
	if !strings.ContainsAny(b.Glob, "*?[\\") {
		return a.Matches(path.Join(b.Base, b.Glob), b.DirOnly)
	}
	if strings.HasPrefix(a.Glob, "*.") && !strings.ContainsAny(a.Glob[1:], "*?[\\") && (!a.Anchored || !strings.Contains(b.Glob, "/")) {
		return strings.HasSuffix(b.Glob, a.Glob[1:])
	}
	return strings.HasSuffix(a.Glob, "/**") && strings.HasPrefix(b.Glob, strings.TrimSuffix(a.Glob, "**"))
}

// Check reverse witnesses as well. For example, !*.txt can reopen an
// earlier private.txt even though the generated sample.txt was never ignored.
func priorOverlap(e *ignore.Engine, d string, r ignore.Rule, prev []ignore.Rule) bool {
	for _, a := range prev {
		if a.Negated {
			continue
		}
		for _, p := range Witnesses(a) {
			if r.Matches(p, false) && e.Prefix(p, d, prev).Ignored {
				return true
			}
		}
		// A directory exclusion may be undone by a rule without a trailing slash.
		if a.DirOnly {
			for _, p := range Witnesses(a) {
				dir := path.Dir(p)
				if r.Matches(dir, true) && e.Prefix(dir+"/", d, prev).Ignored {
					return true
				}
			}
		}
	}
	return false
}

func Analyze(root string, c Config) ([]Finding, error) {
	e, err := ignore.Load(root)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var contexts, files []string
	findings := []Finding{}
	skip := map[string]bool{}
	for _, id := range c.IgnoreRules {
		skip[id] = true
	}
	catalog := Rules()
	add := func(n int, r ignore.Rule, d, w, msg string) {
		meta := catalog[n-1]
		if !skip[meta.ID] {
			findings = append(findings, Finding{meta.ID, meta.Severity, r.File, r.Line, d, w, msg})
		}
	}
	docker := e.Present["docker"]
	npm := e.Present["npm"]
	helm := e.Present["helm"]
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "Dockerfile" || strings.HasSuffix(name, ".Dockerfile") {
			docker = true
			if !e.Present["docker"] {
				add(5, ignore.Rule{File: name, Line: 1}, "docker", ".git/config", "Add .dockerignore to exclude .git/config and Git-ignored secrets.")
			}
		}
		npm = npm || name == "package.json"
		helm = helm || name == "Chart.yaml"
	}
	if docker {
		contexts = append(contexts, "docker")
	}
	if npm {
		contexts = append(contexts, "npm")
	}
	if helm {
		contexts = append(contexts, "helm")
	}
	if !c.NoDiskWalk {
		err = filepath.WalkDir(root, func(name string, de fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if name == root {
				return nil
			}
			if de.Name() == ".git" {
				if de.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, name)
			p := filepath.ToSlash(rel)
			if de.IsDir() {
				return e.LoadDir(p)
			}
			if de.Type().IsRegular() {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	paths := map[string]bool{}
	for _, p := range probes {
		paths[p] = true
	}
	for _, d := range ignore.Dialects {
		rules := e.Rules[d]
		for i, r := range rules {
			if d == "npm" && strings.HasSuffix(r.File, ".gitignore") {
				continue
			}
			if d == "git" && strings.HasSuffix(r.Pattern, " ") {
				add(7, r, d, "", "Check trailing spaces. Git strips unescaped spaces and preserves escaped spaces.")
			}
			if d == "helm" && strings.HasPrefix(strings.TrimSpace(r.Pattern), "!") {
				add(10, r, d, "", "Helm matches ! literally. Remove the intended exception.")
			}
			if r.Malformed {
				add(8, r, d, "", "Malformed or unsupported glob: "+r.Pattern)
				continue
			}
			ws := Witnesses(r)
			if len(ws) == 0 {
				continue
			}
			w := ws[len(ws)-1]
			if d == "git" && !r.Negated {
				for _, v := range ws {
					paths[v] = true
					if !r.Anchored {
						paths[path.Join(r.Base, "subdir", strings.TrimPrefix(v, r.Base+"/"))] = true
					}
				}
			}
			for j := i - 1; j >= 0; j-- {
				prev := rules[j]
				if prev.Negated != r.Negated {
					break
				}
				if subsumes(prev, r) {
					add(6, r, d, w, fmt.Sprintf("Already covered by %s:%d.", prev.File, prev.Line))
					break
				}
			}
			if r.Negated {
				before := e.Prefix(w, d, rules[:i])
				parent := path.Dir(w)
				if r.DirOnly {
					parent = path.Dir(parent)
				}
				if parent != "." && e.Prefix(parent+"/", d, rules[:i]).Ignored && e.Eval(parent+"/", d).Ignored {
					add(2, r, d, w, fmt.Sprintf("Ignored parent blocks exception. Try %s/* followed by !%s.", parent, path.Join(r.Base, r.Glob)))
				} else if !before.Ignored && !priorOverlap(e, d, r, rules[:i]) {
					add(8, r, d, w, "No earlier exclusion matches this exception.")
				}
			}
			if d == "docker" && !r.Negated && !strings.Contains(r.Glob, "/") && sensitive(r.Glob) {
				p := "subdir/" + w
				if !e.Eval(p, d).Ignored {
					add(3, r, d, p, "Use **/"+r.Glob+" to match at any depth.")
				}
			}
		}
	}
	check := func(p string, live bool) {
		g := e.Eval(p, "git")
		if !g.Ignored {
			return
		}
		for _, d := range contexts {
			target := e.Eval(p, d)
			if target.Ignored {
				continue
			}
			n := 1
			if live {
				n = 9
			}
			msg := fmt.Sprintf("%s includes %s, ignored by %s:%d.", d, p, g.Source.File, g.Source.Line)
			if target.Source.Line > 0 {
				msg += fmt.Sprintf(" Included by %s:%d.", target.Source.File, target.Source.Line)
			}
			add(n, g.Source, d, p, msg)
			if !live && d == "npm" && e.Present[d] && !e.HasFiles {
				add(4, ignore.Rule{File: ".npmignore", Line: 1}, d, p, ".npmignore replaces .gitignore. "+msg)
			}
		}
	}
	for p := range paths {
		check(p, false)
	}
	for _, p := range files {
		check(p, true)
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Dialect != b.Dialect {
			return a.Dialect < b.Dialect
		}
		return a.Witness < b.Witness
	})
	return findings, nil
}
