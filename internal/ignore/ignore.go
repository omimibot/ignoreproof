// Package ignore evaluates repository-relative paths against ordered ignore files.
package ignore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

type Dialect = string

const (
	Git    = "git"
	Docker = "docker"
	NPM    = "npm"
	Helm   = "helm"
)

var Dialects = []string{Git, Docker, NPM, Helm}

type Rule struct {
	File                         string `json:"file"`
	Line                         int    `json:"line"`
	Pattern                      string `json:"pattern"`
	Negated                      bool   `json:"negated"`
	Base, Glob                   string `json:"-"`
	DirOnly, Anchored, Malformed bool   `json:"-"`
	re                           *regexp.Regexp
}

type Step struct {
	Rule
	Matched        bool `json:"matched"`
	PrunedByParent bool `json:"prunedByParent"`
}

type Result struct {
	Path    string `json:"path"`
	Dialect string `json:"dialect"`
	Trace   []Step `json:"trace"`
	Ignored bool   `json:"ignored"`
	Source  Rule   `json:"source"`
	Parent  string `json:"parent,omitempty"`
}

type Engine struct {
	Root     string
	Rules    map[string][]Rule
	Present  map[string]bool
	HasFiles bool
	files    []Rule
	main     string
	loaded   map[string]bool
}

func read(root, name string) ([]byte, error) {
	p := filepath.Join(root, filepath.FromSlash(name))
	info, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", name)
	}
	return os.ReadFile(p)
}

func Load(root string) (*Engine, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	e := &Engine{Root: root, Rules: map[string][]Rule{}, Present: map[string]bool{}, loaded: map[string]bool{}}
	for _, d := range Dialects {
		name := "." + d + "ignore"
		data, err := read(root, name)
		if err != nil {
			return nil, err
		}
		e.Present[d] = data != nil
		e.Rules[d] = Parse(name, string(data), d)
	}
	data, err := read(root, "package.json")
	if err != nil {
		return nil, err
	}
	if data != nil {
		var pkg struct {
			Files json.RawMessage
			Main  string
		}
		if err = json.Unmarshal(data, &pkg); err != nil {
			return nil, fmt.Errorf("package.json: %w", err)
		}
		var entries []json.RawMessage
		if pkg.Files != nil {
			if err = json.Unmarshal(pkg.Files, &entries); err != nil {
				return nil, fmt.Errorf("package.json files: %w", err)
			}
		}
		e.HasFiles = entries != nil
		e.main = strings.TrimPrefix(pkg.Main, "./")
		offset := bytes.Index(data, pkg.Files)
		line := 1 + bytes.Count(data[:offset], []byte("\n"))
		for _, raw := range entries {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("package.json files: %w", err)
			}
			// RawMessage preserves escapes and whitespace in the original token.
			start := offset + bytes.Index(data[offset:], raw)
			line += bytes.Count(data[offset:start], []byte("\n"))
			offset = start + len(raw)
			s = strings.TrimPrefix(s, "./")
			if r, ok := parse("package.json", line, s, NPM); ok {
				r.Anchored = true
				e.files = append(e.files, r)
			}
		}
	}
	return e, nil
}

// LoadDir adds a nested ignore file. Callers visit real directories in parent-first order.
func (e *Engine) LoadDir(dir string) error {
	if e.loaded[dir] {
		return nil
	}
	for _, d := range []string{Git, NPM} {
		if d == Git && e.Eval(dir+"/", Git).Ignored {
			continue
		}
		name := path.Join(dir, "."+d+"ignore")
		data, err := read(e.Root, name)
		if err != nil {
			return err
		}
		if d == NPM && data == nil {
			name = path.Join(dir, ".gitignore")
			data, err = read(e.Root, name)
			if err != nil {
				return err
			}
		}
		e.Rules[d] = append(e.Rules[d], Parse(name, string(data), d)...)
	}
	e.loaded[dir] = true
	return nil
}

func Parse(file, data, d string) []Rule {
	var rules []Rule
	for i, s := range strings.Split(strings.TrimPrefix(data, "\ufeff"), "\n") {
		if r, ok := parse(file, i+1, strings.TrimSuffix(s, "\r"), d); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func parse(file string, line int, s, d string) (Rule, bool) {
	r := Rule{File: file, Line: line, Pattern: s, Base: path.Dir(file)}
	if r.Base == "." {
		r.Base = ""
	}
	if d == Helm {
		s = strings.TrimSpace(s)
	}
	if strings.HasPrefix(s, "#") {
		return r, false
	}
	if d == Docker {
		s = strings.TrimSpace(s)
	}
	for strings.HasSuffix(s, " ") {
		n := 0
		for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
			n++
		}
		if n%2 == 1 {
			break
		}
		s = s[:len(s)-1]
	}
	if s == "" {
		return r, false
	}
	if d != Helm && s[0] == '!' {
		r.Negated = true
		s = s[1:]
	}
	if d == Docker {
		s = path.Clean(strings.TrimSpace(s))
		if s == "." && !r.Negated {
			return r, false
		}
	} else {
		r.DirOnly = strings.HasSuffix(s, "/")
		s = strings.TrimSuffix(s, "/")
	}
	r.Anchored = d == Docker || strings.Contains(s, "/")
	r.Glob = strings.TrimPrefix(s, "/")
	r.re = compile(r.Glob, d)
	r.Malformed = r.re == nil || r.Glob == "" || (d == Helm && strings.Contains(s, "**")) || (d == Docker && s == "." && r.Negated)
	return r, true
}

func compile(s, d string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?s)^")
	a := []rune(s)
	for i := 0; i < len(a); i++ {
		switch a[i] {
		case '\\':
			i++
			if i == len(a) {
				return nil
			}
			b.WriteString(regexp.QuoteMeta(string(a[i])))
		case '?':
			b.WriteString("[^/]")
		case '*':
			start := i
			for i+1 < len(a) && a[i+1] == '*' {
				i++
			}
			if i > start && d != Helm && (d == Docker || (start == 0 || a[start-1] == '/') && (i+1 == len(a) || a[i+1] == '/')) {
				if i+1 < len(a) && a[i+1] == '/' {
					b.WriteString("(.*/)?")
					i++
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '[':
			b.WriteByte('[')
			i++
			neg := i < len(a) && (a[i] == '^' || a[i] == '!' && (d == Git || d == NPM))
			if neg {
				b.WriteString("^/")
				i++
			}
			if i < len(a) && a[i] == ']' {
				b.WriteString("\\]")
				i++
			}
			for ; i < len(a) && a[i] != ']'; i++ {
				if a[i] == '[' && i+1 < len(a) && a[i+1] == ':' && (d == Git || d == NPM) {
					j := i + 2
					for j < len(a) && a[j] != ']' {
						j++
					}
					if j < len(a) && a[j-1] == ':' {
						b.WriteString(string(a[i : j+1]))
						i = j
						continue
					}
				}
				if a[i] == '/' {
					return nil
				}
				if a[i] == '\\' {
					i++
					if i >= len(a) {
						return nil
					}
					fmt.Fprintf(&b, "\\x{%x}", a[i])
				} else {
					b.WriteRune(a[i])
				}
			}
			if i == len(a) {
				return nil
			}
			b.WriteByte(']')
		default:
			b.WriteString(regexp.QuoteMeta(string(a[i])))
		}
	}
	re, _ := regexp.Compile(b.String() + "$")
	return re
}

func (r Rule) Matches(p string, dir bool) bool {
	if r.Malformed || r.DirOnly && !dir {
		return false
	}
	if r.Base != "" {
		if !strings.HasPrefix(p, r.Base+"/") {
			return false
		}
		p = p[len(r.Base)+1:]
	}
	if !r.Anchored {
		p = path.Base(p)
	} else if strings.Contains(r.Glob, "[") && !strings.Contains(r.Glob, "**") &&
		strings.Count(p, "/") != strings.Count(r.Glob, "/") {
		// Character class ranges can include the separator in RE2.
		return false
	}
	return r.re.MatchString(p)
}

func (e *Engine) Effective(d string) []Rule {
	if d != NPM {
		return e.Rules[d]
	}
	if e.Present[NPM] && !e.HasFiles {
		return e.Rules[NPM]
	}
	var rules []Rule
	if !e.HasFiles && !e.Present[NPM] {
		for _, r := range e.Rules[Git] {
			if r.Base == "" {
				rules = append(rules, r)
			}
		}
	}
	for _, r := range e.Rules[NPM] {
		if !e.HasFiles || r.Base != "" {
			rules = append(rules, r)
		}
	}
	return rules
}

func (e *Engine) Eval(p, d string) Result                 { return e.evaluate(p, d, e.Effective(d), false) }
func (e *Engine) Prefix(p, d string, rules []Rule) Result { return e.evaluate(p, d, rules, false) }
func (e *Engine) evaluate(p, d string, rules []Rule, trace bool) Result {
	dir := strings.HasSuffix(p, "/")
	p = path.Clean(p)
	out := Result{Path: p, Dialect: d, Trace: []Step{}}
	if d == NPM && e.HasFiles {
		out.Ignored = true
		out.Source = Rule{File: "package.json", Line: 1, Pattern: "files"}
		for _, r := range e.files {
			hit := false
			for q := p; q != "."; q = path.Dir(q) {
				if r.Matches(q, q != p || dir) {
					hit = true
					break
				}
				if q == "/" {
					break
				}
			}
			if hit {
				out.Ignored = r.Negated
				out.Source = r
			}
			if trace {
				out.Trace = append(out.Trace, Step{r, hit, false})
			}
		}
	}
	// Resolve each ancestor independently. Once excluded, descendants cannot reopen it.
	for i := 0; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' {
			continue
		}
		q := p[:i]
		excluded := false
		var src Rule
		for _, r := range rules {
			if r.Base != "" && !strings.HasPrefix(p, r.Base+"/") {
				continue
			}
			hit := r.Matches(q, i < len(p) || dir)
			if hit {
				excluded = !r.Negated
				src = r
			}
			if trace && i == len(p) {
				// Show the winning ancestor rule as a match. A direct
				// child match remains visible even when traversal stopped.
				parentRule := out.Parent != "" && r.File == out.Source.File && r.Line == out.Source.Line
				out.Trace = append(out.Trace, Step{r, hit || parentRule, hit && !parentRule && out.Parent != ""})
			}
		}
		if out.Parent == "" && (excluded || src.File != "" && !out.Ignored && i == len(p)) {
			out.Ignored = excluded
			out.Source = src
		}
		if excluded && i < len(p) {
			out.Parent = q
			if !trace {
				break
			}
			i = len(p) - 1
		}
	}
	if d == Helm && strings.HasPrefix(p, "templates/.") {
		out.Ignored = true
		out.Source = Rule{File: "<helm>", Pattern: "templates/.*"}
		if trace {
			out.Trace = append(out.Trace, Step{out.Source, true, false})
		}
	}
	if d == NPM {
		initial := out.Ignored
		base, _, _ := strings.Cut(strings.ToLower(p), ".")
		doc := base == "readme" || base == "license" || base == "licence"
		if p == "package.json" || p == e.main || !strings.Contains(p, "/") && doc {
			out.Ignored = false
			out.Source = Rule{}
		}
		for _, seg := range strings.Split(p, "/") {
			switch seg {
			case ".git", ".svn", ".hg", "node_modules", ".npmrc", ".gitignore", ".npmignore":
				out.Ignored = true
			}
		}
		if p == "package-lock.json" || p == "yarn.lock" || p == "pnpm-lock.yaml" {
			out.Ignored = true
		}
		if initial != out.Ignored {
			out.Source = Rule{File: "<npm>", Pattern: p, Negated: !out.Ignored}
			out.Parent = ""
			if trace {
				out.Trace = append(out.Trace, Step{out.Source, true, false})
			}
		}
	}
	return out
}

func Explain(root, rel, d string) (Result, error) {
	e, err := Load(root)
	if err != nil {
		return Result{}, err
	}
	return e.Explain(rel, d)
}

func (e *Engine) Explain(rel, d string) (Result, error) {
	if _, ok := e.Rules[d]; !ok {
		return Result{}, fmt.Errorf("unknown dialect %q", d)
	}
	rel = filepath.ToSlash(rel)
	p := path.Clean(rel)
	if !filepath.IsLocal(filepath.FromSlash(rel)) || p == "." {
		return Result{}, fmt.Errorf("expected a relative path inside the repository")
	}
	parts := strings.Split(p, "/")
	for i := 1; i <= len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		st, err := os.Lstat(filepath.Join(e.Root, dir))
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if !st.IsDir() {
			break
		}
		if i == len(parts) {
			rel = p + "/"
			break
		}
		if d == Git || d == NPM {
			if err = e.LoadDir(dir); err != nil {
				return Result{}, err
			}
		}
	}
	return e.evaluate(rel, d, e.Effective(d), true), nil
}
