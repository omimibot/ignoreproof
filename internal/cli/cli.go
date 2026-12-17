// Package cli implements the ignoreproof command line.
package cli

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/omimibot/ignoreproof/internal/analyzer"
	"github.com/omimibot/ignoreproof/internal/format"
	"github.com/omimibot/ignoreproof/internal/ignore"
)

var Version = "0.1.0"

const usage = `Usage: ignoreproof check [DIR] [--format text|json|sarif] [--output FILE]
       [--fail-on critical|high|medium|low|none] [--strict] [--no-disk-walk] [--ignore-rule ID]
       ignoreproof explain PATH [--dir DIR] [--dialect git|docker|npm|helm|all]
       ignoreproof rules | version`

// Run returns a process exit code, including status 2 for a failed stdout write.
func Run(args []string, out, stderr io.Writer) int {
	var buf bytes.Buffer
	status := run(args, &buf, stderr)
	if _, err := buf.WriteTo(out); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return status
}

func run(args []string, out io.Writer, stderr io.Writer) int {
	fail := func(err any) int { fmt.Fprintln(stderr, err); return 2 }
	if len(args) == 0 {
		return fail(usage)
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "help", "--help", "-h":
		fmt.Fprintln(out, usage)
		return 0
	case "version", "-V", "--version", "rules":
		if len(args) != 0 {
			return fail(usage)
		}
		if cmd == "rules" {
			for _, r := range analyzer.Rules() {
				fmt.Fprintln(out, r.ID, r.Severity, r.Description)
			}
		} else {
			fmt.Fprintln(out, "ignoreproof", Version)
		}
		return 0
	case "check", "explain":
	default:
		return fail(usage)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c analyzer.Config
	var dir, dialect, kind, output string
	var strict bool
	if cmd == "check" {
		fs.StringVar(&kind, "format", "text", "text, json or sarif")
		fs.StringVar(&output, "output", "", "report file")
		fs.StringVar(&c.FailOn, "fail-on", "high", "minimum failing severity")
		fs.BoolVar(&strict, "strict", false, "fail on all findings")
		fs.BoolVar(&c.NoDiskWalk, "no-disk-walk", false, "skip repository traversal")
		fs.Func("ignore-rule", "comma separated IDs", func(s string) error {
			for _, id := range strings.Split(s, ",") {
				id = strings.TrimSpace(id)
				known := false
				for _, r := range analyzer.Rules() {
					if r.ID == id {
						known = true
					}
				}
				if !known {
					return fmt.Errorf("unknown rule %q", id)
				}
				c.IgnoreRules = append(c.IgnoreRules, id)
			}
			return nil
		})
	} else {
		fs.StringVar(&dir, "dir", ".", "repository root")
		fs.StringVar(&dialect, "dialect", "all", "ignore dialect")
	}
	var positional []string
	for len(args) > 0 {
		stop := args[0] == "--"
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		args = fs.Args()
		if stop {
			positional = append(positional, args...)
			break
		}
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	if len(positional) > 1 {
		return fail(usage)
	}
	if cmd == "explain" {
		if len(positional) != 1 {
			return fail(usage)
		}
		ds := ignore.Dialects
		if dialect != "all" {
			ds = []string{dialect}
		}
		e, err := ignore.Load(dir)
		if err != nil {
			return fail(err)
		}
		for _, d := range ds {
			r, err := e.Explain(positional[0], d)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "%s %s\n", d, r.Path)
			for _, s := range r.Trace {
				fmt.Fprintf(out, "  %s:%d %q negated=%t matched=%t prunedByParent=%t\n", s.File, s.Line, s.Pattern, s.Negated, s.Matched, s.PrunedByParent)
			}
			if r.Parent != "" {
				fmt.Fprintf(out, "  parent %s ignored by %s:%d\n", r.Parent, r.Source.File, r.Source.Line)
			}
			verdict := "included"
			if r.Ignored {
				verdict = "ignored"
			}
			fmt.Fprintln(out, "  verdict:", verdict)
		}
		return 0
	}
	dir = "."
	if len(positional) == 1 {
		dir = positional[0]
	}
	if analyzer.Rank(c.FailOn) == 0 {
		return fail("invalid --fail-on")
	}
	if strict {
		c.FailOn = "low"
	}
	render := map[string]func(io.Writer, []analyzer.Finding) error{"text": format.Text, "json": format.JSON, "sarif": format.SARIF}[kind]
	if render == nil {
		return fail("invalid --format")
	}
	ff, err := analyzer.Analyze(dir, c)
	if err != nil {
		return fail(err)
	}
	if output != "" {
		var buf bytes.Buffer
		if err = render(&buf, ff); err == nil {
			err = atomicWrite(output, buf.Bytes())
		}
	} else {
		err = render(out, ff)
	}
	if err != nil {
		return fail(err)
	}
	if c.Fails(ff) {
		return 1
	}
	return 0
}

func atomicWrite(name string, data []byte) error {
	st, err := os.Lstat(name)
	if err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular output %s", name)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".ignoreproof-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), name)
}
