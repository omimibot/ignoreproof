// Package format renders stable human and machine readable reports.
package format

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/omimibot/ignoreproof/internal/analyzer"
)

func Text(w io.Writer, ff []analyzer.Finding) error {
	var b strings.Builder
	for _, f := range ff {
		fmt.Fprintf(&b, "%s:%d: %s [%s] %s", f.File, f.Line, f.ID, f.Severity, f.Message)
		if f.Witness != "" {
			fmt.Fprintf(&b, " (witness: %s)", f.Witness)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%d findings\n", len(ff))
	_, err := io.WriteString(w, b.String())
	return err
}

type obj = map[string]any

func JSON(w io.Writer, ff []analyzer.Finding) error {
	if ff == nil {
		ff = []analyzer.Finding{}
	}
	return json.NewEncoder(w).Encode(obj{"schema_version": "1.0", "findings": ff})
}

func uri(file string) string {
	p := filepath.ToSlash(file)
	if filepath.IsAbs(file) {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return (&url.URL{Scheme: "file", Path: p}).String()
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}
	return strings.Join(parts, "/")
}

func SARIF(w io.Writer, ff []analyzer.Finding) error {
	rules, results := []obj{}, []obj{}
	level := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}
	for _, r := range analyzer.Rules() {
		rules = append(rules, obj{"id": r.ID, "shortDescription": obj{"text": r.Description}, "defaultConfiguration": obj{"level": level[r.Severity]}, "properties": obj{"severity": r.Severity}})
	}
	for _, f := range ff {
		loc := obj{"artifactLocation": obj{"uri": uri(f.File)}, "region": obj{"startLine": f.Line}}
		msg := f.Message
		if f.Witness != "" {
			msg += " (witness: " + f.Witness + ")"
		}
		results = append(results, obj{"ruleId": f.ID, "level": level[f.Severity], "message": obj{"text": msg}, "locations": []obj{{"physicalLocation": loc}}})
	}
	driver := obj{"name": "ignoreproof", "rules": rules}
	return json.NewEncoder(w).Encode(obj{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []obj{{"tool": obj{"driver": driver}, "results": results}}})
}
