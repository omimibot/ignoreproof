package format

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omimibot/ignoreproof/internal/analyzer"
)

func TestReports(t *testing.T) {
	ff := []analyzer.Finding{{ID: "IGN-001", Severity: "critical", File: "a #/% x", Line: 7, Witness: ".env", Message: "exposed"}}
	var b bytes.Buffer
	if err := Text(&b, ff); err != nil || !strings.Contains(b.String(), "a #/% x:7: IGN-001") {
		t.Fatal(b.String())
	}
	b.Reset()
	if err := JSON(&b, nil); err != nil || !strings.Contains(b.String(), `"findings":[]`) {
		t.Fatal(b.String())
	}
	b.Reset()
	if err := SARIF(&b, ff); err != nil || !json.Valid(b.Bytes()) {
		t.Fatal(b.String())
	}
	for _, s := range []string{`"startLine":7`, `"uri":"a%20%23/%25%20x"`, `"version":"2.1.0"`, `"ruleId":"IGN-001"`, `"level":"error"`} {
		if !strings.Contains(b.String(), s) {
			t.Error(s)
		}
	}
	if s := uri(filepath.Join(t.TempDir(), "a #")); !strings.HasPrefix(s, "file:///") || !strings.HasSuffix(s, "a%20%23") {
		t.Fatal(s)
	}
}
