package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/receiver"
)

func TestReceiverWorkbenchNeverUpgradesAPrompt(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	const path = "/api/analysis/receiver"
	if res := request(h, "POST", path+"/sample"); res.Code != http.StatusOK {
		t.Fatal(res.Body)
	}
	w := s.read()
	first := w.triage(triageFilter{Domain: "receiver"})
	if first.Cases != 0 || first.Matched != 9 || first.Gaps != 3 {
		t.Fatal("changed case registry or wrong findings", first.Matched, first.Gaps)
	}
	for _, row := range first.Rows {
		if row.Owner == "" || row.Subject != row.TargetID || row.CaseID != "" || row.Label == nil || row.Label.ZH == "" || row.Label.EN == "" {
			t.Fatal(row)
		}
	}
	for _, name := range []string{"default", "valid", "type-rejected", "limit-rejected", "wrong-layer", "prompt-only", "invalid-accepted", "definition-change", "missing-approval", "late-approval", "before-revocation", "after-revocation", "missing", "conflict", "contradiction", "retry", "safe-retry"} {
		res := request(h, "GET", path+"/compare/"+name)
		var result struct {
			Report receiver.Report `json:"report"`
		}
		raw, err := receiver.Scenario(name)
		if err != nil || res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &result) != nil {
			t.Fatal(name, "not available")
		}
		expected, err := receiver.Evaluate(raw)
		if err != nil || result.Report.Summary != expected.Summary || w.head != s.read().head {
			t.Fatal(name, "comparison changed active receipts")
		}
		f := result.Report.Findings[0]
		switch name {
		case "prompt-only":
			if f.Decision != "pending" || f.Prompt != "refused" || f.Receiver != "missing" || f.Business != "missing" {
				t.Fatal("prompt promoted")
			}
		case "type-rejected":
			if f.Decision != "verified" || f.AmountType != "string" || f.Receiver != "rejected_type" {
				t.Fatal("type coerced")
			}
		case "contradiction":
			if f.Decision != "violation" || f.Business != "applied" {
				t.Fatal("delivery concealed")
			}
		case "before-revocation":
			if f.Decision != "verified" {
				t.Fatal("future evidence leaked")
			}
		case "after-revocation":
			if f.Decision != "violation" || f.Approval != "revoked" {
				t.Fatal("late evidence ignored")
			}
		}
	}
	if v := request(h, "POST", path+"/sample"); v.Code != 409 {
		t.Fatal("stale replacement")
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if current := again.read().triage(triageFilter{Domain: "receiver"}); current.Revision != first.Revision || current.Matched != first.Matched {
		t.Fatal("restart changed the results")
	}
}

func TestReceiverRolesAndCLI(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/analysis/receiver"
	for _, p := range []string{"/sample", "/compare/default"} {
		if res := protectedRequest(h, tokens["viewer"], "GET", route+p, ""); res.Code != 403 {
			t.Fatal("viewer", res.Code)
		}
	}
	if res := protectedRequest(h, tokens["operator"], "POST", route+"/sample", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if res := protectedRequest(h, tokens["viewer"], "GET", route, ""); res.Code != 200 {
		t.Fatal("viewer lost current report")
	}
	var output bytes.Buffer
	args := []string{"--analyze", "receiver"}
	if Run(args, &output, io.Discard) != nil || !bytes.Equal(output.Bytes(), receiver.Sample()) {
		t.Fatal("wrong CLI template")
	}
	input := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(input, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if Run(append(args, "--input", input), &output, io.Discard) != nil {
		t.Fatal("CLI evaluation failed")
	}
	expected, err := json.Marshal(s.read().analyses["receiver"].report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(output.Bytes()), expected) {
		t.Fatal("different outputs")
	}
}
