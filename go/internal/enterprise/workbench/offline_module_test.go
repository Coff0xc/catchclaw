package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Compare the same bytes through the domain, CLI and scoped HTTP paths.
// Each comparison must leave the live report and journal unchanged.
func checkOfflineModule[T any](t *testing.T, name string, evaluate func([]byte) (T, error), scenarios []string, wantMatched, wantGaps int, inspect func(string, T)) {
	t.Helper()
	mod := modules[name]
	scope := templateScope(mod.sample())
	dir := t.TempDir()
	policy, tokens := makePolicy(t)
	grant := leasePolicy(t, policy)
	grant.Scope = scope
	grant.Scope.TenantID = "other-tenant"
	writeLeasePolicy(t, policy, grant)
	other, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/analysis/" + name
	h := other.handler(localHost)
	if protectedRequest(h, tokens["operator"], "GET", path+"/compare/default", "").Code != 403 ||
		protectedRequest(h, tokens["operator"], "POST", path+"/sample", "").Code != 403 ||
		protectedRequest(h, tokens["operator"], "POST", path+"/upload", string(mod.sample())).Code != 403 {
		t.Fatal("cross-scope input")
	}
	if err = other.close(); err != nil {
		t.Fatal(err)
	}
	grant.Scope = scope
	writeLeasePolicy(t, policy, grant)
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	h = s.handler(localHost)
	for _, suffix := range []string{"/sample", "/compare/default"} {
		if got := protectedRequest(h, tokens["viewer"], "GET", path+suffix, ""); got.Code != http.StatusForbidden {
			t.Fatal(got.Code)
		}
	}
	if got := protectedRequest(h, tokens["operator"], "POST", path+"/sample", ""); got.Code != http.StatusOK {
		t.Fatal(got.Code, got.Body)
	}
	first := s.read()
	triage := first.triage(triageFilter{Domain: name})
	if triage.Cases != 0 || triage.Matched != wantMatched || triage.Gaps != wantGaps {
		t.Fatal(triage.Matched, triage.Gaps, triage.Rows)
	}
	if got := protectedRequest(h, tokens["viewer"], "GET", path, ""); got.Code != http.StatusOK {
		t.Fatal(got.Code)
	}
	var output bytes.Buffer
	args := []string{"--analyze", name}
	if Run(args, &output, io.Discard) != nil || !bytes.Equal(output.Bytes(), mod.sample()) {
		t.Fatal("template")
	}
	input := filepath.Join(t.TempDir(), "input.json")
	if err = os.WriteFile(input, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if Run(append(args, "--input", input), &output, io.Discard) != nil {
		t.Fatal("no CLI evaluation")
	}
	want, err := json.Marshal(first.analyses[name].report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(output.Bytes()), want) {
		t.Fatal("CLI drift")
	}
	for _, scenario := range scenarios {
		res := protectedRequest(h, tokens["operator"], "GET", path+"/compare/"+scenario, "")
		var v struct {
			Report json.RawMessage `json:"report"`
		}
		raw, err := mod.scenario(scenario)
		if err != nil || res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &v) != nil {
			t.Fatal(scenario, res.Code)
		}
		r, err := evaluate(raw)
		want, marshalErr := json.Marshal(r)
		if err != nil || marshalErr != nil || !bytes.Equal(want, v.Report) || first.head != s.read().head {
			t.Fatal(scenario, "changed published data or report")
		}
		inspect(scenario, r)
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	after := s.read().triage(triageFilter{Domain: name})
	if mod.transient {
		if triage.Revision == after.Revision || after.Matched != 0 || s.read().head != first.head || first.analyses[name].raw != nil {
			t.Fatal("temporary report or source retained across restart")
		}
		return
	}
	if triage.Revision != after.Revision || triage.Matched != after.Matched {
		t.Fatal("recovery changed analysis")
	}
}
