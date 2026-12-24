package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

func TestDelegateIdentityAndObservationHorizon(t *testing.T) {
	var buf bytes.Buffer
	if err := Run([]string{"--analyze", "delegation", "--input", "../delegation/sample.json"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var r delegation.Comparison
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Summary.Total != 9 || r.Summary.Confirmed != 5 || r.Summary.Pending != 2 || r.Summary.Completed != 7 || r.Summary.Delivered != 3 || len(r.Changes) != 1 {
		t.Fatal(r.Summary, r.Changes)
	}
	c := r.Changes[0]
	if c.ID != r.Findings[3].ID || c.PriorDecision != "expected" || c.PriorEffect != "completed" || r.Findings[3].Decision != "confirmed_risk" {
		t.Fatal(c)
	}
	path := t.TempDir()
	s, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	early := bytes.Replace(delegation.Sample(), []byte("12:50:00Z"), []byte("12:30:00Z"), 1)
	if res := updateAnalysis(h, "delegation", "", early); res.Code != 200 {
		t.Fatal(res.Body)
	}
	prior := s.read().analyses["delegation"]
	if v := prior.report.(delegation.Comparison); len(v.Changes) != 0 || v.Summary.Expected != 3 {
		t.Fatal(v.Summary)
	}
	if res := updateAnalysis(h, "delegation", prior.digest, delegation.Sample()); res.Code != 200 {
		t.Fatal(res.Body)
	}
	now := s.read().analyses["delegation"]
	if updateAnalysis(h, "delegation", now.digest, early).Code != 409 {
		t.Fatal("rolled back knowledge")
	}
	if s.read().sequence != 2 {
		t.Fatal("unexpected task change")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	restored := again.read().analyses["delegation"]
	raw, err := json.Marshal(restored.report)
	if err != nil || restored.digest != now.digest || !bytes.Equal(raw, bytes.TrimSpace(buf.Bytes())) {
		t.Fatal("recovery and offline calculation differ")
	}
}

func TestDelegationScopeAndRole(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	const route = "/api/analysis/delegation"
	other := bytes.ReplaceAll(delegation.Sample(), []byte("example-enterprise"), []byte("another-tenant"))
	if protectedRequest(h, tokens["viewer"], "POST", route+"/sample", "").Code != 403 ||
		protectedRequest(h, tokens["operator"], "POST", route+"/upload", string(other)).Code != 403 ||
		protectedRequest(h, tokens["operator"], "POST", route+"/sample", "").Code != 200 ||
		protectedRequest(h, tokens["viewer"], "GET", route, "").Code != 200 {
		t.Fatal("role or boundary mismatch")
	}
}
