package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sharing"
)

func TestSharingKeepsAccessSeparateFromTransfers(t *testing.T) {
	path := t.TempDir()
	s, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/analysis/sharing/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	w := s.read()
	state := w.analyses["sharing"]
	r := state.report.(sharing.Report)
	if r.Summary.Registered != 8 || r.Summary.Risks != 3 || r.Summary.Pending != 3 || r.Summary.Unapproved != 1 || r.Summary.Transferred != 2 || r.Summary.Classified != 1 {
		t.Fatal(r.Summary)
	}
	if r.Findings[0].ActorID != "" || r.Findings[0].Exposure != "external" || r.Findings[2].Transfer != "blocked" || r.Findings[3].Classification != "restricted" || r.Findings[5].Classification != "unknown" {
		t.Fatal("misattributed evidence")
	}
	if updateAnalysis(h, "sharing", state.digest, sharing.Sample()).Code != 200 || s.read().sequence != w.sequence {
		t.Fatal("duplicate persisted")
	}
	if updateAnalysis(h, "sharing", state.digest, []byte("{}")).Code != 400 || state.digest != s.read().analyses["sharing"].digest {
		t.Fatal("invalid replacement")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	var out bytes.Buffer
	if err := Run([]string{"--analyze", "sharing", "--input", "../sharing/sample.json"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(again.read().analysisView("sharing").Report)
	if err != nil || !bytes.Equal(raw, bytes.TrimSpace(out.Bytes())) {
		t.Fatal("restored sharing report differs from CLI")
	}
}

func TestSharingReviewBoundaries(t *testing.T) {
	policy, tokens := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const path = "/api/analysis/sharing"
	other := bytes.ReplaceAll(sharing.Sample(), []byte("example-enterprise"), []byte("unrelated"))
	if protectedRequest(h, tokens["viewer"], "POST", path+"/sample", "").Code != 403 || protectedRequest(h, tokens["operator"], "POST", path+"/upload", string(other)).Code != 403 {
		t.Fatal("unauthorized data accepted")
	}
	if protectedRequest(h, tokens["operator"], "POST", path+"/sample", "").Code != 200 || protectedRequest(h, tokens["viewer"], "GET", path, "").Code != 200 {
		t.Fatal("scoped access denied")
	}
}
