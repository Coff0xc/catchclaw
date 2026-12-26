package workbench

import (
	"errors"
	"net/http"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only these files can be selected. Never derive a filename from the URL.
var exerciseFiles = []struct{ stage, filename string }{
	{"discovery", "supply-discovery.json"},
	{"upgrade", "supply-mcp-repair.json"},
	{"rollback", "supply-recurrence.json"},
}

func demoAdvisoryFiles() ([]Artifact, error) {
	var files []Artifact
	for _, example := range exerciseFiles {
		raw, err := samples.ReadFile("sample/" + example.filename)
		if err != nil {
			return nil, err
		}
		files = append(files, Artifact{Filename: example.filename, Raw: raw})
	}
	return files, nil
}

func (s *session) advisoryList(res http.ResponseWriter, _ *http.Request) {
	w := s.read()
	var next string
	if s.access.scope.includes("example-enterprise", "eu-demo", "prod-sim") {
		files, err := demoAdvisoryFiles()
		if err != nil {
			http.Error(res, "advisory samples unavailable", http.StatusInternalServerError)
			return
		}
		hashes := map[string]bool{}
		for _, a := range w.Artifacts {
			hashes[a.digest] = true
		}
		for i, a := range files {
			id, err := evidence.HashJSON(a.Raw)
			if err != nil || !hashes[id] {
				next = exerciseFiles[i].stage
				break
			}
		}
	}
	writeJSON(res, w.advisoryCoverage(next))
}

func exercise(stage string) ([]Artifact, error) {
	files, err := demoAdvisoryFiles()
	if err != nil {
		return nil, err
	}
	for i, f := range exerciseFiles {
		if stage == f.stage {
			return files[:i+1], nil
		}
	}
	return nil, errors.New("unknown advisory exercise")
}

func (s *session) loadAdvisory(res http.ResponseWriter, req *http.Request) {
	files, err := exercise(req.PathValue("stage"))
	if err != nil {
		http.NotFound(res, req)
		return
	}
	result, err := s.publish(files, actor(req), "advisory")
	if err != nil {
		http.Error(res, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(res, result)
}

const briefReadHeader = "X-CatchClaw-Brief"

// Only the interactive reader opts in. Keep the existing HTTP representation
// and the approval digest of the underlying caseBrief byte-compatible.
type copyableBrief struct {
	deliveredBrief
	Round    uint64 `json:"round"`
	Decision string `json:"decision"`
	Content  string `json:"content_revision"`
}

func (w snapshot) copyableBrief(b caseBrief, who principal) copyableBrief {
	c := w.byID[b.CaseID]
	// Include the current owner and local observations even when individual
	// identifiers are redacted in the text. Exclude log position, receipt
	// status and all unrelated cases. This is not a confirmation token.
	content := auditID(struct {
		Schema, Case, Owner, Decision, Facts, ZH, EN string
		Round                                        uint64
	}{"catchclaw.brief-content/v1", c.ID, c.Owner, c.Decision, c.Events[0].signal.Facts, b.ZH, b.EN, c.Lifecycle.Round})
	return copyableBrief{w.briefDelivery(b, who), c.Lifecycle.Round, c.Decision, content}
}

func (s *session) handoffBrief(res http.ResponseWriter, req *http.Request) {
	mode := req.Header.Get(briefReadHeader)
	if len(req.Header.Values(briefReadHeader)) > 1 || mode != "" && mode != "open" && mode != "compare" {
		http.Error(res, "unknown summary request", http.StatusBadRequest)
		return
	}
	id := req.PathValue("id")
	who := actor(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	brief, ok := s.current.brief(id)
	if !ok {
		http.NotFound(res, req)
		return
	}
	if !s.current.mayShare(s.current.byID[id], who) {
		http.Error(res, "handoff belongs to another operator", http.StatusForbidden)
		return
	}
	// A comparison is still an audited read under the current assignment.
	// Do not mark a new version as opened or offer a receipt for it.
	if req.Method == http.MethodGet && mode != "compare" {
		brief.Confirmation = s.deliveryAuthorityLocked(time.Now().UTC()).recipient(s.current, s.current.byID[id], who, brief)
	}
	r := logChange(who, "brief", id, brief.Owner)
	r.Confirmation = brief.Confirmation
	if r.Confirmation != nil && s.access.ownerCase(id) {
		r.OwnerSubject = who.lease.subject
	}
	if err := s.commit(s.current, r); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	if mode != "" {
		writeJSON(res, s.current.copyableBrief(brief, who))
		return
	}
	writeJSON(res, s.current.briefDelivery(brief, who))
}
