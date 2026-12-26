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
	writeJSON(res, struct {
		Groups []advisoryView `json:"groups"`
		Next   string         `json:"next,omitempty"`
	}{w.advisories(), next})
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

func (s *session) handoffBrief(res http.ResponseWriter, req *http.Request) {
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
	if req.Method == http.MethodGet {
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
	writeJSON(res, s.current.briefDelivery(brief, who))
}
