package workbench

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type reviewRun struct {
	Number      int       `json:"number"`
	Started     time.Time `json:"started"`
	Source      string    `json:"source"`
	InputDigest string    `json:"input_digest"`
	Decision    string    `json:"decision"`
	Artifact    string    `json:"artifact"`
}

type caseView struct {
	*Case
	Actions []string    `json:"actions,omitempty"`
	Runs    []reviewRun `json:"runs,omitempty"`
}

func (s *session) caseView(res http.ResponseWriter, req *http.Request) {
	w := s.read()
	c := w.byID[req.PathValue("id")]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	view := caseView{Case: c, Runs: w.runs[c.ID]}
	if s.interactive && (c.Kind == "ingress" || c.Kind == "supply") {
		if in, ok := sampleInput(c); ok {
			view.Actions = append(view.Actions, "repair")
			if !in.FollowAt.IsZero() {
				view.Actions = append(view.Actions, "follow")
			}
		}
		view.Actions = append(view.Actions, "upload")
	}
	writeJSON(res, view)
}

func (s *session) downloadInput(res http.ResponseWriter, req *http.Request) {
	c := s.read().byID[req.PathValue("id")]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	in, ok := sampleInput(c)
	if !ok {
		http.NotFound(res, req)
		return
	}
	res.Header().Set("Content-Disposition", `attachment; filename="review-input.json"`)
	writeJSON(res, in)
}

func readReviewInput(res http.ResponseWriter, req *http.Request, c *Case) (reviewInput, error) {
	var in reviewInput
	source := req.PathValue("source")
	if source == "upload" {
		raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, ingest.MaxInputBytes))
		if err != nil || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil {
			return in, fmt.Errorf("select one synthetic %s JSON file up to 8 MiB", reviewSchema)
		}
		return in, nil
	}
	var ok bool
	in, ok = sampleInput(c)
	if !ok || (source != "repair" && source != "follow") || (source == "follow" && in.FollowAt.IsZero()) {
		return in, fmt.Errorf("no matching sample material for this verification")
	}
	if source == "repair" {
		in.FollowAt = time.Time{}
	}
	return in, nil
}

func (s *session) verifyCase(res http.ResponseWriter, req *http.Request) {
	c := s.read().byID[req.PathValue("id")]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	in, err := readReviewInput(res, req, c)
	if err != nil {
		http.Error(res, err.Error(), http.StatusBadRequest)
		return
	}
	run := reviewRun{Source: req.PathValue("source"), Started: time.Now().UTC()}
	run.InputDigest, err = evidence.HashValue(in)
	if err == nil {
		var raw []byte
		raw, err = in.compute(c)
		if err == nil {
			run, err = s.record(c.ID, raw, run)
		}
	}
	if err != nil {
		http.Error(res, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(res, run)
}

// Publish the report and run together. A repeat calculation still gets a
// separate run even if its report already exists in the timeline.
func (s *session) record(id string, raw json.RawMessage, run reviewRun) (reviewRun, error) {
	digest, err := evidence.HashJSON(raw)
	if err != nil {
		return run, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.current
	if len(old.runs[id]) >= 256 {
		return run, fmt.Errorf("session limit of 256 runs for this case reached")
	}
	next, err := old.merge([]Artifact{{Filename: "kernel-review.json", Raw: raw}})
	if err != nil {
		return run, err
	}
	c := next.byID[id]
	if c == nil {
		return run, fmt.Errorf("unknown case")
	}
	for _, e := range c.Events {
		if e.Review != nil && next.Artifacts[e.Artifact].digest == digest {
			run.Artifact, run.Decision = e.Artifact, e.Decision
			break
		}
	}
	if run.Artifact == "" {
		return run, fmt.Errorf("kernel report does not match the selected case")
	}
	run.Number = len(old.runs[id]) + 1
	next.runs = make(map[string][]reviewRun, len(old.runs)+1)
	for key, v := range old.runs {
		next.runs[key] = v
	}
	next.runs[id] = append([]reviewRun{run}, old.runs[id]...)
	s.current = next
	return run, nil
}
