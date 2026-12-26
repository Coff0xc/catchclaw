package workbench

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The walkthrough has no separate state, timeline or simulated conclusions.
// On request, reconstruct a prefix from committed dispatch reports and the
// exact three advisory artifacts. A page reload, restart or another operator
// using Checks and Advisories sees the same facts.
type shiftView struct {
	State          string        `json:"state"`
	Done           int           `json:"done"`
	Next           string        `json:"next,omitempty"`
	Revision       string        `json:"revision,omitempty"`
	ImpactRevision string        `json:"impact_revision,omitempty"`
	Gateway        *Summary      `json:"gateway,omitempty"`
	Checks         *checkView    `json:"checks,omitempty"`
	Bulletin       *advisoryView `json:"bulletin,omitempty"`
	Cases          int           `json:"cases"`
}

var shiftChecks = [...]string{"change", "repair", "follow", "claim"}

func (w snapshot) isFullSample(scope boundary) bool {
	if len(w.Artifacts) == 0 {
		return false
	}
	files, err := sampleReports()
	if err != nil {
		return false
	}
	files, err = scope.filterSamples(files)
	if err != nil || len(files) != len(w.Artifacts) {
		return false
	}
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		id, err := evidence.HashJSON(f.Raw)
		if err != nil {
			return false
		}
		seen[id] = true
	}
	for _, a := range w.Artifacts {
		if !seen[a.digest] {
			return false
		}
	}
	return true
}

// Check the committed report set, not user-supplied filenames or counts.
// Earlier steps cannot be reconstructed just by opening the complete sample.
func (w snapshot) shiftPrefix(v dispatch.Snapshot) (int, bool) {
	remaining := make(map[string]bool, len(w.Artifacts))
	for _, a := range w.Artifacts {
		remaining[a.digest] = true
	}
	dispatched := make(map[string]bool)
	for _, raw := range v.Reports {
		id, err := evidence.HashJSON(raw)
		if err != nil || !remaining[id] && !dispatched[id] {
			return 0, false
		}
		dispatched[id] = true
		delete(remaining, id)
	}
	files, err := demoAdvisoryFiles()
	if err != nil {
		return 0, false
	}
	n := 0
	for _, a := range files {
		id, err := evidence.HashJSON(a.Raw)
		if err != nil || !remaining[id] {
			break
		}
		delete(remaining, id)
		n++
	}
	return n, len(remaining) == 0
}

func shiftIngress(v dispatch.Snapshot) (int, bool) {
	phases := [...]string{"ready", "discovery", "repair", "follow", "follow"}
	if v.Round >= uint64(len(phases)) || v.Phase != phases[v.Round] {
		return 0, false
	}
	if v.Round == 0 {
		return 0, len(v.Reports) == 0 && len(v.Leads) == 0
	}
	if len(v.Leads) != 1 || v.Leads[0].Subject != "candidate-mcp" || len(v.Tasks) == 0 {
		return 0, false
	}
	for _, t := range v.Tasks {
		if t.Trigger != shiftChecks[v.Round-1] {
			return 0, false
		}
	}
	if v.Round == 4 {
		return 4, v.Leads[0].Claim != nil
	}
	return int(v.Round), v.Leads[0].Claimable && v.Leads[0].Status == "pending"
}

// Call only on the walkthrough route with s.mu held. No extra journal
// reads or report hashing are required by normal case and overview queries.
func (s *session) shiftLocked(p principal) shiftView {
	w := s.current
	out := shiftView{State: "other", Cases: len(w.Cases)}
	if !s.checkState.Authorized || s.checkState.Enabled || s.checkError {
		out.State = "paused"
		return out
	}
	if s.checkState.Round == 0 && w.isFullSample(s.access.scope) {
		out.State = "history"
		return out
	}
	v, err := s.checks.View()
	if err != nil || !v.Authorized || v.Grant != s.checkState.Grant || v.Round != s.checkState.Round {
		out.State = "paused"
		return out
	}
	completed, ok := shiftIngress(v)
	if !ok || len(w.analyses) > 0 {
		return out
	}
	loaded, ok := w.shiftPrefix(v)
	if !ok || loaded > 0 && completed < len(shiftChecks) {
		return out
	}
	if loaded > 0 {
		for _, g := range w.advisories() {
			if g.AdvisoryID == "DEMO-MCP-01" {
				out.Bulletin = &g
				break
			}
		}
		if out.Bulletin == nil {
			return out
		}
	}
	checks := s.checkViewLocked()
	for _, task := range checks.Tasks {
		if task.Subject == "support-mcp" {
			if c := w.byID[checks.Links[task.ID]]; c != nil {
				out.Gateway = &c.Summary
			}
		}
	}
	out.Checks = &checks
	out.Done = completed + loaded
	out.State = "active"
	switch {
	case completed < len(shiftChecks):
		out.Next = shiftChecks[completed]
	case loaded < len(exerciseFiles):
		out.Next = exerciseFiles[loaded].stage
	default:
		out.State = "complete"
		out.ImpactRevision = s.shiftImpactRevisionLocked(p, v.Grant)
	}
	if out.Next != "" && p.can(manage) {
		out.Revision = evidence.HashBytes([]byte(w.triageRevision() + "/" + out.Next + "/" + strconv.FormatUint(v.Grant, 10) + "/" + p.Role + "/" + p.Name))
	}
	return out
}

func (s *session) getShift(res http.ResponseWriter, req *http.Request) {
	s.mu.RLock()
	v := s.shiftLocked(actor(req))
	s.mu.RUnlock()
	writeJSON(res, v)
}

func (s *session) advanceShift(res http.ResponseWriter, req *http.Request) {
	var in struct {
		Revision string `json:"revision"`
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 256))
	if err != nil || ingest.DecodeDocument(raw, &in) != nil || !evidence.IsHash(in.Revision) || req.URL.RawQuery != "" ||
		len(req.Header.Values("X-CatchClaw-Grant")) != 1 {
		http.Error(res, "expected a single guided step", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	err = s.commitShiftLocked(req, in.Revision)
	s.mu.Unlock()
	if err != nil {
		http.Error(res, "review the current step and grant", http.StatusConflict)
		return
	}
	writeJSON(res, struct {
		Applied bool `json:"applied"`
	}{true})
}

// Recheck the same actor, grant, material and next step under the normal
// writer lock. Use the existing transactional paths and their audit events.
func (s *session) commitShiftLocked(req *http.Request, revision string) error {
	p := actor(req)
	v := s.shiftLocked(p)
	grant := req.Header.Get("X-CatchClaw-Grant")
	if !p.can(manage) || v.State != "active" || v.Revision != revision || v.Next != req.PathValue("step") ||
		grant != strconv.FormatUint(v.Checks.Grant, 10) || req.Context().Err() != nil {
		return errExercise
	}
	if v.Done < len(shiftChecks) {
		cmd := dispatch.Command{Action: v.Next}
		if cmd.Action == "claim" {
			cmd.LeadID = v.Checks.Leads[0].ID
		}
		return s.advanceLocked(&cmd, time.Now().UTC(), p, grant)
	}
	files, err := exercise(v.Next)
	if err != nil {
		return err
	}
	_, err = s.publishLocked(files, p, "advisory")
	return err
}
