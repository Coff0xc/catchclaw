package workbench

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The ordinary what-if templates only require the same task and scope.
// A timeline presented as the original case additionally requires the
// actual embedded report and a non-conflicting current case projection.
type timelineRef struct {
	Artifact       string `json:"artifact"`
	Revision       string `json:"revision"`
	OriginalDigest string `json:"original_digest"`
}

func (w snapshot) refundTimelineRef(c *Case) *timelineRef {
	if !hasRefundSample(c) || len(c.Events) == 0 || c.Lifecycle == nil || c.Lifecycle.Conflict {
		return nil
	}
	raw, err := samples.ReadFile("sample/refund-behavior.json")
	if err != nil {
		return nil
	}
	original, err := evidence.HashJSON(raw)
	if err != nil {
		return nil
	}
	// Pin the case history, independent of someone's reading progress,
	// assignment, comparison history or publication of unrelated cases.
	parts := []string{"refund-timeline/v1", c.ID}
	for i, event := range c.Events {
		a, ok := w.Artifacts[event.Artifact]
		if !ok || a.ID != event.Artifact || !evidence.IsHash(a.digest) || (i == 0 && a.digest != original) {
			return nil
		}
		parts = append(parts, event.Artifact, a.digest)
	}
	raw, err = json.Marshal(parts)
	if err != nil {
		return nil
	}
	return &timelineRef{Artifact: c.Events[0].Artifact, Revision: evidence.HashBytes(raw), OriginalDigest: original}
}

func (s *session) matchesTimeline(id string, ref timelineRef) bool {
	c := s.current.byID[id]
	current := s.current.refundTimelineRef(c)
	return current != nil && *current == ref && s.access.scope.allows(c.Scope)
}

func (s *session) refundTimeline(res http.ResponseWriter, req *http.Request) {
	s.showRefundTimeline(res, req, refundreview.ReplayTimeline)
}

func (s *session) showRefundTimeline(res http.ResponseWriter, req *http.Request, replay func(context.Context) (refundreview.Timeline, error)) {
	var ref timelineRef
	raw, err := io.ReadAll(http.MaxBytesReader(res, req.Body, 1024))
	if req.URL.RawQuery != "" || err != nil || ingest.DecodeDocument(raw, &ref) != nil || ref.Artifact == "" ||
		!evidence.IsHash(ref.Revision) || !evidence.IsHash(ref.OriginalDigest) {
		http.Error(res, "expected the selected refund report", http.StatusBadRequest)
		return
	}
	id, p := req.PathValue("id"), actor(req)
	stale := func() { http.Error(res, "refresh the current refund case", http.StatusConflict) }
	s.mu.Lock()
	if !s.interactive || !p.can(verify) || !s.matchesTimeline(id, ref) {
		s.mu.Unlock()
		stale()
		return
	}
	// Bound simultaneous private stores without locking unrelated work
	// while Go evaluates and independently verifies the synthetic windows.
	if s.timelineActive {
		s.mu.Unlock()
		http.Error(res, "another replay is running", http.StatusTooManyRequests)
		return
	}
	s.timelineActive = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.timelineActive = false
		s.mu.Unlock()
	}()
	if req.Context().Err() != nil || !s.access.current(p) {
		requireSignIn(res)
		return
	}
	result, err := replay(req.Context())
	if err != nil || result.OriginalDigest != ref.OriginalDigest {
		http.Error(res, "unable to verify the synthetic timeline", http.StatusServiceUnavailable)
		return
	}
	// The same decision point binds the response and its audited read.
	// commit validates the lease in the transaction. The guarded writer
	// also rechecks it before the first byte for a protected workspace.
	s.mu.Lock()
	if req.Context().Err() != nil || !s.matchesTimeline(id, ref) {
		s.mu.Unlock()
		stale()
		return
	}
	err = s.commit(s.current, logChange(p, "refund-report", "", id))
	s.mu.Unlock()
	if err != nil {
		http.Error(res, "unable to record the timeline read", http.StatusServiceUnavailable)
		return
	}
	writeJSON(res, struct {
		CaseID   string `json:"case_id"`
		Artifact string `json:"artifact"`
		Revision string `json:"revision"`
		refundreview.Timeline
	}{id, ref.Artifact, ref.Revision, result})
}
