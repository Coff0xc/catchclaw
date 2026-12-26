package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// The bundled ingress driver operates on a single declared scope. Never
// register the routes or start a scheduler for a different workspace.
func (s *session) attachChecks() error {
	if !s.access.scope.includes("example-enterprise", "eu-demo", "prod-sim") {
		return nil
	}
	raw, err := material.ReadFile("material/perimeter.json")
	if err != nil {
		return err
	}
	engine, err := dispatch.Attach(s.db, raw, s.current.dispatchDigest)
	if err != nil {
		return err
	}
	initial, err := engine.View()
	if err != nil || initial.Authorized && !s.access.scope.includes(initial.Scope.TenantID, initial.Scope.Region, initial.Scope.Environment) {
		_ = engine.Close()
		return errors.New("invalid scheduler scope")
	}
	s.checks = engine
	s.checkState = trimCheckReports(initial)
	return nil
}

func trimCheckReports(view dispatch.Snapshot) dispatch.Snapshot {
	view.Reports = nil
	return view
}

type checkView struct {
	dispatch.Snapshot
	Links         map[string]string `json:"links"`
	ScheduleError bool              `json:"schedule_error"`
	Navigation    *feedNavigation   `json:"source_navigation,omitempty"`
}

func (s *session) viewChecks() checkView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkViewLocked()
}

func (s *session) checkViewLocked() checkView {
	result := checkView{Snapshot: s.checkState, Links: map[string]string{}, ScheduleError: s.checkError}
	scope := result.Scope
	for _, t := range result.Tasks {
		key := caseKey{Scope: scoped(scope.TenantID, scope.Region, scope.Scope), Kind: "ingress", Subject: t.Subject, Binding: t.BindingID, Route: t.RouteRef}
		id, err := key.id()
		if err == nil && s.current.byID[id] != nil {
			result.Links[t.ID] = id
		}
	}
	return result
}

func (s *session) getChecks(res http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	view := s.checkViewLocked()
	view.Navigation = s.current.feedNavigation(view, time.Now().UTC())
	s.mu.RUnlock()
	writeJSON(res, view)
}

func (s *session) exampleReceipt(res http.ResponseWriter, req *http.Request) {
	cmd, ok := dispatch.ExampleReceipt(s.viewChecks().Snapshot)
	if !ok {
		http.NotFound(res, req)
		return
	}
	writeJSON(res, cmd)
}

func (s *session) applyChecks(res http.ResponseWriter, req *http.Request) {
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, ingest.MaxInputBytes))
	var cmd dispatch.Command
	if err != nil || ingest.DecodeDocument(raw, &cmd) != nil || cmd.Action == "" || len(req.Header.Values("X-CatchClaw-Grant")) > 1 {
		http.Error(res, "expected a single check command", http.StatusBadRequest)
		return
	}
	isSourceReply := cmd.Action == "receipt" && cmd.Receipt != nil ||
		(cmd.Action == "observe" || cmd.Action == "change") && cmd.Observation != nil
	if req.Pattern == "POST /api/checks/receipt" && !isSourceReply {
		http.Error(res, "upload a receipt, external observation or gateway event", http.StatusBadRequest)
		return
	}
	p := actor(req)
	if cmd.Action == "resume" && !p.can(auditAccess) {
		http.Error(res, "only a local administrator can renew the source grant", http.StatusForbidden)
		return
	}
	if err := s.advance(&cmd, time.Now().UTC(), p, req.Header.Get("X-CatchClaw-Grant")); err != nil {
		http.Error(res, fmt.Sprintf("%.240s", err), http.StatusConflict)
		return
	}
	writeJSON(res, s.viewChecks())
}

func (s *session) advance(cmd *dispatch.Command, now time.Time, p principal, grant string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checks == nil {
		return errors.New("dispatch is outside the current scope")
	}
	action := "periodic"
	if cmd == nil && !s.activeTimer(p) || cmd != nil && p.Role == "service" {
		return errAccessChanged
	}
	if cmd != nil {
		action = cmd.Action
		if grant != strconv.FormatUint(s.checkState.Grant, 10) {
			return errors.New("the source grant changed")
		}
	}
	next := s.current
	join := func(tx *bolt.Tx, reports []json.RawMessage, digest string) error {
		if len(reports) > 0 {
			files := make([]Artifact, 0, len(reports))
			for _, raw := range reports {
				files = append(files, Artifact{Filename: "dispatch-" + action + ".json", Raw: raw})
			}
			merged, err := next.merge(files)
			if err != nil {
				return err
			}
			next = merged
		}
		record := logChange(p, "dispatch", "", action)
		record.DispatchDigest = digest
		next.dispatchDigest = digest
		record.At = now.UTC()
		return s.writeChange(tx, &next, record)
	}
	var state dispatch.Snapshot
	var err error
	if cmd != nil {
		state, err = s.checks.ApplyTo(*cmd, now, join)
	} else {
		state, err = s.checks.TickTo(now, join)
	}
	if err != nil {
		return err
	}
	s.checkState = trimCheckReports(state)
	s.checkError = false
	s.current = next
	return nil
}

func (s *session) due(now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.checkState
	if !v.Authorized {
		return false
	}
	if v.Enabled && !now.Before(v.NextAt) {
		return true
	}
	for _, t := range v.Tasks {
		if (t.Status == "assigned" || t.Status == "needs_evidence" || t.Status == "escalated") && !t.Overdue && !now.Before(t.DueAt) {
			return true
		}
	}
	for _, l := range v.Leads {
		if l.Status == "excluded" && !now.Before(l.ExcludedUntil) {
			return true
		}
	}
	return false
}

func (s *session) pulse(now time.Time) {
	if !s.due(now) {
		return
	}
	if err := s.advance(nil, now, s.timerPrincipal(), ""); err != nil {
		s.mu.Lock()
		s.checkError = true
		s.mu.Unlock()
	}
}

// Start only after the loopback listener has been acquired. No request or
// open browser is needed. The timer stops before the database is closed.
func (s *session) schedule(parent context.Context) func() {
	if s.checks == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		s.pulse(time.Now().UTC())
		for {
			select {
			case now := <-ticker.C:
				s.pulse(now.UTC())
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() { cancel(); <-stopped }
}
