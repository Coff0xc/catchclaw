package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inspection"
)

// This immutable plan uses only the operator's embedded synthetic sources.
// Its visibility and current selection remain local to each workspace.
var bundledInspection = sync.OnceValues(func() (*inspection.Plan, error) {
	raw, err := material.ReadFile("material/supply.json")
	if err != nil {
		return nil, err
	}
	return inspection.New(raw)
})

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
	plan, err := bundledInspection()
	if err != nil {
		return err
	}
	engine, err := dispatch.AttachWithPlan(s.db, raw, s.current.dispatchDigest, plan)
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
	InspectionPlan *dispatch.InspectionPreview `json:"inspection_plan,omitempty"`
	OwnerDelivery  *ownerSummary               `json:"owner_delivery,omitempty"`
	Links          map[string]string           `json:"links"`
	ScheduleError  bool                        `json:"schedule_error"`
	Navigation     *feedNavigation             `json:"source_navigation,omitempty"`
	ArchiveStatus  map[string]string           `json:"archive_status,omitempty"`
	GatewayTask    string                      `json:"gateway_task,omitempty"`
	CurrentReceipt *dispatch.ReceiptWindow     `json:"current_receipt,omitempty"`
}

func (s *session) viewChecks() checkView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkViewLocked()
}

func (s *session) checkViewLocked() checkView {
	return s.checkViewForLocked(principal{})
}

func (s *session) checkViewForLocked(p principal) checkView {
	result := checkView{Snapshot: s.checkState, Links: map[string]string{}, ScheduleError: s.checkError}
	if p.can(readCases) {
		result.InspectionPlan = s.checks.PreviewInspection(result.Snapshot)
		if result.InspectionPlan != nil && !p.can(manage) {
			result.InspectionPlan.Selection = ""
		}
	}
	now := time.Now().UTC()
	result.GatewayTask = result.Snapshot.GatewayTask(now)
	result.CurrentReceipt = result.Snapshot.CurrentReceipt(now)
	if len(result.PastChecks) > 0 {
		result.ArchiveStatus = make(map[string]string, len(result.PastChecks))
		for _, p := range result.PastChecks {
			result.ArchiveStatus[p.Task.ID] = p.ArchiveStatus(result.Snapshot, now)
		}
	}
	scope := result.Scope
	for _, t := range result.Tasks {
		key := caseKey{Scope: scoped(scope.TenantID, scope.Region, scope.Scope), Kind: "ingress", Subject: t.Subject, Binding: t.BindingID, Route: t.RouteRef}
		id, err := key.id()
		if err == nil && s.current.byID[id] != nil {
			result.Links[t.ID] = id
		}
	}
	if s.access.ownerRealm != "" {
		result.OwnerDelivery = s.deliveryAuthorityLocked(now).ownerSummary(s.current, result, p)
		result.Tasks = slices.Clone(result.Tasks)
		for i := range result.Tasks {
			result.Tasks[i].ResultDigest = ""
		}
	}
	return result
}

func (s *session) getChecks(res http.ResponseWriter, req *http.Request) {
	p := actor(req)
	query, err := url.ParseQuery(req.URL.RawQuery)
	s.mu.RLock()
	// A selected handoff and its evidence must come from one publication.
	// Keep ordinary check reads independent of optional inspection state.
	if err != nil || (query.Has("inspection") || query.Has("version")) && !s.inspectionQueueLocked(p).matches(query) {
		s.mu.RUnlock()
		http.Error(res, "inspection changed, refresh the list", http.StatusConflict)
		return
	}
	view := s.checkViewForLocked(p)
	view.Navigation = s.current.feedNavigation(view, time.Now().UTC())
	s.mu.RUnlock()
	writeJSON(res, view)
}

func (s *session) exampleReceipt(res http.ResponseWriter, req *http.Request) {
	checks := s.viewChecks()
	view := checks.Snapshot
	var cmd dispatch.Command
	var ok bool
	if req.URL.RawQuery == "" && checks.CurrentReceipt != nil {
		cmd, ok = dispatch.CurrentExample(view, checks.CurrentReceipt.TaskID, time.Now().UTC())
	} else if q, err := url.ParseQuery(req.URL.RawQuery); err == nil && len(q) == 1 && len(q["current_task"]) == 1 {
		cmd, ok = dispatch.CurrentExample(view, q.Get("current_task"), time.Now().UTC())
	} else if err == nil && len(q) == 1 && len(q["archive_task"]) == 1 {
		cmd, ok = dispatch.ExampleArchive(view, q.Get("archive_task"), time.Now().UTC())
	} else if err == nil && len(q) == 2 && len(q["gateway_task"]) == 1 && len(q["sample"]) == 1 {
		cmd, ok = dispatch.ExampleGateway(view, q.Get("gateway_task"), q.Get("sample"), time.Now().UTC())
	}
	if !ok {
		http.NotFound(res, req)
		return
	}
	writeJSON(res, cmd)
}

// Match an original receipt file to the exact row selected by the operator.
// Keep the bytes on the ordinary strict decoder path. A file cannot select
// an action, round or task on behalf of the uploader.
func selectArchive(req *http.Request, cmd *dispatch.Command) bool {
	if req.Pattern != "POST /api/checks" || cmd.Action != "receipt" || cmd.Receipt == nil || cmd.ArchiveRound != 0 {
		return false
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["archive_task"]) != 1 || len(q["archive_round"]) != 1 ||
		q.Get("archive_task") == "" || q.Get("archive_task") != cmd.Receipt.TaskID {
		return false
	}
	round, err := strconv.ParseUint(q.Get("archive_round"), 10, 64)
	if err != nil || round == 0 {
		return false
	}
	cmd.Action, cmd.ArchiveRound = dispatch.ArchiveReceipt, round
	return true
}

func (s *session) applyChecks(res http.ResponseWriter, req *http.Request) {
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, ingest.MaxInputBytes))
	var cmd dispatch.Command
	if err != nil || ingest.DecodeDocument(raw, &cmd) != nil || cmd.Action == "" || len(req.Header.Values("X-CatchClaw-Grant")) > 1 {
		http.Error(res, "expected a single check command", http.StatusBadRequest)
		return
	}
	if req.URL.RawQuery != "" && !selectArchive(req, &cmd) {
		http.Error(res, "select the original check and upload its receipt", http.StatusBadRequest)
		return
	}
	isSourceReply := cmd.Action == "receipt" && cmd.Receipt != nil ||
		(cmd.Action == "observe" || cmd.Action == "change") && cmd.Observation != nil
	if req.Pattern == "POST /api/checks/receipt" && !isSourceReply {
		http.Error(res, "upload a receipt, external observation or gateway event", http.StatusBadRequest)
		return
	}
	p := actor(req)
	if (cmd.Action == dispatch.IncludeChecks || cmd.Action == dispatch.IngressOnly) && !p.can(manage) {
		http.Error(res, "inspections require an operator", http.StatusForbidden)
		return
	}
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
	return s.advanceLocked(cmd, now, p, grant)
}

func (s *session) advanceLocked(cmd *dispatch.Command, now time.Time, p principal, grant string) error {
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
	var timer dispatch.OwnerTimer
	var err error
	if s.access.ownerRealm != "" {
		timer, err = s.ownerControl(cmd, now, p)
		if err != nil {
			return err
		}
	}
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
		if err := s.writeChange(tx, &next, record); err != nil {
			return err
		}
		if s.access.ownerRealm != "" {
			final := time.Now().UTC()
			if final.Before(now) {
				final = now
			}
			current, err := s.ownerControl(cmd, final, p)
			if err != nil || current != timer {
				return errAccessChanged
			}
		}
		return nil
	}
	var state dispatch.Snapshot
	if s.access.ownerRealm != "" {
		state, err = s.checks.AdvanceWithOwner(cmd, now, timer, join)
	} else if cmd != nil {
		state, err = s.checks.ApplyTo(*cmd, now, join)
	} else {
		state, err = s.checks.TickTo(now, join)
	}
	if err != nil {
		return err
	}
	s.checkState = trimCheckReports(state)
	if action != dispatch.ArchiveReceipt && action != dispatch.ClaimedGateway {
		s.checkError = false
	}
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
			if s.access.ownerRealm != "" && t.Subject == ownerDemoSubject {
				timer := s.deliveryAuthorityLocked(now).ownerTimer(s.current, v)
				if timer.Covers(t) {
					continue
				}
			}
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
