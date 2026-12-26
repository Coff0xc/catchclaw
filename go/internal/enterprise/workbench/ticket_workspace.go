package workbench

import (
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const ticketRevisionHeader = "X-CatchClaw-Ticket-Revision"

func validateTicketDirectories(set *flag.FlagSet, state, queue, initPath, reports string) error {
	enabled := false
	set.Visit(func(f *flag.Flag) {
		if f.Name == "ticket-queue" {
			enabled = true
		}
	})
	if !enabled {
		return nil
	}
	invalid := errors.New("--ticket-queue requires an independent, initialized directory in interactive mode")
	if queue == "" || initPath != "" || reports != "" {
		return invalid
	}
	if state == "" {
		return nil
	}
	a, err := filepath.Abs(state)
	b, other := filepath.Abs(queue)
	if err != nil || other != nil {
		return invalid
	}
	inside := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && filepath.IsLocal(rel)
	}
	if inside(a, b) || inside(b, a) {
		return invalid
	}
	first, err := os.Stat(a)
	second, other := os.Stat(b)
	if err == nil && other == nil && os.SameFile(first, second) {
		return invalid
	}
	return nil
}

// Register only at startup. A failed registration stays held until restart.
// It must not attach a path created by another process on the first HTTP read.
func (s *session) attachTicketQueue(dir string) error {
	if s.access.scope != (boundary{}) && s.access.scope != ticketScope() {
		return errors.New("ticket queue outside workspace scope")
	}
	raw, err := ticketScenario("default")
	if err != nil {
		return err
	}
	report, err := evaluateTicketBundle(raw)
	if err != nil {
		return err
	}
	var b ticketBundle
	if err = json.Unmarshal(raw, &b); err != nil {
		return err
	}
	s.ticketQueue, err = ticket.OpenWorkspaceQueue(dir, b.Exchange, report)
	if err != nil {
		s.ticketQueue = &ticket.WorkspaceQueue{}
	}
	return err
}

func (s *session) ticketViewRevision(w snapshot, p principal, raw []byte) (string, error) {
	return evidence.HashValue([]string{"ticket-view/v1", s.ticketQueue.Reference(), w.head, p.Name, p.Role, evidence.HashBytes(raw)})
}

type ticketQueueResponse struct {
	ticket.LocalComparison
	CanExport bool `json:"can_export"`
}

func (s *session) compareTicketQueue(res http.ResponseWriter, req *http.Request, raw []byte, r ticket.Report, head, revision string) {
	if len(req.Header.Values(ticketRevisionHeader)) != 1 || req.Header.Get(ticketRevisionHeader) != revision {
		http.Error(res, "compare current cases again", http.StatusConflict)
		return
	}
	result, handoff := s.ticketQueue.Compare(raw, r)
	if s.read().head != head {
		http.Error(res, "workspace changed, retry the comparison", http.StatusConflict)
		return
	}
	if req.Pattern == "POST /api/tickets/handoff" {
		if handoff == nil {
			http.Error(res, "local handoff unavailable", http.StatusConflict)
			return
		}
		res.Header().Set("Content-Disposition", "attachment; filename=ticket-handoff.json")
		writeJSON(res, handoff)
		return
	}
	if !actor(req).can(manage) {
		handoff = nil
		for i := range result.Rows {
			result.Rows[i].Receipt = ""
			result.Rows[i].To = ""
		}
	}
	writeJSON(res, ticketQueueResponse{LocalComparison: result, CanExport: handoff != nil})
}
