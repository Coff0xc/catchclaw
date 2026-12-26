package workbench

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func (s *session) allowTicket(res http.ResponseWriter) bool {
	if s.access.scope != (boundary{}) && s.access.scope != ticketScope() {
		http.Error(res, "ticket exercise outside workspace scope", http.StatusForbidden)
		return false
	}
	return true
}

func (s *session) ticketTemplate(res http.ResponseWriter, req *http.Request) {
	if !s.allowTicket(res) {
		return
	}
	if req.URL.RawQuery != "" {
		http.Error(res, "unknown ticket format", http.StatusBadRequest)
		return
	}
	name, bundle := strings.CutPrefix(req.PathValue("scenario"), "bundle-")
	in, err := ticketFixture(name)
	if err != nil {
		http.NotFound(res, req)
		return
	}
	var raw []byte
	filename := "ticket-exchange.json"
	if bundle {
		filename = "ticket-bundle.json"
		raw, err = ticketScenario(name)
	} else {
		raw, err = json.MarshalIndent(in, "", "  ")
	}
	if err != nil {
		http.Error(res, "ticket exercise unavailable", http.StatusInternalServerError)
		return
	}
	res.Header().Set("Content-Disposition", "attachment; filename="+filename)
	res.Header().Set("Content-Type", "application/json")
	_, _ = res.Write(raw)
}

func (s *session) ticketExample(res http.ResponseWriter, req *http.Request) {
	if !s.allowTicket(res) {
		return
	}
	raw, err := ticketScenario(req.PathValue("scenario"))
	if err != nil {
		http.NotFound(res, req)
		return
	}
	r, err := evaluateTicketBundle(raw)
	if err != nil {
		http.Error(res, "ticket exercise unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(res, r)
}

// No originals or conclusions are accepted over this route. Reading a
// comparison never marks a case read or publishes a journal entry.
func (s *session) ticketCurrent(res http.ResponseWriter, req *http.Request) {
	if !s.allowTicket(res) {
		return
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, ticket.MaxBytes))
	if err != nil || req.URL.RawQuery != "" {
		http.Error(res, "invalid ticket input", http.StatusBadRequest)
		return
	}
	w := s.read()
	r, err := w.reconcileTicket(raw, actor(req))
	switch {
	case errors.Is(err, ticket.ErrScope):
		http.Error(res, "outside authorized ticket scope", http.StatusForbidden)
	case err != nil:
		http.Error(res, "invalid synthetic ticket exchange", http.StatusBadRequest)
	case s.read().head != w.head:
		http.Error(res, "workspace changed, retry the comparison", http.StatusConflict)
	default:
		if s.ticketQueue != nil {
			revision, err := s.ticketViewRevision(w, actor(req), raw)
			if err != nil {
				http.Error(res, "ticket comparison unavailable", http.StatusInternalServerError)
				return
			}
			if req.Pattern == "POST /api/tickets/queue" || req.Pattern == "POST /api/tickets/handoff" {
				s.compareTicketQueue(res, req, raw, r, w.head, revision)
				return
			}
			res.Header().Set(ticketRevisionHeader, revision)
		}
		writeJSON(res, r)
	}
}
