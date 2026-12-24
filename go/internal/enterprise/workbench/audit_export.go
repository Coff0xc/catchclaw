package workbench

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	bolt "go.etcd.io/bbolt"
)

var errAuditChanged = errors.New("refresh the audit cursor and check the original pending page or receipt")

func (s *session) auditExportStatus(w http.ResponseWriter, r *http.Request) {
	s.auditExport(w, r, "status")
}
func (s *session) auditExportPage(w http.ResponseWriter, r *http.Request) {
	s.auditExport(w, r, "page")
}
func (s *session) auditExportVerify(w http.ResponseWriter, r *http.Request) {
	s.auditExport(w, r, "verify")
}
func (s *session) auditExportReceipt(w http.ResponseWriter, r *http.Request) {
	s.auditExport(w, r, "receipt")
}
func (s *session) auditExportFailed(w http.ResponseWriter, r *http.Request) {
	s.auditExport(w, r, "failed")
}

type auditRequest struct {
	operation, revision string
	receipt             auditAck
}

func parseAuditRequest(req *http.Request, op string) (auditRequest, error) {
	cmd := auditRequest{operation: op}
	if req.URL.RawQuery != "" || req.URL.ForceQuery {
		return cmd, errAuditPacket
	}
	if op != "status" {
		cmd.revision = req.Header.Get("X-CatchClaw-Revision")
		if len(req.Header.Values("X-CatchClaw-Revision")) != 1 || !auditHash(cmd.revision) {
			return cmd, errAuditChanged
		}
	}
	limit := 0
	switch op {
	case "verify":
		limit = MaxAuditPageBytes
	case "receipt":
		limit = 4096
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return cmd, errAuditPacket
	}
	switch op {
	case "verify":
		cmd.receipt, err = checkAuditPage(raw)
		if err != nil {
			return cmd, err
		}
	case "receipt":
		if !readAuditJSON(raw, &cmd.receipt) || !cmd.receipt.valid() {
			return cmd, errAuditPacket
		}
	}
	return cmd, nil
}

// prepare only chooses the next journal event. A status read, independent
// verification, repeated download or duplicate receipt has no side effects.
func (l *auditLedger) prepare(cmd auditRequest) (string, error) {
	switch cmd.operation {
	case "status":
		return "", nil
	case "page":
		if l.pending == nil {
			if l.acknowledged == nil && l.eligible == 0 || l.acknowledged != nil && l.eligible == l.acknowledged.Through {
				return "", errAuditChanged
			}
			return auditPending, nil
		}
		if l.state == "failed" {
			return auditRetried, nil
		}
		return "", nil
	case "failed":
		if l.pending == nil {
			return "", errAuditChanged
		}
		if l.state == "failed" {
			return "", nil
		}
		return auditFailed, nil
	case "receipt", "verify":
		if cmd.operation == "receipt" && l.pending == nil && l.acknowledged != nil && cmd.receipt == *l.acknowledged {
			return "", nil
		}
		if l.pending == nil || l.state == "failed" || cmd.receipt != l.pending.ack() {
			return "", errAuditChanged
		}
		if cmd.operation == "receipt" {
			return auditAcknowledged, nil
		}
		return "", nil
	default:
		return "", errAuditChanged
	}
}

type auditResult struct {
	status auditStatus
	page   *auditPage
}

// Do not hold the workspace write lock over disk reads or client input.
// Re-check the exact observed revision after the read transaction closes,
// then use the ordinary atomic journal/lease path to publish one marker.
func (s *session) applyAuditRequest(req *http.Request, cmd auditRequest) (auditResult, error) {
	var l auditLedger
	expected := s.read()
	var action, target string
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := l.restore(req.Context(), tx, s.access.scope, expected); err != nil {
			return err
		}
		if cmd.operation != "status" && l.status(expected.head).Revision != cmd.revision {
			return errAuditChanged
		}
		var err error
		action, err = l.prepare(cmd)
		if err != nil || action == "" {
			return err
		}
		var seed string
		if action == auditPending && l.source == "" {
			// This public per-stream salt has no authority. It survives
			// restart and backup in the first standard journal marker.
			seed = auditID(rand.Text())
		}
		target, err = l.transition(tx.Bucket(journal), action, seed)
		return err
	})
	if err != nil {
		// A different writer can commit between s.read and db.View.
		// Distinguish this ordinary revision race from damaged history.
		if s.read().head != expected.head {
			return auditResult{}, errAuditChanged
		}
		return auditResult{}, err
	}
	p := actor(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current.head != expected.head || s.current.sequence != expected.sequence {
		return auditResult{}, errAuditChanged
	}
	if !p.can(auditAccess) || !s.access.current(p) {
		return auditResult{}, errAccessChanged
	}
	if action != "" {
		if err = s.commit(s.current, logChange(p, action, "", target)); err != nil {
			return auditResult{}, err
		}
	}
	return auditResult{status: l.status(s.current.head), page: l.pending}, nil
}

func (s *session) auditExport(res http.ResponseWriter, req *http.Request, op string) {
	if s.db == nil || s.access.path == "" || !s.access.scope.valid() || !actor(req).can(auditAccess) {
		http.Error(res, "a protected persistent workspace administrator is required", http.StatusForbidden)
		return
	}
	cmd, err := parseAuditRequest(req, op)
	var out auditResult
	if err == nil {
		out, err = s.applyAuditRequest(req, cmd)
	}
	switch {
	case errors.Is(err, errAccessChanged):
		requireSignIn(res)
	case errors.Is(err, errAuditPacket):
		http.Error(res, errAuditPacket.Error(), http.StatusBadRequest)
	case errors.Is(err, errAuditChanged):
		http.Error(res, errAuditChanged.Error(), http.StatusConflict)
	case err != nil:
		http.Error(res, "audit history unavailable, check the current workspace", http.StatusInternalServerError)
	case op == "page" || op == "verify":
		var v any = out.page
		file := "audit-page.json"
		if op == "verify" {
			v = cmd.receipt
			file = "audit-receipt.json"
		}
		data, marshalErr := json.Marshal(v)
		if marshalErr != nil || len(data) > MaxAuditPageBytes {
			http.Error(res, "audit page unavailable", http.StatusInternalServerError)
			return
		}
		res.Header().Set("Content-Type", "application/json; charset=utf-8")
		res.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
		_, _ = res.Write(data)
	default:
		writeJSON(res, out.status)
	}
}
