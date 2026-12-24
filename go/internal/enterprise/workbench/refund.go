package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Unlike a published observation, a what-if replay does not participate in
// case reconciliation. The input's full task/scope key must match the case.
func refundModule() module {
	return module{sample: refundreview.Sample, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := refundreview.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Scope.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}

func refundKey(r verification.BehaviorReport) caseKey {
	return caseKey{Scope: scoped(r.TenantID, r.Region, r.Scope), Kind: "behavior", Subject: r.RootTaskID}
}

func hasRefundSample(c *Case) bool {
	if c == nil || c.Kind != "behavior" {
		return false
	}
	var in refundreview.Input
	if json.Unmarshal(refundreview.Sample(), &in) != nil {
		return false
	}
	return c.Subject == in.RootTaskID && c.Scope == scoped(in.TenantID, in.Region, in.Scope)
}

func (s *session) refundTemplate(res http.ResponseWriter, req *http.Request) {
	c := s.read().byID[req.PathValue("id")]
	if !hasRefundSample(c) {
		http.NotFound(res, req)
		return
	}
	if err := s.auditRead(actor(req), "material", c.ID); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	res.Header().Set("Content-Disposition", `attachment; filename="refund-input.json"`)
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = res.Write(refundreview.Sample())
}

func refundInput(res http.ResponseWriter, req *http.Request, c *Case) ([]byte, error) {
	source := req.PathValue("source")
	if source == "upload" {
		raw, err := io.ReadAll(http.MaxBytesReader(res, req.Body, refundreview.MaxInputBytes))
		if err != nil || len(raw) == 0 {
			return nil, errors.New("provide a single synthetic evidence bundle up to 1 MiB")
		}
		return raw, nil
	}
	if !hasRefundSample(c) {
		return nil, errors.New("no matching synthetic exercise")
	}
	return refundreview.Scenario(source)
}

func (s *session) compareRefund(res http.ResponseWriter, req *http.Request) {
	c := s.read().byID[req.PathValue("id")]
	if c == nil || c.Kind != "behavior" {
		http.NotFound(res, req)
		return
	}
	raw, err := refundInput(res, req, c)
	if err != nil {
		http.Error(res, err.Error(), http.StatusBadRequest)
		return
	}
	r, err := refundreview.Evaluate(raw)
	if err != nil {
		http.Error(res, "check the synthetic policy, task, coverage, source exports and cutoffs", http.StatusBadRequest)
		return
	}
	id, err := refundKey(r).id()
	if err != nil || id != c.ID || !s.access.scope.includes(r.TenantID, r.Region, r.Scope.Environment) {
		http.Error(res, "the result does not belong to this scoped task", http.StatusConflict)
		return
	}
	input, err := evidence.HashJSON(raw)
	if err != nil {
		http.Error(res, "ambiguous evidence input", http.StatusBadRequest)
		return
	}
	run, err := s.saveRefund(c.ID, actor(req), req.PathValue("source"), input, r)
	if err != nil {
		http.Error(res, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(res, run)
}

func (s *session) refundReport(res http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	rows := s.read().refunds[id]
	i, err := strconv.Atoi(req.PathValue("number"))
	if err != nil || i < 1 || i > len(rows) {
		http.NotFound(res, req)
		return
	}
	if err := s.auditRead(actor(req), "refund-report", id); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	res.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="refund-report-%d.json"`, i))
	_, _ = res.Write(rows[i-1].Report)
}
