package workbench

import (
	"net/http"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/accessreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func accessReviewModule() module {
	return module{
		sample: accessreview.Sample, scenario: accessreview.Scenario,
		evaluate: func(raw []byte, _ snapshot) (analysis, error) {
			r, err := accessreview.Evaluate(raw)
			if err != nil {
				return analysis{}, err
			}
			return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
		},
	}
}

// Only project trusted reports retained by the CRM evaluator. A projection
// error leaves the matrix unavailable and cannot affect closure or a digest.
func policyFor(report any) *accessreview.PolicyReport {
	current, ok := report.(crmreview.Report)
	if !ok {
		return nil
	}
	result, err := accessreview.CompareCRM(current)
	if err != nil {
		return nil
	}
	return &result
}

type traceRequest struct {
	Revision  string `json:"revision"`
	RootID    string `json:"root_id"`
	Direction string `json:"direction"`
	MaxDepth  int    `json:"max_depth"`
}

type traceResponse struct {
	Revision string            `json:"revision"`
	Trace    catalog.Traversal `json:"trace"`
}

// This view can only query the catalog already visible to this caller. Use
// the offline command to replay a native source at different time cutoffs.
func (s *session) traceCatalog(res http.ResponseWriter, req *http.Request) {
	var q traceRequest
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 4096))
	if err != nil || ingest.DecodeDocument(raw, &q) != nil || q.Revision == "" || q.RootID == "" {
		http.Error(res, "expected a bounded catalog query", http.StatusBadRequest)
		return
	}
	result := s.read().analyses["catalog"]
	current, ok := result.report.(catalog.Report)
	if !ok || q.Revision != result.digest {
		http.Error(res, "reload the current catalog", http.StatusConflict)
		return
	}
	if !s.access.scope.includes(current.TenantID, current.Region, current.Environment) {
		http.Error(res, "catalog outside workspace scope", http.StatusForbidden)
		return
	}
	trace, err := catalog.TraceReport(current, catalog.TraceQuery{
		RootID: q.RootID, Direction: q.Direction, MaxDepth: q.MaxDepth,
	})
	if err != nil {
		http.Error(res, "expected a registered asset and a bounded direction and depth", http.StatusBadRequest)
		return
	}
	if s.read().analyses["catalog"].digest != q.Revision {
		http.Error(res, "reload the current catalog", http.StatusConflict)
		return
	}
	writeJSON(res, traceResponse{Revision: q.Revision, Trace: trace})
}
