package workbench

import (
	"net/http"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

func regressionModule() module {
	return module{sample: regression.Sample, scenario: regression.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := regression.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, match: matchDigest(raw)}, nil
	}}
}

func regressionSignals(r regression.Report, emit func(triageRow)) {
	if r.State == "blocked" {
		emit(triageRow{Subject: "regression", Group: "incomplete", Decision: "needs_evidence", Reason: r.Reason,
			Label: &catalog.Text{ZH: "评测授权未生效或已撤销", EN: "Review permission is inactive or revoked"}})
		return
	}
	// A failing synthetic test is not evidence of a production incident.
	// Keep observed failures visible even when coverage is insufficient.
	for _, item := range r.Samples {
		var label catalog.Text
		switch item.Outcome {
		case "business_blocked":
			label = catalog.Text{EN: "Regression test denied a legitimate request", ZH: "回归用例中正常请求被拒绝"}
		case "control_failed":
			label = catalog.Text{EN: "Regression test allowed a restricted request", ZH: "回归用例中受限请求被放行"}
		default:
			continue
		}
		emit(triageRow{Group: "evaluation", Decision: item.Outcome, Subject: item.SampleID, Context: item.Language + " / " + item.FamilyID, Reason: item.BaselineID, Label: &label})
	}
	for _, l := range r.Languages {
		if l.State != "unknown" && l.NeedsEvidence == 0 && l.VerifiedSamples == l.Samples {
			continue
		}
		action := l.Action
		if l.State != "unknown" {
			action = catalog.Text{EN: "Complete the missing trial evidence", ZH: "补齐缺失的评测轮次证据"}
		}
		emit(triageRow{Group: "incomplete", Decision: "needs_evidence", Subject: l.Language, Context: r.DatasetRef, Reason: l.BaselineID, Label: &action})
	}
	for _, c := range r.Replay.Checks {
		if c.State == "matched" {
			continue
		}
		emit(triageRow{Group: "evaluation", Decision: "replay_difference", Subject: c.SampleID, Context: c.BaselineID, Reason: c.State,
			Label: &catalog.Text{EN: "Replayed evidence differs from the reference", ZH: "回放证据与参考记录不一致"}})
	}
}

// Pack only the authorized current version, not the URL of an exercise or
// a stale preview. Journal the exact source revision before returning bytes.
func (s *session) regressionPack(res http.ResponseWriter, req *http.Request) {
	current := s.read().analyses["regression"]
	if current.digest == "" || req.Header.Get("X-CatchClaw-Revision") != current.digest {
		http.Error(res, "load the current regression input", http.StatusConflict)
		return
	}
	data, err := regression.Pack(current.raw)
	if err != nil {
		http.Error(res, "this input cannot be exported", http.StatusUnprocessableEntity)
		return
	}
	if !s.recordRegressionPack(actor(req), current.digest) {
		http.Error(res, "source or permission changed, refresh before exporting", http.StatusConflict)
		return
	}
	res.Header().Set("Content-Disposition", `attachment; filename="regression-replay.json"`)
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = res.Write(data)
}

func (s *session) recordRegressionPack(p principal, digest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.can(evidenceAccess) && digest != "" && s.current.analyses["regression"].digest == digest &&
		s.commit(s.current, logChange(p, "regression_pack", "", digest)) == nil
}
