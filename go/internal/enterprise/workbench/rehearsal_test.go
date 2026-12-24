package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/rehearsal"
	"testing"
)

func TestRehearsalOfflineAndWorkbench(t *testing.T) {
	scenarios := []string{"default", "recovered", "lost-receipt", "duplicate", "restart", "conflict", "interrupted", "unknown", "drift", "expired", "revoked", "out-of-scope", "compensate", "compensation-drift", "partial", "paused", "no-resume", "self-resume", "collateral", "leak", "missing-probe", "unverified-resume", "no-effect", "self-approval", "missing-approval", "missing-evidence", "recurrence", "wrong-plan", "late-approval", "business-regression"}
	checkOfflineModule(t, "rehearsal", rehearsal.Evaluate, scenarios, 0, 0, func(scenario string, r rehearsal.Report) {
		if !r.ReadOnly || r.CloseRecommended || r.OwnerRef == "" {
			t.Fatal("exercise changed a case")
		}
		var signals []triageRow
		rehearsalSignals(r, func(v triageRow) { signals = append(signals, v) })
		if r.Decision == "passed" {
			if len(signals) != 0 || len(r.Drill.Probes) != 24 || !r.Drill.Isolated || !r.Drill.Unaffected || r.Drill.RecoveryMS == nil || *r.Drill.RecoveryMS != 62000 || r.Handoff.Applications != 1 {
				t.Fatal("invalid recovery", scenario)
			}
		} else if len(signals) != 1 || signals[0].CaseID != "" || signals[0].Owner != r.OwnerRef || signals[0].Group == "risk" || r.Drill.RecoveryMS != nil {
			t.Fatal("incorrect exercise signal", scenario)
		}

	})
}

func TestRehearsalLinksOnlyExactPublishedInputs(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	h := s.handler(localHost)
	if v := request(h, "POST", "/api/analysis/rehearsal/sample"); v.Code != 200 || s.read().analysisPair("crm") != nil {
		t.Fatal("linked without source")
	}
	if v := request(h, "POST", "/api/analysis/crm/sample"); v.Code != 200 {
		t.Fatal(v.Body)
	}
	check := func() string {
		w := s.read()
		a, b := w.analysisView("crm").Pair, w.analysisView("rehearsal").Pair
		if a == nil || b == nil || a.Module != "rehearsal" || b.Module != "crm" || a.Revision != b.Revision || a.Revision == "" {
			t.Fatal("exact inputs not linked", a, b)
		}
		return b.Revision
	}
	revision := check()
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	if s, err = newSession(dir, ""); err != nil {
		t.Fatal(err)
	}
	if check() != revision {
		t.Fatal("pair revision drifted")
	}
	before := s.read()
	changed, err := rehearsal.Scenario("duplicate")
	if err != nil || updateAnalysis(s.handler(localHost), "rehearsal", before.analyses["rehearsal"].digest, changed).Code != 200 || check() == revision {
		t.Fatal("pair revision unchanged after new delivery")
	}
	w := s.read()
	other := w.analyses["crm"]
	other.scope.Region = "other"
	w.analyses = map[string]analysis{"crm": other, "rehearsal": w.analyses["rehearsal"]}
	if w.analysisPair("rehearsal") != nil {
		t.Fatal("scope not checked")
	}
	raw, err := rehearsal.Scenario("missing-evidence")
	if err != nil || updateAnalysis(s.handler(localHost), "rehearsal", w.analyses["rehearsal"].digest, raw).Code != 200 {
		t.Fatal("replace failed")
	}
	if s.read().analysisPair("crm") != nil || s.read().analysisPair("rehearsal") != nil {
		t.Fatal("evidence from a different batch was linked")
	}
	if matchDigest([]byte("broken")) != "" || embeddedInput("crm", []byte("broken")).digest != "" {
		t.Fatal("malformed pair")
	}
}
