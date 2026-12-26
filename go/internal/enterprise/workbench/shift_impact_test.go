package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const shiftImpactPath = "/api/shift/impact/review"

func driveImpactShift(t *testing.T, h http.Handler, token string, steps int) shiftView {
	t.Helper()
	for _, step := range []string{"change", "repair", "follow", "claim", "discovery", "upgrade", "rollback"}[:steps] {
		v := readShift(t, h, token)
		if v.Next != step || v.ImpactRevision != "" {
			t.Fatalf("unexpected step %s or early impact", v.Next)
		}
		r := postedCheck(h, token, "/api/shift/"+step, exerciseBody(guidedPlan{Revision: v.Revision}))
		if r.Code != 200 {
			t.Fatalf("apply %s: %d", step, r.Code)
		}
	}
	return readShift(t, h, token)
}

func reviewImpact(t *testing.T, h http.Handler, token string, v shiftView) shiftImpact {
	t.Helper()
	if v.State != "complete" || v.Done != 7 || v.Next != "" || v.Revision != "" || !evidence.IsHash(v.ImpactRevision) {
		t.Fatal("missing separate business check")
	}
	r := postedCheck(h, token, shiftImpactPath, exerciseBody(guidedPlan{Revision: v.ImpactRevision}))
	var out shiftImpact
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &out) != nil || out.Distinct == nil ||
		r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected comparison %d %.100s", r.Code, r.Body.String())
	}
	for _, text := range []string{"T-17", "mcp-secondary", "mcp-unknown", "candidate-mcp", "plugin-other", "\"approvals\"", "\"witnesses\"", "\"claim\""} {
		if bytes.Contains(r.Body.Bytes(), []byte(text)) {
			t.Fatalf("extraneous source: %s", text)
		}
	}
	return out
}

func TestShiftImpactReadOnlyReplay(t *testing.T) {
	dir := t.TempDir()
	s := retainedExercise(t, dir, "", "", "")
	h := s.handler(localHost)
	initial := driveImpactShift(t, h, "", 7)
	if initial.Gateway == nil {
		t.Fatal("missing shift gateway")
	}
	for _, path := range []string{"/api/cases/" + initial.Gateway.ID + "/brief", "/api/reports/r1"} {
		if res := request(h, "GET", path); res.Code != 200 {
			t.Fatal("read audit", path, res.Code)
		}
	}
	before := s.read()
	if len(before.Artifacts) != 9 || len(before.Cases) != 14 || len(before.audit) != 9 {
		t.Fatal("incomplete exercise")
	}
	out := reviewImpact(t, h, "", initial)
	if d := out.Distinct; d.Cases != 2 || d.Calls != 2 || d.Effects != 2 || d.Delivered != 1 || len(out.Report.Cases) != 2 ||
		len(out.Calls) != 2 || len(out.ConfiguredOnly) != 1 || out.ConfiguredOnly[0].AgentID != "case-analyst" ||
		out.ConfiguredOnly[0].Called != 0 || !slices.Contains(out.ConfiguredOnly[0].Evidence, "configured-case-analyst") {
		t.Fatal("incorrect distinct rollup", d)
	}
	if out.Report.At.Format(time.RFC3339) != "2026-12-20T12:42:00Z" || out.Report.KnownAt.Format(time.RFC3339) != "2026-12-20T12:55:00Z" {
		t.Fatal("source cutoffs changed")
	}
	for i, subject := range []string{"support-mcp", "mcp-live"} {
		c := out.Report.Cases[i]
		id := subjectID(t, s, subject)
		if c.CaseID != id || c.AssetID != subject || c.CaseDigest != before.caseHistoryDigest(before.byID[id]) ||
			c.Artifact != before.byID[id].Events[0].Artifact || c.State != "linked" || len(c.Links) != 2 || len(c.Gaps) != 0 {
			t.Fatal("incorrect current case", subject)
		}
		for _, l := range c.Links {
			if !slices.Contains(l.Evidence, "shift-"+c.Kind+"-"+l.CallID) ||
				!slices.Contains(l.Evidence, "shift-permit-"+c.Kind) {
				t.Fatal("shared witness", l.CallID)
			}
		}
	}
	for i, c := range out.Calls {
		suffix := fmt.Sprint(i)
		a := c.Authorization
		if a.Decision != "expected" || !slices.Equal(a.GrantIDs, []string{"root-301", "worker-301"}) ||
			c.AgentID != "case-publisher" || c.TaskID != "task-301" || c.CallID != "call-"+suffix || c.Effect != "completed" ||
			c.ReceiptID != "receipt-"+suffix || a.ID != c.FindingID || a.OperationID != c.OperationID ||
			a.CallID != c.CallID || c.Transfer != []string{"delivered", "not_requested"}[i] || len(c.Proof) != 5-i {
			t.Fatal("wrong business evidence", i)
		}
		for n, e := range c.Proof {
			if n > 0 && e.At.Before(c.Proof[n-1].At) {
				t.Fatal("evidence not in event order")
			}
			if !slices.Contains(c.Evidence, e.EvidenceRef) || !slices.Contains(a.EvidenceRefs, e.EvidenceRef) ||
				e.At.After(out.Report.At) || e.KnownAt.After(out.Report.KnownAt) {
				t.Fatal("incorrect proof", e.EvidenceRef)
			}
		}
	}
	want, _ := evidence.HashValue(out)
	if got, _ := evidence.HashValue(reviewImpact(t, h, "", readShift(t, h, ""))); got != want {
		t.Fatal("repeated comparison changed")
	}
	if after := s.read(); after.head != before.head || after.sequence != before.sequence || len(after.analyses) != 0 ||
		after.caseCoverage().Business != nil || after.dispatchDigest != before.dispatchDigest {
		t.Fatal("comparison became a publication")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		if bucket := tx.Bucket(analysisBucket); bucket != nil && bucket.Stats().KeyN != 0 {
			return fmt.Errorf("persisted analysis")
		}
		return tx.Bucket(journal).ForEach(func(_, v []byte) error {
			for _, name := range []string{"shift-route-approval", "shift-permit-", "shift-mapping-", "shift-ingress-call", "case-publisher"} {
				if bytes.Contains(v, []byte(name)) {
					return fmt.Errorf("unexpected journal material %s", name)
				}
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s = retainedExercise(t, dir, "", "", "")
	if got, _ := evidence.HashValue(reviewImpact(t, s.handler(localHost), "", initial)); got != want || s.read().head != before.head {
		t.Fatal("restart changed reconstruction")
	}
}

func TestShiftImpactCLIAndSeparateHistories(t *testing.T) {
	s := retainedExercise(t, "", "", "", "")
	h := s.handler(localHost)
	got := reviewImpact(t, h, "", driveImpactShift(t, h, "", 7))
	src := bundledShiftSources()
	files := s.read().shiftOriginals()
	b := caseImpactBundle{Schema: caseImpactBundleSchema, Mode: "synthetic", Assets: src.catalog, Delegation: src.actions, Impact: src.approval}
	for _, a := range files {
		b.Reports = append(b.Reports, a.Raw)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "guided.json")
	if err = os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err = Run([]string{"--analyze", "case-impact", "--input", input}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(got.Report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(buf.Bytes()), want) {
		t.Fatal("CLI and guided projections disagree")
	}

	old, other, err := caseImpactExercise()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		files    []Artifact
		approval []byte
	}{{old, src.approval}, {files, other["impact"]}} {
		active, err := caseImpactSnapshot(pair.files, src.catalog, src.actions)
		if err != nil {
			t.Fatal(err)
		}
		compared, err := resolveCaseImpact(pair.approval, active)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range compared.caseImpact.Report.Cases {
			if len(c.Links) != 0 || len(c.Gaps) == 0 || c.Gaps[0].Reason != "case_selection_changed" {
				t.Fatal("different evidence inherited an approval", c.AssetID)
			}
		}
	}
	independent := retainedExercise(t, "", "", "", "mcp")
	before := independent.read()
	deny := postedCheck(independent.handler(localHost), "", shiftImpactPath,
		exerciseBody(guidedPlan{Revision: readShift(t, h, "").ImpactRevision}))
	if deny.Code != 409 || independent.read().head != before.head || len(independent.read().impactLinks()) != 2 {
		t.Fatal("independent exercise changed")
	}
}
