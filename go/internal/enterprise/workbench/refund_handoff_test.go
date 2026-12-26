package workbench

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func TestRefundHandoffReportNumbers(t *testing.T) {
	r, err := refundreview.Evaluate(refundreview.Sample())
	if err != nil {
		t.Fatal(err)
	}
	var original verification.BehaviorReport
	raw, err := samples.ReadFile("sample/refund-behavior.json")
	if err != nil || json.Unmarshal(raw, &original) != nil {
		t.Fatal("missing original")
	}
	want := refundAmounts{"CNY", "10000", "12000", "12000", "2000"}
	if *reportedAmounts(r) != want || *reportedAmounts(original) != want {
		t.Fatal("same decision changed between replay and import")
	}
	large, zero := int64(9007199254740993), int64(0)
	r.Authorizations[0].LimitMinor, r.GrossMinor, r.NetMinor, r.ExcessMinor = &large, &large, &zero, &zero
	if *reportedAmounts(r) != (refundAmounts{"CNY", "9007199254740993", "9007199254740993", "0", "0"}) {
		t.Fatal("minor units rounded or zero lost")
	}
	r.NetMinor = nil
	if reportedAmounts(r).Net != "" || reportedAmounts(r).Excess != "0" {
		t.Fatal("unknown collapsed into zero")
	}
	r.Authorizations[0].TaskID = "another-task"
	if reportedAmounts(r).Limit != "" {
		t.Fatal("wrong limit")
	}
	for _, test := range []string{"missing", "twice", "incomplete", "old", "wrong reference", "missing start", "empty"} {
		t.Run(test, func(t *testing.T) {
			bad := original
			bad.Coverage = slices.Clone(original.Coverage)
			i := slices.IndexFunc(bad.Coverage, func(c verification.BehaviorCoverage) bool { return c.Format == ingest.BehaviorLedgerSchema })
			row := &bad.Coverage[i]
			switch test {
			case "missing":
				row.Format = "unrelated"
			case "twice":
				bad.Coverage = append(bad.Coverage, *row)
			case "incomplete":
				row.State = "unknown"
			case "old":
				at := bad.At.Add(-time.Second)
				row.LastComplete = &at
			case "wrong reference":
				row.RunRefs = []string{"invalid"}
			case "missing start":
				row.WindowStart = nil
			case "empty":
				row.RunRefs = nil
			}
			if *reportedAmounts(bad) != (refundAmounts{Currency: "CNY", Limit: "10000"}) {
				t.Fatal("unsupported ledger amount")
			}
		})
	}
	for _, bad := range []string{"", "cny", "CN¥", "CNY\u202e", "TOKEN", "C1Y"} {
		r.Currency = bad
		if *reportedAmounts(r) != (refundAmounts{}) {
			t.Fatal("unsafe unit retained")
		}
	}
	r.KnownAt = r.At.Add(-time.Second)
	if reportedAmounts(r) != nil {
		t.Fatal("accepted reversed cutoffs")
	}
}

func TestRefundHandoffCurrentOnly(t *testing.T) {
	w := briefWorkspace(t)
	c := briefCase(t, w, "T-17")
	p := principal{Name: "shift-A", Role: "operator"}
	first := w.refundFacts(c, p)
	if first == nil || first.Task != "T-17" || first.Decision != "violated" || first.Due != "" {
		t.Fatal("unassigned case")
	}
	a := assignment{Version: 1, Assignee: p.Name, Due: time.Date(2026, 11, 1, 1, 30, 0, 123456789, time.FixedZone("daylight", -4*3600)), Round: c.Lifecycle.Round, Status: "assigned"}
	w.setAssignment(c.ID, a)
	one := w.refundFacts(c, p)
	a.Due = a.Due.Add(time.Hour)
	a.Version++
	a.Status = "acknowledged"
	w.setAssignment(c.ID, a)
	two := w.refundFacts(c, p)
	if one.Due != "2026-11-01T05:30:00.123456789Z" || two.Due != "2026-11-01T06:30:00.123456789Z" || one.Revision == two.Revision {
		t.Fatal("overdue clock shift lost")
	}
	a.Round++
	w.setAssignment(c.ID, a)
	if *w.refundFacts(c, p) != *first {
		t.Fatal("adopted the deadline of another round")
	}
	other := *c
	other.Events = slices.Clone(c.Events)
	changed := *other.Events[0].refund
	other.Events[0].refund = &changed
	if currentChanged(c, &other) {
		t.Fatal("same numeric facts created a notice")
	}
	changed.Net = "6000"
	if !currentChanged(c, &other) {
		t.Fatal("net-only change did not refresh the notice")
	}
	c.Lifecycle.Conflict = true
	if w.refundFacts(c, p) != nil {
		t.Fatal("selected one conflicting report")
	}
	c.Lifecycle.Conflict = false
	c.Subject = "T-17\u202e"
	if w.refundFacts(c, p) != nil {
		t.Fatal("untrusted identifier entered the handoff")
	}
}

func TestRefundHandoffPermissionsAndReassignment(t *testing.T) {
	path, tokens := makePolicy(t)
	policy := leasePolicy(t, path)
	policy.Scope = boundary{"demo-eu", "eu-demo", "prod-sim"}
	const other = "token-removed-in-display"
	for i, u := range policy.Users {
		if u.Role == "admin" {
			policy.Users[i].Name = other
		}
	}
	writeLeasePolicy(t, path, policy)
	dir := t.TempDir()
	s, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	h := s.handler(localHost)
	call := func(who, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := protectedRequest(h, tokens[who], method, path, body)
		if r.Code != status {
			t.Fatalf("%s %s got %d want %d", method, path, r.Code, status)
		}
		return r
	}
	call("operator", "POST", "/api/sample", "", 200)
	id := subjectID(t, s, "T-17")
	pathCase := "/api/cases/" + id
	get := func(who string) *refundHandoff {
		t.Helper()
		var view caseView
		if json.Unmarshal(call(who, "GET", pathCase, "", 200).Body.Bytes(), &view) != nil {
			t.Fatal("case")
		}
		for _, n := range getOverview(t, h, tokens[who]).Notices {
			if n.ID != id {
				continue
			}
			if (n.Refund == nil) != (view.RefundFacts == nil) || n.Refund != nil && *n.Refund != *view.RefundFacts {
				t.Fatal("notification differs from case")
			}
			return n.Refund
		}
		t.Fatal("missing notice")
		return nil
	}
	first := get("operator")
	if first == nil || get("viewer") != nil {
		t.Fatal("viewer obtained restricted handoff")
	}
	root := pathCase + "/refund/handoff/"
	link := root + first.Revision
	data := call("operator", "GET", link, "", 200)
	var decoded refundHandoff
	if data.Header().Get("Content-Disposition") == "" || json.Unmarshal(data.Body.Bytes(), &decoded) != nil || decoded != *first {
		t.Fatal("wrong file")
	}
	for _, sensitive := range []string{"timeline", "reviewer", "agent:", "order-a", "owner", "access", "note", "prod-sim", "approval-T-17"} {
		if strings.Contains(data.Body.String(), sensitive) {
			t.Fatal("unexpected export material")
		}
	}
	call("viewer", "GET", link, "", 403)
	assign := func(version uint64, name string) {
		body, _ := json.Marshal(assignmentCommand{Version: version, Action: "assign", Assignee: name, Reference: "work-007", Due: time.Now().UTC().Add(time.Hour)})
		call("operator", "POST", pathCase+"/handoff", string(body), 200)
	}
	assign(0, "local-operator")
	now := get("operator")
	if now.Due == "" || now.Revision == first.Revision {
		t.Fatal("missing assignment revision")
	}
	call("operator", "GET", link, "", 409)
	updated := root + now.Revision
	call("operator", "GET", updated, "", 200)
	assign(1, other)
	if get("operator") != nil || get("reviewer") == nil {
		t.Fatal("redaction weakened the handoff boundary")
	}
	before := s.read()
	call("operator", "GET", pathCase+"/brief", "", 403)
	call("operator", "GET", updated, "", 403)
	call("admin", "GET", updated, "", 409)
	if before.head != s.read().head {
		t.Fatal("rejected action mutated the workspace")
	}
	review := get("reviewer")
	if review.Due != "" || review.Assignment != "" {
		t.Fatal("redacted assignment exposed")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	next, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	s = next
	h = s.handler(localHost)
	if *get("reviewer") != *review || get("operator") != nil {
		t.Fatal("restart changed visibility")
	}
	if !bytes.Equal(call("reviewer", "GET", root+review.Revision, "", 200).Body.Bytes(), call("admin", "GET", root+review.Revision, "", 200).Body.Bytes()) {
		t.Fatal("same authorized facts should have identical bytes")
	}
	call("operator", "GET", root+review.Revision, "", 403)
}
