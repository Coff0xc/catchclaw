package workbench

import (
	"encoding/json"
	"net/http"
	"testing"
)

func readShift(t *testing.T, h http.Handler, token string) shiftView {
	t.Helper()
	r := protectedRequest(h, token, "GET", "/api/shift", "")
	var v shiftView
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || (v.Checks != nil && len(v.Checks.Reports) != 0) {
		t.Fatalf("unexpected guided response %d %.180s", r.Code, r.Body.String())
	}
	return v
}

func TestShiftGuidedEvidenceAndRestart(t *testing.T) {
	d := t.TempDir()
	steps := []string{"change", "repair", "follow", "claim", "discovery", "upgrade", "rollback", ""}
	var support, live string
	for n, step := range steps {
		s, err := newSession(d, "")
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		v := readShift(t, h, "")
		if v.Done != n || v.Next != step || (step != "") != (v.Revision != "") || v.Checks == nil || v.Checks.Enabled {
			t.Fatalf("step %d returned %q %q (%d), phase=%s round=%d leads=%d reports=%d", n, v.State, v.Next, v.Done, s.checkState.Phase, s.checkState.Round, len(s.checkState.Leads), len(s.read().Artifacts))
		}
		if n > 0 {
			w := s.read()
			id := subjectID(t, s, "support-mcp")
			if n == 1 {
				support = id
			}
			if id != support {
				t.Fatal("different gateway case")
			}
			switch n {
			case 1:
				c := v.Checks.Coverage
				if c.Total != 5 || c.Verified != 4 || c.Confirmed != 2 || c.Expected != 2 || c.Pending != 1 || c.Unclaimed != 1 {
					t.Fatal(c)
				}
			case 2:
				if !w.byID[id].Lifecycle.CloseRecommended {
					t.Fatal("missing independent repair")
				}
			default:
				if w.byID[id].Decision != "reopened" || w.byID[id].Lifecycle.Round != 2 {
					t.Fatal("expected one recurrence")
				}
			}
			if n >= 4 && (v.Checks.Coverage.Total != 6 || v.Checks.Coverage.Unclaimed != 0) {
				t.Fatal("claim outside expected step")
			}
		}
		if n >= 5 {
			g := v.Bulletin
			if g == nil || g.Total != 3 || g.Pending != 1 || g.Affected != []int{2, 1, 2}[n-5] || g.Ready != []int{0, 1, 0}[n-5] || g.Reopened != []int{0, 0, 1}[n-5] {
				t.Fatalf("advisory at %d: %+v", n, g)
			}
			if n == 5 {
				live = subjectID(t, s, "mcp-live")
			}
			if live != subjectID(t, s, "mcp-live") {
				t.Fatal("lost deployment history")
			}
		}
		if step == "" {
			if v.State != "complete" {
				t.Fatal("expected completed history")
			}
		} else {
			path := "/api/shift/" + step
			body := exerciseBody(guidedPlan{Revision: v.Revision})
			if r := postedCheck(h, "", path, body); r.Code != 200 {
				t.Fatalf("apply %s: %d %s", step, r.Code, r.Body.String())
			}
			before := s.read().head
			if r := postedCheck(h, "", path, body); r.Code != 409 || s.read().head != before {
				t.Fatalf("stale replay %s: %d", step, r.Code)
			}
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestShiftNoResetOrSkippedStep(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	step := readShift(t, h, "")
	body := exerciseBody(guidedPlan{Revision: step.Revision})
	const route = "/api/shift/change"
	for _, tc := range []struct {
		route, body string
		code        int
	}{
		{"/api/shift/upgrade", body, 409},
		{"/api/shift/claim", body, 409},
		{route + "?change=1", body, 400},
		{route, `{"revision":"anything"}`, 400},
		{route, body[:len(body)-1] + `,"action":"claim"}`, 400},
	} {
		if got := postedCheck(h, "", tc.route, tc.body); got.Code != tc.code || !s.read().fresh() {
			t.Fatalf("unexpected step %s: %d", tc.route, got.Code)
		}
	}
	if r := protectedRequest(h, "", "POST", route, body); r.Code != 400 || !s.read().fresh() {
		t.Fatal("accepted without grant")
	}
	if r := protectedRequest(Workspace{}.Handler(localHost), "", "GET", "/api/shift", ""); r.Code != 404 {
		t.Fatal("read-only mode mounted walkthrough")
	}
	if r := protectedRequest(Workspace{}.Handler(localHost), "", "POST", route, body); r.Code != 404 {
		t.Fatal("read-only mode allowed exercise")
	}
	v := checkCommand(t, h, `{"action":"change"}`)
	if v.Round != 1 || readShift(t, h, "").Next != "repair" {
		t.Fatal("cannot resume from Checks")
	}
	before := s.read().head
	if r := postedCheck(h, "", route, body); r.Code != 409 || s.read().head != before {
		t.Fatal("stale action changed state")
	}
	extra, err := exercise("discovery")
	if err != nil {
		t.Fatal(err)
	}
	// An out-of-order import with a plausible filename cannot start the advisory phase.
	extra[0].Filename = "dispatch-change.json"
	if _, err = s.publish(extra, principal{Name: "local", Role: "admin"}, "import"); err != nil {
		t.Fatal(err)
	}
	after := s.read()
	other := readShift(t, h, "")
	if other.State != "other" || other.Next != "" || other.Revision != "" || other.Bulletin != nil || other.Checks != nil ||
		postedCheck(h, "", route, body).Code != 409 || s.read().head != after.head {
		t.Fatal("unrelated reports entered guided flow")
	}
}

func TestShiftConcurrentRevisionAndProtectedScope(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession(t.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/shift/change"
	step := readShift(t, h, tokens["operator"])
	body := exerciseBody(guidedPlan{Revision: step.Revision})
	if got := postedCheck(h, tokens["admin"], route, body); got.Code != 409 || !s.read().fresh() {
		t.Fatal("reused another person's preview")
	}
	for _, role := range []string{"viewer", "reviewer"} {
		if v := readShift(t, h, tokens[role]); v.Revision != "" || v.State != "active" {
			t.Fatal("viewer received a writable preview")
		}
		if r := postedCheck(h, tokens[role], route, body); r.Code != 403 || !s.read().fresh() {
			t.Fatal("wrong review role")
		}
	}
	results := make(chan int, 12)
	for range cap(results) {
		go func() { results <- postedCheck(h, tokens["operator"], route, body).Code }()
	}
	got := map[int]int{}
	for range cap(results) {
		got[<-results]++
	}
	v := readShift(t, h, tokens["operator"])
	if got[200] != 1 || got[409] != 11 || v.Done != 1 || v.Next != "repair" || s.read().sequence != 1 {
		t.Fatalf("concurrent delivery: %v", got)
	}
	if r := postedCheck(h, tokens["operator"], "/api/checks", `{"action":"revoke","reason":"withdrawn"}`); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := postedCheck(h, tokens["operator"], "/api/shift/repair", exerciseBody(guidedPlan{Revision: v.Revision})); r.Code != 409 {
		t.Fatal("resumed after withdrawal")
	}
	if v := readShift(t, h, tokens["operator"]); v.State != "paused" || v.Checks != nil || v.Revision != "" {
		t.Fatal("revealed withdrawn check materials")
	}
}

func TestShiftPreservesScopedHistory(t *testing.T) {
	path, tokens := makePolicy(t)
	for _, protected := range []bool{false, true} {
		file, token, expected := "", "", 14
		if protected {
			file, token, expected = path, tokens["operator"], 13
		}
		s, err := newSession("", file)
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		if r := protectedRequest(h, token, "POST", "/api/sample", ""); r.Code != 200 {
			t.Fatalf("sample: %d", r.Code)
		}
		before := s.read()
		v := readShift(t, h, token)
		if v.State != "history" || v.Cases != expected || v.Revision != "" || v.Checks != nil || s.read().head != before.head ||
			s.checkState.Round != 0 {
			t.Fatalf("history: %+v", v)
		}
		if err = s.close(); err != nil {
			t.Fatal(err)
		}
	}
}
