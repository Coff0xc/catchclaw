package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
)

func loadNavigationFeed(t *testing.T, s *session, h http.Handler, name string) {
	t.Helper()
	raw, err := feedsync.Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	revision := s.read().analyses["feedsync"].digest
	result := submitDependent(h, "feedsync", revision, "", raw)
	if result.Code != 200 || bytes.Contains(result.Body.Bytes(), []byte("source_navigation")) {
		t.Fatal(name, result.Code, result.Body)
	}
}

func readFeedChecks(t *testing.T, h http.Handler, token string) checkView {
	t.Helper()
	res := protectedRequest(h, token, "GET", "/api/checks", "")
	var v checkView
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &v) != nil {
		t.Fatal(res.Code, res.Body)
	}
	return v
}

func TestFeedNavigationReadOnly(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if readFeedChecks(t, h, "").Navigation != nil {
		t.Fatal("unexpected feed")
	}
	loadNavigationFeed(t, s, h, "default")
	if nav := readFeedChecks(t, h, "").Navigation; nav == nil || nav.Reason != "not_started" || s.viewChecks().Round != 0 {
		t.Fatal("view started a round", nav)
	}
	current := checkCommand(t, h, `{"action":"change"}`)
	before := s.read()
	observed := readFeedChecks(t, h, "")
	nav := observed.Navigation
	if nav == nil || nav.Reason != "" || len(nav.Routes) != 5 || len(nav.Leads) != 1 || nav.Revision != before.analyses["feedsync"].digest {
		t.Fatalf("discovery %+v", nav)
	}
	feed := before.analyses["feedsync"].report.(feedView)
	found := map[string]bool{}
	for i, target := range nav.Routes {
		row := feed.Routes[i]
		id := subjectID(t, s, row.EndpointID)
		if target.Ref == "" || found[target.Ref] || observed.Links[target.TaskID] != id || target.Decision != row.Decision || target.LeadID != "" {
			t.Fatal("incorrect task, case or row", row, target)
		}
		found[target.Ref] = true
	}
	if lead := nav.Leads[0]; lead.Ref == "" || found[lead.Ref] || lead.LeadID != current.Leads[0].ID || lead.TaskID != "" {
		t.Fatal("lead converted into a task", lead)
	}
	// Different knowledge cutoffs are visible. They never make the page
	// collection a substitute for the independent receipt.
	if nav.KnownAt.Equal(observed.Tasks[0].KnownAt) || current.Coverage.Pending != 1 || current.Coverage.Unclaimed != 1 {
		t.Fatal("lost cutoff or unresolved coverage")
	}
	for range 3 {
		again := readFeedChecks(t, h, "")
		if again.Enabled || again.Round != current.Round || again.Coverage != current.Coverage || again.Navigation.Routes[0] != nav.Routes[0] {
			t.Fatal("a read altered the active checks")
		}
	}
	after := s.read()
	if after.head != before.head || before.sequence != after.sequence || after.dispatchDigest != before.dispatchDigest ||
		len(after.assignments) != 0 || len(after.Artifacts) != len(before.Artifacts) || after.analyses["feedsync"].raw != nil {
		t.Fatal("navigation committed changes")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	restored := readFeedChecks(t, s.handler(localHost), "")
	if restored.Navigation != nil || restored.Enabled || restored.Coverage != current.Coverage || s.read().head != before.head {
		t.Fatal("transient links survived a restart or changed dispatch")
	}
}

func TestFeedNavigationRechecksCurrentRound(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	loadNavigationFeed(t, s, h, "default")
	checkCommand(t, h, `{"action":"change"}`)
	nav := func() *feedNavigation { return readFeedChecks(t, h, "").Navigation }
	initial := nav()
	checkCommand(t, h, `{"action":"manual"}`)
	repeated := nav()
	if repeated.Reason != "" || repeated.Routes[0].Ref == initial.Routes[0].Ref || repeated.Leads[0].Ref == initial.Leads[0].Ref {
		t.Fatal("a prior selection survived a new round")
	}
	claimed := checkCommand(t, h, fmt.Sprintf(`{"action":"claim","lead_id":%q}`, repeated.Leads[0].LeadID))
	after := nav()
	if claimed.Coverage.Total != 6 || claimed.Coverage.Unclaimed != 0 || after.Reason != "" || after.Leads[0] != (feedTarget{Reason: "claimed"}) || len(after.Routes) != 5 {
		t.Fatalf("a feed may neither claim nor transfer ownership %+v", after)
	}
	checkCommand(t, h, `{"action":"revoke","reason":"withdrawn"}`)
	if blocked := nav(); blocked.Reason != "check_revoked" || len(blocked.Routes)+len(blocked.Leads) != 0 {
		t.Fatal("withdrawn check has links")
	}
	resumed := checkCommand(t, h, `{"action":"resume","reason":"renewed"}`)
	if resumed.Enabled || nav().Routes[0].Ref == after.Routes[0].Ref {
		t.Fatal("renewal reused old selection")
	}
	id := subjectID(t, s, "support-mcp")
	checkCommand(t, h, `{"action":"repair"}`)
	if blocked := nav(); blocked.Reason != "window_changed" || len(blocked.Routes) != 0 {
		t.Fatal("repair linked old window", blocked)
	}
	checkCommand(t, h, `{"action":"follow"}`)
	if nav().Reason != "window_changed" || s.read().byID[id].Lifecycle.Round != 2 {
		t.Fatal("follow-up linked old window")
	}
}

func TestFeedNavigationSourceStates(t *testing.T) {
	for scenario, want := range map[string]string{
		"interrupted": "incomplete", "missing-page": "incomplete", "reused-provenance": "incomplete",
		"cursor-conflict": "incomplete", "stale": "incomplete", "revoked": "source_revoked", "resume": "window_changed",
	} {
		t.Run(scenario, func(t *testing.T) {
			s, err := newSession("", "")
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			h := s.handler(localHost)
			checkCommand(t, h, `{"action":"change"}`)
			loadNavigationFeed(t, s, h, scenario)
			actual := readFeedChecks(t, h, "")
			if actual.Navigation.Reason != want || len(actual.Navigation.Leads)+len(actual.Navigation.Routes) != 0 || actual.Coverage.Pending != 1 || actual.Enabled {
				t.Fatal(scenario, actual.Navigation)
			}
		})
	}
}

func TestFeedNavigationCorrectedReceipt(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	checkCommand(t, h, `{"action":"change"}`)
	loadNavigationFeed(t, s, h, "before-correction")
	first := readFeedChecks(t, h, "")
	loadNavigationFeed(t, s, h, "corrected")
	corrected := readFeedChecks(t, h, "")
	if first.Navigation.Revision == corrected.Navigation.Revision || first.Navigation.Routes[0].Ref == corrected.Navigation.Routes[0].Ref ||
		first.Coverage != corrected.Coverage || corrected.Coverage.Confirmed != 2 || corrected.Coverage.Pending != 1 {
		t.Fatal("correction replaced a running check or left a stale link")
	}
	// The existing explicit receipt operation is the only change below.
	sample := protectedRequest(h, "", "GET", "/api/checks/example", "")
	if sample.Code != 200 || postedCheck(h, "", "/api/checks/receipt", sample.Body.String()).Code != 200 {
		t.Fatal("explicit receipt")
	}
	received := readFeedChecks(t, h, "")
	if received.Coverage.Pending != 0 || received.Navigation.Revision != corrected.Navigation.Revision || received.Navigation.Reason != "" {
		t.Fatal("unexpected supplement", received.Navigation)
	}
	for i, t1 := range received.Navigation.Routes {
		old := corrected.Navigation.Routes[i]
		if old.TaskID != t1.TaskID || t1.Ref == old.Ref {
			t.Fatal("same-ID receipt left a prior selection usable")
		}
	}
}

func TestFeedNavigationExpiry(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	loadNavigationFeed(t, s, h, "default")
	v := checkCommand(t, h, `{"action":"change"}`)
	for _, at := range []time.Time{v.Tasks[0].IssuedAt.Add(-time.Second), v.Tasks[0].ExpiresAt} {
		if blocked := s.read().feedNavigation(v, at); blocked.Reason != "expired" || len(blocked.Routes) != 0 {
			t.Fatal("inactive check linked", blocked)
		}
	}
}

func TestFeedNavigationRequiresExactBindingAndGrant(t *testing.T) {
	for _, tc := range []struct{ from, to, reason string }{
		{"example-enterprise", "other-enterprise", "scope_changed"},
		{"eu-demo", "other-region", "scope_changed"},
		{"prod-sim", "qa-sim", "scope_changed"},
		{"public-ingress", "private-ingress", "scope_changed"},
		{"platform-team", "sample-provider", "source_changed"},
		{"unobserved-mcp-binding-v1", "unobserved-mcp-binding-v2", "binding_changed"},
		{"unobserved-mcp.entry.example", "other.entry.example", "binding_changed"},
		{"gateway-v1", "gateway-v8", "version_changed"},
		{"candidate-mcp.entry.example", "other.entry.example", "binding_changed"},
	} {
		t.Run(tc.from, func(t *testing.T) {
			s, err := newSession("", "")
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			h := s.handler(localHost)
			checkCommand(t, h, `{"action":"change"}`)
			raw := bytes.ReplaceAll(feedsync.Sample(), []byte(tc.from), []byte(tc.to))
			res := submitDependent(h, "feedsync", "", "", raw)
			if res.Code != 200 {
				t.Fatal("invalid synthetic input", res.Code, res.Body)
			}
			view := readFeedChecks(t, h, "")
			nav := view.Navigation
			if view.Coverage.Pending != 1 || view.Coverage.Unclaimed != 1 || view.Enabled {
				t.Fatal("source upload changed dispatch")
			}
			if tc.reason == "scope_changed" || tc.reason == "source_changed" {
				if nav.Reason != tc.reason || len(nav.Routes)+len(nav.Leads) != 0 {
					t.Fatal("linked unrelated source", nav)
				}
				return
			}
			blocked := feedTarget{Reason: tc.reason}
			if tc.from == "candidate-mcp.entry.example" {
				if len(nav.Leads) != 1 || nav.Leads[0] != blocked {
					t.Fatal("linked a different lead by name", nav)
				}
				return
			}
			feed := s.read().analyses["feedsync"].report.(feedView)
			for i, row := range feed.Routes {
				if row.EndpointID == "unobserved-mcp" && nav.Routes[i] != blocked {
					t.Fatal("same name with a different binding or version", nav)
				}
			}
		})
	}
}

func TestFeedNavigationRetainsPriorAuthorityOnConflict(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	checkCommand(t, h, `{"action":"change"}`)
	loadNavigationFeed(t, s, h, "default")
	before := s.read()
	other := bytes.ReplaceAll(feedsync.Sample(), []byte("platform-team"), []byte("sample-provider"))
	resp := submitDependent(h, "feedsync", before.analyses["feedsync"].digest, "", other)
	if resp.Code != 400 || before.head != s.read().head {
		t.Fatal("silently reused a prior authority", resp.Code)
	}
}

func TestFeedNavigationReadAccessAndPausedSchedule(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if protectedRequest(h, tokens["operator"], "POST", "/api/analysis/feedsync/sample", "").Code != 200 {
		t.Fatal("feed unavailable")
	}
	for _, cmd := range []string{`{"action":"enable","interval_seconds":60}`, `{"action":"pause","reason":"pause-test"}`} {
		if postedCheck(h, tokens["operator"], "/api/checks", cmd).Code != 200 {
			t.Fatal("check command failed")
		}
	}
	before := s.read()
	view := readFeedChecks(t, h, tokens["viewer"])
	if view.Navigation == nil || len(view.Navigation.Routes) != 5 || view.Enabled || !view.NextAt.IsZero() || view.Round != 1 {
		t.Fatal("read restarted the schedule or changed scope", view.Navigation)
	}
	if postedCheck(h, tokens["viewer"], "/api/checks", `{"action":"manual"}`).Code != 403 ||
		protectedRequest(h, "", "GET", "/api/checks", "").Code != 401 {
		t.Fatal("navigation granted access")
	}
	p := leasePolicy(t, path)
	for i, u := range p.Users {
		if u.Role == "viewer" {
			p.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, path, p)
	if got := protectedRequest(h, tokens["viewer"], "GET", "/api/checks", ""); got.Code != 401 || bytes.Contains(got.Body.Bytes(), []byte("source_navigation")) {
		t.Fatal("withdrawn viewer still received a link")
	}
	if after := s.read(); before.head != after.head || before.dispatchDigest != after.dispatchDigest || s.viewChecks().Enabled {
		t.Fatal("navigation changed the paused workspace")
	}
	p.Scope.TenantID = "other-tenant"
	writeLeasePolicy(t, path, p)
	outside, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.close()
	if res := protectedRequest(outside.handler(localHost), tokens["operator"], "GET", "/api/checks", ""); res.Code != 404 {
		t.Fatal("dispatch visible to a different tenant", res.Code)
	}
}
