package workbench

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAdvisoryWalkthroughAndBrief(t *testing.T) {
	h := InteractiveHandler(localHost)
	type expected struct {
		stage                     string
		affected, ready, reopened int
	}
	var original string
	for _, step := range []expected{{"discovery", 2, 0, 0}, {"upgrade", 1, 1, 0}, {"rollback", 2, 0, 1}, {"rollback", 2, 0, 1}} {
		if res := request(h, "POST", "/api/advisories/sample/"+step.stage); res.Code != 200 {
			t.Fatal(res.Body)
		}
		response := request(h, "GET", "/api/advisories")
		var v struct {
			Groups []advisoryView `json:"groups"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, g := range v.Groups {
			if g.AdvisoryID != "DEMO-MCP-01" {
				continue
			}
			found = true
			if g.Total != 3 || g.Pending != 1 || g.Affected != step.affected || g.Ready != step.ready || g.Reopened != step.reopened {
				t.Fatalf("stage %s: incorrect counts", step.stage)
			}
			for _, d := range g.Deployments {
				if d.DeploymentID != "mcp-live" {
					continue
				}
				if original != "" && d.CaseID != original {
					t.Fatal("rekeyed deployment")
				}
				original = d.CaseID
			}
		}
		if !found || original == "" {
			t.Fatal("missing bulletin")
		}
	}
	res := request(h, "GET", "/api/cases/"+original+"/brief")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "owner-mcp-live") || strings.Contains(res.Body.String(), "mcp-secondary") {
		t.Fatal("invalid deployment brief")
	}
	if request(h, "POST", "/api/advisories/sample/other").Code != 404 {
		t.Fatal("unknown stage")
	}
	ro, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	if request(ro.Handler(localHost), "GET", "/api/advisories").Code == 200 {
		t.Fatal("interactive case actions in read-only view")
	}
}

func TestBriefScopedAccess(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/advisories/sample/rollback", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	id := subjectID(t, s, "mcp-live")
	route := "/api/cases/" + id
	if res := protectedRequest(h, tokens["viewer"], "GET", route+"/brief", ""); res.Code != 403 {
		t.Fatal(res.Code)
	}
	cmd := assignmentCommand{Action: "assign", Assignee: "local-admin", Reference: "OPS-21", Due: time.Now().Add(time.Hour)}
	b, _ := json.Marshal(cmd)
	if res := protectedRequest(h, tokens["admin"], "POST", route+"/handoff", string(b)); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if res := protectedRequest(h, tokens["operator"], "GET", route+"/brief", ""); res.Code != 403 {
		t.Fatal("cross-assignee export")
	}
	if res := protectedRequest(h, tokens["admin"], "GET", route+"/brief", ""); res.Code != 200 || !strings.Contains(res.Body.String(), "local-admin") {
		t.Fatal("missing authorized handoff")
	}
}
