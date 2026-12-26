package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

// Exercise the real review source path. The first export in each built-in
// example is the full, independently registered inventory.
func ownerInput(t *testing.T, c *Case, readback, follow string) reviewInput {
	t.Helper()
	in, ok := sampleInput(c)
	if !ok {
		t.Fatal("missing example")
	}
	appendInventory := func(at time.Time, owner string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(in.Exports[0], &doc); err != nil {
			t.Fatal(err)
		}
		when := at.Add(-2 * time.Minute).UTC()
		revision := "transfer-" + when.Format("150405")
		doc["batch_id"], doc["source_revision"] = revision, revision
		doc["started_at"], doc["ended_at"] = when, when
		found := 0
		var rows []any
		for _, record := range doc["records"].([]any) {
			row := record.(map[string]any)
			row["observed_at"] = when
			row["event_id"] = revision + "-" + row["event_id"].(string)
			if row["endpoint_id"] == c.Subject || row["deployment_id"] == c.Subject {
				found++
				switch owner {
				case "missing":
					continue
				case "replacement":
					row["binding_id"] = "other-binding"
				case "new-origin":
					row["origin_ref"] = "registry-other"
				case "new-route":
					row["route_ref"] = "other.entry.example"
				case "new-deployment":
					row["deployment_id"] = "replacement-deployment"
				case "new-asset":
					row["asset_ref"] = "replacement-asset"
				case "new-protocol":
					row["protocol"] = "agent_api"
				}
				row["owner_ref"] = owner
			}
			rows = append(rows, row)
		}
		if found != 1 {
			t.Fatalf("expected one inventory row, got %d", found)
		}
		doc["records"] = rows
		in.Exports = append(in.Exports, auditBytes(t, doc))
	}
	if readback != "" {
		appendInventory(in.At, readback)
	}
	if follow == "" {
		in.FollowAt = time.Time{}
	} else {
		appendInventory(in.FollowAt, follow)
	}
	return in
}

func publishOwnerInput(t *testing.T, h http.Handler, id string, in reviewInput) {
	t.Helper()
	res := protectedRequest(h, "", "POST", "/api/cases/"+id+"/verify/upload", string(auditBytes(t, in)))
	if res.Code != http.StatusOK {
		t.Fatalf("review %d %s", res.Code, res.Body)
	}
}

func assertCurrentOwner(t *testing.T, s *session, id, want string) {
	t.Helper()
	w := s.read()
	c := w.byID[id]
	got := getCase(t, s.handler(localHost), id)
	b, ok := w.brief(id)
	if !ok || c.Owner != want || got.Owner != want || b.Owner != want {
		t.Fatalf("owner case=%q view=%q brief=%q expected %q decision=%s", c.Owner, got.Owner, b.Owner, want, c.Decision)
	}
	deployment := ""
	if want != "" {
		deployment = c.Subject
		if c.Kind == "ingress" {
			deployment = "deployment-" + c.Subject
		}
	}
	if currentDeploymentID(c) != deployment || currentDeploymentID(got.Case) != deployment {
		t.Fatalf("deployment ID %q expected %q", currentDeploymentID(c), deployment)
	}
	if c.Kind == "supply" {
		d := deploymentFor(t, mcpAdvisory(t, w), c.Subject)
		if d.Owner != want {
			t.Fatalf("advisory owner=%q expected %q", d.Owner, want)
		}
	}
}

func TestCurrentOwnerFromReadbackAndFollow(t *testing.T) {
	for _, tc := range []struct {
		subject string
		report  int
	}{
		{"support-mcp", 1}, {"mcp-live", 5},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			dir := t.TempDir()
			s, err := newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.close() }()
			h := s.handler(localHost)
			file := testSamples(t)[tc.report]
			if res := request(h, "POST", "/api/reports", file); res.Code != 200 {
				t.Fatal(res.Body)
			}
			id := subjectID(t, s, tc.subject)
			original := s.read().byID[id]
			before := original.Owner
			readback := ownerInput(t, original, "team-repair", "")
			publishOwnerInput(t, h, id, readback)
			assertCurrentOwner(t, s, id, "team-repair")
			if c := s.read().byID[id]; !c.Lifecycle.CloseRecommended || c.Events[0].Owner != "team-repair" || c.Events[1].Owner != before {
				t.Fatal("readback changed the baseline or lost the verified result")
			}
			follow := ownerInput(t, original, "team-repair", "team-now")
			publishOwnerInput(t, h, id, follow)
			assertCurrentOwner(t, s, id, "team-now")
			snap := s.read()
			c := snap.byID[id]
			if c.Decision != "reopened" || c.Lifecycle.Round != 2 || c.Events[0].Owner != "team-now" || c.Events[1].Owner != "team-repair" || c.Events[2].Owner != before || !bytes.Equal(snap.Artifacts["r1"].Raw, file.Raw) {
				t.Fatalf("changed lifecycle or evidence: %s %d", c.Decision, c.Lifecycle.Round)
			}
			publishOwnerInput(t, h, id, readback)
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			s = reopened
			assertCurrentOwner(t, s, id, "team-now")
			if restored := s.read(); len(restored.byID[id].Events) != 3 || len(restored.runs[id]) != 3 {
				t.Fatal("lost history or counted duplicate as a new event")
			}
			reverse := InteractiveHandler(localHost)
			if res := request(reverse, "POST", "/api/reports", snap.Artifacts["r3"], snap.Artifacts["r2"], file); res.Code != 200 {
				t.Fatal(res.Body)
			}
			if got := getCase(t, reverse, id); got.Owner != "team-now" || *got.Lifecycle != *c.Lifecycle {
				t.Fatal("arrival order changed result")
			}
		})
	}
}

func TestCurrentOwnerRequiresOneMatchingBinding(t *testing.T) {
	for _, tc := range []struct {
		subject string
		report  int
		other   string
	}{
		{"support-mcp", 1, "new-route"}, {"mcp-live", 5, "new-origin"},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			changes := []string{"replacement", "missing", tc.other, "conflict"}
			if tc.subject == "support-mcp" {
				changes = append(changes, "new-deployment", "new-asset", "new-protocol")
			}
			for _, owner := range changes {
				t.Run(owner, func(t *testing.T) {
					s, err := newSession("", "")
					if err != nil {
						t.Fatal(err)
					}
					defer s.close()
					h := s.handler(localHost)
					if res := request(h, "POST", "/api/reports", testSamples(t)[tc.report]); res.Code != 200 {
						t.Fatal(res.Body)
					}
					id := subjectID(t, s, tc.subject)
					first := s.read().byID[id]
					if owner == "conflict" {
						publishOwnerInput(t, h, id, ownerInput(t, first, "team-one", ""))
						publishOwnerInput(t, h, id, ownerInput(t, first, "team-two", ""))
					} else {
						publishOwnerInput(t, h, id, ownerInput(t, first, owner, ""))
					}
					assertCurrentOwner(t, s, id, "")
					c := s.read().byID[id]
					if c.Lifecycle.CloseRecommended || c.Lifecycle.Conflict != (owner == "conflict") || c.Events[len(c.Events)-1].Owner != first.Owner {
						t.Fatalf("ambiguous evidence admitted or history lost %s %+v", owner, c.Lifecycle)
					}
				})
			}
		})
	}
}

func TestCurrentOwnerRequiresCitation(t *testing.T) {
	if currentDeploymentID(nil) != "" || currentDeploymentID(&Case{}) != "" {
		t.Fatal("invented a deployment")
	}
	files := testSamples(t)
	var ingress perimeter.Report
	var dep supply.Report
	if json.Unmarshal(files[1].Raw, &ingress) != nil || json.Unmarshal(files[5].Raw, &dep) != nil {
		t.Fatal("unavailable discovery reports")
	}
	check := func(subject, owner string, cited, unsupported Artifact) {
		t.Helper()
		for _, reports := range [][]Artifact{{cited}, {unsupported}, {cited, unsupported}, {unsupported, cited}} {
			s, err := newSession("", "")
			if err != nil {
				t.Fatal(err)
			}
			h := s.handler(localHost)
			if r := request(h, "POST", "/api/reports", reports...); r.Code != 200 {
				t.Fatal(r.Body)
			}
			want := ""
			if len(reports) == 1 && bytes.Equal(reports[0].Raw, cited.Raw) {
				want = owner
			}
			assertCurrentOwner(t, s, subjectID(t, s, subject), want)
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	found := 0
	for _, f := range ingress.Findings {
		if f.EndpointID != "support-mcp" {
			continue
		}
		found++
		f.Decision, f.Reasons = "needs_evidence", []string{"gateway_missing"}
		f.Gateway, f.External = nil, nil
		f.Evidence = f.Evidence[:1]
		ingress.Findings = []perimeter.Finding{f}
		cited := advisoryInput(t, ingress)
		ingress.Findings[0].Evidence = f.Evidence[:0]
		check(f.EndpointID, f.Asset.OwnerRef, cited, advisoryInput(t, ingress))
	}
	for _, f := range dep.Findings {
		if f.DeploymentID != "mcp-live" {
			continue
		}
		found++
		f.Decision, f.Reason = "needs_evidence", "runtime_missing"
		f.Runtime, f.Advisory = nil, nil
		f.Evidence = f.Evidence[:1]
		dep.Findings = []supply.Finding{f}
		cited := advisoryInput(t, dep)
		dep.Findings[0].Evidence = f.Evidence[:0]
		check(f.DeploymentID, f.Dependency.OwnerRef, cited, advisoryInput(t, dep))
	}
	if found != 2 {
		t.Fatal("missing inventory examples")
	}
}

func TestCurrentOwnerSameTimeCorrection(t *testing.T) {
	for _, tc := range []struct {
		subject string
		report  int
	}{
		{"support-mcp", 1}, {"mcp-live", 5},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			s, err := newSession("", "")
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			h := s.handler(localHost)
			if r := request(h, "POST", "/api/reports", testSamples(t)[tc.report]); r.Code != 200 {
				t.Fatal(r.Body)
			}
			id := subjectID(t, s, tc.subject)
			first := s.read().byID[id]
			for _, team := range []string{"team-red", "team-blue"} {
				publishOwnerInput(t, h, id, ownerInput(t, first, team, ""))
			}
			assertCurrentOwner(t, s, id, "")
			// The same effective cutoff, independently recorded later.
			w := s.read()
			raw := w.Artifacts["r3"].Raw
			var corrected Artifact
			if first.Kind == "ingress" {
				var v perimeter.Verification
				if err := json.Unmarshal(raw, &v); err != nil {
					t.Fatal(err)
				}
				v.Readback.KnownAt = v.Readback.KnownAt.Add(time.Minute)
				corrected = advisoryInput(t, v)
			} else {
				var v supply.Verification
				if err := json.Unmarshal(raw, &v); err != nil {
					t.Fatal(err)
				}
				v.Readback.KnownAt = v.Readback.KnownAt.Add(time.Minute)
				corrected = advisoryInput(t, v)
			}
			if r := request(h, "POST", "/api/reports", corrected); r.Code != 200 {
				t.Fatal(r.Body)
			}
			assertCurrentOwner(t, s, id, "team-blue")
			if c := s.read().byID[id]; c.Lifecycle.Conflict || len(c.Events) != 4 {
				t.Fatal("unresolved correction or missing history")
			}
		})
	}
}
