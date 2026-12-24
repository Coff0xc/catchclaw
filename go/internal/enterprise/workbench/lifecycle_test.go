package workbench

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestManifestCheckKeepsOriginalSampleBytes(t *testing.T) {
	w, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	if err := json.NewEncoder(&raw).Encode(w.Check()); err != nil {
		t.Fatal(err)
	}
	const want = "sha256:f3b1aa0e63d9c19d4f3f1d0a74f4687e9a96dfc6d07b20e402a5150575d2096a"
	if digest := evidence.HashBytes(raw.Bytes()); digest != want {
		t.Fatalf("legacy --check output changed: %s", digest)
	}
	for _, c := range w.Cases {
		if c.Lifecycle == nil || c.Lifecycle.State == risk.StateClosed || c.Lifecycle.CloseRecommended != (c.Decision == "ready_to_close") {
			t.Fatalf("%s has an invalid lifecycle: %+v", c.Subject, c.Lifecycle)
		}
	}
}

func TestDiscoveryAndReviewMergeOnObservedFacts(t *testing.T) {
	files := testSamples(t)
	for _, tc := range []struct {
		subject, original, observed string
		baseline, review            int
	}{
		{"agent-admin", "confirmed_risk", "expected", 1, 2},
		{"mcp-live", "affected", "fixed", 5, 7},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			id := sampleCaseID(t, tc.subject)
			var v struct {
				Readback json.RawMessage `json:"readback"`
			}
			if err := json.Unmarshal(files[tc.review].Raw, &v); err != nil {
				t.Fatal(err)
			}
			normal := Artifact{Filename: "observation.json", Raw: v.Readback}
			discovery := files[tc.baseline]
			review := files[tc.review]
			h := InteractiveHandler(localHost)
			if res := request(h, "POST", "/api/reports", discovery, normal); res.Code != 200 {
				t.Fatal(res.Body)
			}
			current := getCase(t, h, id)
			p := current.Lifecycle
			if current.Decision != tc.original || current.Reviewed || p == nil || p.Observation != tc.observed ||
				p.State != risk.StatePending || p.Risk != risk.Confirmed || p.CloseRecommended || p.Reason != "verification_required" {
				t.Fatalf("unverified readback cleared risk: %+v", p)
			}
			if res := request(h, "POST", "/api/reports", review); res.Code != 200 {
				t.Fatal(res.Body)
			}
			current = getCase(t, h, id)
			p = current.Lifecycle
			if current.Decision != "ready_to_close" || !current.Reviewed || len(current.Events) != 3 || current.Events[0].Review == nil ||
				p.Observation != tc.observed || p.State != risk.StatePending || p.Conflict || !p.CloseRecommended || p.Verification != "ready_to_close" {
				t.Fatalf("matching evidence marked conflicting: %+v", p)
			}
			reverse := InteractiveHandler(localHost)
			if res := request(reverse, "POST", "/api/reports", review, normal, discovery); res.Code != 200 {
				t.Fatal(res.Body)
			}
			if other := getCase(t, reverse, id); *other.Lifecycle != *p || other.Decision != current.Decision || other.Events[0].Review == nil {
				t.Fatal("reversed upload did not converge")
			}
		})
	}
}

func TestConflictingReadbackAndReviewStayPending(t *testing.T) {
	files := testSamples(t)
	h := InteractiveHandler(localHost)
	id := sampleCaseID(t, "agent-admin")
	var v perimeter.Verification
	if err := json.Unmarshal(files[2].Raw, &v); err != nil {
		t.Fatal(err)
	}
	v.Readback.Findings[0].Gateway.EffectiveRevision = "other-revision"
	raw, err := json.Marshal(v.Readback)
	if err != nil {
		t.Fatal(err)
	}
	res := request(h, "POST", "/api/reports", files[2], Artifact{Filename: "other.json", Raw: raw})
	if res.Code != 200 {
		t.Fatal(res.Body)
	}
	current := getCase(t, h, id)
	if current.Decision != "conflicting_reports" || !current.Lifecycle.Conflict || current.Lifecycle.CloseRecommended ||
		current.Lifecycle.State != risk.StatePending {
		t.Fatalf("contrary gateway revisions advised closure: %+v", current.Lifecycle)
	}
}

func TestIngressFollowUpRequiresVerifiedRevision(t *testing.T) {
	files := testSamples(t)
	id := sampleCaseID(t, "agent-admin")
	for _, tc := range []struct {
		revision, decision, reason string
		ready                      bool
	}{
		{"gateway-v2", "ready_to_close", "follow_up_controls_as_expected", true},
		{"gateway-v3", "needs_evidence", "follow_up_revision_requires_review", false},
	} {
		t.Run(tc.revision, func(t *testing.T) {
			h := InteractiveHandler(localHost)
			if res := request(h, "POST", "/api/reports", files[1], files[2]); res.Code != 200 {
				t.Fatal(res.Body)
			}
			var input reviewInput
			material := request(h, "GET", "/api/cases/"+id+"/material")
			if err := json.Unmarshal(material.Body.Bytes(), &input); err != nil {
				t.Fatal(err)
			}
			input.FollowAt = input.At.Add(10 * time.Minute)
			for i, source := range input.Exports {
				input.Exports[i] = bytes.ReplaceAll(source, []byte("gateway-v3"), []byte(tc.revision))
			}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if res := uploadReview(h, id, data); res.Code != 200 {
				t.Fatal(res.Body)
			}
			c := getCase(t, h, id)
			if c.Decision != tc.decision || c.Lifecycle.Observation != "expected" || c.Lifecycle.State != risk.StatePending ||
				c.Lifecycle.CloseRecommended != tc.ready || c.Events[0].Reasons[0] != tc.reason || !c.Events[1].Review.CloseRecommended {
				t.Fatalf("follow-up changed prior evidence or reused the wrong revision: %+v", c.Lifecycle)
			}
		})
	}
}

func TestRecurrenceContainsPriorVerificationWithoutSeparateFile(t *testing.T) {
	files := testSamples(t)
	h := InteractiveHandler(localHost)
	for _, i := range []int{4, 9, 1, 5, 3, 7, 9} {
		if res := request(h, "POST", "/api/reports", files[i]); res.Code != 200 {
			t.Fatal(res.Body)
		}
		if i == 4 || i == 9 {
			c := getCase(t, h, sampleCaseID(t, "support-mcp"))
			if c.Decision != "reopened" || c.Lifecycle.Round != 2 || c.Lifecycle.Observation != "confirmed_risk" || c.Lifecycle.CloseRecommended {
				t.Fatal(c.Lifecycle)
			}
		}
	}
	for _, name := range []string{"support-mcp", "mcp-live"} {
		c := getCase(t, h, sampleCaseID(t, name))
		if len(c.Events) != 3 || c.Lifecycle.Round != 2 || c.Decision != "reopened" || c.Lifecycle.State != risk.StateOpen ||
			c.Lifecycle.CloseRecommended || c.Lifecycle.Verification != "reopened" || !c.Events[1].Review.CloseRecommended {
			t.Fatalf("lost or duplicated evidence: %s %+v", c.Subject, c.Lifecycle)
		}
	}
}

func TestReviewConsistencyRejectsUnboundEvidence(t *testing.T) {
	files := testSamples(t)
	reject := func(t *testing.T, report any) {
		t.Helper()
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		h := InteractiveHandler(localHost)
		res := request(h, "POST", "/api/reports", files[1], Artifact{Filename: "invalid.json", Raw: raw})
		if res.Code != 400 || !strings.Contains(res.Body.String(), "invalid.json") {
			t.Fatalf("accepted altered review: %d %s", res.Code, res.Body)
		}
		if got := request(h, "GET", "/api/cases").Body.String(); !strings.Contains(got, `"cases":[]`) {
			t.Fatal("failed batch mutated the workspace")
		}
		dir := t.TempDir()
		saveJSON(t, dir, "invalid.json", report)
		saveJSON(t, dir, "workspace.json", manifest{Schema: schema, Mode: "synthetic", Reports: []string{"invalid.json"}})
		if _, err := Load(dir); err == nil {
			t.Fatal("read-only loader accepted altered review")
		}
	}
	for name, edit := range map[string]func(*perimeter.Verification){
		"ingress case ID":     func(v *perimeter.Verification) { v.CaseID = evidence.HashBytes([]byte("different identity")) },
		"same evidence twice": func(v *perimeter.Verification) { v.BusinessChecks[1].Evidence = v.BusinessChecks[0].Evidence },
		"future business result": func(v *perimeter.Verification) {
			v.BusinessChecks[0].Evidence.ObservedAt = v.Readback.At.Add(time.Second)
		},
		"other source run": func(v *perimeter.Verification) {
			v.BusinessChecks[1].Evidence.SourceRun = v.Readback.Coverage[0].SourceRun
		},
		"missing business source": func(v *perimeter.Verification) { v.BusinessSource.State = "not_observed" },
		"same business and control source": func(v *perimeter.Verification) {
			v.BusinessSource.SourceID = v.Readback.Coverage[1].SourceID
		},
		"same business and control observation": func(v *perimeter.Verification) {
			v.BusinessChecks[0].Evidence.Observation = v.Readback.Findings[0].Evidence[1].Observation
		},
		"source changed between checkpoints": func(v *perimeter.Verification) {
			v.Readback.Coverage[2].AuthorityRef = "another-team"
		},
		"mislabelled control": func(v *perimeter.Verification) {
			v.Readback.Findings[0].External.Visibility = "public"
			v.Readback.Findings[0].External.Authentication = "required"
		},
		"renamed role":       func(v *perimeter.Verification) { v.Readback.Findings[0].Evidence[0].Role = "external" },
		"same check profile": func(v *perimeter.Verification) { v.BusinessChecks[1].Profile = v.BusinessChecks[0].Profile },
		"missing checks":     func(v *perimeter.Verification) { v.BusinessChecks = nil },
		"changed authority": func(v *perimeter.Verification) {
			v.Readback.Coverage[1].AuthorityRef = v.Readback.Coverage[2].AuthorityRef
		},
	} {
		t.Run(name, func(t *testing.T) {
			var v perimeter.Verification
			if err := json.Unmarshal(files[2].Raw, &v); err != nil {
				t.Fatal(err)
			}
			edit(&v)
			reject(t, v)
		})
	}
	for name, edit := range map[string]func(*supply.Verification){
		"supply case ID":        func(v *supply.Verification) { v.CaseID = evidence.HashBytes([]byte("another advisory")) },
		"wrong business source": func(v *supply.Verification) { v.Business.Evidence.Role = "runtime" },
		"same runtime and vendor source": func(v *supply.Verification) {
			v.Baseline.Coverage[1].SourceID = v.Baseline.Coverage[2].SourceID
			v.Readback.Coverage[1].SourceID = v.Readback.Coverage[2].SourceID
		},
		"same runtime and business run": func(v *supply.Verification) {
			v.Business.Coverage.SourceRun = v.Readback.Coverage[1].SourceRun
			v.Business.Evidence.SourceRun = v.Business.Coverage.SourceRun
		},
		"missing runtime proof": func(v *supply.Verification) {
			v.Readback.Findings[0].Evidence = slices.Delete(v.Readback.Findings[0].Evidence, 1, 2)
		},
		"future runtime": func(v *supply.Verification) {
			v.Readback.Findings[0].Evidence[1].ObservedAt = v.Readback.At.Add(time.Second)
		},
		"business reason":      func(v *supply.Verification) { v.Business.Reason = "business_regression" },
		"mismatched authority": func(v *supply.Verification) { v.Business.Coverage.AuthorityRef = v.Readback.Coverage[0].AuthorityRef },
	} {
		t.Run(name, func(t *testing.T) {
			var v supply.Verification
			if err := json.Unmarshal(files[7].Raw, &v); err != nil {
				t.Fatal(err)
			}
			edit(&v)
			reject(t, v)
		})
	}
}
