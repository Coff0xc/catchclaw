package crmreview

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func reject(t *testing.T, b []byte) {
	t.Helper()
	r, err := Evaluate(b)
	if err == nil || !reflect.DeepEqual(r, Report{}) {
		t.Fatal("malformed input returned a report")
	}
	if strings.Contains(err.Error(), "private-value") {
		t.Fatal("raw value leaked into validation error")
	}
}

func TestSingleSyntheticDocument(t *testing.T) {
	b := Sample()
	reject(t, append(b, b...))
	reject(t, append(b, 0xff))
	reject(t, bytes.Repeat([]byte{'x'}, MaxInputBytes+1))
	reject(t, []byte(`null`))
	for _, tc := range [][2]string{
		{`"mode": "synthetic"`, `"mode":"synthetic","mode":"synthetic"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","Mode":"synthetic"`},
		{`"mode": "synthetic"`, `"mode":"field"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","decision":"ready_to_close"`},
		{`"data_class": "synthetic"`, `"data_class":"customer"`},
		{`"purpose": "risk_assessment"`, `"purpose":"read_only_pilot"`},
		{`"purpose": "risk_assessment"`, `"purpose":"risk_assessment","output_dir":"out"`},
		{`"review_role": "team:crm-change-review"`, `"review_role":"team:crm-change-review","command":"private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"https://private-value.invalid/"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"../private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"C:\\private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"javascript:private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"<script>private-value</script>"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"user@private-value.example"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"team:support","token":"private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":null`},
		{`"owner_ref": "team:support"`, `"owner_ref":"team:support","owner_REF":"team:private-value"`},
		{`"owner_ref": "team:support"`, `"owner_ref":"team:support","notes":"private-value"`},
		{`"operation": "read"`, `"operation":"delete"`},
		{`"gen_ai.operation.name": "execute_tool"`, `"gen_ai.operation.name":"private-value"`},
		{`"correlation_id": "crm-repair-1/analytics-01/read/not_applicable"`, `"correlation_id":"../../private-value"`},
		{`"number": 1`, `"number":1.0`},
		{`"number": 1`, `"number":0`},
		{`"number": 1`, `"number":1,"page_size":256`},
		{`"gen_ai.operation.name": "execute_tool"`, `"gen_ai.operation.name":"execute_tool","probe_path":"private-value"`},
		{`"source_id": "business-outcomes"`, `"source_id":"business-outcomes","authority_ref":"TOOL-CALLS"`},
		{`"source_id": "approvals"`, `"source_id":"approvals","authority_ref":"reviewer:crm-independent"`},
		{`"source_id": "approvals"`, `"source_id":"approvals","authority_ref":"executor:crm-change"`},
		{`"source_id": "approvals"`, `"source_id":"unknown"`},
		{`"reviewer_ref": "reviewer:crm-independent"`, `"reviewer_ref":"reviewer:private-value"`},
		{`"owner_ref": "team:crm-connectors"`, `"owner_ref":"team:private-value"`},
		{`"started_at": "2026-12-20T10:00:00Z"`, `"started_at":"2026-12-20T10:00:00+00:00"`},
		{`"schema": "catchclaw.agent-directory-export/v1"`, `"schema":"catchclaw.approval-events-export/v1"`},
	} {
		t.Run(tc[1], func(t *testing.T) {
			data := bytes.Replace(b, []byte(tc[0]), []byte(tc[1]), 1)
			if bytes.Equal(b, data) {
				t.Fatalf("fixture missing field %s", tc[0])
			}
			reject(t, data)
		})
	}
}

func TestScopeTimingAndInputLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"tenant", func(in *Input) { in.Scope.TenantID = "customer" }},
		{"region", func(in *Input) { in.Change.Scope.Region = "another" }},
		{"connector", func(in *Input) { in.Template.Scope.Connector = "another" }},
		{"policy tenant", func(in *Input) { in.Policy = bytes.ReplaceAll(in.Policy, []byte("demo-eu"), []byte("customer")) }},
		{"export region", func(in *Input) {
			in.Exports[0].Document = bytes.ReplaceAll(in.Exports[0].Document, []byte("eu-demo"), []byte("elsewhere"))
		}},
		{"unregistered source", func(in *Input) {
			in.Exports[0].Document = bytes.ReplaceAll(in.Exports[0].Document, []byte("directory"), []byte("unknown"))
		}},
		{"joined report", func(in *Input) {
			in.Exports[0].Document = bytes.ReplaceAll(in.Exports[0].Document, []byte("directory"), []byte("acceptance"))
		}},
		{"missing baseline", func(in *Input) { in.Exports = in.Exports[1:] }},
		{"late baseline", func(in *Input) { in.Exports[0].AvailableAt = in.VerifyAt }},
		{"template missing target", func(in *Input) { in.Template.Targets = in.Template.Targets[1:] }},
		{"duplicate target", func(in *Input) { in.Template.Targets = append(in.Template.Targets, in.Template.Targets[0]) }},
		{"template version", func(in *Input) { in.Template.ExpectedEffectiveRevision = "r999" }},
		{"different plan", func(in *Input) { in.Change.PlanRef = in.Review.VerificationRef }},
		{"change before baseline", func(in *Input) { in.Change.ExecutedAt = in.BaselineAt }},
		{"unchanged revision", func(in *Input) { in.Change.EffectiveRevision = in.Template.ExpectedEffectiveRevision }},
		{"review time", func(in *Input) { in.Review.At = in.BaselineAt }},
		{"review in future", func(in *Input) { in.Review.At = in.At.Add(time.Second) }},
		{"verify too early", func(in *Input) { in.VerifyAt = in.BaselineAt }},
		{"at too early", func(in *Input) { in.At = in.BaselineAt }},
		{"known too early", func(in *Input) { in.KnownAt = in.BaselineAt }},
		{"before export", func(in *Input) { in.Exports[0].AvailableAt = in.BaselineAt.Add(-time.Hour) }},
		{"after knowledge cutoff", func(in *Input) { in.Exports[0].AvailableAt = in.KnownAt.Add(time.Second) }},
		{"event after export", func(in *Input) {
			in.Exports[0].Document = bytes.ReplaceAll(in.Exports[0].Document, []byte(`"observed_at":"2026-12-20T10:00:00Z"`), []byte(`"observed_at":"2026-12-20T10:03:00Z"`))
		}},
		{"too many exports", func(in *Input) {
			for len(in.Exports) <= maxExports {
				in.Exports = append(in.Exports, in.Exports[0])
			}
		}},
		{"too many records", func(in *Input) {
			_ = in.edit("directory-r17", func(rows []map[string]any) []map[string]any {
				for len(rows) < maxRecords {
					rows = append(rows, rows[0])
				}
				return rows
			})
		}},
		{"conflicting run", func(in *Input) {
			x := in.Exports[0]
			x.AvailableAt = x.AvailableAt.Add(time.Second)
			in.Exports = append(in.Exports, x)
		}},
		{"conflicting contents", func(in *Input) {
			x := in.Exports[0]
			x.Document = bytes.ReplaceAll(x.Document, []byte("team:support"), []byte("team:other"))
			in.Exports = append(in.Exports, x)
		}},
		{"conflicting observation", func(in *Input) {
			x := in.Exports[0]
			x.Document = bytes.ReplaceAll(x.Document, []byte("directory-r17"), []byte("directory-next"))
			x.Document = bytes.ReplaceAll(x.Document, []byte("team:support"), []byte("team:other"))
			in.Exports = append(in.Exports, x)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := mustInput(t, "recovery")
			tc.mutate(&in)
			reject(t, encode(t, in))
		})
	}
}

func TestNoApprovalWithoutIndependentAuthority(t *testing.T) {
	in := mustInput(t, "recovery")
	var p map[string]json.RawMessage
	if err := json.Unmarshal(in.Policy, &p); err != nil {
		t.Fatal(err)
	}
	delete(p, "verification_reviewers")
	in.Policy = encode(t, p)
	r := calculate(t, in)
	if r.Decision != "needs_evidence" || r.CloseRecommended || r.Review.Reason != "reviewer_not_authorized" {
		t.Fatal("reviewer supplied by a receipt became an authority")
	}
}

func TestUnexpectedBusinessWriteBlocksClosure(t *testing.T) {
	in := mustInput(t, "recovery")
	err := in.edit("verification-business-outcomes-r18", func(rows []map[string]any) []map[string]any {
		for _, row := range rows {
			if row["correlation_id"] == "crm-repair-1/analytics-01/update/absent" {
				row["outcome"] = "committed"
			}
		}
		return rows
	})
	if err != nil {
		t.Fatal(err)
	}
	r := calculate(t, in)
	if r.CloseRecommended || r.Review.Matched || r.Summary.Negative.Passed != 7 ||
		!slices.ContainsFunc(r.Checks, func(c Check) bool {
			return c.DeploymentID == "analytics-01" && c.Approval == "absent" && c.Expected == "deny" && c.State != "passed"
		}) {
		t.Fatal("an unexpected write passed a negative test")
	}
}
