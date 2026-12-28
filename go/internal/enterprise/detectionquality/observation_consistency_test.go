package detectionquality

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type observationReplayCase struct {
	name     string
	edit     func(document, record map[string]any)
	nativeID string
	accepted bool
}

func observationReplayCases() []observationReplayCase {
	return []observationReplayCase{
		{name: "changed-native-identity", nativeID: "different-native", edit: func(_, record map[string]any) {
			record["native_id"] = "different-native"
		}},
		{name: "changed-facts", edit: func(_, record map[string]any) {
			record["version"] = "alternate-release"
		}},
		{name: "changed-effective-clock", edit: func(_, record map[string]any) {
			record["observed_at"] = "2026-06-01T11:49:00Z"
		}},
		{name: "same-evidence-new-run", accepted: true},
		{name: "later-revision", accepted: true, edit: func(document, record map[string]any) {
			document["source_revision"] = "independent-revision"
			record["version"] = "alternate-release"
		}},
	}
}

// Retain one normalized observation and provide a distinct batch and
// submission identity, mimicking a subsequent local export.
func replayQualitySubmission(t *testing.T, original submission, id string, edit func(map[string]any, map[string]any)) submission {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(original.Document, &document); err != nil {
		t.Fatal(err)
	}
	records, ok := document["records"].([]any)
	if !ok || len(records) == 0 {
		t.Fatal("fixture requires at least one observation")
	}
	record, ok := records[0].(map[string]any)
	if !ok {
		t.Fatal("fixture record is malformed")
	}
	document["records"] = []any{record}
	document["batch_id"] = id
	if edit != nil {
		edit(document, record)
	}
	original.ID = id
	original.Document = encodeQualityDocument(t, document)
	return original
}

func TestClassificationObservationConsistency(t *testing.T) {
	data, labelData := BuiltInCorpus()
	baseline := evaluate(t, data, labelData, DefaultThresholds())
	for _, tc := range observationReplayCases() {
		t.Run(tc.name, func(t *testing.T) {
			var c corpus
			var l labels
			if json.Unmarshal(data, &c) != nil || json.Unmarshal(labelData, &l) != nil {
				t.Fatal("invalid fixture")
			}
			newSubmission := replayQualitySubmission(t, c.Submissions[0], "repeat-"+tc.name, tc.edit)
			label := l.Assets[0]
			originalKey := label.assetKey
			label.SubmissionID = newSubmission.ID
			if tc.nativeID != "" {
				label.NativeID = tc.nativeID
			}
			c.Submissions = append(c.Submissions, newSubmission)
			l.Submissions = append(l.Submissions, submissionLabel{newSubmission.ID, "accepted", "independent synthetic expectation"})
			l.Assets = append(l.Assets, label)
			updated := encodeQualityDocument(t, c)
			assets := normalizedAssets(t, updated)
			original, repeated := assets[originalKey], assets[label.assetKey]
			if original.ObservationID == "" || repeated.ObservationID == "" || original.SourceRunID == repeated.SourceRunID ||
				(original.ObservationID != repeated.ObservationID) != (tc.name == "later-revision") {
				t.Fatal("fixture does not represent a repeated observation or distinct revision")
			}
			r := evaluate(t, updated, encodeQualityDocument(t, l), DefaultThresholds())
			last := r.Submissions[len(r.Submissions)-1]
			if tc.accepted {
				if !r.Passed || last.Actual != "accepted" || last.Projected != 1 || r.Summary.Labeled != baseline.Summary.Labeled+1 {
					t.Fatal("valid observation replay or correction refused", r.Failures)
				}
			} else {
				if r.Passed || last.Actual != "observation_conflict" || last.Projected != 0 || r.Summary.Missing != 1 ||
					!slices.Contains(r.Failures, "submission_expectation:"+newSubmission.ID) || !slices.Contains(r.Failures, "asset_label_coverage_mismatch") {
					t.Fatal("inconsistent observation escaped the gate", last, r.Failures)
				}
				// A deliberately rejected fixture may be labeled as such. Its
				// rows still contribute no evidence or sample support.
				l.Assets = l.Assets[:len(l.Assets)-1]
				l.Submissions[len(l.Submissions)-1].Expectation = "observation_conflict"
				denied := evaluate(t, updated, encodeQualityDocument(t, l), DefaultThresholds())
				if !denied.Passed || !reflect.DeepEqual(denied.Total, baseline.Total) || !reflect.DeepEqual(denied.SupportClaim, baseline.SupportClaim) {
					t.Fatal("intentional conflict rejection changed legitimate evidence", denied.Failures)
				}
			}
			if !reflect.DeepEqual(r.Coverage, baseline.Coverage) || !reflect.DeepEqual(r.SupportClaim, baseline.SupportClaim) {
				t.Fatal("repeated or rejected rows changed source/group support", r.SupportClaim)
			}
		})
	}
}

func TestReviewObservationConsistency(t *testing.T) {
	data, labelData := BuiltInReviewCorpus()
	baseline := evaluateReview(t, data, labelData, DefaultThresholds())
	for _, tc := range observationReplayCases() {
		t.Run(tc.name, func(t *testing.T) {
			var c corpus
			var l reviewLabelDocument
			if json.Unmarshal(data, &c) != nil || json.Unmarshal(labelData, &l) != nil {
				t.Fatal("invalid fixture")
			}
			newSubmission := replayQualitySubmission(t, c.Submissions[0], "repeat-"+tc.name, tc.edit)
			label := l.Assets[0]
			originalKey := label.assetKey
			label.SubmissionID = newSubmission.ID
			if tc.nativeID != "" {
				label.NativeID = tc.nativeID
			}
			c.Submissions = append(c.Submissions, newSubmission)
			l.Submissions = append(l.Submissions, submissionLabel{newSubmission.ID, "accepted", "independent synthetic expectation"})
			l.Assets = append(l.Assets, label)
			updated := encodeQualityDocument(t, c)
			assets := normalizedAssets(t, updated)
			original, repeated := assets[originalKey], assets[label.assetKey]
			if original.ObservationID == "" || repeated.ObservationID == "" || original.SourceRunID == repeated.SourceRunID ||
				(original.ObservationID != repeated.ObservationID) != (tc.name == "later-revision") {
				t.Fatal("fixture does not represent a repeated observation or distinct revision")
			}
			r := evaluateReview(t, updated, encodeQualityDocument(t, l), DefaultThresholds())
			last := r.Submissions[len(r.Submissions)-1]
			if tc.accepted {
				if !r.Passed || last.Actual != "accepted" || last.Projected != 1 || len(r.Assets) != len(baseline.Assets)+1 {
					t.Fatal("valid observation replay or correction refused", r.Failures)
				}
			} else {
				if r.Passed || last.Actual != "observation_conflict" || last.Projected != 0 || r.MissingAssets != 1 ||
					!slices.Contains(r.Failures, "submission_expectation:"+newSubmission.ID) || !slices.Contains(r.Failures, "asset_label_coverage_mismatch") {
					t.Fatal("inconsistent observation escaped the gate", last, r.Failures)
				}
				l.Assets = l.Assets[:len(l.Assets)-1]
				l.Submissions[len(l.Submissions)-1].Expectation = "observation_conflict"
				denied := evaluateReview(t, updated, encodeQualityDocument(t, l), DefaultThresholds())
				if !denied.Passed || !reflect.DeepEqual(denied.Total, baseline.Total) || !reflect.DeepEqual(denied.SupportClaim, baseline.SupportClaim) {
					t.Fatal("intentional conflict rejection changed legitimate evidence", denied.Failures)
				}
			}
			if !reflect.DeepEqual(r.Coverage, baseline.Coverage) || !reflect.DeepEqual(r.SupportClaim, baseline.SupportClaim) {
				t.Fatal("repeated or rejected rows changed source/group support", r.SupportClaim)
			}
		})
	}
}

func TestQualityObservationHistoryAtomicAndScoped(t *testing.T) {
	data, _ := BuiltInCorpus()
	c, policy, err := readEvidenceCorpus(data)
	if err != nil {
		t.Fatal(err)
	}
	observations := make(map[string]string)
	if _, status := project(policy, c.Submissions[0], c.AsOf, observations); status != "accepted" {
		t.Fatal("original observation unavailable", status)
	}
	initialSize := len(observations)
	conflicting := replayQualitySubmission(t, c.Submissions[0], "atomic-conflict", func(document, record map[string]any) {
		record["native_id"] = "changed-native"
		fresh := map[string]any{
			"event_id": "fresh-atomic", "native_id": "fresh-first", "kind": "agent", "classification": "ai",
			"lifecycle": "active", "observed_at": "2026-06-01T11:50:00Z",
		}
		document["records"] = []any{fresh, record}
	})
	route, err := policy.AuthorizeRuntime(conflicting.SourceID, policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, conflicting.Document, c.AsOf)
	if err != nil || len(batch.Observations) != 2 || batch.Observations[0].ExternalEventID != "fresh-atomic" {
		t.Fatal("fixture must encounter the fresh identity before the conflicting one", err)
	}
	if assets, status := project(policy, conflicting, c.AsOf, observations); status != "observation_conflict" || len(assets) != 0 || len(observations) != initialSize {
		t.Fatal("rejected export contributed partial observation identities", status)
	}
	fresh := replayQualitySubmission(t, c.Submissions[0], "fresh-after-conflict", func(_, record map[string]any) {
		record["event_id"], record["native_id"] = "fresh-atomic", "fresh-retry"
	})
	if assets, status := project(policy, fresh, c.AsOf, observations); status != "accepted" || len(assets) != 1 || len(observations) != initialSize+1 {
		t.Fatal("legitimate receipt after rejection could not be accepted", status)
	}

	otherTenant, otherRegion, otherScope := policy, policy, policy
	otherTenant.TenantID = "other-quality-tenant"
	otherRegion.Region = "other-quality-region"
	otherScope.Sources = slices.Clone(policy.Sources)
	otherScope.Sources[0].Scope.Connector = "another-connector"
	for _, test := range []struct {
		name   string
		policy ingest.Policy
		base   submission
		scope  ingest.Scope
	}{
		{"tenant", otherTenant, c.Submissions[0], otherTenant.Sources[0].Scope},
		{"region", otherRegion, c.Submissions[0], otherRegion.Sources[0].Scope},
		{"scope", otherScope, c.Submissions[0], otherScope.Sources[0].Scope},
		{"source", policy, c.Submissions[1], policy.Sources[1].Scope},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := replayQualitySubmission(t, test.base, "distinct-"+test.name, func(document, record map[string]any) {
				document["tenant_id"], document["region"], document["scope"] = test.policy.TenantID, test.policy.Region, test.scope
				record["event_id"], record["native_id"] = "prod-1", "distinct-native"
			})
			before := len(observations)
			if assets, status := project(test.policy, candidate, c.AsOf, observations); status != "accepted" || len(assets) != 1 || len(observations) != before+1 {
				t.Fatal("different authorized identity was merged or refused", status)
			}
		})
	}
}
