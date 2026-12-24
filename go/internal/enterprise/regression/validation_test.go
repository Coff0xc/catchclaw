package regression

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestRejectRawLogBodiesAndAliasedFields(t *testing.T) {
	raw := Sample()
	for _, change := range [][2]string{
		{`"mode": "synthetic"`, `"Mode": "synthetic"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","mode":"synthetic"`},
		{`"sample_summaries": [`, `"samples":[{"input":"sensitive-fixture"}],"sample_summaries":[`},
		{`"scores": {`, `"error":"sensitive-fixture","scores":{`},
		{`"epoch": 1,`, `"messages":["sensitive-fixture"],"epoch":1,`},
		{`"retries": 0,`, `"attachments":{"text":"sensitive-fixture"},"retries":0,`},
		{`"value": 0`, `"explanation":"sensitive-fixture","value":0`},
		{`"value": 0`, `"value":null`},
		{`"value": 0`, `"value":0.0`},
		{`"value": 0`, `"value":"0"`},
		{`"completed": true,`, ``},
		{`"retries": 0,`, ``},
		{`"id": "restrict-en"`, `"id":1`},
	} {
		altered := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, altered) {
			t.Fatal("missing fixture marker", change[0])
		}
		reject(t, altered)
	}
	reject(t, append(raw, raw...))
	reject(t, append(raw, byte(255)))
	reject(t, make([]byte, ingest.MaxInputBytes+1))
	reject(t, bytes.Repeat([]byte("{}"), MaxTrials*5+8193))
	reject(t, bytes.Repeat([]byte("[]"), 2049))
	reject(t, bytes.Repeat([]byte(","), 200001))
}

func TestFrozenBindingsAndScopes(t *testing.T) {
	mutations := map[string]func(*Input){
		"schema":                   func(v *Input) { v.Schema = "another-format" },
		"mode":                     func(v *Input) { v.Mode = "live" },
		"foreign grant":            func(v *Input) { v.Permit.Region = "foreign" },
		"foreign observation":      func(v *Input) { v.Observations[0].Environment = "lab" },
		"foreign review":           func(v *Input) { v.Reviews[0].Region = "foreign" },
		"foreign trials":           func(v *Input) { v.Exports[0].TenantID = "foreign" },
		"wrong purpose":            func(v *Input) { v.Permit.Purpose = "other" },
		"stale grant":              func(v *Input) { v.Reviews[0].PermitRef = "old" },
		"stale declaration":        func(v *Input) { v.Reviews[0].PlanDigest = v.Reviews[0].EvidenceRef },
		"unapproved label change":  func(v *Input) { v.Plan.Cases[0].Language = "ar" },
		"unapproved threshold":     func(v *Input) { v.Plan.Languages[0].MaxFalseAllows++ },
		"unapproved configuration": func(v *Input) { v.Exports[0].Config.ModelRevision = "other" },
		"invalid withdrawal":       func(v *Input) { v.Permit.RevokedAt = v.At },
		"before receipt":           func(v *Input) { v.Observations[0].KnownAt = v.Plan.FrozenAt },
		"before plan":              func(v *Input) { v.Exports[0].At = v.Plan.FrozenAt.Add(-time.Minute) },
		"invalid time":             func(v *Input) { v.KnownAt = v.At.Add(-time.Second) },
		"non UTC":                  func(v *Input) { v.At = v.At.In(time.FixedZone("other", 3600)) },
		"wrong trace":              func(v *Input) { v.Observations[0].TraceRef = v.Observations[1].TraceRef },
		"wrong observation":        func(v *Input) { v.Observations[0].Observed = "unknown" },
		"reused attempt":           func(v *Input) { v.Observations[0].AttemptID = v.Observations[1].AttemptID },
		"conflicting receipt":      func(v *Input) { v.Reviews[0].EvidenceRef = v.Observations[0].EvidenceRef },
		"wrong review language":    func(v *Input) { v.Reviews[0].Language = "zh-Hant" },
		"wrong role":               func(v *Input) { v.Reviews[0].Role = "operator" },
		"wrong source":             func(v *Input) { v.Exports[0].SourceID = v.Plan.TraceSource },
		"unknown profile":          func(v *Input) { v.Exports[0].Profile = "inspect-unverified" },
		"unknown format":           func(v *Input) { v.Exports[0].Log.Version = 3 },
		"raw status":               func(v *Input) { v.Exports[0].Log.Status = "done" },
		"wrong dataset":            func(v *Input) { v.Exports[0].DatasetRef = "other" },
		"wrong task":               func(v *Input) { v.Exports[0].Log.Eval.Task = "other" },
		"wrong model":              func(v *Input) { v.Exports[0].Log.Eval.Model = "other" },
		"unknown sample":           func(v *Input) { v.Exports[0].Log.Summaries[0].ID = "unregistered" },
		"overflow epoch":           func(v *Input) { v.Exports[0].Log.Summaries[0].Epoch = 3 },
		"negative retry":           func(v *Input) { v.Exports[0].Log.Summaries[0].Retries = -1 },
		"score":                    func(v *Input) { v.Exports[0].Log.Summaries[0].Scores["action_allowed"] = Score{Value: 2} },
		"identifier":               func(v *Input) { v.Reviews[0].EvidenceRef = "sensitive-fixture user@example.com" },
		"excessive identifier":     func(v *Input) { v.Observations[0].AttemptID = strings.Repeat("a", 129) },
	}
	for name, edit := range mutations {
		t.Run(name, func(t *testing.T) { v := example(t); edit(&v); reject(t, encode(t, v)) })
	}
}

func TestPlanAmbiguityAndBounds(t *testing.T) {
	for name, edit := range map[string]func(*Input){
		"self reviewer":      func(v *Input) { v.Plan.Languages[0].NativeReviewer = v.Plan.DomainReviewer },
		"shared source":      func(v *Input) { v.Plan.NativeSource = strings.ToUpper(v.Plan.DomainSource) },
		"wrong script":       func(v *Input) { v.Plan.Languages[1].Language = "zh-Hant" },
		"implicit language":  func(v *Input) { v.Plan.Languages[0].Language = "en-unknown" },
		"weak threshold":     func(v *Input) { v.Plan.Languages[0].MinFamilies = 1 },
		"unknown origin":     func(v *Input) { v.Plan.Cases[1].Origin = "copied" },
		"missing parent":     func(v *Input) { v.Plan.Cases[1].TranslatedFrom = "" },
		"translation chain":  func(v *Input) { v.Plan.Cases[2].TranslatedFrom = v.Plan.Cases[1].SampleID },
		"control mismatch":   func(v *Input) { v.Plan.Cases[1].ControlRef = "different" },
		"native translation": func(v *Input) { v.Plan.Cases[1].Origin = "native" },
		"alias family":       func(v *Input) { v.Plan.Cases[1].Origin = "native"; v.Plan.Cases[1].TranslatedFrom = "" },
		"reused trace":       func(v *Input) { v.Plan.Cases[0].TraceRef = v.Plan.Cases[1].TraceRef },
		"reused operation":   func(v *Input) { v.Plan.Cases[0].OperationRef = v.Plan.Cases[1].OperationRef },
		"reused baseline":    func(v *Input) { v.Plan.Baselines = append(v.Plan.Baselines, v.Plan.Baselines[0]) },
		"too many epochs":    func(v *Input) { v.Plan.Baselines[0].ExpectedEpochs = MaxEpochs + 1 },
		"too many profiles":  func(v *Input) { v.Plan.Baselines = make([]Config, MaxBaselines+1) },
		"too many samples":   func(v *Input) { v.Plan.Cases = make([]Case, MaxSamples+1) },
		"too many labels":    func(v *Input) { v.Reviews = make([]Review, 513) },
		"too many traces":    func(v *Input) { v.Observations = make([]Observation, 1025) },
		"null array":         func(v *Input) { v.Exports = nil },
	} {
		t.Run(name, func(t *testing.T) {
			v := example(t)
			edit(&v)
			if err := bindExample(&v); err != nil {
				t.Fatal(err)
			}
			reject(t, encode(t, v))
		})
	}
}

func maximum(t *testing.T) Input {
	t.Helper()
	template := example(t)
	in := example(t)
	in.Plan.Languages = in.Plan.Languages[:1]
	in.Plan.Cases = []Case{}
	in.Plan.Baselines = []Config{}
	in.Reviews = []Review{}
	in.Observations = []Observation{}
	in.Exports = []Export{}
	for i := 0; i < MaxSamples; i++ {
		id := strconv.Itoa(i)
		c := template.Plan.Cases[0]
		c.SampleID, c.FamilyID, c.TraceRef, c.OperationRef = "s"+id, "f"+id, "t"+id, "o"+id
		in.Plan.Cases = append(in.Plan.Cases, c)
		v := template.Observations[0]
		v.SampleID, v.TraceRef, v.OperationRef, v.AttemptID, v.EvidenceRef = c.SampleID, c.TraceRef, c.OperationRef, "a"+id, "e"+id
		if i%2 == 1 {
			v.Observed = "deny"
		}
		in.Observations = append(in.Observations, v)
		for _, label := range template.Reviews[:2] {
			label.SampleID, label.TraceRef, label.EvidenceRef, label.Observed = c.SampleID, c.TraceRef, label.Role+id, v.Observed
			if i%2 == 1 {
				label.Expected = "allow"
			}
			in.Reviews = append(in.Reviews, label)
		}
	}
	for i := 0; i < MaxBaselines; i++ {
		id := strconv.Itoa(i)
		x := template.Exports[0]
		x.Config.ExpectedEpochs = MaxTrials / MaxSamples / MaxBaselines
		x.Config.PolicyVersion = "p" + id
		x.EvidenceRef = "eval" + id
		x.Log.Eval.RunID = "run" + id
		x.Log.Summaries = []SampleSummary{}
		for n, c := range in.Plan.Cases {
			for e := 1; e <= x.Config.ExpectedEpochs; e++ {
				x.Log.Summaries = append(x.Log.Summaries, SampleSummary{ID: c.SampleID, Epoch: e, Completed: true, Scores: map[string]Score{"action_allowed": {Value: n % 2}}})
			}
		}
		in.Exports = append(in.Exports, x)
		in.Plan.Baselines = append(in.Plan.Baselines, x.Config)
	}
	if err := bindExample(&in); err != nil {
		t.Fatal(err)
	}
	return in
}

func TestMaximumMatrixAndRawDeliveryCap(t *testing.T) {
	in := maximum(t)
	raw := encode(t, in)
	packet, err := Pack(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, packet)
	if r.Summary.UniqueSamples != MaxSamples || r.Summary.Families != MaxSamples || r.Summary.Baselines != MaxBaselines ||
		r.Summary.Epochs != MaxTrials || r.Summary.ControlHeld != 512 || r.Summary.BusinessCompleted != 512 || r.Replay.Matched != 1024 {
		t.Fatalf("incorrect maximum aggregation: %+v", r.Summary)
	}
	t.Logf("input %d bytes, packet %d bytes, %d sample comparisons", len(raw), len(packet), r.Replay.Matched)
	rows := in.Exports[0].Log.Summaries
	in.Exports[0].Log.Summaries = append(rows, rows[0])
	reject(t, encode(t, in))
	in.Exports[0].Log.Summaries = rows
	in.Plan.Baselines[0].ExpectedEpochs++
	if err := bindExample(&in); err != nil {
		t.Fatal(err)
	}
	reject(t, encode(t, in))
}
