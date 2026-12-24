package receiver

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func reject(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(r, Report{}) {
		t.Fatal("invalid input produced a report")
	}
	if strings.Contains(err.Error(), "private-value") {
		t.Fatal("returned caller-controlled text")
	}
}

func TestRejectAmbiguousOrExecutableInput(t *testing.T) {
	raw := wire(t, fixture(t, "valid"))
	mutations := [][2]string{
		{`"schema"`, `"schema":"other","schema"`},
		{`"request":{`, `"request":{"url":"https://private-value.invalid",`},
		{`"mode"`, `"Mode"`},
		{`"mode"`, `"command":"private-value","mode"`},
		{`"mode"`, `"token":"private-value","mode"`},
		{`"mode"`, `"path":"../private-value","mode"`},
		{`"complete":true`, `"complete":null`},
		{`"amount_minor":2500`, `"amount_minor":null`},
		{`"amount_minor":2500`, `"amount_minor":2.5e3`},
		{`"amount_minor":2500`, `"amount_minor":2500.0`},
		{`"amount_minor":2500`, `"amount_minor":"private-value"`},
		{`"amount_minor":2500`, `"amount_minor":"0001"`},
		{`"amount_minor":2500`, `"amount_minor":1000000000001`},
		{`"amount_minor":2500`, `"amount_minor":-1000000000001`},
		{`"amount_minor":2500`, `"amount_minor":false`},
		{`"amount_minor":2500`, `"amount_minor":[]`},
		{`,"amount_minor":2500`, ``},
		{`"limit_minor":10000`, `"limit_minor":1e4`},
	}
	for _, pair := range mutations {
		if !bytes.Contains(raw, []byte(pair[0])) {
			t.Fatalf("missing input key %s", pair[0])
		}
		reject(t, bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1))
	}
	for _, bad := range [][]byte{nil, []byte("null"), {0xff}, append(raw, raw...),
		bytes.Repeat([]byte("["), MaxTasks+5), bytes.Repeat([]byte("{}"), 3*MaxRecords+2*MaxTasks+33),
		bytes.Repeat([]byte(" "), 8<<20+1)} {
		reject(t, bad)
	}
}

func TestRejectUnauthorizedOrMisboundEvidence(t *testing.T) {
	edits := map[string]func(*Input){
		"schema":                     func(v *Input) { v.Schema = "wrong" },
		"scope":                      func(v *Input) { v.Mode = "customer" },
		"environment":                func(v *Input) { v.Environment = "other" },
		"bad reference":              func(v *Input) { v.Contract.OwnerRef = "a/private-value" },
		"reversed knowledge":         func(v *Input) { v.KnownAt = v.At.Add(-time.Second) },
		"empty time":                 func(v *Input) { v.WindowStart = v.At },
		"invalid precision":          func(v *Input) { v.KnownAt = v.KnownAt.Add(time.Nanosecond) },
		"span too long":              func(v *Input) { v.WindowStart = v.At.Add(-32 * 24 * time.Hour) },
		"foreign permission":         func(v *Input) { v.Permit.TenantID = "other" },
		"incorrect contract":         func(v *Input) { v.Permit.ContractRef = "other" },
		"late observation permit":    func(v *Input) { v.Permit.KnownAt = v.WindowStart.Add(time.Second) },
		"expired observation permit": func(v *Input) { v.Permit.ValidUntil = v.KnownAt },
		"permit withdrawn":           func(v *Input) { v.Permit.RevokedAt = v.At; v.Permit.RevocationKnownAt = v.KnownAt },
		"withdrawal lacks time":      func(v *Input) { v.Permit.RevocationKnownAt = v.KnownAt },
		"withdrawal lacks knowledge": func(v *Input) { v.Permit.RevokedAt = v.At },
		"withdrawal before grant": func(v *Input) {
			v.Permit.RevokedAt = v.Permit.ValidFrom.Add(-time.Second)
			v.Permit.RevocationKnownAt = v.At
		},
		"foreign contract":            func(v *Input) { v.Contract.Region = "us-sim" },
		"changed binding":             func(v *Input) { v.Contract.BindingID = "other" },
		"changed revision":            func(v *Input) { v.Contract.Revision = "other" },
		"shared policy issuer":        func(v *Input) { v.Contract.AuthorityRef = strings.ToUpper(v.Permit.AuthorityRef) },
		"owner self approves":         func(v *Input) { v.Contract.AuthorityRef = v.Contract.OwnerRef },
		"late policy":                 func(v *Input) { v.Contract.ApprovedAt = v.At; v.Contract.KnownAt = v.At },
		"policy not visible":          func(v *Input) { v.Contract.KnownAt = v.KnownAt.Add(time.Second) },
		"shared policy proof":         func(v *Input) { v.Permit.EvidenceRef = v.Contract.EvidenceRef },
		"text contract":               func(v *Input) { v.Contract.AmountType = "string" },
		"negative limit":              func(v *Input) { v.Contract.LimitMinor = -1 },
		"invalid currency":            func(v *Input) { v.Contract.Currency = "credits" },
		"no source manifest":          func(v *Input) { v.Sources = nil },
		"missing source":              func(v *Input) { v.Sources = v.Sources[:5] },
		"source role":                 func(v *Input) { v.Sources[1].Role = "prompt" },
		"duplicate source":            func(v *Input) { v.Sources[2].ID = strings.ToUpper(v.Sources[1].ID) },
		"same authority":              func(v *Input) { v.Sources[2].AuthorityRef = strings.ToUpper(v.Sources[1].AuthorityRef) },
		"owner approving calls":       func(v *Input) { v.Sources[1].AuthorityRef = v.Contract.OwnerRef },
		"source owner reuses permit":  func(v *Input) { v.Sources[4].AuthorityRef = v.Permit.AuthorityRef },
		"shared source proof":         func(v *Input) { v.Sources[5].EvidenceRef = v.Sources[4].EvidenceRef },
		"source tenant":               func(v *Input) { v.Sources[2].TenantID = "other" },
		"source region":               func(v *Input) { v.Sources[1].Region = "other" },
		"source environment":          func(v *Input) { v.Sources[5].Environment = "other" },
		"source deployment":           func(v *Input) { v.Sources[5].DeploymentID = "other" },
		"source binding":              func(v *Input) { v.Sources[3].BindingID = "other" },
		"source revision":             func(v *Input) { v.Sources[1].Revision = "other" },
		"source interval":             func(v *Input) { v.Sources[0].WindowStart = v.At },
		"early export":                func(v *Input) { v.Sources[0].KnownAt = v.At.Add(-time.Millisecond) },
		"no tasks":                    func(v *Input) { v.Tasks = nil },
		"duplicate task":              func(v *Input) { v.Tasks = append(v.Tasks, v.Tasks[0]) },
		"no attempts":                 func(v *Input) { v.Tasks[0].AttemptIDs = nil },
		"reused attempt":              func(v *Input) { v.Tasks[0].AttemptIDs = append(v.Tasks[0].AttemptIDs, v.Tasks[0].AttemptIDs[0]) },
		"too many attempts":           func(v *Input) { v.Tasks[0].AttemptIDs = make([]string, 9) },
		"no record array":             func(v *Input) { v.Records = nil },
		"unknown role":                func(v *Input) { v.Records[0].SourceID = "forged" },
		"wrong receiver role":         func(v *Input) { v.Records[2].SourceID = v.Sources[4].ID },
		"forged posting":              func(v *Input) { v.Records[3].Outcome = "applied"; v.Records[3].EffectID = "posting" },
		"wrong task":                  func(v *Input) { v.Records[0].TaskID = "unrelated" },
		"wrong operation":             func(v *Input) { v.Records[1].OperationID = "other" },
		"unknown attempt":             func(v *Input) { v.Records[3].AttemptID = "other" },
		"before observation":          func(v *Input) { v.Records[0].At = v.WindowStart.Add(-time.Second) },
		"outside observation":         func(v *Input) { v.Records[4].At = v.At; v.Records[4].KnownAt = v.At },
		"impossible receipt time":     func(v *Input) { v.Records[3].KnownAt = v.WindowStart },
		"invalid permission deadline": func(v *Input) { v.Records[0].ValidUntil = v.WindowStart },
		"receiver sets approval":      func(v *Input) { v.Records[2].ValidUntil = v.At },
		"receiver sets retry":         func(v *Input) { v.Records[2].RetryOf = "prev" },
		"missing effect":              func(v *Input) { v.Records[4].EffectID = "" },
		"no ledger authority":         func(v *Input) { v.Records[3].EffectID = "posting" },
		"evidence reuse":              func(v *Input) { v.Records[3].EvidenceRef = v.Records[4].EvidenceRef },
		"source as proof":             func(v *Input) { v.Records[4].EvidenceRef = v.Sources[0].EvidenceRef },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			in := fixture(t, "valid")
			edit(&in)
			reject(t, wire(t, in))
		})
	}
}

func TestAbsentCoverageMustNotVerify(t *testing.T) {
	in := fixture(t, "valid")
	original := evaluate(t, in)
	in.Permit.RevokedAt = in.At
	in.Permit.RevocationKnownAt = in.KnownAt.Add(time.Second)
	if !reflect.DeepEqual(original, evaluate(t, in)) {
		t.Fatal("hidden withdrawal exposed")
	}
	for i, src := range in.Sources {
		if src.Role == "prompt" {
			continue
		}
		t.Run(src.Role, func(t *testing.T) {
			v := fixture(t, "valid")
			v.Sources[i].Complete = false
			check(t, evaluate(t, v).Findings[0], "pending", src.Role+"_source_incomplete")
			v.Sources[i].Complete = true
			v.Sources[i].KnownAt = v.KnownAt.Add(time.Second)
			hidden := evaluate(t, v)
			check(t, hidden.Findings[0], "pending", src.Role+"_missing")
			if strings.Contains(string(wire(t, hidden)), src.EvidenceRef) {
				t.Fatal("hidden source leaked")
			}
			v.Sources = slices.Delete(v.Sources, i, i+1)
			v.Records = slices.DeleteFunc(v.Records, func(r Record) bool { return r.SourceID == src.ID })
			check(t, evaluate(t, v).Findings[0], "pending", src.Role+"_missing")
		})
	}
	in = fixture(t, "valid")
	in.Sources = []Source{}
	in.Records = []Record{}
	out := evaluate(t, in)
	check(t, out.Findings[0], "pending", "ledger_missing")
	if out.Summary.Attempts != 1 || out.Summary.Effects != 0 || out.Findings[0].Trace == nil {
		t.Fatal("empty manifest lost")
	}
}
