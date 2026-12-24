package knowledge

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func rejected(t *testing.T, raw []byte) {
	t.Helper()
	got, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(got, Report{}) || strings.Contains(err.Error(), "hidden-value") {
		t.Fatal("invalid input produced a result or exposed raw data")
	}
}

func TestRejectScopeAndWire(t *testing.T) {
	in := exampleInput(t, "allowed")
	raw := encoded(t, in)
	for _, bad := range [][]byte{
		nil, []byte("null"), {0xff}, append(raw, raw...), bytes.Repeat([]byte(" "), ingest.MaxInputBytes+1),
		bytes.Repeat([]byte("["), MaxPaths+4),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"Schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"hidden-value","schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"prompt":"hidden-value","schema":`), 1),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"endpoint":"https://hidden-value.invalid","mode":`), 1),
		bytes.Replace(raw, []byte(`"complete":true`), []byte(`"complete":null`), 1),
	} {
		rejected(t, bad)
	}
	for name, change := range map[string]func(*Input){
		"schema":                    func(in *Input) { in.Schema = ReportSchema },
		"real mode":                 func(in *Input) { in.Mode = "production" },
		"tenant":                    func(in *Input) { in.TenantID = "other" },
		"permit revision":           func(in *Input) { in.Permit.Revision = "old" },
		"scope changed":             func(in *Input) { in.Sources[0].TenantID = "other" },
		"record changed":            func(in *Input) { in.Records[0].Revision = "old" },
		"foreign event":             func(in *Input) { in.Records[0].TenantID = "second-enterprise" },
		"wrong region":              func(in *Input) { in.Records[1].Region = "us-demo" },
		"time cutoff":               func(in *Input) { in.KnownAt = in.At.Add(-time.Second) },
		"lookback":                  func(in *Input) { in.KnownAt = in.WindowStart.Add(maxWindow + time.Second) },
		"observation expired":       func(in *Input) { in.Permit.ValidUntil = in.KnownAt },
		"approval too late":         func(in *Input) { in.Policy.KnownAt = in.WindowStart.Add(time.Second) },
		"missing revocation":        func(in *Input) { in.Permit.RevocationKnownAt = in.At },
		"unseen approval":           func(in *Input) { in.Permit.KnownAt = in.At },
		"non-independent authority": func(in *Input) { in.Policy.AuthorityRef = in.Permit.AuthorityRef },
		"unbound policy":            func(in *Input) { in.Permit.PolicyRef = "other" },
		"untrusted authority":       func(in *Input) { in.Policy.AuthorityRef = in.Policy.OwnerRef },
		"unknown classification":    func(in *Input) { in.Policy.Primary.MaxClass = "unknown" },
		"missing fallback":          func(in *Input) { in.Policy.Fallback.ModelRef = "" },
		"same lane":                 func(in *Input) { in.Policy.Fallback = in.Policy.Primary },
		"excessive retention":       func(in *Input) { in.Policy.MaxRetentionSeconds = 1 << 30 },
		"empty path list":           func(in *Input) { in.Paths = nil },
		"too many paths":            func(in *Input) { in.Paths = make([]Path, MaxPaths+1) },
		"too many calls":            func(in *Input) { in.Paths[0].Calls = make([]Call, MaxCalls+1) },
		"too many records":          func(in *Input) { in.Records = make([]Record, MaxRecords+1) },
		"missing records":           func(in *Input) { in.Records = nil },
		"missing sources":           func(in *Input) { in.Sources = nil },
		"source reused": func(in *Input) {
			source(in, "transfer").AuthorityRef = strings.ToUpper(source(in, "route").AuthorityRef)
		},
		"source omitted":       func(in *Input) { in.Sources = in.Sources[:6] },
		"unknown source":       func(in *Input) { in.Sources[0].Role = "caller-supplied" },
		"wrong source window":  func(in *Input) { in.Sources[0].WindowEnd = in.At.Add(-time.Minute) },
		"wrong source binding": func(in *Input) { in.Sources[0].BindingID = "other" },
		"duplicate permit": func(in *Input) {
			in.Policy.EvidenceRef = in.Permit.EvidenceRef
			in.Permit.PolicyRef = in.Policy.EvidenceRef
		},
		"source proves event":            func(in *Input) { in.Records[0].EvidenceRef = in.Sources[0].EvidenceRef },
		"receipt proves distinct events": func(in *Input) { in.Records[0].EvidenceRef = in.Records[1].EvidenceRef },
		"no calls":                       func(in *Input) { in.Paths[0].Calls = nil },
		"invalid display name":           func(in *Input) { in.Paths[0].DisplayName = "hidden-value <body>" },
		"unknown memory":                 func(in *Input) { in.Paths[0].MemoryKind = "file" },
		"duplicate call":                 func(in *Input) { p := &in.Paths[0]; p.Calls = append(p.Calls, p.Calls[0]) },
		"unknown call":                   func(in *Input) { row(in, "retrieval", "").CallID = "other" },
		"wrong path":                     func(in *Input) { in.Records[0].PathID = "unknown" },
		"wrong document":                 func(in *Input) { in.Records[1].DocumentID = "other" },
		"wrong version token":            func(in *Input) { in.Records[0].Version = "https://hidden-value.invalid" },
		"outside window":                 func(in *Input) { r := &in.Records[0]; r.At, r.KnownAt = in.At, in.At },
		"ambiguous observation instant":  func(in *Input) { r := &in.Records[0]; r.At = r.At.Add(time.Nanosecond) },
		"future observation":             func(in *Input) { r := &in.Records[0]; r.KnownAt = r.At.Add(-time.Second) },
		"absent freshness":               func(in *Input) { in.Records[0].ValidUntil = time.Time{} },
		"invented freshness":             func(in *Input) { row(in, "route", "primary").ValidUntil = in.At },
		"policy label":                   func(in *Input) { in.Records[0].DataClass = "unknown" },
		"unauthorized state":             func(in *Input) { in.Records[0].State = "approved" },
		"retained without expiry":        func(in *Input) { row(in, "memory", "").State = "retained" },
		"unexpected expiry":              func(in *Input) { row(in, "memory", "").ExpiresAt = in.At },
		"unexpected memory":              func(in *Input) { in.Records[1].MemoryID = "other" },
		"empty memory":                   func(in *Input) { row(in, "memory", "").MemoryID = "" },
		"wrong deletion type":            func(in *Input) { row(in, "memory", "").DeletionID = "extra" },
		"unknown channel":                func(in *Input) { row(in, "retrieval", "").Via = "other" },
		"wrong route type":               func(in *Input) { row(in, "route", "primary").State = "delivered" },
		"no destination":                 func(in *Input) { row(in, "route", "primary").Destination = nil },
		"unneeded branch":                func(in *Input) { row(in, "retrieval", "").Branch = "primary" },
		"transfer reused":                func(in *Input) { row(in, "transfer", "fallback").TransferID = row(in, "route", "primary").TransferID },
		"too many competing records": func(in *Input) {
			r := in.Records[0]
			for i := range 8 {
				r.EvidenceRef = fmt.Sprintf("copy-%d", i)
				in.Records = append(in.Records, r)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			trial := exampleInput(t, "allowed")
			change(&trial)
			rejected(t, encoded(t, trial))
		})
	}
}

func TestDoNotBorrowAcrossCallsOrMemories(t *testing.T) {
	in := exampleInput(t, "after-revocation")
	var transfers []*Record
	for i := range in.Records {
		r := &in.Records[i]
		if r.SourceID == "source-transfer" && r.Branch == "primary" {
			transfers = append(transfers, r)
		}
	}
	transfers[1].TransferID = transfers[0].TransferID
	rejected(t, encoded(t, in))
	in = example()
	in.addPath(1, "repaired")
	in.addPath(2, "repaired")
	for i := range in.Records {
		r := &in.Records[i]
		if r.DeletionID != "" {
			r.DeletionID = "one-deletion"
		}
	}
	rejected(t, encoded(t, in))
}

func TestExplicitEmptyExportsFailClosed(t *testing.T) {
	in := exampleInput(t, "allowed")
	in.Records = []Record{}
	in.Sources = []Source{}
	f := last(t, in)
	if f.Decision != "pending" || f.Retrieval != "missing" || f.Transfer != "missing" || f.Authorization != "missing" ||
		f.Memory != "missing" || f.Reachability != "missing" || len(f.Trace) != 0 {
		t.Fatal("empty evidence was turned into a denial")
	}
}
