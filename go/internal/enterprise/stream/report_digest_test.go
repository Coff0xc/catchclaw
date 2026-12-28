package stream

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRefundReportLayoutGuard(t *testing.T) {
	if reportFields() == nil {
		t.Fatal("review the updated report fields against the canonical representation")
	}
	type extra struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	type changed struct {
		A string `json:"a,omitempty"`
	}
	type decimal struct {
		A float64 `json:"a"`
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[extra](), reflect.TypeFor[changed](), reflect.TypeFor[decimal]()} {
		if layoutForReport(typ, map[reflect.Type]string{typ: "a"}) != nil {
			t.Fatalf("accepted unknown report shape %s", typ)
		}
	}
}

func TestRefundReportDigestMatchesCanonicalValue(t *testing.T) {
	check := func(r verification.BehaviorReport) {
		t.Helper()
		want, err := evidence.CanonicalValue(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := canonicalReport(r)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("canonical report differs for task %q: %v", r.RootTaskID, err)
		}
		page, err := (Snapshot{Report: r}).firstPage(nil, true)
		if err != nil || page.FullReportDigest != evidence.HashBytes(want) {
			t.Fatalf("full digest mismatch: %v", err)
		}
	}
	check(verification.BehaviorReport{})
	min, max := int64(math.MinInt64), int64(math.MaxInt64)
	names := []string{"", "order-1", "案件 Ω 😺 <key>&", "\x00\x1a\r\n\t\f", "\u2028\u2029", "\xff\xc0\x01", "\\u2028", "a\"b\\c"}
	for _, name := range names {
		at := time.Date(2026, 12, 22, 12, 32, 42, 50010001, time.FixedZone("UTC+0530", 19800))
		grant := verification.BehaviorAuthorizationResult{}
		grant.MaxTransactions = math.MaxUint64
		grant.Fields = []string{}
		check(verification.BehaviorReport{
			RootTaskID: name, At: at, KnownAt: at.UTC(), ReasonCodes: []string{}, GrossMinor: &max, NetMinor: &min,
			Authorizations: []verification.BehaviorAuthorizationResult{grant},
			Timeline:       []verification.BehaviorTimelineItem{{ID: name, At: &at, Citations: []verification.BehaviorCitation{{ObservationRef: name}}}},
			Findings:       []verification.BehaviorFinding{{Reason: name, Fields: []string{}}},
		})
	}
	// Generate both empty and populated values at every nesting level, with
	// a fixed seed to reproduce differences in CI.
	rng := rand.New(rand.NewPCG(80, 28))
	var fill func(reflect.Value)
	fill = func(v reflect.Value) {
		if rng.IntN(5) == 0 {
			return
		}
		if v.Type() == reflect.TypeFor[time.Time]() {
			zone := time.FixedZone("fixture", (rng.IntN(113)-56)*15*60)
			v.Set(reflect.ValueOf(time.Unix(rng.Int64N(4_000_000_000), rng.Int64N(1_000_000_000)).In(zone)))
			return
		}
		switch v.Kind() {
		case reflect.Struct:
			for i := range v.NumField() {
				fill(v.Field(i))
			}
		case reflect.Slice:
			n := rng.IntN(4)
			v.Set(reflect.MakeSlice(v.Type(), n, n))
			for i := range n {
				fill(v.Index(i))
			}
		case reflect.Pointer:
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem())
		case reflect.Int, reflect.Int64:
			v.SetInt(rng.Int64() - rng.Int64())
		case reflect.Uint64:
			v.SetUint(rng.Uint64())
		case reflect.Bool:
			v.SetBool(rng.IntN(2) != 0)
		case reflect.String:
			v.SetString(names[rng.IntN(4)])
		default:
			t.Fatalf("unexpected field type %s", v.Type())
		}
	}
	for range 128 {
		var report verification.BehaviorReport
		fill(reflect.ValueOf(&report).Elem())
		check(report)
	}
	if _, err := (Snapshot{Report: verification.BehaviorReport{At: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}).firstPage(nil, true); err == nil {
		t.Fatal("accepted invalid time")
	}
}

func TestRefundReportStreamingHashBoundaries(t *testing.T) {
	for _, fixture := range []struct {
		data string
		ok   bool
	}{
		{"\n", true},
		{"{}\n", true},
		{"{\"name\":\"案件 <key>&\\n\"}\n", true},
		{"{\"name\":\"\\\\u2028\"}\n", false},
		{"{\"name\":\"\\u2029\"}\n", false},
		{"{\"name\":\"\\ufffd\"}\n", false},
		{"{}", false},
		{"", false},
	} {
		// Test every chunk width, including writes splitting the detection
		// needle at all offsets and sending each byte separately.
		for width := 1; width <= len(fixture.data)+1; width++ {
			writer := reportHashWriter{hash: sha256.New()}
			for i := 0; i < len(fixture.data); i += width {
				part := []byte(fixture.data[i:min(i+width, len(fixture.data))])
				if n, err := writer.Write(part); err != nil || n != len(part) {
					t.Fatalf("write=%d/%v for width %d", n, err, width)
				}
				if n, err := writer.Write(nil); n != 0 || err != nil {
					t.Fatal("empty write changed stream", n, err)
				}
			}
			got, ok := writer.digest()
			if ok != fixture.ok || ok && got != evidence.HashBytes([]byte(fixture.data[:len(fixture.data)-1])) {
				t.Fatalf("incorrect streaming digest for %q at width %d: %q %t", fixture.data, width, got, ok)
			}
		}
	}
}

func BenchmarkRefundReportDigestTransport(b *testing.B) {
	for _, count := range []int{100, 1000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			at := time.Date(2026, 12, 28, 0, 0, 0, 123456789, time.UTC)
			r := verification.BehaviorReport{Schema: verification.BehaviorReportSchema, Rules: verification.BehaviorRuleRevision,
				RootTaskID: "synthetic-refund", At: at, KnownAt: at, TransactionCount: 32, Decision: "unknown",
				ReasonCodes: []string{"review_required"}}
			for i := range count {
				observation := fmt.Sprintf("sha256:%064x", i)
				citation := verification.BehaviorCitation{ObservationRef: observation, SourceRunRef: fmt.Sprintf("sha256:%064x", i/5), Revision: "1"}
				r.Timeline = append(r.Timeline, verification.BehaviorTimelineItem{Kind: "operation", ID: fmt.Sprint(i), At: &at,
					TaskID: r.RootTaskID, OperationID: fmt.Sprintf("operation-%d", i), ActorRef: "synthetic-agent", Citations: []verification.BehaviorCitation{citation}})
				if i%4 == 0 {
					r.Findings = append(r.Findings, verification.BehaviorFinding{Control: "authorization", Subject: r.RootTaskID,
						Conclusion: "unknown", Evidence: "reported", Reason: "review_required", Citations: []verification.BehaviorCitation{citation}})
				}
			}
			want, err := evidence.HashValue(r)
			if err != nil {
				b.Fatal(err)
			}
			for _, order := range []string{"AB", "BA"} {
				for _, arm := range order {
					name := "buffered"
					if arm == 'B' {
						name = "streamed"
					}
					b.Run(order+"/"+name, func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							var digest string
							if arm == 'A' {
								raw, err := canonicalReport(r)
								if err != nil {
									b.Fatal(err)
								}
								digest = evidence.HashBytes(raw)
							} else {
								got, err := reportDigest(r, nil)
								if err != nil {
									b.Fatal(err)
								}
								digest = got
							}
							if digest != want {
								b.Fatal("report digest differs from independent canonical value")
							}
						}
					})
				}
			}
		})
	}
}
