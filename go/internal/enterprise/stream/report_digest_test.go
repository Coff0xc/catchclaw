package stream

import (
	"bytes"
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
