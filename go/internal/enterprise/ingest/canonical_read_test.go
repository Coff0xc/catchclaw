package ingest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// This reproduces DecodeDocument's original full canonicalization path.
func referenceDecodeDocument(data []byte, target any) error {
	if !json.Valid(data) {
		return failure("invalid_export", "expected one JSON document")
	}
	canonical, err := checkedJSON(data)
	if err != nil {
		return err
	}
	return decodeCanonical(canonical, target)
}

func TestPlainCanonicalJSON(t *testing.T) {
	for _, input := range []string{
		"{}", "[]", "null", "false", "true", "0", "-12345678901234567890",
		`{"":0,"A":true,"a":["a","<>&"],"b":{"a":1,"z":null}}`,
		`{"amount_minor":4000,"currency":"CNY","fields":["amount","reason"],"object_ref":"order-9"}`,
	} {
		if !plainCanonicalJSON([]byte(input)) {
			t.Fatalf("canonical subset rejected: %s", input)
		}
		want, err := evidence.Canonical([]byte(input))
		if err != nil || string(want) != input {
			t.Fatalf("accepted noncanonical input: %s", input)
		}
	}
	for _, input := range []string{
		"", "{", "[", `{"z":0,"a":1}`, `{"a":0,"a":1}`, `{"":0,"":1}`,
		`{"outer":{"b":1,"a":2}}`, `{"outer":{"a":1,"a":2}}`,
		` {"a":1}`, `{"a": 1}`, `{"a":1 } `, `{"a":1}{}`,
		`{"a":01}`, `{"a":-0}`, `{"a":1.0}`, `{"a":1e3}`,
		`{"a":"\\u0041"}`, `{"a":"a\\nb"}`, `{"a":"中文"}`, `{"a":"\\u2028"}`,
		`{"a":[1,]}`, `{"a":1,}`, `[truefalse]`, `[null,]`,
		strings.Repeat("[", maxPlainCanonicalDepth+2) + strings.Repeat("]", maxPlainCanonicalDepth+2),
		`"` + strings.Repeat("x", maxPlainCanonicalBytes) + `"`,
	} {
		if plainCanonicalJSON([]byte(input)) {
			t.Fatalf("unsupported representation entered fast path: %q", input)
		}
	}
}

func TestDecodeDocumentReadPathCompatibility(t *testing.T) {
	type facts struct {
		Amount *int64   `json:"amount"`
		Fields []string `json:"fields"`
		Owner  string   `json:"owner"`
	}
	for _, input := range []string{
		`{"amount":4000,"fields":["a","b"],"owner":"team"}`,
		`{"owner":"a","fields":[],"amount":1.0}`,
		`{"amount":-0,"fields":null,"owner":"<>&"}`,
		`{"amount":1e3,"fields":["\\u0061","中文"],"owner":"line\\nbreak"}`,
		`{"amount":9007199254740993,"fields":[],"owner":"team"}`,
		`{"Amount":1,"amount":2,"fields":[],"owner":"team"}`,
		`{"amount":1,"amount":2}`,
		`{"extra":true,"owner":"team"}`,
		`{"amount":1.5}`,
		`{"amount":9223372036854775808}`,
		`{"fields":["x",1]}`,
		`{"owner":"x"}{}`,
		`null`, `[]`, `{"owner":"\\ud800"}`,
	} {
		var want, got facts
		refErr := referenceDecodeDocument([]byte(input), &want)
		err := DecodeDocument([]byte(input), &got)
		if !reflect.DeepEqual(want, got) || errorText(refErr) != errorText(err) {
			t.Fatalf("decode changed for %q: ref %+v (%v), got %+v (%v)", input, want, refErr, got, err)
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func FuzzPlainCanonicalRead(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"":0,"a":[],"b":{"a":true,"z":null}}`),
		[]byte(`{"a":-0}`), []byte(`{"a":"\\u0041"}`), []byte(`{"a":1,"a":2}`),
		[]byte(`{"a":9999999999999999999999999999}`),
		[]byte(`{"a":[1,-2,0,true,false,null],"z":"ASCII"}`),
		{'"', 0xff, '"'}, []byte(`[0,01]`), []byte(`{"a":"中文"}`),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}
		if plainCanonicalJSON(raw) {
			canonical, err := evidence.Canonical(raw)
			if err != nil || !json.Valid(raw) || !bytes.Equal(raw, canonical) {
				t.Fatalf("fast path accepted noncanonical input %q", raw)
			}
		}
		var want, got any
		refErr := referenceDecodeDocument(raw, &want)
		err := DecodeDocument(raw, &got)
		if !reflect.DeepEqual(want, got) || errorText(refErr) != errorText(err) {
			t.Fatalf("decoder differs for %q: %v, %v", raw, refErr, err)
		}
	})
}

func BenchmarkCanonicalFactRead(b *testing.B) {
	raw := []byte(`{"amount_minor":4000,"attempt_id":"try-1","currency":"CNY","fields":["amount","reason"],"object_ref":"order-9","operation_id":"operation-1","recipient_ref":"card-4","status":"settled","transaction_id":"transaction-1"}`)
	var expected BehaviorEffect
	if !plainCanonicalJSON(raw) || referenceDecodeDocument(raw, &expected) != nil || !expected.Valid() {
		b.Fatal("invalid canonical behavior fact fixture")
	}
	type arm struct {
		name   string
		decode func([]byte, any) error
	}
	reference := arm{"reference", referenceDecodeDocument}
	checked := arm{"checked", DecodeDocument}
	for _, group := range []struct {
		name string
		arms []arm
	}{{"AB", []arm{reference, checked}}, {"BA", []arm{checked, reference}}} {
		for _, test := range group.arms {
			b.Run(group.name+"/"+test.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var got BehaviorEffect
					if err := test.decode(raw, &got); err != nil || !reflect.DeepEqual(got, expected) {
						b.Fatalf("different behavior fact %v", err)
					}
				}
			})
		}
	}
}
