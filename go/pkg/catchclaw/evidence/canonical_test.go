package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalSortsKeysAndCompacts(t *testing.T) {
	raw := []byte(`{ "b": [1, 2], "a": {"z": true, "a": null}, "c": 3 }`)
	got, err := Canonical(raw)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	want := `{"a":{"a":null,"z":true},"b":[1,2],"c":3}`
	if string(got) != want {
		t.Fatalf("canonical = %s, want %s", got, want)
	}
}

func TestCanonicalNormalizesNumbers(t *testing.T) {
	cases := map[string]string{
		`{"a":1.500}`:   `{"a":1.5}`,
		`{"a":-0}`:      `{"a":0}`,
		`{"a":-0.0}`:    `{"a":0}`,
		`{"a":100}`:     `{"a":100}`,
		`{"a":1e3}`:     `{"a":1000}`,
		`{"a":[1.0,2]}`: `{"a":[1,2]}`,
	}
	for in, want := range cases {
		got, err := Canonical([]byte(in))
		if err != nil {
			t.Fatalf("Canonical(%s): %v", in, err)
		}
		if string(got) != want {
			t.Errorf("Canonical(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestCanonicalRejectsAmbiguousDocuments(t *testing.T) {
	cases := []string{
		`{"a":1}{"b":2}`,
		`{"a":1,"a":2}`,
		`{"a":012}`,
		`{"nan":1e1000}`,
		`{"n":NaN}`,
		`{"a":`,
	}
	for _, in := range cases {
		if _, err := Canonical([]byte(in)); err == nil {
			t.Errorf("Canonical(%s) accepted an ambiguous document", in)
		}
	}
}

func TestCanonicalDoesNotHTMLEscape(t *testing.T) {
	value := map[string]string{"payload": "<a href=\"x\">&y</a>"}
	got, err := CanonicalValue(value)
	if err != nil {
		t.Fatalf("CanonicalValue: %v", err)
	}
	if !strings.Contains(string(got), "<a href=") || !strings.Contains(string(got), "&y</a>") {
		t.Fatalf("canonical output escaped HTML: %s", got)
	}
	if strings.Contains(string(got), "\\u003c") {
		t.Fatalf("canonical output used HTML entity escapes: %s", got)
	}
}

func TestCanonicalControlsAreEscaped(t *testing.T) {
	got, err := CanonicalValue(map[string]string{"k": "a\x00b\x1fc"})
	if err != nil {
		t.Fatalf("CanonicalValue: %v", err)
	}
	if !strings.Contains(string(got), `\u0000`) || !strings.Contains(string(got), `\u001f`) {
		t.Fatalf("control bytes not escaped: %s", got)
	}
}

func TestCanonicalIsKeyOrderIndependent(t *testing.T) {
	var a, b any
	if err := json.Unmarshal([]byte(`{"x":{"q":1,"p":2},"y":[[{"b":1,"a":2}]]}`), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"y":[[{"a":2,"b":1}]],"x":{"p":2,"q":1}}`), &b); err != nil {
		t.Fatal(err)
	}
	hashA, err := HashValue(a)
	if err != nil {
		t.Fatal(err)
	}
	hashB, err := HashValue(b)
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("hashes differ for reordered documents: %s vs %s", hashA, hashB)
	}
}

func TestMarshalCanonicalRoundTrips(t *testing.T) {
	type doc struct {
		Name  string `json:"name"`
		Value int    `json:"value"`
	}
	data, err := MarshalCanonical(doc{Name: "a<b", Value: 2})
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	if strings.Contains(string(data), "\\u003c") {
		t.Fatalf("MarshalCanonical HTML-escaped: %s", data)
	}
	var back doc
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if back.Name != "a<b" || back.Value != 2 {
		t.Fatalf("round trip mismatch: %+v", back)
	}
}
