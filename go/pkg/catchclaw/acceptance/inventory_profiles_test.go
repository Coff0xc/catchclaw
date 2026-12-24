package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The upstream document declares CC0-1.0. The immutable commit, path and
// fixture boundaries are recorded in docs/enterprise/provenance.md.
func TestSPDX23PublicMavenExample(t *testing.T) {
	raw, err := os.ReadFile("testdata/examplemaven-0.0.1.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	lf := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if evidence.HashBytes(lf) != "sha256:04e1eb59bf2a576fed7a6f043259a28c814118de6fea69117f47b878625dc6e6" {
		t.Fatal("public SPDX example differs from pinned bytes")
	}
	legacy, err := ParseBOM(raw)
	if err != nil || len(legacy.Components) != 6 || len(legacy.Pins) != 0 {
		t.Fatalf("legacy projection changed: %v", err)
	}
	rows, err := ParseSPDX23(raw)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][2]string{
		"SPDXRef-junit":             {"JUnit", "3.8.1"},
		"SPDXRef-log4jslf4jbinding": {"Apache Log4j SLF4J Binding", ""},
		"SPDXRef-log4jslf4jApi":     {"SLF4J API Module", ""},
		"SPDXRef-log4jApi":          {"Apache Log4j API", ""},
		"SPDXRef-log4jImpl":         {"Apache Log4j Core", ""},
		"SPDXRef-example":           {"examplemaven", "0.0.1"},
	}
	for _, row := range rows {
		pair, found := expected[row.Ref]
		if !found || pair[0] != row.Name || pair[1] != row.Version || row.Digest != "" {
			t.Fatalf("unexpected package %+v", row)
		}
		if row.Ref == "SPDXRef-example" {
			if len(row.Checksums) != 1 || row.Checksums[0] != (PackageChecksum{Algorithm: "SHA1", Value: "b8a7e6c75001e6d78625cfc9a3103bf121abf8b4"}) {
				t.Fatal("declared checksum lost")
			}
		} else if len(row.Checksums) != 0 {
			t.Fatal("invented checksum")
		}
		delete(expected, row.Ref)
	}
	if len(expected) > 0 {
		t.Fatalf("missing packages %v", expected)
	}
	newer := bytes.Replace(raw, []byte("SPDX-2.3"), []byte("SPDX-3.0"), 1)
	if _, err := ParseSPDX23(newer); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "SPDX-2.3") {
		t.Fatalf("version diagnostic %v", err)
	}
	if _, err := ParseBOM(newer); !errors.Is(err, ErrUnsupported) {
		t.Fatal("legacy diagnostic lost")
	}
	older := bytes.Replace(raw, []byte("SPDX-2.3"), []byte("SPDX_2.3"), 1)
	if _, err := ParseBOM(older); err != nil {
		t.Fatal("legacy spelling must remain compatible")
	}
	if _, err := ParseSPDX23(older); err == nil {
		t.Fatal("strict profile accepted legacy spelling")
	}
}

func TestStrictProfileRejectsAmbiguousDocuments(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"id":"x","id":"y"}`), []byte(`{"Id":"x"}`), []byte(`{"id":"x","url":"other"}`),
		[]byte(`{"id":"x"}{}`), []byte(`{"id":null}`), bytes.Repeat([]byte(" "), MaxProfileBytes+1), {0xff},
	} {
		var dst struct {
			ID string `json:"id"`
		}
		if decodeProfile(raw, &dst) == nil {
			t.Fatal("ambiguous input accepted")
		}
	}
	for _, purl := range []string{"pkg:generic/acme/model", "pkg:generic/acme/model@latest", "pkg:generic/acme/model@1?tag=2",
		"pkg:generic/ACME/model@1", "pkg:generic/acme/model@1#path", strings.Repeat("a", 201)} {
		if _, _, _, ok := GenericRelease(purl); ok {
			t.Fatal("ambiguous release accepted")
		}
	}
}

func TestUnknownPredicatePreservesOnlyEvidence(t *testing.T) {
	raw := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://example.invalid/future/v5","subject":[{"name":"a","digest":{"sha256":"` +
		strings.Repeat("1", 64) + `"}}],"predicate":{"builder":"self-asserted","ignored":true}}`)
	out, err := ParseStatementV1(raw)
	if err != nil || string(out.RawPredicate) != `{"builder":"self-asserted","ignored":true}` ||
		out.Builder != "" || out.BuildType != "" || len(out.Materials) != 0 {
		t.Fatalf("unknown predicate interpreted or lost: %v", err)
	}
	public, _ := json.Marshal(out)
	if bytes.Contains(public, []byte("self-asserted")) {
		t.Fatal("uninterpreted statement exposed")
	}
}
