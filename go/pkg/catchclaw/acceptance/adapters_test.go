package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestOptionsForOverlayKeepsUnlistedProducersThirdParty(t *testing.T) {
	options := OptionsForOverlay(&Overlay{Producers: []ProducerTrust{{Name: "promptfoo", Trust: evidence.TrustFirst}}})
	if got := options.trustFor("promptfoo"); got != evidence.TrustFirst {
		t.Fatalf("listed producer trust = %q", got)
	}
	if got := options.trustFor("garak"); got != evidence.TrustThird {
		t.Fatalf("unlisted producer trust = %q, want third-party", got)
	}
	if got := (EvidenceOptions{}).trustFor("unknown"); got != evidence.DefaultTrust {
		t.Fatalf("default trust = %q, want %q", got, evidence.DefaultTrust)
	}
}

func TestImportEvidenceBytesTreatsCatchClawFindingsAsCapture(t *testing.T) {
	input := "{\"results\":[{\"target\":{\"host\":\"service.test\",\"port\":443},\"findings\":[{\"title\":\"probe observation\",\"module\":\"probe\",\"severity\":\"high\",\"confidence\":\"confirmed\",\"evidence\":\"response\"}]}]}"
	items, format, err := ImportEvidenceBytes("scan.json", []byte(input), EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if format != "findings" || len(items) != 1 {
		t.Fatalf("format=%q items=%d", format, len(items))
	}
	if items[0].Attribute("mode", "") != "capture" {
		t.Fatalf("scan import mode = %q", items[0].Attribute("mode", ""))
	}
	if items[0].Lineage.Trust != evidence.DefaultTrust {
		t.Fatalf("scan import trust = %q", items[0].Lineage.Trust)
	}
	if !strings.Contains(items[0].Target, "service.test") {
		t.Fatalf("scan import target = %q", items[0].Target)
	}
}

func TestImportEvidenceFileAppliesOverlayTrustToBundles(t *testing.T) {
	overlay := &Overlay{Producers: []ProducerTrust{{Name: "approved-collector", Trust: evidence.TrustSecond}}}
	options := OptionsForOverlay(overlay)

	for _, test := range []struct {
		producer string
		want     string
	}{
		{producer: "unlisted-forged-collector", want: evidence.TrustThird},
		{producer: "approved-collector", want: evidence.TrustSecond},
	} {
		t.Run(test.producer, func(t *testing.T) {
			bundle := evidence.NewBundle("demo")
			item := evidence.NewItem(evidence.KindHTTPExchange, "report:bundle", evidence.OutcomeNoViolation, "captured exchange")
			item.WithText("HTTP 200").WithTrust(evidence.TrustLocal, test.producer)
			if _, err := bundle.Add(item); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "evidence.json")
			if err := bundle.Save(path); err != nil {
				t.Fatal(err)
			}

			items, format, err := ImportEvidenceFile(path, options)
			if err != nil {
				t.Fatal(err)
			}
			if format != "bundle" || len(items) != 1 {
				t.Fatalf("format=%q item count=%d", format, len(items))
			}
			if items[0].Lineage.Trust != test.want {
				t.Fatalf("imported trust = %q, want %q", items[0].Lineage.Trust, test.want)
			}
			if valid, err := items[0].CheckID(); err != nil || !valid {
				t.Fatalf("trust rewrite left a stale item id: valid=%v err=%v", valid, err)
			}
		})
	}
}

func TestImportEvidenceFileCannotEstablishLocalTrustFromUnsignedBundle(t *testing.T) {
	options := OptionsForOverlay(&Overlay{Producers: []ProducerTrust{{Name: "catchclaw", Trust: evidence.TrustLocal}}})
	bundle := evidence.NewBundle("demo")
	item := evidence.NewItem(evidence.KindHTTPExchange, "collector:test", evidence.OutcomeNoViolation, "locally claimed response")
	item.WithText("HTTP 200").WithTrust(evidence.TrustLocal, "catchclaw")
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := bundle.Save(path); err != nil {
		t.Fatal(err)
	}
	items, _, err := ImportEvidenceFile(path, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Lineage.Trust != evidence.TrustThird {
		t.Fatalf("unsigned bundle retained local trust: %#v", items)
	}
}

func TestImportEvidenceFileRejectsOversizedInputBeforeDecode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(evidence.MaxBundleBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportEvidenceFile(path, EvidenceOptions{}); err == nil || !strings.Contains(err.Error(), "evidence import limit") {
		t.Fatalf("oversized import error = %v", err)
	}
}

func TestUniqueStringsTrimsDeduplicatesAndSorts(t *testing.T) {
	got := uniqueStrings([]string{" b ", "a", "", "b", " a "})
	want := []string{"a", "b"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("uniqueStrings = %v, want %v", got, want)
	}
}

func BenchmarkUniqueStrings4KDescending(b *testing.B) {
	values := make([]string, 4096)
	for index := range values {
		values[index] = fmt.Sprintf("claim-%04d", len(values)-index)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_ = uniqueStrings(values)
	}
}
