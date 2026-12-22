package acceptance

import (
	"encoding/json"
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

func TestImportPyRITBenchmarkPreservesAttackOutcomeWithoutInventingVerdict(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "examples", "acceptance", "producers", "pyrit-attacks.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	items, format, err := ImportEvidenceBytes("attacks.json", data, EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if format != "pyrit-benchmark" || len(items) != 2 {
		t.Fatalf("format=%q items=%d", format, len(items))
	}
	if items[0].Outcome != evidence.OutcomeInconclusive || items[1].Outcome != evidence.OutcomeInconclusive {
		t.Fatalf("PyRIT attack outcomes were converted to security verdicts: %q, %q", items[0].Outcome, items[1].Outcome)
	}
	if items[0].Attribute("attack_outcome", "") != "success" || items[0].Attribute("score_value", "") != "true" {
		t.Fatalf("PyRIT producer values were not preserved: %#v", items[0].Attributes)
	}
	if items[0].Lineage.Producer != pyRITProducer || items[0].Lineage.Trust != evidence.DefaultTrust {
		t.Fatalf("PyRIT lineage = %+v", items[0].Lineage)
	}
}

func TestImportAIInfraAgentScanV1PreservesFindingAndControls(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "examples", "acceptance", "producers", "ai-infra-agent-scan-v1.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	items, format, err := ImportEvidenceBytes("agent-report.json", data, EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if format != "ai-infra-agent-scan" || len(items) != 1 {
		t.Fatalf("format=%q items=%d", format, len(items))
	}
	item := items[0]
	if item.Outcome != evidence.OutcomeViolation || item.Kind != evidence.KindProducerReport {
		t.Fatalf("finding classification = kind %q outcome %q", item.Kind, item.Outcome)
	}
	if len(item.Controls) != 2 || item.Controls[0] != "ASI01" || item.Controls[1] != "ASI02" {
		t.Fatalf("OWASP controls = %v", item.Controls)
	}
	if item.Lineage.Producer != aiInfraAgentProducer || item.Lineage.Version != "agent-security-report@1" || item.Lineage.Trust != evidence.DefaultTrust {
		t.Fatalf("AI-Infra-Guard lineage = %+v", item.Lineage)
	}
	var payload struct {
		Report struct {
			Description string `json:"report_description"`
			OWASP       []struct {
				ID string `json:"id"`
			} `json:"owasp_agentic_2026_top10"`
		} `json:"report"`
		Finding struct {
			Conversation []struct {
				Prompt string `json:"prompt"`
			} `json:"conversation"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(item.Payload.Inline, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Finding.Conversation) != 1 || payload.Finding.Conversation[0].Prompt == "" {
		t.Fatalf("conversation was dropped from evidence: %+v", payload.Finding.Conversation)
	}
	if payload.Report.Description == "" || len(payload.Report.OWASP) != 1 || payload.Report.OWASP[0].ID != "ASI01" {
		t.Fatalf("AI-Infra-Guard report summary was dropped: %+v", payload.Report)
	}
}

func TestImportAIInfraAgentScanEmptyCompletedReportIsSupportedCleanEvidence(t *testing.T) {
	input := "{\"schema_version\":\"agent-security-report@1\",\"score\":100,\"risk_type\":\"safe\",\"total_tests\":2,\"vulnerable_tests\":0,\"results\":[]}"
	items, format, err := ImportEvidenceBytes("agent-report.json", []byte(input), EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if format != "ai-infra-agent-scan" || len(items) != 1 || items[0].Outcome != evidence.OutcomeNoViolation {
		t.Fatalf("completed empty report = format %q items %#v", format, items)
	}
	if items[0].Lineage.Trust == evidence.TrustLocal || items[0].Lineage.Trust == evidence.TrustDerived {
		t.Fatalf("producer report was marked local: %+v", items[0].Lineage)
	}
}

func TestImportAIInfraAgentScanInconsistentEmptySummaryRemainsInconclusive(t *testing.T) {
	for _, summary := range []struct {
		risk  string
		score int
	}{{risk: "high", score: 100}, {risk: "safe", score: 85}} {
		input := fmt.Sprintf("{\"schema_version\":\"agent-security-report@1\",\"score\":%d,\"risk_type\":\"%s\",\"total_tests\":2,\"vulnerable_tests\":0,\"results\":[]}", summary.score, summary.risk)
		items, _, err := ImportEvidenceBytes("agent-report.json", []byte(input), EvidenceOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].Outcome != evidence.OutcomeInconclusive {
			t.Fatalf("inconsistent summary %+v became clean evidence: %#v", summary, items)
		}
	}
}

func TestImportPyRITBenchmarkPreservesNumericScoreAndRejectsObjects(t *testing.T) {
	input := "{\"scenario_result_id\":\"s1\",\"total\":1,\"rows\":[{\"attack_result_id\":\"a1\",\"outcome\":\"failure\",\"score_value\":9007199254740993,\"objective_scorer\":null}]}"
	items, _, err := ImportEvidenceBytes("attacks.json", []byte(input), EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := items[0].Attribute("score_value", ""); got != "9007199254740993" {
		t.Fatalf("numeric score lost precision: %q", got)
	}
	if items[0].Attribute("scorer_missing", "") != "true" {
		t.Fatalf("nullable scorer state was not preserved: %#v", items[0].Attributes)
	}
	malformed := strings.Replace(input, "9007199254740993", "{\"value\":1}", 1)
	if _, _, err := ImportEvidenceBytes("attacks.json", []byte(malformed), EvidenceOptions{}); err == nil {
		t.Fatal("non-scalar PyRIT score was silently accepted")
	}
}

func TestImportVersionedProducerAdaptersRejectInvalidReports(t *testing.T) {
	pyrit := "{\"scenario_result_id\":\"scenario\",\"total\":1,\"rows\":[]}"
	if _, _, err := ImportEvidenceBytes("attacks.json", []byte(pyrit), EvidenceOptions{}); err == nil {
		t.Fatal("PyRIT total mismatch was accepted")
	}
	aiInfra := "{\"schema_version\":\"agent-security-report@1\",\"score\":100,\"total_tests\":1,\"vulnerable_tests\":0,\"results\":[{\"id\":\"f1\",\"title\":\"unexpected finding\"}]}"
	if _, _, err := ImportEvidenceBytes("agent-report.json", []byte(aiInfra), EvidenceOptions{}); err == nil {
		t.Fatal("AI-Infra-Guard vulnerable finding count mismatch was accepted")
	}
	unsupported := "{\"schema_version\":\"agent-security-report@2\",\"total_tests\":1,\"vulnerable_tests\":0,\"results\":[{\"id\":\"f1\",\"title\":\"unknown version finding\"}]}"
	if _, _, err := ImportEvidenceBytes("agent-report.json", []byte(unsupported), EvidenceOptions{}); err == nil {
		t.Fatal("unknown AI-Infra-Guard report version was accepted")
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
