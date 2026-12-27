package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func TestReportFormats(t *testing.T) {
	var defaultJSON, explicitJSON, html bytes.Buffer
	if err := run([]string{"--demo"}, &defaultJSON, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--demo", "--format", "json"}, &explicitJSON, io.Discard, sampleClock); err != nil ||
		!bytes.Equal(defaultJSON.Bytes(), explicitJSON.Bytes()) {
		t.Fatal("default JSON report changed", err)
	}
	if err := run([]string{"--demo", "--format", "html"}, &html, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	page := html.String()
	if strings.Contains(page, "\r\n") {
		t.Fatal("HTML output depends on the checkout line endings")
	}
	for _, value := range []string{
		"<!doctype html>", "Content-Security-Policy", "Supply patch review", "供应链补丁核对",
		"deployment-main", "Effective version", "独立证据引用", "synthetic-patch-1-2-4",
		"synthetic-vendor-notice-mcp", "vendor_advisory_withdrawn", "conflicting_version_statements",
		"Fixed version observed after affected", "Affected version recurred",
		"Source receipt",
	} {
		if !strings.Contains(page, value) {
			t.Fatal("HTML report missing", value)
		}
	}
	if strings.Count(page, "Effective cutoff /") != 6 {
		t.Fatal("HTML report lost a checkpoint")
	}
	for _, unwanted := range []string{"<script", "<iframe", "<link", "<form", "href=", "src="} {
		if strings.Contains(strings.ToLower(page), unwanted) {
			t.Fatal("HTML unexpectedly contains active or linked content", unwanted)
		}
	}
	var invalid bytes.Buffer
	if err := run([]string{"--demo", "--format", "xml"}, &invalid, io.Discard, sampleClock); err == nil || invalid.Len() != 0 {
		t.Fatal("invalid report format was accepted")
	}
}

func TestHTMLReportEscapesEveryDynamicTextAndAttribute(t *testing.T) {
	report := supply.PatchReviewReport{TenantID: `<script>alert("tenant")</script>`,
		AuthorizationRef: `"><img src=x onerror=alert(1)>`, ReviewedAt: sampleClock(),
		Checkpoints: []supply.PatchPointReport{{
			Findings: []supply.PatchFinding{{
				SupplySlot: ingest.SupplySlot{DeploymentID: "<deployment>", DependencyID: "slot"},
				Decision:   `affected" onmouseover="alert(1)`,
				Reason:     `<script>danger</script>`,
				PatchState: "recommended_for_review",
				Recommendation: &supply.PatchRecommendation{
					PatchRef:      `<a href="https://example.invalid">untrusted</a>`,
					TargetVersion: "<target>",
				},
			}},
		}},
	}
	var out bytes.Buffer
	if err := renderHTML(&out, report); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, raw := range []string{
		`<script>alert("tenant")</script>`, `<img src=x`, `<script>danger</script>`, `onmouseover="alert(1)"`,
		`<a href="https://example.invalid">`, "<target>", "<deployment>",
	} {
		if strings.Contains(page, raw) {
			t.Fatal("unescaped HTML value", raw)
		}
	}
	for _, escaped := range []string{"&lt;script&gt;", "&lt;img", "&lt;a href=", "&lt;target&gt;", "&lt;deployment&gt;"} {
		if !strings.Contains(page, escaped) {
			t.Fatal("escaped evidence missing", escaped)
		}
	}
}
