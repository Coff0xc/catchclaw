package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func TestHTMLReportModesAndEvidence(t *testing.T) {
	var plain, explicit, html bytes.Buffer
	if err := run([]string{"--demo"}, &plain, io.Discard, demoClock); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--demo", "--format", "json"}, &explicit, io.Discard, demoClock); err != nil ||
		!bytes.Equal(plain.Bytes(), explicit.Bytes()) {
		t.Fatal("default JSON report changed", err)
	}
	if err := run([]string{"--demo", "--format", "html"}, &html, io.Discard, demoClock); err != nil {
		t.Fatal(err)
	}
	page := html.String()
	for _, term := range []string{
		"<!doctype html>", "Content-Security-Policy", "Local perimeter posture review", "本机入口姿态复核",
		"Inventory endpoints", "api-private", "mcp-public", "Registered endpoint", "Gateway readback", "External observation",
		"unexpected_public_exposure", "public_authentication_weakened", "external_binding_mismatch", "external_endpoint_not_observed",
		"Observed restored posture", "Confirmed risk recurred", "incomplete_snapshot", "Independent citations",
	} {
		if !strings.Contains(page, term) {
			t.Fatal("HTML report missing", term)
		}
	}
	if strings.Count(page, "Effective cutoff /") != 6 || strings.Contains(page, "\r\n") {
		t.Fatal("HTML output omitted cutoffs or depended on checkout line endings")
	}
	for _, term := range []string{"<script", "<iframe", "<link", "<form", "href=", "src="} {
		if strings.Contains(strings.ToLower(page), term) {
			t.Fatal("HTML contained active or linked content", term)
		}
	}
	var invalid bytes.Buffer
	if err := run([]string{"--demo", "--format", "xml"}, &invalid, io.Discard, demoClock); err == nil || invalid.Len() != 0 {
		t.Fatal("invalid report format accepted")
	}
}

func TestHTMLEscapingAndUnknownInventory(t *testing.T) {
	zero := 0
	report := perimeter.PostureReviewReport{TenantID: `<script>alert("tenant")</script>`,
		AuthorizationRef: `"><img src=x onerror=alert(1)>`,
		Checkpoints: []perimeter.PosturePointReport{
			{InventoryEndpoints: &zero},
			{Findings: []perimeter.PostureFinding{{
				Finding: perimeter.Finding{
					EndpointID: "<endpoint>",
					Asset:      &ingest.IngressAsset{OwnerRef: `<a href="https://example.invalid">untrusted</a>`},
					Decision:   `confirmed_risk" onmouseover="alert(1)`, Reasons: []string{`<script>danger</script>`},
				},
			}}},
		},
	}
	var out bytes.Buffer
	if err := renderHTML(&out, report); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, raw := range []string{`<script>alert("tenant")</script>`, "<img src=x", "<script>danger</script>",
		`onmouseover="alert(1)"`, `<a href="https://example.invalid">`, "<endpoint>"} {
		if strings.Contains(page, raw) {
			t.Fatal("unescaped report data", raw)
		}
	}
	for _, value := range []string{
		"&lt;script&gt;", "&lt;img", "&lt;a href=", "&lt;endpoint&gt;",
		"<strong>0</strong>Inventory endpoints", "<strong>Unknown / 未知</strong>Inventory endpoints",
	} {
		if !strings.Contains(page, value) {
			t.Fatal("HTML did not preserve escaped text or inventory state", value)
		}
	}
}
