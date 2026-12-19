package report

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/exploit"
)

type Summary struct {
	TotalFindings int `json:"total_findings"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Info          int `json:"info"`
	Confirmed     int `json:"confirmed"`
	Signals       int `json:"signals"`
	RiskScore     int `json:"risk_score"`
}

func NewSummary(result *core.ScanResult) Summary {
	return Summary{
		TotalFindings: len(result.Findings),
		Critical:      result.CountBySeverity(core.Critical),
		High:          result.CountBySeverity(core.High),
		Medium:        result.CountBySeverity(core.Medium),
		Low:           result.CountBySeverity(core.Low),
		Info:          result.CountBySeverity(core.Info),
		Confirmed:     result.CountConfirmed(),
		Signals:       result.CountSignals(),
		RiskScore:     result.RiskScore(),
	}
}

func WriteJSON(result *core.ScanResult, path string) error {
	summary := NewSummary(result)
	payload := map[string]interface{}{
		"target":   result.Target,
		"findings": result.Findings,
		"summary":  summary,
		"start_at": result.StartAt,
		"end_at":   result.EndAt,
	}
	if result.Baseline != nil {
		payload["baseline"] = result.Baseline
	}
	output, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, output, 0644)
}

func WriteJSONMulti(results []*core.ScanResult, path string) error {
	entries := make([]map[string]interface{}, 0, len(results))
	totalFindings := 0
	for _, r := range results {
		summary := NewSummary(r)
		totalFindings += len(r.Findings)
		entry := map[string]interface{}{
			"target":   r.Target,
			"findings": r.Findings,
			"summary":  summary,
			"start_at": r.StartAt,
			"end_at":   r.EndAt,
		}
		if r.Baseline != nil {
			entry["baseline"] = r.Baseline
		}
		entries = append(entries, entry)
	}
	output, err := json.MarshalIndent(map[string]interface{}{
		"targets_scanned": len(results),
		"total_findings":  totalFindings,
		"results":         entries,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, output, 0644)
}

func WriteMarkdown(result *core.ScanResult, path string) error {
	return os.WriteFile(path, []byte(renderMarkdown(result)), 0o644)
}

func WriteMarkdownMulti(results []*core.ScanResult, path string) error {
	var output strings.Builder
	output.WriteString("# CatchClaw Multi-Target Security Report\n\n")
	for index, result := range results {
		if index > 0 {
			output.WriteString("\n---\n\n")
		}
		output.WriteString(renderMarkdown(result))
	}
	return os.WriteFile(path, []byte(output.String()), 0o644)
}

func renderMarkdown(result *core.ScanResult) string {
	summary := NewSummary(result)
	var md strings.Builder

	md.WriteString("# CatchClaw Security Report\n\n")
	fmt.Fprintf(&md, "**Target:** %s:%d\n\n", result.Target.Host, result.Target.Port)
	if result.StartAt != "" {
		fmt.Fprintf(&md, "**Scan started:** %s\n\n", result.StartAt)
	}

	md.WriteString("## Summary\n\n")
	md.WriteString("| Metric | Value |\n|--------|-------|\n")
	fmt.Fprintf(&md, "| Total findings | %d |\n", summary.TotalFindings)
	fmt.Fprintf(&md, "| Risk score | %d/100 |\n", summary.RiskScore)
	fmt.Fprintf(&md, "| Confirmed / signals | %d / %d |\n", summary.Confirmed, summary.Signals)
	if result.Baseline != nil {
		fmt.Fprintf(&md, "| Baseline new / resolved | %d / %d |\n", result.Baseline.New, result.Baseline.Resolved)
		fmt.Fprintf(&md, "| Baseline unchanged / escalated | %d / %d |\n", result.Baseline.Unchanged, result.Baseline.Escalated)
	}
	fmt.Fprintf(&md, "| Critical | %d |\n", summary.Critical)
	fmt.Fprintf(&md, "| High | %d |\n", summary.High)
	fmt.Fprintf(&md, "| Medium | %d |\n", summary.Medium)
	fmt.Fprintf(&md, "| Low | %d |\n", summary.Low)
	fmt.Fprintf(&md, "| Info | %d |\n\n", summary.Info)

	if len(result.Findings) > 0 {
		md.WriteString("## Findings\n\n")
		for i, f := range result.Findings {
			fmt.Fprintf(&md, "### %d. [%s] %s\n\n", i+1, f.Severity.String(), f.Title)
			fmt.Fprintf(&md, "- **Module:** %s\n", f.Module)
			fmt.Fprintf(&md, "- **Severity:** %s\n", f.Severity.String())
			fmt.Fprintf(&md, "- **Confidence:** %s\n", confidenceLabel(f.Confidence))
			fmt.Fprintf(&md, "- **Description:** %s\n", f.Description)
			if f.Evidence != "" {
				fmt.Fprintf(&md, "- **Evidence:** `%s`\n", core.TruncateStr(f.Evidence, 200))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&md, "- **Remediation:** %s\n", f.Remediation)
			}
			md.WriteString("\n")
		}
	}

	traces := exploit.TracesFor(result.Target.String())
	chainMD := ChainTracesMarkdown(traces)
	if chainMD != "" {
		md.WriteString(chainMD)
		md.WriteString("\n```mermaid\n")
		md.WriteString(ChainTracesMermaid(traces))
		md.WriteString("```\n\n")
	}

	fmt.Fprintf(&md, "---\n*Generated by CatchClaw v%s (Go)*\n", buildinfo.Version)
	return md.String()
}

func WriteHTML(result *core.ScanResult, path string) error {
	body := fmt.Sprintf("<p><strong>Target:</strong> %s:%d</p>\n", htmlEscape(result.Target.Host), result.Target.Port)
	body += renderHTMLBody(result)
	return os.WriteFile(path, []byte(htmlDocument("CatchClaw Security Report", body)), 0o644)
}

func WriteHTMLMulti(results []*core.ScanResult, path string) error {
	var body strings.Builder
	for _, result := range results {
		fmt.Fprintf(&body, "<section><h2>Target: %s:%d</h2>\n",
			htmlEscape(result.Target.Host), result.Target.Port)
		body.WriteString(renderHTMLBody(result))
		body.WriteString("</section>\n")
	}
	return os.WriteFile(path, []byte(htmlDocument("CatchClaw Multi-Target Security Report", body.String())), 0o644)
}

func renderHTMLBody(result *core.ScanResult) string {
	summary := NewSummary(result)
	var html strings.Builder
	html.WriteString("<h2>Summary</h2>\n<div class=\"summary-grid\">\n")
	fmt.Fprintf(&html, "<div class=\"summary-card\"><div class=\"value\">%d</div><div>Findings</div></div>\n", summary.TotalFindings)
	fmt.Fprintf(&html, "<div class=\"summary-card\"><div class=\"value\">%d/100</div><div>Risk Score</div></div>\n", summary.RiskScore)
	fmt.Fprintf(&html, "<div class=\"summary-card\"><div class=\"value\">%d / %d</div><div>Confirmed / Signals</div></div>\n", summary.Confirmed, summary.Signals)
	if result.Baseline != nil {
		fmt.Fprintf(&html, "<div class=\"summary-card\"><div class=\"value\">%d / %d</div><div>Baseline New / Resolved</div></div>\n", result.Baseline.New, result.Baseline.Resolved)
		fmt.Fprintf(&html, "<div class=\"summary-card\"><div class=\"value\">%d / %d</div><div>Unchanged / Escalated</div></div>\n", result.Baseline.Unchanged, result.Baseline.Escalated)
	}
	fmt.Fprintf(&html, "<div class=\"summary-card critical\"><div class=\"value\">%d</div><div>Critical</div></div>\n", summary.Critical)
	fmt.Fprintf(&html, "<div class=\"summary-card high\"><div class=\"value\">%d</div><div>High</div></div>\n", summary.High)
	fmt.Fprintf(&html, "<div class=\"summary-card medium\"><div class=\"value\">%d</div><div>Medium</div></div>\n", summary.Medium)
	fmt.Fprintf(&html, "<div class=\"summary-card low\"><div class=\"value\">%d</div><div>Low</div></div>\n", summary.Low)
	html.WriteString("</div>\n")

	if len(result.Findings) > 0 {
		html.WriteString("<h2>Findings</h2>\n")
		html.WriteString("<table><thead><tr><th>#</th><th>Severity</th><th>Confidence</th><th>Title</th><th>Module</th><th>Description</th></tr></thead><tbody>\n")
		for i, f := range result.Findings {
			sevClass := severityClass(f.Severity)
			fmt.Fprintf(&html, "<tr><td>%d</td><td class=\"%s\">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				i+1, sevClass, f.Severity.String(), htmlEscape(confidenceLabel(f.Confidence)),
				htmlEscape(f.Title), htmlEscape(f.Module), htmlEscape(f.Description))
		}
		html.WriteString("</tbody></table>\n")

		html.WriteString("<h2>Details</h2>\n")
		for i, f := range result.Findings {
			sevClass := severityClass(f.Severity)
			fmt.Fprintf(&html, "<div class=\"finding\">\n<h3>%d. <span class=\"%s\">[%s]</span> %s</h3>\n",
				i+1, sevClass, f.Severity.String(), htmlEscape(f.Title))
			fmt.Fprintf(&html, "<p><strong>Module:</strong> %s</p>\n", htmlEscape(f.Module))
			fmt.Fprintf(&html, "<p><strong>Confidence:</strong> %s</p>\n", htmlEscape(confidenceLabel(f.Confidence)))
			fmt.Fprintf(&html, "<p><strong>Description:</strong> %s</p>\n", htmlEscape(f.Description))
			if f.Evidence != "" {
				fmt.Fprintf(&html, "<p><strong>Evidence:</strong> <code>%s</code></p>\n", htmlEscape(core.TruncateStr(f.Evidence, 200)))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&html, "<p><strong>Remediation:</strong> %s</p>\n", htmlEscape(f.Remediation))
			}
			html.WriteString("</div>\n")
		}
	}
	html.WriteString(ChainTracesHTML(exploit.TracesFor(result.Target.String())))
	return html.String()
}

func htmlDocument(title, body string) string {
	var html strings.Builder
	html.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>`)
	html.WriteString(htmlEscape(title))
	html.WriteString(`</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 0 auto; padding: 2rem; background: #0d1117; color: #c9d1d9; }
  h1 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; }
  h2 { color: #c9d1d9; margin-top: 2rem; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
  th, td { border: 1px solid #30363d; padding: 0.5rem 1rem; text-align: left; }
  th { background: #161b22; color: #58a6ff; }
  .critical { color: #f85149; font-weight: bold; }
  .high { color: #db6d28; font-weight: bold; }
  .medium { color: #d29922; }
  .low { color: #3fb950; }
  .info { color: #58a6ff; }
  .finding { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; margin: 1rem 0; }
  .finding h3 { margin-top: 0; }
  code { background: #1f2428; padding: 0.2rem 0.4rem; border-radius: 3px; font-size: 0.9em; }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 1rem; margin: 1rem 0; }
  .summary-card { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; text-align: center; }
  .summary-card .value { font-size: 2rem; font-weight: bold; }
  footer { margin-top: 2rem; padding-top: 1rem; border-top: 1px solid #30363d; color: #8b949e; font-size: 0.85rem; }
</style>
</head>
<body>
`)
	fmt.Fprintf(&html, "<h1>%s</h1>\n", htmlEscape(title))
	html.WriteString(body)
	fmt.Fprintf(&html, "<footer>Generated by CatchClaw v%s (Go)</footer>\n</body>\n</html>\n", buildinfo.Version)
	return html.String()
}

func severityClass(s core.Severity) string {
	switch s {
	case core.Critical:
		return "critical"
	case core.High:
		return "high"
	case core.Medium:
		return "medium"
	case core.Low:
		return "low"
	default:
		return "info"
	}
}

func confidenceLabel(value string) string {
	if value == core.ConfidenceConfirmed {
		return "confirmed"
	}
	return "signal"
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}

type GraphExportOptions struct {
	OutputDir  string
	TargetHost string
	TargetPort int
	Mermaid    bool
	JSON       bool
}

func ExportGraph(graph *core.AttackGraph, nodes map[int][2]string, options GraphExportOptions) ([]string, error) {
	if graph == nil || (!options.Mermaid && !options.JSON) {
		return nil, nil
	}
	if options.OutputDir == "" {
		options.OutputDir = "."
	}
	if err := os.MkdirAll(options.OutputDir, 0o755); err != nil {
		return nil, err
	}

	timestamp := time.Now().Format("20060102_150405")
	targetID := strings.NewReplacer(".", "_", ":", "_", "[", "_", "]", "_").Replace(
		fmt.Sprintf("%s_%d", options.TargetHost, options.TargetPort))
	var paths []string

	if options.Mermaid {
		mermaid := graph.ToMermaid(nodes)
		mermaidPath := filepath.Join(options.OutputDir, fmt.Sprintf("attack_graph_%s_%s.mmd", targetID, timestamp))
		if err := os.WriteFile(mermaidPath, []byte(mermaid), 0o644); err != nil {
			return nil, err
		}
		paths = append(paths, mermaidPath)
	}
	if options.JSON {
		payload := map[string]interface{}{
			"target":       net.JoinHostPort(options.TargetHost, fmt.Sprintf("%d", options.TargetPort)),
			"generated_at": time.Now().UTC().Format(time.RFC3339),
			"graph":        graph,
			"nodes":        nodes,
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return nil, err
		}
		jsonPath := filepath.Join(options.OutputDir, fmt.Sprintf("attack_graph_%s_%s.json", targetID, timestamp))
		if err := os.WriteFile(jsonPath, data, 0o644); err != nil {
			return nil, err
		}
		paths = append(paths, jsonPath)
	}
	return paths, nil
}
