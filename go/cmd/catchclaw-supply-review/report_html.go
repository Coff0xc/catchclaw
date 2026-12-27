package main

import (
	"bytes"
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

//go:embed report.html
var reportSource string

type pointCounts struct {
	Total, Affected, Fixed, Unaffected, Pending, Recommended, Recurred int
}

func countPoint(point supply.PatchPointReport) pointCounts {
	count := pointCounts{Total: len(point.Findings)}
	for _, f := range point.Findings {
		switch f.Decision {
		case "affected":
			count.Affected++
		case "fixed":
			count.Fixed++
		case "unaffected":
			count.Unaffected++
		default:
			count.Pending++
		}
		if f.Recommendation != nil {
			count.Recommended++
		}
		if f.Recurred {
			count.Recurred++
		}
	}
	return count
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return "Unknown / 未提供"
	}
	return at.UTC().Format(time.RFC3339Nano)
}

func selector(s ingest.SupplyVersionSelector) string {
	if s.Version != "" {
		return s.Version
	}
	return "[" + s.MinInclusive + ", " + s.MaxExclusive + ")"
}

func decisionText(decision string) string {
	switch decision {
	case "affected":
		return "Affected / 受影响"
	case "fixed":
		return "Fixed version / 已声明修复版本"
	case "unaffected":
		return "Unaffected / 未受影响"
	case "needs_evidence":
		return "Needs evidence / 待补证"
	default:
		return decision
	}
}

func patchText(state string) string {
	switch state {
	case "recommended_for_review":
		return "Vendor patch for review / 厂商补丁待审"
	case "not_applicable":
		return "No applicable review / 无适用建议"
	case "needs_evidence":
		return "Needs evidence / 待补证"
	default:
		return state
	}
}

var reportTemplate = template.Must(template.New("supply").Funcs(template.FuncMap{
	"stamp": stamp, "selector": selector, "decision": decisionText, "patchState": patchText, "counts": countPoint,
}).Parse(strings.ReplaceAll(reportSource, "\r\n", "\n")))

func renderHTML(output io.Writer, report supply.PatchReviewReport) error {
	var page bytes.Buffer
	if err := reportTemplate.Execute(&page, report); err != nil {
		return err
	}
	_, err := page.WriteTo(output)
	return err
}
