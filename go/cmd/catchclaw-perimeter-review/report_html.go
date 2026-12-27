package main

import (
	"bytes"
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

//go:embed report.html
var reportSource string

type pointCounts struct {
	Total, Risks, Expected, Pending, Restored, Recurred int
}

func countPoint(point perimeter.PosturePointReport) pointCounts {
	out := pointCounts{Total: len(point.Findings)}
	for _, f := range point.Findings {
		switch f.Decision {
		case "confirmed_risk":
			out.Risks++
		case "expected":
			out.Expected++
		default:
			out.Pending++
		}
		if f.ObservedRestored {
			out.Restored++
		}
		if f.Recurred {
			out.Recurred++
		}
	}
	return out
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return "Unknown / 未提供"
	}
	return at.UTC().Format(time.RFC3339Nano)
}

func decisionText(value string) string {
	switch value {
	case "confirmed_risk":
		return "Confirmed risk / 已确认风险"
	case "expected":
		return "Controls as expected / 姿态符合预期"
	case "needs_evidence":
		return "Needs evidence / 待补证"
	default:
		return value
	}
}

func reasonText(value string) string {
	switch value {
	case "unexpected_public_exposure":
		return "Unexpected public exposure / 意外公网暴露"
	case "public_authentication_weakened":
		return "Weakened public authentication / 公网鉴权变弱"
	case "visibility_not_reconciled":
		return "Visibility unreconciled / 可见性尚未核对一致"
	case "authentication_not_reconciled":
		return "Authentication unreconciled / 鉴权尚未核对一致"
	case "sources_not_independent":
		return "Sources not independent / 来源独立性缺失"
	case "gateway_binding_mismatch":
		return "Gateway binding mismatch / 网关绑定不符"
	case "external_binding_mismatch":
		return "External observation binding mismatch / 外观绑定不符"
	default:
		return "Evidence gap / 补证事项"
	}
}

var reportTemplate = template.Must(template.New("perimeter").Funcs(template.FuncMap{
	"stamp": stamp, "counts": countPoint, "decision": decisionText, "reason": reasonText,
}).Parse(strings.ReplaceAll(reportSource, "\r\n", "\n")))

func renderHTML(output io.Writer, report perimeter.PostureReviewReport) error {
	var page bytes.Buffer
	if err := reportTemplate.Execute(&page, report); err != nil {
		return err
	}
	_, err := page.WriteTo(output)
	return err
}
