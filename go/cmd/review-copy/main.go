// Command review-copy prepares or checks a single operator-authorized
// synthetic review copy. It has no transport or signing functionality.
package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
)

const help = `review-copy prepare --archive DIR --operator DIR --origin FILE --scope FILE --recipient FILE
review-copy create --archive DIR --operator DIR --origin FILE --grant FILE --recipient FILE --out NEW_DIR
review-copy check --dir COPY --grant FILE --recipient FILE [--operator DIR --origin FILE]
Each operation accepts --lang en|zh|pseudo.
Synthetic local review only. Summary checks verify delivery only and return 2.
`

type response struct {
	Result  disclosure.Result `json:"result"`
	Display string            `json:"display"`
}

var labels = map[string][2]string{
	"approval_required":  {"Candidate digest only. Obtain independent approval before creating a copy.", "仅计算候选摘要。创建副本前需要独立审批。"},
	"created_original":   {"An approved same-region original was copied locally.", "已在本机生成获准的同区原件副本。"},
	"created_summary":    {"An approved minimum summary was created locally. It cannot support independent replay.", "已在本机生成获准的最小摘要。无法据此独立复算。"},
	"delivery_only":      {"The summary matches the approved delivery. Source claims were not replayed.", "仅核对交付摘要一致。未独立复算原始声明。"},
	"reproduced":         {"The historical review was reproduced. Release approval was not assessed.", "历史复核已重现。未核对发布权限。"},
	"different":          {"Independent replay found differences. Review the original in its approved region.", "独立复算发现差异。请在获准区域内核对原件。"},
	"invalid_grant":      {"A valid independent grant is required.", "缺少有效的独立披露许可。"},
	"invalid_scope":      {"The proposed scope or field list is not supported.", "范围或字段清单不受支持。"},
	"inactive":           {"The grant is not active yet.", "许可尚未生效。"},
	"expired":            {"The grant has expired.", "许可已过期。"},
	"revoked":            {"The grant was withdrawn.", "许可已撤回。"},
	"wrong_recipient":    {"Recipient configuration does not match this scope.", "接收方配置与许可范围不符。"},
	"region_denied":      {"Originals cannot cross regions.", "原件不得跨区交付。"},
	"source_mismatch":    {"The approved source, placement, timing or file set differs.", "获准来源、存放区域、时限或材料清单不符。"},
	"source_unverified":  {"The signed source did not complete independent review.", "签名原件未完成独立复核。"},
	"copy_mismatch":      {"The copy differs from the approved delivery.", "副本与获准交付内容不符。"},
	"invalid_directory":  {"A local source or copy directory is required.", "需要本机原件或副本目录。"},
	"invalid_operator":   {"Independent operator inputs are required.", "需要独立的复核方配置。"},
	"output_unavailable": {"Choose a new directory in a private local folder.", "请在本机私有文件夹内选择新目录。"},
	"cleanup_failed":     {"The write failed. Isolate the incomplete output and inspect it locally.", "写入失败。请就地隔离并检查未完成的副本。"},
	"interrupted":        {"The operation was interrupted.", "操作已中断。"},
	"usage":              {"Check arguments with review-copy --help.", "请用 review-copy --help 核对参数。"},
}

func parse(args []string) (map[string]string, bool) {
	if len(args) < 3 || len(args) > 15 || len(args)%2 != 1 {
		return nil, false
	}
	allowed := map[string]bool{"--lang": true, "--recipient": true, "--operator": true, "--origin": true}
	switch args[0] {
	case "prepare":
		allowed["--archive"], allowed["--scope"] = true, true
	case "create":
		allowed["--archive"], allowed["--grant"], allowed["--out"] = true, true, true
	case "check":
		allowed["--dir"], allowed["--grant"] = true, true
	default:
		return nil, false
	}
	opts := map[string]string{}
	for i := 1; i < len(args); i += 2 {
		k, v := args[i], args[i+1]
		if !allowed[k] || opts[k] != "" || v == "" || strings.HasPrefix(v, "--") {
			return nil, false
		}
		opts[k] = v
	}
	for key := range allowed {
		if key == "--lang" || args[0] == "check" && (key == "--operator" || key == "--origin") {
			continue
		}
		if opts[key] == "" {
			return nil, false
		}
	}
	if (opts["--operator"] == "") != (opts["--origin"] == "") {
		return nil, false
	}
	switch opts["--lang"] {
	case "", "en", "zh", "pseudo":
		return opts, true
	default:
		return nil, false
	}
}

// Only this final display layer localizes text. It cannot affect a grant,
// a digest, the bytes of a delivery or the state used for the exit code.
func output(w io.Writer, result disclosure.Result, lang string) int {
	msg, ok := labels[result.Reason]
	if !ok {
		return 1
	}
	display := msg[0]
	if lang == "zh" {
		display = msg[1]
	}
	if lang == "pseudo" {
		display = "⟦ " + strings.ToUpper(display) + " ~~~ ⟧"
	}
	raw, err := json.Marshal(response{result, display})
	if err != nil || len(raw) > 1024 {
		return 1
	}
	n, err := w.Write(append(raw, '\n'))
	if err != nil || n != len(raw)+1 {
		return 1
	}
	return result.ExitCode()
}

func run(args []string, w io.Writer, now time.Time) int {
	if len(args) == 1 && args[0] == "--help" {
		n, err := io.WriteString(w, help)
		if err != nil || n != len(help) {
			return 1
		}
		return 0
	}
	opts, ok := parse(args)
	if !ok {
		return output(w, disclosure.Result{Schema: disclosure.ResultSchema, State: "rejected", Reason: "usage"}, "en")
	}
	r := disclosure.Request{Dir: opts["--archive"], Operator: opts["--operator"], Origin: opts["--origin"], Scope: opts["--scope"], Grant: opts["--grant"],
		Recipient: opts["--recipient"], Out: opts["--out"], Now: now}
	var result disclosure.Result
	switch args[0] {
	case "prepare":
		result = disclosure.Prepare(context.Background(), r)
	case "create":
		result = disclosure.Create(context.Background(), r)
	case "check":
		r.Dir = opts["--dir"]
		result = disclosure.Check(context.Background(), r)
	}
	return output(w, result, opts["--lang"])
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, time.Now().UTC())) }
