package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewoci"
)

type ociResponse struct {
	Review  reviewoci.Result `json:"oci_review"`
	Display string           `json:"display"`
}

func ociArgs(args []string, now time.Time) (reviewoci.Request, string, bool) {
	r := reviewoci.Request{Now: now}
	lang := ""
	if len(args) < 1 || len(args)%2 == 0 || len(args) > 19 {
		return r, "", false
	}
	flags := map[string]*string{"--layout": &r.Layout, "--subject": &r.Subject, "--grant": &r.Grant,
		"--recipient": &r.Recipient, "--operator": &r.Operator, "--origin": &r.Origin, "--lang": &lang}
	switch args[0] {
	case "plan-oci":
		flags["--dir"] = &r.Dir
	case "check-oci":
		flags["--binding"] = &r.Binding
		flags["--artifact"] = &r.Artifact
	default:
		return r, "", false
	}
	for i := 1; i < len(args); i += 2 {
		dest, value := flags[args[i]], args[i+1]
		if dest == nil || *dest != "" || value == "" || strings.HasPrefix(value, "--") {
			return r, "", false
		}
		*dest = value
	}
	return r, lang, lang == "" || lang == "en" || lang == "zh" || lang == "pseudo"
}

func ociDisplay(state, lang string) string {
	labels := map[string][2]string{
		"proposed":      {"Local manifest only. Independent approval is required.", "已生成本地候选清单，仍需独立批准。"},
		"delivery_only": {"Approved summary delivery verified. Original evidence was not replayed.", "仅核对获准的摘要交付，未复算原件。"},
		"reproduced":    {"Historical replay matched. Release approval was not checked.", "历史复核一致。未核对发布授权。"},
		"different":     {"Historical replay differed. Inspect the authorized original locally.", "历史复核存在差异，请在获准区域核对原件。"},
		"rejected":      {"Check local descriptors, pinned approval and authorized material.", "请检查本地描述符、独立许可与获准材料。"},
	}
	pair := labels[state]
	if lang == "zh" {
		return pair[1]
	}
	if lang == "pseudo" {
		return "⟦ " + strings.ToUpper(pair[0]) + " ~~~ ⟧"
	}
	return pair[0]
}

func runOCI(args []string, w io.Writer, now time.Time) int {
	r, lang, ok := ociArgs(args, now)
	result := reviewoci.Result{Schema: reviewoci.ResultSchema, State: "rejected", Reason: "usage", Ceiling: "none"}
	if ok {
		if args[0] == "plan-oci" {
			result = reviewoci.Plan(context.Background(), r)
		} else {
			result = reviewoci.Check(context.Background(), r)
		}
	}
	raw, err := json.Marshal(ociResponse{Review: result, Display: ociDisplay(result.State, lang)})
	if err != nil || len(raw) > 32<<10 {
		return 1
	}
	raw = append(raw, '\n')
	if n, err := w.Write(raw); err != nil || n != len(raw) {
		return 1
	}
	return result.ExitCode()
}
