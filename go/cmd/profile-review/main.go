// Command profile-review packs and reproduces synthetic, signed acceptance
// runs. It does not implement a release gate or contact external services.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
)

const usage = `profile-review pack --profile FILE --bundle FILE [--semantics FILE] --out NEW_DIR
profile-review check --dir DIR --policy FILE --trust PUBLIC_PEM [--plan FILE] [--lang en|zh|pseudo]
profile-review plan-oci --layout DIR --subject SHA256 --dir COPY --grant FILE --recipient FILE [--operator DIR --origin FILE]
profile-review check-oci --layout DIR --subject SHA256 --artifact SHA256 --binding FILE --grant FILE --recipient FILE [--operator DIR --origin FILE]
Use only synthetic material. A reproduced decision never grants a release.`

type response struct {
	Review  profilereview.Result `json:"review"`
	Display string               `json:"display"`
}

var labels = map[string][2]string{
	"created":              {"Synthetic directory created. Verify the files and distribute trust separately.", "已创建合成目录。请独立核对文件并另行传递信任配置。"},
	"consistent":           {"The historical evaluation was reproduced. Release approval was not checked.", "历史验收复算一致。未核对发布授权。"},
	"differences_found":    {"Review the differences in the historical evaluation.", "历史验收复算存在差异，请逐项核对。"},
	"wrong_key":            {"The public identity does not match the approved signer.", "公钥身份与获准签发人不符。"},
	"expired":              {"The review grant has expired.", "复核授权已过期。"},
	"revoked":              {"The review grant was withdrawn.", "复核授权已撤回。"},
	"not_yet_valid":        {"The review grant is not active yet.", "复核授权尚未生效。"},
	"wrong_scope":          {"The signed record is outside the approved scope.", "签名档案超出授权范围。"},
	"directory_invalid":    {"Check the local directory and the list of permitted files.", "请检查本地目录和允许的文件清单。"},
	"policy_invalid":       {"Check the independent review policy.", "请核对独立复核策略。"},
	"invalid_time":         {"The signed time is invalid or in the future.", "签发时点无效或晚于复核时点。"},
	"trust_unavailable":    {"An independent public identity is required.", "需要接收方独立提供公钥身份。"},
	"profile_unavailable":  {"The signed profile is unavailable.", "缺少签名档案。"},
	"invalid_profile":      {"Check the profile and its signature.", "请检查档案及其签名。"},
	"invalid_manifest":     {"Check the directory manifest against the approved digest.", "请按获准摘要核对目录清单。"},
	"manifest_unavailable": {"Directory manifest missing.", "缺少目录清单。"},
	"plan_unavailable":     {"Operator plan missing.", "缺少接收方计划。"},
	"evidence_unavailable": {"Evidence missing.", "缺少证据包。"},
	"snapshot_unavailable": {"Semantic snapshot missing.", "缺少语义快照。"},
	"map_unavailable":      {"Independent assertion map approval missing.", "缺少独立断言映射核准。"},
	"plan_mismatch":        {"The plan does not match the signed profile.", "计划与签名档案不符。"},
	"evidence_mismatch":    {"Evidence content or references differ.", "证据内容或引用不符。"},
	"snapshot_mismatch":    {"The semantic snapshot is inconsistent.", "语义快照与材料不符。"},
	"map_mismatch":         {"The assertion mapping is inconsistent.", "断言映射不符。"},
	"version_unsupported":  {"Publisher or reviewer version unsupported.", "签发工具或复核工具版本不符。"},
	"gate_material":        {"Review attached gate material separately.", "请单独复核随附的门禁材料。"},
	"verifier_unavailable": {"A required verifier is unavailable.", "缺少所需验证器。"},
	"interrupted":          {"Review interrupted.", "复核中断。"},
	"replay_invalid":       {"Review could not validate all inputs.", "复核无法确认全部输入。"},
	"output_unavailable":   {"Choose a new directory in an existing local folder.", "请在已有本地目录中选择一个新目录。"},
	"usage":                {"Check the command arguments.", "请核对命令参数。"},
}

// Translation is deliberately applied only after all machine facts,
// semantic fingerprints and signature checks have been computed.
func render(r profilereview.Result, lang string) response {
	target := 0
	if lang == "zh" {
		target = 1
	}
	label := labels[r.Reason][target]
	if r.State == profilereview.SignatureOnly {
		label = [2]string{"Signature verified only. ", "仅完成验签。"}[target] + label
	}
	if lang == "pseudo" {
		label = "⟦ " + strings.ToUpper(label) + " ~~~ ⟧"
	}
	return response{Review: r, Display: label}
}

func parse(args []string) (map[string]string, bool) {
	if len(args) < 1 || len(args) > 13 || len(args)%2 == 0 {
		return nil, false
	}
	allowed := map[string]bool{"--lang": true}
	switch args[0] {
	case "pack":
		for _, s := range []string{"--profile", "--bundle", "--semantics", "--out"} {
			allowed[s] = true
		}
	case "check":
		for _, s := range []string{"--dir", "--policy", "--plan", "--trust"} {
			allowed[s] = true
		}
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
	switch opts["--lang"] {
	case "", "en", "zh", "pseudo":
		return opts, true
	default:
		return nil, false
	}
}

func run(args []string, w io.Writer, now time.Time) int {
	if len(args) != 0 && (args[0] == "plan-oci" || args[0] == "check-oci") {
		return runOCI(args, w, now)
	}
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(w, usage)
		if err != nil {
			return 1
		}
		return 0
	}
	opts, valid := parse(args)
	r := profilereview.Result{Schema: profilereview.ResultSchema, State: profilereview.Rejected, Reason: "usage"}
	if valid {
		switch args[0] {
		case "pack":
			r = profilereview.Pack(profilereview.PackRequest{Profile: opts["--profile"], Bundle: opts["--bundle"], Semantics: opts["--semantics"], Out: opts["--out"]})
		case "check":
			r = profilereview.Check(context.Background(), profilereview.Request{Dir: opts["--dir"], Plan: opts["--plan"], Policy: opts["--policy"], Trust: opts["--trust"], Now: now})
		}
	}
	raw, err := json.Marshal(render(r, opts["--lang"]))
	if err != nil || len(raw) > 256<<10 {
		return 1
	}
	if _, err = w.Write(append(raw, '\n')); err != nil {
		return 1
	}
	return r.ExitCode()
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, time.Now().UTC())) }
