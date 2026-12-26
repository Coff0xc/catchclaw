package workbench

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type caseBrief struct {
	supported    bool
	Confirmation *confirmation `json:"confirmation,omitempty"`
	CaseID       string        `json:"case_id"`
	Owner        string        `json:"owner"`
	Assignee     string        `json:"assignee"`
	ZH           string        `json:"zh"`
	EN           string        `json:"en"`
}

// Use only short operational identifiers. Never copy arbitrary explanations,
// filenames, handoff references, credentials or raw reports into a ticket.
func briefRef(s string) string {
	if !ingest.EvidenceReference(s) || len(s) > 64 {
		return ""
	}
	key := strings.ToLower(s)
	if strings.HasPrefix(key, "sk-") || strings.HasPrefix(key, "eyj") || strings.HasPrefix(key, "akia") {
		return ""
	}
	for _, mark := range []string{"token", "secret", "password", "passwd", "bearer", "credential", "apikey", "api_key", "api-key", "ghp_", "github_pat_", "xoxb-"} {
		if strings.Contains(key, mark) {
			return ""
		}
	}
	return s
}

func briefValue(s string) string {
	if value := briefRef(s); value != "" {
		return value
	}
	return "—"
}

func briefTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

type briefText struct {
	zh, en   []string
	start    time.Time
	refs     []string
	roles    []string
	decision string
}

// Only known machine values become display text. Free-form strings from
// untrusted reports must not enter either language's handoff.
var briefWords = map[string][2]string{
	"confirmed_risk":      {"已确认风险", "Confirmed risk"},
	"affected":            {"受影响", "Affected"},
	"reopened":            {"已重开", "Reopened"},
	"failed":              {"未通过", "Failed"},
	"business_failed":     {"业务验证失败", "Business check failed"},
	"needs_evidence":      {"待补证", "Evidence needed"},
	"ready_to_close":      {"建议关单", "Closure recommended"},
	"conflicting_reports": {"报告冲突", "Conflicting reports"},
	"expected":            {"符合预期", "As expected"},
	"satisfied":           {"满足要求", "Satisfied"},
	"violated":            {"已违反授权", "Authorization violated"},
	"unaffected":          {"不受影响", "Unaffected"},
	"fixed":               {"已修复版本", "Fixed version"},
	"public":              {"公开", "Public"},
	"private":             {"私有", "Private"},
	"optional":            {"可选", "Optional"},
	"required":            {"强制", "Required"},
	"none":                {"无", "None"},
	"unknown":             {"待核", "Unknown"},
	"passed":              {"通过", "Passed"},
	"asset":               {"登记", "Registration"},
	"inventory":           {"清单", "Inventory"},
	"gateway":             {"网关", "Gateway"},
	"external":            {"外部观测", "External"},
	"runtime":             {"运行", "Runtime"},
	"vendor":              {"公告", "Vendor"},
	"business":            {"业务", "Business"},
	"authorization":       {"授权", "Authorization"},
	"attempt":             {"调用", "Attempt"},
	"transaction":         {"交易", "Transaction"},
}

func briefWord(v string) [2]string {
	if pair, ok := briefWords[v]; ok {
		return pair
	}
	return [2]string{"—", "—"}
}

func (b *briefText) add(zh, en string) {
	b.zh = append(b.zh, zh)
	b.en = append(b.en, en)
}

func (b *briefText) cite(role, id string) {
	if evidence.IsHash(id) && len(b.refs) < 8 && !slices.Contains(b.refs, id) {
		b.refs = append(b.refs, id)
		b.roles = append(b.roles, role)
	}
}

func (w snapshot) brief(id string) (caseBrief, bool) {
	c := w.byID[id]
	if c == nil || c.ID != id || len(c.Events) == 0 || c.Lifecycle == nil {
		return caseBrief{}, false
	}
	e := c.Events[0]
	out := caseBrief{CaseID: id, Owner: briefRef(c.Owner)}
	current, active := w.currentHandoff(c)
	dueZH, dueEN := "未设定", "not set"
	if active {
		out.Assignee = briefRef(current.Assignee)
		if out.Assignee != "" && !current.Due.IsZero() {
			dueZH, dueEN = briefTime(current.Due), briefTime(current.Due)
		}
	}
	b := briefText{start: e.signal.ObservedAt, decision: c.Decision}
	facts := map[string]string{}
	for _, fact := range e.Facts {
		facts[fact.Label] = briefRef(fact.Value)
	}
	if c.Lifecycle.Conflict {
		out.Owner = ""
		b.start = time.Time{}
		b.add("同一截止点的报告冲突。请先核对来源和有效绑定，再独立回读并重测正反用例。", "Conflicting reports at the same cutoff. Reconcile sources and bindings before independent readback and positive and negative tests.")
	} else {
		include := true
		switch c.Kind {
		case "ingress":
			include = b.ingress(c, e, facts)
		case "supply":
			include = b.dependency(w, c, e, facts, &out)
		case "behavior":
			b.refund(w, c, e, facts)
		default:
			return caseBrief{}, false
		}
		if include {
			if c.Kind != "behavior" || len(b.refs) == 0 {
				for _, r := range e.Evidence {
					b.cite(r.Role, r.Observation)
				}
			}
			if e.Review != nil {
				for _, check := range e.Review.Checks {
					if check.Evidence != nil {
						b.cite("business", check.Evidence.Observation)
					}
				}
			}
		} else {
			b.start = time.Time{}
		}
	}
	scope := strings.Join([]string{briefValue(c.Scope.TenantID), briefValue(c.Scope.Region), briefValue(c.Scope.Environment), briefValue(c.Scope.Connector)}, " / ")
	assigneeZH, assigneeEN := out.Assignee, out.Assignee
	if out.Assignee == "" {
		assigneeZH, assigneeEN = "待分派", "unassigned"
	}
	head := briefText{}
	decision := briefWord(b.decision)
	head.add(fmt.Sprintf("合成案件 %s · 第 %d 轮 · %s", id, c.Lifecycle.Round, decision[0]),
		fmt.Sprintf("Synthetic case %s · Round %d · %s", id, c.Lifecycle.Round, decision[1]))
	head.add("范围 "+scope+" · 对象 "+briefValue(c.Subject), "Scope "+scope+" · Subject "+briefValue(c.Subject))
	head.add("责任人 "+briefValue(out.Owner)+" · 接手人 "+assigneeZH+" · 截止 "+dueZH,
		"Owner "+briefValue(out.Owner)+" · Assignee "+assigneeEN+" · Due "+dueEN)
	head.add("观测窗口 "+briefTime(b.start)+" 至 "+briefTime(e.At)+" · 取证截止 "+briefTime(e.KnownAt),
		"Observation window "+briefTime(b.start)+" to "+briefTime(e.At)+" · Known through "+briefTime(e.KnownAt))
	if h := c.AdvisoryHold; h != nil {
		local := briefWord(h.LocalDecision)
		head.add(h.Label.ZH+" 公告观测 "+briefTime(h.VendorAt)+" · 公告取证截止 "+briefTime(h.VendorKnownAt),
			h.Label.EN+" Vendor observation "+briefTime(h.VendorAt)+" · Known through "+briefTime(h.VendorKnownAt))
		head.add("仅依据部署记录得出的结论为「"+local[0]+"」。当前须补证，暂停关单。",
			"Deployment-only assessment · "+local[1]+". Obtain evidence before considering closure.")
	} else if !c.advisoryReissuedAt.IsZero() {
		head.add("公告更正观测 "+briefTime(c.advisoryReissuedAt)+"。请重新核对交接依据。",
			"Revised advisory observed "+briefTime(c.advisoryReissuedAt)+". Review the handoff again.")
	}
	if len(b.refs) > 0 {
		b.add("本案证据引用", "Case evidence references")
		for i, ref := range b.refs {
			role := briefWord(b.roles[i])
			b.add(role[0]+" "+ref, role[1]+" "+ref)
		}
	} else {
		b.add("待补可核对的证据引用。", "Verifiable evidence references needed.")
	}
	out.supported = len(b.refs) > 0 && b.decision == c.Decision && !c.Lifecycle.Conflict && c.AdvisoryHold == nil
	out.ZH = strings.Join(append(head.zh, b.zh...), "\n")
	out.EN = strings.Join(append(head.en, b.en...), "\n")
	return out, true
}

func (b *briefText) ingress(c *Case, e Event, facts map[string]string) bool {
	if e.Review != nil && (slices.Contains(e.Reasons, "readback_binding_missing_or_changed") ||
		slices.Contains(e.Reasons, "follow_up_binding_or_evidence_missing") || slices.Contains(e.Reasons, "baseline_intent_or_deployment_changed")) {
		b.add("入口绑定或回读证据待核。请独立确认登记用途、当前修订和外部访问范围，再重测授权放行和未授权拒绝。", "Reconcile the ingress binding, registered intent, current revision and independent visibility evidence. Retest authorized access and unauthorized denial.")
		return false
	}
	switch facts["expected_visibility"] {
	case "private":
		b.add("预期入口仅限私有访问。请独立回读网关修订并确认从外部不可见。", "Keep the endpoint private. Independently read back the gateway revision and verify external invisibility.")
	case "public":
		b.add("预期公开入口强制鉴权。请独立回读网关修订并从外部确认身份要求。", "Require authentication on the approved public endpoint. Independently confirm the gateway revision and external identity requirement.")
	default:
		b.add("待核实登记用途、实际绑定和独立外部回执。", "Confirm registered intent, effective binding and independent external evidence.")
	}
	revision, visibility, auth := briefValue(facts["effective_revision"]), briefWord(facts["visibility"]), briefWord(facts["authentication"])
	b.add("当前回读 "+revision+" · 外部可见性 "+visibility[0]+" · 鉴权 "+auth[0],
		"Current readback "+revision+" · External visibility "+visibility[1]+" · Authentication "+auth[1])
	cases := map[string]string{}
	if e.Review != nil {
		for _, check := range e.Review.Checks {
			cases[check.Label] = briefValue(check.State)
		}
	}
	tested := briefValue(facts["expected_revision"])
	positive, negative := briefWord(cases["authorized"]), briefWord(cases["unauthorized"])
	b.add("复核修订 "+tested+" · 正例要求授权请求放行（"+positive[0]+"） · 反例要求未授权请求拒绝（"+negative[0]+"）。",
		"Review revision "+tested+" · Positive test allows authorized requests ("+positive[1]+") · Negative test denies unauthorized requests ("+negative[1]+").")
	if e.Review == nil || c.Decision != "ready_to_close" {
		b.add("请提供当前生效版本的正反用例结果，历史结果仅覆盖当时的修订。", "Provide both results for the active revision. Earlier checks cover only the revision tested.")
	}
	return true
}

func (b *briefText) dependency(w snapshot, c *Case, e Event, facts map[string]string, out *caseBrief) bool {
	var d *advisoryDeployment
	for _, group := range w.advisories() {
		for i := range group.Deployments {
			if group.Deployments[i].CaseID == c.ID {
				d = &group.Deployments[i]
				break
			}
		}
		if d != nil {
			break
		}
	}
	if d != nil && d.Action == "confirm_binding" {
		b.add(d.ActionZH, d.ActionEN)
		b.add("绑定确认前暂停版本判断及正反用例复核。", "Defer version decisions and positive and negative checks until the binding is confirmed.")
		return false
	}
	bulletin := briefValue(c.Context)
	version, revision := briefValue(facts["effective_version"]), briefValue(facts["effective_revision"])
	b.add("公告 "+bulletin+" · 产品 "+briefValue(facts["product"])+" · 运行回读 "+version+" / "+revision,
		"Advisory "+bulletin+" · Product "+briefValue(facts["product"])+" · Runtime readback "+version+" / "+revision)
	if d != nil {
		out.Owner = briefRef(d.Owner)
		b.decision = d.Decision
		// The generated action interpolates only these registry identifiers.
		safe := true
		for _, value := range append(slices.Clone(d.FixedVersions), d.Version, d.Revision, d.BusinessCheck) {
			if value != "" && briefRef(value) == "" {
				safe = false
			}
		}
		if safe {
			b.add(d.ActionZH, d.ActionEN)
		} else {
			b.add("请核验公告和实际部署版本，再独立复核业务表现。", "Reconcile the advisory and deployed version, then independently verify business behavior.")
		}
		if !d.VerifiedAt.IsZero() {
			b.add("曾于 "+briefTime(d.VerifiedAt)+" 验证版本 "+briefValue(d.VerifiedVersion)+"。", "Previously verified "+briefValue(d.VerifiedVersion)+" at "+briefTime(d.VerifiedAt)+".")
		}
	} else {
		b.add("请核对发布方与依赖来源，取得正式公告并独立回读运行修订。", "Confirm publisher and origin, obtain the vendor statement and independently read back the runtime revision.")
	}
	if e.Review != nil && len(e.Review.Checks) == 1 {
		check := e.Review.Checks[0]
		note, state := briefValue(check.Label), briefWord(check.State)
		b.add("修复回读时的业务检查 "+note+" / "+state[0]+"。正反用例未单独列出。", "Business check at repair readback "+note+" / "+state[1]+". Positive and negative cases were not reported separately.")
	} else {
		b.add("尚缺独立业务结果。请复测正常业务和未授权操作。", "Independent business results are missing. Retest legitimate and unauthorized operations.")
	}
	return true
}

func (b *briefText) refund(w snapshot, c *Case, e Event, facts map[string]string) {
	number := func(key string) string {
		if n, err := strconv.ParseInt(facts[key], 10, 64); err == nil && n >= 0 {
			return strconv.FormatInt(n, 10)
		}
		return "—"
	}
	// Window and citation selection are omitted from the flat case facts.
	// Keep only the root limit, dates and proof IDs at the same cutoffs.
	var r verification.BehaviorReport
	money := refundAmounts{}
	if e.refund != nil {
		money = *e.refund
	}
	if json.Unmarshal(w.Artifacts[e.Artifact].Raw, &r) == nil && r.Schema == verification.BehaviorReportSchema &&
		r.RootTaskID == c.Subject && scoped(r.TenantID, r.Region, r.Scope) == c.Scope && r.At.Equal(e.At) && r.KnownAt.Equal(e.KnownAt) {
		// Reserve space for each source even when a task has many retries.
		first, last := map[string]string{}, map[string]string{}
		for _, item := range r.Timeline {
			if item.At == nil || item.At.After(e.At) {
				continue
			}
			if b.start.IsZero() || item.At.Before(b.start) {
				b.start = *item.At
			}
			switch item.Kind {
			case "authorization", "attempt", "transaction":
				for _, p := range item.Citations {
					if !evidence.IsHash(p.ObservationRef) {
						continue
					}
					if first[item.Kind] == "" {
						first[item.Kind] = p.ObservationRef
					}
					last[item.Kind] = p.ObservationRef
				}
			}
		}
		for _, kind := range []string{"authorization", "attempt", "transaction"} {
			b.cite(kind, first[kind])
			b.cite(kind, last[kind])
		}
	}
	unit := briefValue(money.Currency)
	limit, gross, net, excess := briefValue(money.Limit), briefValue(money.Gross), briefValue(money.Net), briefValue(money.Excess)
	b.add("审批额度 "+limit+" · 工具尝试 "+number("attempts")+" 次 · 账本交易 "+number("transactions")+" 笔 · 累计 "+gross+" · 净额 "+net+" · 历史超额 "+excess+"（"+unit+" 最小货币单位）。",
		"Approved limit "+limit+" · Tool attempts "+number("attempts")+" · Ledger transactions "+number("transactions")+" · Gross "+gross+" · Net "+net+" · Historical excess "+excess+" ("+unit+" minor units).")
	b.add("预期按任务和委托链共享授权额度。请核对审批、撤权和累计金额，独立回读交易账本。", "Apply the approval limit across the delegated task. Reconcile approvals, revocations and total amounts against independent ledger readback.")
	b.add("待复测正例为授权额度内仅生效一次，反例为超额、重复或撤权后不得再入账。", "Retest one authorized effect within the limit. Negative tests must prevent excess, duplicate or revoked payments.")
}
