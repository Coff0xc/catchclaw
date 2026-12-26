package toolchange

import (
	"cmp"
	"math/bits"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

type option struct {
	offer Offer
	mask  int
}

type choice struct {
	minutes  int
	selected uint
}

func (c choice) better(prev choice) bool {
	if prev.selected == 0 || c.minutes != prev.minutes {
		return prev.selected == 0 || c.minutes < prev.minutes
	}
	if n, m := bits.OnesCount(c.selected), bits.OnesCount(prev.selected); n != m {
		return n < m
	}
	// Sources are indexed by offer ID. Prefer the lexicographically first
	// differing offer when price and number of requests are both tied.
	diff := c.selected ^ prev.selected
	return diff != 0 && c.selected&(1<<bits.TrailingZeros(diff)) != 0
}

// The small input bounds permit exact weighted cover, using at most
// 2^12 states and 16 passes. Cover only the attainable subset. The rest
// stays explicitly unresolved regardless of the selected offers.
func minimum(options []option, target int) choice {
	dp := make([]choice, target+1)
	for i, o := range options {
		for mask := target; mask >= 0; mask-- {
			prev := dp[mask]
			next := mask | o.mask
			if next == mask || mask != 0 && prev.selected == 0 {
				continue
			}
			candidate := choice{minutes: prev.minutes + o.offer.Minutes, selected: prev.selected | 1<<i}
			if candidate.better(dp[next]) {
				dp[next] = candidate
			}
		}
	}
	return dp[target]
}

func ineligible(v Input, d Deployment, offer Offer, needs map[string]Need) string {
	p := offer.Permit
	switch {
	case p.KnownAt.After(v.KnownAt):
		return "unavailable"
	case !p.Covers(v.At, v.KnownAt) || !p.Covers(v.KnownAt, v.KnownAt):
		if !p.RevokedAt.IsZero() && !p.RevokedAt.After(v.KnownAt) && !p.RevocationKnownAt.After(v.KnownAt) {
			return "source_revoked"
		}
		return "outside_window"
	case p.AuthorityRef == offer.SourceRef || p.AuthorityRef == d.OwnerRef:
		return "self_approved"
	case offer.CandidateRef != d.Candidate.EvidenceRef || offer.ToolRevision != d.Candidate.ToolRevision ||
		p.CandidateRef != offer.CandidateRef || p.ToolRevision != offer.ToolRevision:
		return "wrong_candidate"
	case p.SourceRef != offer.SourceRef || len(p.Needs) != len(offer.Needs):
		return "grant_mismatch"
	}
	// Partial filtering would silently authorize an overbroad read.
	for _, id := range offer.Needs {
		if !slices.Contains(p.Needs, id) {
			return "grant_mismatch"
		}
		if !slices.Contains(needs[id].ApprovedSources, offer.SourceRef) {
			return "not_allowlisted"
		}
	}
	return ""
}

type planner struct {
	ids     []string
	byID    map[string]Need
	options []option
	issues  map[string]set
	tasks   map[string]set
	target  int
}

func candidates(v Input, d Deployment, impacts []Impact) planner {
	wanted := set{}
	p := planner{byID: map[string]Need{}, tasks: map[string]set{}, issues: map[string]set{}}
	for _, n := range d.Graph.Needs {
		p.byID[n.ID] = n
	}
	for _, f := range impacts {
		for _, id := range f.Needs {
			if !wanted[id] {
				p.tasks[id] = set{}
				p.issues[id] = set{}
			}
			wanted[id] = true
			p.tasks[id][f.TaskID] = true
		}
	}
	p.ids = wanted.list()
	for _, o := range d.Offers {
		why := ineligible(v, d, o, p.byID)
		// A permitted bundle may still read more than this review needs.
		// Do not silently project an indivisible offer onto a smaller set.
		if why == "" && slices.ContainsFunc(o.Needs, func(id string) bool { return !wanted[id] }) {
			why = "outside_review"
		}
		mask := 0
		for _, id := range o.Needs {
			if !wanted[id] {
				continue
			}
			if why != "" {
				p.issues[id][why] = true
				continue
			}
			mask |= 1 << slices.Index(p.ids, id)
		}
		if mask != 0 {
			p.options = append(p.options, option{offer: o, mask: mask})
			p.target |= mask
		}
	}
	slices.SortFunc(p.options, func(a, b option) int { return strings.Compare(a.offer.ID, b.offer.ID) })
	return p
}

func (p planner) gaps() []Gap {
	gaps := []Gap{}
	for i, id := range p.ids {
		if p.target&(1<<i) != 0 {
			continue
		}
		issues := p.issues[id]
		if n, ok := p.byID[id]; !ok {
			issues["missing_need"] = true
		} else if len(n.ApprovedSources) == 0 {
			issues["no_approved_source"] = true
		} else if len(issues) == 0 {
			issues["no_offer"] = true
		}
		gaps = append(gaps, Gap{NeedID: id, Reasons: issues.list()})
	}
	return gaps
}

func (p planner) plan(selected uint) []Recommendation {
	result := []Recommendation{}
	for i, x := range p.options {
		if selected&(1<<i) == 0 {
			continue
		}
		o := x.offer
		rec := Recommendation{OfferID: o.ID, SourceRef: o.SourceRef, PermitRef: o.Permit.EvidenceRef, Minutes: o.Minutes}
		for j, id := range p.ids {
			if x.mask&(1<<j) != 0 {
				rec.Needs = append(rec.Needs, id)
			}
		}
		result = append(result, rec)
	}
	slices.SortFunc(result, func(a, b Recommendation) int {
		if n := cmp.Compare(a.Minutes, b.Minutes); n != 0 {
			return n
		}
		return strings.Compare(a.OfferID, b.OfferID)
	})
	// Attribute each evidence item once in cost order, while listing every
	// affected task that shares the same item.
	assigned := set{}
	for i, rec := range result {
		tasks := set{}
		ids := []string{}
		for _, id := range rec.Needs {
			if assigned[id] {
				continue
			}
			assigned[id] = true
			ids = append(ids, id)
			for t := range p.tasks[id] {
				tasks[t] = true
			}
		}
		result[i].AuthorizedNeeds = rec.Needs
		result[i].Needs = ids
		result[i].TaskIDs = tasks.list()
	}
	return result
}

func annotate(f *Impact, review Review) {
	for _, rec := range review.Plan {
		if slices.Contains(rec.TaskIDs, f.TaskID) {
			f.Offers = append(f.Offers, rec.OfferID)
		}
	}
	for _, gap := range review.Uncovered {
		if slices.Contains(f.Needs, gap.NeedID) {
			f.Uncovered = append(f.Uncovered, gap.NeedID)
		}
	}
	f.Headline = catalog.Text{EN: "A tool definition changed on this task's dependency path.", ZH: "此任务依赖的工具定义已变更。"}
	f.Action = catalog.Text{EN: "Request the proposed evidence, then rerun the validator independently.", ZH: "申请建议材料，由独立复核人重跑验证器。"}
	if f.Mode == "expanded" {
		f.Headline = catalog.Text{EN: "Incomplete dependencies require a wider review.", ZH: "依赖关系不完整，需要扩大复核。"}
	}
	if len(f.Uncovered) > 0 {
		f.Action = catalog.Text{EN: "Obtain an approved source for missing evidence before independent review.", ZH: "先为未覆盖的材料确认授权来源，再独立复核。"}
	}
	if len(review.Expansion) > 0 {
		f.Action = catalog.Text{EN: "Reconcile the dependency inventory and outstanding evidence before independent review.", ZH: "先核对依赖清单并补齐缺证，再独立复核。"}
	}
}
