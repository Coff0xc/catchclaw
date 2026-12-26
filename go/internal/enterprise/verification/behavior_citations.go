package verification

// EvidenceCitations yields each complete evidence identity once. Timeline
// references come first, followed by citations unique to findings in report
// order. Findings include orphan attempts and conflicting operations that
// cannot be attributed to the timeline. Returning false stops the traversal.
func (r BehaviorReport) EvidenceCitations(yield func(BehaviorCitation) bool) {
	seen := make(map[BehaviorCitation]bool)
	visit := func(refs []BehaviorCitation) bool {
		for _, ref := range refs {
			if seen[ref] {
				continue
			}
			seen[ref] = true
			if !yield(ref) {
				return false
			}
		}
		return true
	}
	for _, item := range r.Timeline {
		if !visit(item.Citations) {
			return
		}
	}
	for _, finding := range r.Findings {
		if !visit(finding.Citations) {
			return
		}
	}
}
