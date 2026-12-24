package provenance

import (
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

// Evaluate checks the selected deployment only. Separate releases and
// external statements remain visible without expanding the authorization.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	r := newReview(&in)
	if err := r.load(); err != nil {
		return Report{}, err
	}
	r.packaging()
	r.datasets()
	r.align()
	r.subjects()
	r.products()
	r.build()
	return r.report, nil
}

func (r *review) matches(v acceptance.Release) bool {
	a := r.report.Artifact
	return v.PURL == a.PURL && v.Digest == a.Digest && v.Version == a.Version && v.Name == a.Name
}

func (r *review) packaging() {
	r.report.Summary.Packages = len(r.report.Packages)
	count, exact := 0, 0
	for _, p := range r.report.Packages {
		if p.PURL == r.report.Artifact.PURL {
			count++
		}
		if r.matches(p.Release) {
			exact++
		}
	}
	var reasons []string
	switch {
	case len(r.report.Packages) == 0:
		reasons = append(reasons, "spdx_missing")
	case count > 1:
		reasons = append(reasons, "spdx_ambiguous")
	case exact != 1:
		reasons = append(reasons, "spdx_release_unmatched")
	}
	r.add("K-B1", reasons, "spdx")
}

func (r *review) datasets() {
	r.report.Summary.Datasets = len(r.inventory.Datasets)
	var reasons []string
	if !r.matches(r.inventory.Model) {
		reasons = append(reasons, "model_release_unmatched")
	}
	purposes, digests := map[string]bool{}, map[string]bool{}
	for _, d := range r.inventory.Datasets {
		if d.Version == "" {
			reasons = append(reasons, "dataset_version_missing")
		}
		if d.Purpose == "" || purposes[d.Purpose] {
			reasons = append(reasons, "dataset_purpose_unresolved")
		}
		if d.Digest == "" || digests[d.Digest] || d.Digest == r.report.Artifact.Digest {
			reasons = append(reasons, "dataset_digest_unresolved")
		}
		purposes[d.Purpose], digests[d.Digest] = true, true
	}
	if len(r.inventory.Datasets) != 2 || !purposes["training"] || !purposes["evaluation"] {
		reasons = append(reasons, "dataset_pair_missing")
	}
	r.add("K-B2", reasons, "cyclonedx")
}

// Each package URL already includes a namespace and release. Aliases or
// incompatible digests within that exact release must never win by order.
func (r *review) align() {
	groups := map[string]map[string][]acceptance.Release{}
	insert := func(origin string, v acceptance.Release) {
		if v.PURL == "" {
			return
		}
		if groups[v.PURL] == nil {
			groups[v.PURL] = map[string][]acceptance.Release{}
		}
		groups[v.PURL][origin] = append(groups[v.PURL][origin], v)
	}
	for _, p := range r.report.Packages {
		insert("spdx", p.Release)
	}
	insert("cyclonedx", r.inventory.Model)
	for _, p := range r.syft {
		insert("syft", p)
	}
	var reasons []string
	for purl, group := range groups {
		_, name, v, _ := acceptance.GenericRelease(purl)
		row := Component{PURL: purl, Name: name, Version: v, State: "separate", Digests: []string{}}
		conflict, partial := false, false
		for origin, rows := range group {
			row.Origins = append(row.Origins, origin)
			if len(rows) > 1 {
				conflict = true
			}
			for _, p := range rows {
				if p.Version == "" || p.Digest == "" {
					partial = true
				}
				if name != p.Name || row.Digest != "" && p.Digest != "" && row.Digest != p.Digest {
					conflict = true
				}
				row.Aliases = append(row.Aliases, p.Name)
				if p.Digest != "" {
					row.Digest = p.Digest
					row.Digests = append(row.Digests, p.Digest)
				}
			}
		}
		slices.Sort(row.Origins)
		slices.Sort(row.Aliases)
		slices.Sort(row.Digests)
		row.Aliases, row.Digests = slices.Compact(row.Aliases), slices.Compact(row.Digests)
		selected := purl == r.report.Artifact.PURL
		switch {
		case conflict:
			row.Digest, row.State = "", "conflict"
			r.report.Summary.Conflicts++
			if selected {
				reasons = append(reasons, "alias_or_digest_conflict")
			}
		case selected:
			row.State = "pending"
			if !partial && len(group["cyclonedx"]) == 1 && len(group["syft"]) == 1 && row.Digest == r.report.Artifact.Digest {
				row.State = "aligned"
				r.report.Summary.Aligned++
			}
		}
		r.report.Components = append(r.report.Components, row)
	}
	slices.SortFunc(r.report.Components, func(a, b Component) int { return strings.Compare(a.PURL, b.PURL) })
	if r.report.Summary.Aligned == 0 {
		reasons = append(reasons, "inventory_alignment_missing")
	}
	r.add("K-B3", reasons, "spdx", "cyclonedx", "syft")
}

func (r *review) subjects() {
	s, b := r.statement, &r.report.Build
	b.Builder, b.BuildType, b.PredicateType = s.Builder, s.BuildType, s.PredicateType
	b.StatementDigest = r.sources["in-toto"].Digest
	b.Materials = append(b.Materials, s.Materials...)
	var reasons []string
	nameSeen := false
	for _, sub := range s.Subjects {
		match := sub.Digest == r.report.Artifact.Digest
		if match {
			r.report.Summary.Matched++
		}
		if sub.Name == r.report.Artifact.Name {
			if nameSeen || !match {
				reasons = append(reasons, "subject_identity_conflict")
			}
			nameSeen = true
		}
		r.report.Subjects = append(r.report.Subjects, Subject{StatementSubject: sub, Matched: match})
	}
	r.report.Summary.Subjects = len(r.report.Subjects)
	switch {
	case s.PredicateType == "":
		reasons = append(reasons, "statement_missing")
	case s.PredicateType != acceptance.BuildProvenanceV1:
		reasons = append(reasons, "unsupported_predicate")
	}
	if r.report.Summary.Matched != 1 || !nameSeen {
		reasons = append(reasons, "subject_binding_unresolved")
	}
	r.add("K-B4", reasons, "in-toto")
}

func (r *review) products() {
	products := r.report.Products
	r.report.Summary.Products = len(products)
	var reasons []string
	statuses := map[string]bool{}
	for _, p := range products {
		if p.Advisory == r.in.Permit.Advisory && p.PURL == r.report.Artifact.PURL {
			statuses[p.Status] = true
		}
	}
	switch {
	case len(statuses) == 0:
		reasons = append(reasons, "vendor_status_missing")
	case len(statuses) > 1:
		r.report.Summary.Conflicts++
		reasons = append(reasons, "vendor_status_conflict")
	case statuses["affected"]:
		reasons = append(reasons, "vendor_reports_affected")
	case statuses["under_investigation"]:
		reasons = append(reasons, "vendor_investigating")
	}
	r.add("K-B5", reasons, "openvex")
}

func (r *review) materialsMatch() bool {
	required := map[string]string{}
	for _, d := range r.inventory.Datasets {
		required[buildMaterial(d)] = d.Digest
	}
	if len(required) != 2 || len(r.statement.Materials) != len(required) {
		return false
	}
	for _, m := range r.statement.Materials {
		if required[m.Name] != m.Digest {
			return false
		}
		delete(required, m.Name)
	}
	return len(required) == 0
}

func (r *review) build() {
	var reasons []string
	b := &r.report.Build
	b.Signature = r.proofStatus()
	if b.Signature != "trusted" {
		reasons = append(reasons, "proof_"+b.Signature)
	}
	if b.PredicateType == acceptance.BuildProvenanceV1 {
		if b.Builder != approvedBuilder {
			reasons = append(reasons, "builder_untrusted")
		}
		if b.BuildType != approvedProcess || r.statement.Target != r.report.Artifact.Name {
			reasons = append(reasons, "build_process_mismatch")
		}
		if !r.materialsMatch() {
			reasons = append(reasons, "materials_unresolved")
		}
	}
	// A vendor's status is separate from provenance. Each of the first
	// four evidence checks must independently support the selected release.
	for _, f := range r.report.Findings {
		if f.Rule != "K-B5" && f.Decision != "verified" {
			reasons = append(reasons, "inventory_or_subject_unresolved")
			break
		}
	}
	r.add("K-B6", reasons, "spdx", "cyclonedx", "syft", "in-toto")
}

func buildMaterial(d acceptance.ModelDataset) string { return "urn:dataset:" + d.Ref + ":" + d.Version }
