package provenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func refs(ids ...string) bool {
	for _, id := range ids {
		if !ingest.EvidenceReference(id) {
			return false
		}
	}
	return true
}

func stamps(times ...time.Time) bool {
	for _, t := range times {
		if t.IsZero() || t.Location() != time.UTC || t.Nanosecond()%int(time.Millisecond) != 0 {
			return false
		}
	}
	return true
}

func validDigest(d string) bool { return len(d) == 71 && evidence.IsHash(d) }

func (in *Input) permitted() bool {
	g := in.Permit
	publisher, name, _, release := acceptance.GenericRelease(g.PURL)
	if in.Schema != InputSchema || in.Mode != "synthetic" || !in.Valid() ||
		!refs(in.TenantID, in.Region, in.Environment, in.Revision, g.OwnerRef, g.EvidenceRef, g.AuthorityRef, g.Advisory) ||
		g.Binding != in.Binding || !g.Component.Valid() || g.Component.Kind != "model" || !release ||
		publisher != g.Component.Publisher || name != g.Component.Product || !validDigest(g.Digest) ||
		!stamps(in.At, in.KnownAt, g.KnownAt, g.ValidFrom, g.ValidUntil) || in.KnownAt.Before(in.At) ||
		g.KnownAt.After(in.At) || !g.Covers(in.At, in.KnownAt) || !g.Covers(in.KnownAt, in.KnownAt) {
		return false
	}
	if g.RevokedAt.IsZero() {
		return g.RevocationKnownAt.IsZero()
	}
	return stamps(g.RevokedAt, g.RevocationKnownAt) && !g.RevokedAt.Before(g.ValidFrom) &&
		!g.RevokedAt.After(g.ValidUntil) && !g.RevocationKnownAt.Before(g.RevokedAt)
}

func decode(raw []byte) (Input, error) {
	var in Input
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 20000 ||
		bytes.Count(raw, []byte("[")) > 8192 || bytes.Count(raw, []byte(",")) > 64000 {
		return Input{}, errors.New("provenance review exceeds wire limits")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || !json.Valid(raw) || in.Exports == nil || len(in.Exports) > 5 || !in.permitted() {
		return Input{}, errors.New("expected a bounded synthetic review with a current scoped observation permit")
	}
	wire, a := evidence.HashJSON(raw)
	typed, b := evidence.HashValue(in)
	if a != nil || b != nil || wire != typed {
		return Input{}, errors.New("provenance review requires exact fields without duplicate keys")
	}
	return in, nil
}

type review struct {
	in        *Input
	report    Report
	sources   map[string]Source
	inventory acceptance.ModelInventory
	syft      []acceptance.Release
	statement acceptance.StatementProjection
}

func newReview(in *Input) *review {
	_, name, v, _ := acceptance.GenericRelease(in.Permit.PURL)
	return &review{in: in, sources: map[string]Source{}, report: Report{
		Schema: ReportSchema, Mode: in.Mode, Binding: in.Binding, At: in.At, KnownAt: in.KnownAt, OwnerRef: in.Permit.OwnerRef,
		Artifact: acceptance.Release{Ref: in.DependencyID, Name: name, PURL: in.Permit.PURL, Version: v, Digest: in.Permit.Digest},
		Sources:  []Source{}, Packages: []acceptance.SPDXPackage{}, Components: []Component{}, Datasets: []acceptance.ModelDataset{},
		Subjects: []Subject{}, Products: []acceptance.ProductStatement{},
		Build: Build{Signature: "missing", Materials: []acceptance.StatementSubject{}},
	}}
}

func (r *review) load() error {
	in := r.in
	roles, ids, issuers := map[string]bool{}, map[string]bool{}, map[string]bool{strings.ToLower(in.Permit.AuthorityRef): true}
	evidenceIDs := map[string]bool{strings.ToLower(in.Permit.EvidenceRef): true}
	slices.SortFunc(in.Exports, func(a, b Export) int { return strings.Compare(a.Role, b.Role) })
	for _, ex := range in.Exports {
		id, issuer, ref := strings.ToLower(ex.ID), strings.ToLower(ex.AuthorityRef), strings.ToLower(ex.EvidenceRef)
		if ex.Binding != in.Binding || !refs(ex.ID, ex.EvidenceRef, ex.AuthorityRef) ||
			roles[ex.Role] || ids[id] || issuers[issuer] || evidenceIDs[ref] ||
			!stamps(ex.At, ex.KnownAt) || ex.KnownAt.Before(ex.At) || ex.At.After(in.At) ||
			in.Permit.KnownAt.After(ex.At) || !in.Permit.Covers(ex.At, in.KnownAt) ||
			ex.Role == "openvex" && ex.AuthorityRef != in.Permit.Component.Publisher {
			return errors.New("exports require independent identities and the same authorized deployment, binding and revision")
		}
		roles[ex.Role], ids[id], issuers[issuer], evidenceIDs[ref] = true, true, true, true
		// Validate future deliveries but exclude their content, references
		// and counters from the earlier projection.
		visible := !ex.KnownAt.After(in.KnownAt)
		if err := r.readExport(ex, visible); err != nil {
			return err
		}
		if !visible {
			continue
		}
		digest, err := evidence.HashJSON(ex.Data)
		if err != nil {
			return errors.New("invalid export content")
		}
		s := Source{ID: ex.ID, Role: ex.Role, AuthorityRef: ex.AuthorityRef, EvidenceRef: ex.EvidenceRef,
			At: ex.At, KnownAt: ex.KnownAt, Digest: digest}
		r.sources[ex.Role] = s
		r.report.Sources = append(r.report.Sources, s)
	}
	if proof := in.Proof; proof != nil {
		if !refs(proof.EvidenceRef) || evidenceIDs[strings.ToLower(proof.EvidenceRef)] ||
			!stamps(proof.IssuedAt, proof.ExpiresAt, proof.KnownAt) || proof.KnownAt.Before(proof.IssuedAt) ||
			!proof.IssuedAt.Before(proof.ExpiresAt) || !proof.wellFormed() {
			return errors.New("invalid proof metadata, time horizon or reused evidence identity")
		}
	}
	return nil
}

func (r *review) readExport(ex Export, visible bool) error {
	switch ex.Role {
	case "spdx":
		data, err := acceptance.ParseSPDX23(ex.Data)
		if err != nil {
			return err
		}
		for _, p := range data {
			if !refs(p.Name) || p.Version != "" && !refs(p.Version) {
				return errors.New("review requires synthetic package labels")
			}
		}
		if visible {
			r.report.Packages = data
		}
	case "cyclonedx":
		data, err := acceptance.ParseModelBOM16(ex.Data)
		if err != nil {
			return err
		}
		if visible {
			r.inventory = data
			r.report.Datasets = data.Datasets
		}
	case "syft":
		data, err := acceptance.ParseSyft16(ex.Data)
		if err != nil {
			return err
		}
		if visible {
			r.syft = data
		}
	case "in-toto":
		data, err := acceptance.ParseStatementV1(ex.Data)
		if err != nil {
			return err
		}
		if visible {
			r.statement = data
		}
	case "openvex":
		data, err := acceptance.ParseOpenVEX02(ex.Data)
		if err != nil {
			return err
		}
		if data.Author != ex.AuthorityRef || data.Timestamp.After(ex.At) {
			return errors.New("OpenVEX issuer or effective time does not match this export")
		}
		if visible {
			r.report.Products = data.Products
		}
	default:
		return errors.New("unsupported provenance source role")
	}
	return nil
}
