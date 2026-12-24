package portable

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const maxRecords = 16384

// Preserve only fields that can change the meaning of a claim. Trace
// identifiers are used for deduplication and never exposed in the report.
type claim struct {
	level, kind, version string
	from, to             catalog.Endpoint
	start, end           time.Time
}

type record struct {
	claim
	known time.Time
	refs  []string
}

type projection struct {
	report   Report
	records  map[string]*record
	bindings map[catalog.Endpoint]catalog.Binding
	editions map[string]string
	total    int
	trace    *traceIndex
}

// DecodeDocument rejects duplicate keys, unknown fields and trailing data.
// A canonical round trip also rejects case aliases accepted by encoding/json.
// Never wrap an upstream error that might quote a private input value.
func strict(raw []byte, dst any) bool {
	if ingest.DecodeDocument(raw, dst) != nil {
		return false
	}
	wire, err := evidence.HashJSON(raw)
	if err != nil {
		return false
	}
	typed, err := evidence.HashValue(dst)
	return err == nil && wire == typed
}

func refs(values ...string) bool {
	for _, s := range values {
		if !ingest.EvidenceReference(s) {
			return false
		}
	}
	return true
}

func evaluate(raw []byte, assets *catalog.Report) (Report, error) {
	var in Input
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || !strict(raw, &in) ||
		in.Schema != InputSchema || in.Mode != "synthetic" || !refs(in.TenantID, in.Region, in.Environment) ||
		in.At.IsZero() || in.KnownAt.Before(in.At) || len(in.Exports) == 0 || len(in.Exports) > 64 {
		return Report{}, fmt.Errorf("expected one bounded %s synthetic document", InputSchema)
	}
	p := projection{
		report:  Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At.UTC(), KnownAt: in.KnownAt.UTC()},
		records: map[string]*record{}, editions: map[string]string{},
	}
	if in.TraceReview != nil && *in.TraceReview {
		p.trace = newTraceIndex()
	}
	if assets != nil {
		if err := p.useCatalog(assets); err != nil {
			return Report{}, err
		}
	}
	seen := map[string]string{}
	for i, ex := range in.Exports {
		if !refs(ex.ID) || ex.KnownAt.IsZero() || ex.KnownAt.After(in.KnownAt) {
			return Report{}, fmt.Errorf("exports[%d] requires an opaque ID and visible knowledge time", i)
		}
		// Raw content digests stay local. A reused citation must always
		// resolve to the same source document, even across profiles.
		fingerprint := ex.Profile + "/" + evidence.HashBytes(ex.Data)
		if other, ok := seen[ex.ID]; ok && other != fingerprint {
			return Report{}, fmt.Errorf("exports[%d] reuses an export ID for different content", i)
		}
		seen[ex.ID] = fingerprint
		var err error
		switch ex.Profile {
		case CycloneDXProfile:
			err = p.inventory(ex)
		case OTLPProfile:
			err = p.traces(ex)
		default:
			return Report{}, fmt.Errorf("exports[%d] has an unsupported profile", i)
		}
		if err != nil {
			return Report{}, fmt.Errorf("exports[%d]: %w", i, err)
		}
		p.report.Profiles = append(p.report.Profiles, ex.Profile)
	}
	if p.trace != nil {
		if p.trace.deliveries == 0 {
			return Report{}, fmt.Errorf("trace review requires OTLP spans")
		}
		p.report.TraceCoverage = p.trace.coverage()
		p.report.Candidates = []Candidate{}
	}
	return p.finish(), nil
}

func (p *projection) useCatalog(assets *catalog.Report) error {
	r := p.report
	if assets.Schema != catalog.ReportSchema || assets.Mode != r.Mode || assets.Scope != r.Scope ||
		!assets.At.Equal(r.At) || !assets.KnownAt.Equal(r.KnownAt) {
		return fmt.Errorf("catalog scope, mode and both cutoffs must match")
	}
	available := map[string]bool{}
	for _, s := range assets.Sources {
		if s.Role == "posture" && s.State == "reported" {
			available[s.ID] = true
		}
	}
	p.bindings = map[catalog.Endpoint]catalog.Binding{}
	for _, b := range assets.Bindings {
		if !available[b.SourceID] || !b.Covers(r.At, r.KnownAt) {
			continue
		}
		if _, ok := p.bindings[b.Endpoint]; ok {
			return fmt.Errorf("ambiguous catalog binding")
		}
		p.bindings[b.Endpoint] = b
	}
	return nil
}

func (p *projection) accept(ex Export, c claim) error {
	p.total++
	if p.total > maxRecords {
		return fmt.Errorf("more than %d portable records", maxRecords)
	}
	if c.start.IsZero() || c.start.After(p.report.At) || c.start.After(ex.KnownAt) ||
		!c.end.IsZero() && (c.end.Before(c.start) || c.end.After(ex.KnownAt) || c.end.After(p.report.At)) {
		return fmt.Errorf("record outside the selected time window")
	}
	return nil
}

func (p *projection) scopedID(level, identity string) string {
	r := &p.report
	return evidence.HashBytes([]byte(strings.Join([]string{ReportSchema, r.TenantID, r.Region, r.Environment, level, identity}, "/")))
}

func (p *projection) add(ex Export, identity, path string, c claim) error {
	if err := p.accept(ex, c); err != nil {
		return err
	}
	r := &p.report
	id := p.scopedID(c.level, identity)
	row := p.records[id]
	if row == nil {
		row = &record{claim: c, known: ex.KnownAt.UTC()}
		p.records[id] = row
	} else {
		if row.claim != c {
			return fmt.Errorf("record identity reused for a conflicting observation")
		}
		r.Summary.Duplicates++
		if ex.KnownAt.Before(row.known) {
			row.known = ex.KnownAt.UTC()
		}
	}
	row.refs = append(row.refs, ex.ID+"#"+path)
	return nil
}

func (p *projection) resolve(endpoint catalog.Endpoint, c *Candidate) string {
	b, ok := p.bindings[endpoint]
	if !ok || !b.Covers(c.At, p.report.KnownAt) || (!c.EndAt.IsZero() && !b.Covers(c.EndAt, p.report.KnownAt)) {
		return ""
	}
	c.Evidence = append(c.Evidence, "catalog:"+b.Evidence)
	return b.AssetID
}

func (p *projection) finish() Report {
	r := &p.report
	slices.Sort(r.Profiles)
	r.Profiles = slices.Compact(r.Profiles)
	for id, row := range p.records {
		c := Candidate{ID: id, Level: row.level, Kind: row.kind, FromRef: row.from.ExternalRef, ToRef: row.to.ExternalRef, Version: row.version,
			At: row.start, EndAt: row.end, KnownAt: row.known, Evidence: row.refs, State: "needs_evidence"}
		c.FromAssetID = p.resolve(row.from, &c)
		if c.ToRef != "" {
			c.ToAssetID = p.resolve(row.to, &c)
		}
		switch c.Level {
		case "inventory":
			r.Summary.Inventory++
		case "potential":
			r.Summary.Dependencies++
		case "called":
			r.Summary.Calls++
		}
		switch {
		case c.Level == "inventory" && c.Version == "":
			r.Summary.UnknownVersions++
			c.Reason = "unknown_version"
		case p.bindings == nil:
			c.Reason = "catalog_required"
		case c.FromAssetID == "" || (c.ToRef != "" && c.ToAssetID == ""):
			c.Reason = "binding_unavailable"
		default:
			c.State, c.Reason = "mapped", "binding_matched"
			r.Summary.Mapped++
		}
		if c.State == "needs_evidence" {
			r.Summary.Pending++
		}
		slices.Sort(c.Evidence)
		c.Evidence = slices.Compact(c.Evidence)
		r.Candidates = append(r.Candidates, c)
	}
	slices.SortFunc(r.Candidates, func(a, b Candidate) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Level, b.Level), cmp.Compare(a.ID, b.ID))
	})
	return *r
}
