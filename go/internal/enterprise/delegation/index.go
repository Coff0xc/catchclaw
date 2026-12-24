package delegation

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A logical fact can be delivered repeatedly. Keep its evidence references
// and refuse to choose between conflicting definitions by arrival order.
type fact[T any] struct {
	value  T
	digest string
	issue  string
	refs   []string
}

type table[T any] map[string]*fact[T]
type ids map[string]bool

type index struct {
	doc             Document
	sources         map[string]Source
	authorities     map[string]int
	grants          table[Grant]
	revocations     table[Revocation]
	calls           table[Call]
	receipts        table[Receipt]
	transfers       table[Transfer]
	businessByCall  map[string]ids
	transfersByCall map[string]ids
	callIDs         ids
	citations       map[string]Citation
	byRef           map[string]string
	conflicts       ids
}

func required(fields ...string) bool {
	for _, field := range fields {
		if !ingest.EvidenceReference(field) {
			return false
		}
	}
	return true
}

func optional(fields ...string) bool {
	for _, field := range fields {
		if field != "" && !ingest.EvidenceReference(field) {
			return false
		}
	}
	return true
}

func (p Permission) valid() bool {
	return required(p.Tool, p.Target, p.DataClass, p.Destination) && (p.Movement == "local" || p.Movement == "transfer")
}

func (p Permission) wellFormed() bool {
	return optional(p.Tool, p.Target, p.DataClass, p.Destination) && (p.Movement == "" || p.Movement == "local" || p.Movement == "transfer")
}

func comparePermission(a, b Permission) int {
	return cmp.Or(cmp.Compare(a.Tool, b.Tool), cmp.Compare(a.Target, b.Target), cmp.Compare(a.DataClass, b.DataClass),
		cmp.Compare(a.Destination, b.Destination), cmp.Compare(a.Movement, b.Movement))
}

func (b Binding) wellFormed() bool {
	return required(b.CallID) && optional(b.TaskID, b.OperationID, b.GrantID, b.Actor)
}

func (b Binding) valid() bool {
	return required(b.CallID, b.TaskID, b.OperationID, b.GrantID, b.Actor)
}

func newIndex(d Document) (*index, error) {
	if d.Schema != Schema || d.DataClass != "synthetic" || !required(d.TenantID, d.Region, d.Environment, d.Connector) ||
		d.At.IsZero() || d.KnownAt.Before(d.At) {
		return nil, errors.New("synthetic delegation scope and ordered cutoffs required")
	}
	if len(d.Sources) > 64 || len(d.Grants)+len(d.Revocations)+len(d.Calls)+len(d.Receipts)+len(d.Transfers) > 8192 {
		return nil, errors.New("delegation material exceeds the offline evaluation limit")
	}
	d.At, d.KnownAt = d.At.UTC(), d.KnownAt.UTC()
	slices.SortFunc(d.Sources, func(a, b Source) int { return cmp.Compare(a.SourceID, b.SourceID) })
	x := &index{doc: d, sources: map[string]Source{}, authorities: map[string]int{}, grants: table[Grant]{}, revocations: table[Revocation]{},
		calls: table[Call]{}, receipts: table[Receipt]{}, transfers: table[Transfer]{}, businessByCall: map[string]ids{}, transfersByCall: map[string]ids{},
		callIDs: ids{}, citations: map[string]Citation{}, byRef: map[string]string{}, conflicts: ids{}}
	for _, s := range d.Sources {
		if !required(s.SourceID, s.AuthorityRef) || s.Scope != d.Scope || x.sources[s.SourceID].SourceID != "" {
			return nil, errors.New("missing, duplicate or out-of-scope delegation source")
		}
		switch s.Role {
		case "authorization", "delegation", "tool", "business", "transfer":
		default:
			return nil, errors.New("unsupported source role")
		}
		x.sources[s.SourceID] = s
		x.authorities[strings.ToLower(s.AuthorityRef)]++
	}
	return x, x.build()
}

// Source completeness is deliberately separate from payload validity. One
// missing source leaves an explicit gap without erasing unrelated facts.
func (x *index) trust(source, role string) string {
	s, ok := x.sources[source]
	switch {
	case !ok || s.Role != role:
		return "source_mismatch"
	case x.authorities[strings.ToLower(s.AuthorityRef)] != 1:
		return "source_not_independent"
	case !s.Complete:
		return "source_incomplete"
	default:
		return ""
	}
}

func add[T any](x *index, records table[T], key, role string, v *T, event *Event) (bool, error) {
	if !required(event.EvidenceRef, event.SourceID) || event.At.IsZero() || event.KnownAt.Before(event.At) {
		return false, errors.New("each observation requires a source, evidence reference and ordered event times")
	}
	if event.At.After(x.doc.At) || event.KnownAt.After(x.doc.KnownAt) {
		return false, nil
	}
	event.At, event.KnownAt = event.At.UTC(), event.KnownAt.UTC()
	original := *event
	// Availability and retransmission identifiers are not business facts.
	event.KnownAt, event.EvidenceRef = time.Time{}, ""
	digest, err := evidence.HashValue(*v)
	*event = original
	if err != nil {
		return false, err
	}
	ref := event.EvidenceRef
	if prior := x.byRef[ref]; prior != "" && prior != digest {
		x.conflicts[ref] = true
	}
	x.byRef[ref] = digest
	label := ref + "/" + digest
	if prior, ok := x.citations[label]; !ok || event.KnownAt.Before(prior.KnownAt) {
		x.citations[label] = Citation{Event: original, Role: role, Digest: digest}
	}
	f := records[key]
	if f == nil {
		f = &fact[T]{value: *v, digest: digest, issue: x.trust(event.SourceID, role)}
		records[key] = f
	}
	if digest != f.digest {
		f.issue = "conflict"
	}
	if !slices.Contains(f.refs, ref) {
		if len(f.refs) >= 32 {
			return false, errors.New("too many distinct references to one scoped fact")
		}
		f.refs = append(f.refs, ref)
	}
	return true, nil
}

func link(byCall map[string]ids, call, id string) {
	if byCall[call] == nil {
		byCall[call] = ids{}
	}
	byCall[call][id] = true
}

func (x *index) build() error {
	for _, g := range x.doc.Grants {
		role := "delegation"
		if g.ParentID == "" {
			role = "authorization"
		}
		if !required(g.GrantID) || !optional(g.ParentID, g.TaskID, g.Issuer, g.Delegate, g.Owner) || len(g.Permissions) > 64 {
			return errors.New("invalid delegation references or capability count")
		}
		for _, p := range g.Permissions {
			if !p.wellFormed() {
				return errors.New("invalid capability")
			}
		}
		g.Permissions = slices.Clone(g.Permissions)
		slices.SortFunc(g.Permissions, comparePermission)
		g.Permissions = slices.Compact(g.Permissions)
		g.ValidFrom, g.ValidUntil = g.ValidFrom.UTC(), g.ValidUntil.UTC()
		if _, err := add(x, x.grants, g.GrantID, role, &g, &g.Event); err != nil {
			return err
		}
	}
	for _, r := range x.doc.Revocations {
		if !required(r.GrantID) || !optional(r.TaskID) {
			return errors.New("invalid revocation")
		}
		if _, err := add(x, x.revocations, r.GrantID, "authorization", &r, &r.Event); err != nil {
			return err
		}
	}
	for _, c := range x.doc.Calls {
		if !c.Binding.wellFormed() || !c.Permission.wellFormed() {
			return errors.New("invalid tool references")
		}
		ok, err := add(x, x.calls, c.CallID, "tool", &c, &c.Event)
		if err != nil {
			return err
		}
		if ok {
			x.callIDs[c.CallID] = true
		}
	}
	for _, r := range x.doc.Receipts {
		if !r.Binding.wellFormed() || !r.Permission.wellFormed() || !required(r.ReceiptID) || !optional(r.Outcome) {
			return errors.New("invalid business references")
		}
		ok, err := add(x, x.receipts, r.ReceiptID, "business", &r, &r.Event)
		if err != nil {
			return err
		}
		if ok {
			x.callIDs[r.CallID] = true
			link(x.businessByCall, r.CallID, r.ReceiptID)
		}
	}
	for _, r := range x.doc.Transfers {
		if !r.wellFormed() || !required(r.TransferID) || !optional(r.ReceiptID, r.Tool, r.Target, r.Destination, r.DataClass, r.Outcome) {
			return errors.New("invalid transfer references")
		}
		ok, err := add(x, x.transfers, r.TransferID, "transfer", &r, &r.Event)
		if err != nil {
			return err
		}
		if ok {
			x.callIDs[r.CallID] = true
			link(x.transfersByCall, r.CallID, r.TransferID)
		}
	}
	return nil
}

func (x *index) citationsInOrder() []Citation {
	ordered := make([]Citation, 0, len(x.citations))
	for _, id := range slices.Sorted(maps.Keys(x.citations)) {
		ordered = append(ordered, x.citations[id])
	}
	return ordered
}
