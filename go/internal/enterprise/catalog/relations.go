package catalog

import (
	"strings"
	"time"
)

// Relation levels describe distinct facts. A declared dependency is not a
// call. A call, including a successful one, cannot prove a transfer or result.
type candidate struct {
	feed     *feed
	link     Link
	from, to Binding
}

func (c candidate) reject(p *projection, reason string) {
	c.feed.unresolved[c.from.AssetID] = true
	p.gap(c.feed.source.ID+"/"+c.from.AssetID, reason, c.link.Evidence)
}

func (p *projection) readLinks() {
	var events []candidate
	calls := map[string][]candidate{}
	references := map[string]int{}
	operations := map[string]int{}
	receipts := map[[2]string]int{}
	for _, f := range p.feeds {
		if f.status.State != "reported" || f.source.Role == "posture" {
			continue
		}
		for _, subject := range f.batch.Subjects {
			if b, ok := p.resolve(subject, f.batch.At, f.batch.ID); ok {
				f.registered[b.AssetID] = true
				f.observed[b.AssetID] = true
			}
		}
		for _, l := range f.batch.Links {
			// An ambiguous operation or receipt cannot be rescued by a
			// second row whose endpoint happens to resolve successfully.
			switch f.source.Role {
			case "called":
				references[l.Evidence]++
				operations[l.OperationRef]++
			case "transferred", "business_effect":
				receipts[[2]string{f.source.Role, l.ResultRef}]++
			}
			from, ok := p.resolve(l.From, l.At, l.Evidence)
			if !ok {
				// A missing actor can hide an edge for any claimed subject.
				f.unknownActor = true
				continue
			}
			c := candidate{feed: f, link: l, from: from}
			f.registered[from.AssetID] = true
			c.to, ok = p.resolve(l.To, l.At, l.Evidence)
			if !ok {
				c.reject(p, "unresolved_destination")
				continue
			}
			if !f.source.Covers(l.At, p.report.KnownAt) || p.report.At.Sub(l.At) > time.Duration(f.source.MaxAgeSeconds)*time.Second {
				c.reject(p, "outside_observation_window")
				continue
			}
			switch f.source.Role {
			case "potential":
				p.emit(c)
			case "called":
				calls[l.Evidence] = append(calls[l.Evidence], c)
			default:
				events = append(events, c)
			}
		}
	}
	for _, matches := range calls {
		for _, c := range matches {
			if references[c.link.Evidence] != 1 || operations[c.link.OperationRef] != 1 {
				c.reject(p, "call_conflict")
				continue
			}
			p.emit(c)
		}
	}
	for _, c := range events {
		l := c.link
		if receipts[[2]string{c.feed.source.Role, l.ResultRef}] != 1 {
			c.reject(p, "receipt_conflict")
			continue
		}
		matches := calls[l.CallRef]
		if len(matches) != 1 || references[l.CallRef] != 1 || operations[l.OperationRef] != 1 || !c.matches(matches[0], p.report.KnownAt) {
			c.reject(p, "unconfirmed_call")
			continue
		}
		call := matches[0]
		p.emit(c, call.link.Evidence, call.from.Evidence, call.to.Evidence, call.feed.batch.ID)
	}
}

func (c candidate) matches(call candidate, knownAt time.Time) bool {
	return !strings.EqualFold(c.feed.source.Authority, call.feed.source.Authority) &&
		c.link.OperationRef == call.link.OperationRef && !c.link.At.Before(call.link.At) &&
		c.from.AssetID == call.from.AssetID && c.to.AssetID == call.to.AssetID &&
		c.from.Covers(call.link.At, knownAt) && c.to.Covers(call.link.At, knownAt)
}

func (p *projection) emit(c candidate, refs ...string) {
	f, l := c.feed, c.link
	r := Relation{
		ID:   stableID(p.report.Scope, "relation", f.source.ID, f.batch.ID, l.Evidence),
		From: c.from.AssetID, To: c.to.AssetID, Kind: l.Kind, Level: f.source.Role,
		At: l.At.UTC(), SourceID: f.source.ID, OperationRef: l.OperationRef, ResultRef: l.ResultRef,
		Evidence: distinct(append(refs, c.from.Evidence, c.to.Evidence, l.Evidence, f.batch.ID)),
	}
	key := relationKey{r.From, r.Kind, p.assets[r.To].Kind}
	if prev, ok := f.witnesses[key]; !ok || r.ID < prev.ID {
		f.witnesses[key] = r
	}
	p.report.Relations = append(p.report.Relations, r)
}
