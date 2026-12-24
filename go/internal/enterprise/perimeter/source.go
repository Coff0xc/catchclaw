package perimeter

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

type Coverage = sourceview.Coverage
type Citation = sourceview.Citation

func (q Query) snapshot() sourceview.Query {
	return sourceview.Query{Query: q.Query, KnownAt: q.KnownAt, MaxAge: q.MaxAge}
}

func byEndpoint[T interface{ Valid() bool }](rows []sourceview.Row[T], endpoint string, identify func(T) ingest.IngressBinding) (sourceview.Row[T], string) {
	var hit sourceview.Row[T]
	found := false
	for _, row := range rows {
		if identify(row.Fact).EndpointID != endpoint {
			continue
		}
		if found {
			return sourceview.Row[T]{}, "ambiguous_endpoint"
		}
		hit, found = row, true
	}
	if !found {
		return hit, "endpoint_not_observed"
	}
	return hit, ""
}
