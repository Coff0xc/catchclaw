package dispatch

import (
	"errors"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func evidenceQuery(q perimeter.Query) sourceview.Query {
	return sourceview.Query{Query: q.Query, KnownAt: q.KnownAt, MaxAge: q.MaxAge}
}

// change resolves an exact gateway notification against sealed local source
// exports. A notification cannot introduce a new route or a policy decision.
func (d *ingressSource) change(s *state, in *Observation) (string, string, error) {
	phases := []string{phaseDiscovery, phaseRepair, phaseFollow}
	current := slices.Index(phases, s.Phase)
	requested := ""
	if in != nil {
		gateway := d.byRole["gateway"]
		if in.Grant != s.Grant || gateway.ID == "" || in.AuthorityRef != gateway.AuthorityRef {
			return "", "", errors.New("a current grant and registered gateway are required")
		}
		b, err := d.normalize(in.Export)
		if err != nil {
			return "", "", err
		}
		if b.Run.SourceID != gateway.ID || !slices.ContainsFunc(d.batches, func(known ingest.Batch) bool {
			return b.Run.RunID == known.Run.RunID && b.Run.InputDigest == known.Run.InputDigest
		}) {
			return "", "", errors.New("gateway signal does not match a registered batch")
		}
		requested = b.Run.RunID
	}
	for i, phase := range phases {
		if in == nil && i != max(current, 0) {
			continue
		}
		g, err := sourceview.Read[ingest.IngressGateway](evidenceQuery(d.query(phase)), d.policy, d.batches, "gateway", ingest.IngressGatewaySchema, ingest.IngressGatewayKind)
		if err != nil {
			return "", "", err
		}
		if g.Coverage.State != "reported" || len(g.Rows) == 0 || requested != "" && requested != g.Coverage.SourceRun {
			continue
		}
		if i < current || i > current+1 {
			return "", "", errors.New("out-of-order gateway observation")
		}
		return phase, g.Coverage.SourceRun, nil
	}
	return "", "", errors.New("expected a timely and complete gateway snapshot")
}
