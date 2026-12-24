package dispatch

import (
	_ "embed"
	"encoding/json"
	"time"
)

//go:embed testdata/recovered.json
var syntheticObservation string

// ExampleReceipt binds the registered synthetic response to an outstanding
// check. The normal receipt verifier still validates grants and deadlines.
func ExampleReceipt(v Snapshot) (Command, bool) {
	for _, t := range v.Tasks {
		if v.Authorized && v.Phase == phaseDiscovery && t.Subject == "unobserved-mcp" && pendingExternal(t) {
			return Command{Action: "receipt", Receipt: &Receipt{KnownAt: t.At.Add(time.Minute), TaskID: t.ID, Grant: v.Grant, Revision: t.Revision, AuthorityRef: "external-assurance", Export: json.RawMessage(syntheticObservation)}}, true
		}
	}
	return Command{}, false
}
