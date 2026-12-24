package portable

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed trace-sample.json
var traceSample string

// TraceSample is a separate opt-in exercise. The original inventory sample
// and both original projections retain their v1 representation.
func TraceSample() []byte { return []byte(traceSample) }

// TraceScenario returns synthetic inputs for the same scoped replay. The
// early and late examples differ only by the newly delivered parent.
func TraceScenario(name string) ([]byte, error) {
	if name == "default" {
		return TraceSample(), nil
	}
	var in Input
	var early traceExport
	if json.Unmarshal(TraceSample(), &in) != nil || len(in.Exports) != 2 ||
		json.Unmarshal(in.Exports[0].Data, &early) != nil || len(early.Resources) != 1 ||
		len(early.Resources[0].Scopes) != 1 || len(early.Resources[0].Scopes[0].Spans) < 2 {
		return nil, fmt.Errorf("invalid embedded trace exercise")
	}
	group := &early.Resources[0].Scopes[0]
	a, b := group.Spans[0], group.Spans[1]
	switch name {
	case "before-parent", "after-parent":
		group.Spans = []span{a}
		if name == "before-parent" {
			in.Exports = in.Exports[:1]
		}
	case "cycle", "conflict":
		in.Exports = in.Exports[:1]
		b.Flags = new(uint32(1))
		other := a
		other.ParentID = &b.SpanID
		group.Spans = []span{other, b}
		if name == "conflict" {
			a.Flags = new(uint32(0))
			group.Spans = append(group.Spans, a)
		}
	default:
		return nil, fmt.Errorf("unknown trace scenario")
	}
	data, err := json.Marshal(early)
	if err != nil {
		return nil, err
	}
	in.Exports[0].Data = data
	return json.Marshal(in)
}
