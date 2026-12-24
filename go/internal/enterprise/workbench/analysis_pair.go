package workbench

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A comparison can contain a complete copy of another module's evidence.
// Preserve the original byte digests for revisions. Match the nested JSON
// only after both domain evaluators have accepted it. Ignore whitespace
// outside values, never field changes or merely similar case names.
type pairInput struct {
	source string
	digest string
}

type analysisPair struct {
	Module   string `json:"module"`
	Revision string `json:"revision"`
}

func matchDigest(raw []byte) string {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return ""
	}
	return evidence.HashBytes(compact.Bytes())
}

func embeddedInput(name string, raw []byte) pairInput {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return pairInput{}
	}
	return pairInput{source: name, digest: matchDigest(doc[name])}
}

func (w snapshot) analysisPair(name string) *analysisPair {
	for _, outer := range slices.Sorted(maps.Keys(w.analyses)) {
		right := w.analyses[outer]
		inner := right.embedded.source
		if inner == "" || (name != inner && name != outer) {
			continue
		}
		left, ok := w.analyses[inner]
		if !ok || right.scope != left.scope || left.match == "" || left.match != right.embedded.digest || left.digest == "" || right.digest == "" {
			continue
		}
		other := inner
		if name == inner {
			other = outer
		}
		key := outer + "/" + right.digest + "/" + inner + "/" + left.digest
		return &analysisPair{Module: other, Revision: evidence.HashBytes([]byte(key))}
	}
	return nil
}
