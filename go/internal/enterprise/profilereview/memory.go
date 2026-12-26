package profilereview

import (
	"context"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// CheckFiles verifies a bounded archive returned by a local reader.
// Dir is its source boundary. Receiver authority must remain outside it.
// Missing entries never fall back to files found at the source root.
func CheckFiles(ctx context.Context, req Request, supplied map[string][]byte) Result {
	if supplied == nil {
		return reject("directory_invalid")
	}
	return check(ctx, req, supplied)
}

func snapshot(supplied map[string][]byte) (map[string][]byte, error) {
	limits := map[string]int{manifestName: maxNotes, profileName: maxProfile, bundleName: evidence.MaxBundleBytes, semanticName: maxNotes}
	if len(supplied) > len(limits) {
		return nil, errLocal
	}
	out := map[string][]byte{}
	for name, raw := range supplied {
		if len(raw) == 0 || len(raw) > limits[name] {
			return nil, errLocal
		}
		out[name] = slices.Clone(raw)
	}
	return out, nil
}
