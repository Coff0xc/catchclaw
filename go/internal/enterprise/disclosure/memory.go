package disclosure

import (
	"context"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Loader retrieves an existing local copy after recipient approval. It
// cannot supply a grant, an operator identity or the outcome of the review.
type Loader func(context.Context, Grant) (map[string][]byte, error)

// CheckSource uses the same permissions, copy digest, replay and final
// grant check as Check, without writing an intermediate copy to disk.
// Dir names the source root, outside which all control files must reside.
func CheckSource(ctx context.Context, r Request, load Loader) Result {
	if load == nil || r.Out != "" {
		return denied("usage")
	}
	return reviewFrom(ctx, r, "check", load)
}

func authorizedFiles(ctx context.Context, dir string, g Grant, ref string, load Loader) (files, error) {
	root, err := directory(dir)
	if err != nil {
		return nil, errMaterial
	}
	defer root.Close()
	allowed := g.Scope.Fields
	if g.Scope.Level == Summary {
		allowed = []string{"summary.json"}
	}
	g.Scope.Fields = slices.Clone(g.Scope.Fields)
	data, err := load(ctx, g)
	if err != nil || ctx.Err() != nil || len(data) != len(allowed) {
		return nil, errMaterial
	}
	limits := map[string]int{"manifest.json": controlLimit, "profile.json": 16 << 20, "evidence.json": evidence.MaxBundleBytes, "semantics.json": 256 << 10, "summary.json": controlLimit}
	out := files{}
	for _, name := range allowed {
		b := data[name]
		if len(b) == 0 || len(b) > limits[name] {
			return nil, errMaterial
		}
		out[name] = slices.Clone(b)
	}
	digest, err := out.digest(ref)
	if err != nil || digest != g.Expected {
		return nil, errMaterial
	}
	return out, nil
}

func (f files) read(dir string, names []string) (files, error) {
	if f == nil {
		return readFiles(dir, names)
	}
	if len(f) != len(names) {
		return nil, errMaterial
	}
	for _, name := range names {
		if f[name] == nil {
			return nil, errMaterial
		}
	}
	return f, nil
}

func (f files) replay(ctx context.Context, r profilereview.Request) profilereview.Result {
	if f == nil {
		return profilereview.Check(ctx, r)
	}
	return profilereview.CheckFiles(ctx, r, f)
}
