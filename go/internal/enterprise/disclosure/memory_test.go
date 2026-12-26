package disclosure

import (
	"context"
	"path/filepath"
	"testing"
)

func TestApprovedSourceStillChecksDelivery(t *testing.T) {
	for _, level := range []string{Original, Summary} {
		t.Run(level, func(t *testing.T) {
			x := sample(t, level, false)
			x.approve(t)
			if made := Create(t.Context(), x.req); made.State != "created" {
				t.Fatal(made)
			}
			q := x.receiver()
			files := map[string][]byte{}
			names := x.scope.Fields
			if level == Summary {
				names = []string{"summary.json"}
			}
			for _, name := range names {
				files[name] = read(t, filepath.Join(q.Dir, name))
			}
			load := func(_ context.Context, g Grant) (map[string][]byte, error) {
				g.Scope.Fields[0] = "ignored"
				return files, nil
			}
			ordinary := Check(t.Context(), q)
			if got := CheckSource(t.Context(), q, load); got != ordinary || got.State == "rejected" {
				t.Fatal("memory and local delivery differ")
			}
			files["extra"] = []byte("{}")
			if got := CheckSource(t.Context(), q, load); got.State != "rejected" {
				t.Fatal("extra payload")
			}
			delete(files, "extra")
			original := files[names[0]]
			files[names[0]] = append(original, ' ')
			if got := CheckSource(t.Context(), q, load); got.State != "rejected" {
				t.Fatal("approved bytes changed")
			}
			delete(files, names[0])
			if got := CheckSource(t.Context(), q, load); got.State != "rejected" {
				t.Fatal("borrowed missing payload")
			}
			files[names[0]] = original
			revoke := func(_ context.Context, g Grant) (map[string][]byte, error) {
				g.RevokedAt = q.Now
				write(t, q.Grant, marshal(t, g))
				return files, nil
			}
			if got := CheckSource(t.Context(), q, revoke); got.State != "rejected" || got.Reason != "revoked" {
				t.Fatal("no final permission check")
			}
			if got := CheckSource(t.Context(), q, func(context.Context, Grant) (map[string][]byte, error) {
				t.Fatal("accessed source before approval")
				return nil, nil
			}); got.State != "rejected" {
				t.Fatal("withdrawal ignored")
			}
		})
	}
}
