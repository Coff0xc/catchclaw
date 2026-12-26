package profilereview

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestMemoryArchiveRetainsAuthorizationAndNoFallback(t *testing.T) {
	r := fixture(t)
	files := map[string][]byte{}
	for _, name := range []string{profileName, manifestName, bundleName, semanticName} {
		files[name] = read(t, filepath.Join(r.Dir, name))
	}
	actual, expected := CheckFiles(t.Context(), r, files), Check(t.Context(), r)
	if actual.State != Reproduced || !reflect.DeepEqual(actual, expected) {
		t.Fatal("in-memory review diverged")
	}
	if CheckFiles(t.Context(), r, nil).State != Rejected {
		t.Fatal("nil input fell back to directory")
	}
	files["../extra.json"] = []byte("{}")
	if CheckFiles(t.Context(), r, files).State != Rejected {
		t.Fatal("unexpected material accepted")
	}
	delete(files, "../extra.json")
	delete(files, bundleName)
	if CheckFiles(t.Context(), r, files).State != SignatureOnly {
		t.Fatal("missing material borrowed from disk")
	}
	p := policyFor(t, r)
	p.RevokedAt = r.Now
	write(t, r.Policy, encode(t, p))
	if got := CheckFiles(t.Context(), r, files); got.State != Rejected || got.Reason != "revoked" {
		t.Fatal("permission bypass")
	}
}
