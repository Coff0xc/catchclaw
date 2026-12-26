package identity

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestVersionPinsCurrentDirectoryWithoutCredential(t *testing.T) {
	s := setup(t)
	v := s.c.Version()
	if v.Generation != s.dir.Generation || !v.AsOf.Equal(s.dir.AsOf) || !evidence.IsHash(v.Digest) || v.Conflict {
		t.Fatal("missing directory version")
	}
	initial, err := s.c.Eligible(s.policy)
	if err != nil || len(initial) == 0 || !evidence.IsHash(initial[0].Binding) {
		t.Fatal("missing assignment binding")
	}
	s.dir.Generation++
	writeJSON(t, s.cfg.source(s.path), s.dir)
	after, err := s.c.Eligible(s.policy)
	if err != nil || len(after) == 0 || s.c.Version().Generation != s.dir.Generation ||
		after[0].Revision != initial[0].Revision || after[0].Binding == initial[0].Binding {
		t.Fatal("expected the same account and a fresh approval binding")
	}
}
