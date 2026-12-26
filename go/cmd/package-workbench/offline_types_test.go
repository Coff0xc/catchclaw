package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func mustOfflineJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustAuthorities(t *testing.T) (demoSigners, authorities) {
	t.Helper()
	s, err := newDemoSigners()
	if err != nil {
		t.Fatal(err)
	}
	a, err := loadAuthorities(mustOfflineJSON(t, s.trust()))
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}

func knownPin(p target, version uint64) installed {
	b := []byte{byte(version)}
	h := evidence.HashBytes(b)
	return installed{Schema: stateSchema, Mode: demoMode, Program: program, Target: p.label(), Version: version, ReleaseDigest: h,
		Archive: fingerprint(p.folder()+".zip", b), Binary: fingerprint(p.executable(), b), Rules: h, Language: h}
}

func TestOfflinePermitBoundary(t *testing.T) {
	s, a := mustAuthorities(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := platforms[0]
	from, to := knownPin(p, 1), knownPin(p, 2)
	doc, err := s.authorize(from, to, upgradeAction, start)
	if err != nil {
		t.Fatal(err)
	}
	wire := mustOfflineJSON(t, doc)
	verified, err := authenticate[permit](wire, a.receiver)
	if err != nil {
		t.Fatal(err)
	}
	grant := verified.Body
	if !grant.allows(p, upgradeAction, from, to, a, start) || !grant.allows(p, upgradeAction, from, to, a, grant.ExpiresAt.Add(-1)) ||
		grant.allows(p, upgradeAction, from, to, a, start.Add(-1)) || grant.allows(p, upgradeAction, from, to, a, grant.ExpiresAt) ||
		grant.allows(p, rollbackAction, from, to, a, start) || grant.allows(platforms[1], upgradeAction, from, to, a, start) ||
		grant.allows(p, upgradeAction, to, from, a, start) {
		t.Fatal("incorrect scope, time or direction")
	}
	for _, change := range []func(*installed){
		func(v *installed) { v.Version++ },
		func(v *installed) { v.Target = platforms[1].label() },
		func(v *installed) { v.Archive.Size++ },
		func(v *installed) { v.Archive.SHA256 = from.Archive.SHA256 },
		func(v *installed) { v.Binary = from.Binary },
		func(v *installed) { v.Rules = from.Rules },
		func(v *installed) { v.Language = from.Language },
		func(v *installed) { v.ReleaseDigest = from.ReleaseDigest },
	} {
		other := to
		change(&other)
		if grant.allows(p, upgradeAction, from, other, a, start) {
			t.Fatal("unapproved change")
		}
	}
	for _, tc := range []struct {
		action   string
		from, to installed
		allowed  bool
	}{
		{rollbackAction, to, from, true}, {upgradeAction, to, from, false}, {rollbackAction, from, to, false},
		{"replace", from, to, false}, {upgradeAction, from, from, false},
	} {
		signed, err := s.authorize(tc.from, tc.to, tc.action, start)
		if err != nil || signed.Body.allows(p, tc.action, tc.from, tc.to, a, start) != tc.allowed {
			t.Fatal("transition direction", err)
		}
	}
	candidate := grant
	candidate.ExpiresAt = candidate.ExpiresAt.Add(24 * time.Hour)
	doc.Body = candidate
	if _, err := authenticate[permit](mustOfflineJSON(t, doc), a.receiver); err == nil {
		t.Fatal("edited expiry accepted")
	}
	if _, err := authenticate[permit](wire, a.publisher); err == nil {
		t.Fatal("publisher granted its own transition")
	}
	if _, err := authenticate[release](wire, a.receiver); err == nil {
		t.Fatal("wrong signed type accepted")
	}
}

func TestOfflineReceiverPinsAndDocuments(t *testing.T) {
	s, a := mustAuthorities(t)
	other, _ := mustAuthorities(t)
	raw := mustOfflineJSON(t, s.trust())
	for _, key := range []*attestation.Key{s.publisher, s.receiver} {
		if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, key.Private) {
			t.Fatal("private key serialized")
		}
	}
	pins := s.trust()
	pins.Receiver = string(attestation.PublicPEM(s.publisher.Public, s.publisher.KeyID, receiverRole))
	if _, err := loadAuthorities(mustOfflineJSON(t, pins)); err == nil {
		t.Fatal("reused authority")
	}
	pins = s.trust()
	pins.Receiver, pins.Publisher = pins.Publisher, pins.Receiver
	if _, err := loadAuthorities(mustOfflineJSON(t, pins)); err == nil {
		t.Fatal("wrong principals")
	}
	for _, bad := range [][]byte{
		raw[:len(raw)-1], bytes.Replace(raw, []byte(`"mode"`), []byte(`"Mode"`), 1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"mode":"synthetic","mode"`), 1),
		append([]byte(`{"unexpected":true,`), raw[1:]...), append(raw, '1'),
		{0xff}, make([]byte, maxDocument+1),
	} {
		if _, err := loadAuthorities(bad); err == nil {
			t.Fatal("ambiguous or damaged trust file")
		}
	}
	doc, err := signOffline(release{Schema: releaseSchema}, other.publisher)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate[release](mustOfflineJSON(t, doc), a.publisher); err == nil {
		t.Fatal("foreign release signer accepted")
	}
}

func TestOfflineCLIRejectsUnsafeOptions(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "one")
	t.Setenv("GOPROXY", "")
	for _, args := range [][]string{
		{"offline-demo", "--out", out},
		{"offline-demo", "--out", out, "--target", "other"},
		{"offline-stage", "--out", out, "--at", "2026-01-02T00:00:00Z"},
		{"offline-stage", "--out", out, "--target", "all"},
		{"offline-stage", "--out", out, "--smoke"},
		{"offline-stage", "--out", out, "--action", "force"},
		{"offline-stage", "--out", out},
	} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Fatalf("invalid flags accepted: %v", args)
		}
	}
	root, err := privateRoot(out)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if root2, err := privateRoot(out); err == nil {
		root2.Close()
		t.Fatal("existing output accepted")
	}
	if err := privateWrite(root, "state.json", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := privateWrite(root, "state.json", []byte("second")); err == nil {
		t.Fatal("existing file overwritten")
	}
	path := filepath.Join(out, "state.json")
	if string(mustReadOffline(t, path)) != "first" {
		t.Fatal("previous state changed")
	}
	if _, err := readOffline(path, 4); err == nil {
		t.Fatal("accepted oversized input")
	}
	if _, err := readOffline(out, maxArchive); err == nil {
		t.Fatal("accepted directory input")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(path, link) == nil {
		if _, err := readOffline(link, maxArchive); err == nil {
			t.Fatal("accepted symbolic link")
		}
	}
}
