package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
)

var testTime = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

const sensitive = "account@example.invalid"

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixture(t *testing.T) profilereview.Request {
	t.Helper()
	src := filepath.Join("..", "..", "internal", "enterprise", "profilereview", "testdata", "legacy")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "restricted")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "profile.json", "evidence.json", "semantics.json"} {
		writeFile(t, filepath.Join(archive, name), readFile(t, filepath.Join(src, "archive", name)))
	}
	for _, name := range []string{"policy.json", "trust.pem", "plan.json"} {
		writeFile(t, filepath.Join(dir, name), readFile(t, filepath.Join(src, "operator", name)))
	}
	return profilereview.Request{Dir: archive, Plan: filepath.Join(dir, "plan.json"), Policy: filepath.Join(dir, "policy.json"), Trust: filepath.Join(dir, "trust.pem"), Now: testTime}
}

func policy(t *testing.T, r profilereview.Request) profilereview.Policy {
	t.Helper()
	var p profilereview.Policy
	if err := json.Unmarshal(readFile(t, r.Policy), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSameReceiverAndClockForEveryRead(t *testing.T) {
	req := fixture(t)
	now := testTime
	s := newSource(req, func() time.Time { return now })
	out, ok := s.read(t.Context())
	if !ok || out.State != profilereview.Reproduced || out.Authority != "none" {
		t.Fatal("expected local reproduction")
	}
	p := policy(t, req)
	now = p.ValidUntil
	if _, ok := s.read(t.Context()); ok {
		t.Fatal("expired permit")
	}
	now = testTime
	p.ValidUntil = p.ValidUntil.Add(time.Hour)
	writeFile(t, req.Policy, encoded(t, p))
	if profilereview.Check(t.Context(), req).State != profilereview.Reproduced {
		t.Fatal("replacement not independently valid")
	}
	if _, ok := s.read(t.Context()); ok {
		t.Fatal("substituted authority adopted by running process")
	}
	s = newSource(req, func() time.Time { return now })
	if _, ok := s.read(t.Context()); !ok {
		t.Fatal("receiver-controlled restart failed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := s.read(ctx); ok {
		t.Fatal("interrupted read returned content")
	}
}

func TestAuthorityMustStillApplyAtEnd(t *testing.T) {
	for _, scenario := range []string{"expires", "revoked", "clock_rollback", "replace_key", "change_policy"} {
		t.Run(scenario, func(t *testing.T) {
			req := fixture(t)
			p := policy(t, req)
			p.RevokedAt = testTime.Add(time.Hour)
			writeFile(t, req.Policy, encoded(t, p))
			checks := 0
			s := newSource(req, func() time.Time {
				checks++
				if checks == 1 {
					return testTime
				}
				switch scenario {
				case "expires":
					return p.ValidUntil
				case "revoked":
					return p.RevokedAt
				case "clock_rollback":
					return testTime.Add(-time.Minute)
				case "replace_key":
					writeFile(t, req.Trust, []byte(sensitive))
				case "change_policy":
					p.RevokedAt = testTime
					writeFile(t, req.Policy, encoded(t, p))
				}
				return testTime
			})
			if _, ok := s.read(t.Context()); ok || checks != 2 {
				t.Fatal("read did not recheck authorization at completion")
			}
		})
	}
}

func TestPartialResultsNeverExposePrivateDetails(t *testing.T) {
	for _, name := range []string{"manifest.json", "evidence.json", "semantics.json", "plan"} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t)
			s := newSource(r, func() time.Time { return testTime })
			path := filepath.Join(r.Dir, name)
			if name == "plan" {
				path = r.Plan
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			out, ok := s.read(t.Context())
			if !ok || out.State != profilereview.SignatureOnly || out.Ceiling != "signature_only" || out.Reason != "materials_incomplete" {
				t.Fatal(out)
			}
		})
	}
	r := profilereview.Result{Schema: profilereview.ResultSchema, State: profilereview.Different, Reason: "differences_found", ProfileID: sensitive, Claims: []profilereview.ClaimResult{{ClaimDigest: sensitive}}}
	got, ok := project(r)
	if !ok || got.State != profilereview.Different || bytes.Contains(encoded(t, got), []byte(sensitive)) {
		t.Fatal("invalid projection")
	}
	r.Reason = sensitive
	if _, ok := project(r); ok {
		t.Fatal("unknown detail emitted")
	}
}

func TestDenyLinksAndUnapprovedInputs(t *testing.T) {
	r := fixture(t)
	r.Trust = filepath.Join(r.Dir, "profile.json")
	if _, ok := newSource(r, func() time.Time { return testTime }).read(t.Context()); ok {
		t.Fatal("archive trusted itself")
	}
	r = fixture(t)
	link := filepath.Join(filepath.Dir(r.Policy), "alias")
	if err := os.Symlink(r.Policy, link); err != nil {
		t.Skip("link creation unavailable")
	}
	r.Policy = link
	if _, ok := newSource(r, func() time.Time { return testTime }).read(t.Context()); ok {
		t.Fatal("indirect authority accepted")
	}
}
