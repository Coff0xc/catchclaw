//go:build reviewintegration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewoci"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Exercise the actual programs against the same approved bytes. This test
// creates and mutates the isolated OCI layout, never the review binaries.
func TestNativeOCIReview(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	root, err := filepath.Abs(filepath.Join("..", ".."))
	requireOCI(t, err)
	bin := tempOCI(t)
	build := func(name string) string {
		exe := filepath.Join(bin, name)
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", exe, "./cmd/"+name)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %s", name, out)
		}
		return exe
	}
	profile, copyCLI := build("profile-review"), build("review-copy")
	work := tempOCI(t)
	runCommand := func(exe string, want int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = work
		var logs bytes.Buffer
		cmd.Stderr = &logs
		raw, err := cmd.Output()
		var failed *exec.ExitError
		code := 0
		if err != nil {
			if !errors.As(err, &failed) {
				t.Fatal(err)
			}
			code = failed.ExitCode()
		}
		if code != want || logs.Len() != 0 || !json.Valid(raw) || bytes.Contains(raw, []byte(confidential)) ||
			bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte(work)) {
			t.Fatalf("unexpected output or status %d want %d", code, want)
		}
		return raw
	}
	l := newLayout(t)
	image := l.image(t, "first")
	original := approvedDelivery(t, l, image, disclosure.Original)
	summary := approvedDelivery(t, l, image, disclosure.Summary)
	propose := func(d *delivery) reviewoci.Request {
		t.Helper()
		raw := runCommand(profile, 2, ociFlags(d.req)...)
		var result ociResponse
		requireOCI(t, json.Unmarshal(raw, &result))
		if result.Review.State != "proposed" || !reflect.DeepEqual(result.Review.Proposal, &d.proposal) {
			t.Fatal("proposal changed")
		}
		d.proposal = *result.Review.Proposal
		return d.attach(t, l)
	}
	first, small := propose(original), propose(summary)
	second := approvedDelivery(t, l, l.image(t, "second"), disclosure.Original)
	next := propose(second)
	// Snapshot all files before invoking a read-only operation.
	fingerprints := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, base := range []string{l.root, work, filepath.Dir(first.Grant), filepath.Dir(small.Grant), filepath.Dir(next.Grant)} {
			err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() {
					out[path] = evidence.HashBytes(readOCI(t, path))
				}
				return nil
			})
			requireOCI(t, err)
		}
		return out
	}
	before := fingerprints()
	compare := func(d *delivery, r reviewoci.Request, want int) {
		t.Helper()
		args := []string{"check", "--dir", d.req.Dir, "--grant", r.Grant, "--recipient", r.Recipient}
		if d.req.Operator != "" {
			args = append(args, "--operator", r.Operator, "--origin", r.Origin)
		}
		var direct struct {
			Result disclosure.Result `json:"result"`
		}
		requireOCI(t, json.Unmarshal(runCommand(copyCLI, want, args...), &direct))
		var got ociResponse
		requireOCI(t, json.Unmarshal(runCommand(profile, want, ociFlags(r)...), &got))
		if got.Review.State != direct.Result.State || got.Review.Proposal != nil {
			t.Fatal("retrieval differs from review-copy")
		}
		if d.req.Operator != "" {
			var native response
			requireOCI(t, json.Unmarshal(runCommand(profile, want, "check", "--dir", d.req.Dir, "--policy", filepath.Join(r.Operator, "policy.json"), "--trust", filepath.Join(r.Operator, "trust.pem"), "--plan", filepath.Join(r.Operator, "plan.json")), &native))
			if native.Review.State != got.Review.State {
				t.Fatal("retrieval differs from profile-review")
			}
		} else if got.Review.Ceiling != "delivery_only" {
			t.Fatal("summary elevated")
		}
	}
	compare(original, first, 0)
	compare(second, next, 0)
	compare(summary, small, 2)
	bad := first
	bad.Subject = next.Subject
	runCommand(profile, 1, ociFlags(bad)...)
	if !reflect.DeepEqual(before, fingerprints()) {
		t.Fatal("read modified local materials")
	}
	path := l.path(original.proposal.Pair.Artifact)
	bytesBefore := readOCI(t, path)
	requireOCI(t, os.Remove(path))
	runCommand(profile, 1, ociFlags(first)...)
	compare(second, next, 0)
	putOCI(t, path, bytesBefore)
	compare(original, first, 0)
	if !reflect.DeepEqual(before, fingerprints()) {
		t.Fatal("rollback changed bytes")
	}
	t.Log("two immutable subjects, one moved tag, one reduced attachment, wrong subject, missing artifact and restore matched both local CLI paths with unchanged bytes")
}
