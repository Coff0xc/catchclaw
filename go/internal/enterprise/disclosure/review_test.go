package disclosure

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var privateLabels = []string{
	"PRIVATE-CONVERSATION", "contact@example.invalid", "PHONE-PLACEHOLDER", "CREDENTIAL-PLACEHOLDER",
	"SENSITIVE-AGENT-LABEL", "SENSITIVE-CLAIM-LABEL", "CONTROLLED-SOURCE-LABEL", "CONTROLLED-MESSAGE-LABEL",
	"CONTROLLED-ISSUER-LABEL", "synthetic-company", "region-east", "region-west", "independent-reviewer",
	"model.refusal-rate-under-bound", "BEGIN PUBLIC KEY", "PUBLIC-SECRET-PLACEHOLDER",
}

func noPrivateData(t *testing.T, raw []byte) {
	t.Helper()
	for _, s := range privateLabels {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("disclosed a protected value")
		}
	}
}
func noOutput(t *testing.T, q Request) {
	t.Helper()
	files, err := os.ReadDir(filepath.Dir(q.Out))
	must(t, err)
	if len(files) != 0 {
		t.Fatal("denied request left output or staging files")
	}
}
func rejection(t *testing.T, got Result, why string) {
	t.Helper()
	if got.ExitCode() != 1 || got.State != "rejected" || got.Reason != why || got.Digest != "" {
		t.Fatalf("want rejection %s, got %s / %s", why, got.State, got.Reason)
	}
	noPrivateData(t, marshal(t, got))
}

func TestReviewCopyFixedControls(t *testing.T) {
	for _, level := range []string{Summary, Original} {
		x := sample(t, level, false)
		x.approve(t)
		noOutput(t, x.req)
		known := map[string]string{
			Original: "sha256:4738f2a96eb893897748fe5b393a2b25992e41894aedbde15396c0f7067d3091",
			Summary:  "sha256:81a41043cf6fe782543ce92913404493797c6fd3ae89a61daa97f81b31e6bac5",
		}
		if x.grant.Expected != known[level] {
			t.Fatal("approved historical disclosure changed", level)
		}
		for file, value := range map[string]any{
			"origin.json": x.origin, "recipient-" + level + ".json": x.recipient,
			"scope-" + level + ".json": x.scope, "grant-" + level + ".json": x.grant,
		} {
			pinned, err := evidence.HashJSON(read(t, filepath.Join("testdata", file)))
			must(t, err)
			if pinned != hash(t, value) {
				t.Fatal("review approval fixture changed", file)
			}
		}
	}
}

func TestReviewCopyOriginalAndMinimumDisclosure(t *testing.T) {
	for _, level := range []string{Summary, Original} {
		t.Run(level, func(t *testing.T) {
			x := sample(t, level, true)
			x.approve(t)
			noOutput(t, x.req)
			copied := Create(t.Context(), x.req)
			if copied.ExitCode() != 0 || copied.State != "created" || copied.Digest != x.grant.Expected {
				t.Fatal(copied)
			}
			noPrivateData(t, marshal(t, copied))
			got := Check(t.Context(), x.receiver())
			if got.Digest != copied.Digest {
				t.Fatal("copy digest changed", got)
			}
			noPrivateData(t, marshal(t, got))
			parent, err := os.ReadDir(filepath.Dir(x.req.Out))
			must(t, err)
			if len(parent) != 1 || parent[0].Name() != "copy" {
				t.Fatal("unexpected staging output")
			}
			output, err := os.ReadDir(x.req.Out)
			must(t, err)
			if level == Original {
				if got.State != "reproduced" || got.ExitCode() != 0 || len(output) != 4 {
					t.Fatal(got)
				}
				for _, name := range fields(Original) {
					if !bytes.Equal(read(t, filepath.Join(x.req.Out, name)), read(t, filepath.Join(x.req.Dir, name))) {
						t.Fatal("changed original bytes", name)
					}
				}
				if !bytes.Contains(read(t, filepath.Join(x.req.Out, "evidence.json")), []byte("PRIVATE-CONVERSATION")) {
					t.Fatal("synthetic source was missing the nested disclosure control")
				}
				return
			}
			if got.State != "delivery_only" || got.ExitCode() != 2 || len(output) != 1 || output[0].Name() != "summary.json" {
				t.Fatal(got)
			}
			raw := read(t, filepath.Join(x.req.Out, "summary.json"))
			noPrivateData(t, raw)
			var projected summary
			must(t, json.Unmarshal(raw, &projected))
			if projected.Reference != hash(t, x.scope) || projected.SourceDifference || len(projected.Receipts) != 1 ||
				projected.Receipts[0].Index != 1 || len(projected.Limits) != 5 {
				t.Fatal("unexpected summary content")
			}
			for _, secret := range []string{x.scope.Manifest, x.scope.Policy, x.scope.Recipient, "claim_digest", "profile_id", "replayed_fingerprint", "release_approved"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatal("source metadata copied to the disclosure")
				}
			}
			// Neither a summary nor a delivery grant can authorize a copy of
			// the source. Supplying extra trust cannot upgrade the projection.
			upgrade := x.receiver()
			upgrade.Operator = x.req.Operator
			upgrade.Origin = x.req.Origin
			rejection(t, Check(t.Context(), upgrade), "usage")
		})
	}
}

func TestReviewCopyDeniesWrongContextBeforeWrite(t *testing.T) {
	for _, tc := range []struct {
		name, level, reason string
		change              func(*exercise)
	}{
		{"unapproved", Summary, "invalid_grant", func(x *exercise) { x.grant.Status = "pending" }},
		{"wrong-version", Summary, "invalid_grant", func(x *exercise) { x.grant.Schema = "catchclaw.review-copy-grant/v2" }},
		{"unknown-scope", Original, "invalid_scope", func(x *exercise) { x.grant.Scope.Level = "full" }},
		{"unknown-field", Summary, "invalid_scope", func(x *exercise) { x.grant.Scope.Fields = append(x.grant.Scope.Fields, "PRIVATE-CONVERSATION") }},
		{"extra-label", Summary, "invalid_scope", func(x *exercise) { x.grant.Scope.Fields[0] = "PUBLIC-SECRET-PLACEHOLDER" }},
		{"wrong-purpose", Original, "invalid_scope", func(x *exercise) { x.grant.Scope.Purpose = "production_release" }},
		{"expired", Summary, "expired", func(x *exercise) { x.req.Now = x.grant.Scope.ValidUntil }},
		{"future", Summary, "inactive", func(x *exercise) { x.req.Now = x.grant.Scope.ValidFrom.Add(-time.Second) }},
		{"withdrawn", Original, "revoked", func(x *exercise) { x.grant.RevokedAt = x.req.Now }},
		{"wrong-recipient", Original, "wrong_recipient", func(x *exercise) { x.recipient.ID = "another-reviewer" }},
		{"foreign-tenant", Summary, "wrong_recipient", func(x *exercise) { x.recipient.Tenant = "other-tenant" }},
		{"other-purpose", Summary, "wrong_recipient", func(x *exercise) { x.recipient.Purpose = "different-purpose" }},
		{"other-placement", Original, "source_mismatch", func(x *exercise) { x.origin.Region = "region-west" }},
		{"wrong-policy", Summary, "source_mismatch", func(x *exercise) { x.grant.Scope.Policy = evidence.HashBytes(nil) }},
		{"wrong-source", Summary, "source_mismatch", func(x *exercise) { x.grant.Scope.Manifest = evidence.HashBytes(nil) }},
		{"wrong-delivery", Summary, "copy_mismatch", func(x *exercise) { x.grant.Expected = evidence.HashBytes(nil) }},
		{"overlong-grant", Summary, "source_mismatch", func(x *exercise) { x.grant.Scope.ValidUntil = x.req.Now.AddDate(10, 0, 0) }},
		{"missing-declared-file", Original, "source_mismatch", func(x *exercise) { x.grant.Scope.Fields = x.grant.Scope.Fields[:3] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := sample(t, tc.level, false)
			x.approve(t)
			tc.change(x)
			write(t, x.req.Origin, marshal(t, x.origin))
			write(t, x.req.Recipient, marshal(t, x.recipient))
			write(t, x.req.Grant, marshal(t, x.grant))
			rejection(t, Create(t.Context(), x.req), tc.reason)
			noOutput(t, x.req)
		})
	}
}

func TestReviewCopyCannotMoveOriginalAcrossRegions(t *testing.T) {
	x := sample(t, Original, true)
	x.approve(t)
	x.recipient.Region = "region-west"
	x.scope.Recipient = hash(t, x.recipient)
	x.grant.Scope = x.scope
	write(t, x.req.Recipient, marshal(t, x.recipient))
	write(t, x.req.Grant, marshal(t, x.grant))
	rejection(t, Prepare(t.Context(), x.proposal(t)), "region_denied")
	rejection(t, Create(t.Context(), x.req), "region_denied")
	// An edited request cannot redefine the independent placement record.
	x.scope.Region = x.recipient.Region
	rejection(t, Prepare(t.Context(), x.proposal(t)), "source_mismatch")
	noOutput(t, x.req)
}

func TestReviewCopyChecksSourceAndDeliverySeparately(t *testing.T) {
	for _, level := range []string{Original, Summary} {
		for _, name := range fields(Original) {
			t.Run(level+"-"+name, func(t *testing.T) {
				x := sample(t, level, false)
				x.approve(t)
				path := filepath.Join(x.req.Dir, name)
				write(t, path, append(read(t, path), ' '))
				rejection(t, Create(t.Context(), x.req), "source_unverified")
				noOutput(t, x.req)
			})
		}
	}
	x := sample(t, Summary, false)
	x.approve(t)
	must(t, os.Remove(filepath.Join(x.req.Dir, "evidence.json")))
	rejection(t, Create(t.Context(), x.req), "source_unverified")
	noOutput(t, x.req)

	for _, change := range []string{"replacement", "extra-file", "extra-field", "omitted-limit", "receiver", "expired"} {
		t.Run(change, func(t *testing.T) {
			x := sample(t, Summary, false)
			x.approve(t)
			if made := Create(t.Context(), x.req); made.State != "created" {
				t.Fatal(made)
			}
			q := x.receiver()
			path := filepath.Join(q.Dir, "summary.json")
			var s summary
			must(t, json.Unmarshal(read(t, path), &s))
			why := "copy_mismatch"
			switch change {
			case "replacement":
				s.SourceDifference = true
				write(t, path, marshal(t, s))
			case "extra-file":
				write(t, filepath.Join(q.Dir, "evidence.json"), []byte("PRIVATE-CONVERSATION"))
			case "extra-field":
				data := bytes.Replace(read(t, path), []byte("{"), []byte(`{"label":"PUBLIC-SECRET-PLACEHOLDER",`), 1)
				write(t, path, data)
			case "omitted-limit":
				s.Limits = slices.Delete(s.Limits, 0, 1)
				write(t, path, marshal(t, s))
			case "receiver":
				x.recipient.ID = "another-reviewer"
				write(t, q.Recipient, marshal(t, x.recipient))
				why = "wrong_recipient"
			case "expired":
				q.Now = x.scope.ValidUntil
				why = "expired"
			}
			rejection(t, Check(t.Context(), q), why)
		})
	}
}

func TestReviewCopyDifferenceProjection(t *testing.T) {
	ref := evidence.HashBytes([]byte("fixed"))
	payload, err := project(ref, profilereview.Result{State: profilereview.Different,
		Differences: []string{"PRIVATE-CONVERSATION"}, Claims: []profilereview.ClaimResult{
			{Index: 1, ClaimDigest: "CONTROLLED-SOURCE-LABEL"},
			{Index: 2, Fingerprint: "PRIVATE-CONVERSATION", Differences: []string{"CREDENTIAL-PLACEHOLDER"}},
		}})
	must(t, err)
	raw := payload["summary.json"]
	noPrivateData(t, raw)
	var s summary
	must(t, json.Unmarshal(raw, &s))
	if !s.SourceDifference || s.Receipts[0].SourceDifference || !s.Receipts[1].SourceDifference {
		t.Fatal("incorrectly attributed change")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	x := sample(t, Summary, false)
	x.approve(t)
	rejection(t, Create(ctx, x.req), "interrupted")
	noOutput(t, x.req)
}
