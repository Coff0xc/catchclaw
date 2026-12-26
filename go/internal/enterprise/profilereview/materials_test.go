package profilereview

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestSnapshotIsOptionalOnlyWhenNotDeclared(t *testing.T) {
	r := fixture(t)
	snapshot := read(t, filepath.Join(r.Dir, semanticName))
	out := filepath.Join(filepath.Dir(r.Dir), "without-snapshot")
	packet := Pack(PackRequest{Profile: filepath.Join(r.Dir, profileName), Bundle: filepath.Join(r.Dir, bundleName), Out: out})
	if packet.State != Packed {
		t.Fatal(packet)
	}
	p := policyFor(t, r)
	r.Dir = out
	checkState(t, r, Rejected, "invalid_manifest")
	p.ManifestDigest = packet.ManifestDigest
	write(t, r.Policy, encode(t, p))
	got := checkState(t, r, Reproduced, "consistent")
	if got.ComparedSnapshot || len(got.Claims) != 1 || !evidence.IsHash(got.Claims[0].Fingerprint) {
		t.Fatal("claimed a comparison without a historical snapshot", got)
	}
	write(t, filepath.Join(r.Dir, semanticName), snapshot)
	checkState(t, r, Rejected, "snapshot_mismatch")
}

func TestBundleRejectsForeignAndDanglingReferences(t *testing.T) {
	profile, err := acceptance.LoadProfile(legacy + "archive/profile.json")
	checkErr(t, err)
	raw := read(t, legacy+"archive/evidence.json")
	b, err := matchingBundle(raw, profile)
	checkErr(t, err)
	receipt := &profile.Receipts[0]
	cited := receipt.EvidenceIDs
	receipt.EvidenceIDs = []string{"ev_unknown"}
	if _, err = matchingBundle(raw, profile); err == nil {
		t.Fatal("accepted missing receipt evidence")
	}
	receipt.EvidenceIDs = cited
	ids := receipt.Verdicts[0].EvidenceIDs
	receipt.Verdicts[0].EvidenceIDs = []string{"ev_unknown"}
	if _, err = matchingBundle(raw, profile); err == nil {
		t.Fatal("accepted missing verdict evidence")
	}
	receipt.Verdicts[0].EvidenceIDs = ids
	// Even a supplied digest may not cause external payload resolution.
	b.Items[0].Payload = &evidence.Payload{Encoding: evidence.EncodingFileRef, Ref: "../outside.json", Hash: evidence.HashBytes(nil)}
	profile.BundleDigest, err = b.Digest()
	checkErr(t, err)
	if _, err = matchingBundle(encode(t, b), profile); err == nil {
		t.Fatal("accepted a file-backed payload")
	}
}

func TestInterruptedOrUntrustedReviewReleasesNoClaim(t *testing.T) {
	r := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := Check(ctx, r); got.State != SignatureOnly || got.Reason != "interrupted" || len(got.Claims) > 0 {
		t.Fatal(got)
	}
	early := r
	early.Now = r.Now.Add(-48 * time.Hour)
	checkState(t, early, Rejected, "invalid_time")
	withoutTrust := r
	withoutTrust.Trust = ""
	checkState(t, withoutTrust, Rejected, "trust_unavailable")
	path := filepath.Join(r.Dir, profileName)
	profile, err := acceptance.LoadProfile(path)
	checkErr(t, err)
	profile.Signature.Value = "invalid"
	write(t, path, encode(t, profile))
	checkErr(t, os.Remove(filepath.Join(r.Dir, manifestName)))
	checkState(t, r, Rejected, "invalid_profile")
}

func TestLocalInputsAreBoundedAndUnambiguous(t *testing.T) {
	for _, path := range []string{"", "https://example.invalid/data", "//host/share", "file:alternate"} {
		if _, err := localPath(path); err == nil {
			t.Fatal("nonlocal path accepted")
		}
	}
	if bounded(append(bytes.Repeat([]byte("["), 65), bytes.Repeat([]byte("]"), 65)...)) {
		t.Fatal("accepted deeply nested data")
	}
	r := fixture(t)
	raw := read(t, r.Policy)
	for _, mutated := range [][]byte{
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"schema":"x","schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"extension":1,"schema"`), 1),
		bytes.Repeat([]byte(" "), maxNotes+1),
	} {
		write(t, r.Policy, mutated)
		checkState(t, r, Rejected, "policy_invalid")
	}
}
