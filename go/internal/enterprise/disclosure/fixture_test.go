package disclosure

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const legacy = "../profilereview/testdata/legacy/"

type exercise struct {
	req       Request
	origin    Origin
	scope     Scope
	recipient Recipient
	grant     Grant
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}
func write(t *testing.T, path string, b []byte) {
	t.Helper()
	must(t, os.WriteFile(path, b, 0600))
}
func marshal(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	must(t, err)
	return b
}
func hash(t *testing.T, value any) string {
	t.Helper()
	digest, err := evidence.HashValue(value)
	must(t, err)
	return digest
}

func sample(t *testing.T, level string, sensitive bool) *exercise {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	path := func(s string) string { return filepath.Join(root, s) }
	q := Request{Dir: path("archive"), Operator: path("operator"), Origin: path("origin.json"), Recipient: path("recipient.json"),
		Grant: path("grant.json"), Out: path("handover/copy"), Now: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	must(t, os.Mkdir(q.Dir, 0700))
	must(t, os.Mkdir(q.Operator, 0700))
	must(t, os.Mkdir(path("handover"), 0700))
	for _, name := range fields(Original) {
		write(t, filepath.Join(q.Dir, name), read(t, legacy+"archive/"+name))
	}
	for _, name := range []string{"policy.json", "plan.json", "trust.pem"} {
		write(t, filepath.Join(q.Operator, name), read(t, legacy+"operator/"+name))
	}
	var policy profilereview.Policy
	must(t, json.Unmarshal(read(t, path("operator/policy.json")), &policy))
	if sensitive {
		addNestedData(t, &q, &policy)
	}
	x := &exercise{req: q}
	x.origin = Origin{Schema: OriginSchema, Tenant: "synthetic-company", Region: "region-east", Purpose: purpose,
		Policy: hash(t, policy), Manifest: policy.ManifestDigest}
	x.recipient = Recipient{Schema: RecipientSchema, ID: "independent-reviewer", Tenant: x.origin.Tenant, Region: x.origin.Region, Purpose: purpose, Level: level}
	if level == Summary {
		x.recipient.Region = "region-west"
	}
	x.scope = Scope{Schema: ScopeSchema, Mode: "synthetic", Tenant: x.origin.Tenant, Region: x.origin.Region, Purpose: purpose,
		Level: level, Fields: fields(level), Manifest: x.origin.Manifest, Policy: x.origin.Policy, Recipient: hash(t, x.recipient),
		ValidFrom: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), ValidUntil: time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)}
	write(t, q.Origin, marshal(t, x.origin))
	write(t, q.Recipient, marshal(t, x.recipient))
	return x
}

func (x *exercise) proposal(t *testing.T) Request {
	t.Helper()
	q := x.req
	q.Scope = filepath.Join(filepath.Dir(q.Grant), "scope.json")
	write(t, q.Scope, marshal(t, x.scope))
	q.Grant, q.Out = "", ""
	return q
}

// Test-only stand-in for the external operator approval. No production
// operation generates or modifies a grant.
func (x *exercise) approve(t *testing.T) {
	t.Helper()
	candidate := Prepare(t.Context(), x.proposal(t))
	if candidate.State != "prepared" || candidate.Reason != "approval_required" || !evidence.IsHash(candidate.Digest) {
		t.Fatal(candidate)
	}
	x.grant = Grant{Schema: GrantSchema, Status: "approved", Scope: x.scope, Expected: candidate.Digest}
	write(t, x.req.Grant, marshal(t, x.grant))
}

func (x *exercise) receiver() Request {
	q := x.req
	q.Dir, q.Out = q.Out, ""
	if x.scope.Level == Summary {
		q.Operator, q.Origin = "", ""
	}
	return q
}

// Generate a complete signed test source in memory. Only a public key
// and the already signed review materials ever reach the test directory.
func addNestedData(t *testing.T, q *Request, p *profilereview.Policy) {
	t.Helper()
	planFile := filepath.Join(q.Operator, "plan.json")
	old, err := acceptance.LoadPlan(planFile)
	must(t, err)
	old.Subject.Name = "SENSITIVE-AGENT-LABEL"
	old.Policy.Claims[0].Title = "SENSITIVE-CLAIM-LABEL"
	plan, err := acceptance.Compile(old.Subject, old.Policy)
	must(t, err)
	must(t, plan.SavePlan(planFile))
	oldRecord, err := acceptance.LoadProfile(filepath.Join(q.Dir, "profile.json"))
	must(t, err)
	evidenceFile := filepath.Join(q.Dir, "evidence.json")
	b, err := evidence.LoadBundle(evidenceFile)
	must(t, err)
	b.Subject = plan.Subject.Name + " " + plan.Subject.Version
	extra := evidence.NewItem(evidence.KindText, "CONTROLLED-SOURCE-LABEL", evidence.OutcomeInconclusive, "CONTROLLED-MESSAGE-LABEL")
	extra.Controls = []string{"synthetic-other-control"}
	extra.WithPayload([]byte(`{"trace":{"conversation":[{"inputs":[{"text":"PRIVATE-CONVERSATION"}],"output":{"email":"contact@example.invalid","phone":"PHONE-PLACEHOLDER"}}],"credentials":{"api_key":"CREDENTIAL-PLACEHOLDER"}}}`))
	_, err = b.Add(extra)
	must(t, err)
	must(t, b.Save(evidenceFile))
	record, sidecar, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, b, verifier.NewRegistry(),
		acceptance.Options{Now: q.Now.Add(-time.Hour)}, oldRecord.Tool)
	must(t, err)
	key, err := attestation.Generate("CONTROLLED-ISSUER-LABEL")
	must(t, err)
	must(t, attestation.Sign(record, key))
	write(t, filepath.Join(q.Operator, "trust.pem"), attestation.PublicPEM(key.Public, key.KeyID, key.Principal))
	recordFile := filepath.Join(q.Dir, "profile.json")
	snapshotFile := filepath.Join(q.Dir, "semantics.json")
	write(t, recordFile, marshal(t, record))
	write(t, snapshotFile, marshal(t, sidecar))
	q.Dir = filepath.Join(filepath.Dir(q.Dir), "sensitive-input")
	packed := profilereview.Pack(profilereview.PackRequest{Profile: recordFile, Bundle: evidenceFile, Semantics: snapshotFile, Out: q.Dir})
	if packed.State != profilereview.Packed {
		t.Fatal(packed)
	}
	p.KeyID, p.Principal, p.PlanID, p.ProfileID, p.SubjectName = key.KeyID, key.Principal, plan.PlanID, record.ProfileID, plan.Subject.Name
	p.ManifestDigest = packed.ManifestDigest
	write(t, filepath.Join(q.Operator, "policy.json"), marshal(t, p))
}
