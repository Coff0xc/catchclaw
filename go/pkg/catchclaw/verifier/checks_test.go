package verifier

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func checkedItem(kind, outcome, trust string) evidence.Item {
	item := evidence.NewItem(kind, "test:collector", outcome, "test evidence")
	item.Component = "component:app"
	item.WithText("captured payload").WithTrust(trust, "test-collector")
	return item
}

func evaluateCheck(t *testing.T, check func(acceptance.Verdict, *scope) acceptance.Verdict, bundle *evidence.Bundle, claim acceptance.Claim, subject acceptance.Subject, params map[string]string) acceptance.Verdict {
	t.Helper()
	return check(acceptance.Verdict{}, newScope(acceptance.Request{Claim: claim, Bundle: bundle, Subject: subject}, acceptance.VerifierSpec{Params: params}))
}

func addItem(t *testing.T, bundle *evidence.Bundle, item evidence.Item) evidence.Item {
	t.Helper()
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	return bundle.Items[len(bundle.Items)-1]
}

func TestHashVerifierBindsDigestAndTrust(t *testing.T) {
	const expected = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	claim := acceptance.Claim{ID: "artifact", Components: []string{"component:app"}}

	bundle := evidence.NewBundle("demo")
	item := checkedItem(evidence.KindFileDigest, evidence.OutcomeInconclusive, evidence.TrustLocal)
	item.SetAttribute("digest", expected)
	addItem(t, bundle, item)
	verdict := evaluateCheck(t, checkHash, bundle, claim, acceptance.Subject{SourceDigest: expected}, nil)
	if verdict.Evidence != acceptance.EvidenceVerified || verdict.Security != acceptance.SecuritySatisfied {
		t.Fatalf("matching local digest verdict = %+v", verdict)
	}

	verdict = evaluateCheck(t, checkHash, bundle, claim, acceptance.Subject{SourceDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, nil)
	if verdict.Security != acceptance.SecurityViolated || verdict.Evidence != acceptance.EvidenceVerified {
		t.Fatalf("mismatching local digest verdict = %+v", verdict)
	}

	remote := evidence.NewBundle("demo")
	item = checkedItem(evidence.KindFileDigest, evidence.OutcomeInconclusive, evidence.TrustThird)
	item.SetAttribute("digest", expected)
	addItem(t, remote, item)
	verdict = evaluateCheck(t, checkHash, remote, claim, acceptance.Subject{SourceDigest: expected}, nil)
	if verdict.Evidence != acceptance.EvidenceSupported {
		t.Fatalf("third-party digest reached %q", verdict.Evidence)
	}
}

func TestProvenanceVerifierSeparatesDigestMatchFromAttestation(t *testing.T) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bundle := evidence.NewBundle("demo")
	item := evidence.NewItem(evidence.KindProvenance, "report:slsa", evidence.OutcomeInconclusive, "build provenance")
	item.Component = "component:app"
	item.WithPayload(json.RawMessage("{\"subject\":[{\"name\":\"app.bin\",\"digest\":{\"sha256\":\"" + digest + "\"}}]}"))
	item.WithTrust(evidence.TrustThird, "slsa")
	addItem(t, bundle, item)

	claim := acceptance.Claim{ID: "provenance", Components: []string{"component:app"}}
	verdict := evaluateCheck(t, checkProvenance, bundle, claim, acceptance.Subject{SourceDigest: evidence.HashPrefix + digest}, nil)
	if verdict.Security != acceptance.SecuritySatisfied || verdict.Evidence != acceptance.EvidenceSupported || len(verdict.Conditions) == 0 {
		t.Fatalf("matching unattested provenance verdict = %+v", verdict)
	}

	verdict = evaluateCheck(t, checkProvenance, bundle, claim, acceptance.Subject{SourceDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, nil)
	if verdict.Security != acceptance.SecurityViolated {
		t.Fatalf("mismatching provenance verdict = %+v", verdict)
	}
}

func TestConfigVerifierEvaluatesNestedValuesAndMissingPolicy(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	item := evidence.NewItem(evidence.KindConfigSnapshot, "collector:local", evidence.OutcomeInconclusive, "configuration captured")
	item.Component = "component:app"
	item.WithPayload(json.RawMessage("{\"auth\":{\"enabled\":true}}")).WithTrust(evidence.TrustLocal, "collector")
	addItem(t, bundle, item)
	claim := acceptance.Claim{ID: "auth", Components: []string{"component:app"}}

	verdict := evaluateCheck(t, checkConfig, bundle, claim, acceptance.Subject{}, map[string]string{"path": "auth.enabled", "equals": "true"})
	if verdict.Security != acceptance.SecuritySatisfied || verdict.Evidence != acceptance.EvidenceVerified {
		t.Fatalf("matching config verdict = %+v", verdict)
	}
	verdict = evaluateCheck(t, checkConfig, bundle, claim, acceptance.Subject{}, map[string]string{"path": "auth.enabled", "equals": "false"})
	if verdict.Security != acceptance.SecurityViolated {
		t.Fatalf("mismatching config verdict = %+v", verdict)
	}
	verdict = evaluateCheck(t, checkConfig, bundle, claim, acceptance.Subject{}, map[string]string{"path": "auth.optional", "missing_means": "satisfied"})
	if verdict.Security != acceptance.SecuritySatisfied {
		t.Fatalf("accepted missing config key verdict = %+v", verdict)
	}
}

func TestProducerAndStatementVerifiersStaySupported(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	producer := checkedItem(evidence.KindProducerReport, evidence.OutcomeViolation, evidence.TrustFirst)
	producer.Controls = []string{"CTL-AUTH"}
	addItem(t, bundle, producer)
	claim := acceptance.Claim{ID: "auth", Control: "CTL-AUTH", Components: []string{"component:app"}}
	verdict := evaluateCheck(t, checkProducer, bundle, claim, acceptance.Subject{}, nil)
	if verdict.Security != acceptance.SecurityViolated || verdict.Evidence != acceptance.EvidenceSupported {
		t.Fatalf("producer violation verdict = %+v", verdict)
	}

	statements := evidence.NewBundle("demo")
	statement := checkedItem(evidence.KindStatement, evidence.OutcomeNoViolation, evidence.TrustFirst)
	statement.SetAttribute("status", "not_affected")
	statement.Controls = []string{"CTL-AUTH"}
	addItem(t, statements, statement)
	verdict = evaluateCheck(t, checkStatement, statements, claim, acceptance.Subject{}, nil)
	if verdict.Security != acceptance.SecuritySatisfied || verdict.Evidence != acceptance.EvidenceSupported {
		t.Fatalf("supporting statement verdict = %+v", verdict)
	}

	statement = checkedItem(evidence.KindStatement, evidence.OutcomeViolation, evidence.TrustFirst)
	statement.SetAttribute("status", "affected")
	statement.Controls = []string{"CTL-AUTH"}
	statements = evidence.NewBundle("demo")
	addItem(t, statements, statement)
	verdict = evaluateCheck(t, checkStatement, statements, claim, acceptance.Subject{}, nil)
	if verdict.Security != acceptance.SecurityViolated || verdict.Evidence != acceptance.EvidenceSupported {
		t.Fatalf("adverse statement verdict = %+v", verdict)
	}
}

func TestApprovalVerifierRequiresLiveBoundEvidenceForVerification(t *testing.T) {
	claim := acceptance.Claim{ID: "egress", Components: []string{"component:app"}}
	verdict := evaluateCheck(t, checkApproval, evidence.NewBundle("demo"), claim, acceptance.Subject{}, nil)
	if verdict.Security != acceptance.SecurityConstrained || !strings.Contains(strings.Join(verdict.Gaps, ","), "missing_approval") {
		t.Fatalf("missing approval verdict = %+v", verdict)
	}

	bundle := evidence.NewBundle("demo")
	approvalEvidence := addItem(t, bundle, checkedItem(evidence.KindText, evidence.OutcomeNoViolation, evidence.TrustLocal))
	subject := acceptance.Subject{Approvals: []acceptance.Approval{{Component: "component:app", Actor: "reviewer", EvidenceID: approvalEvidence.ID}}}
	verdict = evaluateCheck(t, checkApproval, bundle, claim, subject, nil)
	if verdict.Security != acceptance.SecuritySatisfied || verdict.Evidence != acceptance.EvidenceVerified {
		t.Fatalf("evidence-bound approval verdict = %+v", verdict)
	}

	subject.Approvals[0].ExpiresAt = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	verdict = evaluateCheck(t, checkApproval, bundle, claim, subject, nil)
	if verdict.Security != acceptance.SecurityConstrained {
		t.Fatalf("expired approval verdict = %+v", verdict)
	}
}

func TestSchemaAndModelVerifiersInvalidateChangedPins(t *testing.T) {
	const pinned = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	claim := acceptance.Claim{ID: "identity", Components: []string{"component:app"}}
	subject := acceptance.Subject{Pins: []acceptance.Pin{{Kind: PinToolSchema, Ref: "component:app", Digest: pinned, Attributes: map[string]string{"tool": "search"}}}}
	bundle := evidence.NewBundle("demo")
	capture := checkedItem(evidence.KindSchemaCapture, evidence.OutcomeInconclusive, evidence.TrustLocal)
	capture.SetAttribute("tool", "search")
	capture.SetAttribute("digest", pinned)
	addItem(t, bundle, capture)
	verdict := evaluateCheck(t, checkSchema, bundle, claim, subject, nil)
	if verdict.Security != acceptance.SecuritySatisfied {
		t.Fatalf("matching schema verdict = %+v", verdict)
	}

	subject.Pins[0].Kind = PinModelIdentity
	subject.Pins[0].Attributes = map[string]string{"model_id": "model-a", "provider": "provider-a"}
	model := checkedItem(evidence.KindModelCapture, evidence.OutcomeInconclusive, evidence.TrustLocal)
	model.SetAttribute("model_id", "model-b")
	model.SetAttribute("provider", "provider-a")
	bundle = evidence.NewBundle("demo")
	addItem(t, bundle, model)
	verdict = evaluateCheck(t, checkModelIdentity, bundle, claim, subject, nil)
	if verdict.Security != acceptance.SecurityViolated || !strings.Contains(verdict.Detail, "model_id") {
		t.Fatalf("changed model verdict = %+v", verdict)
	}
}
