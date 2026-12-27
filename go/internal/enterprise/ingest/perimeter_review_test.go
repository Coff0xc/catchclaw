package ingest

import (
	"bytes"
	"testing"
	"time"
)

func TestPerimeterReviewRouteAllowsOnlyApprovedObservationFormats(t *testing.T) {
	scope := Scope{Environment: "dev", Connector: "registered-local"}
	policy := Policy{Schema: PolicySchema, TenantID: "tenant", Region: "region", Purpose: PerimeterReviewPurpose, DataClass: "field",
		Sources: []Source{
			{ID: "asset", Schema: IngressAssetsSchema, Scope: scope, AuthorityRef: "inventory-authority"},
			{ID: "gateway", Schema: IngressGatewaySchema, Scope: scope, AuthorityRef: "gateway-authority"},
			{ID: "observer", Schema: IngressObserverSchema, Scope: scope, AuthorityRef: "observer-authority"},
			{ID: "canary", Schema: IngressCanarySchema, Scope: scope, AuthorityRef: "canary-authority"},
		}}
	for _, sourceID := range []string{"asset", "gateway", "observer"} {
		if _, err := policy.AuthorizePerimeterReview(sourceID, policy.Region); err != nil {
			t.Fatal("authorized local observation was denied", sourceID, err)
		}
	}
	if _, err := policy.AuthorizePerimeterReview("canary", policy.Region); err == nil {
		t.Fatal("canary schema admitted to observation-only review")
	}
	if _, err := policy.Authorize("observer", policy.Region); err == nil {
		t.Fatal("local posture authorization widened old synthetic risk import")
	}
	if _, err := policy.AuthorizeRuntime("observer", policy.Region); err == nil {
		t.Fatal("local posture authorization widened runtime intake")
	}
	route, err := policy.AuthorizePerimeterReview("observer", policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{
	  "schema":"catchclaw.ingress-observer-export/v1","tenant_id":"tenant","region":"region",
	  "source_id":"observer","scope":{"environment":"dev","connector":"registered-local"},"data_class":"field",
	  "batch_id":"batch","source_revision":"one","mode":"full","page":{"number":1,"total":1},
	  "started_at":"2026-01-01T10:00:00Z","ended_at":"2026-01-01T10:10:00Z",
	  "records":[{"event_id":"observation","observed_at":"2026-01-01T10:05:00Z","endpoint_id":"registered-endpoint",
	  "binding_id":"binding","route_ref":"registered-route","visibility":"public","authentication":"required"}]
	}`)
	now := time.Date(2026, 1, 1, 10, 11, 0, 0, time.UTC)
	batch, err := NormalizePerimeterReview(route, body, now)
	if err != nil || len(batch.Observations) != 1 || batch.Observations[0].Kind != IngressObserverKind {
		t.Fatal("provided observer evidence did not normalize", err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(body, []byte(`"registered-endpoint"`), []byte(`"https://example.invalid"`), 1),
		bytes.Replace(body, []byte(`"visibility":"public"`), []byte(`"Visibility":"public"`), 1),
		bytes.Replace(body, []byte(`"authentication":"required"`), []byte(`"authentication":"required","target_url":"https://example.invalid"`), 1),
	} {
		if _, err := NormalizePerimeterReview(route, bad, now); err == nil {
			t.Fatal("unregistered target or field accepted")
		}
	}
}
