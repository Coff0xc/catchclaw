package ingest

import (
	"bytes"
	"testing"
	"time"
)

func TestSupplyReviewRouteIsDistinct(t *testing.T) {
	scope := Scope{Environment: "dev", Connector: "local"}
	p := Policy{Schema: PolicySchema, TenantID: "tenant", Region: "region", Purpose: "risk_assessment", DataClass: "synthetic",
		Sources: []Source{{ID: "vendor", Schema: SupplyAdvisoryV2Schema, Scope: scope, AuthorityRef: "publisher"}}}
	body := []byte(`{
	  "schema":"catchclaw.supply-advisory-export/v2","tenant_id":"tenant","region":"region",
	  "source_id":"vendor","scope":{"environment":"dev","connector":"local"},"data_class":"synthetic",
	  "batch_id":"batch","source_revision":"one","mode":"full","page":{"number":1,"total":1},
	  "started_at":"2026-01-01T10:00:00Z","ended_at":"2026-01-01T10:10:00Z",
	  "records":[{"event_id":"record","observed_at":"2026-01-01T10:05:00Z","component_kind":"plugin",
	  "publisher_ref":"publisher","product_ref":"plugin","origin_ref":"registry","advisory_id":"DEMO-1",
	  "notice_ref":"notice","status":"active","version_scheme":"exact","statements":[{"version":"one","state":"affected"}]}]
	}`)
	now := time.Date(2026, 1, 1, 10, 11, 0, 0, time.UTC)
	old, err := p.Authorize("vendor", p.Region)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Normalize(old, body, now); err == nil {
		t.Fatal("v2 advisory accepted via the old synthetic risk import route")
	}
	if _, err := p.AuthorizeSupplyReview("vendor", p.Region); err == nil {
		t.Fatal("old policy admitted local review route")
	}
	p.Purpose = SupplyReviewPurpose
	route, err := p.AuthorizeSupplyReview("vendor", p.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := NormalizeSupplyReview(route, body, now)
	if err != nil || len(batch.Observations) != 1 || batch.Observations[0].Kind != SupplyAdvisoryV2Kind {
		t.Fatal("authorized v2 advisory did not normalize", err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(body, []byte(`"notice_ref"`), []byte(`"Notice_Ref"`), 1),
		bytes.Replace(body, []byte(`"notice_ref":"notice"`), []byte(`"notice_ref":"notice","notice_ref":"other"`), 1),
		bytes.Replace(body, []byte(`"status":"active"`), []byte(`"status":"withdrawn"`), 1),
	} {
		if _, err := NormalizeSupplyReview(route, bad, now); err == nil {
			t.Fatal("ambiguous or invalid advisory accepted")
		}
	}
	if _, err := NormalizeSupplyReview(route, body, now.Add(-2*time.Minute)); err == nil {
		t.Fatal("future collection accepted at earlier receipt time")
	}
}
