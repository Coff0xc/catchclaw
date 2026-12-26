package runtimeapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	bolt "go.etcd.io/bbolt"
)

type admissionResponse struct {
	Result  AdmissionDecision `json:"result"`
	Receipt AuditEntry        `json:"review_receipt"`
}

func admissionFixture(t *testing.T) *integrationFixture {
	t.Helper()
	return newFixture(t, func(c *Config) {
		c.Consumers[0].Capabilities = append(c.Consumers[0].Capabilities, CapabilityAdmission)
	})
}

func TestAdmissionRejectsMissingEvidenceAndSeparatesReview(t *testing.T) {
	f := admissionFixture(t)
	var response admissionResponse
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	f.send(t, http.MethodPost, AdmissionPath, demoConsumerHeaders(f.Demo, "crm-reader"), f.Proposal, http.StatusForbidden, nil)
	f.send(t, http.MethodPost, AdmissionPath, headers, f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != preflight.Hold || response.Result.ValidUntil != nil {
		t.Fatal("missing evidence permitted control")
	}
	f.pushAll(t)
	changed := f.Proposal
	changed.RequestID = "another-request"
	changed.AmountMinor = demoMinor(6001)
	f.send(t, http.MethodPost, AdmissionPath, headers, changed, http.StatusOK, &response)
	if response.Result.Decision != preflight.Deny {
		t.Fatal("budget denial permitted control")
	}
	f.send(t, http.MethodPost, AdmissionPath, headers, f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != "admit" || response.Result.ValidUntil == nil || response.Receipt.Kind != "admission" || response.Receipt.ReceiptID == "" {
		t.Fatalf("expected an audited one-shot admission: %+v", response)
	}
	f.send(t, http.MethodPost, AdmissionPath, headers, f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != preflight.Hold || response.Result.ValidUntil != nil {
		t.Fatal("retry reissued admission")
	}
	changed = f.Proposal
	changed.AmountMinor = demoMinor(5000)
	f.send(t, http.MethodPost, AdmissionPath, headers, changed, http.StatusConflict, nil)
}

func TestAdmissionConcurrentReservationsAndRestart(t *testing.T) {
	f := admissionFixture(t)
	f.pushAll(t)
	const n = 20
	results := make(chan admissionResponse, n)
	failures := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proposal := f.Proposal
			proposal.RequestID = "candidate-" + string(rune('a'+i))
			body, err := json.Marshal(proposal)
			if err == nil {
				var response admissionResponse
				consumer := "reviewer-demo"
				if i%2 == 0 {
					consumer = "control-demo"
				}
				err = exchange(context.Background(), f.client, f.server.url, http.MethodPost, AdmissionPath,
					demoConsumerHeaders(f.Demo, consumer), body, http.StatusOK, &response)
				if err == nil {
					results <- response
				}
			}
			if err != nil {
				failures <- err
			}
		}()
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	admitted := 0
	for result := range results {
		if result.Result.Decision == "admit" {
			admitted++
		} else if result.Result.Decision != preflight.Hold || result.Result.Reason != "authorization_reserved" {
			t.Errorf("unexpected admission outcome: %+v", result)
		}
	}
	if admitted != 1 {
		t.Fatalf("%d admissions for one authorization", admitted)
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	var err error
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	var response admissionResponse
	f.send(t, http.MethodPost, AdmissionPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != preflight.Hold || response.Result.Reason != "authorization_reserved" {
		t.Fatal("restart lost the outstanding reservation")
	}
}

func TestAdmissionAuditFailureRollsBack(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Consumers[0].Capabilities = append(c.Consumers[0].Capabilities, CapabilityAdmission)
		c.MaxAuditEntries = 1
	})
	f.pushAll(t)
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, nil)
	f.send(t, http.MethodPost, AdmissionPath, headers, f.Proposal, http.StatusServiceUnavailable, nil)
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.MaxAuditEntries = 10
	f.save(t, config)
	var response admissionResponse
	f.send(t, http.MethodPost, AdmissionPath, headers, f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != "admit" || response.Result.ValidUntil == nil || response.Result.ValidUntil.Before(time.Now().UTC()) {
		t.Fatal("failed audit transaction left an orphan reservation")
	}
}

func TestAdmissionStateMigrationAndMissingReservationBucket(t *testing.T) {
	f := admissionFixture(t)
	f.pushAll(t)
	if err := f.server.service.control.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(controlBucket).Delete(admissionMarker); err != nil {
			return err
		}
		return tx.DeleteBucket(admissionBucket)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	var err error
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal("legacy migration", err)
	}
	var response admissionResponse
	f.send(t, http.MethodPost, AdmissionPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), f.Proposal, http.StatusOK, &response)
	if response.Result.Decision != "admit" {
		t.Fatal("legacy store could not be migrated")
	}
	if err := f.server.service.control.db.Update(func(tx *bolt.Tx) error {
		return tx.DeleteBucket(admissionBucket)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	if server, err := startDemoServer(f.directory); err == nil {
		_ = server.close()
		t.Fatal("missing initialized admission bucket was recreated")
	}
}
