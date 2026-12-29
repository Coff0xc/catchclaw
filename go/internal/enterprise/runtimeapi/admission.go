package runtimeapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	admissionBucket = []byte("runtime-admission/v1")
	admissionMarker = []byte("admission-schema")
)

const admissionValidity = 5 * time.Second

// Initialize legacy control stores once. A versioned store missing its
// reservation bucket must never silently start with empty reservations.
func initializeAdmissions(tx *bolt.Tx) error {
	control := tx.Bucket(controlBucket)
	marker, bucket := control.Get(admissionMarker), tx.Bucket(admissionBucket)
	if marker != nil || bucket != nil {
		if !admissionMetadataReady(tx) {
			return errors.New("runtime admissions are incomplete")
		}
		return nil
	}
	if _, err := tx.CreateBucket(admissionBucket); err != nil {
		return err
	}
	return control.Put(admissionMarker, []byte("v1"))
}

func admissionMetadataReady(tx *bolt.Tx) bool {
	control := tx.Bucket(controlBucket)
	return control != nil && string(control.Get(admissionMarker)) == "v1" && tx.Bucket(admissionBucket) != nil
}

// An admission is a short-lived response for a customer-owned control point.
// The durable reservation is intentionally one-shot per business authorization.
type AdmissionDecision struct {
	Schema              string     `json:"schema"`
	Decision            string     `json:"decision"`
	Reason              string     `json:"reason"`
	PreflightDecisionID string     `json:"preflight_decision_id"`
	RequestDigest       string     `json:"request_digest"`
	ValidUntil          *time.Time `json:"valid_until"`
}

func admissionKey(prefix string, request preflight.Request, id string) []byte {
	key, _ := json.Marshal(struct {
		Tenant string
		Region string
		Scope  ingest.Scope
		ID     string
	}{request.TenantID, request.Region, request.Scope, id})
	return []byte(prefix + evidence.HashBytes(key))
}

func (s *controlStore) recordAdmission(request preflight.Request, review preflight.Decision, entry AuditEntry, binding string, limit uint64) (AdmissionDecision, AuditEntry, error) {
	result := AdmissionDecision{Schema: "catchclaw.runtime-admission/v1", Decision: review.Decision,
		PreflightDecisionID: review.DecisionID, RequestDigest: review.RequestDigest, Reason: "preflight_not_allowed"}
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		bucket := tx.Bucket(admissionBucket)
		if bucket == nil || !evidence.IsHash(binding) || !evidence.IsHash(review.DecisionID) {
			return errors.New("invalid admission state")
		}
		requestKey := admissionKey("request:", request, request.RequestID)
		grantKey := admissionKey("grant:", request, request.AuthorizationID)
		admittedKey := admissionKey("admitted:", request, request.RequestID)
		if existing := bucket.Get(requestKey); existing != nil && string(existing) != binding {
			return errRequestConflict
		}
		if err := bucket.Put(requestKey, []byte(binding)); err != nil {
			return err
		}
		if review.Decision == preflight.Allow {
			if review.ValidUntil == nil || !entry.At.Before(*review.ValidUntil) || !review.UsageKnown {
				return errors.New("current authorization unavailable")
			}
			if bucket.Get(admittedKey) != nil || bucket.Get(grantKey) != nil {
				result.Decision, result.Reason = preflight.Hold, "authorization_reserved"
			} else {
				until := entry.At.Add(admissionValidity)
				if review.ValidUntil.Before(until) {
					until = *review.ValidUntil
				}
				result.Decision, result.Reason, result.ValidUntil = "admit", "reservation_committed", &until
				if err := bucket.Put(grantKey, []byte(binding)); err != nil {
					return err
				}
				if err := bucket.Put(admittedKey, []byte(binding)); err != nil {
					return err
				}
			}
		}
		body, err := json.Marshal(result)
		if err != nil {
			return err
		}
		entry.Decision, entry.ResultRef = result.Decision, evidence.HashBytes(body)
		return appendAuditTx(tx, &entry, binding, limit)
	})
	if err != nil {
		return AdmissionDecision{}, AuditEntry{}, err
	}
	return result, entry, nil
}

func (s *Service) admit(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAdmission)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var request preflight.Request
	if decodeStrict(raw, &request) != nil || !ingest.EvidenceReference(request.RequestID) || !ingest.EvidenceReference(request.AuthorizationID) {
		errorJSON(w, http.StatusBadRequest, "invalid_proposal")
		return
	}
	if request.TenantID != c.config.Feed.Policy.TenantID || request.Region != c.config.Feed.Policy.Region ||
		!c.grant.permits(CapabilityAdmission, request.Scope) || !c.grant.permits(CapabilityPreflight, request.Scope) {
		errorJSON(w, http.StatusForbidden, "scope_or_capability_denied")
		return
	}
	review, snapshot, ok := s.evaluateProposal(w, req, c, request)
	if !ok {
		return
	}
	proposal, err := json.Marshal(request)
	if err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid_proposal")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) || !s.currentEvidence(w, req.Context(), snapshot.Sources) {
		return
	}
	now := time.Now().UTC()
	if !s.currentSources(snapshot.Sources, now) || review.Decision == preflight.Allow &&
		(review.ValidUntil == nil || !now.Before(*review.ValidUntil)) {
		errorJSON(w, http.StatusConflict, "admission_stale")
		return
	}
	entry := AuditEntry{Kind: "admission", ConsumerID: c.grant.ID, Scopes: []ingest.Scope{request.Scope}, At: now,
		ConfigRevision: c.config.Revision, SnapshotGeneration: snapshot.Generation, SubjectRef: request.RequestID}
	result, receipt, err := s.control.recordAdmission(request, review, entry, evidence.HashBytes(proposal), s.config.MaxAuditEntries)
	if errors.Is(err, errRequestConflict) {
		errorJSON(w, http.StatusConflict, "request_identity_conflict")
		return
	}
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "admission_unavailable")
		return
	}
	// Check time again after the durable commit. If the response is lost or
	// expired, the reservation stays closed so a retry cannot admit twice.
	if result.ValidUntil != nil && !time.Now().UTC().Before(*result.ValidUntil) {
		errorJSON(w, http.StatusConflict, "admission_expired")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Result  AdmissionDecision `json:"result"`
		Receipt AuditEntry        `json:"review_receipt"`
	}{result, receipt})
}
