package runtimeapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const auditPageSchema = "catchclaw.runtime-review-receipt-page/v1"

type auditPageRequest struct {
	Limit        int    `json:"limit,omitempty"`
	Continuation string `json:"continuation,omitempty"`
}

type auditPageResponse struct {
	Schema       string       `json:"schema"`
	Entries      []AuditEntry `json:"entries"`
	Continuation string       `json:"continuation,omitempty"`
}

// The encrypted continuation binds the private sequence boundary to the
// current consumer, configuration and service process. Global sequence
// distances and another consumer's audit traffic are never published.
func auditPageCipher(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func auditPageBinding(consumerID, configDigest string) []byte {
	return []byte(auditPageSchema + "\x00" + consumerID + "\x00" + configDigest)
}

func (s *Service) auditContinuation(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAudit)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var input auditPageRequest
	body := bytes.TrimSpace(raw)
	if len(body) == 0 || body[0] != '{' || decodeStrict(body, &input) != nil || input.Limit < 0 || input.Limit > maxAuditRead {
		errorJSON(w, http.StatusBadRequest, "invalid_audit_page")
		return
	}
	if input.Limit == 0 {
		input.Limit = maxAuditRead
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	aead, err := auditPageCipher(s.auditPageKey)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	binding := auditPageBinding(c.grant.ID, s.digest)
	before := ^uint64(0)
	if input.Continuation != "" {
		// Bound decoding and reject alternate encodings of the same token.
		if len(input.Continuation) != base64.RawURLEncoding.EncodedLen(8+aead.Overhead()) {
			errorJSON(w, http.StatusConflict, "audit_view_changed")
			return
		}
		encoded, err := base64.RawURLEncoding.Strict().DecodeString(input.Continuation)
		if err != nil {
			errorJSON(w, http.StatusConflict, "audit_view_changed")
			return
		}
		plain, err := aead.Open(nil, nil, encoded, binding)
		if err != nil || len(plain) != 8 {
			errorJSON(w, http.StatusConflict, "audit_view_changed")
			return
		}
		before = binary.BigEndian.Uint64(plain)
	}
	entries, next, err := s.control.scanAuditContinuation(req.Context(), c.grant, before, input.Limit)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	if !s.current(w, req, c) || req.Context().Err() != nil {
		return
	}
	response := auditPageResponse{Schema: auditPageSchema, Entries: entries}
	if next != 0 {
		plain := binary.BigEndian.AppendUint64(nil, next)
		response.Continuation = base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plain, binding))
	}
	writeJSON(w, http.StatusOK, response)
}

// Scan newest first and continue strictly below the last scanned sequence.
// Committed later receipts receive greater sequence numbers and cannot enter
// an existing walk, even if they describe an earlier business event.
func (s *controlStore) scanAuditContinuation(ctx context.Context, grant ConsumerGrant, before uint64, limit int) ([]AuditEntry, uint64, error) {
	entries := []AuditEntry{}
	var next uint64
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		bucket := tx.Bucket(auditBucket)
		if bucket == nil {
			return errors.New("runtime audit store is missing")
		}
		prefix := append([]byte(grant.ID), 0)
		cursor := bucket.Cursor()
		key, _ := cursor.Seek(auditKey(grant.ID, before))
		var value []byte
		if key == nil {
			key, value = cursor.Last()
		} else {
			key, value = cursor.Prev()
		}
		var last uint64
		for scanned := 0; key != nil && bytes.HasPrefix(key, prefix); key, value = cursor.Prev() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if scanned == maxAuditScan {
				next = last
				break
			}
			var entry AuditEntry
			if len(key) != len(prefix)+8 || decodeStrict(value, &entry) != nil || entry.ConsumerID != grant.ID ||
				len(entry.Scopes) == 0 || !evidence.IsHash(entry.ReceiptID) {
				return errors.New("runtime review receipt is malformed")
			}
			seq := binary.BigEndian.Uint64(key[len(prefix):])
			if seq == 0 || seq >= before {
				return errors.New("runtime review receipt sequence is malformed")
			}
			if !slices.ContainsFunc(entry.Scopes, func(scope ingest.Scope) bool {
				return !slices.Contains(grant.Scopes, scope)
			}) {
				if len(entries) == limit {
					next = last
					break
				}
				entries = append(entries, entry)
			}
			last = seq
			scanned++
		}
		return ctx.Err()
	})
	return entries, next, err
}
