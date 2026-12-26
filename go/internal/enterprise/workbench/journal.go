package workbench

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const storeSchema = "catchclaw.local-workspace/v1"

var (
	metadata        = []byte("metadata")
	journal         = []byte("journal")
	originals       = []byte("originals")
	errInvalidState = errors.New("invalid local workspace, restore a verified backup")
)

type workspaceHeader struct {
	ReceiptEpoch string                     `json:"receipt_epoch,omitempty"`
	Directory    *identity.DirectoryVersion `json:"directory,omitempty"`
	Realm        string                     `json:"identity_realm,omitempty"`
	Schema       string                     `json:"schema"`
	Scope        boundary                   `json:"scope"`
	Head         string                     `json:"head"`
	Sequence     uint64                     `json:"sequence"`
}

type fileRecord struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type activity struct {
	Sequence uint64    `json:"sequence"`
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Role     string    `json:"role"`
	Action   string    `json:"action"`
	CaseID   string    `json:"case_id,omitempty"`
	Target   string    `json:"target,omitempty"`
	Added    int       `json:"added,omitempty"`
	Previous string    `json:"previous,omitempty"`
}

type change struct {
	activity
	lease          *accessLease
	Owner          *ownerProof      `json:"owner_assignment,omitempty"`
	OwnerSubject   string           `json:"owner_subject,omitempty"`
	Confirmation   *confirmation    `json:"confirmation,omitempty"`
	Draft          *draftDecision   `json:"draft,omitempty"`
	Exception      *exceptionRecord `json:"exception,omitempty"`
	Changed        []string         `json:"changed,omitempty"`
	ActionUpdates  []actionUpdate   `json:"action_updates,omitempty"`
	ReadRevision   uint64           `json:"read_revision,omitempty"`
	Files          []fileRecord     `json:"files,omitempty"`
	Run            *reviewRun       `json:"run,omitempty"`
	Refund         *refundRecord    `json:"refund,omitempty"`
	Assignment     *assignment      `json:"assignment,omitempty"`
	Analysis       *analysisRef     `json:"analysis,omitempty"`
	GuidedMapping  string           `json:"guided_mapping,omitempty"`
	DispatchDigest string           `json:"dispatch_digest,omitempty"`
}

func logChange(p principal, action, caseID, target string) change {
	return change{lease: p.lease, activity: activity{Actor: p.Name, Role: p.Role, At: time.Now().UTC(), Action: action, CaseID: caseID, Target: target}}
}

func newSession(path, policyPath string) (*session, error) {
	s := &session{interactive: true, current: indexWorkspace(Workspace{Mode: "synthetic"}, nil)}
	if policyPath != "" {
		policy, err := readPolicy(policyPath)
		if err != nil {
			return nil, err
		}
		s.access, err = openAccess(policyPath, policy)
		if err != nil {
			return nil, err
		}
	}
	if path == "" {
		if s.access.ownerRealm != "" {
			return nil, errors.New("the protected owner exercise requires --state")
		}
		return s, s.attachChecks()
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	file := filepath.Join(path, "workspace.db")
	_, statErr := os.Stat(file)
	fresh := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !fresh {
		return nil, statErr
	}
	if !fresh {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, errInvalidState
		}
	}
	db, err := bolt.Open(file, 0600, &bolt.Options{Timeout: 500 * time.Millisecond})
	if err != nil {
		return nil, fmt.Errorf("open local workspace: %w", err)
	}
	s.db = db
	if fresh {
		if s.access.ownerRealm != "" {
			s.access.setOwnerEpoch(newOwnerRef())
		}
		err = db.Update(func(tx *bolt.Tx) error {
			for _, bucket := range [][]byte{metadata, journal, originals} {
				if _, err := tx.CreateBucket(bucket); err != nil {
					return err
				}
			}
			return putHeader(tx, s.access.workspaceHeader("", 0))
		})
	}
	if err == nil {
		err = db.View(s.restore)
	}
	if err == nil {
		err = s.attachChecks()
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("restore local workspace: %w", err)
	}
	return s, nil
}

func (s *session) close() error {
	var err error
	if s.checks != nil {
		err = s.checks.Close()
	}
	if s.db != nil {
		return errors.Join(err, s.db.Close())
	}
	return err
}

func putHeader(tx *bolt.Tx, h workspaceHeader) error {
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return tx.Bucket(metadata).Put([]byte("format"), data)
}

// An application-level integrity chain detects accidental edits, gaps and
// truncation. This does not defend against a hostile administrator of the host.
func (s *session) restore(tx *bolt.Tx) error {
	meta, events, blobs := tx.Bucket(metadata), tx.Bucket(journal), tx.Bucket(originals)
	var header workspaceHeader
	if meta == nil || events == nil || blobs == nil || json.Unmarshal(meta.Get([]byte("format")), &header) != nil || !header.matchesIdentity(s.access) {
		return errInvalidState
	}
	if header.Scope != s.access.scope {
		return errors.New("workspace access scope changed, open the original policy and state together")
	}
	if s.access.ownerRealm != "" {
		s.access.setOwnerEpoch(header.ReceiptEpoch)
	}
	next := s.current
	var files []Artifact
	publications := map[string]updateStamp{}
	var past []change
	latest := map[string]string{}
	err := events.ForEach(func(key, data []byte) error {
		var record change
		if len(key) != 8 || binary.BigEndian.Uint64(key) != next.sequence+1 || json.Unmarshal(data, &record) != nil ||
			record.Sequence != next.sequence+1 || record.Previous != next.head || record.At.IsZero() || record.Added != len(record.Files) {
			return errInvalidState
		}
		for _, ref := range record.Files {
			raw := blobs.Get([]byte(ref.ID))
			if ref.ID != "r"+strconv.Itoa(len(files)+1) || raw == nil || ref.Digest != evidence.HashBytes(raw) || len(files) >= maxReports {
				return errInvalidState
			}
			publications[ref.ID] = record.stamp()
			files = append(files, Artifact{Filename: ref.Name, Raw: bytes.Clone(raw)})
		}
		if err := next.drafts.apply(record); err != nil {
			return err
		}
		if err := next.inbox.apply(record, true); err != nil {
			return err
		}
		next.caseExercise.observe(record)
		next.recordActivity(record.activity, evidence.HashBytes(data))
		if record.Action == "dispatch" {
			if !evidence.IsHash(record.DispatchDigest) {
				return errInvalidState
			}
			next.dispatchDigest = record.DispatchDigest
		}
		if record.Analysis != nil {
			latest[record.Analysis.Module] = record.Analysis.Digest
		}
		if (record.Action == "refund") != (record.Refund != nil) || (record.Action == "exception") != (record.Exception != nil) {
			return errInvalidState
		}
		if record.Run != nil || record.Assignment != nil || record.Refund != nil || record.Exception != nil {
			past = append(past, record)
		}
		return nil
	})
	if err != nil || header.Head != next.head || header.Sequence != next.sequence || blobs.Stats().KeyN != len(files) {
		return errInvalidState
	}
	// Revalidate original Go reports under the running version. Rebuild the
	// current projection once without scheduling or replaying any action.
	next, err = next.merge(files)
	if err != nil || len(next.Artifacts) != len(files) || !s.inScope(next) {
		return errInvalidState
	}
	if err := next.migrateInbox(publications); err != nil {
		return err
	}
	for _, record := range past {
		c := next.byID[record.CaseID]
		if c == nil {
			return errInvalidState
		}
		if record.Exception != nil && next.restoreException(record) != nil {
			return errInvalidState
		}
		if record.Run != nil {
			run := *record.Run
			if run.Number != len(next.runs[c.ID])+1 || findDecision(c, run.Artifact) != run.Decision || run.Decision == "" {
				return errInvalidState
			}
			next.addRun(c.ID, run)
		}
		if record.Refund != nil {
			if err := next.appendRefund(c.ID, *record.Refund, record.activity); err != nil {
				return errInvalidState
			}
		}
		if record.Assignment != nil {
			if record.Assignment.Version != next.assignments[c.ID].Version+1 {
				return errInvalidState
			}
			next.setAssignment(c.ID, *record.Assignment)
		}
	}
	next.retireOwnerAssignments(nil)
	if err := restoreAnalyses(tx, &next, s.access.scope, latest); err != nil {
		return err
	}
	s.current = next
	return nil
}

func findDecision(c *Case, id string) string {
	for _, e := range c.Events {
		if e.Artifact == id && e.Review != nil {
			return e.Decision
		}
	}
	return ""
}

func (s *session) inScope(w snapshot) bool {
	if s.access.scope == (boundary{}) {
		return true
	}
	for _, row := range w.rows {
		if !s.access.scope.allows(row.key.Scope) {
			return false
		}
	}
	return true
}

func (w *snapshot) recordActivity(a activity, head string) {
	w.sequence, w.head = a.Sequence, head
	w.shiftHistory.observe(a, head)
	// Older entries remain in the local journal. Only the latest 256 are
	// returned to the UI. No original bytes or credentials enter this list.
	if len(w.audit) >= 256 {
		w.audit = append([]activity(nil), w.audit[len(w.audit)-255:]...)
	}
	w.audit = append(w.audit, a)
}

// commit runs with s.mu held. Neither raw reports, operator history nor the
// derived case list become visible until the entire transaction succeeds.
func (s *session) commit(next snapshot, record change) error {
	if s.db != nil {
		if err := s.db.Update(func(tx *bolt.Tx) error { return s.writeChange(tx, &next, record) }); err != nil {
			return errors.New("local write failed, workspace unchanged")
		}
	} else if err := s.writeChange(nil, &next, record); err != nil {
		return err
	}
	s.current = next
	return nil
}

// writeChange stages the case mutation in the caller's transaction. A queue
// round and its case evidence must never be committed independently.
func (s *session) writeChange(tx *bolt.Tx, next *snapshot, record change) error {
	if !s.inScope(*next) {
		return errors.New("report outside the configured workspace scope")
	}
	record.Sequence, record.Previous = s.current.sequence+1, s.current.head
	for i := len(s.current.Artifacts) + 1; i <= len(next.Artifacts); i++ {
		a := next.Artifacts["r"+strconv.Itoa(i)]
		record.Files = append(record.Files, fileRecord{a.ID, a.Filename, evidence.HashBytes(a.Raw)})
	}
	record.Added = len(record.Files)
	next.recordChanges(s.current, &record)
	if record.Added > 0 && len(s.current.inbox.delivery) > 0 {
		s.access.deliveryAuthority().renewedActions(s.current, *next, &record)
	}
	if err := next.drafts.apply(record); err != nil {
		return err
	}
	if err := next.inbox.apply(record, false); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	head := evidence.HashBytes(data)
	if tx != nil {
		for _, ref := range record.Files {
			if err := tx.Bucket(originals).Put([]byte(ref.ID), next.Artifacts[ref.ID].Raw); err != nil {
				return err
			}
		}
		if err := persistAnalysis(tx, *next, record.Analysis); err != nil {
			return err
		}
		key := binary.BigEndian.AppendUint64(nil, record.Sequence)
		if err := tx.Bucket(journal).Put(key, data); err != nil {
			return err
		}
	}
	// The disk writes above are still staged in the caller's transaction.
	// A changed lease aborts them together with any staged dispatch update.
	if !s.canPublish(record) || len(record.ActionUpdates) > 0 && !s.access.deliveryAuthority().updatesCurrent(*next, record.ActionUpdates) {
		return errAccessChanged
	}
	if tx != nil {
		if err := putHeader(tx, s.access.workspaceHeader(head, record.Sequence)); err != nil {
			return err
		}
	}
	next.caseExercise.observe(record)
	next.recordActivity(record.activity, head)
	return nil
}

func (s *session) auditRead(p principal, action, id string) error {
	if !s.interactive {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commit(s.current, logChange(p, action, "", id))
}
