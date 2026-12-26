package workbench

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A snapshot is a bounded sequence of live key/value entries. Never copy a
// database image: unused pages can still contain discarded analysis inputs.
// Each bucket is a framed name, a big-endian row count, and framed key/value
// pairs in native cursor order. No part of an entry becomes a filesystem path.
const (
	recoveryMagic      = "catchclaw.workbench-snapshot/v1\n"
	maxRecoveryBytes   = 40 << 20
	maxRecoveryEntries = 8192
	maxRecoveryKey     = 512
	dispatchMeta       = "dispatch/v1"
	dispatchEvents     = "dispatch/events/v1"
	dispatchRequests   = "dispatch/requests/v1"
)

type recoveryRow struct{ key, value []byte }
type recoveryBlock struct {
	name []byte
	rows []recoveryRow
}

func appendFrame(out, data []byte, limit int) ([]byte, error) {
	if len(data) == 0 || len(data) > limit || len(out)+4+len(data) > maxRecoveryBytes {
		return nil, errRecoveryInvalid
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(out, data...), nil
}

func encodeSnapshot(tx *bolt.Tx) ([]byte, error) {
	out := []byte(recoveryMagic)
	total := 0
	err := tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		if b == nil || b.Sequence() != 0 || !recoveryBucket(name) {
			return errRecoveryInvalid
		}
		var err error
		out, err = appendFrame(out, name, maxRecoveryKey)
		if err != nil || len(out) > maxRecoveryBytes-4 {
			return errRecoveryInvalid
		}
		start := len(out)
		out = binary.BigEndian.AppendUint32(out, 0)
		count := uint32(0)
		if err := b.ForEach(func(key, value []byte) error {
			if total >= maxRecoveryEntries || value == nil {
				return errRecoveryInvalid
			}
			out, err = appendFrame(out, key, maxRecoveryKey)
			if err != nil {
				return err
			}
			out, err = appendFrame(out, value, ingest.MaxInputBytes)
			count++
			total++
			return err
		}); err != nil {
			return err
		}
		binary.BigEndian.PutUint32(out[start:], count)
		return nil
	})
	if err != nil {
		return nil, errRecoveryInvalid
	}
	return out, nil
}

func recoveryBucket(name []byte) bool {
	switch string(name) {
	case string(metadata), string(journal), string(originals), string(analysisBucket), dispatchMeta, dispatchEvents, dispatchRequests:
		return true
	}
	return false
}

type recoveryCursor []byte

func (r *recoveryCursor) count(limit int) int {
	if len(*r) < 4 {
		return -1
	}
	n := binary.BigEndian.Uint32(*r)
	*r = (*r)[4:]
	if uint64(n) > uint64(limit) {
		return -1
	}
	return int(n)
}

func (r *recoveryCursor) frame(limit int) []byte {
	n := r.count(limit)
	if n <= 0 || n > len(*r) {
		return nil
	}
	data := (*r)[:n:n]
	*r = (*r)[n:]
	return data
}

func decodeSnapshot(raw []byte, scope boundary) ([]recoveryBlock, error) {
	if !scope.valid() || len(raw) > maxRecoveryBytes || !bytes.HasPrefix(raw, []byte(recoveryMagic)) {
		return nil, errRecoveryInvalid
	}
	data := recoveryCursor(raw[len(recoveryMagic):])
	var entries []recoveryBlock
	var previous []byte
	seen := map[string]bool{}
	remaining := maxRecoveryEntries
	for len(data) > 0 {
		name := data.frame(maxRecoveryKey)
		n := data.count(remaining)
		if n < 0 || bytes.Compare(previous, name) >= 0 || !recoveryBucket(name) {
			return nil, errRecoveryInvalid
		}
		previous = name
		seen[string(name)] = true
		remaining -= n
		block := recoveryBlock{name: name}
		var prior []byte
		for range n {
			key, value := data.frame(maxRecoveryKey), data.frame(ingest.MaxInputBytes)
			if bytes.Compare(prior, key) >= 0 || len(value) == 0 {
				return nil, errRecoveryInvalid
			}
			prior = key
			block.rows = append(block.rows, recoveryRow{key, value})
		}
		if !block.valid(scope) {
			return nil, errRecoveryInvalid
		}
		entries = append(entries, block)
	}
	expectedDispatch := scope.includes("example-enterprise", "eu-demo", "prod-sim")
	if !seen[string(metadata)] || !seen[string(originals)] || !seen[string(journal)] || seen[dispatchMeta] != expectedDispatch ||
		seen[dispatchEvents] != expectedDispatch || seen[dispatchRequests] != expectedDispatch {
		return nil, errRecoveryInvalid
	}
	return entries, nil
}

// Preserve all committed journal history, but refuse additional unmodelled
// data, hidden buckets, invalidated grants and schedules due to run on reopen.
func (b recoveryBlock) valid(scope boundary) bool {
	switch string(b.name) {
	case string(metadata):
		var h workspaceHeader
		return len(b.rows) == 1 && string(b.rows[0].key) == "format" && recoveryRecord(b.rows[0].value, &h) && h.validSchema() && h.Scope == scope
	case string(originals):
		return len(b.rows) <= maxReports
	case string(analysisBucket):
		for _, row := range b.rows {
			mod, ok := modules[string(row.key)]
			if !ok || mod.transient {
				return false
			}
		}
	case string(journal):
		for _, row := range b.rows {
			var record change
			if len(row.key) != 8 || !recoveryRecord(row.value, &record) {
				return false
			}
		}
	case dispatchRequests:
		for _, row := range b.rows {
			if !ingest.EvidenceReference(string(row.key)) || !evidence.IsHash(string(row.value)) {
				return false
			}
		}
	case dispatchEvents:
		for _, row := range b.rows {
			var event dispatch.Event
			if len(row.key) != 8 || !recoveryRecord(row.value, &event) {
				return false
			}
		}
	case dispatchMeta:
		if len(b.rows) != 3 || string(b.rows[0].key) != "digest" || string(b.rows[1].key) != "identity" || string(b.rows[2].key) != "state" || string(b.rows[0].value) != evidence.HashBytes(b.rows[2].value) {
			return false
		}
		// Pin the v1 persisted envelope. Unknown fields cannot hitch a ride
		// even if both the snapshot digest and journal were replaced.
		var view struct {
			dispatch.Snapshot
			Sequence  uint64                      `json:"sequence"`
			Window    string                      `json:"window"`
			ChangeKey string                      `json:"change_key"`
			Submitted map[string]dispatch.Receipt `json:"submitted"`
			RunHashes map[string]string           `json:"run_hashes"`
		}
		return recoveryRecord(b.rows[2].value, &view) && view.Schema == dispatch.Schema && view.Mode == "synthetic" && !view.Enabled && view.NextAt.IsZero() && view.Authorized && scope.includes(view.Scope.TenantID, view.Scope.Region, view.Scope.Environment)
	default:
		return false
	}
	return true
}

func recoveryRecord(raw []byte, v any) bool {
	if json.Unmarshal(raw, v) != nil {
		return false
	}
	canonical, err := json.Marshal(v)
	return err == nil && bytes.Equal(raw, canonical)
}

func materializeSnapshot(stage string, blocks []recoveryBlock) error {
	db, err := bolt.Open(filepath.Join(stage, localJournalFile), 0600, &bolt.Options{
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			return os.OpenFile(name, flags|os.O_EXCL, mode)
		},
	})
	if err != nil {
		return errRecoveryWrite
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, block := range blocks {
			b, err := tx.CreateBucket(block.name)
			if err != nil {
				return err
			}
			for _, row := range block.rows {
				if err := b.Put(row.key, row.value); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return errors.Join(err, db.Close())
}

// newSession validates the hash chain, original report digests and scope,
// recomputes supported projections, and checks the dispatch binding. No web
// server, timer, dispatch action, or workbench mutation is invoked here.
func verifyRecovery(stage string, guard recoveryGuard, blocks []recoveryBlock, raw []byte, restore bool) (recoveryReport, []byte, error) {
	var result recoveryReport
	if err := materializeSnapshot(stage, blocks); err != nil {
		return result, nil, err
	}
	s, err := newSession(stage, guard.source.Access)
	if err != nil {
		return result, nil, errRecoveryInvalid
	}
	state := s.current
	if s.access.scope != guard.source.Scope || state.Mode != "synthetic" || s.checkState.Enabled || s.checks != nil && !s.checkState.Authorized ||
		(s.access.directory != nil) != (guard.realm != "") || s.access.directory != nil &&
		(s.access.directory.Realm() != guard.realm || s.access.directory.Version() != guard.directory) {
		_ = s.close()
		return result, nil, errRecoveryInvalid
	}
	published := raw
	var advance bool
	err = s.db.View(func(tx *bolt.Tx) error {
		var ledger auditLedger
		if err := ledger.restore(context.Background(), tx, s.access, state); err != nil {
			return errRecoveryInvalid
		}
		if err := guard.designation.captureAudit(ledger); err != nil {
			return err
		}
		if guard.preview != nil {
			guard.preview.capture(s, ledger)
		}
		actual, err := encodeSnapshot(tx)
		if err != nil || !bytes.Equal(raw, actual) {
			return errRecoveryInvalid
		}
		if s.access.directory != nil {
			var h workspaceHeader
			if !recoveryRecord(tx.Bucket(metadata).Get([]byte("format")), &h) || h.Directory == nil {
				return errRecoveryInvalid
			}
			advance = *h.Directory != guard.directory
		}
		return nil
	})
	if err == nil && (advance || restore && s.access.ownerRealm != "") {
		published, err = pinRecoveryHeader(s, blocks)
	}
	if err == nil && guard.preview != nil {
		guard.preview.after = guard.preview.ownerTimer(s)
		if guard.designation.request.TicketQueue != "" {
			guard.preview.delivery = registerDelivery(s, guard)
		}
	}
	if errors.Join(err, s.close()) != nil {
		return result, nil, errRecoveryInvalid
	}
	result.DirectoryGeneration = guard.directory.Generation
	result.Head, result.Sequence = state.head, state.sequence
	result.Cases, result.Analyses, result.Originals = len(state.Cases), len(state.analyses), len(state.Artifacts)
	for _, block := range blocks {
		if string(block.name) == dispatchEvents {
			result.DispatchEvents = len(block.rows)
		}
	}
	return result, published, nil
}

// A restore can be the first operation to observe a withdrawal. Do not
// leave the new copy dependent on a later HTTP request to remember it.
// The source was already verified byte for byte. A restored owner exercise
// keeps historical receipts but needs a fresh local assignment. Only the
// header may change, never a previously recorded event or original.
func pinRecoveryHeader(s *session, source []recoveryBlock) ([]byte, error) {
	if s.access.ownerRealm != "" {
		s.access.setOwnerEpoch(newOwnerRef())
		if err := s.db.Update(func(tx *bolt.Tx) error {
			return putHeader(tx, s.access.workspaceHeader(s.current.head, s.current.sequence))
		}); err != nil {
			return nil, errRecoveryInvalid
		}
	} else if !s.pinIdentity() {
		return nil, errRecoveryInvalid
	}
	var published []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		header, err := json.Marshal(s.access.workspaceHeader(s.current.head, s.current.sequence))
		if err != nil || !bytes.Equal(tx.Bucket(metadata).Get([]byte("format")), header) {
			return errRecoveryInvalid
		}
		for _, block := range source {
			if bytes.Equal(block.name, metadata) {
				continue
			}
			b := tx.Bucket(block.name)
			if b == nil || b.Stats().KeyN != len(block.rows) {
				return errRecoveryInvalid
			}
			for _, row := range block.rows {
				if !bytes.Equal(b.Get(row.key), row.value) {
					return errRecoveryInvalid
				}
			}
		}
		published, err = encodeSnapshot(tx)
		return err
	})
	return published, err
}
