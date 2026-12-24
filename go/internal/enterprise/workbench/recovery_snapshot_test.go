package workbench

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRecoveryIsolatesDamagedPhysicalSource(t *testing.T) {
	f := recoveryWorkspace(t)
	original := loadRecoveryBytes(t, f.source, localJournalFile)
	order := binary.NativeEndian
	pageSize := int(order.Uint32(original[24:28]))
	active := 0
	if order.Uint64(original[64:72]) < order.Uint64(original[pageSize+64:pageSize+72]) {
		active = pageSize
	}
	root := int(order.Uint64(original[active+32:active+40])) * pageSize
	for name, edit := range map[string]func([]byte) []byte{
		"truncated":                func(b []byte) []byte { return b[:len(b)/3] },
		"damaged current metadata": func(b []byte) []byte { b[active+72] ^= 1; return b },
		"damaged older metadata":   func(b []byte) []byte { b[pageSize-active+72] ^= 1; return b },
		"invalid active tree":      func(b []byte) []byte { b[root+8] = 0; return b },
		"unrelated file":           func(b []byte) []byte { return []byte("cannot open as a database") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			copy := edit(bytes.Clone(original))
			if err := os.WriteFile(filepath.Join(dir, localJournalFile), copy, 0600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(f.root, "new")
			rejectRecovery(t, f.args("backup", dir, target, ""), target)
			if !bytes.Equal(copy, loadRecoveryBytes(t, dir, localJournalFile)) {
				t.Fatal("rewrote a damaged source")
			}
		})
	}
	if !bytes.Equal(original, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("original modified")
	}
}

func TestRecoveryDoesNotPublishInconsistentNativeJournal(t *testing.T) {
	f := recoveryWorkspace(t)
	original := loadRecoveryBytes(t, f.source, localJournalFile)
	for name, edit := range map[string]func(*bolt.Tx) error{
		"missing original": func(tx *bolt.Tx) error { return tx.Bucket(originals).Delete([]byte("r1")) },
		"journal gap": func(tx *bolt.Tx) error {
			k, _ := tx.Bucket(journal).Cursor().First()
			return tx.Bucket(journal).Delete(k)
		},
		"hidden bucket": func(tx *bolt.Tx) error { _, err := tx.CreateBucket([]byte("unregistered")); return err },
		"nested bucket": func(tx *bolt.Tx) error {
			_, err := tx.Bucket(metadata).CreateBucket([]byte("unregistered"))
			return err
		},
		"unbound metadata": func(tx *bolt.Tx) error { return tx.Bucket(metadata).Put([]byte("policy"), []byte("forbidden-value")) },
		"extra analysis":   func(tx *bolt.Tx) error { return tx.Bucket(analysisBucket).Put([]byte("unsigned"), []byte("{}")) },
		"lost dispatch":    func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte(dispatchMeta)) },
		"live token": func(tx *bolt.Tx) error {
			return tx.Bucket([]byte(dispatchRequests)).Put([]byte(f.tokens["admin"]), []byte(evidence.HashBytes(nil)))
		},
		"policy digest": func(tx *bolt.Tx) error {
			return tx.Bucket([]byte(dispatchRequests)).Put([]byte("leaked"), []byte(evidence.HashBytes([]byte(f.tokens["viewer"]))))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, localJournalFile)
			if err := os.WriteFile(file, original, 0600); err != nil {
				t.Fatal(err)
			}
			db, err := bolt.Open(file, 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = db.Update(edit)
			if closeErr := db.Close(); err != nil || closeErr != nil {
				t.Fatalf("fixture edit %v close %v", err, closeErr)
			}
			copy := loadRecoveryBytes(t, dir, localJournalFile)
			target := filepath.Join(f.root, "new")
			rejectRecovery(t, f.args("backup", dir, target, ""), target)
			if !bytes.Equal(copy, loadRecoveryBytes(t, dir, localJournalFile)) {
				t.Fatal("mutated source")
			}
		})
	}
}

func malformedSnapshot(t *testing.T, raw []byte, scope boundary, bucket string, mutate func(*recoveryBlock)) []byte {
	t.Helper()
	blocks, err := decodeSnapshot(bytes.Clone(raw), scope)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	out := []byte(recoveryMagic)
	for _, block := range blocks {
		if string(block.name) == bucket {
			found = true
			mutate(&block)
		}
		out, _ = appendFrame(out, block.name, maxRecoveryKey)
		out = binary.BigEndian.AppendUint32(out, uint32(len(block.rows)))
		for _, row := range block.rows {
			out, _ = appendFrame(out, row.key, maxRecoveryKey)
			out, _ = appendFrame(out, row.value, maxRecoveryBytes)
		}
	}
	if !found || bytes.Equal(out, raw) {
		t.Fatal("mutation had no effect")
	}
	return out
}

func TestRecoveryVerifiesLogicalSnapshotBeyondExpectedDigest(t *testing.T) {
	f := recoveryWorkspace(t)
	backup := filepath.Join(f.root, "backup")
	r := mustRecover(t, f.args("backup", f.source, backup, ""))
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	for _, tc := range []struct {
		name, bucket string
		mutate       func(*recoveryBlock)
	}{
		{"missing original", string(originals), func(b *recoveryBlock) { b.rows = b.rows[1:] }},
		{"extra original", string(originals), func(b *recoveryBlock) { b.rows = append(b.rows, recoveryRow{[]byte("unbound"), []byte("{}")}) }},
		{"changed original", string(originals), func(b *recoveryBlock) { b.rows[0].value[0] ^= 1 }},
		{"order", string(journal), func(b *recoveryBlock) { slices.Reverse(b.rows) }},
		{"repeated sequence", string(journal), func(b *recoveryBlock) { b.rows[1].key = b.rows[0].key }},
		{"broken chain", string(journal), func(b *recoveryBlock) {
			b.rows[0].value = bytes.Replace(b.rows[0].value, []byte("local-operator"), []byte("other-operator"), 1)
		}},
		{"unknown field", string(metadata), func(b *recoveryBlock) {
			b.rows[0].value = bytes.Replace(b.rows[0].value, []byte("{"), []byte(`{"credential":"forbidden-value",`), 1)
		}},
		{"unsupported version", string(metadata), func(b *recoveryBlock) {
			b.rows[0].value = bytes.Replace(b.rows[0].value, []byte(storeSchema), []byte("future"), 1)
		}},
		{"unknown path", string(metadata), func(b *recoveryBlock) { b.name = []byte("../access.json") }},
		{"lost analysis", string(analysisBucket), func(b *recoveryBlock) { b.rows = nil }},
		{"changed queue", dispatchMeta, func(b *recoveryBlock) { b.rows[2].value[0] ^= 1 }},
		{"missing queue events", dispatchEvents, func(b *recoveryBlock) { b.rows = b.rows[:1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			corrupt := malformedSnapshot(t, raw, r.Scope, tc.bucket, tc.mutate)
			bad, target := t.TempDir(), filepath.Join(f.root, "new")
			if err := os.WriteFile(filepath.Join(bad, recoveryFile), corrupt, 0600); err != nil {
				t.Fatal(err)
			}
			rejectRecovery(t, f.args("restore", bad, target, r.Digest), target)
			// Even when the operator supplied the altered file's own digest,
			// structural, chain, scope and native replay checks must still fail.
			rejectRecovery(t, f.args("restore", bad, target, evidence.HashBytes(corrupt)), target)
			if !bytes.Equal(corrupt, loadRecoveryBytes(t, bad, recoveryFile)) {
				t.Fatal("changed failed restore input")
			}
		})
	}
	if err := os.WriteFile(filepath.Join(backup, "unexpected"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.root, "empty")
	rejectRecovery(t, f.args("restore", backup, target, r.Digest), target)
	if !bytes.Equal(raw, loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("changed original snapshot")
	}
}

func TestRecoveryFrameLimits(t *testing.T) {
	scope := boundary{"example-enterprise", "eu-demo", "prod-sim"}
	badLength := binary.BigEndian.AppendUint32([]byte(recoveryMagic), 0xffffffff)
	tooMany, _ := appendFrame([]byte(recoveryMagic), journal, maxRecoveryKey)
	tooMany = binary.BigEndian.AppendUint32(tooMany, maxRecoveryEntries+1)
	for _, input := range [][]byte{nil, []byte(recoveryMagic), badLength, tooMany, []byte("catchclaw.workbench-snapshot/v2\n")} {
		if _, err := decodeSnapshot(input, scope); err == nil {
			t.Fatal("accepted malformed length or envelope")
		}
	}
	if _, err := appendFrame(nil, make([]byte, maxRecoveryKey+1), maxRecoveryKey); err == nil {
		t.Fatal("allowed an oversized key")
	}
}

func TestRecoveryNoDispatchForDifferentScope(t *testing.T) {
	f := recoveryWorkspace(t)
	alterRecoveryPolicy(t, f, func(p *accessPolicy) { p.Scope.TenantID = "demo-eu" })
	source := t.TempDir()
	s, err := newSession(source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if s.checks != nil {
		t.Fatal("unexpected scheduler in alternate scope")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	target, backup := filepath.Join(f.root, "alternate-restored"), filepath.Join(f.root, "alternate-backup")
	r := mustRecover(t, flagRecovery(f.args("backup", source, backup, ""), "--tenant", "demo-eu"))
	restored := mustRecover(t, flagRecovery(f.args("restore", backup, target, r.Digest), "--tenant", "demo-eu"))
	if restored.DispatchEvents != 0 || restored.Sequence != 0 || restored.Cases != 0 || restored.Scope.TenantID != "demo-eu" {
		t.Fatal("invented history or restored a scheduler")
	}
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	if bytes.Contains(raw, []byte(dispatchMeta)) || json.Valid(raw) {
		t.Fatal("unexpected sidecar data")
	}
}
