package workbench

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestAuditExportResumeFromVerifiedBackup(t *testing.T) {
	source := recoveryWorkspace(t)
	f := &auditFixture{dir: source.source, policy: source.policy, tokens: source.tokens}
	f.open(t)
	defer func() {
		if f.s != nil {
			if err := f.s.close(); err != nil {
				t.Error(err)
			}
		}
	}()
	before := f.status(t)
	raw := f.call(t, "page", before.Revision, nil, 200)
	f.private(t, raw)
	receipt, err := AuditReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "failed", f.status(t).Revision, nil, 200)
	failed := f.status(t)
	if failed.State != "failed" || failed.Count != source.original.sequence {
		t.Fatal("fixture not pending recovery")
	}
	if err = f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
	backup, clone := filepath.Join(source.root, "snapshot"), filepath.Join(source.root, "restored")
	saved := mustRecover(t, source.args("backup", source.source, backup, ""))
	loaded := mustRecover(t, source.args("restore", backup, clone, saved.Digest))
	if saved.Sequence != source.original.sequence+2 || saved.Head != loaded.Head || saved.Digest != loaded.Digest {
		t.Fatal("backup changed journal history")
	}
	f.dir = clone
	f.open(t)
	if f.status(t) != failed {
		t.Fatal("recovery changed the pending source or revision")
	}
	retry := f.call(t, "page", failed.Revision, nil, 200)
	if !bytes.Equal(raw, retry) {
		t.Fatal("verification backup rewrote page")
	}
	f.call(t, "receipt", f.status(t).Revision, receipt, 200)
	end := f.status(t)
	if end.HasMore || end.Through != before.HighWater || end.State != "acknowledged" || end.SourceID != failed.SourceID {
		t.Fatal("receipt lost continuity after restore")
	}
}

func TestAuditExportRefusesDamagedHistory(t *testing.T) {
	for _, name := range []string{"gap", "changed", "order", "header", "foreign scope", "unknown action", "out-of-order ack", "wrong batch", "wrong receipt", "control with non-admin"} {
		t.Run(name, func(t *testing.T) {
			f := auditWorkspace(t)
			f.seed(t, 2)
			initial := f.status(t)
			switch name {
			case "unknown action", "out-of-order ack", "wrong batch", "wrong receipt", "control with non-admin":
				action, role := auditAcknowledged, "admin"
				switch name {
				case "unknown action":
					action = "future-activity"
				case "wrong receipt", "wrong batch":
					f.call(t, "page", initial.Revision, nil, 200)
					if name == "wrong batch" {
						action = auditFailed
					}
				case "control with non-admin":
					action, role = auditPending, "operator"
				}
				p := leasedActor(t, f.s, f.tokens[role])
				f.s.mu.Lock()
				err := f.s.commit(f.s.current, logChange(p, action, "", evidence.HashBytes([]byte("foreign"))))
				f.s.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			default:
				err := f.s.db.Update(func(tx *bolt.Tx) error {
					b := tx.Bucket(journal)
					k1, k2 := binary.BigEndian.AppendUint64(nil, 1), binary.BigEndian.AppendUint64(nil, 2)
					switch name {
					case "gap":
						return b.Delete(k1)
					case "changed":
						return b.Put(k1, append(bytes.Clone(b.Get(k1)), ' '))
					case "order":
						one, two := bytes.Clone(b.Get(k1)), bytes.Clone(b.Get(k2))
						if err := b.Put(k2, one); err != nil {
							return err
						}
						return b.Put(k1, two)
					default:
						var h workspaceHeader
						if err := json.Unmarshal(tx.Bucket(metadata).Get([]byte("format")), &h); err != nil {
							return err
						}
						if name == "header" {
							h.Sequence++
						} else {
							h.Scope.Region = "other"
						}
						return putHeader(tx, h)
					}
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			head := f.s.read().head
			res := f.call(t, "", "", nil, 500)
			f.private(t, res)
			if f.s.read().head != head {
				t.Fatal("changed damaged workspace")
			}
		})
	}
}
