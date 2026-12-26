package workbench

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// A malformed mmap or a check on a damaged bbolt page can terminate the
// process, including inside Tx.Check's own goroutine. Only this fixed child
// opens the existing DB. A snapshot supplied to restore is never mmap'd.
const recoveryWorker = "--read-closed-source"

type recoveryPipe struct{ data []byte }

func (p *recoveryPipe) Write(b []byte) (int, error) {
	if len(b) > maxRecoveryBytes-len(p.data) {
		return 0, errRecoveryInvalid
	}
	p.data = append(p.data, b...)
	return len(b), nil
}

func isolatedSnapshot(s recoverySource) ([]byte, error) {
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) {
		return nil, errRecoveryInvalid
	}
	cfg, err := json.Marshal(s)
	if err != nil || len(cfg) > 16384 {
		return nil, errRecoveryInput
	}
	args := []string{"--recovery", recoveryWorker}
	if len(os.Args) >= 3 && os.Args[1] == "risk" && os.Args[2] == "workbench" {
		args = []string{"risk", "workbench", "--recovery", recoveryWorker}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	// No inherited secrets, shell, alternate program path or user-defined args.
	cmd.Env = []string{"CATCHCLAW_RECOVERY_READER=v1", "GOTRACEBACK=none", "GOMEMLIMIT=192MiB", "GOMAXPROCS=2"}
	data := &recoveryPipe{}
	cmd.Stdin, cmd.Stdout = bytes.NewReader(cfg), data
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return nil, errRecoveryInvalid
	}
	return data.data, nil
}

func recoveryPipeOnly(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeNamedPipe != 0
}

func runRecoveryReader(in io.Reader, out io.Writer) error {
	if os.Getenv("CATCHCLAW_RECOVERY_READER") != "v1" || !recoveryPipeOnly(in) || !recoveryPipeOnly(out) {
		return errRecoveryInput
	}
	raw, err := io.ReadAll(io.LimitReader(in, 16385))
	var source recoverySource
	if err != nil || len(raw) > 16384 || ingest.DecodeDocument(raw, &source) != nil || !filepath.IsAbs(source.Source) || !filepath.IsAbs(source.Access) || !filepath.IsAbs(source.TokenFile) {
		return errRecoveryInput
	}
	guard, err := source.authorize()
	if err != nil {
		return err
	}
	data, err := source.closedSnapshot()
	if err != nil || guard.containsSecrets(data) || !guard.current() {
		return errRecoveryInvalid
	}
	_, err = out.Write(data)
	return err
}

func (s recoverySource) closedSnapshot() ([]byte, error) {
	policy, err := readPolicy(s.Access)
	if err != nil || policy.Scope != s.Scope {
		return nil, errRecoveryAccess
	}
	access, err := openAccess(s.Access, policy)
	if err != nil {
		return nil, errRecoveryAccess
	}
	info, err := s.sourceInfo(localJournalFile)
	if err != nil {
		return nil, err
	}
	var file *os.File
	db, err := bolt.Open(filepath.Join(s.Source, localJournalFile), 0600, &bolt.Options{
		ReadOnly: true, Timeout: 250 * time.Millisecond,
		OpenFile: func(name string, _ int, _ os.FileMode) (*os.File, error) {
			f, err := openRecoverySource(name)
			if err != nil {
				return nil, err
			}
			opened, err := f.Stat()
			if err != nil || !sameRecoveryFile(info, opened) || !validRecoveryHeaders(f, opened.Size()) {
				_ = f.Close()
				return nil, errRecoveryInvalid
			}
			file = f
			return f, nil
		},
	})
	if err != nil {
		return nil, errRecoveryInvalid
	}
	// On Unix the read-only bbolt open converts our exclusive flock to
	// shared. Upgrade again without waiting, then recheck the locked object.
	var data []byte
	if err = lockRecoverySource(file); err == nil && validRecoveryHeaders(file, info.Size()) {
		err = db.View(func(tx *bolt.Tx) error {
			meta := tx.Bucket(metadata)
			var h workspaceHeader
			if meta == nil || !recoveryRecord(meta.Get([]byte("format")), &h) || !h.matchesIdentity(access) || h.Scope != s.Scope {
				return errRecoveryInvalid
			}
			valid := true
			for range tx.Check() {
				valid = false
			}
			if !valid {
				return errRecoveryInvalid
			}
			var err error
			data, err = encodeSnapshot(tx)
			if err != nil {
				return err
			}
			if _, err := decodeSnapshot(data, s.Scope); err != nil {
				return err
			}
			// Check policy scope and reconstruct original projections even if a
			// local caller tried to invoke the private pipe endpoint directly.
			ws := session{current: indexWorkspace(Workspace{Mode: "synthetic"}, nil), access: access}
			return ws.restore(tx)
		})
	}
	if errors.Join(err, db.Close()) != nil || len(data) == 0 {
		return nil, errRecoveryInvalid
	}
	return data, nil
}

// bbolt v1.4.3 format 2 may recover by choosing an older intact meta page.
// A drill must not silently back up that older transaction. Check both fixed
// headers and the live freelist count before invoking bbolt's native checker.
// All tree traversal, liveness and record enumeration remain with bbolt.
func validRecoveryHeaders(f *os.File, size int64) bool {
	var page [80]byte
	var offset int64
	var high, free, txn uint64
	order := binary.NativeEndian
	for i := range uint64(2) {
		if _, err := f.ReadAt(page[:], int64(i)*offset); err != nil {
			return false
		}
		hash := fnv.New64a()
		_, _ = hash.Write(page[16:72])
		pageSize := int64(order.Uint32(page[24:28]))
		if pageSize < 1024 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || size%pageSize != 0 || i == 1 && pageSize != offset || order.Uint64(page[:8]) != i ||
			order.Uint16(page[8:10]) != 4 || order.Uint32(page[16:20]) != 0xED0CDAED || order.Uint32(page[20:24]) != 2 || hash.Sum64() != order.Uint64(page[72:80]) {
			return false
		}
		offset = pageSize
		root, freelist, n, tx := order.Uint64(page[32:40]), order.Uint64(page[48:56]), order.Uint64(page[56:64]), order.Uint64(page[64:72])
		if n < 4 || n > uint64(size/pageSize) || root < 2 || root >= n || freelist < 2 || freelist >= n || root == freelist || tx%2 != i || i == 1 && tx+1 != txn && txn+1 != tx {
			return false
		}
		if i == 0 || tx > txn {
			txn, free, high = tx, freelist, n
		}
	}
	if _, err := f.ReadAt(page[:24], int64(free)*offset); err != nil || order.Uint64(page[:8]) != free || order.Uint16(page[8:10]) != 16 {
		return false
	}
	pages := uint64(order.Uint32(page[12:16])) + 1
	count := uint64(order.Uint16(page[10:12]))
	if count == 65535 {
		count = order.Uint64(page[16:24])
		if count >= high {
			return false
		}
		count++
	}
	return free+pages <= high && count <= high && 16+8*count <= pages*uint64(offset)
}
