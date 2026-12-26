package ticket

import (
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// WorkspaceQueue pins a host-selected exercise only. The browser cannot
// choose any path or supply originals, approvals, a clock or a receipt.
// No database handle survives registration or a single comparison.
type WorkspaceQueue struct {
	dir       string
	files     [3]os.FileInfo
	instance  string
	directory Directory
	reference WorkspaceHandoff
	digest    string
	original  QueueInput
}

// OpenWorkspaceQueue registers independently replayed, built-in evidence.
// On failure the caller can keep the workspace live with a zero-value reader,
// which always reports unavailable and never registers a later replacement.
func OpenWorkspaceQueue(dir string, exchange []byte, report Report) (*WorkspaceQueue, error) {
	if dir == "" {
		return nil, errQueueState
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, errQueueState
	}
	reader := &WorkspaceQueue{dir: root}
	s, _, err := reader.readPair(true)
	if err != nil {
		return nil, err
	}
	input, err := PrepareInput(exchange, report, s.Directory)
	if err != nil {
		return nil, err
	}
	ref, digest, err := s.workspaceHandoff(exchange, input)
	if err != nil {
		return nil, err
	}
	reader.instance, reader.directory = s.Instance, s.Directory
	reader.reference, reader.digest, reader.original = *ref, digest, input
	return reader, nil
}

// Reference binds an HTTP comparison to this local registration. Its value
// never grants read access or selects the current actor.
func (w *WorkspaceQueue) Reference() string { return w.digest }

func (w *WorkspaceQueue) readPair(register bool) (queueData, receiverData, error) {
	if w == nil || w.dir == "" {
		return queueData{}, receiverData{}, errQueueState
	}
	paths := [3]string{w.dir, filepath.Join(w.dir, "outbox.db"), filepath.Join(w.dir, "receiver.db")}
	var files [3]os.FileInfo
	for i, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || i == 0 && !info.IsDir() ||
			i != 0 && (!info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 64<<20) ||
			!register && !os.SameFile(w.files[i], info) {
			return queueData{}, receiverData{}, errQueueState
		}
		files[i] = info
	}
	if os.SameFile(files[1], files[2]) {
		return queueData{}, receiverData{}, errQueueState
	}
	// Keep both shared locks for the same bounded read. Even a stale name
	// cannot cause the library to create, initialize or repair either file.
	local, err := readOnlyStore(paths[1], files[1])
	if err != nil {
		return queueData{}, receiverData{}, errQueueState
	}
	defer local.Close()
	receiver, err := readOnlyStore(paths[2], files[2])
	if err != nil {
		return queueData{}, receiverData{}, errQueueState
	}
	defer receiver.Close()
	q := Queue{local: local, receiver: receiver}
	s, r, err := q.load()
	if err != nil || !register && (s.Instance != w.instance || !s.Directory.matches(w.directory)) {
		return queueData{}, receiverData{}, errQueueState
	}
	for i, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(files[i], info) {
			return queueData{}, receiverData{}, errQueueState
		}
	}
	if register {
		w.files = files
	}
	return s, r, nil
}

func readOnlyStore(path string, info os.FileInfo) (*bolt.DB, error) {
	return bolt.Open(path, 0600, &bolt.Options{
		ReadOnly: true, Timeout: 200 * time.Millisecond,
		OpenFile: func(name string, _ int, _ os.FileMode) (*os.File, error) {
			f, err := os.Open(name)
			if err != nil {
				return nil, errQueueState
			}
			opened, err := f.Stat()
			if err != nil || !os.SameFile(info, opened) || info.Size() != opened.Size() {
				_ = f.Close()
				return nil, errQueueState
			}
			return f, nil
		},
	})
}
