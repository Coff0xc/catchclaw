package workbench

import (
	"encoding/json"
	"net/http"
	"sync"
)

// One immutable array per imported index. Never retain the caller, grants,
// task state, assignments, notices, assignees, delivery or response body.
type summaryEncoding struct {
	once sync.Once
	rows []byte
}

const maxSummaryJSON = 1 << 20

func (e *summaryEncoding) write(res http.ResponseWriter, view workspaceView) {
	// Keep the home page on its original single-write path. Its substantial
	// per-reader tail erased most savings and increased captured allocations.
	if view.Overview != nil {
		writeJSON(res, view)
		return
	}
	if e != nil {
		e.once.Do(func() {
			raw, err := json.Marshal(view.Cases)
			if err == nil && len(raw) <= maxSummaryJSON {
				e.rows = raw
			}
		})
	}
	if e == nil || e.rows == nil {
		writeJSON(res, view)
		return
	}

	// Rebuild the two per-request sections before committing any bytes.
	// Both use the same field definitions and JSON escaping as workspaceView.
	// The guarded writer still rechecks the lease on the first write.
	prefix, err := json.Marshal(view.workspaceIdentity)
	if err != nil {
		writeJSON(res, view)
		return
	}
	suffix, err := json.Marshal(view.workspaceActivity)
	if err != nil {
		writeJSON(res, view)
		return
	}
	prefix = append(prefix[:len(prefix)-1], `,"cases":`...)
	if len(suffix) == 2 {
		suffix = suffix[1:]
	} else {
		suffix[0] = ','
	}
	suffix = append(suffix, '\n')
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	for _, chunk := range [][]byte{prefix, e.rows, suffix} {
		if n, err := res.Write(chunk); err != nil || n != len(chunk) {
			return
		}
	}
}
