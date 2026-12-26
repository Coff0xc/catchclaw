package changeimpact

import (
	_ "embed"
	"encoding/json"
	"slices"
	"time"
)

// Reviewed separately from indexing and traversal. Compare the normalized
// primary input, including both clocks and authority history. Deliberately
// exclude the optional index, so corruption cannot change the denominator.
//
//go:embed labels.json
var frozen []byte

type expectations struct {
	At       time.Time `json:"at"`
	Tasks    []string  `json:"tasks"`
	Critical []string  `json:"critical"`
	Cases    []struct {
		ID            string    `json:"id"`
		KnownAt       time.Time `json:"known_at"`
		PrimaryDigest string    `json:"primary_digest"`
		Affected      []string  `json:"affected"`
		Unauthorized  []string  `json:"unauthorized"`
	} `json:"cases"`
}

func attachLabels(r *Report, tasks map[string]*Task) {
	var labels expectations
	if json.Unmarshal(frozen, &labels) == nil && r.At.Equal(labels.At) && len(tasks) == len(labels.Tasks) {
		for _, l := range labels.Cases {
			if l.PrimaryDigest != r.PrimaryDigest || !r.KnownAt.Equal(l.KnownAt) {
				continue
			}
			for _, id := range labels.Tasks {
				if tasks[id] == nil {
					return
				}
			}
			r.OracleID = l.ID
			for id, t := range tasks {
				expected := slices.Contains(l.Affected, id)
				critical := slices.Contains(labels.Critical, id)
				authorized := !slices.Contains(l.Unauthorized, id)
				t.Expected, t.Critical, t.ExpectedAuthorized = &expected, &critical, &authorized
			}
			return
		}
	}
}
