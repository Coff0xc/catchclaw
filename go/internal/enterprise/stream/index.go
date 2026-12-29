package stream

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type runKey [sha256.Size]byte
type factKey [sha256.Size + 8]byte
type relationKey [sha256.Size]byte

func relation(kind byte, id string) relationKey {
	var short [256]byte
	if len(id) < len(short) {
		short[0] = kind
		copy(short[1:], id)
		return sha256.Sum256(short[:len(id)+1])
	}
	return sha256.Sum256(append([]byte{kind}, id...))
}

func sortableTime(at time.Time) [12]byte {
	var key [12]byte
	binary.BigEndian.PutUint64(key[:8], uint64(at.Unix())^uint64(1<<63))
	binary.BigEndian.PutUint32(key[8:], uint32(at.Nanosecond()))
	return key
}

func availableAt(run ingest.SourceRun) time.Time {
	if run.EndedAt != nil {
		return *run.EndedAt
	}
	if run.StartedAt != nil {
		return *run.StartedAt
	}
	return time.Time{}
}

// Index every exact identity used by the evaluator. A correlation hint only
// retrieves possible evidence. Attribution remains entirely in the #52 rules.
func relationships(o ingest.Observation) ([]relationKey, error) {
	refs, _, err := links(o)
	return refs, err
}

const relationCapacity = 9

// Keep the unnamed decode shape, including its existing JSON error text.
type relationFields = struct {
	TaskID          string `json:"task_id"`
	ParentTaskID    string `json:"parent_task_id"`
	AuthorizationID string `json:"authorization_id"`
	OperationID     string `json:"operation_id"`
	AttemptID       string `json:"attempt_id"`
	TransactionID   string `json:"transaction_id"`
	ReversalOf      string `json:"reversal_of"`
	CorrelationID   string `json:"correlation_id"`
}

// Task and parent identities precede the other edges, so a packed component
// can be located by either without maintaining a second list of link fields.
func links(o ingest.Observation) ([]relationKey, int, error) {
	var facts relationFields
	return linksInto(o, &facts, nil)
}

// The ordinary packed reader can reuse its local scratch because neither the
// graph nor the delta check retains the returned slice. Reset fields before
// decoding: an absent or null identity must never inherit a previous row.
func linksInto(o ingest.Observation, facts *relationFields, refs []relationKey) ([]relationKey, int, error) {
	*facts = relationFields{}
	switch o.Kind {
	case ingest.BehaviorTaskKind, ingest.BehaviorGrantKind, ingest.BehaviorInvocationKind, ingest.BehaviorEffectKind:
		if err := json.Unmarshal(o.Facts, facts); err != nil {
			return nil, 0, fmt.Errorf("decode stream relationship: %w", err)
		}
	default:
		return nil, 0, nil
	}
	if refs == nil {
		refs = make([]relationKey, 0, relationCapacity)
	} else {
		refs = refs[:0]
	}
	tasks := 0
	for _, field := range []struct {
		kind byte
		id   string
	}{
		{'t', facts.TaskID}, {'t', facts.ParentTaskID}, {'g', facts.AuthorizationID},
		{'o', facts.OperationID}, {'a', facts.AttemptID}, {'x', facts.TransactionID}, {'x', facts.ReversalOf},
		{'c', facts.CorrelationID}, {'e', o.ID},
	} {
		if field.id != "" {
			refs = append(refs, relation(field.kind, field.id))
			if field.kind == 't' {
				tasks++
			}
		}
	}
	return refs, tasks, nil
}
