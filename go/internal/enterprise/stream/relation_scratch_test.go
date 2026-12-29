package stream

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// This reference uses the original concatenation and fresh-field decoding,
// independently of the scratch implementation under test.
func referenceRelationKeys(o ingest.Observation) ([]relationKey, int, error) {
	var fields struct {
		TaskID          string `json:"task_id"`
		ParentTaskID    string `json:"parent_task_id"`
		AuthorizationID string `json:"authorization_id"`
		OperationID     string `json:"operation_id"`
		AttemptID       string `json:"attempt_id"`
		TransactionID   string `json:"transaction_id"`
		ReversalOf      string `json:"reversal_of"`
		CorrelationID   string `json:"correlation_id"`
	}
	switch o.Kind {
	case ingest.BehaviorTaskKind, ingest.BehaviorGrantKind, ingest.BehaviorInvocationKind, ingest.BehaviorEffectKind:
		if err := json.Unmarshal(o.Facts, &fields); err != nil {
			return nil, 0, fmt.Errorf("decode stream relationship: %w", err)
		}
	default:
		return nil, 0, nil
	}
	refs := make([]relationKey, 0, 9)
	tasks := 0
	for _, field := range []struct {
		kind byte
		id   string
	}{
		{'t', fields.TaskID}, {'t', fields.ParentTaskID}, {'g', fields.AuthorizationID},
		{'o', fields.OperationID}, {'a', fields.AttemptID}, {'x', fields.TransactionID}, {'x', fields.ReversalOf},
		{'c', fields.CorrelationID}, {'e', o.ID},
	} {
		if field.id != "" {
			refs = append(refs, sha256.Sum256(append([]byte{field.kind}, field.id...)))
			if field.kind == 't' {
				tasks++
			}
		}
	}
	return refs, tasks, nil
}

func TestRefundRelationKeyShortAndLongInputs(t *testing.T) {
	for _, id := range []string{"", "task-a", "支付-原件", "\x00\xff", strings.Repeat("x", 254), strings.Repeat("x", 255), strings.Repeat("x", 256), strings.Repeat("x", 257), strings.Repeat("支付", 128)} {
		for _, kind := range []byte{'t', 'g', 'o', 'a', 'x', 'c', 'e'} {
			want := sha256.Sum256(append([]byte{kind}, id...))
			if got := relation(kind, id); got != want {
				t.Fatalf("relationship prefix %q, identity byte length %d changed", kind, len(id))
			}
		}
	}
}

func TestRefundRelationshipScratchResetsFields(t *testing.T) {
	rows := []ingest.Observation{
		{Kind: ingest.BehaviorTaskKind, ID: "obs-all", Facts: json.RawMessage(`{"task_id":"root","parent_task_id":"parent","authorization_id":"grant","operation_id":"operation","attempt_id":"attempt","transaction_id":"txn","reversal_of":"original","correlation_id":"hint"}`)},
		{Kind: ingest.BehaviorEffectKind, ID: "obs-sparse", Facts: json.RawMessage(`{"transaction_id":"other","task_id":null}`)},
		{Kind: ingest.BehaviorGrantKind, ID: "obs-invalid", Facts: json.RawMessage(`{"authorization_id":"partial","task_id":`)},
		{Kind: ingest.BehaviorInvocationKind, ID: "obs-null", Facts: json.RawMessage(`null`)},
		{Kind: "unrelated", ID: "obs-unrelated", Facts: json.RawMessage(`{"task_id":"unrelated"}`)},
		{Kind: ingest.BehaviorTaskKind, ID: "obs-duplicate", Facts: json.RawMessage(`{"task_id":"one","parent_task_id":"same","task_id":"same","additional":"ignored"}`)},
		{Kind: ingest.BehaviorGrantKind, Facts: json.RawMessage(`{}`)},
		{Kind: ingest.BehaviorEffectKind, ID: "obs-wrong-type", Facts: json.RawMessage(`{"transaction_id":42}`)},
		{Kind: ingest.BehaviorInvocationKind, ID: "obs-final", Facts: json.RawMessage(`{"correlation_id":"final"}`)},
	}
	var fields relationFields
	var scratch [relationCapacity]relationKey
	for i, row := range rows {
		want, count, referenceErr := referenceRelationKeys(row)
		reused, reusedCount, err := linksInto(row, &fields, scratch[:0])
		fresh, freshCount, freshErr := links(row)
		if fmt.Sprint(err) != fmt.Sprint(referenceErr) || fmt.Sprint(freshErr) != fmt.Sprint(referenceErr) ||
			count != reusedCount || count != freshCount || !slices.Equal(want, reused) || !slices.Equal(want, fresh) ||
			(want == nil) != (reused == nil) || (want == nil) != (fresh == nil) {
			t.Fatalf("row %d changed relationship selection: %v/%v/%v, counts %d/%d/%d", i, referenceErr, err, freshErr, count, reusedCount, freshCount)
		}
	}
}

func TestRefundRelationshipScratchGraphOwnsKeys(t *testing.T) {
	rows := []ingest.Observation{
		{Kind: ingest.BehaviorTaskKind, ID: "first", Facts: json.RawMessage(`{"task_id":"root"}`)},
		{Kind: ingest.BehaviorTaskKind, ID: "second", Facts: json.RawMessage(`{"task_id":"other"}`)},
		{Kind: ingest.BehaviorTaskKind, ID: "bridge", Facts: json.RawMessage(`{"task_id":"root","parent_task_id":"other"}`)},
	}
	var fields relationFields
	var scratch [relationCapacity]relationKey
	var graph components
	for i, row := range rows {
		refs, _, err := linksInto(row, &fields, scratch[:0])
		if err != nil || graph.add(refs) != i {
			t.Fatal("graph row was not added")
		}
		if i == 1 && graph.root(0) == graph.root(1) {
			t.Fatal("scratch reuse connected unrelated rows")
		}
	}
	root, other := relation('t', "root"), relation('t', "other")
	rootOwner, rootFound := graph.owners[root]
	otherOwner, otherFound := graph.owners[other]
	if !rootFound || !otherFound || rootOwner != 0 || otherOwner != 1 || graph.root(0) != graph.root(1) || graph.root(1) != graph.root(2) {
		t.Fatal("graph did not retain the exact relationship values and bridge")
	}
}

func BenchmarkRefundRelationshipScratch(b *testing.B) {
	row := ingest.Observation{Kind: ingest.BehaviorInvocationKind, ID: "sha256:" + strings.Repeat("a", 64),
		Facts: json.RawMessage(`{"task_id":"T-17/child","authorization_id":"T-17/approval","operation_id":"T-17/op-11","attempt_id":"T-17/op-11/attempt","correlation_id":"T-17/op-11"}`)}
	want, tasks, err := referenceRelationKeys(row)
	if err != nil {
		b.Fatal(err)
	}
	for _, order := range []string{"AB", "BA"} {
		for _, arm := range order {
			name := "fresh"
			if arm == 'B' {
				name = "scratch"
			}
			b.Run(order+"/"+name, func(b *testing.B) {
				b.ReportAllocs()
				var fields relationFields
				var scratch [relationCapacity]relationKey
				for b.Loop() {
					var refs []relationKey
					var count int
					var err error
					if arm == 'B' {
						refs, count, err = linksInto(row, &fields, scratch[:0])
					} else {
						refs, count, err = referenceRelationKeys(row)
					}
					if err != nil || tasks != count || !slices.Equal(want, refs) {
						b.Fatal("relationship bytes changed")
					}
				}
			})
		}
	}
}
