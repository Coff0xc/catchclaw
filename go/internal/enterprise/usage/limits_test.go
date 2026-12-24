package usage

import (
	"bytes"
	"strconv"
	"testing"
	"time"
)

// Exercise the maximum allowed integer accumulation through public decoding,
// including the row cap before deduplication and a zero-cost baseline.
func TestMaximumWindowTotals(t *testing.T) {
	in := fixture(t)
	in.Tasks = in.Tasks[:1]
	task := &in.Tasks[0]
	task.AttemptIDs = nil
	task.BaselineMicros = 0
	c, m, b := in.Calls[0], in.Meters[0], in.Bills[0]
	c.IncidentID = ""
	m.InputTokens, m.OutputTokens, m.ComputeMS = maxQuantity, maxQuantity, maxQuantity
	b.AmountMicros = maxAmount
	in.Calls = []Call{}
	in.Meters = []Meter{}
	in.Bills = []Bill{}
	in.Incidents = []Incident{}
	in.Isolations = []Incident{}
	in.Recoveries = []Recovery{}
	for i := 0; i < MaxAttempts; i++ {
		id := "a" + strconv.Itoa(i)
		task.AttemptIDs = append(task.AttemptIDs, id)
		c.At = in.WindowStart.Add(time.Duration(i) * time.Millisecond)
		c.KnownAt, c.AttemptID, c.EvidenceRef = c.At, id, "c"+id
		m.At, m.AttemptID, m.EvidenceRef = c.At, id, "m"+id
		b.At, b.AttemptID, b.EvidenceRef, b.LineID = c.At, id, "b"+id, "l"+id
		in.Calls = append(in.Calls, c, c)
		in.Meters = append(in.Meters, m)
		in.Bills = append(in.Bills, b)
		c.RetryOf = id
	}
	raw := encode(t, in)
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.ExpectedAttempts != MaxAttempts || r.Summary.ObservedAttempts != MaxAttempts ||
		r.Summary.MeteredAttempts != MaxAttempts || r.Summary.SettledAttempts != MaxAttempts || r.Summary.Retries != MaxAttempts-1 ||
		r.Summary.SettledMicros != maxBudget || r.Summary.ComputeMS != MaxAttempts*maxQuantity || r.Summary.Tokens != MaxAttempts*2*maxQuantity ||
		r.Summary.Duplicates != MaxAttempts || r.Summary.Conflicts != 0 || r.Summary.IncompleteAttempts != 0 ||
		maxBudget > 1<<53-1 {
		t.Fatalf("invalid upper-bound accounting: %+v", r.Summary)
	}
	amount(t, r.Tasks[0].CostDeltaMicros, maxBudget)
	amount(t, find(t, r, task.TaskID, "settled_micros").Actual, maxBudget)
	t.Logf("%d bytes, %d attempts, %d raw rows, %d micros", len(raw), r.Summary.ExpectedAttempts, len(in.Calls)+len(in.Meters)+len(in.Bills), r.Summary.SettledMicros)
	in.Calls = append(in.Calls, c)
	reject(t, encode(t, in))
}

func TestSmallWireCannotExpandPastLimits(t *testing.T) {
	reject(t, bytes.Repeat([]byte("{}"), MaxEvents+513))
	reject(t, bytes.Repeat([]byte("[]"), MaxTasks+65))
	reject(t, bytes.Repeat([]byte(","), 16*MaxEvents+8*MaxAttempts+1))
}
