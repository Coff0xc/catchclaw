package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

type refundFrame struct {
	Source   string               `json:"source,omitempty"`
	Export   json.RawMessage      `json:"export,omitempty"`
	Coverage *stream.SourceSignal `json:"coverage,omitempty"`
}

func runRefundStream(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk stream", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	policyPath := set.String("policy", "", "Operator-managed synthetic import policy")
	db := set.String("db", "", "Local refund stream database")
	region := set.String("region", "", "Authorized region")
	environment := set.String("environment", "", "Authorized environment")
	connector := set.String("connector", "", "Authorized connector")
	input := set.String("input", "", "NDJSON source exports and coverage records; - reads stdin")
	task := set.String("task", "", "Root task to query or follow")
	atFlag := set.String("at", "", "Business cutoff (RFC3339); follow defaults to the current clock")
	knownFlag := set.String("known-at", "", "Collection cutoff (RFC3339); defaults to the business cutoff")
	full := set.Bool("full-report", false, "Include the full behavior report")
	compare := set.Bool("compare-full", false, "Check the indexed result against full replay")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *policyPath == "" || *db == "" || *region == "" || *environment == "" || *connector == "" ||
		(*input == "" && (*task == "" || *atFlag == "")) || (*task == "" && (*atFlag != "" || *knownFlag != "" || *full || *compare)) {
		return fmt.Errorf("risk stream requires --policy, --db, --region, --environment, --connector and --input or a timed --task")
	}
	at, err := optionalCutoff(*atFlag)
	if err != nil {
		return err
	}
	known, err := optionalCutoff(*knownFlag)
	if err != nil {
		return err
	}
	raw, err := readRiskFile(*policyPath)
	if err != nil {
		return err
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		return err
	}
	if *region != policy.Region {
		return fmt.Errorf("stream region differs from current import policy")
	}
	store, err := stream.Open(*db, policy, ingest.Scope{Environment: *environment, Connector: *connector}, *input == "")
	if err != nil {
		return err
	}
	defer store.Close()
	view := func() (any, error) {
		when := at
		if when.IsZero() {
			when = time.Now().UTC()
		}
		snapshot, err := store.Query(context.Background(), *task, when, known, *compare)
		if err != nil || *full {
			return snapshot, err
		}
		return snapshot.FirstPage()
	}
	encoder := json.NewEncoder(output)
	if *input == "" {
		result, err := view()
		if err != nil {
			return err
		}
		return encoder.Encode(result)
	}
	reader := os.Stdin
	if *input != "-" {
		reader, err = os.Open(*input)
		if err != nil {
			return err
		}
		defer reader.Close()
	}
	scan := bufio.NewScanner(reader)
	scan.Buffer(make([]byte, 64<<10), ingest.MaxInputBytes)
	for line := 1; scan.Scan(); line++ {
		var frame refundFrame
		if err := ingest.DecodeDocument(scan.Bytes(), &frame); err != nil {
			return fmt.Errorf("stream line %d: %w", line, err)
		}
		commit, err := appendFrame(store, frame)
		if err != nil {
			return fmt.Errorf("stream line %d: %w", line, err)
		}
		ack := struct {
			Commit stream.Commit `json:"commit"`
			Task   any           `json:"task,omitempty"`
		}{Commit: commit}
		if *task != "" {
			ack.Task, err = view()
			if err != nil {
				return fmt.Errorf("after committed line %d: %w", line, err)
			}
		}
		if err := encoder.Encode(ack); err != nil {
			return err
		}
	}
	return scan.Err()
}

func optionalCutoff(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, raw)
}

func appendFrame(store *stream.Store, frame refundFrame) (stream.Commit, error) {
	switch {
	case frame.Coverage != nil && frame.Source == "" && len(frame.Export) == 0:
		return store.Mark(*frame.Coverage)
	case frame.Coverage == nil && frame.Source != "" && len(frame.Export) > 0:
		return store.Append(frame.Source, frame.Export, time.Now().UTC())
	default:
		return stream.Commit{}, fmt.Errorf("expected a source export or one coverage marker")
	}
}
