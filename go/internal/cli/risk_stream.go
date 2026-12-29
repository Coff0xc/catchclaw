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
	"os/signal"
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
	tasks := set.String("tasks", "", "Ordered JSON array of 1–500 task IDs for one read-only first-page batch")
	workers := set.Int("workers", 1, "Concurrent readers for --tasks (1–20)")
	prepare := set.Bool("prepare-dynamic", false, "Require successful dynamic preparation with --tasks and --reuse-tail")
	atFlag := set.String("at", "", "Business cutoff (RFC3339); follow defaults to the current clock")
	knownFlag := set.String("known-at", "", "Collection cutoff (RFC3339); defaults to the business cutoff")
	full := set.Bool("full-report", false, "Include the full behavior report")
	compare := set.Bool("compare-full", false, "Check the indexed result against full replay")
	build := set.Bool("build-task-index", false, "Build a packed read index in an existing refund database")
	compactDirectory := set.Bool("compact-task-directory", false, "Explicitly request compact references with --build-task-index")
	repackDirectory := set.Bool("repack-task-directory", false, "Create compact references for an existing valid packed task index")
	repackTail := set.Bool("repack-task-tail", false, "Create a bounded sequential copy of a verified existing task tail")
	repackBase := set.Bool("repack-task-base", false, "Create a bounded sequential copy of verified existing task base blocks")
	repackSources := set.Bool("repack-source-headers", false, "Repack the original source header indexes for a current task index")
	buildCheckpoint := set.Bool("build-checkpoint", false, "Materialize all task first pages at --at and --known-at in an existing refund database")
	repackCheckpoint := set.Bool("repack-checkpoint", false, "Repack a valid checkpoint and its two source header indexes at the same cutoffs")
	checkpoint := set.Bool("checkpoint", false, "Read a matching first-page checkpoint, falling back to the current query")
	reuse := set.Bool("reuse-tail", false, "Opt in to verified incremental row reuse and ordered report encoding for a dynamic task page")
	checked := set.Bool("checked-digest", false, "Use checked field ordering for a dynamic first page without reusing incremental rows")
	eventOnly := set.Bool("event-index", false, "Bypass the packed task index and use event relationships")
	readSegments := set.Bool("read-segments", false, "Read the bounded task directory and verify whole segments on demand")
	denseSources := set.Bool("read-dense-sources", false, "Visit original source headers in key order for dense source prefixes")
	preload := set.Int64("preload-task-index-mib", 0, "Preload compressed task blocks up to this many MiB before a read")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if batch, err := selectRefundBatch(set); err != nil {
		return err
	} else if batch {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		plan := refundBatchPlan{
			path: *db, policyPath: *policyPath, region: *region,
			scope:   ingest.Scope{Environment: *environment, Connector: *connector},
			workers: *workers, reuse: *reuse, checked: *checked, prepare: *prepare, preloadMiB: *preload,
			options: stream.QueryOptions{CompareFull: *compare, EventOnly: *eventOnly, ReadSegments: *readSegments, PreferDenseSourceReads: *denseSources},
		}
		if err := plan.bind(*tasks, *atFlag, *knownFlag); err != nil {
			return err
		}
		return plan.run(ctx, output)
	}
	maintain := *buildCheckpoint || *repackCheckpoint
	if *denseSources && (*task == "" || *input != "" || *build || maintain || *repackDirectory || *repackTail || *repackBase || *repackSources || *checkpoint) {
		return fmt.Errorf("--read-dense-sources requires a read-only dynamic task query")
	}
	if *compactDirectory && !*build {
		return fmt.Errorf("--compact-task-directory requires --build-task-index")
	}
	if *repackSources && (*repackDirectory || *repackTail || *repackBase || *build || maintain || *task != "" || *input != "" || *atFlag != "" || *knownFlag != "" || *compare || *eventOnly || *readSegments || *preload != 0 || *full || *checkpoint || *reuse || *checked) {
		return fmt.Errorf("--repack-source-headers cannot be combined with another action or query option")
	}
	if *repackBase && (*repackDirectory || *repackTail || *build || maintain || *task != "" || *input != "" || *atFlag != "" || *knownFlag != "" || *compare || *eventOnly || *readSegments || *preload != 0 || *full || *checkpoint || *reuse || *checked) {
		return fmt.Errorf("--repack-task-base cannot be combined with another action or query option")
	}
	if (*repackDirectory || *repackTail) && (*repackDirectory && *repackTail || *build || maintain || *task != "" || *input != "" || *atFlag != "" || *knownFlag != "" || *compare || *eventOnly || *readSegments || *preload != 0 || *full || *checkpoint || *reuse || *checked) {
		if *repackTail {
			return fmt.Errorf("--repack-task-tail cannot be combined with another action or query option")
		}
		return fmt.Errorf("--repack-task-directory cannot be combined with another action or query option")
	}
	if *checked && (*task == "" || *input != "" || *build || maintain || *checkpoint || *full || *reuse) {
		return fmt.Errorf("--checked-digest requires a read-only dynamic first page without --reuse-tail")
	}
	if *reuse && (*task == "" || *input != "" || *build || maintain || *eventOnly || *checkpoint || *full) {
		return fmt.Errorf("--reuse-tail requires a read-only dynamic first-page query")
	}
	if maintain && (*buildCheckpoint && *repackCheckpoint || *atFlag == "" || *task != "" || *input != "" || *build || *checkpoint || *full || *compare || *eventOnly || *readSegments || *preload != 0) {
		return fmt.Errorf("choose one of --build-checkpoint or --repack-checkpoint with --at and no other action")
	}
	if *checkpoint && (*task == "" || *input != "" || *preload != 0) {
		return fmt.Errorf("--checkpoint requires a read-only task query without preloading")
	}
	if set.NArg() != 0 || *policyPath == "" || *db == "" || *region == "" || *environment == "" || *connector == "" ||
		(!*build && !*repackDirectory && !*repackTail && !*repackBase && !*repackSources && !maintain && *input == "" && (*task == "" || *atFlag == "")) ||
		(!maintain && *task == "" && (*atFlag != "" || *knownFlag != "" || *full || *compare || *eventOnly)) {
		return fmt.Errorf("risk stream requires --policy, --db, --region, --environment, --connector and --input, a timed --task, --build-task-index, --repack-task-directory, --repack-task-tail, --repack-task-base, --repack-source-headers, --build-checkpoint or --repack-checkpoint")
	}
	if *build && (*input != "" || *task != "" || *preload != 0) {
		return fmt.Errorf("--build-task-index cannot be combined with ingestion or queries")
	}
	if *preload < 0 || *preload > (1<<63-1)>>20 || (*preload != 0 && (*input != "" || *eventOnly)) {
		return fmt.Errorf("preloading requires a positive MiB budget and a packed read-only query")
	}
	if *readSegments && (*task == "" || *eventOnly || *preload != 0) {
		return fmt.Errorf("--read-segments requires a task query without --event-index or --preload-task-index-mib")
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
	scope := ingest.Scope{Environment: *environment, Connector: *connector}
	encoder := json.NewEncoder(output)
	if *build || *repackDirectory || *repackTail || *repackBase || *repackSources || maintain {
		store, err := stream.OpenForTaskIndex(*db, policy, scope)
		if err != nil {
			return err
		}
		defer store.Close()
		if *repackSources {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			report, err := store.RepackSourceHeaders(ctx)
			if err != nil {
				return err
			}
			return encoder.Encode(report)
		}
		if *repackBase {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			report, err := store.RepackTaskBase(ctx)
			if err != nil {
				return err
			}
			return encoder.Encode(report)
		}
		if *repackTail {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			report, err := store.RepackTaskTail(ctx)
			if err != nil {
				return err
			}
			return encoder.Encode(report)
		}
		if *repackDirectory {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			report, err := store.RepackTaskDirectory(ctx)
			if err != nil {
				return err
			}
			return encoder.Encode(report)
		}
		if maintain {
			action := store.BuildCheckpoint
			if *repackCheckpoint {
				action = store.RepackCheckpoint
			}
			report, err := action(context.Background(), at, known)
			if err != nil {
				return err
			}
			return encoder.Encode(report)
		}
		buildIndex := store.BuildTaskIndex
		if *compactDirectory {
			buildIndex = store.BuildCompactTaskIndex
		}
		report, err := buildIndex(context.Background())
		if err != nil {
			return err
		}
		return encoder.Encode(report)
	}
	store, err := stream.Open(*db, policy, scope, *input == "")
	if err != nil {
		return err
	}
	defer store.Close()
	if *preload > 0 {
		if _, err := store.PreloadTaskIndex(context.Background(), *preload<<20); err != nil {
			return err
		}
	}
	view := func() (any, error) {
		when := at
		if when.IsZero() {
			when = time.Now().UTC()
		}
		options := stream.QueryOptions{
			CompareFull: *compare, EventOnly: *eventOnly, ReadSegments: *readSegments, PreferDenseSourceReads: *denseSources,
		}
		if *reuse {
			return store.PageWithReuse(context.Background(), *task, when, known, options)
		}
		if *checkpoint && !*full {
			return store.CheckpointPage(context.Background(), *task, when, known, options)
		}
		snapshot, err := store.QueryWithOptions(context.Background(), *task, when, known, options)
		if err != nil || *full {
			return snapshot, err
		}
		if *checked {
			return snapshot.FirstPageWithTiming(nil, true)
		}
		return snapshot.FirstPage()
	}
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
