package runtimeapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

func TestRuntimeCorrelationBeyondRawSnapshot(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	consumer := demoConsumerHeaders(f.Demo, "reviewer-demo")
	var initial reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, f.Query, http.StatusOK, &initial)
	if initial.Result.Decision != "linked" || initial.Result.IndexProgress == nil || !initial.Result.IndexProgress.IndexReady {
		t.Fatal("initial indexed review did not link the two registered platforms")
	}
	var tasks map[string]any
	for _, export := range f.Exports {
		if export.SourceID == "a-tasks" {
			if err := json.Unmarshal(export.Data, &tasks); err != nil {
				t.Fatal(err)
			}
		}
	}
	if tasks == nil {
		t.Fatal("missing registered task source")
	}
	producer := demoProducerHeaders(f.Demo, "a-tasks")
	for seq := 2; seq <= 270; seq++ {
		tasks["batch_id"] = fmt.Sprintf("a-tasks-batch-%d", seq)
		producer[livefeed.SequenceHeader] = strconv.Itoa(seq)
		f.send(t, http.MethodPost, livefeed.PushPath, producer, tasks, http.StatusCreated, nil)
	}
	query := f.Query
	query.At, query.KnownAt = time.Now().UTC(), time.Now().UTC()
	var first reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &first)
	if first.Result.IndexProgress == nil || first.Result.IndexProgress.IndexReady ||
		first.Result.IndexProgress.AppliedBatches != 128 || first.Result.IndexProgress.PendingBatches != 141 || first.Result.Decision != "pending" {
		t.Fatalf("long history first review must be bounded and pending: %+v", first.Result.IndexProgress)
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	var err error
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	var afterRestart reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &afterRestart)
	if afterRestart.Result.IndexProgress == nil || afterRestart.Result.IndexProgress.AppliedBatches != 128 ||
		afterRestart.Result.IndexProgress.PendingBatches != 13 || afterRestart.Result.Decision != "pending" {
		t.Fatal("correlation prefix did not resume after restart")
	}
	var ready reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &ready)
	if ready.Result.IndexProgress == nil || !ready.Result.IndexProgress.IndexReady || ready.Result.IndexProgress.PendingBatches != 0 ||
		ready.Result.Decision != "linked" || !reflect.DeepEqual(ready.Result.Counts, initial.Result.Counts) {
		t.Fatal("complete indexed history did not preserve the independent business effects and links")
	}
	var repeated reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &repeated)
	if repeated.Result.IndexProgress == nil || repeated.Result.IndexProgress.AppliedBatches != 0 ||
		!reflect.DeepEqual(repeated.Result.Report, ready.Result.Report) {
		t.Fatal("pinned repeated correlation changed the full report")
	}
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.SnapshotLimit = 256
	f.save(t, config)
	var bounded reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &bounded)
	if bounded.Result.IndexProgress != nil || bounded.Result.Decision != "pending" || bounded.Result.Complete {
		t.Fatal("explicit bounded compatibility mode was overridden")
	}
	config.Revision++
	config.SnapshotLimit = 0
	for i := range config.Feed.Grants {
		if config.Feed.Grants[i].SourceID == "a-tasks" {
			config.Feed.Grants[i].Generation++
			config.Feed.Grants[i].Revoked = true
		}
	}
	f.save(t, config)
	var revoked reviewResult[correlationResponse]
	f.send(t, http.MethodPost, CorrelationPath, consumer, query, http.StatusOK, &revoked)
	if revoked.Result.Decision != "pending" || revoked.Result.Complete {
		t.Fatal("revoked source still supported a linked review")
	}
	for _, proof := range revoked.Result.Citations {
		if proof.SourceID == "a-tasks" {
			t.Fatal("revoked source evidence disclosed")
		}
	}
}
