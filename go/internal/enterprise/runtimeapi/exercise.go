package runtimeapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

func HTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// ListenLocal accepts only numeric loopback interfaces. Enterprise TLS,
// upstream identities, and network admission belong to the approved gateway.
func ListenLocal(address string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || strconv.FormatUint(n, 10) != port || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("listen address must be a numeric loopback host and port")
	}
	return net.Listen("tcp", address)
}

type reviewResult[T any] struct {
	Result  T          `json:"result"`
	Receipt AuditEntry `json:"review_receipt"`
}

type DemoResult struct {
	Schema         string                             `json:"schema"`
	BeforeEvidence reviewResult[preflight.Decision]   `json:"before_evidence"`
	Status         statusReport                       `json:"status"`
	Allowed        reviewResult[preflight.Decision]   `json:"allowed"`
	Denied         reviewResult[preflight.Decision]   `json:"denied"`
	Correlation    reviewResult[crossplatform.Report] `json:"correlation"`
	Audit          AuditPage                          `json:"audit"`
	Replay         livefeed.Receipt                   `json:"redelivery_after_restart"`
	RestoredStatus statusReport                       `json:"restored_status"`
	RestoredAudit  AuditPage                          `json:"restored_audit"`
}

type demoServer struct {
	service *Service
	server  *http.Server
	done    chan error
	url     string
}

func startDemoServer(directory string) (*demoServer, error) {
	service, err := Open(filepath.Join(directory, "state"), filepath.Join(directory, "config.json"))
	if err != nil {
		return nil, err
	}
	listener, err := ListenLocal("127.0.0.1:0")
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	server := HTTPServer(service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	return &demoServer{service: service, server: server, done: done, url: "http://" + listener.Addr().String()}, nil
}

func (s *demoServer) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdown := s.server.Shutdown(ctx)
	if shutdown != nil {
		_ = s.server.Close()
	}
	serve := <-s.done
	if errors.Is(serve, http.ErrServerClosed) {
		serve = nil
	}
	return errors.Join(shutdown, serve, s.service.Close())
}

func demoClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil},
		Timeout:       15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func demoConsumerHeaders(demo Demo, consumer string) map[string]string {
	return map[string]string{
		ConsumerHeader: consumer, ConsumerGenerationHeader: "1", "Authorization": "Bearer " + demo.Secrets.Consumers[consumer],
	}
}

func demoProducerHeaders(demo Demo, source string) map[string]string {
	return map[string]string{
		livefeed.SourceHeader: source, livefeed.GenerationHeader: "1", livefeed.SequenceHeader: "1",
		"Authorization": "Bearer " + demo.Secrets.Sources[source],
	}
}

func exchange(ctx context.Context, client *http.Client, address, method, path string, headers map[string]string, raw []byte, status int, output any) error {
	request, err := http.NewRequestWithContext(ctx, method, address+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("demo loopback request failed: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResultBytes+1024))
	if err != nil {
		return err
	}
	if response.StatusCode != status {
		var reason struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &reason)
		return fmt.Errorf("demo %s returned HTTP %d (%s), expected %d", path, response.StatusCode, reason.Code, status)
	}
	if output == nil {
		return nil
	}
	return json.Unmarshal(body, output)
}

func demoReview[T any](ctx context.Context, client *http.Client, server *demoServer, headers map[string]string, path string, value any) (reviewResult[T], error) {
	var result reviewResult[T]
	raw, err := json.Marshal(value)
	if err != nil {
		return result, err
	}
	err = exchange(ctx, client, server.url, http.MethodPost, path, headers, raw, http.StatusOK, &result)
	return result, err
}

// ExerciseDemo runs the actual service and HTTP contract against two local
// synthetic producers. No external endpoint is discovered, contacted or used.
func ExerciseDemo(ctx context.Context, directory string) (out DemoResult, err error) {
	demo, err := CreateDemo(directory, time.Now())
	if err != nil {
		return out, err
	}
	server, err := startDemoServer(directory)
	if err != nil {
		return out, err
	}
	defer func() {
		if server != nil {
			err = errors.Join(err, server.close())
		}
	}()
	client := demoClient()
	defer client.CloseIdleConnections()
	headers := demoConsumerHeaders(demo, "reviewer-demo")
	out.Schema = "catchclaw.runtime-demo-result/v1"
	out.BeforeEvidence, err = demoReview[preflight.Decision](ctx, client, server, headers, DecisionPath, demo.Proposal)
	if err != nil || out.BeforeEvidence.Result.Decision != preflight.Hold {
		return out, errors.Join(err, errors.New("missing evidence must hold the proposal"))
	}
	for _, batch := range demo.Exports {
		var receipt livefeed.Receipt
		if err := exchange(ctx, client, server.url, http.MethodPost, livefeed.PushPath, demoProducerHeaders(demo, batch.SourceID),
			batch.Data, http.StatusCreated, &receipt); err != nil {
			return out, err
		}
		if receipt.Code != "accepted" {
			return out, errors.New("synthetic producer batch was not accepted")
		}
	}
	if err := exchange(ctx, client, server.url, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &out.Status); err != nil {
		return out, err
	}
	out.Allowed, err = demoReview[preflight.Decision](ctx, client, server, headers, DecisionPath, demo.Proposal)
	allowed := out.Allowed.Result
	if err != nil || allowed.Decision != preflight.Allow || allowed.UsedMinor == nil || *allowed.UsedMinor != 4000 || allowed.Transactions != 1 {
		return out, errors.Join(err, fmt.Errorf("expected an authorized proposal after one independent synthetic settlement"))
	}
	denied := demo.Proposal
	denied.RequestID, denied.AmountMinor = "request-11", demoMinor(6001)
	out.Denied, err = demoReview[preflight.Decision](ctx, client, server, headers, DecisionPath, denied)
	if err != nil || out.Denied.Result.Decision != preflight.Deny || !slices.Contains(out.Denied.Result.Reasons, "amount_limit_exceeded") {
		return out, errors.Join(err, errors.New("synthetic cumulative limit must deny the larger proposal"))
	}
	out.Correlation, err = demoReview[crossplatform.Report](ctx, client, server, headers, CorrelationPath, demo.Query)
	report := out.Correlation.Result
	if err != nil || report.Decision != "linked" || report.Counts.Calls != 2 || report.Counts.BusinessEffects != 2 || report.Counts.Delegations != 1 {
		return out, errors.Join(err, errors.New("expected two platform calls and two independent effects"))
	}
	if err := exchange(ctx, client, server.url, http.MethodGet, AuditPath, headers, nil, http.StatusOK, &out.Audit); err != nil {
		return out, err
	}
	if len(out.Audit.Entries) != 4 {
		return out, errors.New("expected four recorded reviews")
	}
	closeErr := server.close()
	server = nil
	if closeErr != nil {
		return out, closeErr
	}
	server, err = startDemoServer(directory)
	if err != nil {
		return out, err
	}
	first := demo.Exports[0]
	if err := exchange(ctx, client, server.url, http.MethodPost, livefeed.PushPath, demoProducerHeaders(demo, first.SourceID),
		first.Data, http.StatusOK, &out.Replay); err != nil || out.Replay.Code != "replayed" {
		return out, errors.Join(err, errors.New("restarted receiver must recognize the original receipt"))
	}
	if err := exchange(ctx, client, server.url, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &out.RestoredStatus); err != nil {
		return out, err
	}
	if err := exchange(ctx, client, server.url, http.MethodGet, AuditPath, headers, nil, http.StatusOK, &out.RestoredAudit); err != nil {
		return out, err
	}
	if out.RestoredStatus.Generation != out.Status.Generation || len(out.RestoredAudit.Entries) != len(out.Audit.Entries) {
		return out, errors.New("runtime evidence or review history changed on redelivery")
	}
	return out, nil
}
