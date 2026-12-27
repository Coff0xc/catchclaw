package runtimeconnector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// Spool continuously delivers operator-bound, minimized evidence to an
// explicitly configured numeric-loopback receiver. Each Step addresses only
// the exact next pair of files; it does not walk the filesystem or fetch URLs.
type Spool struct {
	mu            sync.Mutex
	root          *os.Root
	registrations *os.Root
	exports       *os.Root
	credentials   *os.Root
	state         *os.Root
	db            *bolt.DB
	cursor        spoolCursor
	client        *http.Client
	clock         func() time.Time
	interval      time.Duration
	catalogFormat string
}

// SpoolProgress is intentionally small. It contains no credential, path,
// native identifier, raw payload, arbitrary server response or diagnostics.
type SpoolProgress struct {
	Code          string             `json:"code"`
	NextSequence  uint64             `json:"next_sequence"`
	Pending       bool               `json:"pending"`
	Sequence      uint64             `json:"sequence,omitempty"`
	ReceivedAt    time.Time          `json:"received_at,omitzero"`
	CatalogHealth CatalogSpoolHealth `json:"catalog_health,omitzero"`
}

// OpenSpool takes an already established operator workspace. The caller owns
// root; the worker owns the retained children and the exclusive Bolt handle.
func OpenSpool(root *os.Root, clock func() time.Time) (*Spool, error) {
	config, err := readDelivery(root)
	if err != nil {
		return nil, err
	}
	if clock == nil {
		clock = time.Now
	}
	s := &Spool{root: root, clock: clock, interval: config.interval(), client: receiverClient(config.Endpoint), catalogFormat: config.CatalogFormat}
	for _, entry := range []struct {
		name string
		dst  **os.Root
	}{{"registrations", &s.registrations}, {"exports", &s.exports}, {"credentials", &s.credentials}, {"state", &s.state}} {
		*entry.dst, err = spoolDirectory(root, entry.name)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	s.db, s.cursor, err = openSpoolCursor(s.state, config)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) Interval() time.Duration { return s.interval }

func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.client.CloseIdleConnections()
	var err error
	if s.db != nil {
		err = s.db.Close()
		s.db = nil
	}
	for _, root := range []*os.Root{s.registrations, s.exports, s.credentials, s.state} {
		if root != nil {
			if e := root.Close(); e != nil {
				err = e
			}
		}
	}
	s.registrations, s.exports, s.credentials, s.state = nil, nil, nil, nil
	if err != nil {
		return errSpoolState
	}
	return nil
}

func (s *Spool) progress(code string) SpoolProgress {
	result := SpoolProgress{Code: code, NextSequence: s.cursor.Next, Pending: s.cursor.Pending != ""}
	if s.catalogFormat != "" {
		result.CatalogHealth = CatalogSpoolHealth{CatalogFormat: s.catalogFormat, ConfirmedBatches: s.cursor.Next - 1, LastConfirmedAt: s.cursor.LastReceipt}
	}
	return result
}

func fixedCode(err error) string {
	var code reason
	if errors.As(err, &code) {
		return string(code)
	}
	return string(errSpoolInput)
}

// Step folds at most one local batch. Missing, invalid, withdrawn or rejected
// inputs remain at the same sequence. Only an exact receiver receipt can move
// the cursor. A pending projection is committed before sending it, closing
// the ambiguous-success window across both processes' restarts.
func (s *Spool) Step(ctx context.Context) (SpoolProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return SpoolProgress{}, errSpoolState
	}
	if err := ctx.Err(); err != nil {
		return SpoolProgress{}, err
	}
	config, err := readDelivery(s.root)
	if err != nil {
		return s.progress(fixedCode(err)), nil
	}
	if config.binding != s.cursor.Binding || config.Generation < s.cursor.Generation {
		return s.progress(string(errSpoolBinding)), nil
	}
	if s.cursor.Next == ^uint64(0) {
		return s.progress("sequence_limit"), nil
	}
	out := s.cursor
	out.Generation = config.Generation
	if err = s.save(out); err != nil {
		return SpoolProgress{}, err
	}
	name := fmt.Sprintf("%020d.json", s.cursor.Next)
	registration, err := spoolRead(s.registrations, name, MaxDocumentBytes, false)
	if errors.Is(err, errSpoolMissing) {
		return s.progress("waiting_registration"), nil
	}
	if err != nil {
		return s.progress(fixedCode(err)), nil
	}
	projector, err := config.projector(registration, s.clock())
	if err != nil {
		return s.progress(fixedCode(err)), nil
	}
	input, err := spoolRead(s.exports, name, MaxDocumentBytes, false)
	if errors.Is(err, errSpoolMissing) {
		return s.progress("waiting_export"), nil
	}
	if err != nil {
		return s.progress(fixedCode(err)), nil
	}
	data, err := projector.convert(input, s.clock())
	if err != nil {
		return s.progress(fixedCode(err)), nil
	}
	digest := evidence.HashBytes(data)
	if s.cursor.Pending != "" && s.cursor.Pending != digest {
		return s.progress("pending_projection_changed"), nil
	}
	token, err := sourceToken(s.credentials, config.TokenFile)
	if err != nil {
		return s.progress("credentials_unavailable"), nil
	}
	out = s.cursor
	out.Pending = digest
	if err = s.save(out); err != nil {
		return SpoolProgress{}, err
	}
	if !projector.active(s.clock()) {
		return s.progress(string(errInactive)), nil
	}
	if config.Schema == AssetSpoolSchema {
		if err := s.recheckCatalog(config, name, registration); err != nil {
			return s.progress(fixedCode(err)), nil
		}
		if !projector.active(s.clock()) {
			return s.progress(string(errInactive)), nil
		}
	}
	receipt, code := s.deliver(ctx, config, token, data)
	if code != "accepted" && code != "replayed" {
		return s.progress(code), nil
	}
	if receipt.ReceivedAt.Before(s.cursor.LastReceipt) {
		return s.progress("receiver_receipt_invalid"), nil
	}
	out = s.cursor
	out.Pending, out.LastReceipt = "", receipt.ReceivedAt.UTC()
	out.Next++
	if err = s.save(out); err != nil {
		return SpoolProgress{}, err
	}
	progress := s.progress(code)
	progress.Sequence, progress.ReceivedAt = receipt.Sequence, out.LastReceipt
	return progress, nil
}

func receiverClient(endpoint string) *http.Client {
	address := strings.TrimPrefix(endpoint, "http://")
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{DisableCompression: true, ResponseHeaderTimeout: 8 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != address {
				return nil, errSpoolBinding
			}
			return dialer.DialContext(ctx, network, address)
		}}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *Spool) deliver(ctx context.Context, config deliveryConfig, token string, data []byte) (livefeed.Receipt, string) {
	var receipt livefeed.Receipt
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.Endpoint+livefeed.PushPath, bytes.NewReader(data))
	if err != nil {
		return receipt, "receiver_unavailable"
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(livefeed.SourceHeader, config.SourceID)
	req.Header.Set(livefeed.GenerationHeader, strconv.FormatUint(config.Generation, 10))
	req.Header.Set(livefeed.SequenceHeader, strconv.FormatUint(s.cursor.Next, 10))
	response, err := s.client.Do(req)
	if err != nil {
		return receipt, "receiver_unavailable"
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return receipt, "receiver_denied"
	}
	if response.StatusCode >= 500 {
		return receipt, "receiver_unavailable"
	}
	const limit = 4096
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	media, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || len(body) > limit || mediaErr != nil || media != "application/json" || len(response.Header.Values("Content-Encoding")) != 0 {
		return receipt, "receiver_receipt_invalid"
	}
	if _, ok := localDocument(body, &receipt); !ok {
		return receipt, "receiver_receipt_invalid"
	}
	switch response.StatusCode {
	case http.StatusConflict:
		if receipt.Code == "sequence_gap" {
			return livefeed.Receipt{}, "receiver_gap"
		}
		return livefeed.Receipt{}, "receiver_conflict"
	case http.StatusCreated, http.StatusOK:
		if (response.StatusCode == http.StatusCreated && receipt.Code != "accepted") ||
			(response.StatusCode == http.StatusOK && receipt.Code != "replayed") || receipt.Sequence != s.cursor.Next ||
			receipt.NextSequence != 0 || receipt.ReceivedAt.IsZero() {
			return livefeed.Receipt{}, "receiver_receipt_invalid"
		}
		return receipt, receipt.Code
	default:
		return livefeed.Receipt{}, "receiver_rejected"
	}
}
