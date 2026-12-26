package livefeed

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	PushPath         = "/v1/runtime/batches"
	SourceHeader     = "X-CatchClaw-Source"
	GenerationHeader = "X-CatchClaw-Generation"
	SequenceHeader   = "X-CatchClaw-Sequence"
)

// Handler exposes only local producer intake. It never starts a server, logs a
// request, serves evidence, or takes configuration from request parameters.
func (s *Store) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
		}
		status, out := s.receive(r)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	})
}

func single(h http.Header, key string) string {
	v := h.Values(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

func number(h http.Header, key string) uint64 {
	raw := single(h, key)
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != raw {
		return 0
	}
	return n
}

func credentials(h http.Header) (proof, bool) {
	src, generation := single(h, SourceHeader), number(h, GenerationHeader)
	token, ok := strings.CutPrefix(single(h, "Authorization"), "Bearer ")
	if !ok || len(token) < 32 || len(token) > 256 ||
		!ingest.EvidenceReference(src) || generation == 0 {
		return proof{}, false
	}
	for _, c := range token {
		if c <= ' ' || c > '~' {
			return proof{}, false
		}
	}
	return proof{source: src, generation: generation, token: sha256.Sum256([]byte(token))}, true
}

func (s *Store) receive(r *http.Request) (int, Receipt) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return http.StatusForbidden, Receipt{Code: "local_only"}
	}
	if r.URL.EscapedPath() != PushPath || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return http.StatusNotFound, Receipt{Code: "unknown_route"}
	}
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, Receipt{Code: "post_required"}
	}
	auth, ok := credentials(r.Header)
	if !ok {
		return rejection(errCredentials)
	}
	if _, _, err := s.check(auth); err != nil {
		return rejection(err)
	}
	seq := number(r.Header, SequenceHeader)
	if seq == 0 {
		return http.StatusBadRequest, Receipt{Code: "invalid_sequence"}
	}
	media, params, err := mime.ParseMediaType(single(r.Header, "Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return http.StatusUnsupportedMediaType, Receipt{Code: "json_required"}
	}
	if r.ContentLength > ingest.MaxRuntimeBytes {
		return rejection(reason("input_too_large"))
	}
	if r.Body == nil {
		return http.StatusBadRequest, Receipt{Code: "incomplete_body"}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, ingest.MaxRuntimeBytes+1))
	if err != nil || r.ContentLength >= 0 && int64(len(data)) != r.ContentLength {
		return http.StatusBadRequest, Receipt{Code: "incomplete_body"}
	}
	if len(data) > ingest.MaxRuntimeBytes {
		return rejection(reason("input_too_large"))
	}
	out, err := s.accept(r.Context(), auth, seq, data)
	if err != nil {
		return rejection(err)
	}
	switch out.Code {
	case string(errGap):
		return http.StatusConflict, out
	case "replayed":
		return http.StatusOK, out
	default:
		return http.StatusCreated, out
	}
}

func rejection(err error) (int, Receipt) {
	var code reason
	if !errors.As(err, &code) {
		code = errStorage
	}
	status := http.StatusBadRequest
	switch code {
	case errCredentials:
		status = http.StatusUnauthorized
	case errRevoked, errExpired, errEarly, errStale, "source_mismatch", "tenant_mismatch", "region_denied", "use_denied", "format_denied":
		status = http.StatusForbidden
	case errSequence, errBatch, errEvent:
		status = http.StatusConflict
	case "input_too_large", "too_many_records":
		status = http.StatusRequestEntityTooLarge
	case errStorage, errCorrupt, errClock, errBinding:
		status = http.StatusServiceUnavailable
	}
	return status, Receipt{Code: string(code)}
}
