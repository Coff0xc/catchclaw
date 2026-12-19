package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type Hit struct {
	Token      string   `json:"token"`
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	QueryKeys  []string `json:"query_keys,omitempty"`
	RemoteAddr string   `json:"remote_addr,omitempty"`
	UserAgent  string   `json:"user_agent,omitempty"`
	Time       string   `json:"time"`
}

type Server struct {
	baseURL    string
	listener   net.Listener
	httpServer *http.Server
	mu         sync.Mutex
	tokens     map[string]struct{}
	hits       map[string][]Hit
	notify     chan struct{}
}

func Start(bind, publicBase string) (*Server, error) {
	if strings.TrimSpace(bind) == "" {
		bind = "127.0.0.1:0"
	}
	listener, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}
	baseURL, err := resolveBaseURL(listener.Addr(), publicBase)
	if err != nil {
		listener.Close()
		return nil, err
	}
	server := &Server{
		baseURL:  baseURL,
		listener: listener,
		tokens:   make(map[string]struct{}),
		hits:     make(map[string][]Hit),
		notify:   make(chan struct{}, 1),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", server.handle)
	server.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
	}
	go func() {
		_ = server.httpServer.Serve(listener)
	}()
	return server, nil
}

func resolveBaseURL(address net.Addr, publicBase string) (string, error) {
	_, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(publicBase) == "" {
		return "http://" + net.JoinHostPort("127.0.0.1", port), nil
	}
	publicBase = strings.ReplaceAll(strings.TrimSpace(publicBase), "{port}", port)
	parsed, err := url.Parse(publicBase)
	if err != nil {
		return "", err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("public base must be an http(s) URL")
	}
	if parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func (s *Server) BaseURL() string {
	return s.baseURL
}

func (s *Server) URL(label string) string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic("oob: cryptographic random source failed: " + err.Error())
	}
	token := hex.EncodeToString(raw)
	s.mu.Lock()
	s.tokens[token] = struct{}{}
	s.mu.Unlock()
	label = sanitizeLabel(label)
	if label == "" {
		return s.baseURL + "/o/" + token
	}
	return s.baseURL + "/o/" + token + "/" + url.PathEscape(label)
}

func (s *Server) Hits() []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []Hit
	for _, hits := range s.hits {
		all = append(all, hits...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time < all[j].Time })
	return all
}

func (s *Server) HitsFor(token string) []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Hit(nil), s.hits[token]...)
}

func (s *Server) Wait(ctx context.Context) (Hit, bool) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if hits := s.Hits(); len(hits) > 0 {
			return hits[0], true
		}
		select {
		case <-ctx.Done():
			return Hit{}, false
		case <-s.notify:
		case <-ticker.C:
		}
	}
}

func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.httpServer.Shutdown(ctx); err != nil {
		_ = s.listener.Close()
		return err
	}
	return nil
}

func (s *Server) handle(writer http.ResponseWriter, request *http.Request) {
	parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "o" {
		http.NotFound(writer, request)
		return
	}
	token := parts[1]
	s.mu.Lock()
	_, known := s.tokens[token]
	s.mu.Unlock()
	if !known {
		http.NotFound(writer, request)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(request.Body, 16<<10))
	queryKeys := make([]string, 0, len(request.URL.Query()))
	for key := range request.URL.Query() {
		queryKeys = append(queryKeys, key)
	}
	sort.Strings(queryKeys)
	hit := Hit{
		Token:      token,
		Method:     request.Method,
		Path:       request.URL.Path,
		QueryKeys:  queryKeys,
		RemoteAddr: request.RemoteAddr,
		UserAgent:  truncate(request.UserAgent(), 200),
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
	}
	s.mu.Lock()
	s.hits[token] = append(s.hits[token], hit)
	s.mu.Unlock()
	select {
	case s.notify <- struct{}{}:
	default:
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(writer, "ok\n")
}

func sanitizeLabel(label string) string {
	var builder strings.Builder
	for _, char := range strings.TrimSpace(label) {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z',
			char >= '0' && char <= '9', char == '-', char == '_':
			builder.WriteRune(char)
		default:
			builder.WriteByte('-')
		}
	}
	return strings.Trim(builder.String(), "-")
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
