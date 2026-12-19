package mcpprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
)

const (
	ModernProtocolVersion = "2026-07-28"
	LegacyProtocolVersion = "2025-11-25"
)

type Options struct {
	BaseURL          string
	Endpoint         string
	Token            string
	Headers          map[string]string
	Timeout          time.Duration
	SkipTLSVerify    bool
	ProtocolVersion  string
	ActiveValidation bool
}

type Client struct {
	baseURL          string
	endpointURL      string
	token            string
	headers          map[string]string
	timeout          time.Duration
	httpClient       *http.Client
	nextRequestID    atomic.Int64
	version          string
	sessionID        string
	modern           bool
	sse              *sseSession
	activeValidation bool
}

type sseSession struct {
	body     io.Closer
	events   <-chan sseEvent
	endpoint string
}

type sseEvent struct {
	Event string
	Data  string
}

type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("mcp http %d: %s", e.StatusCode, strings.TrimSpace(e.Body))
}

type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("mcp rpc %d: %s", e.Code, e.Message)
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type InitializeResult struct {
	ProtocolVersion string                 `json:"protocolVersion"`
	Capabilities    map[string]interface{} `json:"capabilities"`
	ServerInfo      ServerInfo             `json:"serverInfo"`
	Instructions    string                 `json:"instructions,omitempty"`
}

type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Tool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	InputSchema json.RawMessage        `json:"inputSchema,omitempty"`
	Annotations map[string]interface{} `json:"annotations,omitempty"`
}

type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

type Prompt struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type Content struct {
	Type     string          `json:"type"`
	Text     string          `json:"text,omitempty"`
	Data     string          `json:"data,omitempty"`
	MimeType string          `json:"mimeType,omitempty"`
	Resource json.RawMessage `json:"resource,omitempty"`
}

type ToolCallResult struct {
	Content           []Content       `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
}

func NewClient(options Options) *Client {
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: options.SkipTLSVerify,
		},
		Proxy: http.ProxyFromEnvironment,
	}
	headers := make(map[string]string, len(options.Headers))
	for key, value := range options.Headers {
		headers[key] = value
	}
	baseURL := strings.TrimRight(options.BaseURL, "/")
	client := &Client{
		baseURL:          baseURL,
		endpointURL:      resolveEndpointURL(baseURL, options.Endpoint),
		token:            options.Token,
		headers:          headers,
		timeout:          timeout,
		activeValidation: options.ActiveValidation,
		version:          options.ProtocolVersion,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if client.version == "" {
		client.version = LegacyProtocolVersion
	}
	return client
}

func resolveEndpointURL(baseURL, endpoint string) string {
	if endpoint == "" {
		endpoint = "/mcp"
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return endpoint
	}
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	return strings.TrimRight(baseURL, "/") + endpoint
}

func (c *Client) Close() {
	if c.sse != nil && c.sse.body != nil {
		_ = c.sse.body.Close()
		c.sse = nil
	}
}

func IsHTTPStatus(err error, statuses ...int) bool {
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	for _, status := range statuses {
		if httpErr.StatusCode == status {
			return true
		}
	}
	return false
}

func IsUnauthorized(err error) bool {
	return IsHTTPStatus(err, http.StatusUnauthorized, http.StatusForbidden)
}

func IsMethodNotFound(err error) bool {
	var rpcErr *RPCError
	return errors.As(err, &rpcErr) && rpcErr.Code == -32601
}

func (c *Client) rpcCall(ctx context.Context, method string, params interface{}, notification bool) (*RPCResponse, http.Header, error) {
	var id int64
	payload := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	if !notification {
		id = c.nextRequestID.Add(1)
		payload["id"] = id
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	target := c.endpointURL
	if c.sse != nil {
		target = c.sse.endpoint
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	for key, value := range c.headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Protocol-Version", c.version)
	request.Header.Set("Mcp-Method", method)
	if name := routedName(method, params); name != "" {
		request.Header.Set("Mcp-Name", name)
	}
	if c.sessionID != "" {
		request.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	responseHeaders := response.Header.Clone()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		return nil, responseHeaders, &HTTPError{StatusCode: response.StatusCode, Body: string(body)}
	}
	if notification {
		return nil, responseHeaders, nil
	}
	if response.StatusCode == http.StatusAccepted || response.StatusCode == http.StatusNoContent {
		if c.sse != nil {
			result, err := c.waitSSEResponse(ctx, id)
			return result, responseHeaders, err
		}
		return nil, responseHeaders, io.ErrUnexpectedEOF
	}
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") {
		result, err := readSSEResponse(response.Body, id)
		return result, responseHeaders, err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return nil, responseHeaders, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, responseHeaders, io.ErrUnexpectedEOF
	}
	result, ok := parseRPCResponse(body, id)
	if !ok {
		return nil, responseHeaders, fmt.Errorf("mcp response did not contain request id %d", id)
	}
	return result, responseHeaders, nil
}

func routedName(method string, params interface{}) string {
	values, ok := params.(map[string]interface{})
	if !ok {
		return ""
	}
	switch method {
	case "tools/call", "prompts/get":
		name, _ := values["name"].(string)
		return name
	case "resources/read":
		uri, _ := values["uri"].(string)
		return uri
	default:
		return ""
	}
}

func parseRPCResponse(data []byte, id int64) (*RPCResponse, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, false
		}
		for _, item := range batch {
			if response, ok := parseRPCResponse(item, id); ok {
				return response, true
			}
		}
		return nil, false
	}
	var envelope rpcEnvelope
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, false
	}
	if !idMatches(envelope.ID, id) || (envelope.Error == nil && envelope.Result == nil) {
		return nil, false
	}
	return &RPCResponse{
		JSONRPC: envelope.JSONRPC,
		ID:      envelope.ID,
		Result:  envelope.Result,
		Error:   envelope.Error,
	}, true
}

func idMatches(raw json.RawMessage, want int64) bool {
	if len(raw) == 0 {
		return false
	}
	var number int64
	if err := json.Unmarshal(raw, &number); err == nil {
		return number == want
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text == strconv.FormatInt(want, 10)
	}
	return false
}

func readSSEResponse(reader io.Reader, id int64) (*RPCResponse, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for {
		event, err := readSSEEvent(scanner)
		if err != nil {
			return nil, err
		}
		if response, ok := parseRPCResponse([]byte(event.Data), id); ok {
			return response, nil
		}
	}
}

func readSSEEvent(scanner *bufio.Scanner) (sseEvent, error) {
	var event sseEvent
	var data []string
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if event.Event != "" || len(data) > 0 {
				event.Data = strings.Join(data, "\n")
				return event, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event.Event = value
		case "data":
			data = append(data, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return sseEvent{}, err
	}
	if event.Event != "" || len(data) > 0 {
		event.Data = strings.Join(data, "\n")
		return event, nil
	}
	return sseEvent{}, io.EOF
}

func (c *Client) waitSSEResponse(ctx context.Context, id int64) (*RPCResponse, error) {
	if c.sse == nil {
		return nil, errors.New("mcp sse session is not connected")
	}
	for {
		select {
		case event, ok := <-c.sse.events:
			if !ok {
				return nil, io.EOF
			}
			if response, matched := parseRPCResponse([]byte(event.Data), id); matched {
				return response, nil
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) openLegacySSE(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/sse", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "text/event-stream")
	for key, value := range c.headers {
		request.Header.Set(key, value)
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		response.Body.Close()
		return &HTTPError{StatusCode: response.StatusCode, Body: string(body)}
	}
	events := make(chan sseEvent, 128)
	endpointCh := make(chan string, 1)
	go func() {
		defer close(events)
		defer response.Body.Close()
		scanner := bufio.NewScanner(response.Body)
		scanner.Buffer(make([]byte, 64<<10), 4<<20)
		for {
			event, err := readSSEEvent(scanner)
			if err != nil {
				return
			}
			if strings.EqualFold(event.Event, "endpoint") {
				select {
				case endpointCh <- strings.TrimSpace(event.Data):
				default:
				}
			}
			select {
			case events <- event:
			default:
			}
		}
	}()
	select {
	case endpoint := <-endpointCh:
		resolved, err := resolveSSEEndpoint(c.baseURL, endpoint)
		if err != nil {
			response.Body.Close()
			return err
		}
		c.sse = &sseSession{body: response.Body, events: events, endpoint: resolved}
		c.endpointURL = resolved
		return nil
	case <-ctx.Done():
		response.Body.Close()
		return ctx.Err()
	}
}

func resolveSSEEndpoint(baseURL, endpoint string) (string, error) {
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return endpoint, nil
	}
	base, err := url.Parse(strings.TrimRight(baseURL, "/") + "/")
	if err != nil {
		return "", err
	}
	reference, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(reference).String(), nil
}

func (c *Client) initializeLegacy(ctx context.Context, requestedVersion string) (*InitializeResult, error) {
	c.modern = false
	c.version = requestedVersion
	params := map[string]interface{}{
		"protocolVersion": requestedVersion,
		"capabilities":    map[string]interface{}{},
		"clientInfo": map[string]interface{}{
			"name":    "CatchClaw",
			"version": buildinfo.Version,
		},
	}
	response, headers, err := c.rpcCall(ctx, "initialize", params, false)
	if err != nil {
		return nil, err
	}
	if response.Error != nil {
		return nil, response.Error
	}
	if sessionID := headers.Get("Mcp-Session-Id"); sessionID != "" {
		c.sessionID = sessionID
	}
	var initialized InitializeResult
	if err := json.Unmarshal(response.Result, &initialized); err != nil {
		return nil, err
	}
	if initialized.ProtocolVersion != "" {
		c.version = initialized.ProtocolVersion
	}
	if _, _, err := c.rpcCall(ctx, "notifications/initialized", map[string]interface{}{}, true); err != nil {
		if IsUnauthorized(err) {
			return nil, err
		}
	}
	return &initialized, nil
}

func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for page := 0; page < 20; page++ {
		params := map[string]interface{}{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		response, _, err := c.rpcCall(ctx, "tools/list", params, false)
		if err != nil {
			return all, err
		}
		if response.Error != nil {
			return all, response.Error
		}
		var result struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(response.Result, &result); err != nil {
			return all, err
		}
		all = append(all, result.Tools...)
		if result.NextCursor == "" {
			break
		}
		cursor = result.NextCursor
	}
	return all, nil
}

func (c *Client) ListResources(ctx context.Context) ([]Resource, error) {
	var all []Resource
	cursor := ""
	for page := 0; page < 20; page++ {
		params := map[string]interface{}{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		response, _, err := c.rpcCall(ctx, "resources/list", params, false)
		if err != nil {
			return all, err
		}
		if response.Error != nil {
			return all, response.Error
		}
		var result struct {
			Resources  []Resource `json:"resources"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := json.Unmarshal(response.Result, &result); err != nil {
			return all, err
		}
		all = append(all, result.Resources...)
		if result.NextCursor == "" {
			break
		}
		cursor = result.NextCursor
	}
	return all, nil
}

func (c *Client) ListPrompts(ctx context.Context) ([]Prompt, error) {
	var all []Prompt
	cursor := ""
	for page := 0; page < 20; page++ {
		params := map[string]interface{}{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		response, _, err := c.rpcCall(ctx, "prompts/list", params, false)
		if err != nil {
			return all, err
		}
		if response.Error != nil {
			return all, response.Error
		}
		var result struct {
			Prompts    []Prompt `json:"prompts"`
			NextCursor string   `json:"nextCursor"`
		}
		if err := json.Unmarshal(response.Result, &result); err != nil {
			return all, err
		}
		all = append(all, result.Prompts...)
		if result.NextCursor == "" {
			break
		}
		cursor = result.NextCursor
	}
	return all, nil
}

func (c *Client) CallTool(ctx context.Context, name string, arguments map[string]interface{}) (*ToolCallResult, error) {
	if arguments == nil {
		arguments = map[string]interface{}{}
	}
	params := map[string]interface{}{"name": name, "arguments": arguments}
	response, _, err := c.rpcCall(ctx, "tools/call", params, false)
	if err != nil {
		return nil, err
	}
	if response.Error != nil {
		return nil, response.Error
	}
	var result ToolCallResult
	if err := json.Unmarshal(response.Result, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
