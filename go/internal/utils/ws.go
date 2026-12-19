package utils

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/coder/websocket"
)

type WSClient struct {
	conn     *websocket.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	timeout  time.Duration
	token    string
	openclaw bool
}

func WSConnect(wsURL, token string, timeout time.Duration, skipTLSVerify bool) (*WSClient, error) {
	if token != "" {
		sep := "?"
		if strings.Contains(wsURL, "?") {
			sep = "&"
		}
		wsURL = wsURL + sep + "token=" + url.QueryEscape(token)
	}

	ctx, cancel := context.WithCancel(context.Background())

	dialCtx, dialCancel := context.WithTimeout(ctx, timeout*2)
	defer dialCancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipTLSVerify},
				DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
			},
		},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("ws connect: %w", err)
	}

	return &WSClient{
		conn:    conn,
		ctx:     ctx,
		cancel:  cancel,
		timeout: timeout,
		token:   token,
	}, nil
}

func (c *WSClient) Close() {
	c.cancel()
	c.conn.Close(websocket.StatusNormalClosure, "done")
}

func (c *WSClient) Call(method string, params map[string]interface{}) (map[string]interface{}, error) {
	if c.openclaw {
		return c.callOpenClaw(method, params)
	}
	id := fmt.Sprintf("%d-%s", time.Now().UnixNano(), method)
	msg := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}

	data, _ := json.Marshal(msg)
	writeCtx, writeCancel := context.WithTimeout(context.Background(), c.timeout)
	defer writeCancel()
	if err := c.conn.Write(writeCtx, websocket.MessageText, data); err != nil {
		return nil, fmt.Errorf("ws send: %w", err)
	}

	readCtx, readCancel := context.WithTimeout(context.Background(), c.timeout)
	defer readCancel()

	for {
		_, raw, err := c.conn.Read(readCtx)
		if err != nil {
			return nil, fmt.Errorf("ws read: %w", err)
		}
		var val map[string]interface{}
		if err := json.Unmarshal(raw, &val); err != nil {
			continue
		}
		if val["type"] == "challenge" {
			continue
		}
		if val["id"] == id {
			return val, nil
		}
	}
}

func (c *WSClient) OpenClawHandshake(token string) (map[string]interface{}, error) {
	readCtx, readCancel := context.WithTimeout(context.Background(), c.timeout)
	_, raw, err := c.conn.Read(readCtx)
	readCancel()
	if err != nil {
		return nil, fmt.Errorf("ws challenge read: %w", err)
	}
	var event map[string]interface{}
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, fmt.Errorf("ws challenge decode: %w", err)
	}
	challenge, _ := event["payload"].(map[string]interface{})
	if event["event"] != "connect.challenge" {
		return nil, fmt.Errorf("ws expected connect.challenge, got %v", event["event"])
	}
	if token == "" {
		token = c.token
	}
	auth := map[string]interface{}{}
	if token != "" {
		auth["token"] = token
	}
	params := map[string]interface{}{
		"minProtocol": 3,
		"maxProtocol": 4,
		"client": map[string]interface{}{
			"id":       "cli",
			"version":  buildinfo.Version,
			"platform": runtime.GOOS,
			"mode":     "operator",
		},
		"role":        "operator",
		"scopes":      []string{"operator.read", "operator.write"},
		"caps":        []string{},
		"commands":    []string{},
		"permissions": map[string]interface{}{},
		"auth":        auth,
		"locale":      "en-US",
		"userAgent":   "catchclaw/" + buildinfo.Version,
	}
	if nonce, ok := challenge["nonce"].(string); ok && nonce != "" {
		params["challenge"] = map[string]interface{}{"nonce": nonce, "ts": challenge["ts"]}
	}
	payload, err := c.callOpenClaw("connect", params)
	if err != nil {
		return nil, err
	}
	c.openclaw = true
	return payload, nil
}

func (c *WSClient) callOpenClaw(method string, params map[string]interface{}) (map[string]interface{}, error) {
	id := fmt.Sprintf("%d-%s", time.Now().UnixNano(), method)
	msg := map[string]interface{}{
		"type":   "req",
		"id":     id,
		"method": method,
		"params": params,
	}
	data, _ := json.Marshal(msg)
	writeCtx, writeCancel := context.WithTimeout(context.Background(), c.timeout)
	defer writeCancel()
	if err := c.conn.Write(writeCtx, websocket.MessageText, data); err != nil {
		return nil, fmt.Errorf("ws send: %w", err)
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), c.timeout)
	defer readCancel()
	for {
		_, raw, err := c.conn.Read(readCtx)
		if err != nil {
			return nil, fmt.Errorf("ws read: %w", err)
		}
		var response map[string]interface{}
		if err := json.Unmarshal(raw, &response); err != nil {
			continue
		}
		if response["type"] != "res" || fmt.Sprint(response["id"]) != id {
			continue
		}
		ok, _ := response["ok"].(bool)
		if !ok {
			return nil, fmt.Errorf("ws %s failed: %v", method, response["error"])
		}
		if payload, ok := response["payload"].(map[string]interface{}); ok {
			return payload, nil
		}
		return response, nil
	}
}

func (c *WSClient) SendRaw(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	return c.conn.Write(ctx, websocket.MessageText, []byte(text))
}

func (c *WSClient) ReadNext() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	_, raw, err := c.conn.Read(ctx)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (c *WSClient) HasChallengeGate() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, raw, err := c.conn.Read(ctx)
	if err != nil {
		return false
	}
	text := string(raw)
	return strings.Contains(text, "challenge") || strings.Contains(text, "connect.challenge")
}

func (c *WSClient) Notify(method string, params interface{}) error {
	if c.openclaw {
		values, _ := params.(map[string]interface{})
		_, err := c.callOpenClaw(method, values)
		return err
	}
	msg := map[string]interface{}{"method": method}
	if params != nil {
		msg["params"] = params
	}
	data, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	return c.conn.Write(ctx, websocket.MessageText, data)
}

func WSGatewayURL(baseURL, token string) string {
	return BuildWSURL(baseURL, "/gateway")
}

func BuildWSURL(baseURL, path string) string {
	wsURL := strings.Replace(baseURL, "http://", "ws://", 1)
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1)
	return wsURL + path
}
