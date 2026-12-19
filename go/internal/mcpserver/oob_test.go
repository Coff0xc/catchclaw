package mcpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestMCPOOBSessionLifecycle(t *testing.T) {
	server := New(Options{AuditLog: io.Discard})
	start := server.callTool("catchclaw_oob_start", json.RawMessage(`{"label":"scan"}`))
	if isErr, _ := start["isError"].(bool); isErr {
		t.Fatalf("start failed: %#v", start)
	}
	var session struct {
		ID          string `json:"id"`
		CallbackURL string `json:"callback_url"`
	}
	if err := json.Unmarshal([]byte(toolResultText(t, start)), &session); err != nil {
		t.Fatal(err)
	}
	if session.ID == "" || !strings.Contains(session.CallbackURL, "/o/") {
		t.Fatalf("session = %#v", session)
	}

	response, err := http.Get(session.CallbackURL + "?token=must-not-leak")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	pollArgs, _ := json.Marshal(map[string]interface{}{"id": session.ID, "wait": 2})
	poll := server.callTool("catchclaw_oob_poll", pollArgs)
	text := toolResultText(t, poll)
	if !strings.Contains(text, `"observed":true`) || !strings.Contains(text, `"query_keys":["token"]`) {
		t.Fatalf("poll result = %s", text)
	}
	if strings.Contains(text, "must-not-leak") {
		t.Fatalf("query value leaked: %s", text)
	}

	stopArgs, _ := json.Marshal(map[string]string{"id": session.ID})
	stop := server.callTool("catchclaw_oob_stop", stopArgs)
	if isErr, _ := stop["isError"].(bool); isErr {
		t.Fatalf("stop failed: %#v", stop)
	}
}

func toolResultText(t *testing.T, result map[string]interface{}) string {
	t.Helper()
	content, ok := result["content"].([]map[string]interface{})
	if !ok || len(content) == 0 {
		t.Fatalf("unexpected tool result: %#v", result)
	}
	text, _ := content[0]["text"].(string)
	return text
}
