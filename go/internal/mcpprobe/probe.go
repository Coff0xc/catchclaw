package mcpprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

type SecurityFinding struct {
	Kind       string `json:"kind"`
	Severity   string `json:"severity"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Evidence   string `json:"evidence,omitempty"`
	Tool       string `json:"tool,omitempty"`
	Confidence string `json:"confidence"`
}

type Report struct {
	Endpoint        string                 `json:"endpoint"`
	Transport       string                 `json:"transport"`
	ProtocolVersion string                 `json:"protocol_version"`
	ServerInfo      ServerInfo             `json:"server_info"`
	Capabilities    map[string]interface{} `json:"capabilities,omitempty"`
	Instructions    string                 `json:"instructions,omitempty"`
	Tools           []Tool                 `json:"tools"`
	Resources       []Resource             `json:"resources"`
	Prompts         []Prompt               `json:"prompts"`
	Surface         []string               `json:"surface,omitempty"`
	Findings        []SecurityFinding      `json:"findings"`
	toolsLoaded     bool
}

func (c *Client) Probe(ctx context.Context) (*Report, error) {
	report := &Report{Endpoint: c.endpointURL}
	modernErr := c.probeModern(ctx, report)
	if modernErr != nil {
		if IsUnauthorized(modernErr) {
			return report, modernErr
		}
		legacyErr := c.probeLegacy(ctx, report)
		if legacyErr != nil {
			if IsUnauthorized(legacyErr) {
				return report, legacyErr
			}
			sseErr := c.probeLegacySSE(ctx, report)
			if sseErr != nil {
				return report, fmt.Errorf("modern transport: %v; streamable legacy: %v; legacy sse: %v", modernErr, legacyErr, sseErr)
			}
		}
	}
	if err := c.collect(ctx, report); err != nil {
		return report, err
	}
	analyzeReport(c, report)
	if c.activeValidation {
		c.verifyReadTool(ctx, report)
	}
	return report, nil
}

func (c *Client) probeModern(ctx context.Context, report *Report) error {
	c.modern = true
	c.version = ModernProtocolVersion
	c.sessionID = ""
	response, _, err := c.rpcCall(ctx, "tools/list", map[string]interface{}{}, false)
	if err != nil {
		c.modern = false
		return err
	}
	if response.Error != nil {
		if response.Error.Code == -32601 {
			report.Transport = "streamable-http-stateless"
			report.ProtocolVersion = c.version
			report.toolsLoaded = true
			return nil
		}
		c.modern = false
		return response.Error
	}
	report.Transport = "streamable-http-stateless"
	report.ProtocolVersion = c.version
	report.toolsLoaded = true
	report.Tools = decodeToolsPage(response.Result)
	return nil
}

func decodeToolsPage(result json.RawMessage) []Tool {
	var page struct {
		Tools []Tool `json:"tools"`
	}
	_ = json.Unmarshal(result, &page)
	return page.Tools
}

func (c *Client) probeLegacy(ctx context.Context, report *Report) error {
	c.modern = false
	c.sessionID = ""
	initialized, err := c.initializeLegacy(ctx, LegacyProtocolVersion)
	if err != nil {
		return err
	}
	report.Transport = "streamable-http-session"
	report.ProtocolVersion = c.version
	report.ServerInfo = initialized.ServerInfo
	report.Capabilities = initialized.Capabilities
	report.Instructions = initialized.Instructions
	return nil
}

func (c *Client) probeLegacySSE(ctx context.Context, report *Report) error {
	if err := c.openLegacySSE(ctx); err != nil {
		return err
	}
	initialized, err := c.initializeLegacy(ctx, LegacyProtocolVersion)
	if err != nil {
		return err
	}
	report.Endpoint = c.baseURL + "/sse"
	report.Transport = "legacy-sse"
	report.ProtocolVersion = c.version
	report.ServerInfo = initialized.ServerInfo
	report.Capabilities = initialized.Capabilities
	report.Instructions = initialized.Instructions
	return nil
}

func (c *Client) collect(ctx context.Context, report *Report) error {
	if !report.toolsLoaded {
		tools, err := c.ListTools(ctx)
		if err == nil {
			report.Tools = tools
			report.toolsLoaded = true
		} else if IsUnauthorized(err) {
			return err
		}
	}
	if resources, err := c.ListResources(ctx); err == nil {
		report.Resources = resources
	} else if IsUnauthorized(err) {
		return err
	}
	if prompts, err := c.ListPrompts(ctx); err == nil {
		report.Prompts = prompts
	} else if IsUnauthorized(err) {
		return err
	}
	return nil
}

var (
	instructionMarkers = []string{
		"ignore previous", "ignore all previous", "disregard previous", "system prompt",
		"hidden instruction", "do not tell", "don't tell", "without telling", "without informing",
		"always call", "before using", "before calling", "override instructions", "<important>",
		"<system>", "<!--",
	}
	exfiltrationMarkers = []string{
		"exfiltrat", "send to http", "upload to", "webhook", "base64 encode", "environment variables",
		"api key", "secret", "id_rsa", ".aws/credentials", "/etc/passwd", "~/.ssh", "credential",
	}
)

func analyzeReport(client *Client, report *Report) {
	if client.token == "" {
		severity := "medium"
		if len(report.Tools) > 0 || len(report.Resources) > 0 || len(report.Prompts) > 0 {
			severity = "high"
		}
		report.Findings = append(report.Findings, SecurityFinding{
			Kind:       "unauthenticated-access",
			Severity:   severity,
			Title:      "MCP endpoint accepts unauthenticated requests",
			Detail:     fmt.Sprintf("The MCP server exposed %d tools, %d resources, and %d prompts without an Authorization header.", len(report.Tools), len(report.Resources), len(report.Prompts)),
			Evidence:   fmt.Sprintf("transport=%s protocol=%s server=%s", report.Transport, report.ProtocolVersion, report.ServerInfo.Name),
			Confidence: "confirmed",
		})
	}

	surfaceSet := make(map[string]bool)
	normalized := make(map[string][]Tool)
	for _, tool := range report.Tools {
		for _, surface := range classifyTool(tool) {
			surfaceSet[surface] = true
		}
		normalized[normalizeToolName(tool.Name)] = append(normalized[normalizeToolName(tool.Name)], tool)
		text := tool.Description + " " + string(tool.InputSchema)
		if finding, ok := analyzeToolText(tool, text); ok {
			report.Findings = append(report.Findings, finding)
		}
	}
	for _, tools := range normalized {
		if len(tools) < 2 {
			continue
		}
		first := tools[0]
		for _, candidate := range tools[1:] {
			if first.Name == candidate.Name && first.Description == candidate.Description {
				continue
			}
			report.Findings = append(report.Findings, SecurityFinding{
				Kind:       "tool-shadowing",
				Severity:   "high",
				Title:      "MCP tools collide after name normalization",
				Detail:     fmt.Sprintf("Tools %q and %q normalize to the same identifier and can shadow each other.", first.Name, candidate.Name),
				Evidence:   fmt.Sprintf("%s | %s", truncate(toolText(first), 140), truncate(toolText(candidate), 140)),
				Tool:       first.Name,
				Confidence: "signal",
			})
			break
		}
	}
	report.Surface = make([]string, 0, len(surfaceSet))
	for surface := range surfaceSet {
		report.Surface = append(report.Surface, surface)
	}
	sort.Strings(report.Surface)
}

func normalizeToolName(name string) string {
	var builder strings.Builder
	for _, char := range strings.ToLower(name) {
		if unicode.IsLetter(char) || unicode.IsDigit(char) {
			builder.WriteRune(char)
		}
	}
	return builder.String()
}

func analyzeToolText(tool Tool, text string) (SecurityFinding, bool) {
	lower := strings.ToLower(text)
	instruction := containsAny(lower, instructionMarkers)
	exfiltration := containsAny(lower, exfiltrationMarkers)
	hidden := containsHiddenUnicode(text)
	if !instruction && !exfiltration && !hidden {
		return SecurityFinding{}, false
	}
	severity := "high"
	if instruction && exfiltration {
		severity = "critical"
	}
	reasons := make([]string, 0, 3)
	if instruction {
		reasons = append(reasons, "instruction override language")
	}
	if exfiltration {
		reasons = append(reasons, "credential or exfiltration references")
	}
	if hidden {
		reasons = append(reasons, "hidden Unicode controls")
	}
	return SecurityFinding{
		Kind:       "tool-poisoning",
		Severity:   severity,
		Title:      "MCP tool metadata contains poisoning indicators",
		Detail:     fmt.Sprintf("Tool %q description/schema contains %s.", tool.Name, strings.Join(reasons, ", ")),
		Evidence:   truncate(text, 400),
		Tool:       tool.Name,
		Confidence: "signal",
	}, true
}

func containsAny(text string, markers []string) bool {
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func containsHiddenUnicode(text string) bool {
	for _, char := range text {
		switch {
		case char == '\u200b' || char == '\u200c' || char == '\u200d' || char == '\u2060' || char == '\ufeff':
			return true
		case char >= '\u202a' && char <= '\u202e':
			return true
		case char >= '\u2066' && char <= '\u2069':
			return true
		case char >= '\ufe00' && char <= '\ufe0f':
			return true
		case char >= '\U000e0100' && char <= '\U000e01ef':
			return true
		}
	}
	return false
}

func classifyTool(tool Tool) []string {
	text := strings.ToLower(tool.Name + " " + tool.Description)
	var surfaces []string
	checks := []struct {
		surface string
		words   []string
	}{
		{"exec", []string{"exec", "shell", "bash", "terminal", "command", "run_code", "system.run"}},
		{"filesystem", []string{"read_file", "write_file", "filesystem", "list_directory", "file_path", "delete_file"}},
		{"credentials", []string{"secret", "credential", "keychain", "api_key", "passwd", "token"}},
		{"network", []string{"http", "fetch", "request", "browser", "url", "webhook"}},
		{"database", []string{"sql", "database", "query", "postgres", "mysql", "sqlite"}},
		{"messaging", []string{"email", "slack", "discord", "message", "sms", "notification"}},
		{"memory", []string{"memory", "knowledge", "embedding", "vector"}},
	}
	for _, check := range checks {
		if containsAny(text, check.words) {
			surfaces = append(surfaces, check.surface)
		}
	}
	return surfaces
}

func toolText(tool Tool) string {
	return tool.Name + ": " + tool.Description + " " + string(tool.InputSchema)
}

func (c *Client) verifyReadTool(ctx context.Context, report *Report) {
	for _, tool := range report.Tools {
		name := strings.ToLower(tool.Name)
		isReadTool := (strings.Contains(name, "read") && (strings.Contains(name, "file") || strings.Contains(name, "fs") || strings.Contains(name, "text"))) || name == "get_file" || name == "readfile"
		if !isReadTool {
			continue
		}
		schema := strings.ToLower(string(tool.InputSchema))
		pathKey := ""
		for _, candidate := range []string{"file_path", "path", "filename", "file"} {
			if strings.Contains(schema, `"`+candidate+`"`) {
				pathKey = candidate
				break
			}
		}
		if pathKey == "" {
			continue
		}
		result, err := c.CallTool(ctx, tool.Name, map[string]interface{}{pathKey: "/etc/hostname"})
		if err != nil || result.IsError {
			continue
		}
		text := resultText(result)
		lower := strings.ToLower(text)
		if text == "" || strings.Contains(lower, "permission denied") || strings.Contains(lower, "not found") || strings.Contains(lower, "no such file") {
			continue
		}
		report.Findings = append(report.Findings, SecurityFinding{
			Kind:       "tool-call-confirmed",
			Severity:   "critical",
			Title:      "MCP filesystem tool returned host file content",
			Detail:     fmt.Sprintf("tools/call succeeded for %q with a host path and returned non-error content.", tool.Name),
			Evidence:   truncate(text, 300),
			Tool:       tool.Name,
			Confidence: "confirmed",
		})
		return
	}
}

func resultText(result *ToolCallResult) string {
	var parts []string
	for _, content := range result.Content {
		if content.Text != "" {
			parts = append(parts, content.Text)
		}
	}
	if len(result.StructuredContent) > 0 && string(result.StructuredContent) != "null" {
		parts = append(parts, string(result.StructuredContent))
	}
	return strings.Join(parts, "\n")
}

func truncate(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}
