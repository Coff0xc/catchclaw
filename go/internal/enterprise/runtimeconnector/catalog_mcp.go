package runtimeconnector

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const errCatalogTransport reason = "asset_catalog_transport_mismatch"

func mcpCatalogFormat(format string) bool {
	return format == VSCodeMCPConfig || format == CopilotMCPConfig
}

func validMCPTransport(value string) bool {
	return value == "stdio" || value == "http" || value == "sse"
}

func prepareMCPBinding(binding CatalogBinding) (CatalogBinding, error) {
	if binding.Kind != "" && binding.Kind != "mcp_server" {
		return CatalogBinding{}, errBinding
	}
	if !validMCPTransport(binding.Transport) {
		return CatalogBinding{}, errCatalogTransport
	}
	// A configuration file provides no actual server release or process
	// observation. Never interpret package tags, commands or URLs as versions.
	if binding.Version != "" {
		return CatalogBinding{}, errCatalogVersion
	}
	binding.Kind = "mcp_server"
	return binding, nil
}

func mcpConfigRows(doc any, r AssetCatalogRegistration, bindings map[string]CatalogBinding) ([]catalogRow, error) {
	root, _ := doc.(object)
	if !exactNativeKeys(root, "servers", "mcpServers", "inputs", "sandbox", "$schema") {
		return nil, errCatalogShape
	}
	key := "mcpServers"
	if r.Format == VSCodeMCPConfig {
		key = "servers"
	}
	for name, value := range root {
		switch name {
		case key:
		case "$schema":
			if _, ok := value.(string); !ok {
				return nil, errCatalogShape
			}
		case "inputs":
			if _, ok := value.([]any); !ok || r.Format != VSCodeMCPConfig {
				return nil, errCatalogShape
			}
		case "sandbox":
			if _, ok := value.(object); !ok || r.Format != VSCodeMCPConfig {
				return nil, errCatalogShape
			}
		default:
			return nil, errCatalogShape
		}
	}
	servers, ok := root[key].(object)
	if !ok || len(servers) > ingest.MaxRuntimeRecords || len(servers) != len(bindings) {
		return nil, errCatalogIncomplete
	}
	byName := make(map[string]CatalogBinding, len(bindings))
	for _, b := range bindings {
		byName[b.Name] = b
	}
	rows := make([]catalogRow, 0, len(servers))
	for name, value := range servers {
		b, found := byName[name]
		if !found || !mcpServerName(name) {
			return nil, errCatalogBinding
		}
		entry, _ := value.(object)
		if !exactNativeKeys(entry, "type", "command", "url", "args", "env", "cwd", "envFile", "headers") {
			return nil, errCatalogShape
		}
		transport := asString(entry["type"])
		if !validMCPTransport(transport) || transport != b.Transport {
			return nil, errCatalogTransport
		}
		if !mcpEntryShape(entry, transport, r.Format) {
			return nil, errCatalogShape
		}
		// This is a configured slot, not an observed running server. No
		// command, endpoint, variable, header or config content escapes.
		rows = append(rows, catalogRow{UID: b.UID, Name: name, Lifecycle: "unknown"})
	}
	return rows, nil
}

func mcpServerName(name string) bool {
	return len(name) >= 1 && len(name) <= 256 && utf8.ValidString(name) && strings.TrimSpace(name) == name &&
		strings.IndexFunc(name, unicode.IsControl) == -1
}

// Validate only the declared transport shape. Native commands, URLs and
// variable references are opaque strings; no expansion, execution or access
// takes place, and no conclusion is drawn about configuration effectiveness.
func mcpEntryShape(entry object, transport, format string) bool {
	if transport == "stdio" {
		if !opaqueNonblank(entry["command"]) || hasAny(entry, "url", "headers") {
			return false
		}
		if args, present := entry["args"]; present && !stringArray(args) {
			return false
		}
		if env, present := entry["env"]; present && !mcpEnv(env, format == VSCodeMCPConfig) {
			return false
		}
		if cwd, present := entry["cwd"]; present {
			if _, ok := cwd.(string); !ok {
				return false
			}
		}
		if path, present := entry["envFile"]; present && (format != VSCodeMCPConfig || !opaqueNonblank(path)) {
			return false
		}
		return true
	}
	if !opaqueNonblank(entry["url"]) || hasAny(entry, "command", "args", "env", "cwd", "envFile") {
		return false
	}
	if headers, present := entry["headers"]; present && !mcpEnv(headers, false) {
		return false
	}
	return true
}

func opaqueNonblank(value any) bool {
	s, ok := value.(string)
	return ok && strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "\x00\r\n")
}

func hasAny(entry object, keys ...string) bool {
	for _, key := range keys {
		if _, present := entry[key]; present {
			return true
		}
	}
	return false
}

func stringArray(value any) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

func mcpEnv(value any, editor bool) bool {
	entries, ok := value.(object)
	if !ok {
		return false
	}
	for _, v := range entries {
		switch v.(type) {
		case string:
		case json.Number, nil:
			if !editor {
				return false
			}
		default:
			return false
		}
	}
	return true
}
