package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	legacy          = "2025-11-25"
	modern          = "2026-07-28"
	protocolKey     = "io.modelcontextprotocol/protocolVersion"
	capabilitiesKey = "io.modelcontextprotocol/clientCapabilities"
	clientKey       = "io.modelcontextprotocol/clientInfo"
	serverKey       = "io.modelcontextprotocol/serverInfo"
)

type object map[string]json.RawMessage
type fields map[string]any
type request struct {
	id     any
	method string
	params object
}
type fault struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    fields `json:"data,omitempty"`
}

type response struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   *fault `json:"error,omitempty"`
}

func failure(id any, code int, message string) response {
	return response{JSONRPC: "2.0", ID: id, Error: &fault{Code: code, Message: message}}
}

func invalidParams(id any) response { return failure(id, -32602, "Invalid params") }
func invalidRequest() response      { return failure(nil, -32600, "Invalid request") }

func success(version string, id any, result fields) response {
	if version == modern {
		result["resultType"] = "complete"
		result["_meta"] = fields{serverKey: identity()}
	}
	return response{JSONRPC: "2.0", ID: id, Result: result}
}

func identity() fields     { return fields{"name": "catchclaw-review", "version": buildinfo.Version} }
func capabilities() fields { return fields{"resources": fields{}} }

func unsupported(id any, version, requested string) response {
	if _, err := time.Parse(time.DateOnly, requested); err != nil {
		return invalidParams(id)
	}
	code := -32602
	if version == modern {
		code = -32022
	}
	f := failure(id, code, "Unsupported protocol version")
	f.Error.Data = fields{"supported": []string{version}, "requested": requested}
	return f
}

func unavailable(version string, id any) response {
	code := -32002
	if version == modern {
		code = -32602
	}
	return failure(id, code, "Resource not found")
}

func only(obj object, names ...string) bool {
	for name := range obj {
		found := false
		for _, key := range names {
			if name == key {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func asObject(raw json.RawMessage) object {
	var obj object
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return obj
}

func asText(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}

// IDs are the only caller-provided strings reflected in normal responses.
// Restrict them to bounded opaque tokens or interoperable exact integers.
var opaqueID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func requestID(raw json.RawMessage) any {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	if raw[0] == '"' {
		value := asText(raw)
		if opaqueID.MatchString(value) {
			return value
		}
		return nil
	}
	var n int64
	if json.Unmarshal(raw, &n) != nil || n <= -(1<<53) || n >= 1<<53 {
		return nil
	}
	return n
}

func parse(raw []byte) (request, response) {
	var r request
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return r, failure(nil, -32700, "Parse error")
	}
	// Canonicalization rejects duplicate keys even in nested capability data.
	if bytes.Count(raw, []byte("{"))+bytes.Count(raw, []byte("[")) > 512 {
		return r, invalidRequest()
	}
	if _, err := evidence.Canonical(raw); err != nil {
		return r, invalidRequest()
	}
	obj := asObject(raw)
	r.method = asText(obj["method"])
	if !only(obj, "jsonrpc", "method", "id", "params") || asText(obj["jsonrpc"]) != "2.0" || r.method == "" {
		return r, invalidRequest()
	}
	if id, ok := obj["id"]; ok {
		r.id = requestID(id)
		if r.id == nil {
			return r, invalidRequest()
		}
	}
	r.params = object{}
	if p, ok := obj["params"]; ok {
		r.params = asObject(p)
	}
	return r, response{}
}

func implementation(raw json.RawMessage) bool {
	v := asObject(raw)
	return asText(v["name"]) != "" && asText(v["version"]) != ""
}

func metadataOK(version string, r request) response {
	meta, has := r.params["_meta"]
	fields := asObject(meta)
	if r.params == nil || has && fields == nil {
		return invalidParams(r.id)
	}
	if version == legacy {
		if fields[protocolKey] != nil || fields[capabilitiesKey] != nil || fields[clientKey] != nil {
			return invalidParams(r.id)
		}
		return response{}
	}
	requested := asText(fields[protocolKey])
	if requested == "" || asObject(fields[capabilitiesKey]) == nil ||
		fields[clientKey] != nil && !implementation(fields[clientKey]) {
		return invalidParams(r.id)
	}
	if requested != modern {
		return unsupported(r.id, modern, requested)
	}
	return response{}
}

// The launch configuration selects exactly one era. No request can switch
// protocols. Only the legacy transport retains a handshake and used IDs.
type protocol struct {
	version        string
	waiting, ready bool
	seen           map[any]bool
}

func (p *protocol) initialized(r request) {
	if p.version == legacy && p.waiting && only(r.params, "_meta") && metadataOK(legacy, r).Error == nil {
		p.ready = true
		p.waiting = false
	}
}

func (p *protocol) initialize(r request) response {
	if p.ready || p.waiting || !only(r.params, "protocolVersion", "capabilities", "clientInfo", "_meta") ||
		asObject(r.params["capabilities"]) == nil || !implementation(r.params["clientInfo"]) {
		return invalidParams(r.id)
	}
	if version := asText(r.params["protocolVersion"]); version != legacy {
		return unsupported(r.id, legacy, version)
	}
	p.waiting = true
	return success(legacy, r.id, fields{"protocolVersion": legacy, "capabilities": capabilities(), "serverInfo": identity()})
}

// A zero response queues only an authorized type of resource operation.
// Every other path is handled without consulting any material.
func (p *protocol) route(r request) response {
	if p.version == legacy {
		if p.seen[r.id] {
			return invalidRequest()
		}
		p.seen[r.id] = true
	}
	if invalid := metadataOK(p.version, r); invalid.Error != nil {
		return invalid
	}
	if p.version == modern && r.method == "server/discover" {
		if !only(r.params, "_meta") {
			return invalidParams(r.id)
		}
		return success(modern, r.id, fields{"supportedVersions": []string{modern}, "capabilities": capabilities()})
	}
	if p.version == legacy {
		if r.method == "initialize" {
			return p.initialize(r)
		}
		if r.method == "ping" && only(r.params, "_meta") {
			return success(legacy, r.id, fields{})
		}
		if !p.ready {
			return failure(r.id, -32601, "Method not found")
		}
	}
	switch r.method {
	case "resources/templates/list":
		if !only(r.params, "_meta") {
			return invalidParams(r.id)
		}
		return success(p.version, r.id, fields{"resourceTemplates": []fields{}})
	case "resources/list":
		if !only(r.params, "_meta") {
			return invalidParams(r.id)
		}
	case "resources/read":
		if !only(r.params, "_meta", "uri") || asText(r.params["uri"]) == "" {
			return invalidParams(r.id)
		}
		if asText(r.params["uri"]) != resourceURI {
			return unavailable(p.version, r.id)
		}
	default:
		return failure(r.id, -32601, "Method not found")
	}
	return response{}
}

func resource(version string, r request, s summary, ok bool) response {
	if r.method == "resources/list" {
		list := []fields{}
		if ok {
			list = append(list, fields{"uri": resourceURI, "name": "review-summary", "mimeType": "application/json"})
		}
		return success(version, r.id, fields{"resources": list})
	}
	if !ok {
		return unavailable(version, r.id)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return failure(r.id, -32603, "Internal error")
	}
	item := fields{"uri": resourceURI, "mimeType": "application/json", "text": string(data)}
	return success(version, r.id, fields{"contents": []fields{item}})
}
