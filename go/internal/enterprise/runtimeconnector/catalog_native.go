package runtimeconnector

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func nativeCatalogDocument(raw []byte) (any, bool) {
	if len(raw) > MaxDocumentBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil || value == nil || !boundedCatalog(value, 0) {
		return nil, false
	}
	// Reject exact duplicate keys throughout the native document, including
	// fields that remain local. Neither decoder errors nor raw data escape.
	if _, err := evidence.Canonical(raw); err != nil {
		return nil, false
	}
	return value, true
}

func boundedCatalog(value any, depth int) bool {
	if depth > 64 {
		return false
	}
	switch data := value.(type) {
	case object:
		for _, field := range data {
			if !boundedCatalog(field, depth+1) {
				return false
			}
		}
	case []any:
		for _, field := range data {
			if !boundedCatalog(field, depth+1) {
				return false
			}
		}
	}
	return true
}

// Check case aliases only for metadata we interpret. Native labels and
// environment names can contain arbitrary case and punctuation.
func exactNativeKeys(value object, keys ...string) bool {
	for name := range value {
		for _, key := range keys {
			if name != key && strings.EqualFold(name, key) {
				return false
			}
		}
	}
	return value != nil
}

func kubernetesRows(doc any, r AssetCatalogRegistration) ([]catalogRow, error) {
	list, _ := doc.(object)
	if !exactNativeKeys(list, "apiVersion", "kind", "metadata", "items") || list["apiVersion"] != "apps/v1" || list["kind"] != "DeploymentList" {
		return nil, errCatalogShape
	}
	metadata, _ := list["metadata"].(object)
	if !exactNativeKeys(metadata, "resourceVersion", "continue", "remainingItemCount") || asString(metadata["resourceVersion"]) != r.ListResourceVersion {
		return nil, errCatalogScope
	}
	if cursor, present := metadata["continue"]; present && cursor != "" {
		return nil, errCatalogIncomplete
	}
	if count, present := metadata["remainingItemCount"]; present && count != json.Number("0") {
		return nil, errCatalogIncomplete
	}
	items, ok := list["items"].([]any)
	if !ok || len(items) > ingest.MaxRuntimeRecords {
		return nil, errCatalogIncomplete
	}
	rows := make([]catalogRow, 0, len(items))
	for _, value := range items {
		entry, _ := value.(object)
		if !exactNativeKeys(entry, "apiVersion", "kind", "metadata") || !optionalExact(entry, "apiVersion", "apps/v1") || !optionalExact(entry, "kind", "Deployment") {
			return nil, errCatalogShape
		}
		meta, _ := entry["metadata"].(object)
		if !exactNativeKeys(meta, "namespace", "uid", "name", "resourceVersion", "creationTimestamp", "deletionTimestamp") ||
			asString(meta["namespace"]) != r.Namespace || !resourceVersion(asString(meta["resourceVersion"])) {
			return nil, errCatalogScope
		}
		uid, name := asString(meta["uid"]), asString(meta["name"])
		if !r.validIdentity(uid, name) {
			return nil, errCatalogBinding
		}
		created, ok := catalogTime(meta["creationTimestamp"], r.WindowEnd)
		if !ok {
			return nil, errCatalogTime
		}
		lifecycle := "active"
		if deletion := meta["deletionTimestamp"]; deletion != nil {
			deleted, err := time.Parse(time.RFC3339Nano, asString(deletion))
			if err != nil || deleted.IsZero() || deleted.Before(created) {
				return nil, errCatalogTime
			}
			// A deletion request does not prove that the workload was removed.
			lifecycle = "unknown"
		}
		rows = append(rows, catalogRow{UID: uid, Name: name, Lifecycle: lifecycle})
	}
	return rows, nil
}

func dockerRows(doc any, r AssetCatalogRegistration, bindings map[string]CatalogBinding) ([]catalogRow, error) {
	entries, ok := doc.([]any)
	if !ok || len(entries) > ingest.MaxRuntimeRecords {
		return nil, errCatalogIncomplete
	}
	rows := make([]catalogRow, 0, len(entries))
	for _, value := range entries {
		entry, _ := value.(object)
		if !exactNativeKeys(entry, "Id", "Name", "Created", "State") {
			return nil, errCatalogShape
		}
		uid, name := asString(entry["Id"]), asString(entry["Name"])
		if !r.validIdentity(uid, name) {
			return nil, errCatalogBinding
		}
		// The top-level Image content ID is distinct from Config.Image,
		// which can contain a tag or registry address. Keep both local.
		if expected := bindings[uid].ExpectedDigest; expected != "" {
			if !exactNativeKeys(entry, "Image") || asString(entry["Image"]) != expected {
				return nil, errCatalogVersion
			}
		}
		if _, ok := catalogTime(entry["Created"], r.WindowEnd); !ok {
			return nil, errCatalogTime
		}
		state, _ := entry["State"].(object)
		if !exactNativeKeys(state, "Status") {
			return nil, errCatalogShape
		}
		lifecycle := "unknown"
		switch asString(state["Status"]) {
		case "created", "running", "restarting", "paused", "exited":
			// The object is present, even if its process has stopped.
			lifecycle = "active"
		case "dead", "removing":
			// Inspect still returned the object. No retirement is established.
		default:
			return nil, errCatalogShape
		}
		rows = append(rows, catalogRow{UID: uid, Name: name, Lifecycle: lifecycle})
	}
	return rows, nil
}

func optionalExact(doc object, key, expected string) bool {
	value, present := doc[key]
	return !present || value == expected
}

func catalogTime(value any, end time.Time) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, asString(value))
	return t, err == nil && !t.IsZero() && !t.After(end)
}

func resourceVersion(value string) bool {
	return len(value) >= 1 && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool { return r < '!' || r > '~' }) == -1
}

func dnsName(value string) bool {
	if len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !dnsLabel(label) {
			return false
		}
	}
	return true
}

func dnsLabel(value string) bool {
	return len(value) >= 1 && len(value) <= 63 && value[0] != '-' && value[len(value)-1] != '-' &&
		strings.IndexFunc(value, func(r rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", r) }) == -1
}

func dockerID(value string) bool { return validID(value, 64) && strings.ToLower(value) == value }

func dockerImageDigest(value string) bool {
	hex, ok := strings.CutPrefix(value, evidence.HashPrefix)
	return ok && dockerID(hex)
}

func dockerName(value string) bool {
	name, ok := strings.CutPrefix(value, "/")
	if !ok || len(name) < 1 || len(name) > 255 {
		return false
	}
	if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rune(name[0])) {
		return false
	}
	return strings.IndexFunc(name, func(r rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-", r)
	}) == -1
}
