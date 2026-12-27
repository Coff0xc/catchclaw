package runtimeconnector

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const errCatalogVersion reason = "asset_catalog_version_mismatch"

// The Ollama list describes model entries; it does not expose an immutable
// slot ID. The operator supplies a stable opaque identity and approves the
// exact model name and any expected content digest independently.
func prepareOllamaBinding(binding CatalogBinding) (CatalogBinding, error) {
	if binding.Kind != "" && binding.Kind != "model" {
		return CatalogBinding{}, errBinding
	}
	digest, ok := ollamaDigest(binding.ExpectedDigest)
	if !ok || binding.Version != "" {
		return CatalogBinding{}, errCatalogVersion
	}
	binding.Kind = "model"
	binding.ExpectedDigest, binding.Version = digest, digest
	return binding, nil
}

func ollamaRows(doc any, r AssetCatalogRegistration, bindings map[string]CatalogBinding) ([]catalogRow, error) {
	list, _ := doc.(object)
	// The native list is one complete models array without a pagination or
	// error envelope. Native details on individual models remain local.
	if !exactNativeKeys(list, "models") || len(list) != 1 {
		return nil, errCatalogShape
	}
	models, ok := list["models"].([]any)
	if !ok || len(models) > ingest.MaxRuntimeRecords || len(models) != len(bindings) {
		return nil, errCatalogIncomplete
	}
	byName := make(map[string]CatalogBinding, len(bindings))
	for _, b := range bindings {
		byName[b.Name] = b
	}
	rows := make([]catalogRow, 0, len(models))
	for _, value := range models {
		entry, _ := value.(object)
		if !exactNativeKeys(entry, "name", "model", "modified_at", "size", "digest") {
			return nil, errCatalogShape
		}
		name := asString(entry["name"])
		b, found := byName[name]
		if !found || !ollamaModelName(name) || !optionalExact(entry, "model", name) {
			return nil, errCatalogBinding
		}
		if _, ok := catalogTime(entry["modified_at"], r.WindowEnd); !ok {
			return nil, errCatalogTime
		}
		if size, present := entry["size"]; present && !validModelSize(size) {
			return nil, errCatalogShape
		}
		digest, ok := modelEntryDigest(entry)
		if !ok || digest != b.ExpectedDigest {
			return nil, errCatalogVersion
		}
		// Presence is a catalog observation, not evidence of invocation,
		// model loading, location of model weights or network accessibility.
		rows = append(rows, catalogRow{UID: b.UID, Name: name, Lifecycle: "active"})
	}
	return rows, nil
}

func ollamaModelName(name string) bool {
	return len(name) >= 1 && len(name) <= 256 && !strings.HasPrefix(name, "/") && !strings.HasSuffix(name, "/") &&
		!strings.Contains(name, "//") && strings.IndexFunc(name, func(r rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/", r)
	}) == -1
}

func ollamaDigest(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	value = strings.TrimPrefix(value, evidence.HashPrefix)
	if !validID(value, 64) || strings.ToLower(value) != value {
		return "", false
	}
	return evidence.HashPrefix + value, true
}

func modelEntryDigest(entry object) (string, bool) {
	if value, present := entry["digest"]; present {
		digest, ok := value.(string)
		if !ok {
			return "", false
		}
		return ollamaDigest(digest)
	}
	return "", true
}

func validModelSize(value any) bool {
	text, ok := value.(json.Number)
	if !ok {
		return false
	}
	n, err := strconv.ParseInt(string(text), 10, 64)
	return err == nil && n >= 0 && strconv.FormatInt(n, 10) == string(text)
}
