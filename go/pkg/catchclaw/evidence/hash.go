package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// HashPrefix labels every digest so a human and a machine can tell the
// algorithm apart from a bare hex string.
const HashPrefix = "sha256:"

var hashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// HashBytes returns the labelled SHA-256 digest of a payload.
func HashBytes(payload []byte) string {
	sum := sha256.Sum256(payload)
	return HashPrefix + hex.EncodeToString(sum[:])
}

// HashJSON returns the digest of a JSON document in canonical form, so two
// documents that differ only in key order or whitespace hash identically.
func HashJSON(raw []byte) (string, error) {
	canonical, err := Canonical(raw)
	if err != nil {
		return "", err
	}
	return HashBytes(canonical), nil
}

// HashValue returns the canonical-form digest of a Go value.
func HashValue(value any) (string, error) {
	canonical, err := CanonicalValue(value)
	if err != nil {
		return "", err
	}
	return HashBytes(canonical), nil
}

// IsHash reports whether a string is a well-formed labelled digest.
func IsHash(value string) bool {
	return hashPattern.MatchString(strings.TrimSpace(value))
}

// NormalizeDigest labels a bare hex digest as sha256 and lowercases it, so
// digests coming from different producers compare equal.
func NormalizeDigest(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.HasPrefix(value, HashPrefix) {
		return value
	}
	return HashPrefix + value
}

// ShortHash renders a digest as a compact, comparable label.
func ShortHash(value string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(value), HashPrefix)
	if len(trimmed) <= 12 {
		return trimmed
	}
	return trimmed[:12]
}

// EqualHash compares two digests tolerantly of whitespace and casing.
func EqualHash(a, b string) bool {
	na := strings.ToLower(strings.TrimSpace(a))
	nb := strings.ToLower(strings.TrimSpace(b))
	if na == nb {
		return true
	}
	return strings.TrimPrefix(na, HashPrefix) == strings.TrimPrefix(nb, HashPrefix) &&
		strings.TrimPrefix(na, HashPrefix) != ""
}

// MarshalCanonical serializes a value without HTML escaping. It is the JSON
// writer used everywhere an on-disk or hashed representation matters.
func MarshalCanonical(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return nil, fmt.Errorf("evidence: marshal %T: %w", value, err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
