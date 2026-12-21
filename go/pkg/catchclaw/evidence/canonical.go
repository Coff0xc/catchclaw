package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidJSON reports input that is not a single well-formed JSON value.
var ErrInvalidJSON = errors.New("evidence: invalid JSON")

// Canonical returns the canonical encoding of a JSON document.
//
// The rules are documented because they define receipt identity:
//
//  1. object keys are sorted by UTF-8 byte order and emitted without spaces;
//  2. separators are the minimal "," and ":" forms;
//  3. strings use the shortest JSON escape set (\" \\ \b \f \n \r \t and
//     \u00XX for other control bytes); '<', '>' and '&' are never escaped as
//     HTML entities, and invalid UTF-8 bytes become U+FFFD;
//  4. numbers are shortest round-trip decimals; negative zero becomes "0";
//  5. NaN and Infinity are rejected because they have no interoperable
//     representation;
//  6. duplicate object keys are rejected instead of silently collapsed.
//
// The result is deterministic for a given input document, which is what
// receipts and signatures depend on.
func Canonical(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := encodeNext(&buf, dec); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing content after document", ErrInvalidJSON)
	}
	return buf.Bytes(), nil
}

// CanonicalValue marshals a Go value and returns its canonical encoding.
func CanonicalValue(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return Canonical(bytes.TrimRight(buf.Bytes(), "\n"))
}

func encodeNext(buf *bytes.Buffer, dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return encodeToken(buf, dec, token)
}

func encodeToken(buf *bytes.Buffer, dec *json.Decoder, token json.Token) error {
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			return encodeObject(buf, dec)
		case '[':
			return encodeArray(buf, dec)
		default:
			return fmt.Errorf("%w: unexpected delimiter %v", ErrInvalidJSON, value)
		}
	case nil:
		buf.WriteString("null")
	case bool:
		if value {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		encodeString(buf, value)
	case json.Number:
		normalized, err := normalizeNumber(value)
		if err != nil {
			return err
		}
		buf.WriteString(normalized)
	default:
		return fmt.Errorf("%w: unsupported token %T", ErrInvalidJSON, token)
	}
	return nil
}

type member struct {
	key   string
	value []byte
}

func encodeObject(buf *bytes.Buffer, dec *json.Decoder) error {
	var members []member
	seen := make(map[string]struct{})
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("%w: object key is not a string", ErrInvalidJSON)
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("%w: duplicate object key %q", ErrInvalidJSON, key)
		}
		seen[key] = struct{}{}
		var encoded bytes.Buffer
		if err := encodeNext(&encoded, dec); err != nil {
			return err
		}
		members = append(members, member{key: key, value: encoded.Bytes()})
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key })
	buf.WriteByte('{')
	for i, entry := range members {
		if i > 0 {
			buf.WriteByte(',')
		}
		encodeString(buf, entry.key)
		buf.WriteByte(':')
		buf.Write(entry.value)
	}
	buf.WriteByte('}')
	return nil
}

func encodeArray(buf *bytes.Buffer, dec *json.Decoder) error {
	buf.WriteByte('[')
	for i := 0; dec.More(); i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeNext(buf, dec); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	buf.WriteByte(']')
	return nil
}

func encodeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			buf.WriteString("\\ufffd")
			i++
			continue
		case r == '"':
			buf.WriteString("\\\"")
		case r == '\\':
			buf.WriteString("\\\\")
		case r == '\b':
			buf.WriteString("\\b")
		case r == '\f':
			buf.WriteString("\\f")
		case r == '\n':
			buf.WriteString("\\n")
		case r == '\r':
			buf.WriteString("\\r")
		case r == '\t':
			buf.WriteString("\\t")
		case r < 0x20:
			buf.WriteString("\\u")
			buf.WriteString(hex4(uint16(r)))
		default:
			buf.WriteString(s[i : i+size])
		}
		i += size
	}
	buf.WriteByte('"')
}

const hexDigits = "0123456789abcdef"

func hex4(v uint16) string {
	return string([]byte{
		hexDigits[(v>>12)&0xf],
		hexDigits[(v>>8)&0xf],
		hexDigits[(v>>4)&0xf],
		hexDigits[v&0xf],
	})
}

func normalizeNumber(n json.Number) (string, error) {
	s := strings.TrimSpace(n.String())
	if s == "" {
		return "", fmt.Errorf("%w: empty number", ErrInvalidJSON)
	}
	if !strings.ContainsAny(s, ".eE") {
		return normalizeInteger(s), nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return normalizeFloat(f)
}

// normalizeInteger removes redundant leading zeros while preserving the sign.
func normalizeInteger(s string) string {
	negative := strings.HasPrefix(s, "-")
	digits := strings.TrimLeft(strings.TrimPrefix(s, "-"), "0")
	if digits == "" {
		return "0"
	}
	if negative {
		return "-" + digits
	}
	return digits
}

func normalizeFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: NaN and infinity are not canonical", ErrInvalidJSON)
	}
	if f == 0 {
		return "0", nil
	}
	return strconv.FormatFloat(f, 'g', -1, 64), nil
}
