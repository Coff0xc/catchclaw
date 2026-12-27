package ingest

import "bytes"

// Normalized observation facts commonly consist of a small object with
// sorted keys, ordinary ASCII strings, arrays, integers and boolean values.
// If every byte is already the canonical representation, there is no need to
// decode the document into a generic tree, sort its keys and encode it again.
// Any other representation is deliberately left to the existing canonicalizer.
const maxPlainCanonicalBytes = 16 << 10
const maxPlainCanonicalDepth = 16

func plainCanonicalJSON(raw []byte) bool {
	if len(raw) == 0 || len(raw) > maxPlainCanonicalBytes {
		return false
	}
	reader := canonicalReader{raw: raw}
	return reader.value(0) && reader.pos == len(raw)
}

type canonicalReader struct {
	raw []byte
	pos int
}

func (r *canonicalReader) take(want byte) bool {
	if r.pos == len(r.raw) || r.raw[r.pos] != want {
		return false
	}
	r.pos++
	return true
}

func (r *canonicalReader) value(depth int) bool {
	if r.pos == len(r.raw) || depth > maxPlainCanonicalDepth {
		return false
	}
	switch r.raw[r.pos] {
	case '{':
		return r.object(depth)
	case '[':
		return r.array(depth)
	case '"':
		_, ok := r.string()
		return ok
	case 't':
		return r.literal("true")
	case 'f':
		return r.literal("false")
	case 'n':
		return r.literal("null")
	default:
		return r.integer()
	}
}

func (r *canonicalReader) object(depth int) bool {
	r.pos++ // '{'
	if r.take('}') {
		return true
	}
	var previous []byte
	for {
		key, ok := r.string()
		// Unescaped ASCII keys have the same order in the document as in
		// the UTF-8 canonical form. Strict ordering also rules out duplicates.
		if !ok || previous != nil && bytes.Compare(previous, key) >= 0 ||
			!r.take(':') || !r.value(depth+1) {
			return false
		}
		previous = key
		if r.take('}') {
			return true
		}
		if !r.take(',') {
			return false
		}
	}
}

func (r *canonicalReader) array(depth int) bool {
	r.pos++ // '['
	if r.take(']') {
		return true
	}
	for {
		if !r.value(depth + 1) {
			return false
		}
		if r.take(']') {
			return true
		}
		if !r.take(',') {
			return false
		}
	}
}

func (r *canonicalReader) string() ([]byte, bool) {
	if !r.take('"') {
		return nil, false
	}
	start := r.pos
	for r.pos < len(r.raw) {
		c := r.raw[r.pos]
		r.pos++
		if c == '"' {
			return r.raw[start : r.pos-1], true
		}
		if c == '\\' || c < 0x20 || c > 0x7e {
			// Escapes, Unicode and control characters require the reference
			// encoder's exact string normalization.
			return nil, false
		}
	}
	return nil, false
}

func (r *canonicalReader) literal(value string) bool {
	if !bytes.HasPrefix(r.raw[r.pos:], []byte(value)) {
		return false
	}
	r.pos += len(value)
	return true
}

func (r *canonicalReader) integer() bool {
	negative := r.take('-')
	if r.pos == len(r.raw) {
		return false
	}
	if r.take('0') {
		return !negative // canonicalization rewrites negative zero
	}
	c := r.raw[r.pos]
	if c < '1' || c > '9' {
		return false
	}
	r.pos++
	for r.pos < len(r.raw) {
		c = r.raw[r.pos]
		if c < '0' || c > '9' {
			break
		}
		r.pos++
	}
	// A decimal point, exponent or redundant digit after zero is not a
	// container delimiter and therefore fails the enclosing grammar.
	return true
}
