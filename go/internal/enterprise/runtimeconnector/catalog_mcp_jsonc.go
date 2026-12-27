package runtimeconnector

import (
	"bytes"
	"unicode/utf8"
)

// editorJSONC handles the documented VS Code comment and trailing-comma
// conventions. Replace lexical comments with whitespace to avoid joining
// tokens, preserve quoted bytes, and leave normal JSON/duplicate/depth
// validation to nativeCatalogDocument. The raw export digest is checked
// before this transformation.
func editorJSONC(raw []byte) ([]byte, bool) {
	if len(raw) > MaxDocumentBytes || !utf8.Valid(raw) {
		return nil, false
	}
	data := bytes.Clone(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			end, ok := quotedEnd(data, i)
			if !ok {
				return nil, false
			}
			i = end
		case '/':
			if i+1 >= len(data) {
				continue
			}
			switch data[i+1] {
			case '/':
				end := i + 2
				for end < len(data) && data[end] != '\n' && data[end] != '\r' {
					end++
				}
				blankComment(data[i:end])
				i = end - 1
			case '*':
				end := bytes.Index(data[i+2:], []byte("*/"))
				if end < 0 {
					return nil, false
				}
				end += i + 4
				blankComment(data[i:end])
				i = end - 1
			}
		}
	}
	if !removeTrailingCommas(data) {
		return nil, false
	}
	return data, true
}

func quotedEnd(data []byte, start int) (int, bool) {
	for i := start + 1; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '"':
			return i, true
		}
	}
	return 0, false
}

func blankComment(data []byte) {
	for i, b := range data {
		if b != '\n' && b != '\r' {
			data[i] = ' '
		}
	}
}

func jsonSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

func removeTrailingCommas(data []byte) bool {
	var previous byte
	for i := 0; i < len(data); i++ {
		b := data[i]
		if jsonSpace(b) {
			continue
		}
		if b == '"' {
			end, ok := quotedEnd(data, i)
			if !ok {
				return false
			}
			i = end
		} else if b == ',' {
			next := i + 1
			for next < len(data) && jsonSpace(data[next]) {
				next++
			}
			if next < len(data) && (data[next] == ']' || data[next] == '}') {
				if previous == 0 || previous == '[' || previous == '{' || previous == ',' || previous == ':' {
					return false
				}
				data[i] = ' '
				continue
			}
		}
		previous = b
	}
	return true
}
