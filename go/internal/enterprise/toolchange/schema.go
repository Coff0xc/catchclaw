package toolchange

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

var dimensions = []string{"input", "output", "description", "version"}

func part(s string) bool { return slices.Contains(dimensions, s) }

const (
	dialect  = "https://json-schema.org/draft/2020-12/schema"
	maxAtoms = 384
)

type position struct{ part, path string }
type atoms map[position]string

func (a atoms) note(path, value string) {
	if value != "" {
		a[position{"description", path}] = value
	}
}

type shape struct {
	facts atoms
	part  string
	nodes int
}

// Only normalize operations for which this profile knows the semantics.
// Unknown keywords or unhandled values invalidate the comparison.
func (s *shape) add(path, value string) {
	s.facts[position{s.part, path}] = value
}

func stringSet(v any, limit int) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > limit {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		value, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, value)
	}
	slices.Sort(out)
	return out, unique(out, limit)
}

func (s *shape) object(m map[string]any, path string, depth int) bool {
	props := map[string]any{}
	if x, ok := m["properties"]; ok {
		var valid bool
		props, valid = x.(map[string]any)
		if !valid || len(props) > 32 {
			return false
		}
	}
	for name, value := range props {
		if !ids(name) || !s.node(value, path+"/properties/"+name, depth+1) {
			return false
		}
	}
	if x, ok := m["required"]; ok {
		fields, valid := stringSet(x, 32)
		if !valid {
			return false
		}
		for _, f := range fields {
			if _, found := props[f]; !found {
				return false
			}
			s.add(path+"/required/"+f, "true")
		}
	}
	extra := true
	if v, ok := m["additionalProperties"]; ok {
		var valid bool
		extra, valid = v.(bool)
		if !valid {
			return false
		}
	}
	s.add(path+"/additionalProperties", strconv.FormatBool(extra))
	return true
}

func (s *shape) bounds(m map[string]any, path, lo, hi string, minValue int64) bool {
	const limit int64 = 1_000_000_000_000
	lower := minValue
	for _, k := range []string{lo, hi} {
		x, found := m[k]
		if !found {
			continue
		}
		n, ok := x.(json.Number)
		if !ok {
			return false
		}
		value, err := n.Int64()
		if err != nil || value < lower || value > limit {
			return false
		}
		lower = value
		s.add(path+"/"+k, strconv.FormatInt(value, 10))
	}
	return true
}

func (s *shape) node(value any, path string, depth int) bool {
	s.nodes++
	m, ok := value.(map[string]any)
	if !ok || depth > 5 || s.nodes > 64 || len(s.facts) > maxAtoms {
		return false
	}
	typ, ok := m["type"].(string)
	if !ok {
		return false
	}
	for keyword, x := range m {
		switch keyword {
		case "type":
		case "$schema":
			if depth != 0 || x != dialect {
				return false
			}
		case "title", "description":
			label, ok := x.(string)
			if !ok || !annotation(label) {
				return false
			}
			// Keep wording private, including additions/removals of empty labels.
			s.facts[position{"description", path + "/" + keyword}] = label
		case "properties", "required", "additionalProperties":
			if typ != "object" {
				return false
			}
		case "items":
			if typ != "array" {
				return false
			}
		case "enum", "minLength", "maxLength":
			if typ != "string" {
				return false
			}
		case "maximum", "minimum":
			if typ != "number" && typ != "integer" {
				return false
			}
		default:
			return false
		}
	}
	s.add(path+"/type", typ)
	switch typ {
	case "object":
		return s.object(m, path, depth)
	case "array":
		return s.node(m["items"], path+"/items", depth+1)
	case "integer", "number":
		return s.bounds(m, path, "minimum", "maximum", -1_000_000_000_000)
	case "string":
		if values, ok := m["enum"]; ok {
			enums, valid := stringSet(values, 16)
			if !valid || len(enums) == 0 {
				return false
			}
			s.add(path+"/enum", strings.Join(enums, ","))
		}
		return s.bounds(m, path, "minLength", "maxLength", 0)
	case "boolean", "null":
		return true
	default:
		return false
	}
}

func (s *shape) read(raw json.RawMessage, objectOnly bool) bool {
	var root map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&root) != nil || root == nil || objectOnly && root["type"] != "object" {
		return false
	}
	return s.node(root, "/"+s.part+"Schema", 0) && len(s.facts) <= maxAtoms
}

func normalize(v Snapshot) (atoms, error) {
	a := atoms{position{"version", "/protocol"}: v.Protocol, position{"version", "/tool_revision"}: v.ToolRevision}
	a.note("/title", v.Tool.Title)
	a.note("/description", v.Tool.Description)
	in, out := shape{facts: a, part: "input"}, shape{facts: a, part: "output"}
	if !in.read(v.Tool.InputSchema, true) || len(v.Tool.OutputSchema) != 0 && !out.read(v.Tool.OutputSchema, v.Protocol == PreviousProtocol) {
		return nil, ErrSchema
	}
	return a, nil
}

func compare(before, after Snapshot) ([]Change, error) {
	old, err := normalize(before)
	if err != nil {
		return nil, err
	}
	next, err := normalize(after)
	if err != nil {
		return nil, err
	}
	keys := maps.Clone(old)
	maps.Copy(keys, next)
	changes := []Change{}
	for key := range keys {
		left, had := old[key]
		right, has := next[key]
		if had && has && left == right {
			continue
		}
		kind := "changed"
		if !had {
			kind = "added"
		} else if !has {
			kind = "removed"
		}
		if key.part == "description" || strings.HasSuffix(key.path, "/enum") {
			left, right = "", ""
		}
		changes = append(changes, Change{Part: key.part, Path: key.path, Kind: kind, Before: left, After: right})
	}
	slices.SortFunc(changes, func(a, b Change) int {
		if n := strings.Compare(a.Part, b.Part); n != 0 {
			return n
		}
		return strings.Compare(a.Path, b.Path)
	})
	return changes, nil
}
