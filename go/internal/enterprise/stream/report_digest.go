package stream

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The v1 report contains only integers, booleans, strings and timestamps.
// encoding/json already emits their canonical forms except for the escapes
// handled below. Give it a field-ordered view of this exact schema, avoiding
// a second token-by-token parse and sort on every request.
var reportFields = sync.OnceValue(func() *reportLayout {
	tags := map[reflect.Type]string{
		reflect.TypeFor[ingest.Scope]():                  "environment connector",
		reflect.TypeFor[verification.Coverage]():         "format source_id,omitempty state sampling,omitempty source_run_refs,omitempty",
		reflect.TypeFor[verification.BehaviorCoverage](): "+verification.Coverage window_start,omitempty last_complete_at,omitempty",
		reflect.TypeFor[ingest.BehaviorGrant](): "authorization_id task_id decision reviewer_ref,omitempty resource,omitempty " +
			"operation,omitempty object_ref,omitempty recipient_ref,omitempty fields " +
			"currency,omitempty limit_minor,omitempty max_transactions,omitempty " +
			"reversal_restores_balance,omitempty valid_from,omitempty valid_until,omitempty " +
			"policy_revision,omitempty permission_revision,omitempty",
		reflect.TypeFor[verification.BehaviorCitation](): "observation_ref source_run_ref source_revision",
		reflect.TypeFor[verification.BehaviorAuthorizationResult](): "+ingest.BehaviorGrant approved_at,omitempty gross_minor net_minor remaining_minor " +
			"historical_excess_minor first_excess_at,omitempty transaction_count evidence_refs",
		reflect.TypeFor[verification.BehaviorAttemptAuthorization](): "operation_id attempt_id at policy_revision,omitempty permission_revision,omitempty " +
			"effective_run_ref,omitempty state observation_refs",
		reflect.TypeFor[verification.BehaviorTimelineItem](): "kind id at,omitempty task_id,omitempty operation_id,omitempty attempt_id,omitempty " +
			"correlation_id,omitempty actor_ref,omitempty deployment_id,omitempty " +
			"object_ref,omitempty recipient_ref,omitempty status,omitempty evidence_refs",
		reflect.TypeFor[ingest.BehaviorEffect](): "task_id,omitempty operation_id,omitempty attempt_id,omitempty " +
			"transaction_id,omitempty correlation_id,omitempty status object_ref " +
			"recipient_ref,omitempty currency,omitempty amount_minor,omitempty fields " +
			"reversal_of,omitempty",
		reflect.TypeFor[verification.BehaviorEffectResult](): "+ingest.BehaviorEffect at,omitempty attribution candidate_operations,omitempty " +
			"evidence_refs",
		reflect.TypeFor[verification.BehaviorFinding](): "control subject_ref conclusion evidence reason_code source_format,omitempty " +
			"owner_ref,omitempty fields,omitempty evidence_refs",
		reflect.TypeFor[verification.BehaviorReport](): "schema mode rule_revision tenant_id region scope root_task_id at known_at " +
			"owner_ref,omitempty decision reason_codes operation_count attempt_count " +
			"observed_call_count transaction_count unlinked_transaction_count reversal_count " +
			"currency,omitempty gross_minor net_minor historical_excess_minor " +
			"first_excess_at,omitempty coverage authorizations permission_checks timeline " +
			"confirmed_effects unresolved_effects findings",
	}
	return layoutForReport(reflect.TypeFor[verification.BehaviorReport](), tags)
})

type reportLayout struct {
	typ    reflect.Type
	fields []orderedField
	elem   *reportLayout
}

type orderedField struct {
	key    string
	tag    reflect.StructTag
	index  []int
	layout *reportLayout
}

func layoutForReport(t reflect.Type, tags map[reflect.Type]string) *reportLayout {
	switch t {
	case reflect.TypeFor[string](), reflect.TypeFor[[]string](), reflect.TypeFor[bool](), reflect.TypeFor[int](),
		reflect.TypeFor[int64](), reflect.TypeFor[uint64](), reflect.TypeFor[*int64](), reflect.TypeFor[time.Time](), reflect.TypeFor[*time.Time]():
		return &reportLayout{typ: t}
	}
	for _, marker := range []reflect.Type{reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()} {
		if t.Implements(marker) || reflect.PointerTo(t).Implements(marker) {
			return nil
		}
	}
	if t.Kind() == reflect.Slice {
		elem := layoutForReport(t.Elem(), tags)
		if elem == nil {
			return nil
		}
		return &reportLayout{typ: reflect.SliceOf(elem.typ), elem: elem}
	}
	expectedText := tags[t]
	expected := strings.Fields(expectedText)
	if t.Kind() != reflect.Struct || len(expected) == 0 || len(expected) != t.NumField() {
		return nil
	}
	// Reject a recursive or unexpected schema before descending.
	delete(tags, t)
	defer func() { tags[t] = expectedText }()
	var members []orderedField
	for i, tag := range expected {
		f := t.Field(i)
		if !f.IsExported() {
			return nil
		}
		actual := f.Tag.Get("json")
		if f.Anonymous {
			if actual != "" || f.Type.Kind() != reflect.Struct {
				return nil
			}
			actual = "+" + f.Type.String()
		}
		if actual != tag {
			return nil
		}
		sub := layoutForReport(f.Type, tags)
		if sub == nil {
			return nil
		}
		if f.Anonymous {
			for _, field := range sub.fields {
				field.index = append([]int{i}, field.index...)
				members = append(members, field)
			}
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		members = append(members, orderedField{name, f.Tag, f.Index, sub})
	}
	slices.SortFunc(members, func(a, b orderedField) int { return cmp.Compare(a.key, b.key) })
	fields := make([]reflect.StructField, len(members))
	for i, field := range members {
		if i > 0 && field.key == members[i-1].key {
			return nil
		}
		fields[i] = reflect.StructField{Name: "F" + strconv.Itoa(i), Type: field.layout.typ, Tag: field.tag}
	}
	return &reportLayout{typ: reflect.StructOf(fields), fields: members}
}

func (layout *reportLayout) project(dst, src reflect.Value) {
	switch {
	case layout.elem != nil:
		if src.IsNil() {
			return
		}
		dst.Set(reflect.MakeSlice(layout.typ, src.Len(), src.Len()))
		for i := range src.Len() {
			layout.elem.project(dst.Index(i), src.Index(i))
		}
	case layout.fields != nil:
		for i, field := range layout.fields {
			field.layout.project(dst.Field(i), src.FieldByIndex(field.index))
		}
	default:
		dst.Set(src)
	}
}

func canonicalReport(r verification.BehaviorReport) ([]byte, error) {
	return encodeReport(r, nil)
}

func encodeReport(r verification.BehaviorReport, timing *QueryTiming) ([]byte, error) {
	if timing != nil {
		timing.DigestPath = "fallback"
	}
	layout := reportFields()
	if layout == nil {
		return evidence.CanonicalValue(r)
	}
	value := reflect.New(layout.typ).Elem()
	layout.project(value, reflect.ValueOf(r))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value.Interface()); err != nil {
		return evidence.CanonicalValue(r)
	}
	// encoding/json may escape Unicode line separators and invalid UTF-8.
	// The canonicalizer defines the receipt bytes in those cases.
	raw := buf.Bytes()
	if bytes.Contains(raw, []byte(`\u2028`)) || bytes.Contains(raw, []byte(`\u2029`)) || bytes.Contains(raw, []byte(`\ufffd`)) {
		return evidence.CanonicalValue(r)
	}
	if timing != nil {
		timing.DigestPath = "checked"
	}
	return bytes.TrimSuffix(raw, []byte{'\n'}), nil
}

func reportDigest(r verification.BehaviorReport, timing *QueryTiming) (string, error) {
	raw, err := encodeReport(r, timing)
	if err != nil {
		return "", err
	}
	return evidence.HashBytes(raw), nil
}
