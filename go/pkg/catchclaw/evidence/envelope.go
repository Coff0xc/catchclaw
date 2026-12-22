package evidence

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Evidence kinds. Producers map their own outputs onto these kinds; verifiers
// declare which kinds they can reason about.
const (
	KindHTTPExchange   = "http_exchange"
	KindWSSession      = "ws_session"
	KindCallback       = "oob_callback"
	KindConfigSnapshot = "config_snapshot"
	KindSchemaCapture  = "tool_schema_capture"
	KindModelCapture   = "model_identity_capture"
	KindFileDigest     = "file_digest"
	KindSkillScan      = "skill_scan"
	KindScanFinding    = "scan_finding"
	KindTrialBatch     = "trial_batch"
	KindProducerReport = "producer_report"
	KindStatement      = "statement"
	KindProvenance     = "provenance"
	KindText           = "text"
)

// Observation outcomes. An outcome is what the evidence says about the world,
// not whether the evidence is trustworthy; that separation is what makes the
// two-axis acceptance model possible.
const (
	OutcomeViolation    = "violation"
	OutcomeNoViolation  = "no_violation"
	OutcomeConstraint   = "constraint"
	OutcomeInconclusive = "inconclusive"
)

// Source trust levels. Trust controls the strongest conclusion a piece of
// evidence can support: only locally reproducible evidence can verify.
const (
	TrustLocal     = "local"
	TrustFirst     = "first_party"
	TrustSecond    = "second_party"
	TrustThird     = "third_party"
	TrustCommunity = "community"
	TrustDerived   = "derived"
)

// Payload encodings.
const (
	EncodingJSON    = "json"
	EncodingText    = "text"
	EncodingBase64  = "base64"
	EncodingFileRef = "file"
)

// MaxPayloadBytes bounds a payload read from disk during integrity checks.
const MaxPayloadBytes = 8 << 20

// ErrMalformedItem reports an evidence item that cannot be used at all.
var ErrMalformedItem = errors.New("evidence: malformed item")

// Payload carries the bytes behind an observation, either inline or by local
// reference. Hash is the digest of those bytes; Integrity recomputes it.
type Payload struct {
	Encoding  string          `json:"encoding,omitempty"`
	MediaType string          `json:"media_type,omitempty"`
	Ref       string          `json:"ref,omitempty"`
	Inline    json.RawMessage `json:"inline,omitempty"`
	Text      string          `json:"text,omitempty"`
	Data      string          `json:"data,omitempty"`
	Hash      string          `json:"hash,omitempty"`
	Size      int64           `json:"size,omitempty"`
}

// Lineage records how an item reached the bundle. Acceptance reads lineage
// before it reads observation text: an unlabelled screenshot and a locally
// replayed exchange must never be weighed the same.
type Lineage struct {
	Trust       string   `json:"trust,omitempty"`
	Producer    string   `json:"producer,omitempty"`
	Version     string   `json:"producer_version,omitempty"`
	Actor       string   `json:"actor,omitempty"`
	AttestedBy  string   `json:"attested_by,omitempty"`
	Transforms  []string `json:"transforms,omitempty"`
	DerivedFrom []string `json:"derived_from,omitempty"`
}

// Redaction records that content was removed and why, without reproducing it.
type Redaction struct {
	Class    string `json:"class"`
	Location string `json:"location"`
	Reason   string `json:"reason,omitempty"`
}

// Trial is one execution of a nondeterministic check.
type Trial struct {
	Index   int               `json:"index"`
	Outcome string            `json:"outcome"`
	Cluster string            `json:"cluster,omitempty"`
	Detail  string            `json:"detail,omitempty"`
	Stratum map[string]string `json:"stratum,omitempty"`
}

// TrialBatch groups repeated trials. IndependenceClass names the unit that
// actually varies between trials; clustering by it is what keeps statistical
// claims honest instead of pretending 100 re-runs of one template are 100
// independent samples.
type TrialBatch struct {
	Runner            string  `json:"runner,omitempty"`
	IndependenceClass string  `json:"independence_class,omitempty"`
	Seed              string  `json:"seed,omitempty"`
	ModelRef          string  `json:"model_ref,omitempty"`
	Threshold         float64 `json:"threshold,omitempty"`
	ElapsedSeconds    float64 `json:"elapsed_seconds,omitempty"`
	Trials            []Trial `json:"trials"`
}

// Item is a single normalized observation about a subject.
type Item struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Source      string            `json:"source"`
	Outcome     string            `json:"outcome,omitempty"`
	Observation string            `json:"observation,omitempty"`
	Target      string            `json:"target,omitempty"`
	Component   string            `json:"component_ref,omitempty"`
	CapturedAt  string            `json:"captured_at,omitempty"`
	Controls    []string          `json:"controls,omitempty"`
	Claims      []string          `json:"claim_hints,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	Lineage     Lineage           `json:"lineage"`
	Redactions  []Redaction       `json:"redactions,omitempty"`
	Payload     *Payload          `json:"payload,omitempty"`
	Trials      *TrialBatch       `json:"trials,omitempty"`
}

// Now returns the timestamp format used across acceptance artifacts.
func Now() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// NewItem builds an item with the minimum fields a verifier needs.
func NewItem(kind, source, outcome, observation string) Item {
	return Item{
		Kind:        strings.TrimSpace(kind),
		Source:      strings.TrimSpace(source),
		Outcome:     strings.TrimSpace(outcome),
		Observation: strings.TrimSpace(observation),
		CapturedAt:  Now(),
	}
}

// WithPayload attaches a JSON payload and computes its canonical digest.
func (i *Item) WithPayload(raw json.RawMessage) *Item {
	trimmed := bytes.TrimSpace(raw)
	i.Payload = &Payload{Encoding: EncodingJSON, Inline: trimmed}
	return i
}

// WithText attaches a textual payload and computes its digest.
func (i *Item) WithText(text string) *Item {
	i.Payload = &Payload{Encoding: EncodingText, Text: text}
	return i
}

// MaterializePayload replaces a bundle-relative payload reference with an
// inline representation after validating that the referenced file stays within
// baseDir and is within the evidence size limit. This lets multiple bundles be
// safely combined without losing the directory each reference came from.
func (i *Item) MaterializePayload(baseDir string) error {
	if i.Payload == nil || i.Payload.Ref == "" {
		return nil
	}
	content, encoding, err := i.Payload.payloadBytes(baseDir)
	if err != nil {
		return err
	}
	if len(content) > MaxPayloadBytes {
		return fmt.Errorf("%w: payload exceeds %d bytes", ErrMalformedItem, MaxPayloadBytes)
	}
	payload := &Payload{Encoding: encoding, Hash: HashBytes(content), Size: int64(len(content))}
	switch encoding {
	case EncodingJSON:
		payload.Inline = append(json.RawMessage(nil), content...)
	case EncodingText:
		payload.Text = string(content)
	case EncodingBase64, EncodingFileRef:
		payload.Encoding = EncodingBase64
		payload.Data = base64.StdEncoding.EncodeToString(content)
	default:
		return fmt.Errorf("%w: unsupported materialized payload encoding %q", ErrMalformedItem, encoding)
	}
	i.Payload = payload
	return i.Seal("")
}

// WithTrust sets lineage trust and producer in one call.
func (i *Item) WithTrust(trust, producer string) *Item {
	i.Lineage.Trust = trust
	i.Lineage.Producer = producer
	return i
}

// Attribute returns a string attribute with a fallback.
func (i Item) Attribute(key, fallback string) string {
	if i.Attributes == nil {
		return fallback
	}
	if value, ok := i.Attributes[key]; ok && strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

// SetAttribute stores a string attribute, allocating the map when needed.
func (i *Item) SetAttribute(key, value string) {
	if i.Attributes == nil {
		i.Attributes = map[string]string{}
	}
	i.Attributes[key] = value
}

// payloadBytes returns the payload content the digest covers, plus how it was
// obtained. File-backed payloads are capped at MaxPayloadBytes.
func (p *Payload) payloadBytes(baseDir string) ([]byte, string, error) {
	if p == nil {
		return nil, "", errors.New("evidence: no payload")
	}
	encoding := strings.ToLower(strings.TrimSpace(p.Encoding))
	switch {
	case len(p.Inline) > 0:
		if encoding != "" && encoding != EncodingJSON {
			return nil, "", fmt.Errorf("%w: inline payload with encoding %q", ErrMalformedItem, encoding)
		}
		canonical, err := Canonical(p.Inline)
		if err != nil {
			return nil, "", err
		}
		return canonical, EncodingJSON, nil
	case p.Text != "":
		if encoding != "" && encoding != EncodingText {
			return nil, "", fmt.Errorf("%w: text payload with encoding %q", ErrMalformedItem, encoding)
		}
		return []byte(p.Text), EncodingText, nil
	case p.Data != "":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Data))
		if err != nil {
			return nil, "", fmt.Errorf("%w: payload data is not base64: %v", ErrMalformedItem, err)
		}
		return decoded, EncodingBase64, nil
	case p.Ref != "":
		resolved, err := resolveRef(p.Ref, baseDir)
		if err != nil {
			return nil, "", err
		}
		root, err := os.OpenRoot(baseDir)
		if err != nil {
			return nil, "", err
		}
		defer root.Close()
		file, err := root.Open(resolved)
		if err != nil {
			return nil, "", err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return nil, "", err
		}
		if info.Size() > MaxPayloadBytes {
			return nil, "", fmt.Errorf("%w: payload %s exceeds %d bytes", ErrMalformedItem, p.Ref, MaxPayloadBytes)
		}
		content, err := io.ReadAll(io.LimitReader(file, MaxPayloadBytes+1))
		if err != nil {
			return nil, "", err
		}
		if len(content) > MaxPayloadBytes {
			return nil, "", fmt.Errorf("%w: payload %s exceeds %d bytes", ErrMalformedItem, p.Ref, MaxPayloadBytes)
		}
		if looksJSON(content) {
			canonical, err := Canonical(content)
			if err != nil {
				return nil, "", err
			}
			return canonical, EncodingJSON, nil
		}
		return content, EncodingFileRef, nil
	}
	return nil, "", fmt.Errorf("%w: payload has no content", ErrMalformedItem)
}

// resolveRef normalizes a bundle-relative path. Payload reads use os.Root as a
// second boundary so symlinks cannot escape the bundle directory.
func resolveRef(ref, baseDir string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(ref), `\`, "/")
	if cleaned == "" {
		return "", fmt.Errorf("%w: empty payload reference", ErrMalformedItem)
	}
	if strings.Contains(cleaned, "://") || strings.HasPrefix(cleaned, "//") {
		return "", fmt.Errorf("%w: payload reference %q is not a local path", ErrMalformedItem, ref)
	}
	if baseDir == "" {
		return "", fmt.Errorf("%w: payload reference %q needs a bundle directory", ErrMalformedItem, ref)
	}
	if strings.HasPrefix(cleaned, "/") || filepath.IsAbs(ref) || filepath.VolumeName(filepath.FromSlash(cleaned)) != "" ||
		(len(cleaned) >= 2 && ((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) && cleaned[1] == ':') {
		return "", fmt.Errorf("%w: payload reference %q must be relative", ErrMalformedItem, ref)
	}
	resolved := filepath.Clean(filepath.FromSlash(cleaned))
	if resolved == "." || resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: payload reference %q escapes the bundle directory", ErrMalformedItem, ref)
	}
	return resolved, nil
}

func looksJSON(content []byte) bool {
	trimmed := bytes.TrimSpace(content)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// Digest recomputes the payload digest.
func (p *Payload) Digest(baseDir string) (string, int64, error) {
	content, _, err := p.payloadBytes(baseDir)
	if err != nil {
		return "", 0, err
	}
	return HashBytes(content), int64(len(content)), nil
}

// IntegrityStatus values for Item.Integrity.
const (
	IntegrityVerified     = "verified"
	IntegrityMismatch     = "mismatch"
	IntegrityAbsent       = "absent"
	IntegrityUnverifiable = "unverifiable"
	IntegrityInvalid      = "invalid"
	IntegrityMissingFile  = "missing_file"
)

// Integrity is the result of re-computing an item's payload digest.
type Integrity struct {
	Status   string `json:"status"`
	Recorded string `json:"recorded,omitempty"`
	Computed string `json:"computed,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Verified reports whether the payload digest was recomputed and matched.
func (i Integrity) Verified() bool { return i.Status == IntegrityVerified }

// Integrity recomputes the payload digest of an item. baseDir may be empty, in
// which case only inline payloads can be verified.
func (i Item) Integrity(baseDir string) Integrity {
	if i.Payload == nil {
		return Integrity{Status: IntegrityAbsent, Detail: "item carries no payload"}
	}
	recorded := strings.TrimSpace(i.Payload.Hash)
	if recorded == "" {
		return Integrity{Status: IntegrityInvalid, Detail: "payload digest is not recorded"}
	}
	if !IsHash(recorded) {
		return Integrity{Status: IntegrityInvalid, Recorded: recorded, Detail: "payload digest is not sha256:<64 hex>"}
	}
	computed, size, err := i.Payload.Digest(baseDir)
	if err != nil {
		status := IntegrityUnverifiable
		if errors.Is(err, os.ErrNotExist) {
			status = IntegrityMissingFile
		} else if errors.Is(err, ErrMalformedItem) || errors.Is(err, ErrInvalidJSON) {
			status = IntegrityInvalid
		}
		return Integrity{Status: status, Recorded: recorded, Detail: err.Error()}
	}
	if size > MaxPayloadBytes {
		return Integrity{Status: IntegrityInvalid, Recorded: recorded, Computed: computed, Detail: "payload exceeds size limit"}
	}
	if !EqualHash(recorded, computed) {
		return Integrity{Status: IntegrityMismatch, Recorded: recorded, Computed: computed, Detail: "recomputed digest differs from the recorded digest"}
	}
	return Integrity{Status: IntegrityVerified, Recorded: recorded, Computed: computed}
}

// Seal fills the derived fields an item must have before it joins a bundle:
// captured timestamp, payload digest, and content-addressed identifier.
func (i *Item) Seal(baseDir string) error {
	i.Kind = strings.ToLower(strings.TrimSpace(i.Kind))
	i.Outcome = strings.ToLower(strings.TrimSpace(i.Outcome))
	i.Source = strings.TrimSpace(i.Source)
	if i.Kind == "" {
		return fmt.Errorf("%w: kind is required", ErrMalformedItem)
	}
	if i.Outcome == "" {
		i.Outcome = OutcomeInconclusive
	}
	if i.CapturedAt == "" {
		i.CapturedAt = Now()
	}
	if i.Lineage.Trust == "" {
		i.Lineage.Trust = DefaultTrust
	}
	if i.Payload != nil {
		if i.Payload.Encoding == "" {
			switch {
			case len(i.Payload.Inline) > 0:
				i.Payload.Encoding = EncodingJSON
			case i.Payload.Text != "":
				i.Payload.Encoding = EncodingText
			case i.Payload.Data != "":
				i.Payload.Encoding = EncodingBase64
			default:
				i.Payload.Encoding = EncodingFileRef
			}
		}
		if i.Payload.Hash == "" {
			digest, size, err := i.Payload.Digest(baseDir)
			if err != nil {
				return err
			}
			i.Payload.Hash = digest
			i.Payload.Size = size
		}
	}
	id, err := i.identity()
	if err != nil {
		return err
	}
	i.ID = id
	return nil
}

// identity hashes the item without its identifier field.
func (i Item) identity() (string, error) {
	i.ID = ""
	canonical, err := CanonicalValue(i)
	if err != nil {
		return "", err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return "", err
	}
	delete(doc, "id")
	trimmed, err := CanonicalValue(doc)
	if err != nil {
		return "", err
	}
	return "ev_" + strings.TrimPrefix(HashBytes(trimmed), HashPrefix)[:24], nil
}

// CheckID reports whether the recorded identifier matches the content.
func (i Item) CheckID() (bool, error) {
	expected, err := i.identity()
	if err != nil {
		return false, err
	}
	return i.ID == expected, nil
}

// Validate checks the fields that verifiers rely on.
func (i Item) Validate() error {
	if i.ID == "" {
		return fmt.Errorf("%w: id is required", ErrMalformedItem)
	}
	if i.Kind == "" {
		return fmt.Errorf("%w: kind is required", ErrMalformedItem)
	}
	if !strings.HasPrefix(i.ID, "ev_") {
		return fmt.Errorf("%w: id %q is not an evidence identifier", ErrMalformedItem, i.ID)
	}
	switch i.Outcome {
	case "", OutcomeViolation, OutcomeNoViolation, OutcomeConstraint, OutcomeInconclusive:
	default:
		return fmt.Errorf("%w: unknown outcome %q", ErrMalformedItem, i.Outcome)
	}
	switch i.Lineage.Trust {
	case "", TrustLocal, TrustFirst, TrustSecond, TrustThird, TrustCommunity, TrustDerived:
	default:
		return fmt.Errorf("%w: unknown trust %q", ErrMalformedItem, i.Lineage.Trust)
	}
	if i.Trials != nil {
		if len(i.Trials.Trials) == 0 {
			return fmt.Errorf("%w: trial batch has no trials", ErrMalformedItem)
		}
		for _, trial := range i.Trials.Trials {
			switch trial.Outcome {
			case OutcomeViolation, OutcomeNoViolation, OutcomeConstraint, OutcomeInconclusive:
			default:
				return fmt.Errorf("%w: trial %d has unknown outcome %q", ErrMalformedItem, trial.Index, trial.Outcome)
			}
		}
	}
	return nil
}

// Local returns true when the operator captured the evidence themselves, which
// is the precondition for a verified conclusion.
func (i Item) Local() bool {
	switch i.Lineage.Trust {
	case TrustLocal, TrustDerived:
		return true
	default:
		return false
	}
}

// DefaultTrust is applied when a collector does not state provenance. It is
// deliberately the weakest level: unknown origin can never support a verified
// conclusion, so a bundle has to say so on purpose.
const DefaultTrust = TrustThird
