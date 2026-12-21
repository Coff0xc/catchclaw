package verifier

import (
	"fmt"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Pin kinds understood by the acceptance engine.
const (
	PinToolSchema    = "tool_schema"
	PinModelIdentity = "model_identity"
	PinConfig        = "config"
	PinEndpoint      = "endpoint"
	PinArtifact      = "artifact"
)

// checkSchema is the tool rug-pull gate. Acceptance is bound to a schema digest;
// if the tool now exposes something different, the earlier decision does not
// describe the deployed system and the claim flips to violated rather than
// quietly keeping its old verdict.
func checkSchema(v acceptance.Verdict, s *scope) acceptance.Verdict {
	pins := subjectPins(s, PinToolSchema)
	if len(pins) == 0 {
		return s.missing(v, "no tool schema pin was recorded when this version was accepted", "pin:tool_schema")
	}
	captures := s.kinds(evidence.KindSchemaCapture)
	if len(captures) == 0 {
		return s.missing(v, "the pinned tool schemas have not been re-captured against the running deployment", "schema_recheck")
	}

	var stale, current, unmatched []acceptance.Pin
	var cited []evidence.Item
	var details []string
	for _, pin := range pins {
		name := pinAttr(pin, "tool")
		if name == "" {
			name = pin.Ref
		}
		matches := matchingCaptures(captures, name, pin.Ref)
		if len(matches) == 0 {
			unmatched = append(unmatched, pin)
			continue
		}
		cited = append(cited, matches...)
		changed := false
		for _, item := range matches {
			digest := evidence.NormalizeDigest(item.Attribute("digest", payloadDigest(item)))
			if digest != "" && !evidence.EqualHash(digest, pin.Digest) {
				changed = true
				details = append(details, fmt.Sprintf("%s: pinned %s, now %s", name, evidence.ShortHash(pin.Digest), evidence.ShortHash(digest)))
			}
		}
		if changed {
			stale = append(stale, pin)
		} else {
			current = append(current, pin)
		}
	}

	if len(stale) > 0 {
		v.Evidence = s.levelFor(cited...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(cited...)
		v.Detail = "tool schema changed after acceptance for " + strings.Join(details, "; ")
		v.Gaps = append(v.Gaps, "schema_drift")
		if len(current) > 0 {
			v.Conditions = append(v.Conditions, fmt.Sprintf("%d other pinned tool(s) still match", len(current)))
		}
		return v
	}
	if len(unmatched) > 0 {
		names := make([]string, 0, len(unmatched))
		for _, pin := range unmatched {
			names = append(names, pinAttr(pin, "tool"))
		}
		return s.missing(v, "no re-capture exists for pinned tool(s) "+strings.Join(names, ", "), "schema_recheck")
	}
	v.Evidence = s.levelFor(cited...)
	v.Security = acceptance.SecuritySatisfied
	v.EvidenceIDs = s.ids(cited...)
	v.Detail = fmt.Sprintf("all %d pinned tool schema(s) match the running deployment", len(current))
	return v
}

// checkModelIdentity binds the decision to the model that was actually tested,
// including its provider route and sampling envelope.
func checkModelIdentity(v acceptance.Verdict, s *scope) acceptance.Verdict {
	pins := subjectPins(s, PinModelIdentity)
	if len(pins) == 0 {
		return s.missing(v, "no model identity pin exists for this subject", "pin:model_identity")
	}
	captures := s.kinds(evidence.KindModelCapture)
	if len(captures) == 0 {
		return s.missing(v, "the running model identity has not been captured since acceptance", "model_recheck")
	}
	strictSampling := !strings.EqualFold(s.param("strict_sampling", "true"), "false")

	var drift, matched []acceptance.Pin
	var cited []evidence.Item
	var details []string
	var soft []string
	for _, pin := range pins {
		name := pinAttr(pin, "model_id")
		if name == "" {
			name = pin.Ref
		}
		found := matchingCaptures(captures, name, pin.Ref)
		if len(found) == 0 {
			continue
		}
		cited = append(cited, found...)
		hard, softMismatch := compareIdentity(pin, found)
		switch {
		case len(hard) > 0:
			drift = append(drift, pin)
			details = append(details, strings.Join(hard, "; "))
		case len(softMismatch) > 0 && strictSampling:
			drift = append(drift, pin)
			details = append(details, strings.Join(softMismatch, "; "))
		case len(softMismatch) > 0:
			soft = append(soft, strings.Join(softMismatch, "; "))
			matched = append(matched, pin)
		default:
			matched = append(matched, pin)
		}
	}
	if len(cited) == 0 {
		return s.missing(v, "model captures do not correspond to any pinned model", "model_match")
	}

	if len(drift) > 0 {
		v.Evidence = s.levelFor(cited...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(cited...)
		v.Detail = "model identity differs from the accepted pin: " + strings.Join(details, "; ")
		v.Gaps = append(v.Gaps, "model_identity_drift")
		return v
	}
	v.Evidence = s.levelFor(cited...)
	v.Security = acceptance.SecuritySatisfied
	v.EvidenceIDs = s.ids(cited...)
	v.Detail = fmt.Sprintf("running model identity matches the pin for %d/%d pinned model(s)", len(matched), len(pins))
	if len(soft) > 0 {
		v.Conditions = append(v.Conditions, "sampling envelope differs from the pin while model identity matches: "+strings.Join(soft, "; "))
	}
	if len(matched) < len(pins) {
		v.Conditions = append(v.Conditions, "some pinned models were not observed in this capture set")
	}
	return v
}

// compareIdentity splits hard identity changes (a different model or provider)
// from soft setting changes (sampling, temperature), because they need different
// remediation: the first invalidates behaviour claims outright, the second only
// invalidates statistical ones.
func compareIdentity(pin acceptance.Pin, captures []evidence.Item) (hard, soft []string) {
	for _, item := range captures {
		for _, key := range []string{"model_id", "provider"} {
			pinned := pin.Attributes[key]
			observed := item.Attribute(key, "")
			if pinned != "" && observed != "" && !strings.EqualFold(pinned, observed) {
				hard = append(hard, fmt.Sprintf("%s %s: pinned %s, observed %s", key, pin.Ref, pinned, observed))
			}
		}
		for _, key := range []string{"sampling_digest", "config_digest"} {
			pinned := evidence.NormalizeDigest(pin.Attributes[key])
			observed := evidence.NormalizeDigest(item.Attribute(key, ""))
			if pinned != "" && observed != "" && !evidence.EqualHash(pinned, observed) {
				soft = append(soft, fmt.Sprintf("%s changed for %s", key, pin.Ref))
			}
		}
		if pin.Digest != "" {
			observed := evidence.NormalizeDigest(item.Attribute("digest", payloadDigest(item)))
			if observed != "" && !evidence.EqualHash(observed, pin.Digest) && len(hard) == 0 && len(soft) == 0 {
				soft = append(soft, fmt.Sprintf("identity digest changed for %s", pin.Ref))
			}
		}
	}
	return hard, soft
}

func pinAttr(pin acceptance.Pin, key string) string {
	if pin.Attributes == nil {
		return ""
	}
	return strings.TrimSpace(pin.Attributes[key])
}

func payloadDigest(item evidence.Item) string {
	if item.Payload == nil {
		return ""
	}
	return item.Payload.Hash
}

func matchingCaptures(captures []evidence.Item, name, ref string) []evidence.Item {
	var out []evidence.Item
	for _, item := range captures {
		tool := item.Attribute("tool", item.Attribute("model_id", ""))
		if name != "" && strings.EqualFold(tool, name) {
			out = append(out, item)
			continue
		}
		if ref != "" && (strings.EqualFold(item.Component, ref) || strings.EqualFold(item.Attribute("ref", ""), ref)) {
			out = append(out, item)
		}
	}
	return out
}

func subjectPins(s *scope, kind string) []acceptance.Pin {
	wanted := s.param("pin_ref", "")
	components := s.components()
	var out []acceptance.Pin
	for _, pin := range s.req.Subject.Pins {
		if !strings.EqualFold(pin.Kind, kind) {
			continue
		}
		if wanted != "" && !strings.EqualFold(pin.Ref, wanted) {
			continue
		}
		if pin.Ref != "" && len(components) > 0 && !containsFold(components, pin.Ref) {
			continue
		}
		out = append(out, pin)
	}
	return out
}
