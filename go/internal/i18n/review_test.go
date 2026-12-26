package i18n

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

func baseline(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func decision(outcome string) Message {
	return Message{ReasonCode: "RELEASE_DECISION", MessageKey: outcomeKey,
		Params: map[string]json.RawMessage{"outcome": json.RawMessage(fmt.Sprintf("%q", outcome))}}
}

func messageFor(id reviewID) Message {
	if id.Key == outcomeKey {
		if id.Outcome != "" {
			return decision(id.Outcome)
		}
		return decision("reject")
	}
	spec := contracts[id.Key]
	msg := Message{ReasonCode: spec.reasonCode, MessageKey: id.Key, Params: map[string]json.RawMessage{}}
	for _, field := range spec.strings {
		msg.Params[field] = json.RawMessage(`"example-01"`)
	}
	if spec.plural != "" {
		count := "2"
		if id.Form == "one" {
			count = "1"
		}
		msg.Params[spec.plural] = json.RawMessage(count)
	}
	return msg
}

func replaceText(c *Catalog, id reviewID, text string) {
	if id.Form == "label" {
		c.locales[id.Language].Outcomes[id.Outcome] = text
		return
	}
	c.locales[id.Language].Messages[id.Key][id.Form] = text
}

func TestReviewMatrix(t *testing.T) {
	c := baseline(t)
	counts := map[string]int{}
	for id, entry := range c.reviews {
		counts[id.Language]++
		if entry.Status != technicalBaseline || entry.Version != CatalogVersion {
			t.Fatalf("entry is not current %+v", id)
		}
		if value, reason := c.checked(id); value == "" || reason != "" {
			t.Fatalf("unchecked %+v %s", id, reason)
		}
		display, review, err := c.RenderReviewed(id.Language, messageFor(id))
		if err != nil || display.Fallback != "" || display.Language != id.Language || display.Direction != "ltr" ||
			review.CatalogLanguage != id.Language || review.Basis != technicalBaseline || review.CatalogVersion != CatalogVersion {
			t.Fatalf("unexpected result %+v %+v %v", display, review, err)
		}
		if id.Form == "label" && (review.Outcome != id.Outcome || !strings.Contains(display.Text, entry.Text)) {
			t.Fatalf("label was not selected %+v", id)
		}
		if id.Form != "label" && review.Form != id.Form {
			t.Fatalf("wrong plural form %+v", id)
		}
	}
	if counts[english] != 16 || counts[simplified] != 11 || len(c.reviews) != 27 {
		t.Fatalf("baseline coverage %+v", counts)
	}
	for key, spec := range contracts {
		for _, locale := range []string{english, simplified} {
			for _, count := range []int{0, 1, 2, 1200} {
				fact := messageFor(reviewID{Key: key})
				if spec.plural != "" {
					fact.Params[spec.plural] = json.RawMessage(fmt.Sprint(count))
				}
				render, review, err := c.RenderReviewed(locale, fact)
				want := "other"
				if locale == english && count == 1 && spec.plural != "" {
					want = "one"
				}
				if err != nil || review.Form != want || render.Fallback != "" {
					t.Fatalf("form %s %s %d %+v %v", key, locale, count, review, err)
				}
			}
		}
	}
}

func TestReviewEveryTranslationFailsClosed(t *testing.T) {
	for id := range baseline(t).reviews {
		if id.Language != simplified {
			continue
		}
		for _, reason := range []string{"missing_translation", "unreviewed_translation", "expired_translation", "changed_translation", "invalid_translation", "source_changed"} {
			t.Run(strings.Join([]string{id.Key, id.Form, id.Outcome, reason}, "/"), func(t *testing.T) {
				c := baseline(t)
				fact := messageFor(id)
				expected, err := c.Render(english, fact)
				if err != nil {
					t.Fatal(err)
				}
				row := c.reviews[id]
				want := reason
				switch reason {
				case "missing_translation":
					replaceText(c, id, "")
				case "unreviewed_translation":
					row.Status = "pending"
					c.reviews[id] = row
				case "expired_translation":
					row.Version = "previous"
					c.reviews[id] = row
				case "changed_translation":
					replaceText(c, id, "untrusted "+row.Text)
				case "invalid_translation":
					replaceText(c, id, "{unknown}\u202e")
				case "source_changed":
					row.Source["other"] = "different source"
					c.reviews[id] = row
					want = "changed_translation"
				}
				rendered, review, err := c.RenderReviewed("zh-CN", fact)
				part := "template"
				if id.Form == "label" {
					part = "outcome_label"
				}
				if err != nil || rendered.Text != expected.Text || rendered.Fallback != want || rendered.Language != english || rendered.Direction != "ltr" ||
					review.CatalogLanguage != english || review.FallbackPart != part {
					t.Fatalf("mixed or unsafe fallback %+v %+v %v", rendered, review, err)
				}
			})
		}
	}
}

func TestReviewRejectsUntrustedOriginal(t *testing.T) {
	for id := range baseline(t).reviews {
		if id.Language != english {
			continue
		}
		t.Run(id.Key+"/"+id.Form+"/"+id.Outcome, func(t *testing.T) {
			for _, action := range []string{"changed", "unreviewed", "expired"} {
				c := baseline(t)
				row := c.reviews[id]
				switch action {
				case "changed":
					replaceText(c, id, "untrusted "+row.Text)
				case "unreviewed":
					delete(c.reviews, id)
				case "expired":
					row.Version = "expired"
					c.reviews[id] = row
				}
				for _, lang := range []string{english, simplified, "de", "ar-XB", "en-XA"} {
					got, err := c.Render(lang, messageFor(id))
					if !errors.Is(err, ErrUntrustedSource) || got.Text != "" {
						t.Fatalf("trusted %s %s %+v %v", lang, action, got, err)
					}
				}
			}
		})
	}
}

func TestReviewFallbackChoosesEnglishPluralAndLabel(t *testing.T) {
	c := baseline(t)
	id := reviewID{Language: simplified, Key: "verification.missing_effective_state", Form: "other"}
	delete(c.reviews, id)
	got, review, err := c.RenderReviewed("zh-Hans", sampleMessage("1"))
	if err != nil || got.Fallback != "unreviewed_translation" || review.Form != "one" || got.Text != "Deployment crm-01 is missing 1 effective-state observation." {
		t.Fatalf("wrong fallback form %+v %+v %v", got, review, err)
	}
	// A swapped label may still be a well-formed, reviewed string for a
	// different outcome. The outcome code is part of the baseline identity.
	c.locales[simplified].Outcomes["reject"] = c.locales[simplified].Outcomes["accept"]
	label, info, err := c.RenderReviewed(simplified, decision("reject"))
	if err != nil || label.Text != "Release decision: Rejected" || info.Outcome != "reject" || info.FallbackPart != "outcome_label" {
		t.Fatalf("unsafe label substitution %+v %+v %v", label, info, err)
	}
	ok, err := c.Render(simplified, decision("accept"))
	if err != nil || ok.Text != "发布结论：接受" || ok.Fallback != "" {
		t.Fatal("unrelated label lost")
	}
	if _, err := c.Render("en", decision("manual-override")); !errors.Is(err, ErrMessageParams) {
		t.Fatal("displayed unknown outcome")
	}
}

func bundle(t *testing.T) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for _, name := range []string{"review.json", "locales/en/messages.json", "locales/zh-Hans/messages.json"} {
		raw, err := resources.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: raw}
	}
	return out
}

func TestReviewMalformedCatalogAndBaseline(t *testing.T) {
	for _, path := range []string{"review.json", "locales/en/messages.json"} {
		files := bundle(t)
		delete(files, path)
		if _, err := loadCatalog(files); !errors.Is(err, ErrUntrustedSource) {
			t.Fatalf("missing %s %v", path, err)
		}
	}
	for _, test := range []struct{ value, reason string }{
		{"", "missing_translation"}, {`{"messages":{},"messages":{},"outcomes":{}}`, "invalid_translation"}, {"{", "invalid_translation"},
	} {
		files := bundle(t)
		zh := "locales/zh-Hans/messages.json"
		if test.value == "" {
			delete(files, zh)
		} else {
			files[zh].Data = []byte(test.value)
		}
		c, err := loadCatalog(files)
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.Render(simplified, decision("reject"))
		if err != nil || result.Text != "Release decision: Rejected" || result.Fallback != test.reason {
			t.Fatalf("catalog fallback %+v %v", result, err)
		}
	}
	files := bundle(t)
	var manifest reviewFile
	if err := json.Unmarshal(files["review.json"].Data, &manifest); err != nil {
		t.Fatal(err)
	}
	lastRaw := manifest.Entries[len(manifest.Entries)-1]
	var last reviewEntry
	if err := json.Unmarshal(lastRaw, &last); err != nil {
		t.Fatal(err)
	}
	manifest.Entries = append(manifest.Entries, lastRaw)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	files["review.json"].Data = raw
	c, err := loadCatalog(files)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Render(last.Language, messageFor(last.reviewID))
	if err != nil || result.Fallback != "unreviewed_translation" {
		t.Fatalf("duplicate baseline %+v %v", result, err)
	}
}

func TestReviewMissingRowFields(t *testing.T) {
	for _, field := range []string{"catalog_version", "status", "text", "source"} {
		files := bundle(t)
		var manifest reviewFile
		if err := json.Unmarshal(files["review.json"].Data, &manifest); err != nil {
			t.Fatal(err)
		}
		index := len(manifest.Entries) - 1
		var row map[string]any
		if err := json.Unmarshal(manifest.Entries[index], &row); err != nil {
			t.Fatal(err)
		}
		delete(row, field)
		updated, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Entries[index] = updated
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		files["review.json"].Data = data
		c, err := loadCatalog(files)
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.Render(simplified, decision("insufficient_evidence"))
		if err != nil || result.Fallback == "" || result.Text != "Release decision: Insufficient evidence" {
			t.Fatalf("missing %s %+v %v", field, result, err)
		}
		other, err := c.Render(simplified, decision("accept"))
		if err != nil || other.Language != simplified || other.Fallback != "" {
			t.Fatalf("unrelated text changed %v %v", other, err)
		}
	}
}

func TestReviewPseudoAndMixedScriptIsolation(t *testing.T) {
	c := baseline(t)
	fact := sampleMessage("12")
	original := `"تقرير-01/审批/דוח\u202e\u2069\u200f\u061c\u2028"`
	fact.Params["deployment_id"] = json.RawMessage(original)
	for _, lang := range []string{english, simplified, "en-XA", "ar-XB", "zh-Hant", "not_a_language!"} {
		got, review, err := c.RenderReviewed(lang, fact)
		if err != nil || !strings.Contains(got.Text, "\u2068تقرير-01/审批/דוח�����\u2069") ||
			strings.ContainsAny(got.Text, "\u202e\u200f\u061c\u2028") || string(fact.Params["deployment_id"]) != original {
			t.Fatalf("mixed display %s %+v %v", lang, got, err)
		}
		if (got.Direction == "rtl") != (lang == "ar-XB") || review.Basis != technicalBaseline {
			t.Fatalf("direction or baseline %s %+v", lang, review)
		}
		if (lang == "ar-XB" || lang == "en-XA") && (got.Language != lang || review.CatalogLanguage != english || got.Fallback != "") {
			t.Fatal("pseudo-locales are English layout tests")
		}
	}
}
