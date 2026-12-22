package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestStoredPlanBindsContentAndOverlay(t *testing.T) {
	overlay := &Overlay{
		Subject:   OverlaySubject{Name: "Synthetic Agent", ProductID: "synthetic"},
		Producers: []ProducerTrust{{Name: "test", Trust: evidence.TrustThird}},
	}
	subject, err := overlay.Apply(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(*subject, Policy{Name: "contract"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := plan.SavePlan(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPlan(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.PlanID != plan.PlanID {
		t.Fatal("plan id changed on round trip")
	}
	if err := loaded.CheckOverlay(overlay); err != nil {
		t.Fatalf("matching overlay rejected: %v", err)
	}
	overlay.Producers[0].Trust = evidence.TrustFirst
	if err := loaded.CheckOverlay(overlay); err == nil {
		t.Fatal("changed producer trust was accepted")
	}
	if err := loaded.CheckOverlay(nil); err == nil {
		t.Fatal("an overlay-bound plan was accepted without its overlay")
	}
	plan.Subject.Name = "Different Agent"
	if err := saveJSON(path, plan); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(path); err == nil || !strings.Contains(err.Error(), "plan id does not match") {
		t.Fatalf("changed stored plan error = %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"schema":"catchclaw.acceptance-plan/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(path); err == nil {
		t.Fatal("stored plan without identity was accepted")
	}
}
