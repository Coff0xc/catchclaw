package workbench

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// One ordered registration per analysis. Script order is part of the
// embedded UI and is independent of the order seen by the journal. Case
// analyses are available on the CLI but must use a case permission on the
// server. They cannot be published via the generic analysis upload.
type registration struct {
	name, section string
	mod           module
}

const (
	inventorySection = "inventory"
	dataSection      = "data"
	operationSection = "operations"
	assuranceSection = "assurance"
	caseSection      = "case"
	offlineSection   = "offline"
)

var registry = []registration{
	{"catalog", inventorySection, catalogModule()},
	{"portable", inventorySection, portableModule()},
	{"feedsync", inventorySection, feedModule()},
	{"sharing", dataSection, sharingModule()},
	{"knowledge", dataSection, knowledgeModule()},
	{"delegation", operationSection, delegationModule()},
	{"impact", operationSection, impactModule()},
	{"receiver", operationSection, receiverModule()},
	{"crm", operationSection, crmModule()},
	{"usage", operationSection, usageModule()},
	{"toolchange", operationSection, toolchangeModule()},
	{"changeimpact", operationSection, changeImpactModule()},
	{"provenance", assuranceSection, provenanceModule()},
	{"regression", assuranceSection, regressionModule()},
	{"calibration", assuranceSection, calibrationModule()},
	{"governance", assuranceSection, governanceModule()},
	{"rehearsal", assuranceSection, rehearsalModule()},
	{"handoff", assuranceSection, handoffModule()},
	{"priority", assuranceSection, priorityModule()},
	{"refund", caseSection, refundModule()},
	{"ticket", caseSection, ticketModule()},
	{"case-impact", offlineSection, caseImpactModule()},
	{"access-review", offlineSection, accessReviewModule()},
}

var modules, commands = registerModules(registry)

func validModuleName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, r := range name {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", r) {
			return false
		}
	}
	return true
}

func registerModules(entries []registration) (map[string]module, map[string]module) {
	interactive, all := map[string]module{}, map[string]module{}
	for _, e := range entries {
		if _, ok := all[e.name]; ok || e.mod.evaluate == nil || e.mod.sample == nil || !validModuleName(e.name) {
			panic("incomplete or duplicate analysis registration")
		}
		all[e.name] = e.mod
		switch e.section {
		case caseSection, offlineSection:
		case dataSection, inventorySection, operationSection, assuranceSection:
			interactive[e.name] = e.mod
		default:
			panic("invalid workbench section")
		}
	}
	return interactive, all
}

func analysisHelp() string {
	return "Offline analysis module (" + strings.Join(slices.Sorted(maps.Keys(commands)), ", ") + "). Without --input, print the synthetic input template"
}

// The only embedded scripts registered here are compile-time constants.
// No data from an imported report or form can select a file or asset name.
func moduleScripts(attach func(route, file, media string)) string {
	var scripts strings.Builder
	for _, e := range registry {
		if e.section == offlineSection {
			continue
		}
		file := e.name + ".js"
		route := "/assets/" + file
		attach(route, file, "text/javascript; charset=utf-8")
		retention := "persistent"
		if e.mod.transient {
			retention = "temporary"
		}
		if e.section == caseSection {
			retention = "case"
		}
		fmt.Fprintf(&scripts, `  <script src="%s" data-module="%s" data-section="%s" data-retention="%s" defer></script>`+"\n", route, e.name, e.section, retention)
	}
	return scripts.String()
}
