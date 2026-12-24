package workbench

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestModuleRegistryMatchesShellAndHelp(t *testing.T) {
	h := InteractiveHandler(localHost)
	get := func(route string) string {
		t.Helper()
		req := httptest.NewRequest("GET", "http://"+localHost+route, nil)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatal(route, res.Code)
		}
		return res.Body.String()
	}
	index := get("/")
	var help bytes.Buffer
	if err := Run([]string{"--help"}, io.Discard, &help); err != nil {
		t.Fatal(err)
	}
	scripts := 0
	for _, e := range registry {
		t.Run(e.name, func(t *testing.T) {
			var output bytes.Buffer
			if !strings.Contains(help.String(), analysisHelp()) || Run([]string{"--analyze", e.name}, &output, io.Discard) != nil || output.Len() == 0 || !bytes.Equal(output.Bytes(), e.mod.sample()) {
				t.Fatal("CLI template or help missing")
			}
			_, ok := modules[e.name]
			if ok != (e.section != caseSection && e.section != offlineSection) {
				t.Fatal("invalid generic analysis access")
			}
			if !ok {
				res := httptest.NewRecorder()
				h.ServeHTTP(res, httptest.NewRequest("GET", "http://"+localHost+"/api/analysis/"+e.name+"/sample", nil))
				if res.Code != http.StatusNotFound {
					t.Fatal("separate command exposed via generic path", res.Code)
				}
			}
			if e.section == offlineSection {
				return
			}
			scripts++
			route := "/assets/" + e.name + ".js"
			if strings.Count(index, `src="`+route+`"`) != 1 || strings.Count(index, `data-module="`+e.name+`" data-section="`+e.section+`"`) != 1 {
				t.Fatal("missing, duplicated or misplaced script")
			}
			js := get(route)
			if ok && e.name != "catalog" && !strings.Contains(js, `reportViews.set("`+e.name+`"`) {
				t.Fatal("missing report view")
			}
			if ok {
				for _, dep := range e.mod.dependsOn {
					if _, exists := modules[dep]; !exists || dep == e.name {
						t.Fatal("unknown or circular dependency", dep)
					}
				}
				if len(get("/api/analysis/"+e.name+"/sample")) == 0 {
					t.Fatal("no browser sample")
				}
			}
		})
	}
	if strings.Count(index, "data-module=") != scripts || strings.Contains(index, "<!--module-scripts-->") || len(commands) != len(registry) {
		t.Fatal("registry drift")
	}
}

func TestRegistrationRejectsInvalidEntries(t *testing.T) {
	for _, entries := range [][]registration{
		{registry[0], registry[0]},
		{{"a/b", inventorySection, registry[0].mod}},
		{{"a", "unlisted", registry[0].mod}},
		{{"a", inventorySection, module{}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("invalid registration accepted")
				}
			}()
			registerModules(entries)
		}()
	}
}
