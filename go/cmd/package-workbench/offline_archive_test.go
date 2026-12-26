package main

import (
	"bytes"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func offlineFixture(p target) bundle {
	files := fixture(p)
	files["LEGAL.md"] = member{[]byte("synthetic legal"), 0o644}
	files["licenses/go/LICENSE"] = member{[]byte("synthetic license"), 0o644}
	return files
}

func TestOfflineInspectsEveryMember(t *testing.T) {
	p := platforms[0]
	raw, err := p.archive(offlineFixture(p))
	if err != nil {
		t.Fatal(err)
	}
	files, members, err := p.inspect(raw, true)
	if err != nil || len(members) != len(files)+1 {
		t.Fatal("expected complete inventory", err)
	}
	if _, err := p.binaryMetadata(files); err == nil {
		t.Fatal("synthetic bytes passed as Go executable")
	}
	if _, _, err := platforms[1].inspect(raw, true); err == nil {
		t.Fatal("wrong platform folder")
	}
	if _, _, err := p.inspect(raw[:len(raw)/2], true); err == nil {
		t.Fatal("truncated ZIP")
	}
	for _, mutate := range []func(bundle){
		func(b bundle) { delete(b, p.executable()) },
		func(b bundle) { delete(b, "licenses/go/LICENSE") },
		func(b bundle) { delete(b, "LEGAL.md") },
		func(b bundle) { b[p.launcher()] = member{[]byte("changed launcher"), 0o755} },
		func(b bundle) { b["README.txt"] = member{[]byte("changed instructions"), 0o644} },
		func(b bundle) { b[p.executable()] = member{[]byte("wrong mode"), 0o644} },
	} {
		b := offlineFixture(p)
		mutate(b)
		data, err := p.archive(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.inspect(data, true); err == nil {
			t.Fatal("incomplete or modified package accepted")
		}
	}
	// Repacking also regenerates the internal checksums. The external
	// publisher and receiver pin still covers the changed legal member.
	var sums bytes.Buffer
	name := p.folder() + ".zip"
	checksum(&sums, name, raw)
	r := release{Schema: releaseSchema, Mode: demoMode, Program: program, Target: p.label(), Version: 1,
		Archive: fingerprint(name, raw), Checksums: evidence.HashBytes(sums.Bytes()), Members: members}
	if !p.checkList(sums.Bytes(), r.Archive) ||
		p.checkList(bytes.Repeat(sums.Bytes(), len(platforms)), r.Archive) ||
		p.checkList(sums.Bytes()[:sums.Len()-1], r.Archive) ||
		platforms[1].checkList(sums.Bytes(), r.Archive) {
		t.Fatal("invalid external checksum roster")
	}
	b := offlineFixture(p)
	b["LEGAL.md"] = member{[]byte("replacement"), 0o644}
	changed, err := p.archive(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.verifyRelease(r, changed, sums.Bytes()); err == nil {
		t.Fatal("substituted archive")
	}
}

func TestOfflineEmbeddedInventory(t *testing.T) {
	engine := evidence.HashBytes([]byte("engine"))
	var binary []byte
	var items []embeddedAsset
	for _, name := range []string{"material/perimeter.json", "material/supply.json", "sample/workspace.json", "web/app.js", "web/index.html", "web/preferences.js"} {
		value := []byte("embedded " + name)
		items = append(items, embeddedAsset{fingerprint(name, value), int64(len(binary))})
		binary = append(binary, value...)
	}
	rules, lang, err := resourceVersions(binary, engine, items)
	if err != nil || rules == lang {
		t.Fatal("missing or conflated resource identities", err)
	}
	other, same, err := resourceVersions(binary, evidence.HashBytes([]byte("other engine")), items)
	if err != nil || rules == other || lang != same {
		t.Fatal("incorrect rule boundary", err)
	}
	for _, idx := range []int{0, 4} {
		candidate := bytes.Clone(binary)
		offset := items[idx].Offset
		candidate[offset]++
		if _, _, err := resourceVersions(candidate, engine, items); err == nil {
			t.Fatal("modified embedded bytes")
		}
		updated := slices.Clone(items)
		updated[idx].SHA256 = evidence.HashBytes(candidate[offset : offset+updated[idx].Size])
		newRules, newLang, err := resourceVersions(candidate, engine, updated)
		if err != nil || (idx == 0) != (newRules != rules) || (idx == 4) != (newLang != lang) {
			t.Fatal("incorrect version boundary", err)
		}
	}
	for _, mutate := range []func(*embeddedAsset){
		func(a *embeddedAsset) { a.Offset = -1 },
		func(a *embeddedAsset) { a.Offset = 1 << 62 },
		func(a *embeddedAsset) { a.Size = 1 << 62 },
		func(a *embeddedAsset) { a.Name = "../unlisted.js" },
		func(a *embeddedAsset) { a.Name = items[0].Name },
		func(a *embeddedAsset) { a.SHA256 = lang },
	} {
		next := slices.Clone(items)
		mutate(&next[1])
		if _, _, err := resourceVersions(binary, engine, next); err == nil {
			t.Fatal("invalid resource inventory")
		}
	}
	if _, _, err := resourceVersions(binary, engine, items[:len(items)-1]); err == nil {
		t.Fatal("missing language asset")
	}
}

func TestOfflineGuideMatchesShippedUI(t *testing.T) {
	for _, p := range platforms {
		for _, guided := range []bool{false, true} {
			files := offlineFixture(p)
			guide := p.guide(guided)
			for _, term := range []string{"Guided shift", "值班演练", "DEMO-MCP-01", "candidate-mcp", "14"} {
				if bytes.Contains(guide, []byte(term)) != guided {
					t.Fatalf("unexpected guidance %s %t %s", p.label(), guided, term)
				}
			}
			files["README.txt"] = member{guide, 0o644}
			raw, err := p.archive(files)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = p.inspect(raw, guided); err != nil {
				t.Fatal(err)
			}
			if _, _, err = p.inspect(raw, !guided); err == nil {
				t.Fatal("accepted another version's instructions")
			}
		}
	}
}
