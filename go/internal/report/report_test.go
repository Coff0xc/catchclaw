package report

import (
	"os"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func TestExportGraphMermaidAndJSON(t *testing.T) {
	graph := core.NewAttackGraph()
	graph.NodeStatus[2] = "executed"
	graph.NodeStatus[1] = "executed"
	graph.NodeFindings[1] = 1
	graph.Edges = []core.AttackEdge{
		{FromID: 2, ToID: 3, ToName: "c"},
		{FromID: 1, ToID: 2, ToName: "b"},
	}
	nodes := map[int][2]string{
		1: {"a", "Recon"},
		2: {"b", "Execution"},
	}
	dir := t.TempDir()
	paths, err := ExportGraph(graph, nodes, GraphExportOptions{
		OutputDir:  dir,
		TargetHost: "127.0.0.1",
		TargetPort: 8080,
		Mermaid:    true,
		JSON:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 {
		t.Fatalf("paths = %#v", paths)
	}
	mermaid, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	text := string(mermaid)
	if strings.Index(text, "N1[") > strings.Index(text, "N2[") {
		t.Fatalf("node order is unstable: %s", text)
	}
	if strings.Index(text, "N1 --> N2") > strings.Index(text, "N2 --> N3") {
		t.Fatalf("edge order is unstable: %s", text)
	}
	data, err := os.ReadFile(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"target": "127.0.0.1:8080"`) {
		t.Fatalf("JSON target missing: %s", data)
	}
}
